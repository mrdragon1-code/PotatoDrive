//! A server of the person's own, run by the app as a child process.
//!
//! It listens on this computer only, runs with the rights of the person who
//! started the app, and ends with the app. Its certificate is trusted because
//! the app reads it from the server's own data folder, not because of what
//! answers on the port.

use std::{
    fs,
    io::{Read, Write},
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    sync::{Mutex, TryLockError},
    time::{Duration, Instant},
};

use serde::{Deserialize, Serialize};
use url::Url;

use crate::{pin::der_from_pem, probe, servers::sha256_hex};

/// Not 8443, which is where a server started by hand listens.
pub const PORT: u16 = 18443;
const START_WITHIN: Duration = Duration::from_secs(25);
/// Hashing the password takes a moment; a minute means something is wrong.
const ADD_ADMIN_WITHIN: Duration = Duration::from_secs(60);

#[derive(Debug, Serialize)]
pub struct Status {
    /// Whether this build can run a server: the program has to be next to the app.
    pub available: bool,
    pub running: bool,
    /// Whether a start is in progress.
    pub starting: bool,
    /// Whether the server already has its first administrator.
    pub initialized: bool,
    pub address: String,
}

#[derive(Debug, PartialEq, Eq)]
pub struct Started {
    pub origin: String,
    /// SHA-256 of the server's certificate, lower-case hex.
    pub pin: String,
}

#[derive(Default, Serialize, Deserialize)]
struct Settings {
    /// Whether the server starts together with the app.
    enabled: bool,
}

struct Running {
    child: Child,
    #[cfg(windows)]
    _job: job::Job,
}

pub struct Local {
    /// Where the app keeps its own files.
    base: PathBuf,
    exe: Option<PathBuf>,
    running: Mutex<Option<Running>>,
}

pub fn address() -> String {
    format!("localhost:{PORT}")
}

/// The arguments the server is started with.
pub fn serve_args(data: &Path, home: &Path) -> Vec<String> {
    let path = |p: &Path| p.to_string_lossy().into_owned();
    vec![
        "serve".into(),
        "-data".into(),
        path(data),
        "-listen".into(),
        format!("127.0.0.1:{PORT}"),
        "-sftp-listen=".into(),
        "-domain".into(),
        "localhost".into(),
        "-share-root".into(),
        path(home),
    ]
}

/// Whether what answered is the server that was started: the certificate it
/// shows must be the one in the data folder.
pub fn is_ours(expected_pin: &str, presented: &str) -> bool {
    expected_pin == presented
}

fn pin_from_file(cert_file: &Path) -> Option<String> {
    let pem = fs::read_to_string(cert_file).ok()?;
    der_from_pem(&pem).filter(|der| !der.is_empty()).map(|der| sha256_hex(&der))
}

impl Local {
    pub fn new(base: &Path) -> Local {
        let exe = std::env::current_exe()
            .ok()
            .and_then(|p| p.parent().map(|d| d.join(if cfg!(windows) { "potatod.exe" } else { "potatod" })))
            .filter(|p| p.is_file());
        Local { base: base.to_path_buf(), exe, running: Mutex::new(None) }
    }

    fn data(&self) -> PathBuf {
        self.base.join("server")
    }

    fn settings_file(&self) -> PathBuf {
        self.base.join("local.json")
    }

    fn settings(&self) -> Settings {
        fs::read_to_string(self.settings_file()).ok().and_then(|t| serde_json::from_str(&t).ok()).unwrap_or_default()
    }

    fn remember(&self, enabled: bool) -> Result<(), String> {
        fs::create_dir_all(&self.base).map_err(|e| e.to_string())?;
        let body = serde_json::to_vec(&Settings { enabled }).map_err(|e| e.to_string())?;
        fs::write(self.settings_file(), body).map_err(|e| format!("The setting could not be saved: {e}"))
    }

    pub fn wanted_at_start(&self) -> bool {
        self.exe.is_some() && cfg!(windows) && self.settings().enabled && self.initialized()
    }

    fn initialized(&self) -> bool {
        self.data().join("potato.db").is_file()
    }

    pub fn status(&self) -> Status {
        // A start in progress holds the lock for as long as it takes, and asking
        // how things are must not wait for it.
        let (running, starting) = match self.running.try_lock() {
            Ok(mut slot) => (slot.as_mut().is_some_and(|run| run.child.try_wait().ok().flatten().is_none()), false),
            Err(TryLockError::WouldBlock) => (false, true),
            Err(TryLockError::Poisoned(_)) => (false, false),
        };
        Status { available: self.exe.is_some() && cfg!(windows), running, starting, initialized: self.initialized(), address: address() }
    }

    /// Starts the server, making its first administrator if it has none.
    /// Waits until it answers with the certificate it was meant to have.
    pub fn start(&self, home: &Path, admin: Option<(&str, &str)>) -> Result<Started, String> {
        if !cfg!(windows) {
            return Err("Running a server from the app is not available on this system yet".into());
        }
        let exe = self.exe.as_ref().ok_or("The server program is not installed next to the app")?;
        let mut slot = self.running.lock().map_err(|_| "internal error".to_string())?;
        if let Some(run) = slot.as_mut() {
            if run.child.try_wait().ok().flatten().is_none() {
                return self.verified();
            }
            *slot = None;
        }
        #[cfg(windows)]
        if job::is_elevated() {
            return Err("PotatoDrive is running with administrator rights. Close it and open it again in the usual way: a server should never run with more rights than you".into());
        }

        let data = self.data();
        fs::create_dir_all(&data).map_err(|e| format!("The server's folder could not be made: {e}"))?;
        if !self.initialized() {
            let (name, password) = admin.ok_or("Choose a name and a password for the administrator")?;
            add_admin(exe, &data, name, password)?;
        }

        let log_file = data.join("server.log");
        let log = fs::File::create(&log_file).map_err(|e| format!("The server's log could not be opened: {e}"))?;
        let mut command = Command::new(exe);
        command.args(serve_args(&data, home)).stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::from(log));
        #[cfg(windows)]
        {
            use std::os::windows::process::CommandExt;
            command.creation_flags(job::CREATE_NO_WINDOW);
        }
        let mut child = command.spawn().map_err(|e| format!("The server could not be started: {e}"))?;
        // For the instant between starting it and tying it to the app, a crash of
        // the app would leave the server running. The standard library cannot
        // start a process suspended, and the window is a few microseconds; the
        // next start would say that the port is in use.
        #[cfg(windows)]
        let job = match job::Job::new().and_then(|j| j.add(&child).map(|()| j)) {
            Ok(job) => job,
            Err(e) => {
                let _ = child.kill();
                return Err(format!("The server could not be tied to the app: {e}"));
            }
        };

        match wait_until_ready(&mut child, &data.join("tls").join("cert.pem")) {
            Ok(()) => {}
            Err(why) => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(format!("{why}. The server's log is {}", log_file.display()));
            }
        }
        *slot = Some(Running {
            child,
            #[cfg(windows)]
            _job: job,
        });
        drop(slot);
        // The server is running either way; failing to write the setting only
        // means it will not start by itself next time.
        let _ = self.remember(true);
        self.started()
    }

    fn started(&self) -> Result<Started, String> {
        let pin = pin_from_file(&self.data().join("tls").join("cert.pem")).ok_or("The server's certificate could not be read")?;
        Ok(Started { origin: format!("https://{}", address()), pin })
    }

    /// `started`, once what answers on the port has been seen to have that certificate.
    fn verified(&self) -> Result<Started, String> {
        let started = self.started()?;
        let seen = probe::probe(&probe_url()?)?;
        if is_ours(&started.pin, &seen.fingerprint) {
            Ok(started)
        } else {
            Err(format!("Something else is answering on port {PORT}, with another certificate"))
        }
    }

    pub fn stop(&self) -> Result<(), String> {
        if let Some(mut run) = self.running.lock().map_err(|_| "internal error".to_string())?.take() {
            let _ = run.child.kill();
            let _ = run.child.wait();
        }
        self.remember(false)
    }
}

fn add_admin(exe: &Path, data: &Path, name: &str, password: &str) -> Result<(), String> {
    // The password is read as one line, so a line break would cut it short and
    // set a different password than the one typed.
    if name.contains(['\n', '\r', '\0']) || password.contains(['\n', '\r', '\0']) {
        return Err("The name and the password cannot contain line breaks".into());
    }
    let mut command = Command::new(exe);
    command
        .args(["useradd", "-name", name, "-admin", "-data"])
        .arg(data)
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::piped());
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        command.creation_flags(job::CREATE_NO_WINDOW);
    }
    let mut child = command.spawn().map_err(|e| format!("The server program could not be run: {e}"))?;
    // What it says is read on the side, so that a full pipe cannot hold it up.
    let said = child.stderr.take().map(|mut pipe| {
        std::thread::spawn(move || {
            let mut text = String::new();
            let _ = pipe.read_to_string(&mut text);
            text
        })
    });
    // The password goes in through the pipe, never on a command line.
    if let Some(mut stdin) = child.stdin.take() {
        if let Err(e) = stdin.write_all(password.as_bytes()).and_then(|()| stdin.write_all(b"\n")) {
            let _ = child.kill();
            let _ = child.wait();
            return Err(format!("The password could not be handed to the server program: {e}"));
        }
    }
    let deadline = Instant::now() + ADD_ADMIN_WITHIN;
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) if Instant::now() < deadline => std::thread::sleep(Duration::from_millis(50)),
            Ok(None) => {
                let _ = child.kill();
                let _ = child.wait();
                return Err("The server program did not finish making the administrator".into());
            }
            Err(e) => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(e.to_string());
            }
        }
    };
    if status.success() {
        return Ok(());
    }
    let said = said.and_then(|reader| reader.join().ok()).unwrap_or_default();
    let said = said.lines().rev().find(|l| !l.trim().is_empty()).unwrap_or("the program gave no reason");
    Err(said.trim().trim_start_matches("potatod:").trim().to_string())
}

/// Where the server is looked at while it starts: its own address, not the
/// name `localhost`, which may lead to another program listening on `::1`.
fn probe_url() -> Result<Url, String> {
    Url::parse(&format!("https://127.0.0.1:{PORT}")).map_err(|e| e.to_string())
}

fn wait_until_ready(child: &mut Child, cert_file: &Path) -> Result<(), String> {
    let url = probe_url()?;
    let deadline = Instant::now() + START_WITHIN;
    while Instant::now() < deadline {
        if let Some(status) = child.try_wait().map_err(|e| e.to_string())? {
            return Err(format!("The server stopped right after it started ({status}). Port {PORT} may be in use"));
        }
        if let Some(pin) = pin_from_file(cert_file) {
            if let Ok(seen) = probe::probe(&url) {
                return if is_ours(&pin, &seen.fingerprint) {
                    Ok(())
                } else {
                    Err(format!("Something else is answering on port {PORT}, with another certificate"))
                };
            }
        }
        std::thread::sleep(Duration::from_millis(200));
    }
    Err("The server did not answer in time".into())
}

#[cfg(windows)]
mod job {
    use std::{ffi::c_void, io, mem::size_of, os::windows::io::AsRawHandle, process::Child};

    use windows::Win32::{
        Foundation::{CloseHandle, HANDLE},
        Security::{GetTokenInformation, TOKEN_ELEVATION, TOKEN_QUERY, TokenElevation},
        System::{
            JobObjects::{
                AssignProcessToJobObject, CreateJobObjectW, JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE, JOBOBJECT_EXTENDED_LIMIT_INFORMATION,
                JobObjectExtendedLimitInformation, SetInformationJobObject,
            },
            Threading::{GetCurrentProcess, OpenProcessToken},
        },
    };

    pub const CREATE_NO_WINDOW: u32 = 0x0800_0000;

    /// A Windows job that ends every process in it when the last handle to it
    /// closes, which happens when the app ends, however it ends.
    pub struct Job(HANDLE);

    // SAFETY: a job handle can be used from any thread.
    unsafe impl Send for Job {}

    impl Job {
        pub fn new() -> io::Result<Job> {
            // SAFETY: plain calls with valid arguments; the handle is closed in Drop.
            unsafe {
                let handle = CreateJobObjectW(None, None).map_err(io::Error::other)?;
                let mut info = JOBOBJECT_EXTENDED_LIMIT_INFORMATION::default();
                info.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
                let set = SetInformationJobObject(
                    handle,
                    JobObjectExtendedLimitInformation,
                    std::ptr::from_ref(&info).cast::<c_void>(),
                    size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
                );
                if let Err(e) = set {
                    let _ = CloseHandle(handle);
                    return Err(io::Error::other(e));
                }
                Ok(Job(handle))
            }
        }

        pub fn add(&self, child: &Child) -> io::Result<()> {
            // SAFETY: both handles are valid for the duration of the call.
            unsafe { AssignProcessToJobObject(self.0, HANDLE(child.as_raw_handle())).map_err(io::Error::other) }
        }
    }

    impl Drop for Job {
        fn drop(&mut self) {
            // SAFETY: the handle is ours and is closed once.
            unsafe {
                let _ = CloseHandle(self.0);
            }
        }
    }

    /// Whether this process runs with administrator rights (an elevated token).
    pub fn is_elevated() -> bool {
        // SAFETY: the token handle is closed before returning; the buffer is
        // the size the call is told it is.
        unsafe {
            let mut token = HANDLE::default();
            if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token).is_err() {
                return false;
            }
            let mut elevation = TOKEN_ELEVATION::default();
            let mut returned = 0u32;
            let read = GetTokenInformation(
                token,
                TokenElevation,
                Some(std::ptr::from_mut(&mut elevation).cast::<c_void>()),
                size_of::<TOKEN_ELEVATION>() as u32,
                &mut returned,
            );
            let _ = CloseHandle(token);
            read.is_ok() && elevation.TokenIsElevated != 0
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_server_listens_on_this_computer_only() {
        let args = serve_args(Path::new("C:/data/server"), Path::new("C:/Users/me"));
        let at = |flag: &str| args.iter().position(|a| a == flag).map(|i| args[i + 1].as_str());
        assert_eq!(at("-listen"), Some("127.0.0.1:18443"));
        assert_eq!(at("-data"), Some("C:/data/server"));
        assert_eq!(at("-share-root"), Some("C:/Users/me"));
        assert_eq!(at("-domain"), Some("localhost"));
        assert!(args.contains(&"-sftp-listen=".to_string()), "SFTP is off");
        assert_eq!(args[0], "serve");
    }

    #[test]
    fn only_the_certificate_in_the_data_folder_counts() {
        let pin = sha256_hex(b"the certificate in the folder");
        assert!(is_ours(&pin, &pin));
        assert!(!is_ours(&pin, &sha256_hex(b"whatever else answered")));
    }

    #[test]
    fn the_pin_is_read_from_the_certificate_file() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("cert.pem");
        assert_eq!(pin_from_file(&file), None);
        fs::write(&file, "-----BEGIN CERTIFICATE-----\nAAEC\nAwQF\n-----END CERTIFICATE-----\n").unwrap();
        assert_eq!(pin_from_file(&file), Some(sha256_hex(&[0, 1, 2, 3, 4, 5])));
        fs::write(&file, "not a certificate").unwrap();
        assert_eq!(pin_from_file(&file), None);
    }

    #[test]
    fn the_setting_survives_and_a_damaged_file_means_off() {
        let dir = tempfile::tempdir().unwrap();
        let local = Local::new(dir.path());
        assert!(!local.settings().enabled);
        local.remember(true).unwrap();
        assert!(local.settings().enabled);
        local.remember(false).unwrap();
        assert!(!local.settings().enabled);
        fs::write(local.settings_file(), "{{{").unwrap();
        assert!(!local.settings().enabled);
    }

    #[test]
    fn a_line_break_cannot_cut_the_password_short() {
        let any = Path::new("not-run");
        for (name, password) in [("a\nb", "secret"), ("a", "sec\nret"), ("a", "sec\rret"), ("a\0", "x"), ("a", "x\0y")] {
            let said = add_admin(any, any, name, password).unwrap_err();
            assert!(said.contains("line breaks"), "{name:?} {password:?}: {said}");
        }
    }

    #[test]
    fn without_the_program_there_is_no_local_server() {
        let dir = tempfile::tempdir().unwrap();
        let local = Local::new(dir.path());
        // The test program has no server program next to it.
        assert!(!local.status().available);
        assert!(local.start(dir.path(), Some(("a", "b"))).is_err());
        assert!(!local.wanted_at_start());
    }
}
