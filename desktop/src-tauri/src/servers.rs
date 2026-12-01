//! The servers a person has added, kept in a small JSON file in the app's own
//! data folder.

use std::{
    fs,
    io::Write,
    path::{Path, PathBuf},
    sync::Mutex,
};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use url::Url;

/// One server in the list.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Server {
    /// A short stable name for the origin, so the page never has to send an
    /// address back to the program to act on a server.
    pub id: String,
    pub name: String,
    /// `https://host[:port]`, nothing else.
    pub origin: String,
    /// SHA-256 of the certificate the person chose to trust, in lower-case hex.
    /// Without it the server must have a certificate the system already trusts.
    pub pin: Option<String>,
}

pub fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

pub fn sha256_hex(bytes: &[u8]) -> String {
    hex(&Sha256::digest(bytes))
}

pub fn is_fingerprint(text: &str) -> bool {
    text.len() == 64 && text.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// Turns what a person typed into an address the app is willing to open:
/// https only, a host, and nothing after it.
pub fn parse_address(input: &str) -> Result<Url, String> {
    let text = input.trim();
    if text.is_empty() {
        return Err("Enter the address of the server".into());
    }
    let full = if text.contains("://") { text.to_string() } else { format!("https://{text}") };
    let url = Url::parse(&full).map_err(|_| "That is not an address".to_string())?;
    if url.scheme() != "https" {
        return Err("PotatoDrive servers use https. Enter the address without http://".into());
    }
    if url.host_str().is_none_or(str::is_empty) {
        return Err("That address has no host name".into());
    }
    if !url.username().is_empty() || url.password().is_some() {
        return Err("Leave the user name and password out of the address".into());
    }
    if url.query().is_some() || url.fragment().is_some() || url.path() != "/" {
        return Err("Enter only the host and port, such as nas.local:8443".into());
    }
    Ok(url)
}

pub fn origin_of(url: &Url) -> String {
    url.origin().ascii_serialization()
}

pub fn id_of(origin: &str) -> String {
    sha256_hex(origin.as_bytes())[..16].to_string()
}

/// A name that is safe to show: no control characters, trimmed and short.
pub fn clean_name(name: &str, fallback: &str) -> String {
    let cleaned: String = name.chars().filter(|c| !c.is_control()).collect();
    let cleaned: String = cleaned.trim().chars().take(60).collect();
    if cleaned.is_empty() { fallback.to_string() } else { cleaned }
}

impl Server {
    pub fn new(url: &Url, name: &str, pin: Option<String>) -> Server {
        let origin = origin_of(url);
        Server {
            id: id_of(&origin),
            name: clean_name(name, url.host_str().unwrap_or("server")),
            origin,
            pin,
        }
    }

    /// Whether a record read from disk can be trusted to be what this program
    /// wrote. A file edited by hand must not be a way to open something else.
    fn is_sound(&self) -> bool {
        let Ok(url) = parse_address(&self.origin) else { return false };
        origin_of(&url) == self.origin
            && self.id == id_of(&self.origin)
            && self.pin.as_deref().is_none_or(is_fingerprint)
    }
}

pub struct Store {
    file: PathBuf,
    /// The list as last read or written. Asking for it must not read the file
    /// again: the web view asks on every certificate it has to judge.
    cache: Mutex<Option<Vec<Server>>>,
}

impl Store {
    pub fn new(dir: &Path) -> Store {
        Store { file: dir.join("servers.json"), cache: Mutex::new(None) }
    }

    pub fn list(&self) -> Result<Vec<Server>, String> {
        let mut cache = self.cache.lock().map_err(|_| "internal error".to_string())?;
        if let Some(list) = cache.as_ref() {
            return Ok(list.clone());
        }
        let list = self.read()?;
        *cache = Some(list.clone());
        Ok(list)
    }

    fn read(&self) -> Result<Vec<Server>, String> {
        let text = match fs::read_to_string(&self.file) {
            Ok(text) => text,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(e) => return Err(format!("The list of servers could not be read: {e}")),
        };
        let mut list: Vec<Server> = serde_json::from_str(&text).map_err(|_| {
            format!("The list of servers in {} is damaged. Move the file away to start a new list", self.file.display())
        })?;
        list.retain(Server::is_sound);
        Ok(list)
    }

    /// Adds a server, or replaces the one with the same address.
    pub fn upsert(&self, server: Server) -> Result<(), String> {
        self.change(|list| match list.iter_mut().find(|s| s.id == server.id) {
            Some(existing) => *existing = server,
            None => list.push(server),
        })
    }

    pub fn remove(&self, id: &str) -> Result<(), String> {
        self.change(|list| list.retain(|s| s.id != id))
    }

    /// Applies a change to the list and saves it; the list in memory changes
    /// only if the file did.
    fn change(&self, apply: impl FnOnce(&mut Vec<Server>)) -> Result<(), String> {
        let mut cache = self.cache.lock().map_err(|_| "internal error".to_string())?;
        let mut list = match cache.as_ref() {
            Some(list) => list.clone(),
            None => self.read()?,
        };
        apply(&mut list);
        self.save(&list)?;
        *cache = Some(list);
        Ok(())
    }

    /// Writes the list next to its final place and renames it, so a crash
    /// never leaves half a file.
    fn save(&self, list: &[Server]) -> Result<(), String> {
        let fail = |e: std::io::Error| format!("The list of servers could not be saved: {e}");
        if let Some(dir) = self.file.parent() {
            fs::create_dir_all(dir).map_err(fail)?;
        }
        let tmp = self.file.with_extension("json.tmp");
        let body = serde_json::to_vec_pretty(list).map_err(|e| e.to_string())?;
        let mut f = fs::File::create(&tmp).map_err(fail)?;
        f.write_all(&body).and_then(|()| f.sync_all()).map_err(fail)?;
        drop(f);
        fs::rename(&tmp, &self.file).map_err(fail)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn addresses_are_https_host_and_port_only() {
        for (input, origin) in [
            ("nas.local", "https://nas.local"),
            ("nas.local:8443", "https://nas.local:8443"),
            ("  https://NAS.local:8443/  ", "https://nas.local:8443"),
            ("https://nas.local:443", "https://nas.local"),
            ("192.168.1.20:8443", "https://192.168.1.20:8443"),
            ("[fd00::5]:8443", "https://[fd00::5]:8443"),
        ] {
            let url = parse_address(input).unwrap_or_else(|e| panic!("{input}: {e}"));
            assert_eq!(origin_of(&url), origin, "{input}");
        }
        for input in [
            "",
            "   ",
            "http://nas.local",
            "ftp://nas.local",
            "javascript:alert(1)",
            "file:///c:/windows",
            "https://user:pw@nas.local",
            "https://user@nas.local",
            "https://nas.local/files",
            "https://nas.local/?a=1",
            "https://nas.local/#x",
            "https://",
            "https:///",
        ] {
            assert!(parse_address(input).is_err(), "{input:?} was accepted");
        }
    }

    #[test]
    fn names_are_cleaned() {
        assert_eq!(clean_name("  Home\u{0007}\nserver ", "x"), "Homeserver");
        assert_eq!(clean_name("\u{0000}", "fallback"), "fallback");
        assert_eq!(clean_name(&"a".repeat(200), "x").len(), 60);
    }

    #[test]
    fn the_list_survives_a_round_trip_and_replaces_by_address() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::new(&dir.path().join("nested"));
        assert!(store.list().unwrap().is_empty());

        let url = parse_address("nas.local:8443").unwrap();
        store.upsert(Server::new(&url, "Home", None)).unwrap();
        let pin = "ab".repeat(32);
        store.upsert(Server::new(&url, "Home NAS", Some(pin.clone()))).unwrap();
        let other = parse_address("10.0.0.2").unwrap();
        store.upsert(Server::new(&other, "", None)).unwrap();

        let list = store.list().unwrap();
        assert_eq!(list.len(), 2);
        assert_eq!(list[0].name, "Home NAS");
        assert_eq!(list[0].pin.as_deref(), Some(pin.as_str()));
        assert_eq!(list[1].name, "10.0.0.2");

        store.remove(&list[0].id).unwrap();
        assert_eq!(store.list().unwrap().len(), 1);
    }

    #[test]
    fn a_hand_edited_file_cannot_open_something_else() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::new(dir.path());
        let good = Server::new(&parse_address("nas.local").unwrap(), "ok", None);
        let mut plain_http = good.clone();
        plain_http.origin = "http://nas.local".into();
        plain_http.id = id_of(&plain_http.origin);
        let mut elsewhere = good.clone();
        elsewhere.origin = "https://evil.example".into();
        let mut bad_pin = good.clone();
        bad_pin.pin = Some("not a fingerprint".into());
        let mut with_path = good.clone();
        with_path.origin = "https://nas.local/files".into();
        with_path.id = id_of(&with_path.origin);

        let body = serde_json::to_string(&[plain_http, elsewhere, bad_pin, with_path, good.clone()]).unwrap();
        fs::write(dir.path().join("servers.json"), body).unwrap();
        assert_eq!(store.list().unwrap(), vec![good]);
    }

    #[test]
    fn asking_for_the_list_does_not_read_the_file_again() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::new(dir.path());
        let url = parse_address("nas.local").unwrap();
        store.upsert(Server::new(&url, "kept", None)).unwrap();
        // Whatever happens to the file now, the list the program works from stays.
        fs::write(dir.path().join("servers.json"), "[]").unwrap();
        assert_eq!(store.list().unwrap().len(), 1);
    }

    #[test]
    fn a_change_that_cannot_be_saved_is_not_kept_in_memory() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::new(dir.path());
        let url = parse_address("nas.local").unwrap();
        store.upsert(Server::new(&url, "first", None)).unwrap();
        // The place the temporary file goes is taken by a folder.
        fs::create_dir(dir.path().join("servers.json.tmp")).unwrap();
        let other = parse_address("other.local").unwrap();
        assert!(store.upsert(Server::new(&other, "second", None)).is_err());
        assert_eq!(store.list().unwrap().len(), 1);
    }

    #[test]
    fn a_damaged_file_is_reported_and_not_replaced() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::new(dir.path());
        fs::write(dir.path().join("servers.json"), "{not json").unwrap();
        assert!(store.list().is_err());
        let url = parse_address("nas.local").unwrap();
        assert!(store.upsert(Server::new(&url, "x", None)).is_err());
        assert_eq!(fs::read_to_string(dir.path().join("servers.json")).unwrap(), "{not json");
    }

    #[test]
    fn fingerprints_are_64_lower_case_hex_digits() {
        assert!(is_fingerprint(&sha256_hex(b"x")));
        assert!(!is_fingerprint(&"AB".repeat(32)));
        assert!(!is_fingerprint(&"ab".repeat(31)));
        assert!(!is_fingerprint(&"zz".repeat(32)));
    }
}
