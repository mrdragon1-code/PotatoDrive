//! The PotatoDrive desktop app: a window onto the servers a person chooses.
//!
//! The window starts on a small page that ships with the app, where servers
//! are added and picked. Once one is picked, the window opens that server's
//! own web interface. Pages that come from a server have no way to call the
//! program, and the window cannot leave the chosen server's address.

mod local;
mod nav;
mod pin;
mod probe;
mod servers;

use std::{
    path::PathBuf,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
};

use tauri::{
    AppHandle, Manager, State, WebviewUrl, WebviewWindowBuilder, WindowEvent,
    menu::{Menu, MenuItem, PredefinedMenuItem},
    tray::{MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent},
    webview::NewWindowResponse,
};
use url::Url;

use servers::{Server, Store};

pub struct AppState {
    store: Mutex<Store>,
    /// The server this computer can run for itself.
    local: local::Local,
    /// The person's own folder, the one a local server may publish from.
    home_dir: PathBuf,
    /// The origin of the server the window is allowed to show.
    chosen: Mutex<Option<Url>>,
    /// The bundled picker page.
    home: Mutex<Option<Url>>,
    /// Whether the web view is checking certificates against the chosen
    /// fingerprints. Until it is, no server with a certificate of its own is
    /// added or opened: without the check the web view would offer a button
    /// to continue anyway.
    pinning: AtomicBool,
}

impl AppState {
    pub fn servers(&self) -> Result<Vec<Server>, String> {
        self.store.lock().map_err(|_| "internal error".to_string())?.list()
    }

    pub fn pinning_is_on(&self) -> bool {
        self.pinning.load(Ordering::Acquire)
    }

    #[cfg(windows)]
    pub fn pinning_turned_on(&self) {
        self.pinning.store(true, Ordering::Release);
    }

    /// Starts the local server and records it, with the certificate it was
    /// found to have, as a server the window may open.
    fn start_local(&self, admin: Option<(&str, &str)>) -> Result<Server, String> {
        let started = self.local.start(&self.home_dir, admin)?;
        let url = servers::parse_address(&local::address())?;
        let server = Server::new(&url, "This computer", Some(started.pin));
        self.store.lock().map_err(|_| "internal error".to_string())?.upsert(server.clone())?;
        Ok(server)
    }

    fn allows(&self, target: &Url) -> bool {
        self.chosen.lock().is_ok_and(|chosen| nav::allows(chosen.as_ref(), target))
    }

    fn choose(&self, server: Option<Url>) {
        if let Ok(mut chosen) = self.chosen.lock() {
            *chosen = server;
        }
    }
}

type Shared<'a> = State<'a, Arc<AppState>>;

#[tauri::command]
fn list_servers(state: Shared<'_>) -> Result<Vec<Server>, String> {
    state.servers()
}

/// Whether this build can trust a server's own certificate after the person
/// has checked its fingerprint.
#[tauri::command]
fn pinning_supported(state: Shared<'_>) -> bool {
    state.pinning_is_on()
}

#[tauri::command]
async fn probe_server(address: String) -> Result<probe::Probe, String> {
    let url = servers::parse_address(&address)?;
    tauri::async_runtime::spawn_blocking(move || probe::probe(&url)).await.map_err(|e| e.to_string())?
}

/// Adds a server. `fingerprint` is the certificate the person looked at and
/// chose to trust; the server is looked at again here and must still present
/// that one, so what is saved is what was confirmed.
#[tauri::command]
async fn add_server(state: Shared<'_>, address: String, name: String, fingerprint: Option<String>) -> Result<Server, String> {
    let url = servers::parse_address(&address)?;
    let seen = {
        let url = url.clone();
        tauri::async_runtime::spawn_blocking(move || probe::probe(&url)).await.map_err(|e| e.to_string())??
    };
    let pin = if seen.trusted {
        None
    } else {
        let Some(confirmed) = fingerprint else {
            return Err("This computer does not trust the server's certificate. Check its fingerprint and trust it to add the server".into());
        };
        if !state.pinning_is_on() {
            return Err("Trusting a server's own certificate is not available on this system yet. Install the certificate in the system's store instead".into());
        }
        if !servers::is_fingerprint(&confirmed) || confirmed != seen.fingerprint {
            return Err("The server now presents a different certificate than the one you checked. Check it again".into());
        }
        Some(confirmed)
    };
    let name = if name.trim().is_empty() { seen.name.as_str() } else { name.as_str() };
    let server = Server::new(&url, name, pin);
    state.store.lock().map_err(|_| "internal error".to_string())?.upsert(server.clone())?;
    Ok(server)
}

#[tauri::command]
fn local_status(state: Shared<'_>) -> local::Status {
    state.local.status()
}

/// Starts the server of this computer and puts it in the list. The first time
/// it needs the name and password of its administrator.
#[tauri::command]
async fn start_local_server(state: Shared<'_>, name: Option<String>, password: Option<String>) -> Result<Server, String> {
    let app = state.inner().clone();
    tauri::async_runtime::spawn_blocking(move || app.start_local(name.as_deref().zip(password.as_deref())))
        .await
        .map_err(|e| e.to_string())?
}

#[tauri::command]
async fn stop_local_server(state: Shared<'_>) -> Result<(), String> {
    // A start in progress holds the server's lock, so this waits for it off the
    // thread that runs the window.
    let app = state.inner().clone();
    tauri::async_runtime::spawn_blocking(move || app.local.stop()).await.map_err(|e| e.to_string())?
}

#[tauri::command]
fn remove_server(state: Shared<'_>, id: String) -> Result<(), String> {
    state.store.lock().map_err(|_| "internal error".to_string())?.remove(&id)
}

#[tauri::command]
async fn connect(app: AppHandle, state: Shared<'_>, id: String) -> Result<(), String> {
    let server = state.servers()?.into_iter().find(|s| s.id == id).ok_or("That server is no longer in the list")?;
    let url = Url::parse(&server.origin).map_err(|e| e.to_string())?;
    // Look before opening: a server that is down, or whose certificate is not
    // the one that was trusted, is explained here, instead of by an error page
    // that the window has no way back from.
    let seen = {
        let url = url.clone();
        tauri::async_runtime::spawn_blocking(move || probe::probe(&url)).await.map_err(|e| e.to_string())??
    };
    if !seen.trusted && server.pin.as_deref() != Some(seen.fingerprint.as_str()) {
        return Err(format!(
            "The certificate of {} is not the one you trusted. If you did not expect that, do not connect. To go on, remove the server and add it again after checking the new fingerprint",
            server.name
        ));
    }
    if !seen.trusted && !state.pinning_is_on() {
        return Err("This window cannot check the certificate of this server right now, so it will not open it. Restart the app and try again".into());
    }
    state.choose(Some(url.clone()));
    let window = app.get_webview_window("main").ok_or("The window is not there")?;
    window.navigate(url).map_err(|e| e.to_string())
}

fn show_window(app: &AppHandle) {
    if let Some(window) = app.get_webview_window("main") {
        let _ = window.show();
        let _ = window.unminimize();
        let _ = window.set_focus();
    }
}

/// Back to the picker, which is the only place servers are chosen.
fn show_picker(app: &AppHandle) {
    let state = app.state::<Arc<AppState>>();
    state.choose(None);
    let home = state.home.lock().ok().and_then(|h| h.clone());
    if let (Some(window), Some(home)) = (app.get_webview_window("main"), home) {
        let _ = window.navigate(home);
    }
    show_window(app);
}

fn build_window(app: &AppHandle, state: Arc<AppState>, own_profile: Option<PathBuf>) -> tauri::Result<()> {
    let for_navigation = state.clone();
    let mut builder = WebviewWindowBuilder::new(app, "main", WebviewUrl::App("desktop.html".into()))
        .title("PotatoDrive")
        .inner_size(1280.0, 800.0)
        .min_inner_size(420.0, 560.0)
        .use_https_scheme(true)
        .on_navigation(move |url| for_navigation.allows(url))
        // A page that asks for a new window gets nothing.
        .on_new_window(|_, _| NewWindowResponse::Deny);
    if let Some(dir) = own_profile {
        builder = builder.data_directory(dir);
    }
    let window = builder.build()?;
    if let Ok(mut home) = state.home.lock() {
        *home = window.url().ok();
    }
    #[cfg(windows)]
    pin::install(&window, state)?;
    let hidden = window.clone();
    window.on_window_event(move |event| {
        // Closing the window leaves the app in the tray.
        if let WindowEvent::CloseRequested { api, .. } = event {
            api.prevent_close();
            let _ = hidden.hide();
        }
    });
    Ok(())
}

fn build_tray(app: &AppHandle) -> tauri::Result<()> {
    let menu = Menu::with_items(
        app,
        &[
            &MenuItem::with_id(app, "open", "Open PotatoDrive", true, None::<&str>)?,
            &MenuItem::with_id(app, "servers", "Choose a server", true, None::<&str>)?,
            &PredefinedMenuItem::separator(app)?,
            &MenuItem::with_id(app, "quit", "Quit", true, None::<&str>)?,
        ],
    )?;
    let mut tray = TrayIconBuilder::new()
        .tooltip("PotatoDrive")
        .menu(&menu)
        .show_menu_on_left_click(false)
        .on_menu_event(|app, event| match event.id().as_ref() {
            "open" => show_window(app),
            "servers" => show_picker(app),
            "quit" => app.exit(0),
            _ => {}
        })
        .on_tray_icon_event(|tray, event| {
            if let TrayIconEvent::Click { button: MouseButton::Left, button_state: MouseButtonState::Up, .. } = event {
                show_window(tray.app_handle());
            }
        });
    if let Some(icon) = app.default_window_icon() {
        tray = tray.icon(icon.clone());
    }
    tray.build(app)?;
    Ok(())
}

pub fn run() {
    tauri::Builder::default()
        // Registered first: a second start brings the first one forward.
        .plugin(tauri_plugin_single_instance::init(|app, _args, _cwd| show_window(app)))
        .invoke_handler(tauri::generate_handler![
            list_servers,
            probe_server,
            add_server,
            remove_server,
            connect,
            pinning_supported,
            local_status,
            start_local_server,
            stop_local_server
        ])
        .setup(|app| {
            // POTATODRIVE_DESKTOP_DATA keeps everything the app stores, the web
            // view's profile included, in one folder: for tests and a portable copy.
            let custom = std::env::var_os("POTATODRIVE_DESKTOP_DATA").map(PathBuf::from);
            let dir = match &custom {
                Some(dir) => dir.clone(),
                None => app.path().app_data_dir()?,
            };
            let state = Arc::new(AppState {
                store: Mutex::new(Store::new(&dir)),
                local: local::Local::new(&dir),
                home_dir: app.path().home_dir()?,
                chosen: Mutex::new(None),
                home: Mutex::new(None),
                pinning: AtomicBool::new(false),
            });
            app.manage(state.clone());
            if state.local.wanted_at_start() {
                // The person left it on last time. If it cannot start, the picker says so.
                let background = state.clone();
                std::thread::spawn(move || {
                    let _ = background.start_local(None);
                });
            }
            build_window(app.handle(), state, custom.map(|dir| dir.join("webview")))?;
            build_tray(app.handle())?;
            Ok(())
        })
        .run(tauri::generate_context!())
        .expect("the app could not start");
}
