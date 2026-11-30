// Every command the bundled pages may call is listed here, so each one needs a
// permission in capabilities/ before a page can use it.
const COMMANDS: &[&str] = &[
    "list_servers",
    "probe_server",
    "add_server",
    "remove_server",
    "connect",
    "pinning_supported",
    "local_status",
    "start_local_server",
    "stop_local_server",
];

fn main() {
    tauri_build::try_build(
        tauri_build::Attributes::new()
            .app_manifest(tauri_build::AppManifest::new().commands(COMMANDS)),
    )
    .expect("the build script failed");
}
