//! Trusting a server's own certificate, one the system does not know.
//!
//! The person looks at the certificate's fingerprint when adding the server,
//! and from then on the window accepts that certificate for that server's
//! address and nothing else. Anything else the web view cannot verify is
//! refused; it never shows a page with a "continue anyway" button.

use url::Url;

use crate::servers::{Server, origin_of};

/// Whether a certificate with this SHA-256 (lower-case hex) may be accepted
/// for a request to `request`.
pub fn allowed(servers: &[Server], request: &Url, certificate_sha256: &str) -> bool {
    let origin = origin_of(request);
    servers.iter().any(|s| s.origin == origin && s.pin.as_deref() == Some(certificate_sha256))
}

/// The bytes inside a PEM block.
pub fn der_from_pem(pem: &str) -> Option<Vec<u8>> {
    use base64::{Engine, engine::general_purpose::STANDARD};
    let body: String = pem.lines().map(str::trim).filter(|l| !l.is_empty() && !l.starts_with("-----")).collect();
    STANDARD.decode(body).ok()
}

#[cfg(windows)]
pub use windows_hook::install;

#[cfg(windows)]
mod windows_hook {
    use std::sync::Arc;

    use url::Url;
    use webview2_com::{
        Microsoft::Web::WebView2::Win32::{
            COREWEBVIEW2_SERVER_CERTIFICATE_ERROR_ACTION_ALWAYS_ALLOW, COREWEBVIEW2_SERVER_CERTIFICATE_ERROR_ACTION_CANCEL,
            ICoreWebView2_14,
        },
        ServerCertificateErrorDetectedEventHandler, take_pwstr,
    };
    use windows::core::Interface;

    use super::{allowed, der_from_pem};
    use crate::{AppState, servers::sha256_hex};

    /// Asks the web view to tell us about every certificate it cannot verify.
    /// The answer is "refuse" unless it is exactly the certificate the person
    /// chose to trust for exactly that server.
    pub fn install(window: &tauri::WebviewWindow, state: Arc<AppState>) -> tauri::Result<()> {
        let installed = state.clone();
        window.with_webview(move |webview| {
            // SAFETY: the calls below are COM calls on objects the web view
            // owns, made on the thread that owns it.
            unsafe {
                let Ok(core) = webview.controller().CoreWebView2() else { return };
                let Ok(core) = core.cast::<ICoreWebView2_14>() else { return };
                let handler = ServerCertificateErrorDetectedEventHandler::create(Box::new(move |_, args| {
                    let Some(args) = args else { return Ok(()) };
                    // Refuse first, so that any failure below leaves it refused.
                    args.SetAction(COREWEBVIEW2_SERVER_CERTIFICATE_ERROR_ACTION_CANCEL)?;

                    let mut uri = windows::core::PWSTR::null();
                    args.RequestUri(&mut uri)?;
                    let uri = take_pwstr(uri);
                    let mut pem = windows::core::PWSTR::null();
                    args.ServerCertificate()?.ToPemEncoding(&mut pem)?;
                    let pem = take_pwstr(pem);

                    let known = state.servers().unwrap_or_default();
                    let matches = match (Url::parse(&uri), der_from_pem(&pem)) {
                        (Ok(request), Some(der)) => allowed(&known, &request, &sha256_hex(&der)),
                        _ => false,
                    };
                    if matches {
                        args.SetAction(COREWEBVIEW2_SERVER_CERTIFICATE_ERROR_ACTION_ALWAYS_ALLOW)?;
                    }
                    Ok(())
                }));
                let mut token = 0i64;
                // Only once the web view has taken the check does the app
                // allow servers that need it.
                if core.add_ServerCertificateErrorDetected(&handler, &mut token).is_ok() {
                    installed.pinning_turned_on();
                }
            }
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::servers::{parse_address, sha256_hex};

    fn server(address: &str, pin: Option<&str>) -> Server {
        Server::new(&parse_address(address).unwrap(), "x", pin.map(str::to_string))
    }

    #[test]
    fn only_the_certificate_chosen_for_that_server_is_accepted() {
        let pin = sha256_hex(b"the certificate");
        let list = vec![server("nas.local:8443", Some(&pin)), server("other.local", None)];
        let request = |s: &str| Url::parse(s).unwrap();

        assert!(allowed(&list, &request("https://nas.local:8443/api/me"), &pin));
        assert!(!allowed(&list, &request("https://nas.local:8443/"), &sha256_hex(b"another certificate")));
        assert!(!allowed(&list, &request("https://nas.local:9443/"), &pin), "another port");
        assert!(!allowed(&list, &request("https://evil.example:8443/"), &pin), "another host");
        assert!(!allowed(&list, &request("https://other.local/"), &pin), "a server with no pin");
        assert!(!allowed(&[], &request("https://nas.local:8443/"), &pin), "an empty list");
    }

    #[test]
    fn a_pem_block_is_decoded() {
        let pem = "-----BEGIN CERTIFICATE-----\nAAEC\nAwQF\n-----END CERTIFICATE-----\n";
        assert_eq!(der_from_pem(pem).unwrap(), vec![0, 1, 2, 3, 4, 5]);
        assert_eq!(der_from_pem("-----BEGIN CERTIFICATE-----\r\nAAEC\r\n-----END CERTIFICATE-----").unwrap(), vec![0, 1, 2]);
        assert!(der_from_pem("-----BEGIN CERTIFICATE-----\n!!!\n-----END CERTIFICATE-----").is_none());
    }
}
