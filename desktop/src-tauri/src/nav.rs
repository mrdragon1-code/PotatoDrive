//! Where the window may go. The bundled pages are always allowed; a server's
//! pages are allowed only on the origin of the server the person chose.

use url::Url;

/// Whether a page is one of the app's own. Release builds serve them from
/// `https://tauri.localhost`; a debug build may also use the dev server.
pub fn is_app_page(url: &Url) -> bool {
    let app = url.scheme() == "https" && url.host_str() == Some("tauri.localhost") && url.port().is_none();
    let dev = cfg!(debug_assertions)
        && url.scheme() == "http"
        && url.host_str() == Some("localhost")
        && url.port() == Some(5174);
    app || dev
}

/// Whether the window may load `target`. `server` is the origin the person
/// chose to open, if any. Comparing origins (scheme, host and port) is what
/// keeps `https://nas.local.evil.example`, `https://nas.local@evil.example`
/// and a different port out; a `blob:` URL made by the server's own page has
/// that page's origin and passes.
pub fn allows(server: Option<&Url>, target: &Url) -> bool {
    if is_app_page(target) {
        return true;
    }
    server.is_some_and(|s| target.origin() == s.origin() && target.origin().is_tuple())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn u(s: &str) -> Url {
        Url::parse(s).unwrap()
    }

    #[test]
    fn the_chosen_server_is_allowed_and_nothing_else() {
        let server = u("https://nas.local:8443/");
        for ok in [
            "https://nas.local:8443/",
            "https://nas.local:8443/files/a%20b?x=1#y",
            "https://NAS.local:8443/login",
            "blob:https://nas.local:8443/1234-abcd",
        ] {
            assert!(allows(Some(&server), &u(ok)), "{ok} was refused");
        }
        for bad in [
            "https://nas.local:9443/",
            "https://nas.local/",
            "http://nas.local:8443/",
            "https://nas.local.evil.example:8443/",
            "https://nas.local@evil.example/",
            "https://evil.example/https://nas.local:8443/",
            "https://other.local:8443/",
            "blob:https://evil.example/1234",
            "data:text/html,<p>hi</p>",
            "javascript:alert(1)",
            "file:///C:/Windows/win.ini",
            "about:blank",
            "ftp://nas.local:8443/",
            "tauri://localhost/",
            "https://tauri.localhost:8443/",
            "https://tauri.localhost.evil.example/",
        ] {
            assert!(!allows(Some(&server), &u(bad)), "{bad} was allowed");
        }
    }

    #[test]
    fn with_no_server_only_the_app_is_allowed() {
        assert!(allows(None, &u("https://tauri.localhost/index.html")));
        assert!(!allows(None, &u("https://nas.local:8443/")));
        assert!(!allows(None, &u("about:blank")));
    }

    #[test]
    fn a_server_cannot_pose_as_the_app() {
        // Same host name as the app's pages, but another port or scheme: that is
        // a server like any other, and it must not be taken for the app.
        assert!(!is_app_page(&u("https://tauri.localhost:8443/")));
        assert!(!is_app_page(&u("http://tauri.localhost/")));
        assert!(is_app_page(&u("https://tauri.localhost/desktop.html")));
    }
}
