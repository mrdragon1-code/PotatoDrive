//! Looks at a server before it is added: does it answer as a PotatoDrive
//! server, and which certificate does it present.
//!
//! The look is a TLS 1.3 handshake that accepts any certificate, because the
//! point is to show the person what the server presents; the only thing sent
//! afterwards is a request for the page that describes the server to anyone.
//! The handshake signature is still checked, so the certificate shown is one
//! the other side holds the key for.

use std::{
    io::{ErrorKind, Read, Write},
    net::{SocketAddr, TcpStream},
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

use rustls::{
    ClientConfig, ClientConnection, DigitallySignedStruct, Error as TlsError, SignatureScheme, StreamOwned,
    client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier},
    crypto::{CryptoProvider, ring},
    pki_types::{CertificateDer, ServerName, UnixTime},
};
use serde::Serialize;
use url::{Host, Url};

use crate::servers::{origin_of, sha256_hex};

const STEP: Duration = Duration::from_secs(8);
const TOTAL: Duration = Duration::from_secs(15);
const LARGEST_REPLY: usize = 64 * 1024;

#[derive(Debug, Serialize)]
pub struct Probe {
    pub origin: String,
    /// What the server calls itself.
    pub name: String,
    /// SHA-256 of the certificate it presented, lower-case hex.
    pub fingerprint: String,
    /// Whether the system already trusts that certificate for this address.
    pub trusted: bool,
}

#[derive(Debug)]
struct Seen {
    der: Vec<u8>,
    trusted: bool,
}

/// Accepts any certificate and remembers the first one, together with the
/// system's opinion of it.
#[derive(Debug)]
struct Recorder {
    provider: Arc<CryptoProvider>,
    system: rustls_platform_verifier::Verifier,
    seen: Arc<Mutex<Option<Seen>>>,
}

impl ServerCertVerifier for Recorder {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        ocsp_response: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, TlsError> {
        let trusted = self
            .system
            .verify_server_cert(end_entity, intermediates, server_name, ocsp_response, now)
            .is_ok();
        if let Ok(mut seen) = self.seen.lock() {
            *seen = Some(Seen { der: end_entity.to_vec(), trusted });
        }
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        rustls::crypto::verify_tls12_signature(message, cert, dss, &self.provider.signature_verification_algorithms)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        rustls::crypto::verify_tls13_signature(message, cert, dss, &self.provider.signature_verification_algorithms)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider.signature_verification_algorithms.supported_schemes()
    }
}

fn server_name(url: &Url) -> Result<ServerName<'static>, String> {
    match url.host() {
        Some(Host::Domain(d)) => ServerName::try_from(d.to_string()).map_err(|_| "That host name is not valid".to_string()),
        Some(Host::Ipv4(a)) => Ok(ServerName::IpAddress(std::net::IpAddr::V4(a).into())),
        Some(Host::Ipv6(a)) => Ok(ServerName::IpAddress(std::net::IpAddr::V6(a).into())),
        None => Err("That address has no host name".into()),
    }
}

fn connect(url: &Url) -> Result<TcpStream, String> {
    let addrs: Vec<SocketAddr> = url
        .socket_addrs(|| Some(443))
        .map_err(|_| format!("Could not find {}. Check the name and your network", url.host_str().unwrap_or("")))?;
    let mut last = None;
    for addr in addrs {
        match TcpStream::connect_timeout(&addr, STEP) {
            Ok(tcp) => return Ok(tcp),
            Err(e) => last = Some(e),
        }
    }
    let why = last.map_or_else(String::new, |e| format!(": {e}"));
    Err(format!("Could not reach {}{why}", url.authority()))
}

pub fn probe(url: &Url) -> Result<Probe, String> {
    let started = Instant::now();
    let provider = Arc::new(ring::default_provider());
    let seen = Arc::new(Mutex::new(None));
    let system = rustls_platform_verifier::Verifier::new(provider.clone()).map_err(|e| format!("The system's certificate store could not be opened: {e}"))?;
    let config = ClientConfig::builder_with_provider(provider.clone())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|e| e.to_string())?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(Recorder { provider, system, seen: seen.clone() }))
        .with_no_client_auth();

    let tcp = connect(url)?;
    tcp.set_read_timeout(Some(STEP)).and_then(|()| tcp.set_write_timeout(Some(STEP))).map_err(|e| e.to_string())?;
    let conn = ClientConnection::new(Arc::new(config), server_name(url)?).map_err(|e| e.to_string())?;
    let mut tls = StreamOwned::new(conn, tcp);

    // HTTP/1.0 so the reply is neither chunked nor kept open.
    let request = format!(
        "GET /api/server HTTP/1.0\r\nHost: {}\r\nUser-Agent: PotatoDrive-Desktop\r\nAccept: application/json\r\n\r\n",
        url.authority()
    );
    tls.write_all(request.as_bytes())
        .and_then(|()| tls.flush())
        .map_err(|e| format!("Could not make a secure connection to {}: {e}. PotatoDrive servers need TLS 1.3", url.authority()))?;

    let mut reply = Vec::new();
    let mut chunk = [0u8; 4096];
    loop {
        if started.elapsed() > TOTAL || reply.len() > LARGEST_REPLY {
            return Err("The server took too long or sent too much".into());
        }
        match tls.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => reply.extend_from_slice(&chunk[..n]),
            // A server that closes without a TLS goodbye has still said what it had to.
            Err(e) if e.kind() == ErrorKind::UnexpectedEof && !reply.is_empty() => break,
            Err(e) => return Err(format!("The connection to {} broke: {e}", url.authority())),
        }
    }

    let seen = seen.lock().map_err(|_| "internal error".to_string())?.take();
    let Some(seen) = seen else { return Err("The server did not present a certificate".into()) };
    let name = parse_reply(&reply)?;
    Ok(Probe { origin: origin_of(url), name, fingerprint: sha256_hex(&seen.der), trusted: seen.trusted })
}

/// Checks that a reply is what a PotatoDrive server says about itself and
/// returns the name in it.
pub fn parse_reply(reply: &[u8]) -> Result<String, String> {
    let not_ours = || "Something answered, but it is not a PotatoDrive server".to_string();
    let split = reply.windows(4).position(|w| w == b"\r\n\r\n").ok_or_else(not_ours)?;
    let head = std::str::from_utf8(&reply[..split]).map_err(|_| not_ours())?;
    let status = head.lines().next().unwrap_or("");
    if status.split_whitespace().nth(1) != Some("200") {
        return Err(not_ours());
    }
    let body: serde_json::Value = serde_json::from_slice(&reply[split + 4..]).map_err(|_| not_ours())?;
    if !body.get("web").is_some_and(serde_json::Value::is_object) || !body.get("certificate").is_some_and(serde_json::Value::is_object) {
        return Err(not_ours());
    }
    Ok(body.get("name").and_then(|n| n.as_str()).unwrap_or("").to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_potatodrive_reply_is_recognised() {
        let reply = b"HTTP/1.0 200 OK\r\nContent-Type: application/json\r\n\r\n{\"name\":\"nas.local\",\"web\":{\"on\":true,\"port\":\"8443\"},\"certificate\":{\"fingerprint\":\"AB\",\"selfSigned\":true}}";
        assert_eq!(parse_reply(reply).unwrap(), "nas.local");
    }

    #[test]
    fn anything_else_is_not() {
        for reply in [
            &b""[..],
            b"HTTP/1.0 404 Not Found\r\n\r\n{}",
            b"HTTP/1.0 200 OK\r\n\r\n<html>router login</html>",
            b"HTTP/1.0 200 OK\r\n\r\n{\"name\":\"x\"}",
            b"HTTP/1.0 200 OK\r\n\r\n{\"name\":\"x\",\"web\":1,\"certificate\":2}",
            b"no headers at all",
            b"HTTP/1.0 200 OK\r\n\xff\xfe\r\n\r\n{}",
        ] {
            assert!(parse_reply(reply).is_err(), "{:?} was accepted", String::from_utf8_lossy(reply));
        }
    }
}
