//! TLS 1.3 for the web interface: rustls with a pure-Rust crypto provider, so nothing
//! outside the Rust toolchain is needed to build it for the node. The certificate and key
//! (DER) come from `/etc/web.crt` and `/etc/web.key` on the shared file system or from the
//! ramdisk (`etc/web.crt`, `etc/web.key`), made by `cargo xtask cert`.
//!
//! rustls's unbuffered API is driven from the socket loop: encrypted bytes from the socket
//! go in through `feed`, `pump` turns them into application data and turns the application's
//! outgoing bytes into TLS records.

use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;

use rustls::pki_types::{CertificateDer, PrivateKeyDer, UnixTime};
use rustls::server::UnbufferedServerConnection;
use rustls::time_provider::TimeProvider;
use rustls::unbuffered::{ConnectionState, EncodeError, EncryptError, UnbufferedStatus};
use rustls::ServerConfig;

/// The node has no wall clock yet; a time well inside the certificate's validity keeps
/// rustls content (it only needs one for ticket ages, which we do not issue).
#[derive(Debug)]
struct Clock;

impl TimeProvider for Clock {
    fn current_time(&self) -> Option<UnixTime> {
        Some(UnixTime::since_unix_epoch(core::time::Duration::from_secs(1_800_000_000 + prism_rt::sys::uptime_ms() / 1000)))
    }
}

/// A server configuration for a certificate chain (leaf first) and its key. rustls refuses
/// a key that does not match the leaf.
pub fn config(chain: Vec<Vec<u8>>, key: PrivateKeyDer<'static>) -> Result<Arc<ServerConfig>, String> {
    let provider = Arc::new(rustls_rustcrypto::provider());
    let mut cfg = ServerConfig::builder_with_details(provider, Arc::new(Clock))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|e| alloc::format!("tls versions: {e}"))?
        .with_no_client_auth()
        .with_single_cert(chain.into_iter().map(CertificateDer::from).collect(), key)
        .map_err(|e| alloc::format!("certificate: {e}"))?;
    cfg.send_tls13_tickets = 0;
    Ok(Arc::new(cfg))
}

/// Application data is encrypted in records of this size.
const RECORD: usize = 16 * 1024;

pub struct Tls {
    conn: UnbufferedServerConnection,
    sni: Arc<spin::Mutex<Option<String>>>,
    /// Encrypted bytes from the socket, not yet consumed.
    incoming: Vec<u8>,
    pub peer_closed: bool,
    want_close: bool,
    pub closed: bool,
}

impl Tls {
    pub fn new(cfg: &Arc<ServerConfig>) -> Result<Tls, String> {
        let sni = Arc::new(spin::Mutex::new(None));
        let mut config = (**cfg).clone();
        config.cert_resolver = Arc::new(CaptureName { inner: config.cert_resolver.clone(), name: sni.clone() });
        Ok(Tls { conn: UnbufferedServerConnection::new(Arc::new(config)).map_err(|e| alloc::format!("tls: {e}"))?, sni, incoming: Vec::new(), peer_closed: false, want_close: false, closed: false })
    }

    pub fn server_name(&self) -> Option<String> { self.sni.lock().clone() }

    /// Bytes that arrived from the socket.
    pub fn feed(&mut self, data: &[u8]) {
        self.incoming.extend_from_slice(data);
    }

    /// Ask for a clean close: a close_notify goes out on the next `pump`.
    pub fn close(&mut self) {
        self.want_close = true;
    }

    /// Run the connection: decrypted application data is appended to `plain_in`, everything
    /// in `plain_out` is encrypted (once the handshake allows) and drained, and TLS bytes
    /// for the socket are appended to `wire_out`.
    pub fn pump(&mut self, plain_in: &mut Vec<u8>, plain_out: &mut Vec<u8>, wire_out: &mut Vec<u8>) -> Result<(), String> {
        loop {
            if self.closed {
                return Ok(());
            }
            let UnbufferedStatus { discard, state } = self.conn.process_tls_records(&mut self.incoming);
            let state = state.map_err(|e| alloc::format!("tls: {e}"))?;
            let mut stop = false;
            match state {
                ConnectionState::ReadTraffic(mut r) => {
                    while let Some(rec) = r.next_record() {
                        let rec = rec.map_err(|e| alloc::format!("tls record: {e}"))?;
                        plain_in.extend_from_slice(rec.payload);
                    }
                }
                ConnectionState::ReadEarlyData(mut r) => {
                    while let Some(rec) = r.next_record() {
                        let _ = rec.map_err(|e| alloc::format!("tls early data: {e}"))?;
                    }
                }
                ConnectionState::EncodeTlsData(mut e) => {
                    let mut buf = alloc::vec![0u8; 4096];
                    loop {
                        match e.encode(&mut buf) {
                            Ok(n) => {
                                wire_out.extend_from_slice(&buf[..n]);
                                break;
                            }
                            Err(EncodeError::InsufficientSize(s)) => buf.resize(s.required_size, 0),
                            Err(e) => return Err(alloc::format!("tls encode: {e}")),
                        }
                    }
                }
                // We queue what was encoded and the socket loop sends it.
                ConnectionState::TransmitTlsData(t) => t.done(),
                ConnectionState::BlockedHandshake => stop = true,
                ConnectionState::WriteTraffic(mut w) => {
                    let mut buf = alloc::vec![0u8; RECORD + 512];
                    for chunk in plain_out.chunks(RECORD) {
                        loop {
                            match w.encrypt(chunk, &mut buf) {
                                Ok(n) => {
                                    wire_out.extend_from_slice(&buf[..n]);
                                    break;
                                }
                                Err(EncryptError::InsufficientSize(s)) => buf.resize(s.required_size, 0),
                                Err(e) => return Err(alloc::format!("tls encrypt: {e}")),
                            }
                        }
                    }
                    plain_out.clear();
                    if self.want_close {
                        match w.queue_close_notify(&mut buf) {
                            Ok(n) => wire_out.extend_from_slice(&buf[..n]),
                            Err(EncryptError::InsufficientSize(s)) => {
                                buf.resize(s.required_size, 0);
                                if let Ok(n) = w.queue_close_notify(&mut buf) {
                                    wire_out.extend_from_slice(&buf[..n]);
                                }
                            }
                            Err(_) => {}
                        }
                        self.closed = true;
                    }
                    stop = true;
                }
                ConnectionState::PeerClosed => {
                    self.peer_closed = true;
                    stop = true;
                }
                ConnectionState::Closed => {
                    self.closed = true;
                    stop = true;
                }
                _ => stop = true,
            }
            self.incoming.drain(..discard);
            if stop {
                return Ok(());
            }
        }
    }
}

// rustls's unbuffered server does not expose SNI after the handshake. Capture the
// name in its certificate resolver, separately for each connection (never globally).
#[derive(Debug)]
struct CaptureName {
    inner: Arc<dyn rustls::server::ResolvesServerCert>,
    name: Arc<spin::Mutex<Option<String>>>,
}
impl rustls::server::ResolvesServerCert for CaptureName {
    fn resolve(&self, hello: rustls::server::ClientHello<'_>) -> Option<Arc<rustls::sign::CertifiedKey>> {
        *self.name.lock() = hello.server_name().map(String::from);
        self.inner.resolve(hello)
    }
}
