//! An in-process QUIC + HTTP/3 server for the transport tests.
//!
//! The shipped client's HTTP/3 send path is otherwise exercised only against a
//! public QUIC peer, which CI cannot rely on (some runner pools drop outbound
//! UDP). This module builds the smallest server that speaks what the client
//! sends, on the same BoringSSL key schedule the client uses ([`crate::quic`]),
//! and answers one request with a fixed body. It only compiles under `cfg(test)`.

use btls::asn1::Asn1Time;
use btls::hash::MessageDigest;
use btls::pkey::{PKey, Private};
use btls::ssl::{AlpnError, Ssl, SslContext, SslContextBuilder, SslMethod, SslVerifyMode, SslVersion};
use btls::x509::{X509Builder, X509NameBuilder, X509};
use foreign_types::ForeignType;
use quinn_proto::crypto::{self, HeaderKey, PacketKey};
use quinn_proto::{ConnectionId, Side};

use std::sync::{Arc, Mutex};

/// The one-at-a-time lock the QUIC tests share (see [`serial`]).
static SERIAL: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

/// A [`quinn_proto::crypto::AeadKey`] backed by BoringSSL AES-256-GCM.
///
/// quinn's own token key needs a HKDF-backed AEAD. The vendored quinn is built
/// without a rustls/ring backend, so the server harness derives a key itself.
struct AesGcmKey {
    ctx: btls::aead::AeadCtx,
}

impl quinn_proto::crypto::AeadKey for AesGcmKey {
    fn seal(&self, data: &mut Vec<u8>, additional_data: &[u8]) -> Result<(), quinn_proto::crypto::CryptoError> {
        let mut tag = vec![0u8; 16];
        let nonce = [0u8; 12];
        self.ctx.seal_in_place(&nonce, data.as_mut_slice(), &mut tag, additional_data).map_err(|_| quinn_proto::crypto::CryptoError)?;
        data.extend_from_slice(&tag);
        Ok(())
    }

    fn open<'a>(&self, data: &'a mut [u8], additional_data: &[u8]) -> Result<&'a mut [u8], quinn_proto::crypto::CryptoError> {
        let (body, tag) = data.split_at_mut(data.len() - 16);
        let nonce = [0u8; 12];
        self.ctx.open_in_place(&nonce, body, tag, additional_data).map_err(|_| quinn_proto::crypto::CryptoError)?;
        Ok(body)
    }
}

/// A [`quinn_proto::crypto::HandshakeTokenKey`] derived from a fixed seed.
struct TokenKey {
    key: [u8; 32],
}

impl quinn_proto::crypto::HandshakeTokenKey for TokenKey {
    fn aead_from_hkdf(&self, random_bytes: &[u8]) -> Box<dyn quinn_proto::crypto::AeadKey> {
        let mut context = btls::aead::AeadCtx::new_default_tag(&btls::aead::Algorithm::aes_256_gcm(), &self.key).expect("token aead");
        let _ = random_bytes;
        let _ = &mut context;
        Box::new(AesGcmKey { ctx: context })
    }
}

/// An [`quinn_proto::crypto::HmacKey`] for the endpoint's stateless reset key.
struct ResetKey {
    key: [u8; 32],
}

impl quinn_proto::crypto::HmacKey for ResetKey {
    fn sign(&self, data: &[u8], signature_out: &mut [u8]) {
        let signature = btls::hash::hmac_sha256(&self.key, data).expect("hmac");
        signature_out[..signature.len()].copy_from_slice(&signature);
    }

    fn signature_len(&self) -> usize {
        32
    }

    fn verify(&self, data: &[u8], signature: &[u8]) -> Result<(), quinn_proto::crypto::CryptoError> {
        let mut computed = [0u8; 32];
        self.sign(data, &mut computed);
        if computed == signature {
            Ok(())
        } else {
            Err(quinn_proto::crypto::CryptoError)
        }
    }
}

use super::crypto::{initial_secrets, keys_from_secrets, update_secret, Suite};

/// Shared between the session and the BoringSSL callbacks.
struct Shared {
    /// `(local, remote)` traffic secrets per encryption level, indexed the way
    /// BoringSSL numbers its QUIC levels.
    secrets: [Option<(Vec<u8>, Vec<u8>)>; 4],
    suite: Option<Suite>,
    write: [Vec<u8>; 4],
    alert: Option<u8>,
    /// Set once the server's own SSL object reports that it decrypted an inner
    /// ClientHello, so a test can read the ECH result without reaching into the
    /// session.
    ech_accepted: Option<std::sync::mpsc::Sender<bool>>,
}

impl Shared {
    fn new() -> Self {
        Self {
            secrets: Default::default(),
            suite: None,
            write: Default::default(),
            alert: None,
            ech_accepted: None,
        }
    }
}

extern "C" fn set_read_secret(
    ssl: *mut btls_sys::SSL,
    level: btls_sys::ssl_encryption_level_t,
    cipher: *const btls_sys::SSL_CIPHER,
    secret: *const u8,
    secret_len: usize,
) -> std::os::raw::c_int {
    with_shared(ssl, |shared| {
        shared.suite = Some(Suite::from_cipher(cipher));
        let local = shared.secrets[level.0 as usize].as_ref().map(|(local, _)| local.clone()).unwrap_or_default();
        shared.secrets[level.0 as usize] = Some((local, unsafe { std::slice::from_raw_parts(secret, secret_len) }.to_vec()));
    })
}

extern "C" fn set_write_secret(
    ssl: *mut btls_sys::SSL,
    level: btls_sys::ssl_encryption_level_t,
    cipher: *const btls_sys::SSL_CIPHER,
    secret: *const u8,
    secret_len: usize,
) -> std::os::raw::c_int {
    with_shared(ssl, |shared| {
        shared.suite = Some(Suite::from_cipher(cipher));
        let remote = shared.secrets[level.0 as usize].as_ref().map(|(_, remote)| remote.clone()).unwrap_or_default();
        shared.secrets[level.0 as usize] = Some((unsafe { std::slice::from_raw_parts(secret, secret_len) }.to_vec(), remote));
    })
}

extern "C" fn add_handshake_data(
    ssl: *mut btls_sys::SSL,
    level: btls_sys::ssl_encryption_level_t,
    data: *const u8,
    len: usize,
) -> std::os::raw::c_int {
    with_shared(ssl, |shared| {
        shared.write[level.0 as usize].extend_from_slice(unsafe { std::slice::from_raw_parts(data, len) });
    })
}

extern "C" fn flush_flight(_ssl: *mut btls_sys::SSL) -> std::os::raw::c_int {
    1
}

extern "C" fn send_alert(ssl: *mut btls_sys::SSL, _level: btls_sys::ssl_encryption_level_t, alert: u8) -> std::os::raw::c_int {
    with_shared(ssl, |shared| shared.alert = Some(alert))
}

unsafe extern "C" fn free_shared(
    _parent: *mut std::os::raw::c_void,
    ptr: *mut std::os::raw::c_void,
    _ad: *mut btls_sys::CRYPTO_EX_DATA,
    _idx: std::os::raw::c_int,
    _argl: std::os::raw::c_long,
    _argp: *mut std::os::raw::c_void,
) {
    if ptr.is_null() {
        return;
    }
    unsafe { drop(Box::<Arc<std::sync::Mutex<Shared>>>::from_raw(ptr.cast())) };
}

const QUIC_METHOD: btls_sys::SSL_QUIC_METHOD = btls_sys::SSL_QUIC_METHOD {
    set_read_secret: Some(set_read_secret),
    set_write_secret: Some(set_write_secret),
    add_handshake_data: Some(add_handshake_data),
    flush_flight: Some(flush_flight),
    send_alert: Some(send_alert),
};

fn ex_index() -> std::os::raw::c_int {
    static INDEX: std::sync::OnceLock<std::os::raw::c_int> = std::sync::OnceLock::new();
    *INDEX.get_or_init(|| unsafe { btls_sys::SSL_get_ex_new_index(0, std::ptr::null_mut(), std::ptr::null_mut(), None, Some(free_shared)) })
}

fn with_shared(ssl: *mut btls_sys::SSL, body: impl FnOnce(&mut Shared)) -> std::os::raw::c_int {
    let ptr = unsafe { btls_sys::SSL_get_ex_data(ssl, ex_index()) as *const Arc<std::sync::Mutex<Shared>> };
    if ptr.is_null() {
        return 0;
    }
    body(&mut unsafe { &**ptr }.lock().unwrap());
    1
}

/// The server's crypto configuration. Mirrors [`super::crypto::BoringClientConfig`]
/// with the sides swapped.
pub struct BoringServerConfig {
    context: Arc<SslContext>,
    transport_params: Vec<u8>,
    /// When set, each finished handshake sends the server's ECH result here.
    ech_accepted: Option<std::sync::mpsc::Sender<bool>>,
}

impl BoringServerConfig {
    /// Build a server context from a self-signed certificate for `localhost`.
    ///
    /// The certificate is returned so a client test can trust its own leaf
    /// without a CA.
    pub fn new() -> Result<(Self, X509), String> {
        // The shared leaf, so a test that trusts `certificate_pair()`'s
        // certificate also trusts the one this server presents.
        let (cert, key) = certificate_pair();
        let mut builder = SslContextBuilder::new(SslMethod::tls()).map_err(|e| e.to_string())?;
        builder.set_verify(SslVerifyMode::NONE);
        builder.set_min_proto_version(Some(SslVersion::TLS1_3)).map_err(|e| e.to_string())?;
        builder.set_max_proto_version(Some(SslVersion::TLS1_3)).map_err(|e| e.to_string())?;
        builder.set_certificate(&cert).map_err(|e| e.to_string())?;
        builder.set_private_key(&key).map_err(|e| e.to_string())?;
        // The callback must return a slice of the offered buffer: BoringSSL
        // hands that pointer straight back as the selected protocol.
        builder.set_alpn_select_callback(|_ssl: &mut btls::ssl::SslRef, offered: &[u8]| {
            let mut index = 0;
            while index + 1 < offered.len() {
                let len = offered[index] as usize;
                let start = index + 1;
                let end = start + len;
                if end <= offered.len() && &offered[start..end] == b"h3" {
                    return Ok(&offered[start..end]);
                }
                index = end;
            }
            Err(AlpnError::NOACK)
        });
        // A BoringSSL context without the QUIC method is not a QUIC context:
        // `SSL_quic_read_level` asserts on it.
        let rc = unsafe { btls_sys::SSL_CTX_set_quic_method(builder.as_ptr(), &QUIC_METHOD) };
        assert_eq!(rc, 1, "quic method accepted");
        // A minimal parameter block. The client only reads what it cares about,
        // so a server that advertises a source connection id is enough.
        let context = builder.build();
        Ok((
            Self {
                context: Arc::new(context),
                transport_params: Vec::new(),
                ech_accepted: None,
            },
            cert,
        ))
    }
}

/// The loopback leaf and key a test server presents.
///
/// Generated once and shared: a test that reads a `serve_*` helper's PEM and
/// trusts it on a second client must trust the same leaf the server presented,
/// and a fresh pair per call would be a different one.
pub fn certificate_pair() -> (X509, PKey<Private>) {
    static PAIR: std::sync::OnceLock<(X509, PKey<Private>)> = std::sync::OnceLock::new();
    let (cert, key) = PAIR.get_or_init(|| certificate().expect("test certificate"));
    (cert.clone(), key.clone())
}

/// A trust store that holds the PEM a TLS test server presents, so a client
/// pointed at `localhost` completes the handshake the way a real deployment
/// would against a public root. The server and the client must share one
/// certificate, so every `serve_*` helper returns its PEM.
pub fn test_cert_store(pem: &str) -> wreq::tls::trust::CertStore {
    wreq::tls::trust::CertStore::builder().add_pem_cert(pem).build().expect("test cert store")
}

/// The PEM text of `cert`, for a store that trusts exactly that leaf.
pub fn pem_of(cert: &X509) -> String {
    String::from_utf8(cert.to_pem().expect("test certificate pem")).expect("pem is utf-8")
}

/// A reader/writer over one server-side socket, with the line helpers the
/// text protocols (FTP, SMTP, IMAP, POP3, LDAP, MQTT, RTSP) all speak.
pub struct ServerIo<S> {
    stream: S,
}

impl<S> ServerIo<S> {
    pub fn new(stream: S) -> Self {
        Self { stream }
    }
}

impl<S: std::io::Read> ServerIo<S> {
    /// Fill `buffer` from the stream, tolerating a short read.
    pub fn read_exact_vec(&mut self, buffer: &mut [u8]) -> Option<()> {
        let mut filled = 0;
        while filled < buffer.len() {
            match self.stream.read(&mut buffer[filled..]) {
                Ok(0) | Err(_) => return None,
                Ok(n) => filled += n,
            }
        }
        Some(())
    }

    /// Read exactly `length` bytes; an error short-circuits a failed read.
    pub fn read_exact_bytes(&mut self, length: usize) -> Option<Vec<u8>> {
        let mut bytes = vec![0u8; length];
        self.stream.read_exact(&mut bytes).ok()?;
        Some(bytes)
    }

    /// One BER (ASN.1 definite-length) message, header included. LDAP is the
    /// protocol that speaks it; the helper lives here so its tests share the
    /// server scaffolding.
    pub fn read_ber(&mut self) -> Option<Vec<u8>> {
        let header = self.read_exact_bytes(2)?;
        let length = if header[1] & 0x80 == 0 {
            header[1] as usize
        } else {
            let count = (header[1] & 0x7f) as usize;
            self.read_exact_bytes(count)?.iter().fold(0usize, |acc, byte| acc << 8 | *byte as usize)
        };
        let mut full = header;
        full.extend(self.read_exact_bytes(length)?);
        Some(full)
    }

    /// The next line without its terminator, or `None` at end of stream.
    pub fn read_line(&mut self) -> Option<String> {
        let mut line = Vec::new();
        let mut byte = [0u8; 1];
        loop {
            match self.stream.read(&mut byte) {
                Ok(0) | Err(_) => return None,
                Ok(_) => {
                    if byte[0] == b'\n' {
                        break;
                    }
                    if byte[0] != b'\r' {
                        line.push(byte[0]);
                    }
                }
            }
        }
        Some(String::from_utf8_lossy(&line).to_string())
    }
}

impl<S: std::io::Write> ServerIo<S> {
    pub fn write_all(&mut self, bytes: &[u8]) {
        let _ = self.stream.write_all(bytes);
        let _ = self.stream.flush();
    }
}

/// Run a TLS 1.3 server on `127.0.0.1:0` that completes a handshake for
/// `localhost`, then runs `handler` over the encrypted stream in a background
/// thread. Returns the port and the join handle.
///
/// The protocols below TLS (SMTP, IMAP, POP3, LDAP, MQTT, RTSP, FTP) all use
/// the same handshake shape, so one server helper drives every implicit-TLS
/// test.
pub fn serve_tls(
    handler: impl FnOnce(&mut ServerIo<btls::ssl::SslStream<std::net::TcpStream>>) + Send + 'static,
) -> (u16, String, std::thread::JoinHandle<()>) {
    let (cert, key) = certificate_pair();
    let mut acceptor = btls::ssl::SslAcceptor::mozilla_intermediate_v5(btls::ssl::SslMethod::tls()).expect("acceptor");
    acceptor.set_certificate(&cert).expect("certificate");
    acceptor.set_private_key(&key).expect("key");
    acceptor.check_private_key().expect("key pair");
    let acceptor = std::sync::Arc::new(acceptor.build());
    let pem = pem_of(&cert);
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
    let port = listener.local_addr().unwrap().port();
    let handle = std::thread::spawn(move || {
        let Ok((socket, _)) = listener.accept() else { return };
        let Ok(ssl) = Ssl::new(acceptor.context()) else { return };
        let Ok(stream) = ssl.accept(socket) else { return };
        handler(&mut ServerIo::new(stream));
    });
    (port, pem, handle)
}

/// Like [`serve_tls`], but for an explicit-TLS protocol: it speaks the given
/// plain-text preface first, then answers with `upgrade_reply`, completes the
/// TLS handshake on the same socket, and runs `handler` over the encrypted
/// stream. This is STARTTLS/AUTH TLS/StartTLS in one shape.
pub fn serve_starttls(
    preface: &'static [u8],
    read_preface: impl FnOnce(&mut ServerIo<std::net::TcpStream>) + Send + 'static,
    upgrade_reply: &'static [u8],
    handler: impl FnOnce(&mut ServerIo<btls::ssl::SslStream<std::net::TcpStream>>) + Send + 'static,
) -> (u16, String, std::thread::JoinHandle<()>) {
    let (cert, key) = certificate_pair();
    let mut acceptor = btls::ssl::SslAcceptor::mozilla_intermediate_v5(btls::ssl::SslMethod::tls()).expect("acceptor");
    acceptor.set_certificate(&cert).expect("certificate");
    acceptor.set_private_key(&key).expect("key");
    acceptor.check_private_key().expect("key pair");
    let acceptor = std::sync::Arc::new(acceptor.build());
    let pem = pem_of(&cert);
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
    let port = listener.local_addr().unwrap().port();
    let handle = std::thread::spawn(move || {
        let Ok((socket, _)) = listener.accept() else { return };
        {
            let mut plain = ServerIo::new(socket.try_clone().expect("clone"));
            plain.write_all(preface);
            read_preface(&mut plain);
            plain.write_all(upgrade_reply);
        }
        let Ok(ssl) = Ssl::new(acceptor.context()) else { return };
        let Ok(stream) = ssl.accept(socket) else { return };
        handler(&mut ServerIo::new(stream));
    });
    (port, pem, handle)
}

fn certificate() -> Result<(X509, PKey<Private>), String> {
    let group = btls::ec::EcGroup::from_curve_name(btls::nid::Nid::X9_62_PRIME256V1).map_err(|e| e.to_string())?;
    let ec = btls::ec::EcKey::generate(&group).map_err(|e| e.to_string())?;
    let key = PKey::from_ec_key(ec).map_err(|e| e.to_string())?;
    let mut name = X509NameBuilder::new().map_err(|e| e.to_string())?;
    name.append_entry_by_text("CN", "localhost").map_err(|e| e.to_string())?;
    let name = name.build();
    let mut cert = X509Builder::new().map_err(|e| e.to_string())?;
    cert.set_version(2).map_err(|e| e.to_string())?;
    cert.set_subject_name(&name).map_err(|e| e.to_string())?;
    cert.set_issuer_name(&name).map_err(|e| e.to_string())?;
    cert.set_not_before(Asn1Time::days_from_now(0).map_err(|e| e.to_string())?.as_ref()).map_err(|e| e.to_string())?;
    cert.set_not_after(Asn1Time::days_from_now(30).map_err(|e| e.to_string())?.as_ref()).map_err(|e| e.to_string())?;
    cert.set_pubkey(&key).map_err(|e| e.to_string())?;
    let mut san = btls::x509::extension::SubjectAlternativeName::new();
    san.dns("localhost");
    let context = cert.x509v3_context(None, None);
    let san = san.build(&context).map_err(|e| e.to_string())?;
    cert.append_extension(&san).map_err(|e| e.to_string())?;
    // A self-signed leaf that is also trusted as a root has to carry the CA
    // basic constraint: BoringSSL refuses a self-signed trust anchor that
    // does not, and a TLS client pointed at this store would then fail
    // `CERTIFICATE_VERIFY_FAILED` instead of completing the handshake.
    let constraints = btls::x509::extension::BasicConstraints::new().critical().ca().build().map_err(|e| e.to_string())?;
    cert.append_extension(&constraints).map_err(|e| e.to_string())?;
    let usage = btls::x509::extension::KeyUsage::new().critical().digital_signature().key_cert_sign().build().map_err(|e| e.to_string())?;
    cert.append_extension(&usage).map_err(|e| e.to_string())?;
    cert.sign(&key, MessageDigest::sha256()).map_err(|e| e.to_string())?;
    Ok((cert.build(), key))
}

struct ServerSession {
    ssl: Ssl,
    shared: Arc<std::sync::Mutex<Shared>>,
    /// The packet space quinn is currently writing, advanced only when keys
    /// for the next space are returned.
    space: usize,
    handshaking: bool,
    /// `(suite, local, remote)` for the first key update.
    next_secrets: Option<(Suite, Vec<u8>, Vec<u8>)>,
}

impl crypto::ServerConfig for BoringServerConfig {
    fn initial_keys(&self, version: u32, dst_cid: &ConnectionId) -> Result<crypto::Keys, crypto::UnsupportedVersion> {
        if version != 0x0000_0001 {
            return Err(crypto::UnsupportedVersion);
        }
        // `Side::Server` returns `(server in, client in)`: local is what the
        // server encrypts with, remote is what it decrypts with.
        let (local, remote) = initial_secrets(dst_cid, Side::Server);
        Ok(keys_from_secrets(Suite::Aes128Gcm, &local, &remote))
    }

    fn retry_tag(&self, _version: u32, _orig_dst_cid: &ConnectionId, _packet: &[u8]) -> [u8; 16] {
        [0u8; 16]
    }

    fn start_session(
        self: Arc<Self>,
        version: u32,
        params: &quinn_proto::transport_parameters::TransportParameters,
    ) -> Box<dyn crypto::Session> {
        assert_eq!(version, 0x0000_0001);
        let ssl = Ssl::new(&self.context).expect("server context");
        unsafe { btls_sys::SSL_set_accept_state(ssl.as_ptr()) };
        let mut params_bytes = if self.transport_params.is_empty() {
            Vec::new()
        } else {
            self.transport_params.clone()
        };
        if params_bytes.is_empty() {
            params.write(&mut params_bytes);
        }
        unsafe {
            btls_sys::SSL_set_quic_transport_params(ssl.as_ptr(), params_bytes.as_ptr(), params_bytes.len());
        }
        let shared = Arc::new(std::sync::Mutex::new(Shared::new()));
        // Hand the server's own ECH verdict channel to the session, so a test
        // can read what BoringSSL decided.
        shared.lock().unwrap().ech_accepted = self.ech_accepted.clone();
        let raw = Box::into_raw(Box::new(Arc::clone(&shared)));
        unsafe { btls_sys::SSL_set_ex_data(ssl.as_ptr(), ex_index(), raw.cast()) };
        Box::new(ServerSession {
            ssl,
            shared,
            space: 0,
            handshaking: true,
            next_secrets: None,
        })
    }
}

impl ServerSession {
    fn drive(&mut self) {
        if self.handshaking {
            let _rc = unsafe { btls_sys::SSL_do_handshake(self.ssl.as_ptr()) };
            unsafe { btls_sys::SSL_do_handshake(self.ssl.as_ptr()) };
            self.handshaking = unsafe { btls_sys::SSL_is_init_finished(self.ssl.as_ptr()) } == 0;
        }
        // Record the ECH result once the handshake is finished, so a test can
        // tell whether the inner ClientHello was decrypted.
        if !self.handshaking {
            let accepted = self.ssl.ech_accepted();
            if let Some(tx) = self.shared.lock().unwrap().ech_accepted.take() {
                let _ = tx.send(accepted);
            }
        }
        let alert = self.shared.lock().unwrap().alert.take();
        assert!(alert.is_none(), "server TLS alert {alert:?}");
    }

    fn pending(&mut self) -> Vec<u8> {
        std::mem::take(&mut self.shared.lock().unwrap().write[self.space])
    }

    /// Keys for `space`, when BoringSSL has both secrets and a suite.
    fn keys(&self, space: usize) -> Option<crypto::Keys> {
        let shared = self.shared.lock().unwrap();
        let (local, remote) = shared.secrets[space].clone()?;
        let suite = shared.suite?;
        Some(keys_from_secrets(suite, &local, &remote))
    }

    fn has_secrets(&self, space: usize) -> bool {
        let shared = self.shared.lock().unwrap();
        shared.secrets[space].as_ref().is_some_and(|(local, remote)| !local.is_empty() && !remote.is_empty())
    }
}

impl crypto::Session for ServerSession {
    fn initial_keys(&self, dst_cid: &ConnectionId, side: Side) -> crypto::Keys {
        let (local, remote) = initial_secrets(dst_cid, side);
        keys_from_secrets(Suite::Aes128Gcm, &local, &remote)
    }

    fn handshake_data(&self) -> Option<Box<dyn std::any::Any>> {
        let mut data = std::ptr::null();
        let mut len = 0;
        unsafe { btls_sys::SSL_get0_alpn_selected(self.ssl.as_ptr(), &mut data, &mut len) };
        if data.is_null() {
            return None;
        }
        Some(Box::new(unsafe { std::slice::from_raw_parts(data, len as usize) }.to_vec()))
    }

    fn peer_identity(&self) -> Option<Box<dyn std::any::Any>> {
        None
    }

    fn early_crypto(&self) -> Option<(Box<dyn HeaderKey>, Box<dyn PacketKey>)> {
        None
    }

    fn early_data_accepted(&self) -> Option<bool> {
        None
    }

    fn is_handshaking(&self) -> bool {
        self.handshaking
    }

    fn read_handshake(&mut self, buf: &[u8]) -> Result<bool, quinn_proto::TransportError> {
        let level = unsafe { btls_sys::SSL_quic_read_level(self.ssl.as_ptr()).0 };
        unsafe {
            btls_sys::SSL_provide_quic_data(self.ssl.as_ptr(), btls_sys::ssl_encryption_level_t(level), buf.as_ptr(), buf.len());
        }
        let was = self.handshaking;
        self.drive();

        // The handshake never finishes below the application level: after
        // reading the client's Initial flight, BoringSSL is waiting for the
        // rest of the handshake at a higher level. The client sends it in the
        // next packet, which quinn delivers here.
        Ok(was && !self.handshaking)
    }

    fn transport_parameters(&self) -> Result<Option<quinn_proto::transport_parameters::TransportParameters>, quinn_proto::TransportError> {
        let mut data = std::ptr::null();
        let mut len = 0;
        unsafe {
            btls_sys::SSL_get_peer_quic_transport_params(self.ssl.as_ptr(), &mut data, &mut len);
        }
        if data.is_null() || len == 0 {
            return Ok(None);
        }
        Ok(quinn_proto::transport_parameters::TransportParameters::read(
            Side::Server,
            &mut std::io::Cursor::new(unsafe { std::slice::from_raw_parts(data, len) }),
        )
        .ok())
    }

    fn write_handshake(&mut self, buf: &mut Vec<u8>) -> Option<crypto::Keys> {
        if self.handshaking {
            self.drive();
        }
        // Flush the handshake bytes for the space quinn is writing right now.
        // A later space's bytes stay queued until its keys are returned, since
        // quinn would put them in a packet protected with the wrong keys.
        let pending = self.pending();
        if !pending.is_empty() {
            buf.extend_from_slice(&pending);
        }

        // The first round sends the Initial-space bytes and hands quinn a key
        // upgrade only once the Handshake space is populated. `write_crypto`
        // loops, so this function is called again for the next space.
        // quinn treats a returned key set as "keys for the next packet space".
        // So while writing at space N, return the keys for space N+1 and only
        // then move on, exactly as quinn's rustls client does.
        let next = match self.space {
            0 => 2usize,
            2 => 3,
            _ => return None,
        };
        if !self.has_secrets(next) {
            return None;
        }
        self.space = next;
        if next == 3 {
            let shared = self.shared.lock().unwrap();
            if let Some((local, remote)) = shared.secrets[3].clone() {
                if let Some(suite) = shared.suite {
                    self.next_secrets = Some((suite, update_secret(suite, &local), update_secret(suite, &remote)));
                }
            }
        }
        self.keys(next)
    }

    fn next_1rtt_keys(&mut self) -> Option<crypto::KeyPair<Box<dyn PacketKey>>> {
        let (suite, local, remote) = self.next_secrets.as_mut()?;
        let keys = crypto::KeyPair {
            local: Box::new(super::crypto::QuicPacketKey::new(*suite, local)) as Box<dyn PacketKey>,
            remote: Box::new(super::crypto::QuicPacketKey::new(*suite, remote)) as Box<dyn PacketKey>,
        };
        *local = update_secret(*suite, local);
        *remote = update_secret(*suite, remote);
        Some(keys)
    }

    fn is_valid_retry(&self, _orig_dst_cid: &ConnectionId, _header: &[u8], _payload: &[u8]) -> bool {
        false
    }

    fn export_keying_material(&self, output: &mut [u8], label: &[u8], context: &[u8]) -> Result<(), crypto::ExportKeyingMaterialError> {
        let rc = unsafe {
            btls_sys::SSL_export_keying_material(
                self.ssl.as_ptr(),
                output.as_mut_ptr(),
                output.len(),
                label.as_ptr().cast(),
                label.len(),
                context.as_ptr(),
                context.len(),
                1,
            )
        };
        if rc == 1 {
            Ok(())
        } else {
            Err(crypto::ExportKeyingMaterialError)
        }
    }
}

/// Build the crypto half of a server config plus its self-signed certificate.
pub fn server_config() -> Result<(Arc<dyn crypto::ServerConfig>, Vec<u8>), String> {
    let (config, cert) = BoringServerConfig::new()?;
    let der = cert.to_der().map_err(|error| error.to_string())?;
    Ok((Arc::new(config), der))
}

/// Bind a server endpoint on `127.0.0.1:0` whose leaf the client trusts.
fn bound_server() -> Result<(std::net::SocketAddr, quinn::Endpoint), String> {
    let (crypto, der) = server_config()?;
    // The client handshake trusts this leaf as a root, so no CA is needed.
    super::crypto::TEST_ROOTS.lock().unwrap().push(der.clone());
    let mut server = quinn::ServerConfig::new(crypto, std::sync::Arc::new(TokenKey { key: [7u8; 32] }));
    // Keep the connection cheap: a small idle timeout is enough for one request.
    let mut transport = quinn::TransportConfig::default();
    transport.max_idle_timeout(Some(std::time::Duration::from_secs(5).try_into().unwrap()));
    server.transport_config(std::sync::Arc::new(transport));

    let socket = std::net::UdpSocket::bind("127.0.0.1:0").map_err(|error| error.to_string())?;
    let address = socket.local_addr().map_err(|error| error.to_string())?;
    let endpoint = quinn::Endpoint::new(
        quinn::EndpointConfig::new(std::sync::Arc::new(ResetKey { key: [9u8; 32] })),
        Some(server),
        socket,
        std::sync::Arc::new(quinn::TokioRuntime),
    )
    .map_err(|error| error.to_string())?;
    Ok((address, endpoint))
}

/// The QUIC peer address recorded by [`serve_stalled_body`], for tests that
/// check the client's `local_address` reached the UDP socket.
pub type StalledPeer = std::sync::Arc<std::sync::Mutex<Option<std::net::SocketAddr>>>;

/// Like [`serve_once`], but the response's DATA frame is withheld for
/// `gap` after the HEADERS frame, so a client's `read_timeout` has a stalled
/// read to trip on. The leaf is a process-wide test root. The third element
/// is filled with the peer address once the handshake completes.
pub async fn serve_stalled_body(
    body: &'static str,
    gap: std::time::Duration,
) -> Result<(std::net::SocketAddr, Running, StalledPeer), String> {
    async fn answer(connection: &quinn::Connection, body: &'static str, gap: std::time::Duration) -> Result<(), String> {
        exchange_prefaces(connection).await?;
        let (mut send, mut recv) = connection.accept_bi().await.map_err(|e| format!("{e:?}"))?;
        let mut request = bytes::BytesMut::new();
        let mut chunk = [0u8; 4096];
        while let Some(n) = recv.read(&mut chunk).await.map_err(|e| format!("{e:?}"))? {
            request.extend_from_slice(&chunk[..n]);
            while let Some(frame) = crate::quic::h3::decode_frame(&mut request) {
                if let crate::quic::h3::Frame::Headers(_) = frame {
                    let headers = [(":status", "200"), ("content-type", "text/plain")];
                    let _ = send.write_all(&crate::quic::h3::headers_frame(&headers)).await;
                    // The body arrives late: a client with a read bound gives
                    // up here, one without it waits for the DATA frame.
                    tokio::time::sleep(gap).await;
                    let _ = send.write_all(&crate::quic::h3::data_frame(body.as_bytes())).await;
                    let _ = send.finish();
                    tokio::time::sleep(std::time::Duration::from_millis(120)).await;
                    return Ok(());
                }
            }
        }
        Ok(())
    }
    let (address, endpoint) = bound_server()?;
    let peer = std::sync::Arc::new(std::sync::Mutex::new(None));
    let endpoint_clone = endpoint.clone();
    let recorded_peer = std::sync::Arc::clone(&peer);
    let task = tokio::spawn(async move {
        let Some(incoming) = endpoint_clone.accept().await else { return };
        let Ok(connection) = incoming.await else { return };
        // The QUIC peer's address is the source address the client's UDP
        // socket bound to, so a test can see `local_address` on HTTP/3.
        *recorded_peer.lock().unwrap() = Some(connection.remote_address());
        let _ = answer(&connection, body, gap).await;
        let _ = connection.closed().await;
    });
    Ok((
        address,
        Running {
            endpoint,
            task,
            ech_accepted: None,
        },
        peer,
    ))
}

/// Run a server endpoint on `127.0.0.1:0` and return its address.
///
/// The endpoint accepts one connection and answers one HTTP/3 request with
/// `body`. It lives for the duration of the returned future.
pub async fn serve_once(body: &'static str) -> Result<(std::net::SocketAddr, Running), String> {
    let (address, endpoint) = bound_server()?;
    let endpoint_clone = endpoint.clone();
    let task = tokio::spawn(async move {
        let incoming = match endpoint_clone.accept().await {
            Some(incoming) => incoming,
            None => return,
        };
        let connection = match incoming.await {
            Ok(connection) => connection,
            Err(_) => return,
        };
        let _ = answer(&connection, body).await;
        // Keep the connection open until the client closes it.
        let _ = connection.closed().await;
    });
    Ok((
        address,
        Running {
            endpoint,
            task,
            ech_accepted: None,
        },
    ))
}

/// [`serve_once`] for a peer whose leaf is **not** in the process-wide
/// `TEST_ROOTS`. The only way to trust it is the client's own `ca_pem`, so a
/// test can tell that input apart from the shared test roots. Returns the
/// address, the endpoint and the leaf's PEM.
pub async fn serve_once_private(body: &'static str) -> Result<(std::net::SocketAddr, Running, String), String> {
    let (crypto, der) = server_config()?;
    // The PEM is the same leaf the TLS test server presents, so only a client
    // that is handed this PEM (through `ca_pem`) can trust the QUIC peer.
    let leaf = pem_of(&X509::from_der(&der).map_err(|error| error.to_string())?);
    let mut server = quinn::ServerConfig::new(crypto, std::sync::Arc::new(TokenKey { key: [7u8; 32] }));
    let mut transport = quinn::TransportConfig::default();
    transport.max_idle_timeout(Some(std::time::Duration::from_secs(5).try_into().unwrap()));
    server.transport_config(std::sync::Arc::new(transport));
    let socket = std::net::UdpSocket::bind("127.0.0.1:0").map_err(|error| error.to_string())?;
    let address = socket.local_addr().map_err(|error| error.to_string())?;
    let endpoint = quinn::Endpoint::new(
        quinn::EndpointConfig::new(std::sync::Arc::new(ResetKey { key: [9u8; 32] })),
        Some(server),
        socket,
        std::sync::Arc::new(quinn::TokioRuntime),
    )
    .map_err(|error| error.to_string())?;
    let endpoint_clone = endpoint.clone();
    let task = tokio::spawn(async move {
        let incoming = match endpoint_clone.accept().await {
            Some(incoming) => incoming,
            None => return,
        };
        let connection = match incoming.await {
            Ok(connection) => connection,
            Err(_) => return,
        };
        let _ = answer(&connection, body).await;
        let _ = connection.closed().await;
    });
    Ok((
        address,
        Running {
            endpoint,
            task,
            ech_accepted: None,
        },
        leaf,
    ))
}

/// Run a server endpoint that answers one HTTP/3 request with `body` and then
/// a second HEADERS frame as the response's trailers, so a client's trailer
/// mapping can be checked on a real exchange. The leaf is registered as a
/// process-wide test root, like every other `serve_*` helper. Returns the
/// address, the endpoint and the leaf's PEM.
pub async fn serve_with_trailers(
    body: &'static str,
    trailers: Vec<(String, String)>,
) -> Result<(std::net::SocketAddr, Running, String), String> {
    let (crypto, der) = server_config()?;
    super::crypto::TEST_ROOTS.lock().unwrap().push(der.clone());
    let leaf = pem_of(&X509::from_der(&der).map_err(|error| error.to_string())?);
    let trailers = std::sync::Arc::new(trailers);
    let mut server = quinn::ServerConfig::new(crypto, std::sync::Arc::new(TokenKey { key: [7u8; 32] }));
    let mut transport = quinn::TransportConfig::default();
    transport.max_idle_timeout(Some(std::time::Duration::from_secs(5).try_into().unwrap()));
    server.transport_config(std::sync::Arc::new(transport));
    let socket = std::net::UdpSocket::bind("127.0.0.1:0").map_err(|error| error.to_string())?;
    let address = socket.local_addr().map_err(|error| error.to_string())?;
    let endpoint = quinn::Endpoint::new(
        quinn::EndpointConfig::new(std::sync::Arc::new(ResetKey { key: [9u8; 32] })),
        Some(server),
        socket,
        std::sync::Arc::new(quinn::TokioRuntime),
    )
    .map_err(|error| error.to_string())?;
    let endpoint_clone = endpoint.clone();
    let task = tokio::spawn(async move {
        let Some(incoming) = endpoint_clone.accept().await else { return };
        let Ok(connection) = incoming.await else { return };
        let _ = answer_with_trailers(&connection, body, &trailers).await;
        let _ = connection.closed().await;
    });
    Ok((
        address,
        Running {
            endpoint,
            task,
            ech_accepted: None,
        },
        leaf,
    ))
}

/// Run a server endpoint that accepts real ECH: it installs BoringSSL's own
/// ECH test fixture (the key that decrypts `vendor/btls/test/echconfiglist`),
/// so a client that offers that list completes the handshake with the inner
/// ClientHello decrypted. Without the config a client would send the real SNI
/// `localhost` and the server would accept it, so a test proves the exchange
/// works and then reads `ech_accepted` off the server's own SSL.
pub async fn serve_once_with_ech(body: &'static str) -> Result<(std::net::SocketAddr, Running), String> {
    const ECH_CONFIG: &[u8] = include_bytes!("../../vendor/btls/test/echconfig");
    const ECH_KEY: &[u8] = include_bytes!("../../vendor/btls/test/echkey");

    let (cert, key) = certificate_pair();
    let hpke = btls::hpke::HpkeKey::dhkem_p256_sha256(ECH_KEY).map_err(|error| error.to_string())?;
    let mut keys = btls::ssl::ech::SslEchKeys::builder().map_err(|error| error.to_string())?;
    keys.add_key(true, ECH_CONFIG, hpke).map_err(|error| error.to_string())?;
    let keys = keys.build();

    let mut builder = SslContextBuilder::new(SslMethod::tls()).map_err(|error| error.to_string())?;
    builder.set_verify(SslVerifyMode::NONE);
    builder.set_min_proto_version(Some(SslVersion::TLS1_3)).map_err(|error| error.to_string())?;
    builder.set_max_proto_version(Some(SslVersion::TLS1_3)).map_err(|error| error.to_string())?;
    builder.set_certificate(&cert).map_err(|error| error.to_string())?;
    builder.set_private_key(&key).map_err(|error| error.to_string())?;
    builder.set_ech_keys(&keys).map_err(|error| error.to_string())?;
    builder.set_alpn_select_callback(|_ssl: &mut btls::ssl::SslRef, offered: &[u8]| {
        let mut index = 0;
        while index + 1 < offered.len() {
            let len = offered[index] as usize;
            let start = index + 1;
            let end = start + len;
            if end <= offered.len() && &offered[start..end] == b"h3" {
                return Ok(&offered[start..end]);
            }
            index = end;
        }
        Err(AlpnError::NOACK)
    });
    let rc = unsafe { btls_sys::SSL_CTX_set_quic_method(builder.as_ptr(), &QUIC_METHOD) };
    assert_eq!(rc, 1, "quic method accepted");

    let (tx, rx) = std::sync::mpsc::channel();
    let config = BoringServerConfig {
        context: Arc::new(builder.build()),
        transport_params: Vec::new(),
        ech_accepted: Some(tx),
    };
    let der = cert.to_der().map_err(|error| error.to_string())?;
    super::crypto::TEST_ROOTS.lock().unwrap().push(der.clone());
    let mut server = quinn::ServerConfig::new(Arc::new(config), Arc::new(TokenKey { key: [7u8; 32] }));
    let mut transport = quinn::TransportConfig::default();
    transport.max_idle_timeout(Some(std::time::Duration::from_secs(5).try_into().unwrap()));
    server.transport_config(Arc::new(transport));
    let socket = std::net::UdpSocket::bind("127.0.0.1:0").map_err(|error| error.to_string())?;
    let address = socket.local_addr().map_err(|error| error.to_string())?;
    let endpoint = quinn::Endpoint::new(
        quinn::EndpointConfig::new(Arc::new(ResetKey { key: [9u8; 32] })),
        Some(server),
        socket,
        Arc::new(quinn::TokioRuntime),
    )
    .map_err(|error| error.to_string())?;
    let endpoint_clone = endpoint.clone();
    let task = tokio::spawn(async move {
        let Some(incoming) = endpoint_clone.accept().await else { return };
        let Ok(connection) = incoming.await else { return };
        let _ = answer(&connection, body).await;
        let _ = connection.closed().await;
    });
    Ok((
        address,
        Running {
            endpoint,
            task,
            ech_accepted: Some(rx),
        },
    ))
}

async fn answer_with_trailers(connection: &quinn::Connection, body: &'static str, trailers: &[(String, String)]) -> Result<(), String> {
    exchange_prefaces(connection).await?;
    let (mut send, mut recv) = connection.accept_bi().await.map_err(|e| format!("{e:?}"))?;
    let mut request = bytes::BytesMut::new();
    let mut chunk = [0u8; 4096];
    while let Some(n) = recv.read(&mut chunk).await.map_err(|e| format!("{e:?}"))? {
        request.extend_from_slice(&chunk[..n]);
        while let Some(frame) = crate::quic::h3::decode_frame(&mut request) {
            if let crate::quic::h3::Frame::Headers(_) = frame {
                let head = crate::quic::h3::headers_frame(&[(":status", "200"), ("trailer-hint", "yes")]);
                let _ = send.write_all(&head).await;
                let data = crate::quic::h3::data_frame(body.as_bytes());
                let _ = send.write_all(&data).await;
                let trailer_list: Vec<(&str, &str)> = trailers.iter().map(|(name, value)| (name.as_str(), value.as_str())).collect();
                let tail = crate::quic::h3::headers_frame(&trailer_list);
                let _ = send.write_all(&tail).await;
                let _ = send.finish();
                tokio::time::sleep(std::time::Duration::from_millis(80)).await;
                return Ok(());
            }
        }
    }
    Ok(())
}

/// Run a server endpoint that answers one HTTP/3 request with a header block
/// **compressed against the dynamic table**: the `x-dyn` field is INSERTed on
/// the encoder stream and the reply's HEADERS references it. A client that
/// only decodes the static table (the pre-fix behaviour) rejects this block;
/// a client with a `QpackState` for its advertised capacity resolves it.
pub async fn serve_dynamic_qpack(body: &'static str) -> Result<(std::net::SocketAddr, Running, String), String> {
    let (crypto, der) = server_config()?;
    super::crypto::TEST_ROOTS.lock().unwrap().push(der.clone());
    let leaf = pem_of(&X509::from_der(&der).map_err(|error| error.to_string())?);
    let mut server = quinn::ServerConfig::new(crypto, std::sync::Arc::new(TokenKey { key: [7u8; 32] }));
    let mut transport = quinn::TransportConfig::default();
    transport.max_idle_timeout(Some(std::time::Duration::from_secs(5).try_into().unwrap()));
    server.transport_config(std::sync::Arc::new(transport));
    let socket = std::net::UdpSocket::bind("127.0.0.1:0").map_err(|error| error.to_string())?;
    let address = socket.local_addr().map_err(|error| error.to_string())?;
    let endpoint = quinn::Endpoint::new(
        quinn::EndpointConfig::new(std::sync::Arc::new(ResetKey { key: [9u8; 32] })),
        Some(server),
        socket,
        std::sync::Arc::new(quinn::TokioRuntime),
    )
    .map_err(|error| error.to_string())?;
    let endpoint_clone = endpoint.clone();
    let task = tokio::spawn(async move {
        let Some(incoming) = endpoint_clone.accept().await else { return };
        let Ok(connection) = incoming.await else { return };
        let _ = answer_dynamic_qpack(&connection, body).await;
        let _ = connection.closed().await;
    });
    Ok((
        address,
        Running {
            endpoint,
            task,
            ech_accepted: None,
        },
        leaf,
    ))
}

async fn answer_dynamic_qpack(connection: &quinn::Connection, body: &'static str) -> Result<(), String> {
    exchange_prefaces(connection).await?;
    // The peer's dynamic table must be large enough to hold the field; 4096
    // matches the capacity the test asserts the client advertised.
    let mut encoder = qpack::Encoder::with_capacity(4096).map_err(|e| format!("encoder: {e:?}"))?;
    let (mut send, mut recv) = connection.accept_bi().await.map_err(|e| format!("{e:?}"))?;
    let mut request = bytes::BytesMut::new();
    let mut chunk = [0u8; 4096];
    while let Some(n) = recv.read(&mut chunk).await.map_err(|e| format!("{e:?}"))? {
        request.extend_from_slice(&chunk[..n]);
        while let Some(frame) = crate::quic::h3::decode_frame(&mut request) {
            if let crate::quic::h3::Frame::Headers(_) = frame {
                // Encode the reply so the field hits the dynamic table and the
                // block references it. The INSERTs go on a server-created
                // encoder uni stream (type 0x02).
                let dyn_field = qpack::HeaderField::new(b"x-dyn".to_vec(), b"from-table".to_vec());
                let mut block = bytes::BytesMut::new();
                let mut inserts = bytes::BytesMut::new();
                // The status is a static lookup; `x-dyn` (and a handful of
                // others, so the INSERT stream is longer than one 64-byte read)
                // go into the dynamic table.
                let mut encode_fields: Vec<qpack::HeaderField> =
                    vec![qpack::HeaderField::new(b":status".to_vec(), b"200".to_vec()), dyn_field.clone()];
                for i in 0..6u8 {
                    encode_fields.push(qpack::HeaderField::new(format!("x-dyn-{i}").into_bytes(), b"from-table".to_vec()));
                }
                encoder.encode(0, &mut block, &mut inserts, encode_fields).map_err(|e| format!("encode: {e:?}"))?;
                let mut encoder_uni = connection.open_uni().await.map_err(|e| format!("{e:?}"))?;
                let mut encoder_stream = crate::quic::h3::varint(crate::quic::h3::STREAM_ENCODER);
                encoder_stream.extend_from_slice(&inserts);
                let _ = encoder_uni.write_all(&encoder_stream).await;
                // End the encoder stream so the client's background reader sees
                // EOF and returns (rather than waiting on a kept-open stream).
                let _ = encoder_uni.finish();
                // The HEADERS frame carries the dynamic block.
                let frame = crate::quic::h3::headers_frame_raw(&block);
                let _ = send.write_all(&frame).await;
                let _ = send.write_all(&crate::quic::h3::data_frame(body.as_bytes())).await;
                let _ = send.finish();
                tokio::time::sleep(std::time::Duration::from_millis(120)).await;
                return Ok(());
            }
        }
    }
    Ok(())
}

/// Run a server endpoint that answers one HTTP/3 request with `status` and
/// the given extra header fields, plus `body`. A `:status` field is written
/// first. Returns its address and the running endpoint.
pub async fn serve_status_once(
    status: u16,
    extra: Vec<(String, String)>,
    body: &'static str,
) -> Result<(std::net::SocketAddr, Running), String> {
    serve_status_many(status, extra, body, 1).await
}

/// Like [`serve_status_once`], but the endpoint keeps accepting connections
/// and answers each one the same way, so a followed redirect loop can run.
pub async fn serve_status_many(
    status: u16,
    extra: Vec<(String, String)>,
    body: &'static str,
    connections: usize,
) -> Result<(std::net::SocketAddr, Running), String> {
    serve_status_many_inner(status, extra, body, connections).await
}

async fn serve_status_many_inner(
    status: u16,
    extra: Vec<(String, String)>,
    body: &'static str,
    connections: usize,
) -> Result<(std::net::SocketAddr, Running), String> {
    async fn answer(
        connection: &quinn::Connection,
        status: u16,
        extra: std::sync::Arc<Vec<(String, String)>>,
        body: &'static str,
    ) -> Result<(), String> {
        exchange_prefaces(connection).await?;
        let (mut send, mut recv) = connection.accept_bi().await.map_err(|e| format!("{e:?}"))?;
        let mut request = bytes::BytesMut::new();
        let mut chunk = [0u8; 4096];
        while let Some(n) = recv.read(&mut chunk).await.map_err(|e| format!("{e:?}"))? {
            request.extend_from_slice(&chunk[..n]);
            while let Some(frame) = crate::quic::h3::decode_frame(&mut request) {
                if let crate::quic::h3::Frame::Headers(_) = frame {
                    let status_text = status.to_string();
                    let mut headers: Vec<(&str, &str)> = vec![(":status", status_text.as_str())];
                    for (name, value) in extra.iter() {
                        headers.push((name.as_str(), value.as_str()));
                    }
                    let frame = crate::quic::h3::headers_frame(&headers);
                    let _ = send.write_all(&frame).await;
                    let data = crate::quic::h3::data_frame(body.as_bytes());
                    let _ = send.write_all(&data).await;
                    let _ = send.finish();
                    tokio::time::sleep(std::time::Duration::from_millis(120)).await;
                    return Ok(());
                }
            }
        }
        Ok(())
    }
    let (address, endpoint) = bound_server()?;
    let endpoint_clone = endpoint.clone();
    let extra = std::sync::Arc::new(extra);
    let task = tokio::spawn(async move {
        let mut held = Vec::new();
        for _ in 0..connections {
            let Some(incoming) = endpoint_clone.accept().await else { return };
            let Ok(connection) = incoming.await else { return };
            let _ = answer(&connection, status, extra.clone(), body).await;
            // Hold every connection open until all of them are served, so a
            // followed redirect's next hop is accepted without waiting for the
            // previous connection to close.
            held.push(connection);
        }
        // Keep the connections alive while the client finishes.
        std::future::pending::<()>().await;
        drop(held);
    });
    Ok((
        address,
        Running {
            endpoint,
            task,
            ech_accepted: None,
        },
    ))
}

/// Like [`serve_once`], but the answer carries a DATA frame and no HEADERS
/// frame, so a client's "response had no headers" arm runs.
pub async fn serve_without_headers() -> Result<(std::net::SocketAddr, Running), String> {
    async fn answer(connection: &quinn::Connection) -> Result<(), String> {
        exchange_prefaces(connection).await?;
        let (mut send, mut recv) = connection.accept_bi().await.map_err(|e| format!("{e:?}"))?;
        let mut request = bytes::BytesMut::new();
        let mut chunk = [0u8; 4096];
        while let Some(n) = recv.read(&mut chunk).await.map_err(|e| format!("{e:?}"))? {
            request.extend_from_slice(&chunk[..n]);
            while let Some(frame) = crate::quic::h3::decode_frame(&mut request) {
                if let crate::quic::h3::Frame::Headers(_) = frame {
                    let data = crate::quic::h3::data_frame(b"no headers");
                    let _ = send.write_all(&data).await;
                    let _ = send.finish();
                    tokio::time::sleep(std::time::Duration::from_millis(120)).await;
                    return Ok(());
                }
            }
        }
        Ok(())
    }
    let (address, endpoint) = bound_server()?;
    let endpoint_clone = endpoint.clone();
    let task = tokio::spawn(async move {
        let Some(incoming) = endpoint_clone.accept().await else { return };
        let Ok(connection) = incoming.await else { return };
        let _ = answer(&connection).await;
        let _ = connection.closed().await;
    });
    Ok((
        address,
        Running {
            endpoint,
            task,
            ech_accepted: None,
        },
    ))
}

/// One request as the recording server saw it.
#[derive(Debug, Clone, Default)]
pub struct RecordedRequest {
    /// The `:method` pseudo-header.
    pub method: String,
    /// The `:path` pseudo-header.
    pub path: String,
    /// Every field the client sent, pseudo-headers included, lowercased.
    pub headers: Vec<(String, String)>,
    /// The concatenated DATA frame payloads.
    pub body: Vec<u8>,
}

/// Like [`serve_once`], but the server records the request and answers
/// `"recorded"`, so a test can check what went on the wire.
pub async fn serve_recording() -> Result<(std::net::SocketAddr, Running, Arc<Mutex<RecordedRequest>>), String> {
    let (address, endpoint) = bound_server()?;
    let recorded = Arc::new(Mutex::new(RecordedRequest::default()));
    let endpoint_clone = endpoint.clone();
    let task = tokio::spawn({
        let recorded = Arc::clone(&recorded);
        async move {
            let incoming = match endpoint_clone.accept().await {
                Some(incoming) => incoming,
                None => return,
            };
            let connection = match incoming.await {
                Ok(connection) => connection,
                Err(_) => return,
            };
            let _ = answer_recording(&connection, &recorded).await;
            // Keep the connection open until the client closes it.
            let _ = connection.closed().await;
        }
    });
    Ok((
        address,
        Running {
            endpoint,
            task,
            ech_accepted: None,
        },
        recorded,
    ))
}

/// The server endpoint, kept alive by the caller.
pub struct Running {
    endpoint: quinn::Endpoint,
    task: tokio::task::JoinHandle<()>,
    /// The server's ECH verdict, when [`serve_once_with_ech`] asked for one.
    pub ech_accepted: Option<std::sync::mpsc::Receiver<bool>>,
}

impl Running {}

impl Drop for Running {
    fn drop(&mut self) {
        self.task.abort();
        self.endpoint.close(quinn::VarInt::from_u32(0), b"done");
    }
}

/// Accept the client's preface streams and open the server's, so the client's
/// `drain_incoming` can hand the connection over and the request can be sent.
async fn exchange_prefaces(connection: &quinn::Connection) -> Result<(), String> {
    // Accept the client's unidirectional streams (control, encoder, decoder)
    // and read the control stream's SETTINGS so the client can proceed.
    let mut control = connection.accept_uni().await.map_err(|e| format!("{e:?}"))?;
    let mut buf = [0u8; 64];
    let _ = control.read(&mut buf).await.map_err(|e| format!("{e:?}"))?;
    // The QPACK streams are opened but carry nothing.
    let _ = connection.accept_uni().await;
    let _ = connection.accept_uni().await;

    // Send a server control stream (type 0x00) and a second unidirectional
    // stream, so the client's `drain_incoming` sees the control stream, hands
    // the connection to `drain_rest`, and keeps reading the extra stream.
    if let Ok(mut control) = connection.open_uni().await {
        let _ = control
            .write_all(&crate::quic::h3::control_preface(
                &[crate::profile::H3Setting::Value(1, 65536)],
                &mut crate::quic::params::SystemRng,
            ))
            .await;
    }
    // Give the client's `drain_incoming` time to see the control stream and
    // hand the connection to `drain_rest` before the request is answered.
    tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    // Open extra unidirectional streams now, so the client's `drain_rest`
    // accepts and reads them while it waits for the response.
    for _ in 0..3 {
        if let Ok(mut extra) = connection.open_uni().await {
            let _ = extra.write_all(&[0x03u8, 0x01]).await;
        }
    }
    Ok(())
}

/// Read the control stream, then one request, and answer it.
async fn answer(connection: &quinn::Connection, body: &'static str) -> Result<(), String> {
    exchange_prefaces(connection).await?;

    let (mut send, mut recv) = connection.accept_bi().await.map_err(|e| format!("{e:?}"))?;
    let mut request = bytes::BytesMut::new();
    let mut chunk = [0u8; 4096];
    while let Some(n) = recv.read(&mut chunk).await.map_err(|e| format!("{e:?}"))? {
        request.extend_from_slice(&chunk[..n]);
        while let Some(frame) = crate::quic::h3::decode_frame(&mut request) {
            if let crate::quic::h3::Frame::Headers(_) = frame {
                let headers = [(":status", "200"), ("content-type", "text/plain"), ("x-quic", "h3")];
                let frame = crate::quic::h3::headers_frame(&headers);
                let _ = send.write_all(&frame).await;
                // An unknown frame type, which the client must skip.
                let mut unknown = bytes::BytesMut::new();
                unknown.extend_from_slice(&[0x07, 0x00]);
                let _ = send.write_all(&unknown).await;
                let data = crate::quic::h3::data_frame(body.as_bytes());
                let _ = send.write_all(&data).await;
                let _ = send.finish();
                // Hold the connection briefly so `drain_rest` finishes reading.
                tokio::time::sleep(std::time::Duration::from_millis(120)).await;
                return Ok(());
            }
        }
    }
    Ok(())
}

/// Read one request until the client finishes, record it, and answer
/// `"recorded"`.
async fn answer_recording(connection: &quinn::Connection, recorded: &Mutex<RecordedRequest>) -> Result<(), String> {
    exchange_prefaces(connection).await?;

    let (mut send, mut recv) = connection.accept_bi().await.map_err(|e| format!("{e:?}"))?;
    let mut request = bytes::BytesMut::new();
    let mut chunk = [0u8; 4096];
    while let Some(n) = recv.read(&mut chunk).await.map_err(|e| format!("{e:?}"))? {
        request.extend_from_slice(&chunk[..n]);
        while let Some(frame) = crate::quic::h3::decode_frame(&mut request) {
            match frame {
                crate::quic::h3::Frame::Headers(payload) => {
                    let fields = crate::quic::h3::decode_headers(&payload).map_err(|e| e.to_string())?;
                    let mut recorded = recorded.lock().unwrap();
                    recorded.method = fields.iter().find(|(name, _)| name == ":method").map(|(_, value)| value.clone()).unwrap_or_default();
                    recorded.path = fields.iter().find(|(name, _)| name == ":path").map(|(_, value)| value.clone()).unwrap_or_default();
                    recorded.headers = fields;
                }
                crate::quic::h3::Frame::Data(payload) => recorded.lock().unwrap().body.extend_from_slice(&payload),
                crate::quic::h3::Frame::Other => {}
            }
        }
    }

    let headers = [(":status", "200"), ("content-type", "text/plain"), ("x-quic", "h3")];
    let frame = crate::quic::h3::headers_frame(&headers);
    let _ = send.write_all(&frame).await;
    let _ = send.write_all(&crate::quic::h3::data_frame(b"recorded")).await;
    let _ = send.finish();
    // Hold the connection briefly so `drain_rest` finishes reading.
    tokio::time::sleep(std::time::Duration::from_millis(120)).await;
    Ok(())
}

/// The process-wide lock the QUIC tests take, so the shared `TEST_ROOTS`
/// list has one owner at a time.
pub async fn serial() -> tokio::sync::MutexGuard<'static, ()> {
    SERIAL.lock().await
}

/// Drop every test root a previous peer registered.
pub fn clear_test_roots() {
    super::crypto::TEST_ROOTS.lock().unwrap().clear();
}

/// Run a server endpoint that answers one HTTP/3 request with a static HEADERS
/// block but writes a **malformed** QPACK encoder stream (an illegal
/// instruction prefix), so the client's encoder reader takes its error arm.
pub async fn serve_bad_encoder(body: &'static str) -> Result<(std::net::SocketAddr, Running, String), String> {
    let (crypto, der) = server_config()?;
    super::crypto::TEST_ROOTS.lock().unwrap().push(der.clone());
    let leaf = pem_of(&X509::from_der(&der).map_err(|error| error.to_string())?);
    let mut server = quinn::ServerConfig::new(crypto, std::sync::Arc::new(TokenKey { key: [7u8; 32] }));
    let mut transport = quinn::TransportConfig::default();
    transport.max_idle_timeout(Some(std::time::Duration::from_secs(5).try_into().unwrap()));
    server.transport_config(std::sync::Arc::new(transport));
    let socket = std::net::UdpSocket::bind("127.0.0.1:0").map_err(|error| error.to_string())?;
    let address = socket.local_addr().map_err(|error| error.to_string())?;
    let endpoint = quinn::Endpoint::new(
        quinn::EndpointConfig::new(std::sync::Arc::new(ResetKey { key: [9u8; 32] })),
        Some(server),
        socket,
        std::sync::Arc::new(quinn::TokioRuntime),
    )
    .map_err(|error| error.to_string())?;
    let endpoint_clone = endpoint.clone();
    let task = tokio::spawn(async move {
        let Some(incoming) = endpoint_clone.accept().await else { return };
        let Ok(connection) = incoming.await else { return };
        let _ = answer_bad_encoder(&connection, body).await;
        let _ = connection.closed().await;
    });
    Ok((
        address,
        Running {
            endpoint,
            task,
            ech_accepted: None,
        },
        leaf,
    ))
}

async fn answer_bad_encoder(connection: &quinn::Connection, body: &'static str) -> Result<(), String> {
    exchange_prefaces(connection).await?;
    let (mut send, mut recv) = connection.accept_bi().await.map_err(|e| format!("{e:?}"))?;
    let mut request = bytes::BytesMut::new();
    let mut chunk = [0u8; 4096];
    while let Some(n) = recv.read(&mut chunk).await.map_err(|e| format!("{e:?}"))? {
        request.extend_from_slice(&chunk[..n]);
        while let Some(frame) = crate::quic::h3::decode_frame(&mut request) {
            if let crate::quic::h3::Frame::Headers(_) = frame {
                // A malformed encoder stream: type 0x02 then byte 0x10, which
                // matches no QPACK encoder instruction prefix. The background
                // reader reports the error and stops feeding the decoder.
                let mut encoder_uni = connection.open_uni().await.map_err(|e| format!("{e:?}"))?;
                let mut encoder_stream = crate::quic::h3::varint(crate::quic::h3::STREAM_ENCODER);
                encoder_stream.push(0x10);
                let _ = encoder_uni.write_all(&encoder_stream).await;
                let _ = encoder_uni.finish();
                // The reply itself is a static block.
                let frame = crate::quic::h3::headers_frame(&[(":status", "200")]);
                let _ = send.write_all(&frame).await;
                let _ = send.write_all(&crate::quic::h3::data_frame(body.as_bytes())).await;
                let _ = send.finish();
                tokio::time::sleep(std::time::Duration::from_millis(120)).await;
                return Ok(());
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The three end-to-end tests install a trust root in a process-wide
    /// table and drive a real handshake, so they run one at a time. The tokio
    /// mutex keeps the guard `Send`, which `#[tokio::test]`'s multi-thread
    /// runtime requires across the awaits below.
    async fn one_at_a_time() -> tokio::sync::MutexGuard<'static, ()> {
        SERIAL.lock().await
    }

    #[tokio::test]
    async fn a_real_http3_request_round_trips() {
        let _serial = one_at_a_time().await;
        super::super::crypto::TEST_ROOTS.lock().unwrap().clear();
        let (address, running) = serve_once("hello quic").await.expect("server");
        let client = crate::Client::new(crate::Profile::find("chrome150").unwrap()).unwrap();
        let response = client.http3_get(address, "localhost", "/hello").await.expect("http3 get");
        let status = response.headers.iter().find(|(name, _)| name == ":status").map(|(_, value)| value.clone());
        assert_eq!(status.as_deref(), Some("200"));
        assert_eq!(response.body, b"hello quic");
        assert!(response.headers.iter().any(|(name, value)| name == "x-quic" && value == "h3"));
        drop(running);
    }

    #[tokio::test]
    async fn a_streamed_http3_response_reports_the_head_and_chunks() {
        let _serial = one_at_a_time().await;
        super::super::crypto::TEST_ROOTS.lock().unwrap().clear();
        let (address, running) = serve_once("hello quic").await.expect("server");
        let client = crate::Client::new(crate::Profile::find("chrome150").unwrap()).unwrap();
        let mut head: Vec<(String, String)> = Vec::new();
        let mut chunks: Vec<Vec<u8>> = Vec::new();
        client
            .http3_stream_via(
                address,
                "GET",
                "localhost",
                "/hello",
                &[],
                &[],
                &[],
                None,
                |fields| head = fields,
                |data| {
                    chunks.push(data.to_vec());
                    Ok(())
                },
            )
            .await
            .expect("streamed http3");
        let status = head.iter().find(|(name, _)| name == ":status").map(|(_, value)| value.as_str());
        assert_eq!(status, Some("200"));
        assert_eq!(chunks.concat(), b"hello quic");
        drop(running);
    }

    #[tokio::test]
    async fn a_post_with_headers_cookies_and_a_body_reaches_the_server() {
        let _serial = one_at_a_time().await;
        super::super::crypto::TEST_ROOTS.lock().unwrap().clear();
        let (address, running, recorded) = serve_recording().await.expect("server");
        let client = crate::Client::new(crate::Profile::find("chrome150").unwrap()).unwrap();
        client.seed_cookie("session", "abc");
        // Drop one emulated header and override another, the way a caller's
        // header dict does.
        let preset: Vec<String> =
            client.headers_after_negotiation(true).expect("http3 headers").into_iter().map(|(name, _)| name.to_ascii_lowercase()).collect();
        let dropped = preset.iter().find(|name| *name == "user-agent" || *name == "accept-language").cloned();
        let mut headers = vec![("x-test".to_string(), Some("yes".to_string()))];
        if let Some(name) = &dropped {
            headers.push((name.clone(), None));
        }
        let cookies = client.http3_cookie_headers("https://localhost/submit", &[]).expect("cookies");
        assert_eq!(cookies, vec!["session=abc".to_string()]);
        let response =
            client.http3_request(address, "POST", "localhost", "/submit", &headers, &cookies, b"payload").await.expect("http3 post");
        assert_eq!(response.body, b"recorded");
        let recorded = recorded.lock().unwrap();
        assert_eq!(recorded.method, "POST");
        assert_eq!(recorded.path, "/submit");
        assert!(recorded.headers.iter().any(|(name, value)| name == "x-test" && value == "yes"));
        assert!(recorded.headers.iter().any(|(name, value)| name == "cookie" && value == "session=abc"));
        if let Some(name) = &dropped {
            assert!(
                !recorded.headers.iter().any(|(sent, _)| sent == name),
                "{name} should have been removed"
            );
        }
        assert_eq!(recorded.body, b"payload");
        drop(running);
    }

    #[tokio::test]
    async fn a_firefox_session_also_completes_a_handshake() {
        let _serial = one_at_a_time().await;
        super::super::crypto::TEST_ROOTS.lock().unwrap().clear();
        let (address, running) = serve_once("firefox").await.expect("server");
        let client = crate::Client::new(crate::Profile::find("firefox147").unwrap()).unwrap();
        let response = client.http3_get(address, "localhost", "/ff").await.expect("http3 get");
        assert_eq!(response.body, b"firefox");
        drop(running);
    }

    #[tokio::test]
    async fn a_socks_relayed_request_reaches_the_same_server() {
        let _serial = one_at_a_time().await;
        super::super::crypto::TEST_ROOTS.lock().unwrap().clear();
        // The HTTP/3-over-SOCKS path builds a gateway socket and a forwarder
        // that wraps every datagram. Running it against the in-process server
        // exercises that whole branch end to end.
        let (address, running) = serve_once("relayed").await.expect("server");

        // A transparent UDP relay that copies datagrams both ways.
        let relay = Arc::new(tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let relay_addr = relay.local_addr().unwrap();
        let gateway_peer = Arc::new(Mutex::new(None::<std::net::SocketAddr>));
        tokio::spawn({
            let relay = Arc::clone(&relay);
            let peer = Arc::clone(&gateway_peer);
            async move {
                let mut buf = vec![0u8; 4096];
                loop {
                    let Ok((n, from)) = relay.recv_from(&mut buf).await else {
                        return;
                    };
                    if from == address {
                        // A reply from the QUIC peer, wrapped the way a SOCKS
                        // relay wraps it before sending it back to the client.
                        let gateway = *peer.lock().unwrap();
                        if let Some(gateway) = gateway {
                            let packet = crate::socks::udp_datagram("localhost", address.port(), &buf[..n]);
                            let _ = relay.send_to(&packet, gateway).await;
                        }
                    } else {
                        // A client datagram arrives wrapped by `forward_quic`;
                        // strip the SOCKS header before handing it to the peer.
                        *peer.lock().unwrap() = Some(from);
                        if let Some(payload) = crate::socks::strip_udp(&buf[..n]) {
                            let _ = relay.send_to(payload, address).await;
                        }
                    }
                }
            }
        });

        // A SOCKS5 proxy that answers the greeting and a UDP ASSOCIATE with
        // the relay's address, then keeps the control connection open.
        let control = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let control_addr = control.local_addr().unwrap();
        tokio::spawn(async move {
            let (mut socket, _) = control.accept().await.unwrap();
            let mut greeting = [0u8; 3];
            use tokio::io::{AsyncReadExt, AsyncWriteExt};
            socket.read_exact(&mut greeting).await.unwrap();
            socket.write_all(&[0x05, 0x00]).await.unwrap();
            let mut request = [0u8; 10];
            socket.read_exact(&mut request).await.unwrap();
            let mut reply = vec![0x05, 0x00, 0x00, 0x01];
            reply.extend_from_slice(&[127, 0, 0, 1]);
            reply.extend_from_slice(&relay_addr.port().to_be_bytes());
            socket.write_all(&reply).await.unwrap();
            let _ = socket.read(&mut [0u8; 1]).await;
        });

        let client = crate::Client::builder(crate::Profile::find("chrome150").unwrap())
            .proxy_url(&format!("socks5://{}", control_addr))
            .unwrap()
            .build()
            .unwrap();
        let response = client.http3_get(address, "localhost", "/relayed").await.expect("relayed http3 get");
        assert_eq!(response.body, b"relayed");
        drop(running);
    }
}
