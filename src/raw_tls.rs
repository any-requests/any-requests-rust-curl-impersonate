//! A profile's ClientHello on a stream the caller owns.
//!
//! Every fingerprint field the presets control lives in the TLS record layer:
//! cipher order, curves, extension order, GREASE, ALPS, ECH, padding, signature
//! algorithms. None of it depends on HTTP. That is why this crate's
//! [`Client`](crate::Client) speaks HTTP/1.1, HTTP/2 and HTTP/3 — that is the
//! transport most crawling targets use — but the same hello can sit on an FTP
//! control channel, an SMTP STARTTLS conversation, or a protocol of your own.
//!
//! ```no_run
//! use rust_curl_impersonate::{raw_tls::TlsProfile, Profile};
//!
//! # async fn run() -> rust_curl_impersonate::Result<()> {
//! let profile = Profile::find("chrome150").unwrap();
//! let tls = TlsProfile::from_profile(profile)?;
//! // A TCP socket you already connected, e.g. an FTP control port. The caller
//! // reads the greeting and writes commands over the returned stream.
//! let tcp = tokio::net::TcpStream::connect("ftp.example.com:21").await.unwrap();
//! let mut stream = tls.connect("ftp.example.com", tcp).await?;
//! # Ok(()) }
//! ```
//!
//! The TLS handshake is the only part this crate drives. What the caller sends
//! afterwards, and how it parses the reply, is its own code. `STARTTLS` is the
//! same shape: speak the plain-text preface first, then hand the socket to
//! [`TlsProfile::connect`] once the server answers `220 Ready to start TLS`.

use tokio::io::AsyncRead;

pub use wreq::tls::raw::RawTlsStream;

/// The TLS half of a [`Profile`](crate::Profile): its record-layer settings on
/// their own, with no HTTP client attached.
#[derive(Clone)]
pub struct TlsProfile {
    handshake: wreq::tls::raw::RawHandshake,
    /// Extra trust roots (a private CA, a pinned root). `None` keeps the
    /// system roots. Kept here so `with_alpn` does not drop it.
    cert_store: Option<wreq::tls::trust::CertStore>,
}

impl TlsProfile {
    /// The TLS settings of an installed profile. A profile whose record names
    /// no TLS block (a plain-text preset) is an error, since there is no
    /// ClientHello to send.
    pub fn from_profile(profile: crate::Profile) -> crate::Result<Self> {
        let tls = profile
            .emulation()
            .tls_options
            .clone()
            .ok_or_else(|| wreq::Error::builder(format!("{} has no TLS settings", profile.name())))?;
        Self::from_options(tls)
    }

    /// The TLS settings of a client that was already built, so a per-request
    /// or builder override is included.
    pub fn from_client(client: &crate::Client) -> crate::Result<Self> {
        let tls = client.emulation().tls_options.clone().ok_or_else(|| wreq::Error::builder("this client has no TLS settings"))?;
        Self::from_options(tls)
    }

    /// From the transport's raw option struct, the same type
    /// [`crate::Emulation::tls_options`] carries.
    pub fn from_options(options: wreq::tls::TlsOptions) -> crate::Result<Self> {
        Self::from_options_with_store(options, None)
    }

    fn from_options_with_store(options: wreq::tls::TlsOptions, cert_store: Option<wreq::tls::trust::CertStore>) -> crate::Result<Self> {
        let handshake = wreq::tls::raw::RawHandshake::with_cert_store(options, cert_store.clone())?;
        Ok(Self { handshake, cert_store })
    }

    /// Trust these extra roots as well as the system ones (a private CA, a
    /// self-signed test server). The same shape the client takes as `ca_pem`.
    pub fn with_cert_store(self, store: wreq::tls::trust::CertStore) -> crate::Result<Self> {
        let options = self.handshake.options().clone();
        Self::from_options_with_store(options, Some(store))
    }

    /// Replace the ALPN list. A browser profile names `h2`/`http/1.1`; an FTP
    /// control channel or an SMTP STARTTLS server expects none, or a protocol
    /// of its own. Everything else in the ClientHello (ciphers, curves,
    /// extension order, GREASE, ALPS, ECH) is unchanged, so the fingerprint
    /// stays the profile's.
    ///
    /// Pass `None` for no ALPN at all, or the protocol names the server wants
    /// (for example `["smtp"]`).
    pub fn with_alpn(self, protocols: Option<&[&'static [u8]]>) -> crate::Result<Self> {
        let mut options = self.handshake.options().clone();
        options.alpn_protocols =
            protocols.map(|protocols| std::borrow::Cow::Owned(protocols.iter().map(|bytes| wreq::tls::AlpnProtocol::new(bytes)).collect()));
        let handshake = wreq::tls::raw::RawHandshake::with_cert_store(options, self.cert_store.clone())?;
        Ok(Self {
            handshake,
            cert_store: self.cert_store,
        })
    }

    /// Drive the handshake on `stream` for `domain` (the SNI and the name the
    /// certificate is checked against). Returns a stream that reads and writes
    /// the caller's protocol, encrypted with the profile's record layer.
    pub async fn connect<S>(&self, domain: &str, stream: S) -> crate::Result<RawTlsStream<S>>
    where
        S: AsyncRead + tokio::io::AsyncWrite + Unpin,
    {
        self.handshake.connect(domain, stream).await
    }

    /// The record-layer options this handshake sends, so a caller can inspect
    /// the list it is about to use.
    pub fn options(&self) -> &wreq::tls::TlsOptions {
        self.handshake.options()
    }
}

/// What a completed handshake actually negotiated.
///
/// The ClientHello is the profile's; the version, ALPN protocol, cipher and
/// certificate are the peer's pick. A caller that wants to prove the profile's
/// fingerprint travelled on the wire reads these back from the live stream.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TlsNegotiated {
    /// `"TLSv1.2"` or `"TLSv1.3"`: the version negotiated, not the range.
    pub version: String,
    /// The selected ALPN protocol; empty when the peer selected none.
    pub alpn: String,
    /// The negotiated cipher suite's name.
    pub cipher: String,
    /// The name the certificate was checked against (the SNI that was sent).
    pub sni: String,
    /// True when X.509 verification passed.
    pub verified: bool,
    /// The leaf certificate's SHA-256, lowercase hex; empty when the peer
    /// presented no certificate.
    pub peer_certificate_sha256: String,
    /// The chain the peer sent, leaf first, each SHA-256 as lowercase hex.
    /// Never empty when a certificate was presented: a peer that sent only
    /// its leaf answers with that one certificate.
    pub peer_certificate_chain_sha256: Vec<String>,
}

/// The parameters a completed handshake negotiated on `stream`.
///
/// `sni` is what the caller asked the certificate to be checked against (the
/// record layer does not report it back), and the rest is read from the live
/// TLS state.
pub fn negotiated<S>(stream: &RawTlsStream<S>, sni: &str) -> TlsNegotiated {
    let ssl = stream.inner().ssl();
    let alpn = ssl.selected_alpn_protocol().map(|bytes| String::from_utf8_lossy(bytes).into_owned()).unwrap_or_default();
    let leaf = ssl.peer_certificate().and_then(|cert| x509_sha256(&cert)).unwrap_or_default();
    let mut chain: Vec<String> = ssl.peer_cert_chain().map(|chain| chain.iter().filter_map(x509_sha256).collect()).unwrap_or_default();
    if chain.is_empty() && !leaf.is_empty() {
        chain.push(leaf.clone());
    }
    TlsNegotiated {
        version: ssl.version_str().to_string(),
        alpn,
        cipher: ssl.current_cipher().map(|cipher| cipher.name().to_string()).unwrap_or_default(),
        sni: sni.to_string(),
        verified: ssl.verify_result().is_ok(),
        peer_certificate_sha256: leaf,
        peer_certificate_chain_sha256: chain,
    }
}

/// `bytes` as lowercase hex, the spelling every digest in the ABI uses.
pub fn hex_lower(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

/// A certificate's SHA-256 digest as lowercase hex.
fn x509_sha256(cert: &btls::x509::X509Ref) -> Option<String> {
    cert.digest(btls::hash::MessageDigest::sha256()).ok().map(|digest| hex_lower(&digest))
}

#[cfg(test)]
mod tests {
    use super::*;

    use crate::profile::Profile;

    #[test]
    fn a_profile_yields_its_record_layer_options() {
        let tls = TlsProfile::from_profile(Profile::find("chrome150").unwrap()).unwrap();
        assert!(tls.options().cipher_list.is_some(), "the record names a cipher list");
    }

    #[test]
    fn a_client_yields_its_record_layer_options() {
        let client = crate::Client::new(Profile::find("chrome150").unwrap()).unwrap();
        let tls = TlsProfile::from_client(&client).unwrap();
        assert!(!tls.options().cipher_list.as_deref().unwrap_or_default().is_empty());
    }

    #[test]
    fn a_store_can_be_installed_on_a_handshake() {
        let store =
            crate::quic::testserver::test_cert_store(&crate::quic::testserver::pem_of(&crate::quic::testserver::certificate_pair().0));
        let tls = TlsProfile::from_profile(Profile::find("chrome150").unwrap()).unwrap().with_cert_store(store).unwrap();
        assert!(tls.options().cipher_list.is_some());
    }
}

#[cfg(test)]
mod report_tests {
    use super::*;

    use crate::profile::Profile;

    fn block_on<F: std::future::Future>(future: F) -> F::Output {
        tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap().block_on(future)
    }

    #[test]
    fn a_negotiated_report_names_the_version_cipher_and_certificates() {
        // Drive a real handshake and read the report off the finished stream:
        // version, cipher and the leaf digest come from the session, SNI and
        // the verify result from the caller.
        let (port, pem, handle) = crate::quic::testserver::serve_tls(|server| {
            let Some(line) = server.read_line() else { return };
            assert_eq!(line, "ping");
            server.write_all(b"pong\r\n");
        });
        let store = crate::quic::testserver::test_cert_store(&pem);
        let profile = Profile::find("chrome150").unwrap();
        let tls = TlsProfile::from_profile(profile).unwrap().with_cert_store(store).unwrap();
        let report = block_on(async move {
            let tcp = tokio::net::TcpStream::connect(("localhost", port)).await.unwrap();
            use tokio::io::{AsyncReadExt, AsyncWriteExt};
            let mut stream = tls.connect("localhost", tcp).await.unwrap();
            stream.write_all(b"ping\r\n").await.unwrap();
            let mut buffer = [0u8; 6];
            AsyncReadExt::read_exact(&mut stream, &mut buffer).await.unwrap();
            assert_eq!(&buffer[..4], b"pong");
            negotiated(&stream, "localhost")
        });
        assert!(report.version.starts_with("TLS"), "{}", report.version);
        assert!(!report.cipher.is_empty(), "the session names a cipher");
        assert!(report.verified);
        assert_eq!(report.sni, "localhost");
        assert_eq!(report.peer_certificate_sha256.len(), 64, "a SHA-256 digest spelled as hex");
        assert!(!report.peer_certificate_chain_sha256.is_empty(), "the leaf is in the chain");
        handle.join().unwrap();
    }

    #[test]
    fn hex_lower_spells_a_digest_the_abi_way() {
        assert_eq!(hex_lower(&[0x00, 0x0f, 0xff, 0xab]), "000fffab");
        assert_eq!(hex_lower(&[]), "");
    }
}
