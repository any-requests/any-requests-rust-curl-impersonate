//! A TLS handshake on a stream the caller owns.
//!
//! Everything a fingerprint controls lives in [`TlsOptions`]: ciphers, curves,
//! extension order, GREASE, ALPS, ECH, padding, the signature-algorithm list.
//! Those settings are applied to a BoringSSL `SslConnector`; the HTTP
//! transports reuse that connector, but nothing stops a caller from driving the
//! handshake on a raw stream and speaking its own protocol over the result.
//!
//! This is how a non-HTTP request (FTP over implicit TLS, SMTP over STARTTLS,
//! a custom protocol) can carry the same ClientHello a browser sends.

use std::{borrow::Cow, pin::Pin};

use btls::ssl::SslConnector;
use tokio::io::{AsyncRead, AsyncWrite};

use super::{conn::TlsConnector, TlsOptions};
use crate::{Error, Result};

/// A handshake driven on a caller-owned stream, with the profile's ClientHello.
///
/// The stream must already be connected to the server (a TCP socket, a
/// `tokio_tls`-free stream, or anything implementing `AsyncRead + AsyncWrite`).
/// No ALPN is offered unless the profile names one; a server that requires
/// ALPN still negotiates it the way an FTP/SMTP server would.
#[derive(Clone)]
pub struct RawHandshake {
    connector: TlsConnector,
    opts: TlsOptions,
}

/// The `TlsOptions` half of an [`crate::Emulation`], and a builder for the
/// connector that applies it, without an HTTP client.
impl RawHandshake {
    /// Build the handshake from a profile's TLS settings. `opts` is exactly
    /// [`crate::Emulation::tls_options`].
    pub fn new(opts: TlsOptions) -> Result<Self> {
        Self::with_cert_store(opts, None)
    }

    /// Build the handshake with an extra certificate store (a private CA, a
    /// pinned root). `None` keeps the system roots.
    pub fn with_cert_store(opts: TlsOptions, store: Option<crate::tls::trust::CertStore>) -> Result<Self> {
        let mut builder = TlsConnector::builder();
        if store.is_some() {
            builder = builder.cert_store(store);
        }
        let connector = builder.build(Cow::Owned(opts.clone()))?;
        Ok(Self { connector, opts })
    }

    /// Turn the handshake into one satisfied by `store` instead.
    pub fn with_store(&self, store: Option<crate::tls::trust::CertStore>) -> Result<Self> {
        Self::with_cert_store(self.opts.clone(), store)
    }

    /// Drive a TLS handshake on `stream` for `domain` (the SNI and the name
    /// certificate verification uses).
    ///
    /// Returns the encrypted stream: the caller reads and writes its own
    /// protocol over it, and the record layer is the profile's.
    pub async fn connect<S>(&self, domain: &str, stream: S) -> Result<RawTlsStream<S>>
    where
        S: AsyncRead + AsyncWrite + Unpin,
    {
        let _ = &self.opts;
        self.connector
            .connect_raw(domain, stream)
            .await
            .map(RawTlsStream)
            .map_err(Error::tls)
    }

    /// The record-layer options this handshake uses.
    pub fn options(&self) -> &TlsOptions {
        &self.opts
    }

    /// The raw BoringSSL connector, for a caller that needs the full surface
    /// (mutual TLS, custom verification, a custom SNI).
    pub fn connector(&self) -> &SslConnector {
        self.connector.ssl()
    }
}

/// A stream a [`RawHandshake`] produced: TLS record I/O over the caller's
/// stream, no HTTP framing.
pub struct RawTlsStream<S>(tokio_btls::SslStream<S>);

impl<S> RawTlsStream<S> {
    /// The underlying `SslStream`, for the cipher or the peer certificate.
    pub fn inner(&self) -> &tokio_btls::SslStream<S> {
        &self.0
    }

    /// Consume the wrapper and return the `SslStream`.
    pub fn into_inner(self) -> tokio_btls::SslStream<S> {
        self.0
    }
}

impl<S> AsyncRead for RawTlsStream<S>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        Pin::new(&mut self.get_mut().0).poll_read(cx, buf)
    }
}

impl<S> AsyncWrite for RawTlsStream<S>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        Pin::new(&mut self.get_mut().0).poll_write(cx, buf)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut std::task::Context<'_>) -> std::task::Poll<std::io::Result<()>> {
        Pin::new(&mut self.get_mut().0).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut std::task::Context<'_>) -> std::task::Poll<std::io::Result<()>> {
        Pin::new(&mut self.get_mut().0).poll_shutdown(cx)
    }
}
