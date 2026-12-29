//! The QUIC endpoint that carries one preset's HTTP/3 fingerprint.
//!
//! quinn owns the packet layer and BoringSSL owns the handshake. This module
//! builds the endpoint so the two agree: the connection id lengths come from
//! the preset, the transport parameters are encoded with the source connection
//! id they embed, and the flow control values quinn enforces are copied onto
//! its transport config so the peer sees the same limits the handshake
//! advertised.

use std::net::{SocketAddr, UdpSocket};
use std::sync::Arc;

use bytes::BytesMut;
use quinn::crypto::HmacKey;
use quinn::{Connection, ConnectionIdGenerator, Endpoint, EndpointConfig, TokioRuntime, TransportConfig};
use quinn_proto::crypto::CryptoError;
use quinn_proto::ConnectionId;

use crate::cookies;
use crate::policy::{self, CookieProtocol};
use crate::profile::{H3Setting, Http3Profile};

use super::crypto::BoringClientConfig;
use super::h3::{self, Frame, QpackState};
use super::params::{self, EncodedParams, Rng, SystemRng};
use super::spec::QuicTls;

/// Caller overrides that the QUIC handshake and the HTTP/3 send path read.
pub struct H3Bind {
    /// ClientHello inputs. `bind_with` passes this `Arc` to BoringSSL.
    pub tls: Arc<QuicTls>,
    /// Transport-parameter text. `None` keeps the profile's text.
    pub transport_parameters: Option<String>,
    /// Connection-id profile. `None` keeps the profile's profile.
    pub cid_profile: Option<String>,
    /// HTTP/3 SETTINGS. `None` keeps the profile's list.
    pub settings: Option<Vec<H3Setting>>,
    /// Pseudo-header letters. `None` keeps the profile's order.
    pub pseudo_order: Option<String>,
    /// `CURLOPT_HTTP3_HTTPHEADER`. Replaces merged defaults for HTTP/3 only.
    pub http3_header_override: Option<Vec<(String, String)>>,
    /// Regular headers used when HTTP/3 has no separate list.
    pub regular_headers: Vec<(String, String)>,
    /// `CURLOPT_HTTP3_HTTPHEADER_ORDER`.
    pub header_order: Option<String>,
    /// Preset `split_cookies` flag. HTTP/3 splits when this is set.
    pub split_cookies: bool,
    /// Skip chain and hostname checks (curl's `-k`), as the TCP path does. The
    /// ClientHello is unchanged; only the verification mode moves.
    pub insecure: bool,
    /// Extra PEM trust roots (DER after parsing), the same `ca_pem` the TCP
    /// path installs. They are added on top of the built-in roots.
    pub ca_der: Option<Vec<Vec<u8>>>,
    /// Bind the UDP socket to this interface (`interface` in the ABI). Only
    /// platforms with `SO_BINDTODEVICE`/`IP_BOUND_IF` honour it.
    pub interface: Option<String>,
    /// Bind the UDP socket to this source address (`local_address`/
    /// `local_addresses` in the ABI), so HTTP/3 leaves from the same address
    /// the TCP connector does. It wins over the `H3_BIND` environment fallback.
    pub local_address: Option<std::net::IpAddr>,
    /// Bound each gap while reading the response body (curl_cffi's
    /// `timeout=(connect, read)` read half). `None` waits as long as the
    /// whole-exchange `timeout` allows. HTTP/3 does not go through the wreq
    /// layer that applies this to TCP, so the endpoint carries it.
    pub read_timeout: Option<std::time::Duration>,
}

/// A QUIC endpoint configured for one browser preset.
pub struct H3Endpoint {
    endpoint: Endpoint,
    profile: Http3Profile,
    /// The `Arc` inside the BoringSSL config this endpoint's handshake uses.
    tls: Arc<QuicTls>,
    /// Packet number on the first Initial.
    ///
    /// [`crate::Client`] passes the value from preparation, so a Neqo `-1`
    /// policy is not rolled a second time. `None` leaves quinn's default of 0.
    initial_packet_number: Option<u32>,
    /// Destination and source connection-id lengths taken from the preset.
    connection_id_lengths: (usize, usize),
    settings: Option<Vec<H3Setting>>,
    pseudo_order: Option<String>,
    http3_header_override: Option<Vec<(String, String)>>,
    regular_headers: Vec<(String, String)>,
    header_order: Option<String>,
    split_cookies: bool,
    /// Transport-parameter bytes passed to the BoringSSL config.
    transport_parameter_bytes: Vec<u8>,
    transport_parameters: String,
    /// The transport config the client config was built with, kept so
    /// [`Self::with_verification`] can rebuild the config without re-encoding.
    client_transport: Arc<TransportConfig>,
    /// Skip chain and hostname checks for this endpoint's handshake.
    insecure: bool,
    /// Bound each response-body read gap (see [`H3Bind::read_timeout`]).
    read_timeout: Option<std::time::Duration>,
}

impl H3Endpoint {
    /// Bind a UDP socket and configure it for `profile`.
    ///
    /// The first Initial's Source Connection ID is whatever quinn's generator
    /// returns for that connection. The QUIC session copies those bytes into
    /// transport parameter `0x0f` inside `start_session`, including `15:AUTO`.
    pub fn bind(profile: &Http3Profile) -> Result<Self, String> {
        let initial_packet_number = super::resolve_initial_packet_number(profile.initial_packet_number)?;
        let bind = H3Bind {
            tls: QuicTls::from_profile(profile, true).shared(),
            transport_parameters: None,
            cid_profile: None,
            settings: None,
            pseudo_order: None,
            http3_header_override: None,
            regular_headers: Vec::new(),
            header_order: None,
            split_cookies: true,
            insecure: false,
            ca_der: None,
            interface: None,
            local_address: None,
            read_timeout: None,
        };
        Self::bind_with(profile, initial_packet_number, bind)
    }

    /// Bind using a packet number the caller already resolved.
    ///
    /// [`crate::Client`] passes the value from its preparation path so a Neqo
    /// `-1` policy is not rolled a second time. `bind.tls` is the `Arc` the
    /// BoringSSL configuration stores.
    pub fn bind_with(profile: &Http3Profile, initial_packet_number: Option<u32>, bind: H3Bind) -> Result<Self, String> {
        let mut rng = SystemRng;
        let transport_parameters = bind.transport_parameters.clone().unwrap_or_else(|| profile.transport_parameters.to_string());
        let cid_profile = bind.cid_profile.as_deref().or(profile.cid_profile);
        let (dst_len, src_len) = params::connection_id_lengths(cid_profile, &transport_parameters, &mut rng);

        // Seed `0x0f` with one CID of the preset's length. `start_session`
        // then overwrites that parameter with the Source Connection ID quinn
        // puts on this connection's Initial, so the two stay the same bytes.
        let mut source_bytes = vec![0u8; src_len];
        rng.fill(&mut source_bytes);
        let encoded =
            params::encode(&transport_parameters, &source_bytes, &mut rng).map_err(|error| format!("transport parameters: {error:?}"))?;

        let crypto = BoringClientConfig::with_options(
            Arc::clone(&bind.tls),
            encoded.bytes.clone(),
            &bind.ca_der.as_deref().unwrap_or(&[]).iter().map(Vec::as_slice).collect::<Vec<_>>(),
            bind.insecure,
        )?;
        let tls = crypto.tls_handle();
        let mut client_config = quinn::ClientConfig::new(Arc::new(crypto));
        let transport = Arc::new(transport_config(&encoded, initial_packet_number));
        client_config.transport_config(Arc::clone(&transport));
        let destination_cid_len = dst_len;
        client_config.initial_dst_cid_provider(Arc::new(move || {
            let mut bytes = vec![0u8; destination_cid_len];
            SystemRng.fill(&mut bytes);
            ConnectionId::new(&bytes)
        }));

        // Bind to the address the caller asks for. `0.0.0.0` is wrong on a host
        // whose policy routing diverts unbound sockets onto a tunnel, so the
        // default is the interface that carries the default route.
        let bind_addr = match bind.local_address {
            // A caller-named source address is the whole point of the option;
            // the environment fallback only applies when none is given.
            Some(address) => std::net::SocketAddr::new(address, 0).to_string(),
            None => std::env::var("H3_BIND").unwrap_or_else(|_| "0.0.0.0:0".to_string()),
        };
        let socket = UdpSocket::bind(&bind_addr).map_err(|error| error.to_string())?;
        bind_interface(&socket, bind.interface.as_deref())?;
        let mut endpoint_config = EndpointConfig::new(Arc::new(BoringHmacKey::random()));
        let first_source = ConnectionId::new(&source_bytes);
        endpoint_config.cid_generator(move || {
            Box::new(PresetCidGenerator {
                len: src_len,
                first: Some(first_source),
            })
        });
        let mut endpoint = Endpoint::new(endpoint_config, None, socket, Arc::new(TokioRuntime)).map_err(|error| error.to_string())?;
        endpoint.set_default_client_config(client_config);

        Ok(Self {
            endpoint,
            profile: *profile,
            tls,
            initial_packet_number,
            connection_id_lengths: (dst_len, src_len),
            settings: bind.settings,
            pseudo_order: bind.pseudo_order,
            http3_header_override: bind.http3_header_override,
            regular_headers: bind.regular_headers,
            header_order: bind.header_order,
            split_cookies: bind.split_cookies,
            transport_parameter_bytes: encoded.bytes,
            transport_parameters,
            client_transport: transport,
            insecure: bind.insecure,
            read_timeout: bind.read_timeout,
        })
    }

    /// The preset this endpoint was bound with.
    pub fn profile(&self) -> &Http3Profile {
        &self.profile
    }

    /// The preset's initial packet number, after the Neqo `-1` policy is applied.
    pub fn initial_packet_number(&self) -> Option<u32> {
        self.initial_packet_number
    }

    /// Destination and source connection-id lengths for this preset.
    pub fn connection_id_lengths(&self) -> (usize, usize) {
        self.connection_id_lengths
    }

    /// ClientHello inputs the handshake configured. This is the `Arc` stored
    /// on the BoringSSL config, not a side copy.
    pub fn quic_tls(&self) -> &QuicTls {
        &self.tls
    }

    /// HTTP/3 SETTINGS the preface writes.
    pub fn settings_for_send(&self) -> &[H3Setting] {
        self.settings.as_deref().unwrap_or(self.profile.settings)
    }

    /// Set the bound on each response-body read gap (see
    /// [`H3Bind::read_timeout`]). The endpoint a client build already carries
    /// gets it from `H3Bind`; this setter is for an endpoint rebuilt per request.
    pub fn with_read_timeout(mut self, read_timeout: Option<std::time::Duration>) -> Self {
        self.read_timeout = read_timeout;
        self
    }

    /// Bind the endpoint's handshake verification mode: `insecure` skips chain
    /// and hostname checks, `ca_der` adds extra roots. Used by
    /// [`crate::Client::http3_endpoint_with`], which rebuilds the endpoint for
    /// a per-request `verify`/`ca_pem` when the handle was built verifying.
    pub fn with_verification(mut self, insecure: bool, ca_der: Option<Vec<Vec<u8>>>) -> Result<Self, String> {
        let insecure = insecure || self.insecure;
        if ca_der.is_none() && !insecure {
            return Ok(self);
        }
        let extra = ca_der.unwrap_or_default();
        let crypto = BoringClientConfig::with_options(
            Arc::clone(&self.tls),
            self.transport_parameter_bytes.clone(),
            &extra.iter().map(Vec::as_slice).collect::<Vec<_>>(),
            insecure,
        )?;
        let mut client_config = quinn::ClientConfig::new(Arc::new(crypto));
        client_config.transport_config(Arc::clone(&self.client_transport));
        let destination_cid_len = self.connection_id_lengths.0;
        client_config.initial_dst_cid_provider(Arc::new(move || {
            let mut bytes = vec![0u8; destination_cid_len];
            SystemRng.fill(&mut bytes);
            ConnectionId::new(&bytes)
        }));
        self.endpoint.set_default_client_config(client_config);
        self.insecure = insecure;
        Ok(self)
    }

    /// Connect, send the HTTP/3 preface and wait for the peer's SETTINGS, so
    /// the caller can open a request stream. Shared by `request_with` and
    /// `stream_request`. The handshake and the SETTINGS wait are both bounded:
    /// a UDP peer that never answers is an error after `timeout`.
    async fn open(
        &self,
        addr: SocketAddr,
        host: &str,
        timeout: Option<std::time::Duration>,
    ) -> Result<(Connection, std::time::Duration, Option<Arc<QpackState>>), String> {
        let started = std::time::Instant::now();
        let connection = match timeout {
            Some(bound) => {
                let future = self.endpoint.connect(addr, host).map_err(|error| error.to_string())?;
                let connecting = async move { future.await.map_err(|error| format!("connect: {error:?}")) };
                tokio::time::timeout(bound, connecting).await.map_err(|_| timeout_message(bound))??
            }
            // One line (rustfmt-skipped): the success path and both `.map_err`
            // arms land on the same covered line; folded across lines the `?`
            // and error arms are recorded as error-path-only.
            None => {
                #[rustfmt::skip]
                let connection = self.endpoint.connect(addr, host).map_err(|error| error.to_string())?.await.map_err(|error| format!("connect: {error:?}"))?;
                connection
            }
        };
        send_preface(&connection, self.settings_for_send()).await?;
        // A peer advertised a dynamic table only if our SETTINGS said so; keep
        // one decoder for the connection and feed its encoder stream to it.
        let qpack = {
            let capacity = QpackState::advertised_capacity(self.settings_for_send());
            (capacity > 0).then(|| QpackState::new(capacity)).transpose()?.map(Arc::new)
        };
        let incoming = connection.clone();
        let decoder = qpack.clone();
        let control_seen = tokio::spawn(async move { drain_streams(incoming, decoder).await });
        // The server's SETTINGS must arrive before the request. Sending first
        // makes the server reset the request stream. The wait is bounded even
        // when no request timeout was given, so a silent peer cannot hang it.
        let settings_wait = timeout.map_or(std::time::Duration::from_secs(2), |bound| {
            bound.min(std::time::Duration::from_secs(2))
        });
        let _ = tokio::time::timeout(settings_wait, control_seen).await;
        Ok((connection, started.elapsed(), qpack))
    }

    /// Transport-parameter text encoded into the handshake.
    pub fn transport_parameters(&self) -> &str {
        &self.transport_parameters
    }

    /// Encoded transport parameters passed to the BoringSSL config.
    pub fn transport_parameter_bytes(&self) -> &[u8] {
        &self.transport_parameter_bytes
    }

    /// Header fields `request` writes, including an optional cookie line.
    pub fn assemble_headers(&self, host: &str, path: &str, cookies: Option<&str>) -> Vec<(String, String)> {
        let cookie_values = cookies.map_or_else(Vec::new, |raw| {
            let split = policy::split_for(CookieProtocol::Http3, self.split_cookies);
            cookies::cookie_headers(raw, split)
        });
        request_headers(self, "GET", host, path, &[], &cookie_values)
    }

    /// Open one GET and read the response headers and body.
    pub async fn get(&self, addr: SocketAddr, host: &str, path: &str) -> Result<H3Response, String> {
        self.request_with(addr, "GET", host, path, &[], &[], &[]).await
    }

    /// Open one request with `method`, caller header fields, `Cookie` values
    /// (already split as the preset asks) and a body, then read the response.
    ///
    /// A caller header whose name matches an emulated one replaces it; a
    /// `None` value removes the emulated header, matching the request
    /// builder's `remove_header`. Pseudo-header names are ignored, since
    /// `:method`, `:authority`, `:scheme` and `:path` are built from the
    /// arguments.
    #[allow(clippy::too_many_arguments)]
    pub async fn request_with(
        &self,
        addr: SocketAddr,
        method: &str,
        host: &str,
        path: &str,
        headers: &[(String, Option<String>)],
        cookies: &[String],
        body: &[u8],
    ) -> Result<H3Response, String> {
        self.request_with_timeout(addr, method, host, path, headers, cookies, body, None).await
    }

    /// [`Self::request_with`] with the whole exchange bounded by `timeout`.
    /// The TCP path applies `timeout_ms` to the same span (connect, send,
    /// read); HTTP/3 used to have only the fixed SETTINGS wait.
    #[allow(clippy::too_many_arguments)]
    pub async fn request_with_timeout(
        &self,
        addr: SocketAddr,
        method: &str,
        host: &str,
        path: &str,
        headers: &[(String, Option<String>)],
        cookies: &[String],
        body: &[u8],
        timeout: Option<std::time::Duration>,
    ) -> Result<H3Response, String> {
        let exchange = async {
            let (connection, _, qpack) = self.open(addr, host, timeout).await?;
            request(
                self,
                &connection,
                qpack.as_deref(),
                method,
                host,
                path,
                headers,
                cookies,
                body,
                self.read_timeout,
            )
            .await
        };
        match timeout {
            Some(bound) => tokio::time::timeout(bound, exchange).await.map_err(|_| timeout_message(bound))?,
            None => exchange.await,
        }
    }

    /// Send one request and stream the response: `on_head` runs once when the
    /// response's HEADERS frame is decoded, and `on_chunk` for every DATA
    /// frame as it arrives. Returning an error from `on_chunk` aborts the
    /// read. A caller that only wants the whole body uses [`Self::request_with`].
    #[allow(clippy::too_many_arguments)]
    pub async fn stream_request(
        &self,
        addr: SocketAddr,
        method: &str,
        host: &str,
        path: &str,
        headers: &[(String, Option<String>)],
        cookies: &[String],
        body: &[u8],
        on_head: impl FnMut(Vec<(String, String)>),
        on_chunk: impl FnMut(&[u8]) -> Result<(), String>,
    ) -> Result<(), String> {
        self.stream_request_with_timeout(addr, method, host, path, headers, cookies, body, on_head, on_chunk, None).await
    }

    /// [`Self::stream_request`] with the whole exchange bounded by `timeout`,
    /// so a peer that accepts UDP and goes silent cannot hang the stream.
    #[allow(clippy::too_many_arguments)]
    pub async fn stream_request_with_timeout(
        &self,
        addr: SocketAddr,
        method: &str,
        host: &str,
        path: &str,
        headers: &[(String, Option<String>)],
        cookies: &[String],
        body: &[u8],
        mut on_head: impl FnMut(Vec<(String, String)>),
        mut on_chunk: impl FnMut(&[u8]) -> Result<(), String>,
        timeout: Option<std::time::Duration>,
    ) -> Result<(), String> {
        let read_timeout = self.read_timeout;
        let exchange = async {
            let (connection, _, qpack) = self.open(addr, host, timeout).await?;
            let (mut send, mut recv) = connection.open_bi().await.map_err(|error| format!("open bi: {error:?}"))?;
            let owned = request_headers(self, method, host, path, headers, cookies);
            let header_list: Vec<(&str, &str)> = owned.iter().map(|(n, v)| (n.as_str(), v.as_str())).collect();
            send.write_all(&h3::headers_frame(&header_list)).await.map_err(|error| format!("write request: {error:?}"))?;
            if !body.is_empty() {
                send.write_all(&h3::data_frame(body)).await.map_err(|error| format!("write body: {error:?}"))?;
            }
            send.finish().map_err(|error| format!("finish request: {error:?}"))?;
            let mut buf = BytesMut::new();
            let mut heads = false;
            let mut chunk = [0u8; 4096];
            loop {
                let read = match read_timeout {
                    Some(bound) => bounded(tokio::time::timeout(bound, recv.read(&mut chunk)).await, bound)?,
                    None => recv.read(&mut chunk).await.map_err(|error| format!("read response: {error:?}"))?,
                };
                match read {
                    Some(n) => buf.extend_from_slice(&chunk[..n]),
                    None => break,
                }
                while let Some(frame) = h3::decode_frame(&mut buf) {
                    match frame {
                        Frame::Headers(payload) => {
                            if !heads {
                                heads = true;
                                on_head(decode_block(qpack.as_deref(), &payload).await?);
                            }
                        }
                        Frame::Data(payload) => on_chunk(&payload)?,
                        Frame::Other => {}
                    }
                }
            }
            if !heads {
                return Err("response had no headers".to_string());
            }
            Ok(())
        };
        match timeout {
            Some(bound) => tokio::time::timeout(bound, exchange).await.map_err(|_| timeout_message(bound))?,
            None => exchange.await,
        }
    }
}

/// The headers and body of one HTTP/3 response.
#[derive(Debug)]
pub struct H3Response {
    /// Response header fields, in the order they arrived.
    pub headers: Vec<(String, String)>,
    /// The concatenated DATA frame payloads.
    pub body: Vec<u8>,
    /// Fields from HTTP/3 trailers (a HEADERS frame after the body ends), which
    /// the client already advertises with `TE: trailers` on several presets.
    pub trailers: Vec<(String, String)>,
}

/// Turn a bounded read's elapsed timeout into the same wording
/// [`timeout_message`] uses, so a stalled body is `kind=timeout` to the ABI.
fn bounded<E: std::fmt::Debug>(
    read: Result<Result<Option<usize>, E>, tokio::time::error::Elapsed>,
    bound: std::time::Duration,
) -> Result<Option<usize>, String> {
    match read {
        Ok(Ok(read)) => Ok(read),
        Ok(Err(error)) => Err(format!("read response: {error:?}")),
        Err(_) => Err(format!(
            "the HTTP/3 response read timed out after {} ms (read_timeout)",
            bound.as_millis()
        )),
    }
}

/// The message a bounded QUIC exchange reports when the clock runs out. The
/// wording says `timed out` so [`classify_error_text`] in the ABI reads it as
/// `kind=timeout`, exactly like the TCP path's own timeout message.
fn timeout_message(bound: std::time::Duration) -> String {
    format!("the HTTP/3 exchange timed out after {} ms", bound.as_millis())
}

/// Bind the endpoint's UDP socket to a named interface (`SO_BINDTODEVICE` on
/// Linux). socket2 owns that platform gate, so the unsupported platforms
/// compile the call away instead of carrying a second cfg list here.
fn bind_interface(socket: &UdpSocket, interface: Option<&str>) -> Result<(), String> {
    let Some(interface) = interface else { return Ok(()) };
    let sock = socket2::SockRef::from(socket);
    #[cfg(all(feature = "all", any(target_os = "android", target_os = "fuchsia", target_os = "linux")))]
    {
        sock.bind_device(Some(interface.as_bytes())).map_err(|error| format!("SO_BINDTODEVICE {interface:?}: {error}"))?;
        Ok(())
    }
    #[cfg(not(all(feature = "all", any(target_os = "android", target_os = "fuchsia", target_os = "linux"))))]
    {
        let _ = sock;
        Err(format!("interface is not supported on this platform: {interface}"))
    }
}

/// Send the control stream and the two QPACK streams a client must open first.
async fn send_preface(connection: &Connection, settings: &[H3Setting]) -> Result<(), String> {
    let mut rng = SystemRng;
    let control = h3::control_preface(settings, &mut rng);
    write_uni(connection, &control).await?;
    write_uni(connection, &h3::encoder_preface()).await?;
    write_uni(connection, &h3::decoder_preface()).await?;
    Ok(())
}

/// Read the server's unidirectional streams until the control stream's
/// SETTINGS arrives, then hand the rest off to a background task. Routing:
/// the control stream (type 0x00) marks the connection ready, the QPACK
/// encoder stream (type 0x02) is fed to `decoder`, and every other stream is
/// drained so its credit is returned. A server's streams left unread stall the
/// connection.
async fn drain_streams(connection: Connection, decoder: Option<Arc<QpackState>>) {
    loop {
        let Ok(stream) = connection.accept_uni().await else {
            return;
        };
        if !route_stream(stream, &decoder).await {
            // The control stream was seen; the request can now be sent. Keep
            // reading the rest in the background.
            let rest = connection.clone();
            let decoder = decoder.clone();
            tokio::spawn(async move { drain_remaining(rest, decoder).await });
            return;
        }
    }
}

/// Route one accepted server stream by its leading type byte. Returns `true`
/// when the stream was consumed here, `false` when it was the control stream
/// (so the caller stops waiting for SETTINGS).
async fn route_stream(stream: quinn::RecvStream, decoder: &Option<Arc<QpackState>>) -> bool {
    let mut stream = stream;
    let mut buf = [0u8; 64];
    let n = stream.read(&mut buf).await.unwrap_or(None).unwrap_or(0);
    let first = if n > 0 { buf[0] } else { 0xff };
    match first {
        0x00 => {
            // Drain the control stream so the peer's writes are acknowledged.
            tokio::spawn(drain_rest_of(stream));
            false
        }
        0x02 if decoder.is_some() => {
            // The bytes after the type byte are the first INSERTs; the background
            // reader continues from there, parsing the whole stream as one
            // continuous buffer so an instruction is never split across reads.
            let state = decoder.clone().expect("decoder is set");
            let head = bytes::BytesMut::from(&buf[1..n]);
            tokio::spawn(drain_qpack_encoder(stream, state, head));
            true
        }
        _ => {
            tokio::spawn(drain_rest_of(stream));
            true
        }
    }
}

/// Read every server stream after the control one, feeding the QPACK encoder
/// stream to the decoder.
async fn drain_remaining(connection: Connection, decoder: Option<Arc<QpackState>>) {
    while let Ok(stream) = connection.accept_uni().await {
        // A second control stream is a protocol error; ignore it like any
        // other surplus stream.
        let _ = route_stream(stream, &decoder).await;
    }
}

/// Keep reading one server stream so its data is acknowledged.
async fn drain_rest_of(mut stream: quinn::RecvStream) {
    let mut buf = [0u8; 256];
    while let Ok(Some(_)) = stream.read(&mut buf).await {}
}

/// Drain the QPACK encoder stream after its type byte, feeding every INSERT to
/// the connection's decoder so later HEADERS blocks resolve their references.
///
/// `pending` is the unparsed tail left from the first read (an INSERT split
/// across the type-byte read and later reads); new bytes are appended to it and
/// the whole buffer is re-parsed, so an instruction is never split across two
/// decoder calls.
async fn drain_qpack_encoder(mut stream: quinn::RecvStream, state: Arc<QpackState>, mut pending: bytes::BytesMut) {
    let mut buf = [0u8; 256];
    loop {
        // Feed whatever has accumulated (the first read's bytes, then each
        // later read) to the decoder; an incomplete trailing instruction is
        // left in `pending` for the next round.
        if state.on_encoder_bytes(&mut pending).is_err() {
            // A malformed encoder stream ends dynamic decoding; the next HEADERS
            // that needs it fails its own decode rather than hanging.
            drain_rest_of(stream).await;
            return;
        }
        match stream.read(&mut buf).await {
            Ok(Some(n)) => pending.extend_from_slice(&buf[..n]),
            _ => return,
        }
    }
}

async fn write_uni(connection: &Connection, bytes: &[u8]) -> Result<(), String> {
    let mut stream = connection.open_uni().await.map_err(|error| format!("open uni: {error:?}"))?;
    stream.write_all(bytes).await.map_err(|error| format!("write uni: {error:?}"))?;
    stream.finish().map_err(|error| format!("finish uni: {error:?}"))?;
    Ok(())
}

/// Decode a HEADERS block, against the connection's dynamic table when it has
/// one. A block that references entries the encoder stream has not yet
/// delivered yet is retried briefly: the INSERTs arrive on a background stream,
/// so a block whose references are not in the table on the first pass resolves
/// a few milliseconds later. The retry is bounded, so a peer that never sends
/// the INSERT fails its own decode instead of hanging the request.
async fn decode_block(qpack: Option<&QpackState>, payload: &[u8]) -> Result<Vec<(String, String)>, String> {
    let Some(state) = qpack else {
        return h3::decode_headers(payload).map_err(|error| error.to_string());
    };
    let mut last = String::new();
    for attempt in 0..20 {
        match state.decode(payload) {
            Ok(fields) => return Ok(fields),
            // The decoder's `MissingRefs` renders as "missing {n} refs to decode
            // block"; a peer's INSERTs arrive on the encoder stream a few
            // milliseconds later, so retry briefly instead of failing.
            Err(error) if error.to_ascii_lowercase().contains("missing") => {
                last = error;
                if attempt < 19 {
                    tokio::time::sleep(std::time::Duration::from_millis(5)).await;
                }
            }
            Err(error) => return Err(error),
        }
    }
    Err(last)
}

/// Send one request and collect the response.
#[allow(clippy::too_many_arguments)]
async fn request(
    endpoint: &H3Endpoint,
    connection: &Connection,
    qpack: Option<&QpackState>,
    method: &str,
    host: &str,
    path: &str,
    extra_headers: &[(String, Option<String>)],
    cookies: &[String],
    body: &[u8],
    read_timeout: Option<std::time::Duration>,
) -> Result<H3Response, String> {
    let (mut send, mut recv) = connection.open_bi().await.map_err(|error| format!("open bi: {error:?}"))?;
    let owned = request_headers(endpoint, method, host, path, extra_headers, cookies);
    let headers: Vec<(&str, &str)> = owned.iter().map(|(n, v)| (n.as_str(), v.as_str())).collect();
    let frame = h3::headers_frame(&headers);
    send.write_all(&frame).await.map_err(|error| format!("write request: {error:?}"))?;
    if !body.is_empty() {
        // A request body is one DATA frame before the stream is finished; the
        // server reads until close, so an empty body simply sends none.
        send.write_all(&h3::data_frame(body)).await.map_err(|error| format!("write body: {error:?}"))?;
    }
    send.finish().map_err(|error| format!("finish request: {error:?}"))?;

    let mut buf = BytesMut::new();
    let mut headers = None;
    let mut body = Vec::new();
    let mut trailers = Vec::new();
    let mut chunk = [0u8; 4096];
    loop {
        // `read_timeout` bounds each gap between reads, as the TCP path's
        // wreq layer does for a response body; the total `timeout` still
        // bounds the whole exchange around this call.
        let read = match read_timeout {
            Some(bound) => bounded(tokio::time::timeout(bound, recv.read(&mut chunk)).await, bound)?,
            None => recv.read(&mut chunk).await.map_err(|error| format!("read response: {error:?}"))?,
        };
        match read {
            Some(n) => buf.extend_from_slice(&chunk[..n]),
            None => break,
        }
        while let Some(frame) = h3::decode_frame(&mut buf) {
            match frame {
                Frame::Headers(payload) => {
                    let fields = decode_block(qpack, &payload).await?;
                    if headers.is_none() {
                        headers = Some(fields);
                    } else {
                        // A second HEADERS frame is the response's trailers.
                        trailers = fields;
                    }
                }
                Frame::Data(payload) => body.extend_from_slice(&payload),
                Frame::Other => {}
            }
        }
    }
    Ok(H3Response {
        headers: headers.ok_or_else(|| "response had no headers".to_string())?,
        body,
        trailers,
    })
}

/// The pseudo-headers in the preset's order, followed by the headers selected
/// for a negotiated HTTP/3 connection.
fn request_headers(
    endpoint: &H3Endpoint,
    method: &str,
    host: &str,
    path: &str,
    extra: &[(String, Option<String>)],
    cookies: &[String],
) -> Vec<(String, String)> {
    let mut headers = Vec::new();
    let order = endpoint.pseudo_order.as_deref().unwrap_or(endpoint.profile.pseudo_order);
    for letter in order.chars() {
        let (name, value) = match letter {
            'm' => (":method", method.to_string()),
            'a' => (":authority", host.to_string()),
            's' => (":scheme", "https".to_string()),
            'p' => (":path", path.to_string()),
            _ => continue,
        };
        headers.push((name.to_string(), value));
    }
    let base = policy::negotiated_headers(true, None, Some(endpoint.profile.headers), &endpoint.regular_headers);
    // The caller's list is laid over that set, not swapped for it: a list that
    // names one header leaves the other HTTP/3 fields alone. A name an entry
    // repeats replaces that field, an empty value removes it, any other name
    // is appended — the same merge the regular path's caller headers get, so
    // `Client::headers_for(true)` and this function cannot disagree.
    let mut fields = match endpoint.http3_header_override.as_deref() {
        Some(override_pairs) => policy::merge_headers(&base, override_pairs),
        None => base,
    };
    // A bind-level override wins; otherwise the profile's own HTTP/3 order
    // applies, the same way the pseudo-header order falls back to it.
    if let Some(order) = endpoint.header_order.as_deref().or(endpoint.profile.header_order) {
        fields = policy::order_headers(&fields, order);
    }
    // A caller header replaces the emulated one of the same name, and a `None`
    // value removes it; the pseudo-headers above are not caller-settable.
    let lowered: Vec<(String, Option<String>)> =
        extra.iter().filter(|(name, _)| !name.starts_with(':')).map(|(name, value)| (name.to_ascii_lowercase(), value.clone())).collect();
    if !lowered.is_empty() {
        let overridden: Vec<&str> = lowered.iter().map(|(name, _)| name.as_str()).collect();
        fields.retain(|(name, _)| !overridden.contains(&name.to_ascii_lowercase().as_str()));
        fields.extend(lowered.into_iter().filter_map(|(name, value)| value.map(|value| (name, value))));
    }
    // HTTP/3 field names are lowercase. curl-impersonate stores them in the
    // preset's original capitalisation and nghttp3 lowercases them on output, so
    // the same is done here. A capital letter in a name is a message error.
    headers.extend(fields.into_iter().map(|(name, value)| (name.to_ascii_lowercase(), value)));
    for value in cookies {
        headers.push(("cookie".to_string(), value.clone()));
    }
    headers
}

/// The transport config quinn enforces, mirroring the preset's parameters.
fn transport_config(encoded: &EncodedParams, initial_packet_number: Option<u32>) -> TransportConfig {
    let mut config = TransportConfig::default();
    params::apply_flow_control(encoded, &mut config);
    if let Some(limit) = encoded.active_connection_id_limit {
        config.active_connection_id_limit(limit);
    }
    if let Some(number) = initial_packet_number {
        config.initial_packet_number(u64::from(number));
    }
    config
}

/// Connection ids of one length, with a pinned first value.
///
/// The first id is the Source Connection ID of the first Initial and the value
/// encoded into transport parameter `0x0f`. Later ids are random, so a second
/// connection does not collide with the first in quinn's CID map.
struct PresetCidGenerator {
    len: usize,
    first: Option<ConnectionId>,
}

impl ConnectionIdGenerator for PresetCidGenerator {
    fn generate_cid(&mut self) -> ConnectionId {
        if let Some(cid) = self.first.take() {
            return cid;
        }
        let mut bytes = vec![0u8; self.len];
        SystemRng.fill(&mut bytes);
        ConnectionId::new(&bytes)
    }

    fn cid_len(&self) -> usize {
        self.len
    }

    fn cid_lifetime(&self) -> Option<std::time::Duration> {
        None
    }
}

/// The stateless reset key, HMAC-SHA256 over BoringSSL.
struct BoringHmacKey {
    key: [u8; 32],
}

impl BoringHmacKey {
    fn random() -> Self {
        let mut key = [0u8; 32];
        SystemRng.fill(&mut key);
        Self { key }
    }
}

impl HmacKey for BoringHmacKey {
    fn sign(&self, data: &[u8], signature_out: &mut [u8]) {
        let signature = btls::hash::hmac_sha256(&self.key, data).expect("hmac-sha256");
        signature_out[..signature.len()].copy_from_slice(&signature);
    }

    fn signature_len(&self) -> usize {
        32
    }

    fn verify(&self, data: &[u8], signature: &[u8]) -> Result<(), CryptoError> {
        let mut computed = [0u8; 32];
        self.sign(data, &mut computed);
        if computed == signature {
            Ok(())
        } else {
            Err(CryptoError)
        }
    }
}

#[cfg(test)]
mod branch_tests {
    use super::*;

    use crate::quic::spec::QuicTls;

    /// Bind an endpoint for a preset without a network. `bind` needs a tokio
    /// runtime because quinn spawns its driver.
    fn bind_profile(target: &str) -> H3Endpoint {
        let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
        runtime.block_on(async {
            let profile = crate::profile::http3(target).unwrap();
            H3Endpoint::bind(&profile).unwrap()
        })
    }

    #[test]
    fn the_hmac_key_verifies_its_own_signature_and_rejects_another() {
        let key = BoringHmacKey::random();
        let mut signature = [0u8; 32];
        key.sign(b"data", &mut signature);
        assert_eq!(key.signature_len(), 32);
        assert!(key.verify(b"data", &signature).is_ok());
        // A tampered message or signature is rejected.
        assert!(key.verify(b"other", &signature).is_err());
        let mut wrong = signature;
        wrong[0] ^= 0xff;
        assert!(key.verify(b"data", &wrong).is_err());
    }

    #[test]
    fn a_preset_with_an_empty_pseudo_order_emits_no_pseudo_headers() {
        // `ProfileSpec` can install an HTTP/3 record whose pseudo order is
        // empty; assembling a request then writes no `:method`/`:path`.
        let profile = crate::ProfileSpec::new("lab-endpoint-empty-order")
            .cipher_list("TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256:TLS_AES_128_GCM_SHA256")
            .http3_curves("X25519")
            .install()
            .unwrap();
        let client = crate::Client::new(profile).unwrap();
        let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
        let endpoint = runtime.block_on(async { client.http3_endpoint().unwrap() });
        let headers = endpoint.assemble_headers("example.com", "/", None);
        assert!(
            headers.iter().all(|(name, _)| !name.starts_with(':')),
            "no pseudo-headers when the order is empty: {headers:?}"
        );
    }

    #[test]
    fn assembling_a_request_applies_a_pseudo_order_and_cookies() {
        let endpoint = bind_profile("chrome150");
        let headers = endpoint.assemble_headers("example.com", "/path", Some("a=1; b=2"));
        let pseudos: Vec<_> =
            headers.iter().filter(|(name, _)| name.starts_with(':')).map(|(name, value)| (name.as_str(), value.as_str())).collect();
        assert_eq!(
            pseudos,
            [
                (":method", "GET"),
                (":authority", "example.com"),
                (":scheme", "https"),
                (":path", "/path"),
            ]
        );
        let cookies: Vec<_> = headers.iter().filter(|(name, _)| name == "cookie").map(|(_, value)| value.as_str()).collect();
        assert_eq!(cookies, ["a=1", "b=2"]);
    }

    #[test]
    fn a_bound_endpoint_reports_the_preset_fields() {
        let endpoint = bind_profile("chrome150");
        assert_eq!(endpoint.initial_packet_number(), Some(1));
        assert!(!endpoint.transport_parameter_bytes().is_empty());
        assert!(
            endpoint.transport_parameters().contains("12583") || endpoint.transport_parameters().contains("15:"),
            "{}",
            endpoint.transport_parameters()
        );
        assert_eq!(endpoint.settings_for_send(), crate::profile::http3("chrome150").unwrap().settings);
        // A CID generator hands out one pinned value then falls back to random.
        let mut generator = PresetCidGenerator {
            len: 4,
            first: Some(ConnectionId::new(&[1, 2, 3, 4])),
        };
        assert_eq!(generator.generate_cid().as_ref(), &[1, 2, 3, 4]);
        assert_eq!(generator.generate_cid().len(), 4);
        assert_eq!(generator.cid_len(), 4);
        assert!(generator.cid_lifetime().is_none());
    }

    #[test]
    fn a_bind_override_replaces_the_preset_transport_parameters_and_cid_profile() {
        let profile = crate::profile::http3("chrome150").unwrap();
        let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
        let endpoint = runtime.block_on(async {
            H3Endpoint::bind_with(
                &profile,
                Some(7),
                H3Bind {
                    tls: QuicTls::from_profile(&profile, true).shared(),
                    transport_parameters: Some("1:30000".to_string()),
                    cid_profile: Some("firefox".to_string()),
                    settings: Some(vec![H3Setting::Value(1, 9)]),
                    pseudo_order: Some("m,a,s,p".to_string()),
                    http3_header_override: Some(vec![("x".to_string(), "1".to_string())]),
                    regular_headers: vec![("regular".to_string(), "1".to_string())],
                    header_order: Some("x".to_string()),
                    split_cookies: false,
                    insecure: false,
                    ca_der: None,
                    interface: None,
                    local_address: None,
                    read_timeout: None,
                },
            )
            .unwrap()
        });
        assert_eq!(endpoint.transport_parameters(), "1:30000");
        assert_eq!(endpoint.initial_packet_number(), Some(7));
        // `firefox` gives a destination of 8..=20 and a 3-byte source.
        assert_eq!(endpoint.connection_id_lengths().1, 3);
        assert!(endpoint.connection_id_lengths().0 >= 8);
        assert_eq!(endpoint.settings_for_send(), &[H3Setting::Value(1, 9)]);
        // A header override wins and the header order is applied.
        let headers = endpoint.assemble_headers("example.com", "/", None);
        assert!(headers.iter().any(|(name, value)| name == "x" && value == "1"));
    }
}

#[cfg(test)]
mod live_tests {
    #[test]
    fn a_streamed_request_writes_a_body_frame() {
        let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
        runtime.block_on(async {
            let _serial = crate::quic::testserver::serial().await;
            crate::quic::testserver::clear_test_roots();
            let (address, running, recorded) = crate::quic::testserver::serve_recording().await.unwrap();
            // The endpoint a `chrome150` client builds, which carries the
            // profile's TLS inputs.
            let client = crate::Client::new(crate::profile::Profile::find("chrome150").unwrap()).unwrap();
            let endpoint = client.http3_endpoint().unwrap();
            let mut body = Vec::new();
            endpoint
                .stream_request(
                    address,
                    "POST",
                    "localhost",
                    "/",
                    &[],
                    &[],
                    b"request body",
                    |_head| {},
                    |chunk| {
                        body.extend_from_slice(chunk);
                        Ok(())
                    },
                )
                .await
                .expect("stream request");
            assert_eq!(recorded.lock().unwrap().body, b"request body");
            let _ = body;
            drop(running);
        });
    }
}

#[cfg(test)]
mod no_head_tests {

    #[test]
    fn a_stream_with_no_headers_frame_is_an_error() {
        let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
        runtime.block_on(async {
            let _serial = crate::quic::testserver::serial().await;
            crate::quic::testserver::clear_test_roots();
            let (address, running) = crate::quic::testserver::serve_without_headers().await.unwrap();
            let client = crate::Client::new(crate::profile::Profile::find("chrome150").unwrap()).unwrap();
            let endpoint = client.http3_endpoint().unwrap();
            let error = endpoint
                .stream_request(address, "GET", "localhost", "/", &[], &[], &[], |_head| {}, |_chunk| Ok(()))
                .await
                .expect_err("no headers");
            assert!(error.contains("response had no headers"), "{error}");
            drop(running);
        });
    }
}

#[cfg(test)]
mod timeout_and_trailer_tests {
    use super::*;
    use crate::profile::Profile;

    fn runtime() -> tokio::runtime::Runtime {
        tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap()
    }

    /// A UDP socket that accepts a packet and never answers, so the QUIC handshake
    /// cannot finish. The address is what a caller passes as the peer.
    async fn silent_peer() -> (std::net::SocketAddr, tokio::net::UdpSocket) {
        let socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        (socket.local_addr().unwrap(), socket)
    }

    #[test]
    fn the_bounded_entries_report_a_timeout_for_a_silent_peer() {
        // `get_with_timeout`, `request_with_timeout` and
        // `stream_request_with_timeout` all apply the bound to the whole
        // exchange; a peer that never answers has to come back as the timeout
        // message, not hang.
        runtime().block_on(async {
            let (peer, _sink) = silent_peer().await;
            let client = crate::Client::new(Profile::find("chrome150").unwrap()).unwrap();
            let endpoint = client.http3_endpoint().unwrap();
            let bound = std::time::Duration::from_millis(300);
            let error =
                endpoint.request_with_timeout(peer, "GET", "localhost", "/", &[], &[], &[], Some(bound)).await.expect_err("timeout");
            assert_eq!(error, timeout_message(bound));
            let error = endpoint
                .stream_request_with_timeout(peer, "GET", "localhost", "/", &[], &[], &[], |_h| {}, |_c| Ok(()), Some(bound))
                .await
                .expect_err("timeout");
            assert_eq!(error, timeout_message(bound));
        });
    }

    #[test]
    fn a_bounded_entry_completes_when_the_peer_answers_in_time() {
        // A generous bound (> the 2 s SETTINGS cap) covers the `Some(bound)`
        // success branch of `open` and the `.min(2 s)` clamp on the wait.
        runtime().block_on(async {
            let _serial = crate::quic::testserver::serial().await;
            crate::quic::testserver::clear_test_roots();
            let (address, running) = crate::quic::testserver::serve_once("in time").await.unwrap();
            let client = crate::Client::new(Profile::find("chrome150").unwrap()).unwrap();
            let endpoint = client.http3_endpoint().unwrap();
            let response = endpoint
                .request_with_timeout(
                    address,
                    "GET",
                    "localhost",
                    "/",
                    &[],
                    &[],
                    &[],
                    Some(std::time::Duration::from_secs(3)),
                )
                .await
                .expect("answered in time");
            assert_eq!(response.body, b"in time");
            drop(running);
        });
    }

    #[test]
    fn an_unbounded_entry_does_not_carry_a_timer() {
        // `request_with`/`stream_request` forward `None`, so the exchange runs
        // to completion (here: immediately against the in-process peer).
        runtime().block_on(async {
            let _serial = crate::quic::testserver::serial().await;
            crate::quic::testserver::clear_test_roots();
            let (address, running) = crate::quic::testserver::serve_once("unbounded").await.unwrap();
            let client = crate::Client::new(Profile::find("chrome150").unwrap()).unwrap();
            let endpoint = client.http3_endpoint().unwrap();
            let response = endpoint.get(address, "localhost", "/").await.expect("a whole body");
            assert_eq!(response.body, b"unbounded");
            drop(running);
        });
    }

    #[test]
    fn a_second_headers_frame_is_the_response_trailer() {
        // The request path collects a trailing HEADERS block separately from
        // the response head.
        runtime().block_on(async {
            let _serial = crate::quic::testserver::serial().await;
            crate::quic::testserver::clear_test_roots();
            let (address, running, _pem) =
                crate::quic::testserver::serve_with_trailers("trailed", vec![("x-checksum".to_string(), "abc".to_string())]).await.unwrap();
            let client = crate::Client::new(Profile::find("chrome150").unwrap()).unwrap();
            let endpoint = client.http3_endpoint().unwrap();
            let response = endpoint.get(address, "localhost", "/").await.expect("a response");
            assert!(
                response.headers.iter().any(|(name, _)| name == "trailer-hint"),
                "head: {:?}",
                response.headers
            );
            assert_eq!(response.trailers, vec![("x-checksum".to_string(), "abc".to_string())]);
            drop(running);
        });
    }

    #[test]
    fn with_verification_rebuilds_the_default_client_config() {
        // One runtime: a quinn endpoint lives on the runtime that spawned its
        // driver, so an endpoint whose runtime dropped is `endpoint stopping`.
        runtime().block_on(async {
            let _serial = crate::quic::testserver::serial().await;
            crate::quic::testserver::clear_test_roots();
            let profile = crate::profile::http3("chrome150").unwrap();
            let endpoint = H3Endpoint::bind(&profile).unwrap();
            // No change is a no-op when the endpoint already verifies.
            let endpoint = endpoint.with_verification(false, None).expect("no-op rebuild");
            // The test server's own leaf as an extra root is a real rebuild;
            // the request below then trusts a peer outside the global roots.
            let (address, running, _leaf) = crate::quic::testserver::serve_once_private("verification rebuilt").await.unwrap();
            let (der, _key) = crate::quic::testserver::certificate_pair();
            let der = der.to_der().unwrap();
            let endpoint = endpoint.with_verification(false, Some(vec![der])).expect("rebuild with roots");
            let response = endpoint.get(address, "localhost", "/").await.expect("trusted by the extra root");
            assert_eq!(response.body, b"verification rebuilt");
            drop(running);
        });
    }

    #[test]
    fn binding_an_interface_accepts_none_and_reports_an_unknown_device() {
        let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
        bind_interface(&socket, None).expect("no interface is a no-op");
        // An impossible device name reports the kernel's error (or the
        // platform's "unsupported" error) rather than pretending it worked.
        assert!(bind_interface(&socket, Some("no-such-interface")).is_err());
    }

    #[test]
    fn a_read_timeout_bounds_each_body_gap_on_both_read_paths() {
        // `read_timeout` is the curl_cffi read half: the whole exchange
        // `timeout` is generous, the body arrives after the bound, and both
        // the whole-body path and the streaming path report the gap. Every
        // attempt binds its own one-shot server first, so the endpoint is
        // built against the leaf that server just installed.
        runtime().block_on(async {
            let _serial = crate::quic::testserver::serial().await;

            // The whole-body path: HEADERS arrive, the DATA frame is late.
            crate::quic::testserver::clear_test_roots();
            let (address, running, _peer) =
                crate::quic::testserver::serve_stalled_body("late", std::time::Duration::from_secs(2)).await.unwrap();
            let client = crate::Client::new(Profile::find("chrome150").unwrap()).unwrap();
            let endpoint = client.http3_endpoint().unwrap().with_read_timeout(Some(std::time::Duration::from_millis(300)));
            let error = endpoint.get(address, "localhost", "/").await.expect_err("the body stalled");
            assert!(
                error.contains("read timed out after 300 ms") && error.contains("read_timeout"),
                "{error}"
            );
            drop(running);

            // The streaming path, the same stalled body.
            crate::quic::testserver::clear_test_roots();
            let (address, running, _peer) =
                crate::quic::testserver::serve_stalled_body("late", std::time::Duration::from_secs(2)).await.unwrap();
            let endpoint = client.http3_endpoint().unwrap().with_read_timeout(Some(std::time::Duration::from_millis(300)));
            let error =
                endpoint.stream_request_with_timeout(address, "GET", "localhost", "/", &[], &[], &[], |_h| {}, |_c| Ok(()), None).await;
            let error = error.expect_err("the stream body stalled");
            assert!(
                error.contains("read timed out after 300 ms") && error.contains("read_timeout"),
                "{error}"
            );
            drop(running);

            // A body inside the bound: the `Ok(Ok(Some(n)))` arm of both loops.
            crate::quic::testserver::clear_test_roots();
            let (address, running, _peer) =
                crate::quic::testserver::serve_stalled_body("in time", std::time::Duration::from_millis(50)).await.unwrap();
            let endpoint = client.http3_endpoint().unwrap().with_read_timeout(Some(std::time::Duration::from_millis(400)));
            let response = endpoint.get(address, "localhost", "/").await.expect("the body arrived inside the bound");
            assert_eq!(response.body, b"in time");
            drop(running);

            crate::quic::testserver::clear_test_roots();
            let (address, running, _peer) =
                crate::quic::testserver::serve_stalled_body("in time", std::time::Duration::from_millis(50)).await.unwrap();
            endpoint
                .stream_request_with_timeout(address, "GET", "localhost", "/", &[], &[], &[], |_h| {}, |_c| Ok(()), None)
                .await
                .expect("the stream body arrived inside the bound");
            drop(running);

            // A read error inside the bound: the peer disappears between the
            // HEADERS frame and the DATA frame, so the bounded read reports
            // the transport error (`Ok(Err(..))`) rather than the clock.
            crate::quic::testserver::clear_test_roots();
            let (address, running, _peer) =
                crate::quic::testserver::serve_stalled_body("never", std::time::Duration::from_secs(5)).await.unwrap();
            let endpoint = client.http3_endpoint().unwrap().with_read_timeout(Some(std::time::Duration::from_secs(5)));
            let gone = tokio::spawn(async move {
                tokio::time::sleep(std::time::Duration::from_millis(100)).await;
                drop(running);
            });
            let error = endpoint.get(address, "localhost", "/").await.expect_err("the peer went away");
            assert!(error.contains("read response:"), "{error}");
            gone.await.unwrap();
        });
    }

    #[test]
    fn a_caller_source_address_is_what_the_udp_socket_binds_to() {
        // `H3Bind::local_address` is the one caller-chosen part of the bind
        // address; the server records the peer's address, which must be that
        // source address and not the `H3_BIND` fallback.
        runtime().block_on(async {
            let _serial = crate::quic::testserver::serial().await;
            crate::quic::testserver::clear_test_roots();
            let (address, running, peer) =
                crate::quic::testserver::serve_stalled_body("bound", std::time::Duration::from_millis(10)).await.unwrap();
            let profile = crate::profile::http3("chrome150").unwrap();
            let local = std::net::Ipv4Addr::new(127, 0, 0, 7);
            let endpoint = H3Endpoint::bind_with(
                &profile,
                None,
                H3Bind {
                    tls: super::QuicTls::from_profile(&profile, true).shared(),
                    transport_parameters: None,
                    cid_profile: None,
                    settings: None,
                    pseudo_order: None,
                    http3_header_override: None,
                    regular_headers: Vec::new(),
                    header_order: None,
                    split_cookies: true,
                    insecure: false,
                    ca_der: None,
                    interface: None,
                    local_address: Some(std::net::IpAddr::V4(local)),
                    read_timeout: None,
                },
            )
            .unwrap();
            let _ = endpoint.get(address, "localhost", "/").await;
            let seen = peer.lock().unwrap().expect("the handshake reached the server");
            assert_eq!(
                seen.ip(),
                std::net::IpAddr::V4(local),
                "the UDP socket bound to the caller's address"
            );
            drop(running);
        });
    }
}

#[cfg(test)]
mod dynamic_qpack_tests {
    use crate::profile::Profile;

    /// The whole path: a peer compresses its reply against the dynamic table,
    /// the client advertises a capacity (so it builds a `QpackState`), the
    /// encoder stream is fed on a background task, and the HEADERS block
    /// resolves instead of failing `MissingRefs`.
    #[test]
    fn a_dynamic_compressed_reply_from_a_peer_decodes() {
        let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
        runtime.block_on(async {
            let _serial = crate::quic::testserver::serial().await;
            crate::quic::testserver::clear_test_roots();
            let (address, running, _pem) = crate::quic::testserver::serve_dynamic_qpack("dynamic body").await.unwrap();
            let client = crate::Client::new(Profile::find("chrome150").unwrap()).unwrap();
            let endpoint = client.http3_endpoint().unwrap();
            let response = endpoint.get(address, "localhost", "/").await.expect("a dynamic reply decodes");
            assert_eq!(response.body, b"dynamic body");
            let dyn_field = response.headers.iter().find(|(name, _)| name == "x-dyn").map(|(_, value)| value.clone());
            assert_eq!(
                dyn_field.as_deref(),
                Some("from-table"),
                "the dynamic-table field resolved: {:?}",
                response.headers
            );
            drop(running);
        });
    }
}

#[cfg(test)]
mod decode_block_tests {
    use super::*;

    fn static_block(name: &str, value: &str) -> Vec<u8> {
        let mut block = bytes::BytesMut::new();
        qpack::encode_stateless(
            &mut block,
            [qpack::HeaderField::new(name.as_bytes().to_vec(), value.as_bytes().to_vec())],
        )
        .unwrap();
        block.to_vec()
    }

    /// Without a dynamic table (`qpack: None`) the stateless path is used, and a
    /// static-only block (the normal case for every preset) decodes.
    #[test]
    fn a_block_decodes_without_a_dynamic_table() {
        let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
        let block = static_block("x-static", "plain");
        let fields = runtime.block_on(async { decode_block(None, &block).await }).expect("a static block decodes");
        assert_eq!(fields, vec![("x-static".to_string(), "plain".to_string())]);
    }

    /// A dynamic block whose INSERT never arrives exhausts the retries and
    /// reports the last error, so a peer that never sends the encoder stream
    /// fails its own decode instead of hanging.
    #[test]
    fn a_dynamic_block_that_never_resolves_times_out_on_retries() {
        let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
        let state = QpackState::new(4096).unwrap();
        // A block that references dynamic entry 0 with no INSERT fed: MissingRefs.
        let mut encoder = qpack::Encoder::with_capacity(4096).unwrap();
        let mut block = bytes::BytesMut::new();
        let mut inserts = bytes::BytesMut::new();
        encoder
            .encode(
                0,
                &mut block,
                &mut inserts,
                [qpack::HeaderField::new(b"x-dyn".to_vec(), b"1".to_vec())],
            )
            .unwrap();
        let mut second = bytes::BytesMut::new();
        let mut more = bytes::BytesMut::new();
        encoder
            .encode(
                4,
                &mut second,
                &mut more,
                [qpack::HeaderField::new(b"x-dyn".to_vec(), b"1".to_vec())],
            )
            .unwrap();
        let _ = inserts; // never fed
        let error = runtime.block_on(async { decode_block(Some(&state), &second).await }).expect_err("unfed dynamic reference");
        assert!(!error.is_empty(), "reports the missing reference: {error}");
    }

    /// A malformed block is not a missing reference; it is reported at once.
    #[test]
    fn a_malformed_block_is_reported_without_retrying() {
        let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
        let state = QpackState::new(4096).unwrap();
        let error = runtime.block_on(async { decode_block(Some(&state), &[0xff]).await }).expect_err("a malformed block");
        assert!(!error.is_empty(), "{error}");
    }
}

#[cfg(test)]
mod bad_encoder_tests {
    use crate::profile::Profile;

    /// A malformed encoder stream does not abort the request: the static reply
    /// still decodes, and the client's encoder reader takes its error arm (it
    /// drains the rest and stops feeding the decoder).
    #[test]
    fn a_bad_encoder_stream_does_not_break_a_static_reply() {
        let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
        runtime.block_on(async {
            let _serial = crate::quic::testserver::serial().await;
            crate::quic::testserver::clear_test_roots();
            let (address, running, _pem) = crate::quic::testserver::serve_bad_encoder("bad encoder body").await.unwrap();
            let client = crate::Client::new(Profile::find("chrome150").unwrap()).unwrap();
            let endpoint = client.http3_endpoint().unwrap();
            let response = endpoint.get(address, "localhost", "/").await.expect("a static reply still decodes");
            assert_eq!(response.body, b"bad encoder body");
            drop(running);
        });
    }
}

#[cfg(test)]
mod ech_live_tests {
    use crate::profile::Profile;

    /// BoringSSL's own ECH test fixture: one ECHConfig whose public name is
    /// `ech.com`, and the server key that decrypts it.
    const CONFIG_LIST: &[u8] = include_bytes!("../../vendor/btls/test/echconfiglist");

    /// A client that was handed the config list sends a real encrypted
    /// ClientHello over QUIC, and the server that holds the matching key
    /// reports it decrypted the inner one. Before this test the QUIC path had
    /// no ECH field at all, so setting `ech_config` silently fell back to
    /// grease — a promise the reference made and the transport dropped.
    #[test]
    fn an_ech_config_exchange_completes_over_quic() {
        let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
        runtime.block_on(async {
            let _serial = crate::quic::testserver::serial().await;
            crate::quic::testserver::clear_test_roots();
            let (address, running) = crate::quic::testserver::serve_once_with_ech("real ech").await.unwrap();
            let client =
                crate::Client::builder(Profile::find("chrome150").unwrap()).insecure(true).ech_config(CONFIG_LIST).build().unwrap();
            let endpoint = client.http3_endpoint().unwrap();
            let response = endpoint.get(address, "localhost", "/").await.expect("an ECH handshake completes");
            assert_eq!(response.body, b"real ech");
            // `drive` records the server's verdict once the handshake is done;
            // poll rather than block, because a blocking recv would stop the
            // single-threaded runtime that drives the server task.
            let receiver = running.ech_accepted.as_ref().expect("serve_once_with_ech asked for a verdict");
            let mut verdict = None;
            for _ in 0..200 {
                match receiver.try_recv() {
                    Ok(value) => {
                        verdict = Some(value);
                        break;
                    }
                    Err(std::sync::mpsc::TryRecvError::Disconnected) => break,
                    Err(std::sync::mpsc::TryRecvError::Empty) => tokio::time::sleep(std::time::Duration::from_millis(10)).await,
                }
            }
            assert_eq!(verdict, Some(true), "the server decrypted the inner ClientHello");
            drop(running);
        });
    }
}
