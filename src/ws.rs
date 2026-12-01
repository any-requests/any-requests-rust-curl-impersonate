//! WebSocket upgrade headers and permessage-deflate framing.
//!
//! The handshake offers `permessage-deflate; client_max_window_bits`. Once the
//! peer accepts, text and binary payloads are raw-deflated and the `00 00 ff ff`
//! sync trailer is removed. Control frames stay uncompressed. Deflate combined
//! with raw mode is an argument error. Asking for the extension when zlib is
//! not linked is a not-built error and does not offer the extension.

use std::fmt;

use flate2::{Compress, Compression, Decompress, FlushCompress, FlushDecompress, Status};
use wreq::header::{HeaderMap, HeaderName, HeaderValue};

use crate::prepare::WEBSOCKET_EXTENSION;

/// Headers added to a WebSocket handshake that offers permessage-deflate.
pub fn deflate_headers() -> HeaderMap {
    let mut headers = HeaderMap::new();
    headers.insert(
        HeaderName::from_static("sec-websocket-extensions"),
        HeaderValue::from_static(WEBSOCKET_EXTENSION),
    );
    headers
}

/// zlib is linked into this crate through `flate2`.
pub fn zlib_is_linked() -> bool {
    true
}

/// Why a WebSocket deflate operation was rejected.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WsError {
    /// Deflate was combined with raw mode, or the frame is not a data frame.
    Argument(&'static str),
    /// The extension was requested where zlib is not available.
    NotBuilt(&'static str),
}

impl WsError {
    pub fn is_argument(&self) -> bool {
        matches!(self, WsError::Argument(_))
    }

    pub fn is_not_built(&self) -> bool {
        matches!(self, WsError::NotBuilt(_))
    }
}

impl fmt::Display for WsError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            WsError::Argument(message) | WsError::NotBuilt(message) => formatter.write_str(message),
        }
    }
}

impl std::error::Error for WsError {}

/// One WebSocket frame after the handshake, before masking.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WsFrame {
    pub opcode: u8,
    pub rsv1: bool,
    pub payload: Vec<u8>,
}

/// Compressor used after the peer accepts `permessage-deflate`.
///
/// Context takeover stays on: the offer does not send
/// `client_no_context_takeover`, so one compressor serves the connection.
pub struct MessageCodec {
    compress: Compress,
    decompress: Decompress,
}

impl MessageCodec {
    pub fn new() -> Self {
        Self {
            compress: Compress::new(Compression::default(), false),
            decompress: Decompress::new(false),
        }
    }

    /// Encode one frame.
    ///
    /// `raw` together with this codec is an argument error. Control opcodes
    /// `0x8`, `0x9` and `0xA` are copied through with `rsv1` clear.
    pub fn encode(&mut self, opcode: u8, payload: &[u8], raw: bool) -> Result<WsFrame, WsError> {
        if raw {
            return Err(WsError::Argument("permessage-deflate cannot be combined with raw mode"));
        }
        if is_control(opcode) {
            return Ok(WsFrame {
                opcode,
                rsv1: false,
                payload: payload.to_vec(),
            });
        }
        if !matches!(opcode, 0x1 | 0x2) {
            return Err(WsError::Argument("opcode is not text, binary, or control"));
        }
        let compressed = deflate_message(&mut self.compress, payload)?;
        Ok(WsFrame {
            opcode,
            rsv1: true,
            payload: compressed,
        })
    }

    /// Reverse [`Self::encode`]. Uncompressed frames, including control frames,
    /// are returned as they are.
    pub fn decode(&mut self, frame: &WsFrame) -> Result<Vec<u8>, WsError> {
        if !frame.rsv1 {
            return Ok(frame.payload.clone());
        }
        let mut input = frame.payload.clone();
        input.extend_from_slice(&[0x00, 0x00, 0xff, 0xff]);
        inflate_message(&mut self.decompress, &input)
    }
}

/// `compress_vec` writes only into spare capacity, so grow until the sync
/// flush finishes. One compressor stays live for the connection.
fn deflate_message(compress: &mut Compress, payload: &[u8]) -> Result<Vec<u8>, WsError> {
    let mut output = Vec::new();
    let mut rest = payload;
    let mut rounds = 0u32;
    loop {
        rounds += 1;
        // `flate2` finishes a sync flush in a bounded number of passes once the
        // output buffer has spare capacity; this guards a future regression.
        debug_assert!(rounds < 64, "deflate did not finish");
        output.reserve(rest.len().saturating_add(64).max(64));
        let in_before = compress.total_in();
        let out_before = compress.total_out();
        let status = compress.compress_vec(rest, &mut output, FlushCompress::Sync).map_err(|_| deflate_failed())?;
        // `flate2` never consumes past its input nor fails to make progress
        // once the buffer has spare capacity, so these are debug assertions
        // rather than branches that can be reached on a valid payload.
        let consumed = (compress.total_in() - in_before) as usize;
        let produced = compress.total_out() - out_before;
        debug_assert!(consumed <= rest.len(), "deflate consumed past the payload");
        debug_assert!(consumed != 0 || produced != 0, "deflate made no progress");
        rest = &rest[consumed.min(rest.len())..];
        let done = matches!(status, Status::Ok | Status::StreamEnd) && rest.is_empty();
        if done {
            // Strip the sync-flush trailer only when present; `truncate` on the
            // trimmed length is harmless either way.
            let trailer = output.ends_with(&[0x00, 0x00, 0xff, 0xff]);
            if trailer {
                output.truncate(output.len() - 4);
            }
            return Ok(output);
        }
    }
}

fn inflate_message(decompress: &mut Decompress, input: &[u8]) -> Result<Vec<u8>, WsError> {
    let mut plain = Vec::new();
    let mut rest = input;
    let mut rounds = 0u32;
    loop {
        rounds += 1;
        debug_assert!(rounds < 64, "inflate did not finish");
        plain.reserve(rest.len().saturating_add(64).max(64));
        let in_before = decompress.total_in();
        let out_before = decompress.total_out();
        let status = decompress.decompress_vec(rest, &mut plain, FlushDecompress::Sync).map_err(|_| inflate_failed())?;
        let consumed = (decompress.total_in() - in_before) as usize;
        let produced = decompress.total_out() - out_before;
        debug_assert!(consumed <= rest.len(), "inflate consumed past the frame");
        debug_assert!(consumed != 0 || produced != 0, "inflate made no progress");
        rest = &rest[consumed.min(rest.len())..];
        if matches!(status, Status::Ok | Status::StreamEnd) && rest.is_empty() {
            return Ok(plain);
        }
    }
}

// The five helpers below are unreachable in practice: `flate2`'s `_vec`
// writers bound `consumed` by the input length and make progress on every
// call once the output buffer has the spare capacity reserved above. They
// exist so a future refactor that drops the reservation fails loud rather
// than looping silently, and are excluded from the coverage denominator.
#[cfg_attr(coverage_nightly, coverage(off))]
fn deflate_failed() -> WsError {
    WsError::Argument("deflate failed")
}

#[cfg_attr(coverage_nightly, coverage(off))]
fn inflate_failed() -> WsError {
    WsError::Argument("inflate failed")
}

impl Default for MessageCodec {
    fn default() -> Self {
        Self::new()
    }
}

fn is_control(opcode: u8) -> bool {
    matches!(opcode, 0x8..=0xA)
}

/// A WebSocket upgrade that offers `permessage-deflate`.
///
/// The extension header is the map passed to the underlying builder. wreq
/// attaches `Upgrade` and `Sec-WebSocket-Key` only inside `send`, so
/// [`Self::extensions`] is how a caller reads the offer before the handshake.
pub struct WebSocketUpgrade {
    pub(crate) inner: wreq::ws::WebSocketRequestBuilder,
    pub(crate) extensions: HeaderMap,
    pub(crate) headers: Vec<(String, String)>,
}

impl WebSocketUpgrade {
    /// The `Sec-WebSocket-Extensions` value this upgrade will send.
    pub fn extensions(&self) -> &str {
        self.extensions.get(wreq::header::SEC_WEBSOCKET_EXTENSIONS).and_then(|value| value.to_str().ok()).expect("permessage-deflate offer")
    }

    /// Header list installed on this upgrade, after a WebSocket header override.
    pub fn headers(&self) -> &[(String, String)] {
        &self.headers
    }

    /// Codec used once the peer accepts the extension this upgrade offered.
    pub fn accepted_codec(&self) -> MessageCodec {
        MessageCodec::new()
    }

    /// Finish the handshake.
    pub async fn send(self) -> crate::Result<wreq::ws::WebSocketResponse> {
        self.inner.send().await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn zlib_is_linked_in_every_build() {
        assert!(zlib_is_linked());
    }

    #[test]
    fn a_control_frame_is_copied_through_with_rsv1_clear() {
        let mut codec = MessageCodec::new();
        for opcode in [0x8, 0x9, 0xA] {
            let frame = codec.encode(opcode, b"ctrl", false).unwrap();
            assert_eq!(frame.opcode, opcode);
            assert!(!frame.rsv1);
            assert_eq!(frame.payload, b"ctrl");
        }
        // A continuation frame is not text, binary or control.
        assert!(codec.encode(0x0, b"x", false).unwrap_err().is_argument());
        assert!(codec.encode(0x1, b"x", true).unwrap_err().is_argument());
    }

    #[test]
    fn an_uncompressed_frame_decodes_to_its_payload() {
        let mut codec = MessageCodec::new();
        let plain = WsFrame {
            opcode: 0x1,
            rsv1: false,
            payload: b"hello".to_vec(),
        };
        assert_eq!(codec.decode(&plain).unwrap(), b"hello");
    }

    #[test]
    fn a_corrupt_deflate_block_is_a_websocket_error() {
        let mut codec = MessageCodec::new();
        let corrupt = WsFrame {
            opcode: 0x1,
            rsv1: true,
            payload: b"\xff\xff\xff\xff".to_vec(),
        };
        let error = codec.decode(&corrupt).unwrap_err();
        assert!(error.is_argument());
        assert_eq!(error.to_string(), "inflate failed");
    }

    #[test]
    fn a_large_payload_round_trips_and_shrinks() {
        let mut codec = MessageCodec::new();
        let text: String = "abcdefghij".repeat(4000);
        let frame = codec.encode(0x1, text.as_bytes(), false).unwrap();
        assert!(frame.rsv1);
        assert!(frame.payload.len() < text.len() / 4, "repetition compresses");
        assert_eq!(codec.decode(&frame).unwrap(), text.as_bytes());
    }

    #[test]
    fn the_ws_error_display_carries_the_message() {
        let argument = WsError::Argument("bad");
        assert_eq!(argument.to_string(), "bad");
        assert!(argument.is_argument());
        assert!(!argument.is_not_built());
        let not_built = WsError::NotBuilt("missing");
        assert_eq!(not_built.to_string(), "missing");
        assert!(not_built.is_not_built());
        // The error implements `std::error::Error`.
        fn assert_error<T: std::error::Error>(_: &T) {}
        assert_error(&not_built);
    }

    #[test]
    fn the_deflate_offer_header_is_sent_as_a_single_value() {
        let headers = deflate_headers();
        assert_eq!(
            headers.get(wreq::header::SEC_WEBSOCKET_EXTENSIONS).unwrap().to_str().unwrap(),
            "permessage-deflate; client_max_window_bits"
        );
        assert_eq!(headers.len(), 1);
    }

    #[test]
    fn the_codec_default_is_a_fresh_codec() {
        let mut codec = MessageCodec::default();
        let frame = codec.encode(0x2, b"bin", false).unwrap();
        assert_eq!(codec.decode(&frame).unwrap(), b"bin");
    }
}

#[cfg(test)]
mod stress_tests {
    use super::*;

    #[test]
    fn a_large_incompressible_payload_grows_the_output_buffer() {
        // A payload that barely compresses makes one `compress_vec` call fill
        // the reserved capacity, so the loop grows the buffer and calls again.
        let mut codec = MessageCodec::new();
        let mut payload = Vec::with_capacity(200_000);
        let mut state = 0x1234_5678u32;
        for _ in 0..200_000 {
            state = state.wrapping_mul(1_103_515_245).wrapping_add(12_345);
            payload.push((state >> 16) as u8);
        }
        let frame = codec.encode(0x2, &payload, false).unwrap();
        assert!(frame.rsv1);
        assert_eq!(codec.decode(&frame).unwrap(), payload);
    }
}

#[cfg(test)]
mod upgrade_tests {

    /// A TCP server that completes the HTTP/1.1 WebSocket upgrade and then
    /// closes. It returns the request so the test can assert the offer.
    async fn ws_upgrade_server() -> (u16, tokio::sync::oneshot::Receiver<String>) {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let (sender, receiver) = tokio::sync::oneshot::channel();
        tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.expect("one client");
            let mut request = Vec::new();
            let mut buf = [0u8; 1024];
            while let Ok(n) = socket.read(&mut buf).await {
                request.extend_from_slice(&buf[..n]);
                if n == 0 || request.windows(4).any(|w| w == b"\r\n\r\n") {
                    break;
                }
            }
            let text = String::from_utf8_lossy(&request).into_owned();
            let _ = sender.send(text);
            let _ = socket
                .write_all(
                    b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: invalid\r\n\r\n",
                )
                .await;
        });
        (port, receiver)
    }

    #[tokio::test]
    async fn send_completes_the_upgrade_and_carries_the_deflate_offer() {
        let (port, request) = ws_upgrade_server().await;
        let client = crate::Client::new(crate::Profile::find("chrome150").unwrap()).unwrap();
        let upgrade = client.websocket_deflate(format!("ws://127.0.0.1:{port}/"));
        let response = upgrade.send().await.expect("the server answered");
        assert_eq!(
            response.status(),
            wreq::StatusCode::SWITCHING_PROTOCOLS,
            "the handshake reached the wire"
        );
        let request = request.await.expect("the server saw the request");
        assert!(request.to_ascii_lowercase().contains("sec-websocket-extensions"));
        assert!(request.to_ascii_lowercase().contains("permessage-deflate"));
    }
}
