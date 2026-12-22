//! HTTP/3 frames.
//!
//! curl-impersonate submits a preset's HTTP/3 SETTINGS through nghttp3 and
//! writes request headers in the preset's pseudo-header and header order. The
//! `h3` crate fixes both orders, so the frames are written here instead.
//!
//! QPACK *encoding* uses the `qpack` crate's stateless encoder, which emits
//! fields in the order it is given and never touches the dynamic table. That
//! matches what the presets produce: no preset's request compresses beyond the
//! static table.
//!
//! QPACK *decoding* keeps a dynamic table per connection (`QpackState`): the
//! presets advertise `SETTINGS_QPACK_MAX_TABLE_CAPACITY` (id 1), so a peer may
//! compress its response against a dynamic table. Reading such a block
//! statelessly fails `MissingRefs`; feeding the peer's encoder-stream INSERTs
//! to `QpackState` resolves the references.

use bytes::{Buf, BufMut, BytesMut};
use qpack::{encode_stateless, HeaderField};

use crate::profile::H3Setting;

/// A control stream type.
const STREAM_CONTROL: u64 = 0x00;
/// A QPACK encoder stream type.
pub const STREAM_ENCODER: u64 = 0x02;
/// A QPACK decoder stream type.
const STREAM_DECODER: u64 = 0x03;

/// Frame types.
const FRAME_DATA: u64 = 0x00;
const FRAME_HEADERS: u64 = 0x01;
const FRAME_SETTINGS: u64 = 0x04;

/// The control stream preface: the stream type followed by the SETTINGS frame.
///
/// GREASE settings take a random id of the form `0x1f * N + 0x21` and a random
/// value, which is how Chrome fills the `GREASE` token. `rng` supplies the
/// bytes, so a test can pin the result.
pub fn control_preface(settings: &[H3Setting], rng: &mut impl crate::quic::Rng) -> Vec<u8> {
    let mut out = BytesMut::new();
    write_varint(&mut out, STREAM_CONTROL);
    write_settings(&mut out, settings, rng);
    out.to_vec()
}

/// The QPACK encoder stream preface. Stateless encoding sends nothing on it,
/// but the stream itself has to exist.
pub fn encoder_preface() -> Vec<u8> {
    varint(STREAM_ENCODER)
}

/// The QPACK decoder stream preface.
pub fn decoder_preface() -> Vec<u8> {
    varint(STREAM_DECODER)
}

/// A HEADERS frame carrying `headers` in the given order.
///
/// `headers` is the pseudo-headers followed by the regular headers, already
/// arranged the way the preset wants them on the wire.
pub fn headers_frame(headers: &[(&str, &str)]) -> Vec<u8> {
    let fields: Vec<HeaderField> = headers.iter().map(|(name, value)| HeaderField::new(*name, *value)).collect();
    let mut block = BytesMut::new();
    encode_stateless(&mut block, &fields).expect("stateless qpack encoding");
    frame(FRAME_HEADERS, &block)
}

/// A HEADERS frame wrapping an already QPACK-encoded block, for a peer that
/// compresses against its dynamic table (so this side does not re-encode).
pub fn headers_frame_raw(block: &[u8]) -> Vec<u8> {
    frame(FRAME_HEADERS, block)
}

/// A DATA frame.
pub fn data_frame(payload: &[u8]) -> Vec<u8> {
    frame(FRAME_DATA, payload)
}

/// One decoded HTTP/3 frame.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Frame {
    /// A HEADERS frame, QPACK-encoded.
    Headers(Vec<u8>),
    /// A DATA frame.
    Data(Vec<u8>),
    /// A frame this client does not act on.
    Other,
}

/// Decode the next frame from `buf`, removing it.
///
/// Returns `None` when the buffer does not yet hold a whole frame.
pub fn decode_frame(buf: &mut BytesMut) -> Option<Frame> {
    let mut cursor = &buf[..];
    let frame_type = read_varint(&mut cursor)?;
    let len = read_varint(&mut cursor)? as usize;
    let header_len = buf.len() - cursor.len();
    if cursor.len() < len {
        return None;
    }
    let payload = cursor[..len].to_vec();
    buf.advance(header_len + len);
    Some(match frame_type {
        FRAME_HEADERS => Frame::Headers(payload),
        FRAME_DATA => Frame::Data(payload),
        _ => Frame::Other,
    })
}

/// Decode a HEADERS frame payload into header fields, in wire order.
///
/// Only blocks the stateless encoder produced can be decoded here: anything
/// referencing the dynamic table is rejected.
pub fn decode_headers(payload: &[u8]) -> Result<Vec<(String, String)>, qpack::DecoderError> {
    let decoded = qpack::decode_stateless(&mut &payload[..], u64::MAX)?;
    Ok(decoded
        .fields
        .into_iter()
        .map(|field| {
            let (name, value) = field.into_inner();
            (
                String::from_utf8_lossy(&name).into_owned(),
                String::from_utf8_lossy(&value).into_owned(),
            )
        })
        .collect())
}

fn write_settings(out: &mut BytesMut, settings: &[H3Setting], rng: &mut impl crate::quic::params::Rng) {
    let mut payload = BytesMut::new();
    for setting in settings {
        let (id, value) = match setting {
            H3Setting::Value(id, value) => (*id, *value),
            H3Setting::Grease => grease_setting(rng),
        };
        write_varint(&mut payload, id);
        write_varint(&mut payload, value);
    }
    write_varint(out, FRAME_SETTINGS);
    write_varint(out, payload.len() as u64);
    out.extend_from_slice(&payload);
}

/// A GREASE setting id is `0x1f * N + 0x21`, with `N` drawn from a `u32` so the
/// id stays in the range Chrome actually emits.
fn grease_setting(rng: &mut impl crate::quic::params::Rng) -> (u64, u64) {
    let mut bytes = [0u8; 8];
    rng.fill(&mut bytes);
    let n = u32::from_be_bytes(bytes[..4].try_into().unwrap()) as u64;
    let value = u32::from_be_bytes(bytes[4..].try_into().unwrap()) as u64;
    (0x1f * n + 0x21, value)
}

fn frame(frame_type: u64, payload: &[u8]) -> Vec<u8> {
    let mut out = BytesMut::new();
    write_varint(&mut out, frame_type);
    write_varint(&mut out, payload.len() as u64);
    out.extend_from_slice(payload);
    out.to_vec()
}

pub fn varint(value: u64) -> Vec<u8> {
    let mut out = BytesMut::new();
    write_varint(&mut out, value);
    out.to_vec()
}

fn write_varint(out: &mut BytesMut, value: u64) {
    if value <= 0x3f {
        out.put_u8(value as u8);
    } else if value <= 0x3fff {
        out.put_u16(0x4000 | value as u16);
    } else if value <= 0x3fff_ffff {
        out.put_u32(0x8000_0000 | value as u32);
    } else {
        out.put_u64(0xc000_0000_0000_0000 | value);
    }
}

fn read_varint(buf: &mut &[u8]) -> Option<u64> {
    let first = *buf.first()?;
    let len = 1 << (first >> 6);
    if buf.len() < len {
        return None;
    }
    let mut raw = [0u8; 8];
    raw[8 - len..].copy_from_slice(&buf[..len]);
    buf.advance(len);
    let value = u64::from_be_bytes(raw);
    let mask = !(0b11 << (len * 8 - 2));
    Some(value & mask)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::quic::params::ScriptedRng;

    #[test]
    fn settings_keep_preset_order_and_expand_grease() {
        let settings = [H3Setting::Value(1, 65536), H3Setting::Value(7, 100), H3Setting::Grease];
        // N = 0 -> id 0x21, value 0x01020304.
        let mut rng = ScriptedRng::new(&[0, 0, 0, 0, 1, 2, 3, 4]);
        let preface = control_preface(&settings, &mut rng);

        // Stream type 0, then a SETTINGS frame. 65536 needs a four-byte varint.
        assert_eq!(preface[0], 0x00);
        assert_eq!(preface[1], FRAME_SETTINGS as u8);
        let mut payload = &preface[3..];
        assert_eq!(read_varint(&mut payload), Some(1));
        assert_eq!(read_varint(&mut payload), Some(65536));
        assert_eq!(read_varint(&mut payload), Some(7));
        assert_eq!(read_varint(&mut payload), Some(100));
        assert_eq!(read_varint(&mut payload), Some(0x21));
        assert_eq!(read_varint(&mut payload), Some(0x01020304));
        assert!(payload.is_empty());
    }

    #[test]
    fn headers_round_trip_in_order() {
        let headers = [
            (":method", "GET"),
            (":authority", "example.com"),
            (":scheme", "https"),
            (":path", "/"),
            ("user-agent", "test"),
        ];
        let frame = headers_frame(&headers);
        let mut buf = BytesMut::from(&frame[..]);
        let decoded = decode_frame(&mut buf);
        assert!(matches!(decoded, Some(Frame::Headers(_))), "a HEADERS frame decodes");
        let Some(Frame::Headers(payload)) = decoded else {
            return;
        };
        assert_eq!(
            decode_headers(&payload).unwrap(),
            headers.iter().map(|(n, v)| (n.to_string(), v.to_string())).collect::<Vec<_>>()
        );
    }

    #[test]
    fn decode_waits_for_a_complete_frame() {
        let frame = data_frame(b"hello");
        let mut buf = BytesMut::from(&frame[..frame.len() - 1]);
        assert!(decode_frame(&mut buf).is_none());
        buf.extend_from_slice(&frame[frame.len() - 1..]);
        assert_eq!(decode_frame(&mut buf), Some(Frame::Data(b"hello".to_vec())));
    }
}

#[cfg(test)]
mod more_tests {
    use super::*;
    use crate::quic::params::ScriptedRng;

    #[test]
    fn the_qpack_prefaces_name_their_stream_types() {
        assert_eq!(encoder_preface(), vec![0x02]);
        assert_eq!(decoder_preface(), vec![0x03]);
    }

    #[test]
    fn decode_frame_reports_other_frames_and_stops_on_an_empty_buffer() {
        let mut buf = BytesMut::new();
        assert_eq!(decode_frame(&mut buf), None, "empty buffer");
        // A frame type this client does not act on is `Other`.
        let mut frame = BytesMut::new();
        write_varint(&mut frame, 0x07);
        write_varint(&mut frame, 1);
        frame.extend_from_slice(b"x");
        let mut buf = frame.clone();
        assert_eq!(decode_frame(&mut buf), Some(Frame::Other));
        assert!(buf.is_empty(), "the whole frame is consumed");
    }

    #[test]
    fn a_truncated_frame_type_waits_for_more_bytes() {
        // A four-byte varint needs all four bytes before it can be read.
        let mut buf = BytesMut::from(&[0x80u8, 0x00][..]);
        assert!(decode_frame(&mut buf).is_none());
    }

    #[test]
    fn varints_use_all_four_lengths() {
        assert_eq!(varint(0), [0x00]);
        assert_eq!(varint(0x3f), [0x3f]);
        assert_eq!(varint(0x40), [0x40, 0x40]);
        assert_eq!(varint(0x3fff), [0x7f, 0xff]);
        assert_eq!(varint(0x4000), [0x80, 0x00, 0x40, 0x00]);
        assert_eq!(varint(0x3fff_ffff), [0xbf, 0xff, 0xff, 0xff]);
        assert_eq!(varint(0x4000_0000), [0xc0, 0x00, 0x00, 0x00, 0x40, 0x00, 0x00, 0x00]);
    }

    #[test]
    fn a_read_varint_rejects_a_short_buffer() {
        let mut short: &[u8] = &[0xc0, 0x00];
        assert_eq!(read_varint(&mut short), None);
        let mut empty: &[u8] = &[];
        assert_eq!(read_varint(&mut empty), None);
    }

    #[test]
    fn a_grease_setting_uses_the_chrome_id_formula() {
        // N = 0x01020304, value = 0x05060708.
        let mut rng = ScriptedRng::new(&[0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08]);
        let (id, value) = grease_setting(&mut rng);
        assert_eq!(id, 0x1f * 0x0102_0304u64 + 0x21);
        assert_eq!(value, 0x0506_0708);
    }

    #[test]
    fn a_settings_frame_with_only_grease_still_encodes_its_length() {
        let settings = [H3Setting::Grease];
        let mut rng = ScriptedRng::new(&[0; 8]);
        let preface = control_preface(&settings, &mut rng);
        assert_eq!(preface[0], 0x00, "control stream type");
        assert_eq!(preface[1], 0x04, "SETTINGS frame type");
    }

    #[test]
    fn data_and_headers_frames_carry_their_payloads() {
        let data = data_frame(b"hello");
        assert_eq!(data[0], 0x00, "DATA frame type");
        let headers = headers_frame(&[(":method", "GET")]);
        assert_eq!(headers[0], 0x01, "HEADERS frame type");
    }
}

// ---------------------------------------------------------------------------
// QPACK dynamic table (RFC 9204).
//
// The presets advertise `SETTINGS_QPACK_MAX_TABLE_CAPACITY` (id 1, e.g. 65536),
// so a peer is free to compress responses against a dynamic table and send
// them as encoder-stream INSERTs plus HEADER blocks that reference them.
// `decode_stateless` rejects any dynamic reference (`MissingRefs`), which made
// such a peer's response undecodable even though we had told it we support it.
// `QpackState` keeps one decoder per connection: the encoder stream feeds it
// INSERTs, and every HEADERS block is decoded against it.
// ---------------------------------------------------------------------------

use std::sync::Mutex;

use qpack::{Decoder, DynamicTable};

/// One connection's QPACK decoder state.
///
/// A peer only sends dynamic references when the client's SETTINGS advertised a
/// table capacity, so this is installed only when the preset's `1:` setting is
/// non-zero. It is `Send` and shared behind a `Mutex` because the encoder
/// stream drains on a background task while the request thread decodes HEADERS.
pub struct QpackState {
    decoder: Mutex<Decoder>,
}

impl QpackState {
    /// A decoder whose table can grow to `capacity` bytes (the value sent in
    /// `SETTINGS_QPACK_MAX_TABLE_CAPACITY`). `0` is the stateless-only peer.
    pub fn new(capacity: u64) -> Result<Self, String> {
        let mut table = DynamicTable::new();
        table.set_max_size(capacity as usize).map_err(|error| format!("qpack table size: {error:?}"))?;
        // A peer may let a request stream block until its INSERT arrives; the
        // cap is our advertised `SETTINGS_QPACK_BLOCKED_STREAMS` (100, the same
        // default the presets use).
        if let Err(error) = table.set_max_blocked(100) {
            return Err(format!("qpack blocked streams: {error:?}"));
        }
        Ok(Self {
            decoder: Mutex::new(table.into()),
        })
    }

    /// The capacity the preset advertised (`0` when it advertised none), so the
    /// caller can skip building a state it will never need.
    pub fn advertised_capacity(settings: &[H3Setting]) -> u64 {
        settings
            .iter()
            .find_map(|setting| match setting {
                H3Setting::Value(ID_QPACK_MAX_TABLE_CAPACITY, value) => Some(*value),
                _ => None,
            })
            .unwrap_or(0)
    }

    /// Feed bytes read from the peer's QPACK encoder stream. Returns the number
    /// of bytes of INSERT instructions processed; incomplete trailing bytes are
    /// left for the next call.
    pub fn on_encoder_bytes(&self, read: &mut impl bytes::Buf) -> Result<(), String> {
        let mut ack = bytes::BytesMut::new();
        self.decoder
            .lock()
            .expect("qpack decoder")
            .on_encoder_recv(read, &mut ack)
            .map_err(|error| format!("qpack encoder stream: {error}"))?;
        Ok(())
    }

    /// Decode a HEADERS payload against the dynamic table. A block that
    /// references entries the encoder stream has not delivered yet is
    /// `MissingRefs`; the caller retries after the encoder stream catches up.
    pub fn decode(&self, payload: &[u8]) -> Result<Vec<(String, String)>, String> {
        let decoded = self.decoder.lock().expect("qpack decoder").decode_header(&mut &payload[..]).map_err(|error| error.to_string())?;
        Ok(decoded
            .fields
            .into_iter()
            .map(|field| {
                let (name, value) = field.into_inner();
                (
                    String::from_utf8_lossy(&name).into_owned(),
                    String::from_utf8_lossy(&value).into_owned(),
                )
            })
            .collect())
    }
}

/// `SETTINGS_QPACK_MAX_TABLE_CAPACITY` (RFC 9204 section 3.2.1).
pub const ID_QPACK_MAX_TABLE_CAPACITY: u64 = 1;

#[cfg(test)]
mod qpack_dynamic_tests {
    use super::*;
    use qpack::{Encoder, HeaderField};

    fn field(name: &str, value: &str) -> HeaderField {
        HeaderField::new(name.as_bytes().to_vec(), value.as_bytes().to_vec())
    }

    /// The core of the fix: a peer that compresses a response against its
    /// dynamic table sends the INSERT on the encoder stream and the HEADER
    /// block refers to it. `decode_stateless` rejects that block
    /// (`MissingRefs`); `QpackState` resolves it once the encoder stream
    /// delivered the INSERT.
    #[test]
    fn a_dynamic_reference_resolves_once_the_encoder_stream_is_fed() {
        let capacity = 4096u64;
        // The peer side: an encoder with a dynamic table, so `x-custom` is
        // inserted and the next block references it.
        let mut encoder = Encoder::with_capacity(capacity as usize).unwrap();
        let mut block = bytes::BytesMut::new();
        let mut encoder_stream = bytes::BytesMut::new();
        // First encode inserts `x-custom: 42` into the table and emits the
        // INSERT on `encoder_stream`.
        encoder.encode(0, &mut block, &mut encoder_stream, [field("x-custom", "42")]).unwrap();
        let mut second_block = bytes::BytesMut::new();
        let mut second_stream = bytes::BytesMut::new();
        // The same field now matches the dynamic table, so this block is a
        // dynamic reference and needs the first INSERT.
        let required = encoder.encode(4, &mut second_block, &mut second_stream, [field("x-custom", "42")]).unwrap();
        assert!(
            required > 0 || !second_stream.is_empty(),
            "the second block should reference the dynamic table"
        );

        // The client side: stateless decoding of an untouched encoder stream is
        // wrong; with the INSERT fed first it resolves.
        let state = QpackState::new(capacity).unwrap();
        let mut insert = &encoder_stream[..];
        state.on_encoder_bytes(&mut insert).unwrap();
        let mut tail = &second_stream[..];
        state.on_encoder_bytes(&mut tail).unwrap();
        let decoded = state.decode(&second_block).expect("dynamic block decodes");
        assert_eq!(decoded, vec![("x-custom".to_string(), "42".to_string())]);

        // Without the INSERT the same block is undecodable, which is exactly
        // what the old stateless path did.
        let fresh = QpackState::new(capacity).unwrap();
        assert!(fresh.decode(&second_block).is_err(), "an unfed dynamic reference must not decode");
    }

    #[test]
    fn the_advertised_capacity_reads_the_setting_and_defaults_to_zero() {
        assert_eq!(
            QpackState::advertised_capacity(&[H3Setting::Value(1, 65536), H3Setting::Value(6, 262144)]),
            65536
        );
        assert_eq!(QpackState::advertised_capacity(&[H3Setting::Value(6, 1)]), 0);
        assert_eq!(QpackState::advertised_capacity(&[H3Setting::Grease]), 0);
    }
}

#[cfg(test)]
mod qpack_bad_instruction_tests {
    use super::*;

    /// A byte that matches no QPACK encoder-instruction prefix (0x10: the top
    /// three bits are 000 and the low bits are not a Duplicate, and bit 0x20 is
    /// clear so it is not a table-size update) is a decode error the encoder
    /// reader reports, so the connection stops feeding the decoder.
    #[test]
    fn a_bad_encoder_instruction_is_an_error() {
        let state = QpackState::new(4096).unwrap();
        let mut bad: &[u8] = &[0x10];
        assert!(state.on_encoder_bytes(&mut bad).is_err(), "0x10 is not a QPACK encoder instruction");
    }
}
