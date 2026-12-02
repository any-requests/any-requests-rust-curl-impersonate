//! Minimal `hex` replacement: the two functions the vendored btls tests call.
//!
//! btls's tests do not inspect the encoding beyond round-tripping byte strings,
//! so this implements only `encode` and `decode` and keeps the shape the tests
//! bind (`hex::FromHex` style free functions).

/// Encode bytes as lowercase hex.
pub fn encode<T: AsRef<[u8]>>(data: T) -> String {
    let mut out = String::with_capacity(data.as_ref().len() * 2);
    for byte in data.as_ref() {
        out.push(char::from(b"0123456789abcdef"[(byte >> 4) as usize]));
        out.push(char::from(b"0123456789abcdef"[(byte & 0x0f) as usize]));
    }
    out
}

/// Decode lowercase or uppercase hex, returning an error message on bad input.
pub fn decode<T: AsRef<[u8]>>(data: T) -> Result<Vec<u8>, String> {
    let bytes = data.as_ref();
    if bytes.len() % 2 != 0 {
        return Err("hex string has an odd length".to_string());
    }
    let mut out = Vec::with_capacity(bytes.len() / 2);
    for pair in bytes.chunks(2) {
        let high = hex_digit(pair[0])?;
        let low = hex_digit(pair[1])?;
        out.push(high << 4 | low);
    }
    Ok(out)
}

fn hex_digit(byte: u8) -> Result<u8, String> {
    match byte {
        b'0'..=b'9' => Ok(byte - b'0'),
        b'a'..=b'f' => Ok(byte - b'a' + 10),
        b'A'..=b'F' => Ok(byte - b'A' + 10),
        _ => Err(format!("hex string contains {:?}", byte as char)),
    }
}

/// The trait the btls tests bind (`use hex::FromHex;`).
///
/// `FromHex::from_hex` is their only use, so it is the only method here.
pub trait FromHex: Sized {
    type Error;
    fn from_hex<T: AsRef<[u8]>>(hex: T) -> Result<Self, Self::Error>;
}

impl FromHex for Vec<u8> {
    type Error = String;

    fn from_hex<T: AsRef<[u8]>>(hex: T) -> Result<Self, Self::Error> {
        decode(hex)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trips_and_rejects_bad_input() {
        assert_eq!(encode([0xde, 0xad, 0xbe, 0xef]), "deadbeef");
        assert_eq!(decode("DEADBEEF").unwrap(), vec![0xde, 0xad, 0xbe, 0xef]);
        assert!(decode("abc").is_err());
        assert!(decode("zz").is_err());
        assert_eq!(Vec::<u8>::from_hex("ff").unwrap(), vec![0xff]);
    }
}
