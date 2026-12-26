//! Converting between a wreq `HeaderMap` and the pair lists this crate
//! passes around. Both the regular request path and the WebSocket handshake
//! read and write a header set, and they have to agree about the order.

use wreq::header::{HeaderMap, HeaderName, HeaderValue};

pub(super) fn header_pairs(headers: &HeaderMap) -> Vec<(String, String)> {
    headers.iter().filter_map(|(name, value)| value.to_str().ok().map(|text| (name.as_str().to_string(), text.to_string()))).collect()
}

pub(super) fn write_headers(
    headers: &mut HeaderMap,
    order: &mut wreq::header::OrigHeaderMap,
    pairs: &[(String, String)],
) -> Result<(), String> {
    headers.clear();
    *order = wreq::header::OrigHeaderMap::new();
    for (name, value) in pairs {
        let header_name = HeaderName::try_from(name.as_str()).map_err(|error| error.to_string())?;
        let header_value = HeaderValue::try_from(value.as_str()).map_err(|error| error.to_string())?;
        headers.append(header_name, header_value);
        order.insert(name.clone());
    }
    Ok(())
}
