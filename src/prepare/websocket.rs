//! The WebSocket upgrade's own inputs: the caller's `ws_header` overlay,
//! its order, the ticket and compression knobs, and the merge that turns them
//! into the header list a handshake sends.
//!
//! They live apart from the request pipeline's preparation so the handshake's
//! two inputs (`Prepared::prepare`, which snapshots the list) and the
//! emulation write share one definition of what an override means.

use std::borrow::Cow;

use wreq::Emulation;

use crate::policy;

use super::overrides::Overrides;

pub(super) fn websocket_emulation(base: &Emulation, overrides: &Overrides) -> Result<Option<Emulation>, String> {
    let headers_set = overrides.websocket_headers.is_some();
    let tls_set = overrides.websocket_disable_ticket.is_some() || overrides.websocket_cert_compression.is_some();
    if !headers_set && !tls_set && overrides.websocket_header_order.is_none() {
        return Ok(None);
    }
    let mut emulation = base.clone();
    if headers_set || overrides.websocket_header_order.is_some() {
        // The override is laid over the preset's own list, not swapped for it:
        // a caller that names one header still sends the rest of the
        // fingerprint, and the caller's order applies to the result. The merge
        // is the regular path's (`policy::merge_headers` in `apply_headers`),
        // so the two spellings of "add a header" cannot disagree about whether
        // an empty value removes a name.
        let pairs = websocket_header_list(&super::headers::header_pairs(&emulation.headers), overrides)?;
        super::headers::write_headers(&mut emulation.headers, &mut emulation.orig_headers, &pairs)?;
    }
    if let Some(tls) = emulation.tls_options.as_mut() {
        if overrides.websocket_disable_ticket == Some(true) {
            tls.session_ticket = false;
        }
        if let Some(spec) = overrides.websocket_cert_compression.as_deref() {
            tls.certificate_compressors = Some(Cow::Owned(crate::profile::compress::named_list(spec)?));
        }
    }
    Ok(Some(emulation))
}

/// The header set a WebSocket upgrade sends: `regular` plus any of `regular`'s
/// own overrides, with the caller's `ws_header` merged in (`policy::
/// merge_headers`: a matching name replaces, an empty value removes, any other
/// name is appended) and `ws_header_order` applied last.
///
/// `regular` is the preset's post-override list while a client is being built,
/// and the caller's whole header set when `Prepared` is assembled. The caller's
/// pairs are validated the same way the emulation write validates them, so an
/// illegal name or value is a build error rather than a handshake that sends
/// nothing.
pub(super) fn websocket_header_list(regular: &[(String, String)], overrides: &Overrides) -> Result<Vec<(String, String)>, String> {
    let base = match overrides.websocket_headers.as_deref() {
        Some(caller) => policy::merge_headers(regular, caller),
        // An order without headers still reorders the inherited list.
        None => regular.to_vec(),
    };
    if overrides.websocket_headers.is_none() && overrides.websocket_header_order.is_none() {
        return Ok(base);
    }
    let ordered = match overrides.websocket_header_order.as_deref() {
        Some(order) => policy::order_headers(&base, order),
        None => base,
    };
    // A caller header that did not replace one of the preset's is not yet
    // written into an emulation's `HeaderMap`, so the merge alone would ship
    // an illegal pair to the handshake. Checking every name and value here
    // makes the error the client-build one.
    for (name, value) in &ordered {
        wreq::header::HeaderName::try_from(name.as_str()).map_err(|error| format!("ws_header {name:?}: {error}"))?;
        wreq::header::HeaderValue::try_from(value.as_str()).map_err(|error| format!("ws_header {name:?} value: {error}"))?;
    }
    Ok(ordered)
}
