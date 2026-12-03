//! curl_cffi's `http_version="v3"` (CURL_HTTP_VERSION_V3) versus `"v3only"`.
//!
//! `v3` tries QUIC and falls back to the handle's HTTP/2-or-1.1 path when it
//! cannot connect; `v3only` reports the QUIC failure. This port has no UDP
//! listener, so both cases are observable without a network.

use std::ffi::{CStr, CString};
use std::os::raw::c_char;

fn take(pointer: *mut c_char) -> serde_json::Value {
    assert!(!pointer.is_null());
    // SAFETY: the library owns the string and it is NUL-terminated JSON.
    let text = unsafe { CStr::from_ptr(pointer) }.to_str().unwrap().to_string();
    unsafe { rust_curl_impersonate_ffi::rci_string_free(pointer) };
    serde_json::from_str(&text).unwrap()
}

fn request(option: &str, url: &str) -> serde_json::Value {
    use rust_curl_impersonate_ffi::{rci_client_free, rci_client_new_with_options, rci_request_with_options};
    let handle = rci_client_new_with_options(
        c"chrome150".as_ptr(),
        CString::new(r#"{"timeout_ms":800}"#).unwrap().as_ptr(),
    );
    assert!(!handle.is_null());
    let reply = rci_request_with_options(
        handle,
        c"GET".as_ptr(),
        CString::new(url).unwrap().as_ptr(),
        CString::new(option).unwrap().as_ptr(),
    );
    let value = take(reply);
    rci_client_free(handle);
    value
}

#[test]
fn v3_falls_back_to_tcp_when_quic_cannot_connect() {
    // 127.0.0.1:1 refuses TCP as well, so the fallback path's own error is
    // the one reported: it is not the HTTP/3 QUIC error.
    let value = request(r#"{"http3":{"addr":"127.0.0.1:1","path":"/","fallback":true}}"#,
                        "http://127.0.0.1:1/nope");
    let error = value["error"].as_str().unwrap_or_default();
    assert!(!error.is_empty(), "{value}");
    assert!(!error.contains("HTTP/3"), "fell back, so not the QUIC error: {error}");
}

#[test]
fn v3only_reports_the_quic_failure() {
    let value = request(r#"{"http3":{"addr":"127.0.0.1:1","path":"/"}}"#,
                        "http://127.0.0.1:1/nope");
    assert!(value["error"].is_string(), "{value}");
    assert!(value.get("status").is_none(), "a strict QUIC request has no response: {value}");
}
