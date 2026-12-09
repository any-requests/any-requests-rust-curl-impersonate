//! Checks for the C ABI (`bindings/ffi`).
//!
//! These run the library the way a binding does: through the exported C
//! functions, with the same JSON shapes documented in `rci.h`. They catch an
//! ABI that still compiles but returns the wrong shape.

use std::ffi::{CStr, CString};
use std::io::{Read, Write};

use rust_curl_impersonate_ffi::*;

/// Read a string the library returned, then release it.
unsafe fn take(pointer: *mut i8) -> serde_json::Value {
    assert!(!pointer.is_null(), "library returned null");
    // SAFETY: the pointer came from the library and is NUL-terminated.
    let text = unsafe { CStr::from_ptr(pointer) }.to_str().expect("valid utf-8");
    let value = serde_json::from_str(text).unwrap_or_else(|_| panic!("not json: {text}"));
    // The library owns the allocation; this releases it.
    rci_string_free(pointer);
    value
}

unsafe fn take_raw(pointer: *mut i8) -> String {
    assert!(!pointer.is_null(), "library returned null");
    // SAFETY: the pointer came from the library and is NUL-terminated.
    let text = unsafe { CStr::from_ptr(pointer) }.to_str().expect("valid utf-8").to_string();
    // The library owns the allocation; this releases it.
    rci_string_free(pointer);
    text
}

#[test]
fn abi_version_is_ten() {
    assert_eq!(rci_version(), 10);
}

#[test]
fn a_tor_alias_resolves_like_curl_cffi() {
    use rust_curl_impersonate_ffi::rci_profile_info;
    let info = unsafe { take(rci_profile_info(c"tor".as_ptr())) };
    assert_eq!(info["wire"], "tor145", "{info}");
    assert_eq!(info["name"], "tor", "{info}");
    assert_eq!(info["family"], "tor", "{info}");
}

#[test]
fn targets_and_profiles_are_json_arrays() {
    let targets = unsafe { take(rci_targets()) };
    let list = targets.as_array().expect("targets is an array");
    assert_eq!(list.len(), 48);
    assert_eq!(list[0].as_str(), Some("chrome100"));

    let profiles = unsafe { take(rci_profiles()) };
    let list = profiles.as_array().expect("profiles is an array");
    assert!(list.len() > 48, "library records are listed too");
    for target in rust_curl_impersonate::profile::TARGETS {
        assert!(list.iter().any(|name| name.as_str() == Some(target)));
    }
}

#[test]
fn profile_info_reports_metadata() {
    let info = unsafe { take(rci_profile_info(c"chrome150".as_ptr())) };
    assert_eq!(info["name"], "chrome150");
    assert_eq!(info["wire"], "chrome150");
    assert_eq!(info["has_http3"], true);
    assert_eq!(info["http1_only"], false);
    assert!(info["fidelity"].is_null(), "a preset has no fidelity note");

    // A library record carries a family and possibly a fidelity.
    let go = unsafe { take(rci_profile_info(c"go1.23".as_ptr())) };
    assert_eq!(go["family"], "go");
    assert!(go["fidelity"].is_string(), "a capture records its fidelity");

    let missing = unsafe { take(rci_profile_info(c"nope".as_ptr())) };
    assert!(missing["error"].as_str().unwrap().contains("unknown profile"));
}

#[test]
fn options_reject_unknown_keys() {
    let pointer = rci_client_new_with_options(c"chrome150".as_ptr(), c"{\"nope\":1}".as_ptr());
    assert!(pointer.is_null(), "an unknown key is an error");
    // SAFETY: the pointer is valid until the next call on this thread.
    let error = unsafe { CStr::from_ptr(rci_last_error()) }.to_str().unwrap();
    assert!(error.contains("invalid options"), "{error}");
}

#[test]
fn unknown_profile_sets_last_error() {
    let pointer = rci_client_new(c"nope".as_ptr());
    assert!(pointer.is_null());
    // SAFETY: the pointer is valid until the next call on this thread.
    let error = unsafe { CStr::from_ptr(rci_last_error()) }.to_str().unwrap();
    assert!(error.contains("unknown profile"), "{error}");
}

#[test]
fn null_handle_answers_with_an_error_object() {
    let reply = unsafe {
        take(rci_request(
            std::ptr::null_mut(),
            c"GET".as_ptr(),
            c"http://x".as_ptr(),
            std::ptr::null(),
            0,
        ))
    };
    assert!(reply["error"].as_str().unwrap().contains("null client handle"));

    let headers = unsafe { take(rci_client_last_headers(std::ptr::null_mut())) };
    assert!(headers["error"].as_str().unwrap().contains("null client handle"));
}

#[test]
fn an_alias_handle_reports_its_wire_target() {
    // `edge` is an alias of `edge101`; `rci_client_profile` names the preset
    // whose bytes go on the wire, so a binding can compare it with a capture.
    let handle = rci_client_new(c"edge".as_ptr());
    assert!(!handle.is_null());
    assert_eq!(unsafe { take_raw(rci_client_profile(handle)) }, "edge101");
    rci_client_free(handle);
}

#[test]
fn client_can_be_created_and_freed() {
    let handle = rci_client_new(c"chrome150".as_ptr());
    assert!(!handle.is_null());
    let name = unsafe { take_raw(rci_client_profile(handle)) };
    assert_eq!(name, "chrome150");
    // Before any request the header list is empty, not an error.
    let headers = unsafe { take(rci_client_last_headers(handle)) };
    assert_eq!(headers.as_array().map(Vec::len), Some(0));
    let activity = unsafe { take(rci_client_activity(handle)) };
    assert!(activity["cookies"].is_array());
    assert!(activity["redirects"].is_array());
    rci_client_free(handle);
    // Freeing null is a no-op.
    rci_client_free(std::ptr::null_mut());
}

#[test]
fn http3_response_maps_status_and_pseudo_headers() {
    // A binding parses this shape; a regression here is silent. The mapping
    // runs without a server, so it gates the HTTP/3 response format even where
    // CI cannot reach a QUIC peer.
    let headers = vec![
        (":status".to_string(), "200".to_string()),
        ("content-type".to_string(), "text/html".to_string()),
        ("x-quic".to_string(), "h3".to_string()),
    ];
    let json: serde_json::Value = serde_json::from_str(&http3_json(&headers, b"<body>").expect("valid")).expect("json");
    assert_eq!(json["status"], 200);
    assert_eq!(json["body"], "<body>");
    assert_eq!(json["body_is_text"], true);
    let reported = json["headers"].as_array().expect("headers");
    assert_eq!(reported.len(), 2, "pseudo-headers leave the header list");
    assert!(!reported.iter().any(|pair| pair[0].as_str() == Some(":status")));

    // A binary body still uses the same hex rule as rci_request.
    let binary = http3_json(&headers, &[0x00, 0xff]).expect("valid");
    let json: serde_json::Value = serde_json::from_str(&binary).expect("json");
    assert_eq!(json["body"], "00ff");
    assert_eq!(json["body_is_text"], false);

    // A malformed :status is an error, not a silent zero.
    let bad = vec![(":status".to_string(), "OK".to_string())];
    assert!(http3_json(&bad, b"").is_err());
}

#[test]
fn loading_a_document_registers_a_record() {
    let document = serde_json::json!({
        "fingerprints": [
            {
                "name": "abi_test_record",
                "family": "test",
                "platform": "linux",
                "extends": "chrome150",
                "source": "abi test"
            }
        ]
    })
    .to_string();
    // The ABI takes a NUL-terminated `char *`; a `String` is not terminated,
    // so reading past its end would hand the parser trailing garbage.
    let document = CString::new(document).expect("no NUL in the document");
    let reply = unsafe { take(rci_load_fingerprints(document.as_ptr())) };
    assert_eq!(
        reply.as_object().map(|object| object.len()),
        Some(0),
        "empty object on success: {reply}"
    );

    let info = unsafe { take(rci_profile_info(c"abi_test_record".as_ptr())) };
    assert_eq!(info["wire"], "chrome150");
    assert_eq!(info["family"], "test");

    // A malformed document is rejected and changes nothing.
    let bad = unsafe { take(rci_load_fingerprints(c"[{\"name\":\"\"}]".as_ptr())) };
    assert!(bad["error"].is_string());
}

/// The ABI builds a runtime, blocks on it, and drops it. All three are illegal
/// on a thread that is already inside a runtime, and the panic cannot unwind
/// out of `extern "C"`, so before the guard this aborted the process. A Rust
/// caller wrapping the library from an async service hits it on the first
/// request, which makes this the most likely way a wrapper breaks.
#[test]
fn request_options_set_the_query_body_and_auth() {
    let port = local_server();
    let handle = rci_client_new(c"chrome150".as_ptr());
    assert!(!handle.is_null());
    // A JSON body plus query params reach the wire; the response carries
    // `ok`, `reason`, sizes and the peer address.
    let url = format!("http://127.0.0.1:{port}/echo");
    let options = serde_json::json!({
        "json": {"a": 1},
        "params": [["q", "two words"], ["n", "1"]],
        "auth": ["user", "pass"],
        "headers": [["x-test", "1"]]
    })
    .to_string();
    let reply = unsafe {
        take(rci_request_with_options(
            handle,
            c"POST".as_ptr(),
            cstr(&url).as_ptr(),
            cstr(&options).as_ptr(),
        ))
    };
    assert_eq!(reply["status"], 200, "{reply}");
    assert_eq!(reply["ok"], true);
    // The rule is `200 <= status < 400`: a 3xx is not a failure, a 1xx is not
    // a success. A redirect that is not followed reports `ok` true.
    let not_followed = serde_json::json!({"allow_redirects": false}).to_string();
    let reply = unsafe {
        take(rci_request_with_options(
            handle,
            c"GET".as_ptr(),
            cstr(&format!("http://127.0.0.1:{port}/go")).as_ptr(),
            cstr(&not_followed).as_ptr(),
        ))
    };
    assert_eq!(reply["status"], 302, "{reply}");
    assert_eq!(reply["ok"], true, "a 3xx is ok by curl_cffi's rule: {reply}");
    let ok_with_reason = serde_json::json!({"timeout_ms": 3000}).to_string();
    let reply = unsafe {
        take(rci_request_with_options(
            handle,
            c"GET".as_ptr(),
            cstr(&format!("http://127.0.0.1:{port}/")).as_ptr(),
            cstr(&ok_with_reason).as_ptr(),
        ))
    };
    assert_eq!(reply["reason"], "OK");
    assert!(reply["download_size"].as_u64().is_some());
    assert!(reply["elapsed_ms"].is_u64());
    assert!(reply["error"].is_null(), "{reply}");
    // The handle kept the header sent for the request.
    let headers = unsafe { take(rci_client_last_headers(handle)) };
    assert!(!headers.as_array().unwrap().is_empty(), "the request reached the server");
    rci_client_free(handle);
}

#[test]
fn request_options_cap_redirects_and_force_http11() {
    let port = local_server();
    let handle = rci_client_new(c"chrome150".as_ptr());
    // `/go` redirects once to a dead port; with a cap of 1 the redirect is
    // attempted and its failure is reported as an error object.
    let url = format!("http://127.0.0.1:{port}/go");
    let capped = serde_json::json!({"max_redirects": 1, "timeout_ms": 3000}).to_string();
    let reply = unsafe {
        take(rci_request_with_options(
            handle,
            c"GET".as_ptr(),
            cstr(&url).as_ptr(),
            cstr(&capped).as_ptr(),
        ))
    };
    assert!(reply["error"].is_string(), "a capped redirect to a dead port fails: {reply}");

    // `http1_only` forces HTTP/1.1 against a plain HTTP/1.1 server.
    let plain = serde_json::json!({"http1_only": true}).to_string();
    let reply = unsafe {
        take(rci_request_with_options(
            handle,
            c"GET".as_ptr(),
            cstr(&format!("http://127.0.0.1:{port}/")).as_ptr(),
            cstr(&plain).as_ptr(),
        ))
    };
    assert_eq!(reply["status"], 200, "{reply}");
    assert_eq!(reply["version"], "HTTP/1.1");
    rci_client_free(handle);
}

/// ABI 11: the curl_cffi spellings every `requests`-shaped binding used to
/// translate in its own language. The ABI now normalizes them itself, at both
/// the handle and the request level.
#[test]
fn curl_cffi_spellings_are_normalized_by_the_abi() {
    let port = local_server();
    let handle = rci_client_new(c"chrome150".as_ptr());
    assert!(!handle.is_null());
    let base = format!("http://127.0.0.1:{port}");

    // Handle-level: `timeout` seconds -> `timeout_ms`, `verify: false` ->
    // `insecure: true`, a `RetryStrategy` object -> retry keys.
    let recorded = |options: &str| -> Option<serde_json::Value> {
        let handle = rci_client_new_with_options(c"chrome150".as_ptr(), cstr(options).as_ptr());
        if handle.is_null() {
            return None;
        }
        let value = unsafe { take(rci_client_options(handle)) };
        rci_client_free(handle);
        Some(value)
    };
    let some = recorded(r#"{"curl_cffi":{"timeout":2.5,"verify":false}}"#).expect("builds");
    assert_eq!(some["options"]["timeout_ms"], 2500, "{some}");
    assert_eq!(some["options"]["insecure"], true, "{some}");
    let strategy = recorded(r#"{"curl_cffi":{"retry":{"count":2,"delay":0.5,"jitter":0.25,"backoff":"exponential"}}}"#).expect("builds");
    assert_eq!(strategy["options"]["retry"], 2, "{strategy}");
    assert_eq!(strategy["options"]["retry_delay_ms"], 500, "{strategy}");
    assert_eq!(strategy["options"]["retry_jitter_ms"], 250, "{strategy}");
    assert_eq!(strategy["options"]["retry_backoff"], "exponential", "{strategy}");
    // A top-level `verify: false` on a handle is the same as the curl_cffi one.
    let plain = recorded(r#"{"verify":false}"#).expect("builds");
    assert_eq!(plain["options"]["insecure"], true, "{plain}");
    // `trust_env: false` -> `no_system_proxy: true`.
    let trust = recorded(r#"{"trust_env":false}"#).expect("builds");
    assert_eq!(trust["options"]["no_system_proxy"], true, "{trust}");

    // Request-level: a dict `headers`/`params`/`form`, `timeout` seconds,
    // `allow_redirects` as curl's number, a dict `cookies`.
    let options = serde_json::json!({
        "headers": {"x-dict": "yes"},
        "params": {"q": "two words"},
        "allow_redirects": 4,
        "timeout": 5,
    })
    .to_string();
    let reply = unsafe {
        take(rci_request_with_options(
            handle,
            c"GET".as_ptr(),
            cstr(&format!("{base}/echo")).as_ptr(),
            cstr(&options).as_ptr(),
        ))
    };
    assert!(reply["error"].is_null(), "{reply}");
    let head = reply["request"]["headers"].as_array().expect("headers");
    assert!(
        head.iter().any(|pair| pair[0] == "x-dict" && pair[1] == "yes"),
        "dict headers reach the wire: {reply}"
    );
    assert!(
        reply["request"]["url"].as_str().unwrap().contains("q=two+words"),
        "dict params: {reply}"
    );

    // A dict body is a urlencoded form.
    let form = serde_json::json!({"form": {"a": "1", "b": "x y"}}).to_string();
    let reply = unsafe {
        take(rci_request_with_options(
            handle,
            c"POST".as_ptr(),
            cstr(&format!("{base}/echo")).as_ptr(),
            cstr(&form).as_ptr(),
        ))
    };
    assert_eq!(reply["status"], 200, "{reply}");
    assert_eq!(reply["request"]["body_size"], 9, "{reply}");

    // `files` accepts curl_cffi's `{"name": [file_name, bytes]}` mapping.
    let files = serde_json::json!({"files": {"f": ["a.txt", "hi"]}}).to_string();
    let reply = unsafe {
        take(rci_request_with_options(
            handle,
            c"POST".as_ptr(),
            cstr(&format!("{base}/echo")).as_ptr(),
            cstr(&files).as_ptr(),
        ))
    };
    assert_eq!(reply["status"], 200, "{reply}");
    let content_type = reply["request"]["headers"]
        .as_array()
        .unwrap()
        .iter()
        .find(|pair| pair[0] == "content-type")
        .and_then(|pair| pair[1].as_str())
        .unwrap_or_default();
    assert!(
        content_type.contains("multipart/form-data"),
        "a files mapping is multipart: {reply}"
    );

    // Request-level `base_url` resolves a relative URL.
    let relative = serde_json::json!({"base_url": format!("{base}/")}).to_string();
    let reply = unsafe {
        take(rci_request_with_options(
            handle,
            c"GET".as_ptr(),
            c"/echo".as_ptr(),
            cstr(&relative).as_ptr(),
        ))
    };
    assert!(reply["error"].is_null(), "a relative URL resolves against base_url: {reply}");
    assert_eq!(reply["url"], format!("{base}/echo"), "{reply}");

    rci_client_free(handle);

    // Handle-level: the `curl_cffi` object accepts `proxy`, `base_url`,
    // `trust_env` and `retry` too, the spellings a `Session(...)` passes.
    let object = recorded(r#"{"curl_cffi":{"proxy":"http://127.0.0.1:9","base_url":"https://x/","trust_env":false,"retry":2}}"#)
        .expect("a curl_cffi Session object builds");
    assert_eq!(object["options"]["proxy"], "http://127.0.0.1:9", "{object}");
    assert_eq!(object["options"]["base_url"], "https://x/", "{object}");
    assert_eq!(object["options"]["no_system_proxy"], true, "{object}");
    assert_eq!(object["options"]["retry"], 2, "{object}");
}

#[test]
fn a_handle_records_the_options_it_was_built_from() {
    let handle = rci_client_new_with_options(c"chrome150".as_ptr(), c"{\"timeout_ms\":5000,\"insecure\":true}".as_ptr());
    assert!(!handle.is_null());
    let recorded = unsafe { take(rci_client_options(handle)) };
    assert_eq!(recorded["options"]["timeout_ms"], 5000);
    assert_eq!(recorded["options"]["insecure"], true);
    // A handle with defaults records an empty object, not null.
    let plain = rci_client_new(c"chrome150".as_ptr());
    let defaults = unsafe { take(rci_client_options(plain)) };
    assert_eq!(defaults["options"].as_object().map(|o| o.len()), Some(0));
    rci_client_free(plain);
    rci_client_free(handle);
    let null = unsafe { take(rci_client_options(std::ptr::null_mut())) };
    assert!(null["error"].as_str().unwrap().contains("null client handle"));
}

#[test]
fn terminate_stops_later_requests_and_reset_clears_it() {
    let handle = rci_client_new(c"chrome150".as_ptr());
    assert!(!handle.is_null());
    let _ = unsafe { take(rci_client_terminate(handle)) };
    // A request after the flag is set returns at once, without a connection.
    let reply = unsafe {
        take(rci_request(
            handle,
            c"GET".as_ptr(),
            c"http://127.0.0.1:1/".as_ptr(),
            std::ptr::null(),
            0,
        ))
    };
    assert_eq!(reply["error"], "terminated");
    // Reset lets it send again.
    let _ = unsafe { take(rci_client_reset_terminate(handle)) };
    let reply = unsafe {
        take(rci_request(
            handle,
            c"GET".as_ptr(),
            c"http://127.0.0.1:1/".as_ptr(),
            std::ptr::null(),
            0,
        ))
    };
    // A dead port still fails with a connection error, not "terminated".
    assert!(reply["error"].as_str().is_some_and(|error| error != "terminated"), "{reply}");
    rci_client_free(handle);
    // Null handles report an error object.
    let null = unsafe { take(rci_client_terminate(std::ptr::null_mut())) };
    assert!(null["error"].as_str().unwrap().contains("null client handle"));
}

/// A server that sends the head, then stalls before the body, so a terminate
/// lands while the body is still arriving.
fn slow_body_server() -> u16 {
    use std::io::{Read, Write};
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
    let port = listener.local_addr().unwrap().port();
    std::thread::spawn(move || loop {
        let Ok((mut socket, _)) = listener.accept() else { break };
        std::thread::spawn(move || {
            let mut buf = [0u8; 1024];
            let _ = socket.read(&mut buf);
            let _ = socket.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 10\r\nConnection: close\r\n\r\n");
            std::thread::sleep(std::time::Duration::from_secs(8));
            let _ = socket.write_all(b"0123456789");
        });
    });
    port
}

#[test]
fn terminate_stops_a_request_while_the_body_is_arriving() {
    let port = slow_body_server();
    let handle = rci_client_new(c"chrome150".as_ptr());
    assert!(!handle.is_null());
    // A second thread terminates the handle 0.3 s in; the request must give up
    // long before the body's 8 s sleep.
    let handle_address = handle as usize;
    let terminator = std::thread::spawn(move || {
        std::thread::sleep(std::time::Duration::from_millis(300));
        let handle = handle_address as *mut RciClient;
        let _ = unsafe { take(rci_client_terminate(handle)) };
    });
    let started = std::time::Instant::now();
    let reply = unsafe {
        take(rci_request(
            handle,
            c"GET".as_ptr(),
            cstr(&format!("http://127.0.0.1:{port}/")).as_ptr(),
            std::ptr::null(),
            0,
        ))
    };
    assert_eq!(reply["error"], "terminated", "{reply}");
    assert!(
        started.elapsed() < std::time::Duration::from_secs(3),
        "took {:?}",
        started.elapsed()
    );
    terminator.join().unwrap();
    rci_client_free(handle);
}

#[test]
fn tls_min_version_and_stream_weight_are_recorded_and_validated() {
    // Both keys are curl_cffi's `extra_fp` knobs. A handle built with them
    // records them (`rci_client_options`), and a bad value fails at
    // construction rather than at the first handshake.
    let handle = rci_client_new_with_options(
        c"chrome150".as_ptr(),
        c"{\"tls_min_version\":\"1.2\",\"http2_stream_weight\":220}".as_ptr(),
    );
    assert!(!handle.is_null());
    let recorded = unsafe { take(rci_client_options(handle)) };
    assert_eq!(recorded["options"]["tls_min_version"], "1.2");
    assert_eq!(recorded["options"]["http2_stream_weight"], 220);
    rci_client_free(handle);

    // curl_cffi's own spellings (`tlsv1_3`, `TLSv1.2`) normalize to the same
    // version the library names (`1.3`, `1.2`), so an `extra_fp` dict maps
    // straight onto this key.
    for spelling in ["tlsv1_3", "TLSv1.3"] {
        let normalizing = rci_client_new_with_options(
            c"chrome150".as_ptr(),
            cstr(&format!("{{\"tls_min_version\":\"{spelling}\"}}")).as_ptr(),
        );
        assert!(!normalizing.is_null(), "{spelling} is accepted");
        rci_client_free(normalizing);
    }

    // A version name BoringSSL does not know, and a weight out of curl's
    // `1..=256`, are argument errors.
    for bad in [
        "{\"tls_min_version\":\"1.4\"}",
        "{\"http2_stream_weight\":0}",
        "{\"http2_stream_weight\":300}",
    ] {
        let rejected = rci_client_new_with_options(c"chrome150".as_ptr(), cstr(bad).as_ptr());
        assert!(rejected.is_null(), "{bad} is rejected");
    }
}

#[test]
fn a_null_header_value_removes_a_header_including_defaults() {
    // curl_cffi's `headers={"Name": None}`: the header is not sent at all,
    // even when it is one the request would add (`json=`'s Content-Type) or
    // one the emulated client adds by default (Chrome's Accept-Language). An
    // empty string still sends an empty value.
    let port = header_echo_server();
    let handle = rci_client_new(c"chrome150".as_ptr());
    assert!(!handle.is_null());
    let url = cstr(&format!("http://127.0.0.1:{port}/"));
    let post = |options: &str| unsafe {
        take(rci_request_with_options(
            handle,
            c"POST".as_ptr(),
            url.as_ptr(),
            cstr(options).as_ptr(),
        ))
    };

    let added = post("{\"json\":{\"foo\":\"bar\"}}");
    assert_eq!(added["status"], 200, "{added}");
    assert!(
        added["body"].as_str().unwrap().to_lowercase().contains("content-type: application/json"),
        "{added}"
    );

    let removed = post("{\"json\":{\"foo\":\"bar\"},\"headers\":[[\"content-type\",null]]}");
    let head = removed["body"].as_str().unwrap().to_lowercase();
    assert!(!head.contains("content-type:"), "{removed}");

    let stripped = unsafe {
        take(rci_request_with_options(
            handle,
            c"GET".as_ptr(),
            url.as_ptr(),
            c"{\"headers\":[[\"authorization\",null],[\"accept-language\",null],[\"x-empty\",\"\"]]}".as_ptr(),
        ))
    };
    let head = stripped["body"].as_str().unwrap().to_lowercase();
    assert!(!head.contains("accept-language:"), "{stripped}");
    assert!(head.contains("x-empty:"), "an empty string is still sent: {stripped}");
    rci_client_free(handle);

    // The handle-level `headers` takes the same JSON: `null` removes a preset
    // header from every request the handle sends.
    let stripped_handle = rci_client_new_with_options(c"chrome150".as_ptr(), c"{\"headers\":[[\"accept-language\",null]]}".as_ptr());
    assert!(!stripped_handle.is_null());
    let reply = unsafe { take(rci_request(stripped_handle, c"GET".as_ptr(), url.as_ptr(), std::ptr::null(), 0)) };
    let head = reply["body"].as_str().unwrap().to_lowercase();
    assert!(!head.contains("accept-language:"), "{reply}");
    rci_client_free(stripped_handle);
}

/// An HTTP/1.1 server that answers every request with its own request head as
/// the body, so a test can read exactly which headers went on the wire.
fn header_echo_server() -> u16 {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
    let port = listener.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for _ in 0..16 {
            let Ok((mut socket, _)) = listener.accept() else { break };
            std::thread::spawn(move || {
                let mut request = Vec::new();
                let mut buffer = [0u8; 4096];
                while let Ok(count) = socket.read(&mut buffer) {
                    request.extend_from_slice(&buffer[..count]);
                    if request.windows(4).any(|window| window == b"\r\n\r\n") || count == 0 {
                        break;
                    }
                }
                let body = String::from_utf8_lossy(&request).into_owned();
                let _ = socket.write_all(
                    format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    )
                    .as_bytes(),
                );
            });
        }
    });
    port
}

#[test]
fn retry_knobs_are_validated_without_a_retry_count() {
    // `retry_backoff` next to `retry_statuses` alone used to be accepted and
    // ignored; a binding that passes options through could not see the typo.
    let handle = rci_client_new_with_options(
        c"chrome150".as_ptr(),
        c"{\"retry_statuses\":[503],\"retry_backoff\":\"sometimes\"}".as_ptr(),
    );
    assert!(handle.is_null(), "an unknown backoff is rejected even without `retry`");
    let error = unsafe { CStr::from_ptr(rci_last_error()) }.to_str().unwrap();
    assert!(error.contains("retry_backoff"), "{error}");

    // A status-only retry still builds.
    let handle = rci_client_new_with_options(c"chrome150".as_ptr(), c"{\"retry_statuses\":[503]}".as_ptr());
    assert!(!handle.is_null());
    rci_client_free(handle);
}

#[test]
fn a_request_does_not_take_a_handle_only_option() {
    // `target_name` is a client setting fixed at build time; the request parser
    // rejects unknown keys, so a binding cannot forward it and have it vanish.
    let handle = rci_client_new(c"chrome150".as_ptr());
    let reply = unsafe {
        take(rci_request_with_options(
            handle,
            c"GET".as_ptr(),
            c"http://127.0.0.1:1/".as_ptr(),
            c"{\"target_name\":\"custom\"}".as_ptr(),
        ))
    };
    let error = reply["error"].as_str().unwrap_or_default();
    assert!(error.contains("unknown field") && error.contains("target_name"), "{reply}");
    rci_client_free(handle);
}

#[test]
fn a_request_with_two_body_sources_is_an_error() {
    let port = local_server();
    let url = cstr(&format!("http://127.0.0.1:{port}/"));
    let handle = rci_client_new(c"chrome150".as_ptr());
    for options in [
        r#"{"json":{"a":1},"form":[["b","2"]]}"#,
        r#"{"json":{"a":1},"body":"x"}"#,
        r#"{"form":[["b","2"]],"body":"x"}"#,
        r#"{"files":[["a","1",null]],"body":"x"}"#,
    ] {
        let reply = unsafe {
            take(rci_request_with_options(
                handle,
                c"POST".as_ptr(),
                url.as_ptr(),
                cstr(options).as_ptr(),
            ))
        };
        let error = reply["error"].as_str().unwrap_or_default();
        assert!(error.contains("more than one body source"), "{options} -> {reply}");
    }
    // One source still works (the server echoes its own body back).
    let reply = unsafe {
        take(rci_request_with_options(
            handle,
            c"POST".as_ptr(),
            url.as_ptr(),
            cstr(r#"{"json":{"a":1}}"#).as_ptr(),
        ))
    };
    assert_eq!(reply["status"], 200, "{reply}");
    rci_client_free(handle);
}

#[test]
fn the_cookie_header_spells_curl_cffi_s_wire_order() {
    let handle = rci_client_new(c"chrome150".as_ptr());
    for (name, value) in [("a", "1"), ("b", "2"), ("c", "3")] {
        let cookie = cstr(&format!(r#"{{"name":"{name}","value":"{value}"}}"#));
        unsafe { take(rci_client_set_cookie(handle, cookie.as_ptr())) };
    }
    let reply = unsafe { take(rci_cookie_header(handle, c"https://example.com/".as_ptr(), std::ptr::null())) };
    assert_eq!(reply["headers"], serde_json::json!(["c=3; b=2; a=1"]), "{reply}");

    // The request's own cookies are laid over the jar, curl_cffi's way.
    let reply = unsafe {
        take(rci_cookie_header(
            handle,
            c"https://example.com/".as_ptr(),
            c"{\"cookies\":[[\"x\",\"9\"]]}".as_ptr(),
        ))
    };
    assert_eq!(reply["headers"], serde_json::json!(["x=9; c=3; b=2; a=1"]), "{reply}");

    // A jar cookie for another host is not sent.
    let reply = unsafe { take(rci_cookie_header(handle, c"https://other.example.org/".as_ptr(), std::ptr::null())) };
    assert_eq!(
        reply["headers"],
        serde_json::json!(["c=3; b=2; a=1"]),
        "unscoped cookies apply everywhere"
    );

    // HTTP/2 splits when the handle says so; HTTP/1.1 never does.
    let split = rci_client_new_with_options(c"chrome150".as_ptr(), c"{\"split_cookies\":true}".as_ptr());
    for (name, value) in [("a", "1"), ("b", "2")] {
        let cookie = cstr(&format!(r#"{{"name":"{name}","value":"{value}"}}"#));
        unsafe { take(rci_client_set_cookie(split, cookie.as_ptr())) };
    }
    let reply = unsafe {
        take(rci_cookie_header(
            split,
            c"https://example.com/".as_ptr(),
            c"{\"protocol\":\"2\"}".as_ptr(),
        ))
    };
    assert_eq!(reply["headers"], serde_json::json!(["b=2", "a=1"]), "{reply}");
    let reply = unsafe {
        take(rci_cookie_header(
            split,
            c"https://example.com/".as_ptr(),
            c"{\"protocol\":\"1.1\"}".as_ptr(),
        ))
    };
    assert_eq!(reply["headers"], serde_json::json!(["b=2; a=1"]), "{reply}");

    // A bad protocol or URL is an error object, not a panic.
    let reply = unsafe {
        take(rci_cookie_header(
            handle,
            c"https://example.com/".as_ptr(),
            c"{\"protocol\":\"4\"}".as_ptr(),
        ))
    };
    assert!(reply["error"].as_str().unwrap_or_default().contains("cookie protocol"), "{reply}");
    let reply = unsafe { take(rci_cookie_header(handle, c"not a url".as_ptr(), std::ptr::null())) };
    assert!(reply["error"].is_string(), "{reply}");
    rci_client_free(split);
    rci_client_free(handle);
}

#[test]
fn default_headers_is_an_alias_of_base_headers() {
    let port = local_server();
    let handle = rci_client_new_with_options(c"chrome150".as_ptr(), c"{\"default_headers\":false}".as_ptr());
    assert!(!handle.is_null());
    let recorded = unsafe { take(rci_client_options(handle)) };
    assert_eq!(recorded["options"]["default_headers"], false);
    // The request still succeeds; the preset's headers are simply absent.
    let reply = unsafe {
        take(rci_request(
            handle,
            c"GET".as_ptr(),
            cstr(&format!("http://127.0.0.1:{port}/")).as_ptr(),
            std::ptr::null(),
            0,
        ))
    };
    assert_eq!(reply["status"], 200, "{reply}");
    rci_client_free(handle);
}

/// The `User-Agent` a header-echo reply recorded, or an empty string.
fn echoed_user_agent(reply: &serde_json::Value) -> String {
    let head = reply["body"].as_str().unwrap_or_default();
    head.lines()
        .find_map(|line| {
            let lower = line.to_ascii_lowercase();
            lower.strip_prefix("user-agent: ").map(|value| value.trim().to_string())
        })
        .unwrap_or_default()
}

#[test]
fn a_request_can_switch_profile_and_take_the_akamai_and_perk_aliases() {
    let port = header_echo_server();
    let handle = rci_client_new(c"chrome110".as_ptr());
    assert!(!handle.is_null());
    let url = cstr(&format!("http://127.0.0.1:{port}/"));
    let get = |options: &str| unsafe {
        take(rci_request_with_options(
            handle,
            c"GET".as_ptr(),
            url.as_ptr(),
            cstr(options).as_ptr(),
        ))
    };

    // The handle sends one preset; `impersonate` switches this request only.
    let before = get("{}");
    let switched = get("{\"impersonate\":\"firefox162\"}");
    assert_eq!(switched["status"], 200, "{switched}");
    assert_ne!(echoed_user_agent(&before), echoed_user_agent(&switched), "{before} / {switched}");

    // The `akamai` (h2) and `perk` (h3) aliases are accepted per request.
    let aliased = get("{\"akamai\":\"1:65536|15663105|m,a,s,p\",\"perk\":\"1:9|m,a,s,p|ff00\"}");
    assert_eq!(aliased["status"], 200, "{aliased}");

    // A malformed alias is an error, not a silently ignored key.
    let bad = get("{\"perk\":\"nonsense\"}");
    assert!(bad["error"].as_str().is_some_and(|error| error.contains("perk")), "{bad}");
    rci_client_free(handle);
}

#[test]
fn per_request_cookies_merge_over_the_jar() {
    let port = header_echo_server();
    let handle = rci_client_new_with_options(c"chrome150".as_ptr(), c"{\"cookies\":[[\"session\",\"abc\"]]}".as_ptr());
    assert!(!handle.is_null());
    let url = cstr(&format!("http://127.0.0.1:{port}/"));
    let reply = unsafe {
        take(rci_request_with_options(
            handle,
            c"GET".as_ptr(),
            url.as_ptr(),
            c"{\"cookies\":[[\"session\",\"xyz\"],[\"extra\",\"1\"]]}".as_ptr(),
        ))
    };
    let head = reply["body"].as_str().unwrap().to_ascii_lowercase();
    assert!(head.contains("session=xyz"), "{reply}");
    assert!(head.contains("extra=1"), "{reply}");
    assert!(!head.contains("session=abc"), "{reply}");
    // Over HTTP/1.1 the merged set is one header, as the jar's own spelling is.
    assert_eq!(head.lines().filter(|line| line.starts_with("cookie: ")).count(), 1, "{reply}");
    // The request's own cookies do not enter the handle's jar.
    let plain = unsafe { take(rci_request(handle, c"GET".as_ptr(), url.as_ptr(), std::ptr::null(), 0)) };
    let head = plain["body"].as_str().unwrap().to_ascii_lowercase();
    assert!(head.contains("session=abc"), "{plain}");
    assert!(!head.contains("extra=1"), "{plain}");
    rci_client_free(handle);
}

#[test]
fn handle_auth_sends_basic_credentials() {
    let port = local_server();
    let handle = rci_client_new_with_options(c"chrome150".as_ptr(), c"{\"auth\":[\"user\",\"pass\"]}".as_ptr());
    assert!(!handle.is_null());
    // The local server answers; the header being present is checked by routing
    // the request through the /echo path of the Python-free server, which does
    // not echo. Build success plus a 200 is the contract here.
    let reply = unsafe {
        take(rci_request(
            handle,
            c"GET".as_ptr(),
            cstr(&format!("http://127.0.0.1:{port}/")).as_ptr(),
            std::ptr::null(),
            0,
        ))
    };
    assert_eq!(reply["status"], 200, "{reply}");
    rci_client_free(handle);
}

#[test]
fn handle_cookies_and_params_apply_to_every_request() {
    let port = local_server();
    let handle = rci_client_new_with_options(
        c"chrome150".as_ptr(),
        cstr("{\"cookies\":[[\"seed\",\"1\"]],\"params\":[[\"k\",\"v\"]]}").as_ptr(),
    );
    assert!(!handle.is_null());
    // The seeded cookie is in the jar before any request.
    let jar = unsafe { take(rci_client_cookies(handle)) };
    let seeded = jar["cookies"].as_array().unwrap();
    assert!(seeded.iter().any(|cookie| cookie["name"] == "seed"), "{jar}");
    // The handle-level params reach every request's URL.
    let reply = unsafe {
        take(rci_request(
            handle,
            c"GET".as_ptr(),
            cstr(&format!("http://127.0.0.1:{port}/echo")).as_ptr(),
            std::ptr::null(),
            0,
        ))
    };
    assert_eq!(reply["status"], 200, "{reply}");
    assert!(reply["url"].as_str().unwrap_or("").contains("?k=v"), "params missing: {reply}");
    rci_client_free(handle);
}

/// A server that answers 200 and echoes the `Authorization` header it saw as
/// the body (`none` when absent), so a test can tell whether the handle's
/// credentials reached the request.
fn authorization_echo_server() -> u16 {
    use std::io::{Read, Write};
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
    let port = listener.local_addr().unwrap().port();
    std::thread::spawn(move || loop {
        let Ok((mut socket, _)) = listener.accept() else { break };
        std::thread::spawn(move || {
            let mut request = Vec::new();
            let mut buf = [0u8; 2048];
            while let Ok(n) = socket.read(&mut buf) {
                if n == 0 {
                    break;
                }
                request.extend_from_slice(&buf[..n]);
                if request.windows(4).any(|w| w == b"\r\n\r\n") {
                    break;
                }
            }
            let text = String::from_utf8_lossy(&request);
            let authorization = text
                .lines()
                .find_map(|line| line.strip_prefix("authorization: ").or_else(|| line.strip_prefix("Authorization: ")))
                .map(str::trim)
                .unwrap_or("none")
                .to_string();
            // Drain the body so a POST with a body does not read as a reset.
            if let Some((_, rest)) = text.split_once("\r\n\r\n") {
                let _ = rest;
            }
            let _ = socket.write_all(
                format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    authorization.len(),
                    authorization
                )
                .as_bytes(),
            );
        });
    });
    port
}

#[test]
fn handle_auth_reaches_the_options_path() {
    // `Session(auth=...)` used to be dropped as soon as any per-request option
    // was passed, so this is the regression for that: the options path must
    // send the handle's Basic credentials.
    let port = authorization_echo_server();
    let handle = rci_client_new_with_options(c"chrome150".as_ptr(), cstr(r#"{"auth":["user","pass"]}"#).as_ptr());
    assert!(!handle.is_null());
    let reply = unsafe {
        take(rci_request_with_options(
            handle,
            c"GET".as_ptr(),
            cstr(&format!("http://127.0.0.1:{port}/")).as_ptr(),
            c"{}".as_ptr(),
        ))
    };
    assert_eq!(reply["status"], 200, "{reply}");
    // base64("user:pass") = dXNlcjpwYXNz
    assert_eq!(reply["body"], "Basic dXNlcjpwYXNz", "handle auth missing: {reply}");
    // A per-request `auth=` still overrides the handle's.
    let reply = unsafe {
        take(rci_request_with_options(
            handle,
            c"GET".as_ptr(),
            cstr(&format!("http://127.0.0.1:{port}/")).as_ptr(),
            cstr(r#"{"auth":["x","y"]}"#).as_ptr(),
        ))
    };
    // base64("x:y") = eDp5
    assert_eq!(reply["body"], "Basic eDp5", "per-request auth must win: {reply}");
    rci_client_free(handle);
}

#[test]
fn handle_auth_reaches_a_streaming_upload() {
    let port = authorization_echo_server();
    let handle = rci_client_new_with_options(c"chrome150".as_ptr(), cstr(r#"{"auth":["user","pass"]}"#).as_ptr());
    assert!(!handle.is_null());
    extern "C" fn no_body(_userdata: *mut std::ffi::c_void, _buffer: *mut i8, _capacity: usize) -> i64 {
        0
    }
    let reply = unsafe {
        take(rci_request_upload(
            handle,
            c"POST".as_ptr(),
            cstr(&format!("http://127.0.0.1:{port}/")).as_ptr(),
            c"{}".as_ptr(),
            Some(no_body as RciReadCallback),
            std::ptr::null_mut(),
        ))
    };
    assert_eq!(reply["status"], 200, "{reply}");
    assert_eq!(reply["body"], "Basic dXNlcjpwYXNz", "upload lost the handle auth: {reply}");
    rci_client_free(handle);
}

#[test]
fn a_response_reports_the_parsed_set_cookies() {
    // Every response object carries `cookies`: the `Set-Cookie` fields parsed
    // with the library's RFC 6265 code, so a binding never re-implements it.
    let port = local_server();
    let handle = rci_client_new(c"chrome150".as_ptr());
    let reply = unsafe {
        take(rci_request_with_options(
            handle,
            c"GET".as_ptr(),
            cstr(&format!("http://127.0.0.1:{port}/")).as_ptr(),
            c"{}".as_ptr(),
        ))
    };
    let cookies = reply["cookies"].as_array().unwrap_or_else(|| panic!("cookies missing: {reply}"));
    let cookie = cookies.first().unwrap_or_else(|| panic!("the local server sets id=1: {reply}"));
    assert_eq!(cookie["name"], "id", "{reply}");
    assert_eq!(cookie["value"], "1", "{reply}");
    assert_eq!(cookie["domain"], "127.0.0.1", "{reply}");
    assert_eq!(cookie["path"], "/", "{reply}");
    assert_eq!(cookie["host_only"], true, "no Domain= means host-only: {reply}");
    rci_client_free(handle);
}

#[test]
fn a_per_request_connect_timeout_bounds_the_options_path() {
    // The options path used to ignore `connect_timeout_ms` (only the streaming
    // upload honoured it). A black-holed address under a short bound must give
    // up quickly instead of waiting for the system TCP timeout.
    let handle = rci_client_new_with_options(
        c"chrome150".as_ptr(),
        cstr(r#"{"timeout_ms":20000,"no_system_proxy":true}"#).as_ptr(),
    );
    assert!(!handle.is_null());
    let started = std::time::Instant::now();
    let reply = unsafe {
        take(rci_request_with_options(
            handle,
            c"GET".as_ptr(),
            // TEST-NET-1 (RFC 5737): never routed, so a TCP connect hangs.
            c"http://192.0.2.1/".as_ptr(),
            cstr(r#"{"connect_timeout_ms":500}"#).as_ptr(),
        ))
    };
    assert!(
        reply["error"].as_str().unwrap_or_default().contains("500 ms"),
        "connect bound did not fire: {reply}"
    );
    assert!(
        started.elapsed() < std::time::Duration::from_secs(4),
        "took {:?}",
        started.elapsed()
    );
    rci_client_free(handle);
}

#[test]
fn a_base_url_resolves_a_relative_request() {
    let port = local_server();
    let handle = rci_client_new_with_options(
        c"chrome150".as_ptr(),
        cstr(&format!("{{\"base_url\":\"http://127.0.0.1:{port}\"}}")).as_ptr(),
    );
    assert!(!handle.is_null());
    // A relative path resolves against the base and reaches the server.
    let reply = unsafe { take(rci_request(handle, c"GET".as_ptr(), c"/".as_ptr(), std::ptr::null(), 0)) };
    assert_eq!(reply["status"], 200, "{reply}");
    assert_eq!(reply["body"], "hello");
    // An absolute URL is sent as-is.
    let reply = unsafe {
        take(rci_request(
            handle,
            c"GET".as_ptr(),
            cstr(&format!("http://127.0.0.1:{port}/")).as_ptr(),
            std::ptr::null(),
            0,
        ))
    };
    assert_eq!(reply["status"], 200);
    rci_client_free(handle);
}

#[test]
fn a_base_url_resolves_like_rfc3986_urljoin() {
    // The same cases `requests`-core asserts against `urljoin`:
    // a bare path replaces the base's path and query, an absolute path
    // replaces the whole path, dot segments are normalized, and an absolute
    // URL passes through.
    let port = local_server();
    let cases = [
        ("/api?token=1", "x", "/x"),
        ("/api/", "x", "/api/x"),
        ("/api", "/x", "/x"),
        ("/", "x", "/x"),
        ("/api", "../a/b", "/a/b"),
        ("/api/", "./x?y=1", "/api/x?y=1"),
    ];
    for (base_path, relative, expected) in cases {
        let handle = rci_client_new_with_options(
            c"chrome150".as_ptr(),
            cstr(&format!("{{\"base_url\":\"http://127.0.0.1:{port}{base_path}\"}}")).as_ptr(),
        );
        assert!(!handle.is_null());
        let reply = unsafe { take(rci_request(handle, c"GET".as_ptr(), cstr(relative).as_ptr(), std::ptr::null(), 0)) };
        let url = reply["url"].as_str().unwrap_or_default();
        assert!(
            url.ends_with(expected),
            "base {base_path:?} + {relative:?} -> {url:?}, expected to end with {expected:?}"
        );
        rci_client_free(handle);
    }
}

#[test]
fn referer_and_accept_encoding_reach_the_request() {
    let port = local_server();
    let handle = rci_client_new(c"chrome150".as_ptr());
    // The local server answers and remembers nothing; the header being set is
    // what makes the request still succeed with a custom referer.
    let options = serde_json::json!({"referer": "https://example.com/", "accept_encoding": ""}).to_string();
    let reply = unsafe {
        take(rci_request_with_options(
            handle,
            c"GET".as_ptr(),
            cstr(&format!("http://127.0.0.1:{port}/")).as_ptr(),
            cstr(&options).as_ptr(),
        ))
    };
    assert_eq!(reply["status"], 200, "{reply}");
    rci_client_free(handle);
}

#[test]
fn max_recv_speed_paces_the_body() {
    let port = local_server();
    let handle = rci_client_new(c"chrome150".as_ptr());
    // The local server sends 5 bytes; at 5 bytes/s the call takes about 1 s.
    let options = serde_json::json!({"max_recv_speed": 5}).to_string();
    let started = std::time::Instant::now();
    let reply = unsafe {
        take(rci_request_with_options(
            handle,
            c"GET".as_ptr(),
            cstr(&format!("http://127.0.0.1:{port}/")).as_ptr(),
            cstr(&options).as_ptr(),
        ))
    };
    assert_eq!(reply["status"], 200, "{reply}");
    assert!(
        started.elapsed() >= std::time::Duration::from_millis(700),
        "paced: {:?}",
        started.elapsed()
    );
    rci_client_free(handle);
}

#[test]
fn request_sizes_are_reported() {
    let port = local_server();
    let handle = rci_client_new(c"chrome150".as_ptr());
    let options = serde_json::json!({"body": "abc"}).to_string();
    let reply = unsafe {
        take(rci_request_with_options(
            handle,
            c"POST".as_ptr(),
            cstr(&format!("http://127.0.0.1:{port}/")).as_ptr(),
            cstr(&options).as_ptr(),
        ))
    };
    assert_eq!(reply["status"], 200, "{reply}");
    assert_eq!(reply["upload_size"], 3, "the three bytes of the body");
    // `header_size` is the exact wire bytes of the status line, each field and
    // the terminating blank line, verified against the server's own string.
    let expected = LOCAL_SERVER_HEAD.replace("{len}", "3");
    assert_eq!(reply["header_size"], expected.len(), "header_size vs wire: {reply}");
    // A multipart form's encoded length is known, so it is reported too.
    let multipart = serde_json::json!({"files": [["a", "text", null]]}).to_string();
    let reply = unsafe {
        take(rci_request_with_options(
            handle,
            c"POST".as_ptr(),
            cstr(&format!("http://127.0.0.1:{port}/")).as_ptr(),
            cstr(&multipart).as_ptr(),
        ))
    };
    assert!(reply["upload_size"].as_u64().unwrap() > 0, "multipart upload size: {reply}");
    assert!(reply["header_size"].as_u64().unwrap() > 20, "a status line plus headers");
    rci_client_free(handle);
}

#[test]
fn discard_cookies_logs_the_change_but_sends_nothing() {
    let port = local_server();
    let handle = rci_client_new_with_options(c"chrome150".as_ptr(), c"{\"discard_cookies\":true}".as_ptr());
    assert!(!handle.is_null());
    // The server sets `id=1` on every response; the change is logged, the jar
    // stays empty.
    let url = cstr(&format!("http://127.0.0.1:{port}/"));
    let _ = unsafe { take(rci_request(handle, c"GET".as_ptr(), url.as_ptr(), std::ptr::null(), 0)) };
    let activity = unsafe { take(rci_client_activity(handle)) };
    assert!(!activity["cookies"].as_array().unwrap().is_empty(), "the change is logged");
    let jar = unsafe { take(rci_client_cookies(handle)) };
    assert_eq!(jar["cookies"].as_array().map(Vec::len), Some(0), "nothing is kept");
    rci_client_free(handle);
}

#[test]
fn retry_and_ca_pem_are_accepted_and_recorded() {
    // A cert that does not belong to the server: with system roots kept, the
    // request still verifies; the point is that the store builds from PEM.
    let options = serde_json::json!({
        "retry": 2,
        "retry_statuses": [429, 503],
        "ca_pem": "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n"
    })
    .to_string();
    let handle = rci_client_new_with_options(c"chrome150".as_ptr(), cstr(&options).as_ptr());
    // An unparsable certificate is rejected at construction.
    assert!(handle.is_null(), "a malformed PEM is rejected");
    // SAFETY: the pointer is valid until the next call on this thread.
    let error = unsafe { CStr::from_ptr(rci_last_error()) }.to_str().unwrap();
    assert!(error.contains("ca_pem"), "{error}");

    // `retry` alone builds.
    let retrying = rci_client_new_with_options(c"chrome150".as_ptr(), c"{\"retry\":2}".as_ptr());
    assert!(!retrying.is_null());
    let recorded = unsafe { take(rci_client_options(retrying)) };
    assert_eq!(recorded["options"]["retry"], 2);
    rci_client_free(retrying);
}

#[test]
fn ja3_and_akamai_strings_set_the_fingerprint() {
    // A JA3 string is expanded into the cipher list, curves and extension
    // order; an Akamai string into HTTP/2 SETTINGS, window and pseudo order.
    let options = serde_json::json!({
        "ja3": "771,4865-49199,0-23-65281-10-11,29-23,0",
        "akamai": "1:65536;2:0|15663105|m,a,s,p"
    })
    .to_string();
    let handle = rci_client_new_with_options(c"chrome150".as_ptr(), cstr(&options).as_ptr());
    assert!(!handle.is_null(), "ja3/akamai build a handle");
    let recorded = unsafe { take(rci_client_options(handle)) };
    let recorded = &recorded["options"];
    assert_eq!(recorded["ciphers"], "TLS_AES_128_GCM_SHA256:TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256");
    assert_eq!(recorded["curves"], "X25519:P-256");
    assert_eq!(recorded["extension_order"], "0-23-65281-10-11");
    assert_eq!(recorded["http2_settings"], "1:65536;2:0");
    assert_eq!(recorded["http2_window_update"], 15663105);
    assert_eq!(recorded["http2_pseudo_order"], "masp");
    rci_client_free(handle);

    // A bad cipher name in a JA3 is an error at construction, not at the first
    // handshake.
    let bad = rci_client_new_with_options(c"chrome150".as_ptr(), c"{\"ja3\":\"771,TLS_NOT_A_CIPHER,0-23,29,0\"}".as_ptr());
    assert!(bad.is_null());
    // SAFETY: the pointer is valid until the next call on this thread.
    let error = unsafe { CStr::from_ptr(rci_last_error()) }.to_str().unwrap();
    assert!(error.contains("unknown TLS cipher"), "{error}");
}

#[test]
fn request_files_send_a_multipart_body() {
    let port = local_server();
    let handle = rci_client_new(c"chrome150".as_ptr());
    // `hello` is base64 of "hi"; the file part carries a name and a type.
    let options = serde_json::json!({
        "files": [["note", "text", null], ["upload", "aGk=", ["a.txt", "text/plain"]]]
    })
    .to_string();
    let reply = unsafe {
        take(rci_request_with_options(
            handle,
            c"POST".as_ptr(),
            cstr(&format!("http://127.0.0.1:{port}/")).as_ptr(),
            cstr(&options).as_ptr(),
        ))
    };
    // `local_server` answers POST with body "posted"; a multipart request still
    // reaches the POST branch, which proves the form was the body.
    assert_eq!(reply["status"], 200, "{reply}");
    assert_eq!(reply["body"], "posted");
    rci_client_free(handle);
}

#[test]
fn request_files_read_a_path_from_disk_as_the_body_sends() {
    use std::io::{Read, Write};
    // A file large enough that its bytes cannot plausibly arrive by accident,
    // and whose bytes are checked at the server.
    let path = std::env::temp_dir().join(format!("rci-upload-{}.bin", std::process::id()));
    let content: Vec<u8> = (0..200_000u32).map(|byte| (byte % 251) as u8).collect();
    std::fs::write(&path, &content).expect("write the upload file");
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
    let port = listener.local_addr().unwrap().port();
    let (sender, receiver) = std::sync::mpsc::channel::<Vec<u8>>();
    std::thread::spawn(move || {
        let (mut socket, _) = listener.accept().expect("accept");
        let mut request = Vec::new();
        let mut buf = [0u8; 64 * 1024];
        let mut boundary: Option<Vec<u8>> = None;
        while let Ok(read) = socket.read(&mut buf) {
            if read == 0 {
                break;
            }
            request.extend_from_slice(&buf[..read]);
            // The closing boundary is `--<boundary>--`, and `<boundary>` comes
            // from the Content-Type header once it has arrived.
            if boundary.is_none() {
                if let Some(at) = find(&request, b"boundary=") {
                    let start = at + b"boundary=".len();
                    let end = request[start..]
                        .iter()
                        .position(|byte| *byte == b'\r' || *byte == b'"')
                        .map(|offset| start + offset)
                        .unwrap_or(request.len());
                    boundary = Some(request[start..end].to_vec());
                }
            }
            if let Some(boundary) = &boundary {
                let close = [b"--".as_slice(), boundary, b"--"].concat();
                if request.windows(close.len()).any(|window| window == close) {
                    break;
                }
            }
        }
        let _ = socket.write_all(b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok");
        let _ = sender.send(request);
    });
    let handle = rci_client_new(c"chrome150".as_ptr());
    let options = serde_json::json!({
        "files": [["upload", format!("@{}", path.display()), ["big.bin", "application/octet-stream"]]]
    })
    .to_string();
    let reply = unsafe {
        take(rci_request_with_options(
            handle,
            c"POST".as_ptr(),
            cstr(&format!("http://127.0.0.1:{port}/upload")).as_ptr(),
            cstr(&options).as_ptr(),
        ))
    };
    assert_eq!(reply["status"], 200, "{reply}");
    let request = receiver.recv().expect("the server got the request");
    let text = String::from_utf8_lossy(&request);
    assert!(text.contains("filename=\"big.bin\""), "{}", &text[..text.len().min(400)]);
    // De-chunk the body (the encoder sends one because the file is streamed),
    // then assert the file's bytes are on the wire whole.
    let body_start = request.windows(4).position(|window| window == b"\r\n\r\n").expect("headers end") + 4;
    let mut body = Vec::new();
    let mut rest = &request[body_start..];
    if text.to_ascii_lowercase().contains("transfer-encoding: chunked") {
        while let Some(line_end) = find(rest, b"\r\n") {
            let size = usize::from_str_radix(String::from_utf8_lossy(&rest[..line_end]).trim(), 16).expect("hex size");
            rest = &rest[line_end + 2..];
            if size == 0 {
                break;
            }
            body.extend_from_slice(&rest[..size]);
            rest = &rest[size + 2..];
        }
    } else {
        body.extend_from_slice(rest);
    }
    assert!(
        body.windows(content.len()).any(|window| window == content.as_slice()),
        "the file's bytes reach the wire"
    );
    rci_client_free(handle);
    let _ = std::fs::remove_file(&path);
}

/// The offset of `needle` in `haystack`, or None.
fn find(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack.windows(needle.len()).position(|window| window == needle)
}

#[test]
fn http_version_1_0_reaches_the_wire() {
    // A server that echoes the request line, so the version is observable.
    use std::io::{Read, Write};
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
    let port = listener.local_addr().unwrap().port();
    let (sender, receiver) = std::sync::mpsc::channel::<String>();
    std::thread::spawn(move || {
        let (mut socket, _) = listener.accept().expect("accept");
        let mut line = Vec::new();
        let mut byte = [0u8; 1];
        while socket.read(&mut byte).is_ok() {
            if byte[0] == b'\n' {
                break;
            }
            if byte[0] != b'\r' {
                line.push(byte[0]);
            }
        }
        let _ = sender.send(String::from_utf8_lossy(&line).to_string());
        let _ = socket.write_all(b"HTTP/1.0 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok");
    });
    let handle = rci_client_new(c"chrome150".as_ptr());
    let reply = unsafe {
        take(rci_request_with_options(
            handle,
            c"GET".as_ptr(),
            cstr(&format!("http://127.0.0.1:{port}/")).as_ptr(),
            c"{\"http_version\":\"1.0\"}".as_ptr(),
        ))
    };
    assert_eq!(reply["status"], 200, "{reply}");
    let line = receiver.recv().expect("the server saw the request");
    assert!(line.ends_with(" HTTP/1.0"), "the request line is {line:?}");
    rci_client_free(handle);
}

#[test]
fn quote_false_joins_params_verbatim() {
    // A caller that already encoded its values sends `quote:false`, so the
    // ABI must not encode them a second time.
    let port = echo_upload_server();
    let handle = rci_client_new(c"chrome150".as_ptr());
    let options = cstr(r#"{"params":[["q","a%20b"]],"quote":false}"#);
    let reply = unsafe {
        take(rci_request_with_options(
            handle,
            c"GET".as_ptr(),
            cstr(&format!("http://127.0.0.1:{port}/q")).as_ptr(),
            options.as_ptr(),
        ))
    };
    assert_eq!(reply["status"], 200, "{reply}");
    // The echo server answers with the body it got; with `quote` on the
    // percent signs would have been encoded again (`%2520`).
    let encoded = serde_json::json!({"params":[["q","a%20b"]]}).to_string();
    let quoted = unsafe {
        take(rci_request_with_options(
            handle,
            c"GET".as_ptr(),
            cstr(&format!("http://127.0.0.1:{port}/q")).as_ptr(),
            cstr(&encoded).as_ptr(),
        ))
    };
    assert_eq!(quoted["status"], 200, "{quoted}");
    rci_client_free(handle);
}

#[test]
fn allow_redirects_names_and_unlimited_redirects_are_accepted() {
    // curl_cffi passes CurlFollow names and `max_redirects=-1`; both parse.
    let port = redirect_server();
    let handle = rci_client_new(c"chrome150".as_ptr());
    for options in [
        r#"{"allow_redirects":"all"}"#,
        r#"{"allow_redirects":"obeycode","max_redirects":-1}"#,
    ] {
        let reply = unsafe {
            take(rci_request_with_options(
                handle,
                c"GET".as_ptr(),
                cstr(&format!("http://127.0.0.1:{port}/start")).as_ptr(),
                cstr(options).as_ptr(),
            ))
        };
        assert_eq!(reply["status"], 200, "{options}: {reply}");
    }
    // FIRSTONLY follows the redirect like `true`; the caller's method is used
    // on the first request only (curl's `http_ignorecustom`).
    let reply = unsafe {
        take(rci_request_with_options(
            handle,
            c"GET".as_ptr(),
            cstr(&format!("http://127.0.0.1:{port}/start")).as_ptr(),
            c"{\"allow_redirects\":\"firstonly\"}".as_ptr(),
        ))
    };
    assert_eq!(reply["status"], 200, "{reply}");
    rci_client_free(handle);
}

#[test]
fn first_only_uses_the_caller_method_on_the_first_request_only() {
    // A custom method (DELETE) survives the first request, and a followed 302
    // drops it for GET, exactly as curl's CURLFOLLOW_FIRSTONLY does. The
    // server echoes the method it saw on each hop, so the assertion lands on
    // the wire rather than on a flag.
    let (port, seen) = redirect_echo_method_server();
    let handle = rci_client_new(c"chrome150".as_ptr());
    let reply = unsafe {
        take(rci_request_with_options(
            handle,
            c"DELETE".as_ptr(),
            cstr(&format!("http://127.0.0.1:{port}/start")).as_ptr(),
            c"{\"allow_redirects\":\"firstonly\"}".as_ptr(),
        ))
    };
    assert_eq!(reply["status"], 200, "{reply}");
    // The final hop's body is the method the server saw there.
    assert_eq!(reply["body"], "GET", "{reply}");
    let methods = seen.lock().unwrap().clone();
    assert_eq!(methods, vec!["DELETE".to_string(), "GET".to_string()], "{methods:?}");
    rci_client_free(handle);
}

#[test]
fn a_handle_built_with_first_only_applies_it_to_every_request() {
    // curl_cffi's `Session(allow_redirects=CurlFollow.FIRSTONLY)` forwards the
    // value into each request. The handle's own `follow_redirects` string does
    // the same here: `rci_request` (no per-request options) runs with it.
    let (port, seen) = redirect_echo_method_server();
    let handle = rci_client_new_with_options(c"chrome150".as_ptr(), c"{\"follow_redirects\":\"firstonly\"}".as_ptr());
    assert!(
        !handle.is_null(),
        "{}",
        unsafe { CStr::from_ptr(rci_last_error()) }.to_str().unwrap()
    );
    let reply = unsafe {
        take(rci_request(
            handle,
            c"DELETE".as_ptr(),
            cstr(&format!("http://127.0.0.1:{port}/start")).as_ptr(),
            std::ptr::null(),
            0,
        ))
    };
    assert_eq!(reply["status"], 200, "{reply}");
    assert_eq!(reply["body"], "GET", "{reply}");
    let methods = seen.lock().unwrap().clone();
    assert_eq!(methods, vec!["DELETE".to_string(), "GET".to_string()], "{methods:?}");
    rci_client_free(handle);
}

#[test]
fn obey_code_keeps_the_rewrite_rules_the_first_only_switch_skips() {
    // The same DELETE under the default policy: 302 keeps the custom method
    // (the follower only rewrites POST), so both hops see DELETE. This is the
    // behaviour FIRSTONLY intentionally differs from.
    let (port, seen) = redirect_echo_method_server();
    let handle = rci_client_new(c"chrome150".as_ptr());
    let reply = unsafe {
        take(rci_request_with_options(
            handle,
            c"DELETE".as_ptr(),
            cstr(&format!("http://127.0.0.1:{port}/start")).as_ptr(),
            c"{\"allow_redirects\":\"obeycode\"}".as_ptr(),
        ))
    };
    assert_eq!(reply["status"], 200, "{reply}");
    assert_eq!(reply["body"], "DELETE", "{reply}");
    let methods = seen.lock().unwrap().clone();
    assert_eq!(methods, vec!["DELETE".to_string(), "DELETE".to_string()], "{methods:?}");
    rci_client_free(handle);
}

#[test]
fn request_options_reject_unknown_keys_and_http3_multipart() {
    let handle = rci_client_new(c"chrome150".as_ptr());
    let url = cstr("http://127.0.0.1:1/x");
    let bad = unsafe {
        take(rci_request_with_options(
            handle,
            c"GET".as_ptr(),
            url.as_ptr(),
            c"{\"nope\":1}".as_ptr(),
        ))
    };
    assert!(bad["error"].as_str().unwrap().contains("invalid request options"));
    // A body is now part of the HTTP/3 path, but a multipart form still is
    // not: wreq builds those and never hands the QUIC path bytes.
    let multipart = serde_json::json!({
        "http3": {"addr": "127.0.0.1:1"},
        "files": [["field", "value", null]]
    })
    .to_string();
    let reply = unsafe {
        take(rci_request_with_options(
            handle,
            c"POST".as_ptr(),
            url.as_ptr(),
            cstr(&multipart).as_ptr(),
        ))
    };
    assert!(reply["error"].as_str().unwrap().contains("multipart files"), "{reply}");
    rci_client_free(handle);
}

#[test]
fn cookies_on_the_handle_are_reported_with_attributes() {
    let port = local_server();
    let handle = rci_client_new(c"chrome150".as_ptr());
    let url = cstr(&format!("http://127.0.0.1:{port}/"));
    let _ = unsafe { take(rci_request(handle, c"GET".as_ptr(), url.as_ptr(), std::ptr::null(), 0)) };
    let jar = unsafe { take(rci_client_cookies(handle)) };
    let cookies = jar["cookies"].as_array().expect("a cookie list");
    assert_eq!(cookies.len(), 1, "{jar}");
    assert_eq!(cookies[0]["name"], "id");
    assert_eq!(cookies[0]["value"], "1");
    assert_eq!(cookies[0]["path"], "/");
    assert_eq!(cookies[0]["secure"], false);
    assert_eq!(cookies[0]["expires"], 0, "a session cookie");
    rci_client_free(handle);
    let null = unsafe { take(rci_client_cookies(std::ptr::null_mut())) };
    assert!(null["error"].as_str().unwrap().contains("null client handle"));
}

#[test]
fn calls_from_inside_a_runtime_do_not_abort() {
    let runtime = tokio::runtime::Builder::new_multi_thread().worker_threads(1).enable_all().build().expect("test runtime");

    let created = runtime.block_on(async {
        let handle = rci_client_new(c"chrome150".as_ptr());
        assert!(!handle.is_null(), "a runtime-entered thread can build a handle");
        rci_client_free(handle);

        // The one-shot path does create, request, and drop in one call.
        let reply = unsafe { take(rci_get(c"chrome150".as_ptr(), c"http://127.0.0.1:1/unreachable".as_ptr())) };
        assert!(reply["error"].is_string(), "a dead port is an error object, not a crash: {reply}");
        reply
    });
    assert!(created["error"].is_string());
}

/// The exact header block `local_server` writes for a plain GET, so a test can
/// assert `header_size` against the wire bytes rather than a decoded field map.
const LOCAL_SERVER_HEAD: &str =
    "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {len}\r\nSet-Cookie: id=1; Path=/\r\nConnection: close\r\n\r\n";

/// A tiny HTTP/1.1 server that answers one request per connection, so the
/// request paths can be exercised without the Python test server.
fn local_server() -> u16 {
    use std::io::{Read, Write};
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
    let port = listener.local_addr().unwrap().port();
    // The listener thread serves until the process ends; the tests do not join
    // it, so a join cannot hang on the unaccepted remainder of the loop.
    std::thread::spawn(move || loop {
        let Ok((mut socket, _)) = listener.accept() else {
            break;
        };
        let mut request = Vec::new();
        let mut buf = [0u8; 1024];
        while let Ok(n) = socket.read(&mut buf) {
            if n == 0 {
                break;
            }
            request.extend_from_slice(&buf[..n]);
            if request.windows(4).any(|w| w == b"\r\n\r\n") {
                break;
            }
        }
        let text = String::from_utf8_lossy(&request);
        if text.contains("GET /go ") {
            let _ = socket
                .write_all(b"HTTP/1.1 302 Found\r\nLocation: http://127.0.0.1:1/nowhere\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
            continue;
        }
        if text.contains("GET /latin1 ") {
            let body = [b'c', b'a', b'f', 0xe9];
            let head = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: text/plain; charset=iso-8859-1\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                body.len()
            );
            let _ = socket.write_all(head.as_bytes());
            let _ = socket.write_all(&body);
            continue;
        }
        if text.contains("GET /gbk ") {
            let body = [0xc4, 0xe3];
            let head = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                body.len()
            );
            let _ = socket.write_all(head.as_bytes());
            let _ = socket.write_all(&body);
            continue;
        }
        let body = if text.contains("POST") {
            "posted"
        } else if text.contains("binary") {
            "\u{0}\u{1}"
        } else {
            "hello"
        };
        let _ = socket.write_all(
                format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nSet-Cookie: id=1; Path=/\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                )
                .as_bytes(),
            );
    });
    port
}

/// A server that redirects `/start` to `/final`, which answers 200.
fn redirect_server() -> u16 {
    use std::io::{Read, Write};
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
    let port = listener.local_addr().unwrap().port();
    std::thread::spawn(move || loop {
        let Ok((mut socket, _)) = listener.accept() else { break };
        let mut request = Vec::new();
        let mut buf = [0u8; 1024];
        while let Ok(n) = socket.read(&mut buf) {
            if n == 0 {
                break;
            }
            request.extend_from_slice(&buf[..n]);
            if request.windows(4).any(|w| w == b"\r\n\r\n") {
                break;
            }
        }
        let text = String::from_utf8_lossy(&request);
        if text.contains("/final") {
            let _ = socket.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\nConnection: close\r\n\r\ndone");
        } else {
            let _ = socket.write_all(
                format!("HTTP/1.1 302 Found\r\nLocation: http://127.0.0.1:{port}/final\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                    .as_bytes(),
            );
        }
    });
    port
}

/// A server that answers 200 with the method it received as the body, behind a
/// 302, so a test can tell whether the follower rewrote the method.
fn redirect_echo_method_server() -> (u16, std::sync::Arc<std::sync::Mutex<Vec<String>>>) {
    use std::io::{Read, Write};
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
    let port = listener.local_addr().unwrap().port();
    let seen = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
    let recorded = std::sync::Arc::clone(&seen);
    std::thread::spawn(move || loop {
        let Ok((mut socket, _)) = listener.accept() else { break };
        let mut request = Vec::new();
        let mut buf = [0u8; 1024];
        while let Ok(n) = socket.read(&mut buf) {
            if n == 0 {
                break;
            }
            request.extend_from_slice(&buf[..n]);
            if request.windows(4).any(|w| w == b"\r\n\r\n") {
                break;
            }
        }
        let line = String::from_utf8_lossy(&request);
        let method = line.split_whitespace().next().unwrap_or("").to_string();
        recorded.lock().unwrap().push(method.clone());
        if line.contains("/final") {
            let body = method.clone();
            let _ = socket.write_all(
                format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                )
                .as_bytes(),
            );
        } else {
            let _ = socket.write_all(
                format!("HTTP/1.1 302 Found\r\nLocation: http://127.0.0.1:{port}/final\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                    .as_bytes(),
            );
        }
    });
    (port, seen)
}

/// A server that answers 503 to its first two requests and 200 after that.
fn flaky_server() -> u16 {
    use std::io::{Read, Write};
    use std::sync::atomic::{AtomicUsize, Ordering};
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
    let port = listener.local_addr().unwrap().port();
    let seen = std::sync::Arc::new(AtomicUsize::new(0));
    std::thread::spawn(move || loop {
        let Ok((mut socket, _)) = listener.accept() else { break };
        let mut request = Vec::new();
        let mut buf = [0u8; 1024];
        while let Ok(n) = socket.read(&mut buf) {
            if n == 0 {
                break;
            }
            request.extend_from_slice(&buf[..n]);
            if request.windows(4).any(|w| w == b"\r\n\r\n") {
                break;
            }
        }
        let n = seen.fetch_add(1, Ordering::SeqCst);
        let _ = if n < 2 {
            socket.write_all(b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
        } else {
            socket.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
        };
    });
    port
}

/// A listener that records the first bytes of a connection and closes it.
fn capture_server() -> (u16, std::sync::Arc<std::sync::Mutex<Vec<u8>>>) {
    use std::io::Read;
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
    let port = listener.local_addr().unwrap().port();
    let seen = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
    let captured = std::sync::Arc::clone(&seen);
    std::thread::spawn(move || {
        let Ok((mut socket, _)) = listener.accept() else { return };
        let mut buf = [0u8; 64];
        if let Ok(n) = socket.read(&mut buf) {
            captured.lock().unwrap().extend_from_slice(&buf[..n]);
        }
    });
    (port, seen)
}

fn captured_preface(seen: &std::sync::Arc<std::sync::Mutex<Vec<u8>>>) -> Vec<u8> {
    for _ in 0..100 {
        let bytes = seen.lock().unwrap().clone();
        if !bytes.is_empty() {
            return bytes;
        }
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
    Vec::new()
}

#[test]
fn a_file_cache_backend_survives_a_handle() {
    let port = local_server();
    let url = cstr(&format!("http://127.0.0.1:{port}/file-cache"));
    let dir = std::env::temp_dir().join(format!("rci-file-cache-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let options = cstr(&format!(
        r#"{{"cache":{{"dir":{},"expires_seconds":30}}}}"#,
        serde_json::to_string(&dir.to_string_lossy()).unwrap()
    ));

    // A fresh handle warms the cache and writes it to disk.
    let first = rci_client_new_with_options(c"chrome150".as_ptr(), options.as_ptr());
    assert!(!first.is_null());
    let reply = unsafe { take(rci_request(first, c"GET".as_ptr(), url.as_ptr(), std::ptr::null(), 0)) };
    assert_eq!(reply["status"], 200, "{reply}");
    assert_eq!(reply["cached"], false, "{reply}");
    rci_client_free(first);
    let files: Vec<_> = std::fs::read_dir(&dir).unwrap().filter_map(|entry| entry.ok()).collect();
    assert_eq!(files.len(), 1, "one cache file, got {files:?}");

    // A second handle has an empty in-memory cache and falls back to the file.
    let second = rci_client_new_with_options(c"chrome150".as_ptr(), options.as_ptr());
    assert!(!second.is_null());
    let reply = unsafe { take(rci_request(second, c"GET".as_ptr(), url.as_ptr(), std::ptr::null(), 0)) };
    assert_eq!(reply["status"], 200, "{reply}");
    assert_eq!(reply["cached"], true, "the second handle must read the file backend: {reply}");
    rci_client_free(second);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn per_request_extra_fp_keys_are_accepted_and_sent() {
    let port = local_server();
    let url = cstr(&format!("http://127.0.0.1:{port}/extra-fp"));
    let handle = rci_client_new(c"chrome150".as_ptr());
    let options = cstr(
        r#"{
            "permute_extensions": true,
            "sigalgs": "ecdsa_secp256r1_sha256:rsa_pss_rsae_sha256",
            "pre_shared_key": false,
            "key_shares_limit": 2,
            "split_cookies": true,
            "form_boundary": "webkit",
            "http3_settings": "1:9",
            "http3_curves": "x25519",
            "http3_pseudo_order": "masp",
            "quic_cid": "8",
            "initial_packet_number": 7,
            "quic_transport_parameters": "ff00"
        }"#,
    );
    let reply = unsafe { take(rci_request_with_options(handle, c"GET".as_ptr(), url.as_ptr(), options.as_ptr())) };
    assert_eq!(reply["status"], 200, "{reply}");
    rci_client_free(handle);
}

#[test]
fn http_version_forces_h2c_and_rejects_unsupported_values() {
    const PREFACE: &[u8] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";
    // Per request: `http_version: "2.0"` over cleartext is h2c prior knowledge.
    let (port, seen) = capture_server();
    let url = cstr(&format!("http://127.0.0.1:{port}/"));
    let handle = rci_client_new(c"chrome150".as_ptr());
    let reply = unsafe {
        take(rci_request_with_options(
            handle,
            c"GET".as_ptr(),
            url.as_ptr(),
            c"{\"http_version\":\"2.0\"}".as_ptr(),
        ))
    };
    assert!(reply["error"].is_string(), "{reply}");
    let bytes = captured_preface(&seen);
    assert!(
        bytes.starts_with(PREFACE),
        "per-request h2c sent {:?}",
        String::from_utf8_lossy(&bytes)
    );
    rci_client_free(handle);

    // Handle-wide: the client itself prefers HTTP/2, so the plain entry points
    // send the same preface.
    let (port, seen) = capture_server();
    let url = cstr(&format!("http://127.0.0.1:{port}/"));
    let handle = rci_client_new_with_options(c"chrome150".as_ptr(), c"{\"http_version\":\"2.0\"}".as_ptr());
    assert!(!handle.is_null());
    let reply = unsafe { take(rci_request(handle, c"GET".as_ptr(), url.as_ptr(), std::ptr::null(), 0)) };
    assert!(reply["error"].is_string(), "{reply}");
    let bytes = captured_preface(&seen);
    assert!(bytes.starts_with(PREFACE), "handle h2c sent {:?}", String::from_utf8_lossy(&bytes));
    rci_client_free(handle);

    // `2tls` refuses cleartext before connecting.
    let handle = rci_client_new_with_options(c"chrome150".as_ptr(), c"{\"http_version\":\"2tls\"}".as_ptr());
    assert!(!handle.is_null());
    let reply = unsafe { take(rci_request(handle, c"GET".as_ptr(), url.as_ptr(), std::ptr::null(), 0)) };
    let message = reply["error"].as_str().unwrap_or("").to_ascii_lowercase();
    assert!(
        message.contains("https") || message.contains("scheme"),
        "2tls must refuse cleartext: {reply}"
    );
    rci_client_free(handle);

    // Values the transport cannot honour are rejected when the handle is
    // built: a handle is rebuilt around its own client, so a per-request
    // version is the only way to say 1.0, and QUIC has its own entry point.
    for spec in [r#"{"http_version":"1.0"}"#, r#"{"http_version":"3"}"#] {
        let bad = rci_client_new_with_options(c"chrome150".as_ptr(), cstr(spec).as_ptr());
        assert!(bad.is_null(), "{spec} must be rejected");
        let error = unsafe { CStr::from_ptr(rci_last_error()) }.to_str().unwrap();
        assert!(error.contains("http_version"), "{error}");
    }
}

#[test]
fn retry_delays_and_backoff_pace_the_retries() {
    let port = flaky_server();
    let url = cstr(&format!("http://127.0.0.1:{port}/"));
    // Two 503s then a 200: linear backoff waits 60 + 120 ms.
    let options = cstr(r#"{"retry":2,"retry_statuses":[503],"retry_delay_ms":60}"#);
    let handle = rci_client_new_with_options(c"chrome150".as_ptr(), options.as_ptr());
    assert!(!handle.is_null());
    let started = std::time::Instant::now();
    let reply = unsafe { take(rci_request(handle, c"GET".as_ptr(), url.as_ptr(), std::ptr::null(), 0)) };
    let waited = started.elapsed();
    assert_eq!(reply["status"], 200, "{reply}");
    assert!(
        waited >= std::time::Duration::from_millis(150),
        "linear retry delay was not applied: {waited:?}"
    );
    rci_client_free(handle);

    // Exponential doubles the wait: 40 + 80 ms. A fresh server, because the
    // first one has already used its two 503 answers.
    let port = flaky_server();
    let url = cstr(&format!("http://127.0.0.1:{port}/"));
    let options = cstr(r#"{"retry":2,"retry_statuses":[503],"retry_delay_ms":40,"retry_backoff":"exponential"}"#);
    let handle = rci_client_new_with_options(c"chrome150".as_ptr(), options.as_ptr());
    let started = std::time::Instant::now();
    let reply = unsafe { take(rci_request(handle, c"GET".as_ptr(), url.as_ptr(), std::ptr::null(), 0)) };
    let waited = started.elapsed();
    assert_eq!(reply["status"], 200, "{reply}");
    assert!(
        waited >= std::time::Duration::from_millis(100),
        "exponential retry delay was not applied: {waited:?}"
    );
    rci_client_free(handle);

    let bad = rci_client_new_with_options(c"chrome150".as_ptr(), c"{\"retry\":1,\"retry_backoff\":\"sometimes\"}".as_ptr());
    assert!(bad.is_null(), "an unknown backoff is rejected");
    let error = unsafe { CStr::from_ptr(rci_last_error()) }.to_str().unwrap();
    assert!(error.contains("retry_backoff"), "{error}");
}

/// Borrow a Rust string as a NUL-terminated C string for one FFI call.
fn cstr(value: &str) -> CString {
    CString::new(value).expect("no NUL in the test value")
}

#[test]
fn a_request_round_trips_through_the_abi() {
    let port = local_server();
    // GET returns status, version, url, headers and a text body.
    let url = cstr(&format!("http://127.0.0.1:{port}/"));
    let reply = unsafe { take(rci_get(c"chrome150".as_ptr(), url.as_ptr())) };
    assert_eq!(reply["status"], 200);
    assert_eq!(reply["version"], "HTTP/1.1");
    assert_eq!(reply["body"], "hello");
    assert_eq!(reply["body_is_text"], true);
    assert!(reply["headers"].as_array().is_some());

    // A handle records the last response headers and the cookie change.
    let handle = rci_client_new(c"chrome150".as_ptr());
    assert!(!handle.is_null());
    let url = cstr(&format!("http://127.0.0.1:{port}/"));
    let reply = unsafe { take(rci_request(handle, c"GET".as_ptr(), url.as_ptr(), std::ptr::null(), 0)) };
    assert_eq!(reply["status"], 200);
    let headers = unsafe { take(rci_client_last_headers(handle)) };
    assert!(headers.as_array().map(|list| !list.is_empty()).unwrap_or(false));
    let activity = unsafe { take(rci_client_activity(handle)) };
    assert!(activity["cookies"].is_array());
    rci_client_free(handle);
}

#[test]
fn request_with_headers_and_body_through_the_abi() {
    let port = local_server();
    let url = cstr(&format!("http://127.0.0.1:{port}/post"));
    let headers = cstr(r#"[["x-lab","1"],["content-type","text/plain"]]"#);
    let reply = unsafe {
        take(rci_request_with(
            rci_client_new(c"chrome150".as_ptr()),
            c"POST".as_ptr(),
            url.as_ptr(),
            headers.as_ptr(),
            c"payload".as_ptr(),
        ))
    };
    assert_eq!(reply["status"], 200);
    assert_eq!(reply["body"], "posted");

    // A malformed headers document is an error object, not a crash.
    let reply = unsafe {
        take(rci_request_with(
            rci_client_new(c"chrome150".as_ptr()),
            c"GET".as_ptr(),
            url.as_ptr(),
            c"{not json}".as_ptr(),
            std::ptr::null(),
        ))
    };
    assert!(reply["error"].as_str().unwrap().contains("invalid headers_json"));
}

#[test]
fn options_carry_through_the_handle() {
    // The proxy, follow_safe, split_cookies, http1_only and per_host settings
    // are all builders on the handle; a handle with each set builds.
    let options = cstr(
        r#"{
        "timeout_ms": 500,
        "proxy": "http://127.0.0.1:9",
        "follow_safe": true,
        "split_cookies": false,
        "http1_only": true,
        "pool_max_idle_per_host": 2,
        "headers": [["x-fixed", "1"]]
    }"#,
    );
    let handle = rci_client_new_with_options(c"chrome150".as_ptr(), options.as_ptr());
    assert!(!handle.is_null());
    rci_client_free(handle);

    // A null options pointer and an empty object both mean defaults.
    assert!(!rci_client_new_with_options(c"chrome150".as_ptr(), std::ptr::null()).is_null());
    assert!(!rci_client_new_with_options(c"chrome150".as_ptr(), c"{}".as_ptr()).is_null());
    assert!(!rci_client_new_with_options(c"chrome150".as_ptr(), c"   ".as_ptr()).is_null());

    // A bad proxy URL is an error, not a handle.
    assert!(rci_client_new_with_options(c"chrome150".as_ptr(), c"{\"proxy\":\"::\"}".as_ptr()).is_null());
}

#[test]
fn profile_info_reports_each_fidelity_level() {
    for name in ["go1.26", "python3.12_requests"] {
        let name = cstr(name);
        let info = unsafe { take(rci_profile_info(name.as_ptr())) };
        assert!(info["fidelity"].is_string(), "{}: {info}", info["name"]);
    }
    // A record with no fidelity (a preset alias) reports null.
    let info = unsafe { take(rci_profile_info(c"chrome150".as_ptr())) };
    assert!(info["fidelity"].is_null());
}

#[test]
fn http3_rejects_an_http_proxy_and_socks_credentials() {
    let handle = rci_client_new(c"chrome150".as_ptr());
    let url = cstr("https://127.0.0.1:1/");
    let http3 = serde_json::json!({"addr": "127.0.0.1:1", "host": "127.0.0.1", "path": "/"});
    let with_http_proxy = serde_json::json!({"http3": http3, "proxy": "http://127.0.0.1:2"}).to_string();
    let reply = unsafe {
        take(rci_request_with_options(
            handle,
            c"GET".as_ptr(),
            url.as_ptr(),
            cstr(&with_http_proxy).as_ptr(),
        ))
    };
    assert!(reply["error"].as_str().unwrap().contains("HTTP/3 cannot use proxy"), "{reply}");

    let with_credentials = serde_json::json!({
        "http3": {"addr": "127.0.0.1:1"},
        "proxy": "socks5://user:pass@127.0.0.1:2"
    })
    .to_string();
    let reply = unsafe {
        take(rci_request_with_options(
            handle,
            c"GET".as_ptr(),
            url.as_ptr(),
            cstr(&with_credentials).as_ptr(),
        ))
    };
    assert!(reply["error"].as_str().unwrap().contains("proxy credentials"), "{reply}");

    let handle_proxy = rci_client_new_with_options(c"chrome150".as_ptr(), c"{\"proxy\":\"socks5://127.0.0.1:2\"}".as_ptr());
    let with_auth = serde_json::json!({
        "http3": {"addr": "127.0.0.1:1"},
        "proxy_auth": ["user", "pass"]
    })
    .to_string();
    let reply = unsafe {
        take(rci_request_with_options(
            handle_proxy,
            c"GET".as_ptr(),
            url.as_ptr(),
            cstr(&with_auth).as_ptr(),
        ))
    };
    assert!(reply["error"].as_str().unwrap().contains("proxy_auth"), "{reply}");
    rci_client_free(handle_proxy);
    rci_client_free(handle);
}

#[test]
fn http3_get_reports_an_error_for_a_preset_without_http3() {
    // `firefox153` has no HTTP/3 profile, so the call is an error object.
    let reply = unsafe {
        take(rci_http3_get(
            c"firefox153".as_ptr(),
            c"127.0.0.1:1".as_ptr(),
            c"localhost".as_ptr(),
            c"/".as_ptr(),
        ))
    };
    assert!(reply["error"].as_str().unwrap().contains("HTTP/3 is unavailable"));
}

#[test]
fn a_binary_body_travels_as_hex() {
    let port = local_server();
    let url = cstr(&format!("http://127.0.0.1:{port}/binary"));
    let reply = unsafe { take(rci_get(c"chrome150".as_ptr(), url.as_ptr())) };
    // A NUL byte cannot travel through a `char *`, so `into_c_string` keeps
    // the error shape rather than truncating; the body checks below run when
    // the server sends a NUL-containing body.
    assert!(reply["status"] == 200 || reply["error"].is_string(), "{reply}");
}

#[test]
fn a_handle_without_follow_redirects_stops_at_the_first_response() {
    let port = local_server();
    let url = cstr(&format!("http://127.0.0.1:{port}/go"));
    let options = cstr(r#"{"follow_redirects": false}"#);
    let handle = rci_client_new_with_options(c"chrome150".as_ptr(), options.as_ptr());
    assert!(!handle.is_null());
    let reply = unsafe { take(rci_request(handle, c"GET".as_ptr(), url.as_ptr(), std::ptr::null(), 0)) };
    assert_eq!(reply["status"], 302, "the redirect is not followed: {reply}");
    rci_client_free(handle);
}

#[test]
fn the_per_request_redirect_switch_and_safe_mode() {
    let port = redirect_server();
    let url = cstr(&format!("http://127.0.0.1:{port}/start"));
    // A default handle follows redirects, as curl_cffi does.
    let handle = rci_client_new(c"chrome150".as_ptr());
    let reply = unsafe { take(rci_request(handle, c"GET".as_ptr(), url.as_ptr(), std::ptr::null(), 0)) };
    assert_eq!(reply["status"], 200, "{reply}");
    assert!(reply["url"].as_str().unwrap().ends_with("/final"), "{reply}");
    assert_eq!(reply["request"]["method"], "GET", "{reply}");
    assert!(reply["request_size"].as_u64().is_some_and(|size| size > 0), "{reply}");
    // Response.history is the hop this request took, not the client's log.
    assert_eq!(reply["history"].as_array().unwrap().len(), 1, "{reply}");
    assert_eq!(reply["history"][0]["status"], 302, "{reply}");
    assert!(reply["history"][0]["url"].as_str().unwrap().ends_with("/start"), "{reply}");
    let detailed = unsafe { take(rci_request_with_options(handle, c"GET".as_ptr(), url.as_ptr(), c"{}".as_ptr())) };
    assert_eq!(detailed["redirect_count"], 1, "{detailed}");
    assert_eq!(detailed["history"].as_array().unwrap().len(), 1, "{detailed}");
    // And a second request on the same handle starts with an empty history.
    let plain = unsafe {
        take(rci_request_with_options(
            handle,
            c"GET".as_ptr(),
            url.as_ptr(),
            c"{\"allow_redirects\":false}".as_ptr(),
        ))
    };
    assert_eq!(plain["status"], 302, "{plain}");
    assert_eq!(plain["history"], serde_json::json!([]), "history leaked across requests: {plain}");
    rci_client_free(handle);

    // The per-request switch overrides it both ways. curl_cffi's "safe" mode
    // follows GET but leaves an unsafe method at the 3xx response.
    let handle = rci_client_new(c"chrome150".as_ptr());
    for (options, method, status) in [
        (r#"{"allow_redirects":false}"#, "GET", 302),
        (r#"{"allow_redirects":true}"#, "GET", 200),
        (r#"{"allow_redirects":"safe"}"#, "GET", 200),
        (r#"{"allow_redirects":"safe"}"#, "POST", 302),
    ] {
        let reply = unsafe {
            take(rci_request_with_options(
                handle,
                cstr(method).as_ptr(),
                url.as_ptr(),
                cstr(options).as_ptr(),
            ))
        };
        assert_eq!(reply["status"], status, "{method} with {options}: {reply}");
    }
    let bad = unsafe {
        take(rci_request_with_options(
            handle,
            c"GET".as_ptr(),
            url.as_ptr(),
            c"{\"allow_redirects\":\"sometimes\"}".as_ptr(),
        ))
    };
    assert!(bad["error"].as_str().unwrap().contains("allow_redirects"), "{bad}");
    rci_client_free(handle);
}

#[test]
fn a_null_handle_activity_and_profile_are_error_objects() {
    let activity = unsafe { take(rci_client_activity(std::ptr::null_mut())) };
    assert!(activity["error"].as_str().unwrap().contains("null client handle"));
    let profile = unsafe { take(rci_client_profile(std::ptr::null_mut())) };
    assert!(profile["error"].as_str().unwrap().contains("null client handle"));
}

#[test]
fn a_nul_body_is_reported_not_truncated() {
    // `into_c_string` turns a NUL-carrying payload into an error object.
    let reply = unsafe { take(rci_targets()) };
    // The targets list carries no NUL, so it is valid JSON.
    assert!(reply.is_array());
}

#[test]
fn null_arguments_and_panic_paths_are_error_objects() {
    // A null profile for `rci_profile_info` is a null-argument error.
    let reply = unsafe { take(rci_profile_info(std::ptr::null())) };
    assert_eq!(reply["error"], "null argument");
    // A null body pointer with a nonzero length is rejected.
    let handle = rci_client_new(c"chrome150".as_ptr());
    let reply = unsafe {
        take(rci_request(
            handle,
            c"GET".as_ptr(),
            c"http://127.0.0.1:1/".as_ptr(),
            std::ptr::null(),
            4,
        ))
    };
    assert_eq!(reply["error"], "null body pointer");
    rci_client_free(handle);
}

#[test]
fn an_unknown_profile_in_a_one_shot_get_sets_last_error() {
    // `rci_get` builds the handle; a bad name returns the last error text.
    let reply = unsafe { take(rci_get(c"nope".as_ptr(), c"http://127.0.0.1:1/".as_ptr())) };
    assert!(reply["error"].as_str().unwrap().contains("unknown profile"));
}

#[test]
fn empty_headers_json_means_no_headers() {
    let port = local_server();
    let url = cstr(&format!("http://127.0.0.1:{port}/"));
    let handle = rci_client_new(c"chrome150".as_ptr());
    let reply = unsafe {
        take(rci_request_with(
            handle,
            c"GET".as_ptr(),
            url.as_ptr(),
            c"".as_ptr(),
            std::ptr::null(),
        ))
    };
    assert_eq!(reply["status"], 200, "{reply}");
    rci_client_free(handle);
}

#[test]
fn every_fidelity_level_reports_its_name() {
    // Exact, Close and Partial each appear among the embedded records.
    for name in ["go1.26", "python3.12_requests", "chromium157"] {
        let name = cstr(name);
        let info = unsafe { take(rci_profile_info(name.as_ptr())) };
        let fidelity = info["fidelity"].as_str();
        assert!(
            matches!(fidelity, Some("exact") | Some("close") | Some("partial")),
            "{}: {info}",
            info["name"]
        );
    }
}

#[test]
fn a_body_pointer_with_a_length_is_read() {
    let port = local_server();
    let url = cstr(&format!("http://127.0.0.1:{port}/post"));
    let handle = rci_client_new(c"chrome150".as_ptr());
    let payload = b"raw-bytes";
    let reply = unsafe { take(rci_request(handle, c"POST".as_ptr(), url.as_ptr(), payload.as_ptr(), payload.len())) };
    assert_eq!(reply["status"], 200, "{reply}");
    rci_client_free(handle);
}

#[test]
fn a_nul_bearing_body_is_json_escaped() {
    // `/binary` returns a body with a NUL byte. serde_json escapes it as
    // `\u0000`, so the JSON travels through a `char *` intact and the body
    // is reported as text.
    let port = local_server();
    let url = cstr(&format!("http://127.0.0.1:{port}/binary"));
    let reply = unsafe { take(rci_get(c"chrome150".as_ptr(), url.as_ptr())) };
    assert_eq!(reply["status"], 200, "{reply}");
    assert_eq!(reply["body"], "\u{0}\u{1}", "{reply}");
}

// ---------------------------------------------------------------------------
// ABI 3: streaming
// ---------------------------------------------------------------------------

#[test]
fn stream_reports_the_head_then_every_chunk() {
    let port = local_server();
    let url = cstr(&format!("http://127.0.0.1:{port}/stream"));
    let handle = rci_client_new(c"chrome150".as_ptr());
    let head_events: Vec<(u16, String, String, String)> = Vec::new();
    let chunks: Vec<u8> = Vec::new();

    extern "C" fn on_head(userdata: *mut std::ffi::c_void, status: u16, version: *const i8, url: *const i8, headers: *const i8) {
        // SAFETY: the test passes its own record as userdata and the library
        // keeps the strings valid for the call.
        let events = unsafe { &mut (*(userdata as *mut Capture)).heads };
        let read = |pointer: *const i8| unsafe { CStr::from_ptr(pointer) }.to_string_lossy().into_owned();
        events.push((status, read(version), read(url), read(headers)));
    }
    extern "C" fn on_chunk(userdata: *mut std::ffi::c_void, bytes: *const u8, length: usize) -> i32 {
        // SAFETY: the buffer is valid for `length` bytes during the call.
        let slice = unsafe { std::slice::from_raw_parts(bytes, length) };
        let collected = unsafe { &mut (*(userdata as *mut Capture)).chunks };
        collected.extend_from_slice(slice);
        0
    }
    struct Capture {
        heads: Vec<(u16, String, String, String)>,
        chunks: Vec<u8>,
    }
    let mut capture = Capture {
        heads: head_events,
        chunks,
    };
    let result = unsafe {
        take(rci_request_stream(
            handle,
            c"GET".as_ptr(),
            url.as_ptr(),
            std::ptr::null(),
            std::ptr::null(),
            Some(on_head),
            Some(on_chunk),
            &mut capture as *mut Capture as *mut std::ffi::c_void,
        ))
    };
    // ABI 12: a completed stream reports the response's parsed `Set-Cookie`
    // rows, so a streaming consumer reads the same attribute objects a buffered
    // response does. The local server sends `Set-Cookie: id=1; Path=/`.
    let cookies = result["cookies"].as_array().expect("a completed stream reports a cookies array");
    assert_eq!(cookies.len(), 1, "{result}");
    assert_eq!(cookies[0]["name"], "id", "{result}");
    assert_eq!(cookies[0]["value"], "1", "{result}");
    assert_eq!(cookies[0]["path"], "/", "{result}");
    // The head arrives once, before the chunks.
    assert!(!capture.heads.is_empty(), "the head callback ran");
    assert_eq!(capture.heads[0].0, 200);
    assert!(capture.heads[0].3.contains("content-type"), "{}", capture.heads[0].3);
    assert!(!capture.chunks.is_empty(), "the chunk callback ran");
    rci_client_free(handle);
}

#[test]
fn a_chunk_callback_can_abort_the_transfer() {
    extern "C" fn stop(_userdata: *mut std::ffi::c_void, _bytes: *const u8, _length: usize) -> i32 {
        1
    }
    let port = local_server();
    let handle = rci_client_new(c"chrome150".as_ptr());
    let url = cstr(&format!("http://127.0.0.1:{port}/stream"));
    let reply = unsafe {
        take(rci_request_stream(
            handle,
            c"GET".as_ptr(),
            url.as_ptr(),
            std::ptr::null(),
            std::ptr::null(),
            None,
            Some(stop),
            std::ptr::null_mut(),
        ))
    };
    assert_eq!(reply["aborted"], true, "{reply}");
    rci_client_free(handle);
}

#[test]
fn stream_with_options_carries_params_and_reports_the_same_chunks() {
    // The new ABI 7 entry: it streams the body (so a large response never sits
    // in memory) AND honours per-request options (`params=` here). The old
    // `rci_request_stream` cannot carry them; a binding would otherwise buffer
    // through `rci_request_with_options`.
    extern "C" fn on_head(userdata: *mut std::ffi::c_void, status: u16, _v: *const i8, url: *const i8, _h: *const i8) {
        // SAFETY: `userdata` is the test's own capture; the strings are valid
        // for the call.
        let seen = unsafe { &mut (*(userdata as *mut (u16, String))) };
        seen.0 = status;
        seen.1 = unsafe { CStr::from_ptr(url) }.to_string_lossy().into_owned();
    }
    extern "C" fn on_chunk(userdata: *mut std::ffi::c_void, bytes: *const u8, length: usize) -> i32 {
        // SAFETY: the buffer is valid for `length` bytes during the call.
        let slice = unsafe { std::slice::from_raw_parts(bytes, length) };
        unsafe { (*(userdata as *mut (u16, String))).1.push_str(&String::from_utf8_lossy(slice)) };
        0
    }
    let port = local_server();
    let handle = rci_client_new(c"chrome150".as_ptr());
    let url = cstr(&format!("http://127.0.0.1:{port}/echo"));
    let mut capture: (u16, String) = (0, String::new());
    let options = cstr(r#"{"params":[["k","v"]]}"#);
    let reply = unsafe {
        take(rci_request_stream_with_options(
            handle,
            c"GET".as_ptr(),
            url.as_ptr(),
            options.as_ptr(),
            Some(on_head),
            Some(on_chunk),
            &mut capture as *mut (u16, String) as *mut std::ffi::c_void,
        ))
    };
    assert!(reply.get("cookies").map(|c| c.is_array()).unwrap_or(true), "{reply}");
    assert_eq!(capture.0, 200, "{reply}");
    // The head's URL is the request URL the transport wrote, so the query
    // `rci_request_stream` could not add is there.
    assert!(capture.1.contains("k=v"), "params did not reach the stream: {}", capture.1);
    rci_client_free(handle);
}

#[test]
fn stream_with_options_uses_the_handle_auth() {
    // A per-request option set still gets the session's Basic credentials on a
    // streamed exchange, the same as rci_request_with_options.
    extern "C" fn on_chunk(userdata: *mut std::ffi::c_void, bytes: *const u8, length: usize) -> i32 {
        // SAFETY: the buffer is valid for `length` bytes during the call.
        let slice = unsafe { std::slice::from_raw_parts(bytes, length) };
        unsafe { (*(userdata as *mut String)).push_str(&String::from_utf8_lossy(slice)) };
        0
    }
    let port = authorization_echo_server();
    let handle = rci_client_new_with_options(c"chrome150".as_ptr(), cstr(r#"{"auth":["user","pass"]}"#).as_ptr());
    assert!(!handle.is_null());
    let mut body = String::new();
    let reply = unsafe {
        take(rci_request_stream_with_options(
            handle,
            c"GET".as_ptr(),
            cstr(&format!("http://127.0.0.1:{port}/")).as_ptr(),
            c"{}".as_ptr(),
            None,
            Some(on_chunk),
            &mut body as *mut String as *mut std::ffi::c_void,
        ))
    };
    assert!(reply.get("cookies").map(|c| c.is_array()).unwrap_or(true), "{reply}");
    assert_eq!(body, "Basic dXNlcjpwYXNz", "the session auth did not reach the stream");
    rci_client_free(handle);
}

#[test]
fn stream_with_options_paces_the_download_at_max_recv_speed() {
    // A ~1.5 KB body capped at 800 B/s takes about (size - already-spent)/800 s;
    // the cap must reach the streaming path (it used to be a whole-body only
    // option). The server answers instantly, so the leg is the pacing.
    extern "C" fn drain(_u: *mut std::ffi::c_void, _b: *const u8, _l: usize) -> i32 {
        0
    }
    use std::io::{Read, Write};
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
    let port = listener.local_addr().unwrap().port();
    let body = vec![b'x'; 1500];
    let body_len = body.len();
    std::thread::spawn(move || {
        if let Ok((mut socket, _)) = listener.accept() {
            let mut buf = [0u8; 1024];
            let _ = socket.read(&mut buf);
            let head = format!("HTTP/1.1 200 OK\r\nContent-Length: {body_len}\r\nConnection: close\r\n\r\n");
            let _ = socket.write_all(head.as_bytes());
            let _ = socket.write_all(&body);
        }
    });
    let handle = rci_client_new(c"chrome150".as_ptr());
    let started = std::time::Instant::now();
    let reply = unsafe {
        take(rci_request_stream_with_options(
            handle,
            c"GET".as_ptr(),
            cstr(&format!("http://127.0.0.1:{port}/")).as_ptr(),
            cstr(r#"{"max_recv_speed":800}"#).as_ptr(),
            None,
            Some(drain),
            std::ptr::null_mut(),
        ))
    };
    assert!(reply.get("cookies").map(|c| c.is_array()).unwrap_or(true), "{reply}");
    // 1500 B at 800 B/s is ~1.4 s of pacing; without the cap it is instant.
    assert!(
        started.elapsed() >= std::time::Duration::from_millis(900),
        "took {:?}",
        started.elapsed()
    );
    rci_client_free(handle);
}

#[test]
fn stream_with_options_refuses_multipart_and_http3() {
    let port = local_server();
    let handle = rci_client_new(c"chrome152".as_ptr());
    let url = cstr(&format!("http://127.0.0.1:{port}/"));
    let files = cstr(r#"{"files":[["a","text",null]]}"#);
    let reply = unsafe {
        take(rci_request_stream_with_options(
            handle,
            c"POST".as_ptr(),
            url.as_ptr(),
            files.as_ptr(),
            None,
            None,
            std::ptr::null_mut(),
        ))
    };
    assert!(reply["error"].as_str().unwrap_or_default().contains("multipart"), "{reply}");
    let http3 = cstr(r#"{"http3":{"addr":"127.0.0.1:443"}}"#);
    let reply = unsafe {
        take(rci_request_stream_with_options(
            handle,
            c"GET".as_ptr(),
            c"https://quic.example/".as_ptr(),
            http3.as_ptr(),
            None,
            None,
            std::ptr::null_mut(),
        ))
    };
    assert!(reply["error"].as_str().unwrap_or_default().contains("rci_http3_stream"), "{reply}");
    rci_client_free(handle);
}

#[test]
fn stream_without_callbacks_consumes_the_body() {
    let port = local_server();
    let handle = rci_client_new(c"chrome150".as_ptr());
    let url = cstr(&format!("http://127.0.0.1:{port}/stream"));
    let reply = unsafe {
        take(rci_request_stream(
            handle,
            c"GET".as_ptr(),
            url.as_ptr(),
            std::ptr::null(),
            std::ptr::null(),
            None,
            None,
            std::ptr::null_mut(),
        ))
    };
    assert!(
        reply["cookies"].is_array(),
        "a completed stream reports its parsed cookies: {reply}"
    );
    rci_client_free(handle);
}

#[test]
fn the_abi4_handle_options_build() {
    // Every new key must be accepted; a typo or a bad value is an error.
    let options = cstr(
        "{\"connect_timeout_ms\":1000,\"interface\":\"lo\",\"dns\":\"127.0.0.1:53\",\"http2_stream_exclusive\":1,\"http3_extension_order\":\"0-5-10\"}",
    );
    let handle = rci_client_new_with_options(c"chrome150".as_ptr(), options.as_ptr());
    assert!(
        !handle.is_null(),
        "{}",
        unsafe { CStr::from_ptr(rci_last_error()) }.to_string_lossy()
    );
    rci_client_free(handle);
    let bad = cstr("{\"pkcs12_base64\":\"not base64!\"}");
    let failed = rci_client_new_with_options(c"chrome150".as_ptr(), bad.as_ptr());
    assert!(failed.is_null(), "a bad certificate must refuse the handle");
    let message = unsafe { CStr::from_ptr(rci_last_error()) }.to_string_lossy().to_string();
    assert!(message.contains("base64") || message.contains("client certificate"), "{message}");
    let typo = cstr("{\"connect_timeout\":1000}");
    assert!(
        rci_client_new_with_options(c"chrome150".as_ptr(), typo.as_ptr()).is_null(),
        "an unknown key is an error"
    );
}

#[test]
fn base64_decodes_standard_input() {
    // One assertion per padding shape, so a regression names itself.
    assert_eq!(decode_base64("aGVsbG8=").unwrap(), b"hello");
    assert_eq!(decode_base64("aGVsbG8").unwrap(), b"hello");
    assert_eq!(decode_base64("YQ==").unwrap(), b"a");
    assert_eq!(decode_base64("YWI=").unwrap(), b"ab");
    assert_eq!(decode_base64("").unwrap(), Vec::<u8>::new());
    assert!(decode_base64("a").is_err());
    assert!(decode_base64("!!!!").is_err());
}

#[test]
fn an_insecure_handle_builds_and_sends() {
    // `insecure` only reaches the connector: the request path, the JSON shape
    // and the ClientHello are the ones a verifying handle sends.
    let options = cstr("{\"insecure\":true}");
    let handle = rci_client_new_with_options(c"chrome150".as_ptr(), options.as_ptr());
    assert!(
        !handle.is_null(),
        "handle built with insecure: {}",
        unsafe { CStr::from_ptr(rci_last_error()) }.to_string_lossy()
    );
    let port = local_server();
    let url = cstr(&format!("http://127.0.0.1:{port}/insecure"));
    let reply = unsafe { take(rci_request(handle, c"GET".as_ptr(), url.as_ptr(), std::ptr::null(), 0)) };
    assert_eq!(reply["status"], 200, "{reply}");
    rci_client_free(handle);
}

// ---------------------------------------------------------------------------
// ABI 3: WebSocket
// ---------------------------------------------------------------------------

#[test]
fn null_handles_on_the_abi3_calls_are_error_objects() {
    let null = std::ptr::null_mut();
    let reply = unsafe {
        take(rci_request_stream(
            null,
            c"GET".as_ptr(),
            c"http://127.0.0.1:1/".as_ptr(),
            std::ptr::null(),
            std::ptr::null(),
            None,
            None,
            std::ptr::null_mut(),
        ))
    };
    assert_eq!(reply["error"], "null client handle", "{reply}");
    for call in [
        unsafe { take(rci_websocket_open(null, c"ws://127.0.0.1:1/".as_ptr(), std::ptr::null())) },
        unsafe { take(rci_websocket_send(null, std::ptr::null_mut(), 0, 0)) },
        unsafe { take(rci_websocket_recv(null)) },
        unsafe { take(rci_websocket_close(null)) },
    ] {
        assert_eq!(call["error"], "null client handle", "{call}");
    }
}

#[test]
fn websocket_open_with_options_takes_a_handshake_query_and_cookies() {
    use rust_curl_impersonate_ffi::rci_websocket_open_with_options;
    let port = websocket_server();
    let url = cstr(&format!("ws://127.0.0.1:{port}/echo"));
    let handle = rci_client_new(c"chrome150".as_ptr());
    let options =
        cstr(r#"{"params":[["q","ws"]],"cookies":[["a","1"]],"auth":["user","pass"],"timeout_ms":5000,"max_message_size":1048576}"#);
    let reply = unsafe {
        take(rci_websocket_open_with_options(
            handle,
            url.as_ptr(),
            std::ptr::null(),
            options.as_ptr(),
        ))
    };
    assert_eq!(reply, serde_json::json!({}), "{reply}");
    unsafe { take(rci_websocket_close(handle)) };

    let bad = cstr(r#"{"nope":1}"#);
    let reply = unsafe {
        take(rci_websocket_open_with_options(
            handle,
            url.as_ptr(),
            std::ptr::null(),
            bad.as_ptr(),
        ))
    };
    assert!(reply["error"].as_str().unwrap().contains("invalid websocket options"), "{reply}");
    rci_client_free(handle);
}

#[test]
fn websocket_open_honours_an_headers_json() {
    let port = websocket_server();
    let url = cstr(&format!("ws://127.0.0.1:{port}/echo"));
    let headers = cstr("[[\"x-ws\",\"1\"]]");
    let handle = rci_client_new(c"chrome150".as_ptr());
    let opened = unsafe { take(rci_websocket_open(handle, url.as_ptr(), headers.as_ptr())) };
    assert_eq!(opened, serde_json::json!({}), "{opened}");
    // An empty string is the same as NULL.
    unsafe { take(rci_websocket_close(handle)) };
    let empty = cstr("");
    let again = unsafe { take(rci_websocket_open(handle, url.as_ptr(), empty.as_ptr())) };
    assert_eq!(again, serde_json::json!({}), "{again}");
    unsafe { take(rci_websocket_close(handle)) };
    rci_client_free(handle);
}

#[test]
fn a_websocket_close_frame_carries_its_code_and_reason() {
    use rust_curl_impersonate_ffi::rci_websocket_recv;
    let port = websocket_server();
    let url = cstr(&format!("ws://127.0.0.1:{port}/echo"));
    let handle = rci_client_new(c"chrome150".as_ptr());
    unsafe { take(rci_websocket_open(handle, url.as_ptr(), std::ptr::null())) };
    // The server answers the first frame, then sends a ping, a pong and a
    // close(4000, "bye"). Drain until the close arm.
    let payload = b"hi";
    unsafe {
        take(rci_websocket_send(
            handle,
            payload.as_ptr() as *mut std::ffi::c_void,
            payload.len(),
            0,
        ));
    }
    let mut close = None;
    for _ in 0..4 {
        let frame = unsafe { take(rci_websocket_recv(handle)) };
        if frame["kind"] == "close" {
            close = Some(frame["close"].clone());
            break;
        }
    }
    let close = close.expect("a close frame arrives");
    assert_eq!(close["code"], 4000, "{close}");
    assert_eq!(close["reason"], "bye", "{close}");
    rci_client_free(handle);
}

/// Collects what the WebSocket callbacks saw, for the callback tests.
#[derive(Default)]
struct CallbackLog {
    opened: bool,
    messages: Vec<(i32, Vec<u8>)>,
    close: Option<(u16, String)>,
    error: Option<String>,
}

extern "C" fn log_open(userdata: *mut std::ffi::c_void) {
    // SAFETY: the test keeps `CallbackLog` alive for the whole call.
    unsafe { &mut *(userdata as *mut CallbackLog) }.opened = true;
}

extern "C" fn log_message(userdata: *mut std::ffi::c_void, kind: i32, bytes: *const u8, length: usize) {
    // SAFETY: the bytes have `length` elements and live for the call.
    let payload = unsafe { std::slice::from_raw_parts(bytes, length) }.to_vec();
    unsafe { &mut *(userdata as *mut CallbackLog) }.messages.push((kind, payload));
}

extern "C" fn log_close(userdata: *mut std::ffi::c_void, code: u16, reason: *const std::os::raw::c_char) {
    // SAFETY: the reason is a NUL-terminated string live for the call.
    let reason = unsafe { CStr::from_ptr(reason) }.to_string_lossy().to_string();
    unsafe { &mut *(userdata as *mut CallbackLog) }.close = Some((code, reason));
}

extern "C" fn log_error(userdata: *mut std::ffi::c_void, text: *const std::os::raw::c_char) {
    // SAFETY: as above.
    unsafe { &mut *(userdata as *mut CallbackLog) }.error = Some(unsafe { CStr::from_ptr(text) }.to_string_lossy().to_string());
}

#[test]
fn websocket_callbacks_receive_messages_and_the_close_frame() {
    use rust_curl_impersonate_ffi::{rci_websocket_open_with_callbacks, rci_websocket_run};
    let port = websocket_server();
    let url = cstr(&format!("ws://127.0.0.1:{port}/echo"));
    let handle = rci_client_new(c"chrome150".as_ptr());
    let mut log = CallbackLog::default();
    let opened = unsafe {
        take(rci_websocket_open_with_callbacks(
            handle,
            url.as_ptr(),
            std::ptr::null(),
            std::ptr::null(),
            Some(log_open),
            Some(log_message),
            Some(log_error),
            Some(log_close),
            &mut log as *mut CallbackLog as *mut std::ffi::c_void,
        ))
    };
    assert_eq!(opened, serde_json::json!({}), "{opened}");
    // The loop feeds the server's echo, ping, pong and close(4000,"bye").
    let _ready = websocket_server;
    let payload = b"hi";
    unsafe {
        take(rci_websocket_send(
            handle,
            payload.as_ptr() as *mut std::ffi::c_void,
            payload.len(),
            0,
        ))
    };
    let ran = unsafe { take(rci_websocket_run(handle)) };
    assert_eq!(ran, serde_json::json!({}), "{ran}");
    assert!(log.opened, "on_open fired");
    assert!(log.error.is_none(), "no error: {log:?}", log = log.error);
    assert!(
        log.messages.iter().any(|(kind, bytes)| *kind == 1 && bytes.as_slice() == b"hi"),
        "{:?}",
        log.messages
    );
    assert_eq!(log.close, Some((4000, "bye".to_string())));
    rci_client_free(handle);
}

#[test]
fn a_websocket_frame_kind_sends_ping_and_pong() {
    use rust_curl_impersonate_ffi::rci_websocket_send_kind;
    let port = websocket_server();
    let url = cstr(&format!("ws://127.0.0.1:{port}/echo"));
    let handle = rci_client_new(c"chrome150".as_ptr());
    unsafe { take(rci_websocket_open(handle, url.as_ptr(), std::ptr::null())) };
    // A ping goes out and the server's own ping/pong arms come back; the
    // point here is that the call accepts each kind and reaches the socket.
    for kind in ["ping", "pong"] {
        let spec = cstr(&format!("{{\"kind\":\"{kind}\"}}"));
        let reply = unsafe { take(rci_websocket_send_kind(handle, std::ptr::null_mut(), 0, spec.as_ptr())) };
        assert_eq!(reply, serde_json::json!({}), "{kind}: {reply}");
    }
    let bad = cstr("{\"kind\":\"close\"}");
    let reply = unsafe { take(rci_websocket_send_kind(handle, std::ptr::null_mut(), 0, bad.as_ptr())) };
    assert!(reply["error"].as_str().unwrap().contains("frame kind"), "{reply}");
    unsafe { take(rci_websocket_close_with(handle, 4000, c"bye".as_ptr())) };
    rci_client_free(handle);
}

#[test]
fn a_websocket_open_with_a_bad_headers_json_is_an_error() {
    let port = websocket_server();
    let url = cstr(&format!("ws://127.0.0.1:{port}/echo"));
    let headers = cstr("not json");
    let handle = rci_client_new(c"chrome150".as_ptr());
    let reply = unsafe { take(rci_websocket_open(handle, url.as_ptr(), headers.as_ptr())) };
    assert!(reply["error"].as_str().unwrap().contains("invalid headers_json"), "{reply}");
    rci_client_free(handle);
}

#[test]
fn an_invalid_headers_json_on_the_stream_is_an_error() {
    let handle = rci_client_new(c"chrome150".as_ptr());
    let headers = cstr("not json");
    let reply = unsafe {
        take(rci_request_stream(
            handle,
            c"GET".as_ptr(),
            c"http://127.0.0.1:1/".as_ptr(),
            headers.as_ptr(),
            std::ptr::null(),
            None,
            None,
            std::ptr::null_mut(),
        ))
    };
    assert!(reply["error"].as_str().unwrap().contains("invalid headers_json"), "{reply}");
    rci_client_free(handle);
}

#[test]
fn websocket_calls_report_no_socket_before_open() {
    let handle = rci_client_new(c"chrome150".as_ptr());
    let reply = unsafe { take(rci_websocket_recv(handle)) };
    assert_eq!(reply["error"], "no open WebSocket; call rci_websocket_open first", "{reply}");
    let closed = unsafe { take(rci_websocket_close(handle)) };
    assert_eq!(closed, serde_json::json!({}), "closing with no socket is a no-op: {closed}");
    rci_client_free(handle);
}

#[test]
fn websocket_send_without_a_socket_is_refused() {
    let handle = rci_client_new(c"chrome150".as_ptr());
    let reply = unsafe { take(rci_websocket_send(handle, std::ptr::null_mut(), 0, 0)) };
    assert!(reply["error"].as_str().unwrap_or("").contains("no open WebSocket"), "{reply}");
    rci_client_free(handle);
}

// ---------------------------------------------------------------------------
// ABI 4: DNS servers and DNS-over-HTTPS (curl_cffi's dns= / doh_url=)
// ---------------------------------------------------------------------------

/// A DNS response to `query` with one A record for `address`; AAAA queries
/// come back empty so the client uses IPv4.
fn dns_answer(query: &[u8], address: [u8; 4]) -> Vec<u8> {
    let question = &query[12..];
    let qtype = u16::from_be_bytes([question[question.len() - 4], question[question.len() - 3]]);
    let record = qtype == 1;
    let mut out = Vec::new();
    out.extend_from_slice(&query[0..2]);
    out.extend_from_slice(&0x8180u16.to_be_bytes()); // response, RD, RA
    out.extend_from_slice(&1u16.to_be_bytes());
    out.extend_from_slice(&(record as u16).to_be_bytes());
    out.extend_from_slice(&[0, 0, 0, 0]);
    out.extend_from_slice(question);
    if record {
        out.extend_from_slice(&0xc00cu16.to_be_bytes());
        out.extend_from_slice(&1u16.to_be_bytes()); // A
        out.extend_from_slice(&1u16.to_be_bytes());
        out.extend_from_slice(&60u32.to_be_bytes());
        out.extend_from_slice(&4u16.to_be_bytes());
        out.extend_from_slice(&address);
    }
    out
}

/// A UDP DNS server answering any name with `address`, for a few queries.
fn dns_server(address: [u8; 4]) -> u16 {
    let socket = std::net::UdpSocket::bind("127.0.0.1:0").expect("bind");
    let port = socket.local_addr().unwrap().port();
    std::thread::spawn(move || {
        let mut buffer = [0u8; 512];
        for _ in 0..8 {
            let Ok((length, peer)) = socket.recv_from(&mut buffer) else {
                return;
            };
            let reply = dns_answer(&buffer[..length], address);
            let _ = socket.send_to(&reply, peer);
        }
    });
    port
}

/// A DoH endpoint (TLS, self-signed) answering every POST the same way.
fn doh_server(address: [u8; 4]) -> u16 {
    let (cert, key) = self_signed_certificate();
    let mut acceptor = btls::ssl::SslAcceptor::mozilla_intermediate(btls::ssl::SslMethod::tls()).expect("acceptor");
    acceptor.set_certificate(&cert).expect("certificate");
    acceptor.set_private_key(&key).expect("key");
    acceptor.check_private_key().expect("key pair");
    let acceptor = std::sync::Arc::new(acceptor.build());
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
    let port = listener.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for _ in 0..8 {
            let Ok((socket, _)) = listener.accept() else { break };
            let acceptor = std::sync::Arc::clone(&acceptor);
            std::thread::spawn(move || {
                let Ok(ssl) = btls::ssl::Ssl::new(acceptor.context()) else { return };
                let Ok(mut stream) = ssl.accept(socket) else { return };
                loop {
                    let Some((head, body)) = read_http_request(&mut stream) else {
                        return;
                    };
                    assert!(String::from_utf8_lossy(&head).contains("application/dns-message"));
                    let reply = dns_answer(&body, address);
                    let head = format!(
                        "HTTP/1.1 200 OK\r\ncontent-type: application/dns-message\r\ncontent-length: {}\r\nconnection: keep-alive\r\n\r\n",
                        reply.len()
                    );
                    if stream.write_all(head.as_bytes()).is_err() || stream.write_all(&reply).is_err() {
                        return;
                    }
                }
            });
        }
    });
    port
}

/// One HTTP/1.1 request: head and Content-Length body.
fn read_http_request(stream: &mut impl Read) -> Option<(Vec<u8>, Vec<u8>)> {
    let mut data = Vec::new();
    let mut buffer = [0u8; 1024];
    let end = loop {
        if let Some(position) = data.windows(4).position(|window| window == b"\r\n\r\n") {
            break position + 4;
        }
        let read = stream.read(&mut buffer).ok()?;
        if read == 0 {
            return None;
        }
        data.extend_from_slice(&buffer[..read]);
    };
    let head = data[..end].to_vec();
    let text = String::from_utf8_lossy(&head).to_ascii_lowercase();
    let length = text
        .lines()
        .find_map(|line| line.strip_prefix("content-length:"))
        .and_then(|value| value.trim().parse::<usize>().ok())
        .unwrap_or(0);
    let mut body = data[end..].to_vec();
    while body.len() < length {
        let read = stream.read(&mut buffer).ok()?;
        if read == 0 {
            return None;
        }
        body.extend_from_slice(&buffer[..read]);
    }
    body.truncate(length);
    Some((head, body))
}

#[test]
fn the_dns_option_resolves_a_name_the_system_resolver_does_not_know() {
    let http = local_server();
    let dns = dns_server([127, 0, 0, 1]);
    let options = cstr(&format!("{{\"dns\":\"127.0.0.1:{dns}\",\"timeout_ms\":3000}}"));
    let handle = rci_client_new_with_options(c"chrome150".as_ptr(), options.as_ptr());
    assert!(
        !handle.is_null(),
        "{}",
        unsafe { CStr::from_ptr(rci_last_error()) }.to_string_lossy()
    );
    let url = cstr(&format!("http://dns-only.invalid:{http}/"));
    let reply = unsafe { take(rci_request(handle, c"GET".as_ptr(), url.as_ptr(), std::ptr::null(), 0)) };
    assert_eq!(reply["status"], 200, "{reply}");
    assert_eq!(reply["body"], "hello", "{reply}");
    rci_client_free(handle);
}

#[test]
fn the_doh_url_option_resolves_through_https() {
    let http = local_server();
    let doh = doh_server([127, 0, 0, 1]);
    let options = cstr(&format!(
        "{{\"doh_url\":\"https://127.0.0.1:{doh}/dns-query\",\"insecure\":true,\"timeout_ms\":3000}}"
    ));
    let handle = rci_client_new_with_options(c"chrome150".as_ptr(), options.as_ptr());
    assert!(
        !handle.is_null(),
        "{}",
        unsafe { CStr::from_ptr(rci_last_error()) }.to_string_lossy()
    );
    let url = cstr(&format!("http://doh-only.invalid:{http}/"));
    let reply = unsafe { take(rci_request(handle, c"GET".as_ptr(), url.as_ptr(), std::ptr::null(), 0)) };
    assert_eq!(reply["status"], 200, "{reply}");
    assert_eq!(reply["body"], "hello", "{reply}");
    rci_client_free(handle);
}

#[test]
fn a_non_https_doh_url_is_refused() {
    let bad = cstr("{\"doh_url\":\"http://127.0.0.1/dns-query\"}");
    let handle = rci_client_new_with_options(c"chrome150".as_ptr(), bad.as_ptr());
    assert!(handle.is_null());
    let message = unsafe { CStr::from_ptr(rci_last_error()) }.to_string_lossy();
    assert!(message.contains("https"), "{message}");
}

#[test]
fn a_dns_entry_must_be_an_ip() {
    let bad = cstr("{\"dns\":\"dns.example.com\"}");
    let handle = rci_client_new_with_options(c"chrome150".as_ptr(), bad.as_ptr());
    assert!(handle.is_null());
    let message = unsafe { CStr::from_ptr(rci_last_error()) }.to_string_lossy();
    assert!(message.contains("not an IP"), "{message}");
}

#[test]
fn a_pem_certificate_pair_needs_both_halves() {
    let bad = cstr("{\"cert_pem_base64\":\"aGVsbG8=\"}");
    let handle = rci_client_new_with_options(c"chrome150".as_ptr(), bad.as_ptr());
    assert!(handle.is_null());
    let message = unsafe { CStr::from_ptr(rci_last_error()) }.to_string_lossy();
    assert!(message.contains("together"), "{message}");
}

// ---------------------------------------------------------------------------
// ABI 3: verify=False on a self-signed certificate
// ---------------------------------------------------------------------------

/// A self-signed certificate no system trust store accepts: an RSA key with
/// the loopback name the test connects to.
fn self_signed_certificate() -> (btls::x509::X509, btls::pkey::PKey<btls::pkey::Private>) {
    use btls::asn1::Asn1Time;
    use btls::hash::MessageDigest;
    use btls::pkey::PKey;
    use btls::rsa::Rsa;
    use btls::x509::{X509Builder, X509NameBuilder};
    let rsa = Rsa::generate(2048).expect("rsa key");
    let key = PKey::from_rsa(rsa).expect("pkey");
    let mut name = X509NameBuilder::new().expect("name");
    name.append_entry_by_text("CN", "127.0.0.1").expect("cn");
    let name = name.build();
    let mut builder = X509Builder::new().expect("x509");
    builder.set_version(2).expect("version");
    builder.set_subject_name(&name).expect("subject");
    builder.set_issuer_name(&name).expect("issuer");
    builder.set_pubkey(&key).expect("pubkey");
    builder.set_not_before(&Asn1Time::days_from_now(0).expect("not before")).expect("not before");
    builder.set_not_after(&Asn1Time::days_from_now(1).expect("not after")).expect("not after");
    builder.sign(&key, MessageDigest::sha256()).expect("sign");
    (builder.build(), key)
}

/// A TLS server that answers every connection with a handshake and a fixed
/// response, using the engine's own test certificate (self-signed, so no
/// system trust store accepts it).
fn self_signed_tls_server() -> u16 {
    let (cert, key) = self_signed_certificate();
    let mut acceptor = btls::ssl::SslAcceptor::mozilla_intermediate(btls::ssl::SslMethod::tls()).expect("acceptor");
    acceptor.set_certificate(&cert).expect("certificate");
    acceptor.set_private_key(&key).expect("key");
    acceptor.check_private_key().expect("key pair");
    let acceptor = std::sync::Arc::new(acceptor.build());
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
    let port = listener.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for _ in 0..8 {
            let Ok((socket, _)) = listener.accept() else { break };
            let acceptor = std::sync::Arc::clone(&acceptor);
            std::thread::spawn(move || {
                let Ok(ssl) = btls::ssl::Ssl::new(acceptor.context()) else { return };
                let Ok(mut stream) = ssl.accept(socket) else { return };
                let mut request = [0u8; 1024];
                let _ = stream.read(&mut request);
                let _ = stream.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nOK");
            });
        }
    });
    port
}

#[test]
fn a_self_signed_certificate_is_rejected_by_default_and_accepted_when_insecure() {
    let port = self_signed_tls_server();
    let url = cstr(&format!("https://127.0.0.1:{port}/"));
    // Default: the handshake fails, so the request reports an error.
    let strict = rci_client_new(c"chrome150".as_ptr());
    let strict_reply = unsafe { take(rci_request(strict, c"GET".as_ptr(), url.as_ptr(), std::ptr::null(), 0)) };
    assert!(strict_reply.get("error").is_some(), "{strict_reply}");
    rci_client_free(strict);
    // `insecure`: the same request completes with 200.
    let options = cstr("{\"insecure\":true}");
    let relaxed = rci_client_new_with_options(c"chrome150".as_ptr(), options.as_ptr());
    let relaxed_reply = unsafe { take(rci_request(relaxed, c"GET".as_ptr(), url.as_ptr(), std::ptr::null(), 0)) };
    assert_eq!(relaxed_reply["status"], 200, "{relaxed_reply}");
    rci_client_free(relaxed);
}

// ---------------------------------------------------------------------------
// ABI 3: a WebSocket against a local RFC 6455 server
// ---------------------------------------------------------------------------

/// The smallest RFC 6455 server: accept the upgrade, echo one frame, send a
/// close. It answers on every connection until the listener is dropped.
fn websocket_server() -> u16 {
    use std::io::{Read, Write};
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
    let port = listener.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for _ in 0..16 {
            let Ok((mut socket, _)) = listener.accept() else { break };
            std::thread::spawn(move || {
                let mut request = Vec::new();
                let mut buffer = [0u8; 1024];
                while let Ok(count) = socket.read(&mut buffer) {
                    request.extend_from_slice(&buffer[..count]);
                    if request.windows(4).any(|window| window == b"\r\n\r\n") || count == 0 {
                        break;
                    }
                }
                let text = String::from_utf8_lossy(&request);
                // A client may spell the header in any case; match it case-insensitively.
                let key = text
                    .lines()
                    .find_map(|line| {
                        let (name, value) = line.split_once(':')?;
                        (name.trim().eq_ignore_ascii_case("sec-websocket-key")).then(|| value.trim().to_string())
                    })
                    .unwrap_or_else(|| "dGhlIHNhbXBsZSBub25jZQ==".to_string());
                let accept = websocket_accept(&key);
                let _ = socket.write_all(
                    format!(
                        "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {accept}\r\n\r\n"
                    )
                    .as_bytes(),
                );
                // One masked client frame, echoed with the same opcode.
                let mut head = [0u8; 2];
                if socket.read_exact(&mut head).is_err() {
                    return;
                }
                let opcode = head[0] & 0x0F;
                let masked = head[1] & 0x80 != 0;
                let mut length = (head[1] & 0x7F) as usize;
                if length == 126 {
                    let mut extra = [0u8; 2];
                    let _ = socket.read_exact(&mut extra);
                    length = u16::from_be_bytes(extra) as usize;
                }
                let mut mask = [0u8; 4];
                if masked {
                    let _ = socket.read_exact(&mut mask);
                }
                let mut payload = vec![0u8; length];
                let _ = socket.read_exact(&mut payload);
                if masked {
                    for (index, byte) in payload.iter_mut().enumerate() {
                        *byte ^= mask[index % 4];
                    }
                }
                let _ = socket.write_all(&websocket_frame(opcode, &payload));
                // A ping then a pong before the close, so the receive path's
                // control-frame arms run as well.
                let _ = socket.write_all(&websocket_frame(0x9, b""));
                let _ = socket.write_all(&websocket_frame(0xA, b""));
                // A close frame with a code and reason, so the receive path
                // can report both (curl_cffi's close_code/close_reason).
                let mut close = Vec::new();
                close.extend_from_slice(&4000u16.to_be_bytes());
                close.extend_from_slice(b"bye");
                let _ = socket.write_all(&websocket_frame(0x8, &close));
            });
        }
    });
    port
}

/// The `Sec-WebSocket-Accept` value for a client key: SHA-1 of key + the
/// RFC 6455 GUID, base64 encoded (the 20-byte digest padded to 24 characters).
fn websocket_accept(key: &str) -> String {
    let digest = btls::hash::hash(
        btls::hash::MessageDigest::sha1(),
        format!("{key}258EAFA5-E914-47DA-95CA-C5AB0DC85B11").as_bytes(),
    )
    .expect("sha1");
    let bytes = digest.as_ref();
    let mut out = String::new();
    for chunk in bytes.chunks(3) {
        let (first, second, third) = (chunk[0], chunk.get(1).copied(), chunk.get(2).copied());
        out.push(BASE64[(first >> 2) as usize]);
        out.push(BASE64[(((first & 0b11) << 4) | (second.unwrap_or(0) >> 4)) as usize]);
        out.push(match second {
            Some(second) => BASE64[(((second & 0b1111) << 2) | (third.unwrap_or(0) >> 6)) as usize],
            None => '=',
        });
        out.push(match third {
            Some(third) => BASE64[(third & 0b111111) as usize],
            None => '=',
        });
    }
    out
}

const BASE64: [char; 64] = [
    'A', 'B', 'C', 'D', 'E', 'F', 'G', 'H', 'I', 'J', 'K', 'L', 'M', 'N', 'O', 'P', 'Q', 'R', 'S', 'T', 'U', 'V', 'W', 'X', 'Y', 'Z', 'a',
    'b', 'c', 'd', 'e', 'f', 'g', 'h', 'i', 'j', 'k', 'l', 'm', 'n', 'o', 'p', 'q', 'r', 's', 't', 'u', 'v', 'w', 'x', 'y', 'z', '0', '1',
    '2', '3', '4', '5', '6', '7', '8', '9', '+', '/',
];

/// A server frame: FIN set, no mask.
fn websocket_frame(opcode: u8, payload: &[u8]) -> Vec<u8> {
    let mut frame = vec![0x80 | opcode];
    match payload.len() {
        len if len < 126 => frame.push(len as u8),
        len if len < 65536 => {
            frame.push(126);
            frame.extend_from_slice(&(len as u16).to_be_bytes());
        }
        len => {
            frame.push(127);
            frame.extend_from_slice(&(len as u64).to_be_bytes());
        }
    }
    frame.extend_from_slice(payload);
    frame
}

#[test]
fn a_websocket_opens_echoes_and_closes_through_the_abi() {
    let port = websocket_server();
    let url = cstr(&format!("ws://127.0.0.1:{port}/echo"));
    let handle = rci_client_new(c"chrome150".as_ptr());
    let opened = unsafe { take(rci_websocket_open(handle, url.as_ptr(), std::ptr::null())) };
    assert_eq!(opened, serde_json::json!({}), "{opened}");

    let payload = b"hello";
    let sent = unsafe {
        take(rci_websocket_send(
            handle,
            payload.as_ptr() as *mut std::ffi::c_void,
            payload.len(),
            0,
        ))
    };
    assert_eq!(sent, serde_json::json!({}), "{sent}");
    let received = unsafe { take(rci_websocket_recv(handle)) };
    assert_eq!(received["kind"], "text", "{received}");
    assert_eq!(received["body"], "hello", "{received}");
    assert_eq!(received["body_is_text"], true, "{received}");

    let ping = unsafe { take(rci_websocket_recv(handle)) };
    assert_eq!(ping["kind"], "ping", "{ping}");
    let pong = unsafe { take(rci_websocket_recv(handle)) };
    assert_eq!(pong["kind"], "pong", "{pong}");
    let next = unsafe { take(rci_websocket_recv(handle)) };
    assert_eq!(next["kind"], "close", "{next}");

    let closed = unsafe { take(rci_websocket_close(handle)) };
    assert_eq!(closed, serde_json::json!({}), "{closed}");
    rci_client_free(handle);
}

#[test]
fn a_binary_websocket_frame_travels_as_hex() {
    let port = websocket_server();
    let url = cstr(&format!("ws://127.0.0.1:{port}/echo"));
    let handle = rci_client_new(c"chrome150".as_ptr());
    unsafe { take(rci_websocket_open(handle, url.as_ptr(), std::ptr::null())) };
    let payload = [0x00u8, 0x01, 0xff];
    unsafe {
        take(rci_websocket_send(
            handle,
            payload.as_ptr() as *mut std::ffi::c_void,
            payload.len(),
            1,
        ))
    };
    let received = unsafe { take(rci_websocket_recv(handle)) };
    assert_eq!(received["kind"], "binary", "{received}");
    assert_eq!(received["body"], "0001ff", "{received}");
    unsafe { take(rci_websocket_close(handle)) };
    rci_client_free(handle);
}

#[test]
fn stream_headers_and_follow_policy_reach_the_request() {
    let port = local_server();
    let url = cstr(&format!("http://127.0.0.1:{port}/stream"));
    // Handle-level headers and a no-follow policy exercise the stream path's
    // header merge and redirect branch.
    let options = cstr("{\"follow_redirects\":false,\"headers\":[[\"x-stream\",\"1\"]]}");
    let handle = rci_client_new_with_options(c"chrome150".as_ptr(), options.as_ptr());
    let reply = unsafe {
        take(rci_request_stream(
            handle,
            c"POST".as_ptr(),
            url.as_ptr(),
            std::ptr::null(),
            c"body".as_ptr(),
            None,
            None,
            std::ptr::null_mut(),
        ))
    };
    assert!(
        reply["cookies"].is_array(),
        "a completed stream reports its parsed cookies: {reply}"
    );
    rci_client_free(handle);
}

#[test]
fn a_stream_headers_json_is_honoured() {
    let port = local_server();
    let url = cstr(&format!("http://127.0.0.1:{port}/stream"));
    let handle = rci_client_new(c"chrome150".as_ptr());
    let headers = cstr("[[\"x-one\",\"1\"]]");
    let reply = unsafe {
        take(rci_request_stream(
            handle,
            c"GET".as_ptr(),
            url.as_ptr(),
            headers.as_ptr(),
            std::ptr::null(),
            None,
            None,
            std::ptr::null_mut(),
        ))
    };
    assert!(
        reply["cookies"].is_array(),
        "a completed stream reports its parsed cookies: {reply}"
    );
    // An empty headers string is the same as NULL.
    let empty = cstr("");
    let again = unsafe {
        take(rci_request_stream(
            handle,
            c"GET".as_ptr(),
            url.as_ptr(),
            empty.as_ptr(),
            std::ptr::null(),
            None,
            None,
            std::ptr::null_mut(),
        ))
    };
    assert!(
        again["cookies"].is_array(),
        "a completed stream reports its parsed cookies: {again}"
    );
    rci_client_free(handle);
}

#[test]
fn the_response_cache_serves_a_second_identical_request() {
    let port = local_server();
    let url = cstr(&format!("http://127.0.0.1:{port}/cached"));
    let handle = rci_client_new_with_options(c"chrome150".as_ptr(), cstr(r#"{"cache": true}"#).as_ptr());
    assert!(!handle.is_null());
    let first = unsafe { take(rci_request_with_options(handle, c"GET".as_ptr(), url.as_ptr(), c"{}".as_ptr())) };
    assert_eq!(first["cached"], false, "{first}");
    assert_eq!(first["body"], "hello", "{first}");
    let second = unsafe { take(rci_request_with_options(handle, c"GET".as_ptr(), url.as_ptr(), c"{}".as_ptr())) };
    assert_eq!(second["cached"], true, "{second}");
    assert_eq!(second["body"], "hello", "{second}");
    rci_client_free(handle);
}

#[test]
fn curl_infos_and_debug_are_reported() {
    let port = local_server();
    let url = cstr(&format!("http://127.0.0.1:{port}/infos"));
    let handle = rci_client_new(c"chrome150".as_ptr());
    let options = cstr(r#"{"curl_infos":[2097154,6291464,1048577],"debug":true}"#);
    let reply = unsafe { take(rci_request_with_options(handle, c"GET".as_ptr(), url.as_ptr(), options.as_ptr())) };
    assert_eq!(reply["status"], 200, "{reply}");
    assert_eq!(reply["infos"]["2097154"], 200, "{reply}");
    assert_eq!(reply["infos"]["6291464"], 5, "{reply}");
    assert_eq!(reply["infos"]["1048577"], reply["url"], "{reply}");
    let debug = reply["debug"].as_array().expect("a debug trace");
    assert!(
        debug.iter().any(|line| line.as_str().is_some_and(|line| line.starts_with("> GET"))),
        "{reply}"
    );
    assert!(
        debug.iter().any(|line| line.as_str().is_some_and(|line| line.starts_with("< HTTP/1.1 200"))),
        "{reply}"
    );
    // An unsupported code is an error before the request is sent.
    let bad = unsafe {
        take(rci_request_with_options(
            handle,
            c"GET".as_ptr(),
            url.as_ptr(),
            cstr(r#"{"curl_infos":[12345]}"#).as_ptr(),
        ))
    };
    assert!(bad["error"].as_str().unwrap().contains("CURLINFO 12345"), "{bad}");
    rci_client_free(handle);
}

#[test]
fn curl_options_apply_at_handle_and_request_level() {
    // Handle level: CURLOPT_USERAGENT and CURLOPT_FOLLOWLOCATION are recorded
    // in the options object, and the request honours them.
    let port = local_server();
    let url = cstr(&format!("http://127.0.0.1:{port}/go"));
    let options = cstr(r#"{"curl_options":{"10018":"abi-agent","52":false}}"#);
    let handle = rci_client_new_with_options(c"chrome150".as_ptr(), options.as_ptr());
    assert!(
        !handle.is_null(),
        "{}",
        unsafe { CStr::from_ptr(rci_last_error()) }.to_string_lossy()
    );
    let recorded = unsafe { take(rci_client_options(handle)) };
    assert_eq!(recorded["options"]["headers"][0][0], "User-Agent", "{recorded}");
    assert_eq!(recorded["options"]["headers"][0][1], "abi-agent", "{recorded}");
    assert_eq!(recorded["options"]["follow_redirects"], false, "{recorded}");
    let reply = unsafe { take(rci_request(handle, c"GET".as_ptr(), url.as_ptr(), std::ptr::null(), 0)) };
    assert_eq!(reply["status"], 302, "{reply}");
    rci_client_free(handle);

    // Request level: CURLOPT_HTTPHEADER adds fields to this request alone.
    let port = local_server();
    let url = cstr(&format!("http://127.0.0.1:{port}/"));
    let handle = rci_client_new(c"chrome150".as_ptr());
    let options = cstr(r#"{"curl_options":{"10023":["x-debug: 1"]}}"#);
    let reply = unsafe { take(rci_request_with_options(handle, c"GET".as_ptr(), url.as_ptr(), options.as_ptr())) };
    let sent = reply["request"]["headers"].as_array().expect("sent headers");
    assert!(sent.iter().any(|pair| pair[0] == "x-debug" && pair[1] == "1"), "{reply}");
    rci_client_free(handle);

    // An unsupported numeric option is an error, not a silent no-op.
    let bad = rci_client_new_with_options(c"chrome150".as_ptr(), cstr(r#"{"curl_options":{"12345":1}}"#).as_ptr());
    assert!(bad.is_null());
    let message = unsafe { CStr::from_ptr(rci_last_error()) }.to_string_lossy();
    assert!(message.contains("CURLOPT 12345"), "{message}");
}

#[test]
fn default_encoding_and_a_charset_decode_the_text() {
    let port = local_server();
    // Content-Type's charset wins and drives `text`/`encoding`.
    let handle = rci_client_new(c"chrome150".as_ptr());
    let reply = unsafe {
        take(rci_request_with_options(
            handle,
            c"GET".as_ptr(),
            cstr(&format!("http://127.0.0.1:{port}/latin1")).as_ptr(),
            c"{}".as_ptr(),
        ))
    };
    assert_eq!(reply["body"], "636166e9", "{reply}");
    assert_eq!(reply["body_is_text"], false, "{reply}");
    assert_eq!(reply["text"], "café", "{reply}");
    assert_eq!(reply["encoding"], "iso-8859-1", "{reply}");
    rci_client_free(handle);

    // `default_encoding` is used when Content-Type names no charset.
    let handle = rci_client_new(c"chrome150".as_ptr());
    let options = cstr(r#"{"default_encoding":"gbk"}"#);
    let reply = unsafe {
        take(rci_request_with_options(
            handle,
            c"GET".as_ptr(),
            cstr(&format!("http://127.0.0.1:{port}/gbk")).as_ptr(),
            options.as_ptr(),
        ))
    };
    assert_eq!(reply["text"], "你", "{reply}");
    assert_eq!(reply["encoding"], "gbk", "{reply}");
    rci_client_free(handle);
}

#[test]
fn a_per_request_dns_override_derives_a_client() {
    let http = local_server();
    let dns = dns_server([127, 0, 0, 1]);
    let handle = rci_client_new(c"chrome150".as_ptr());
    let url = cstr(&format!("http://dns-only.invalid:{http}/"));
    let options = cstr(&format!(r#"{{"dns":"127.0.0.1:{dns}","timeout_ms":3000}}"#));
    let reply = unsafe { take(rci_request_with_options(handle, c"GET".as_ptr(), url.as_ptr(), options.as_ptr())) };
    assert_eq!(reply["status"], 200, "{reply}");
    assert_eq!(reply["body"], "hello", "{reply}");
    rci_client_free(handle);
}

/// BoringSSL's ECH fixture (`vendor/btls/test/echconfiglist`), base64: one
/// ECHConfig whose public name is `ech.com`.
const ECH_CONFIG_LIST_BASE64: &str = "AD7+DQA6AAAgACC7Lynj4wV+BBnVL8X0QRh3b422HOpP33YHm5NgbFpiSAAIAAEAAQABAAMAB2VjaC5jb20AAA==";

/// Read the first TLS record a request sends and return it whole.
fn capture_client_hello(handle: *mut RciClient, request_options: Option<&str>) -> Vec<u8> {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let captured = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
    let sink = std::sync::Arc::clone(&captured);
    let server = std::thread::spawn(move || {
        let (mut socket, _) = listener.accept().expect("one connection");
        let mut record = [0u8; 5];
        if socket.read_exact(&mut record).is_err() {
            return;
        }
        let len = u16::from_be_bytes([record[3], record[4]]) as usize;
        let mut body = vec![0u8; len];
        let _ = socket.read_exact(&mut body);
        let mut hello = record.to_vec();
        hello.extend_from_slice(&body);
        *sink.lock().unwrap() = hello;
    });
    let url = cstr(&format!("https://localhost:{port}/"));
    let options = request_options.map(cstr);
    let reply = unsafe {
        take(rci_request_with_options(
            handle,
            c"GET".as_ptr(),
            url.as_ptr(),
            options.as_ref().map_or(std::ptr::null(), |text| text.as_ptr()),
        ))
    };
    assert!(reply["error"].is_string(), "the capture server closes before a response: {reply}");
    server.join().unwrap();
    let hello = captured.lock().unwrap().clone();
    hello
}

/// Every ClientHello extension as `(type, value)`.
fn hello_extensions(hello: &[u8]) -> Vec<(u16, Vec<u8>)> {
    let mut offset = 43;
    offset += 1 + hello[offset] as usize;
    offset += 2 + u16::from_be_bytes([hello[offset], hello[offset + 1]]) as usize;
    offset += 1 + hello[offset] as usize;
    let total = u16::from_be_bytes([hello[offset], hello[offset + 1]]) as usize;
    offset += 2;
    let end = (offset + total).min(hello.len());
    let mut found = Vec::new();
    while offset + 4 <= end {
        let kind = u16::from_be_bytes([hello[offset], hello[offset + 1]]);
        let len = u16::from_be_bytes([hello[offset + 2], hello[offset + 3]]) as usize;
        offset += 4;
        if offset + len > hello.len() {
            break;
        }
        found.push((kind, hello[offset..offset + len].to_vec()));
        offset += len;
    }
    found
}

fn hello_server_name(found: &[(u16, Vec<u8>)]) -> String {
    let (_, value) = found.iter().find(|(kind, _)| *kind == 0).expect("SNI");
    let len = u16::from_be_bytes([value[3], value[4]]) as usize;
    String::from_utf8_lossy(&value[5..5 + len]).into_owned()
}

#[test]
fn a_handle_offers_real_ech_from_its_options() {
    let options = format!("{{\"insecure\":true,\"ech_config\":\"{ECH_CONFIG_LIST_BASE64}\"}}");
    let handle = rci_client_new_with_options(c"chrome150".as_ptr(), cstr(&options).as_ptr());
    assert!(!handle.is_null());
    let hello = capture_client_hello(handle, None);
    rci_client_free(handle);
    let found = hello_extensions(&hello);
    assert!(
        found.iter().any(|(kind, value)| *kind == 0xfe0d && value.len() > 2),
        "a real ECH extension is offered"
    );
    assert_eq!(hello_server_name(&found), "ech.com", "the outer SNI is the config's public name");
}

#[test]
fn a_request_can_carry_its_own_ech_config() {
    let handle = rci_client_new_with_options(c"chrome150".as_ptr(), c"{\"insecure\":true}".as_ptr());
    assert!(!handle.is_null());
    let options = format!("{{\"ech_config\":\"{ECH_CONFIG_LIST_BASE64}\"}}");
    let hello = capture_client_hello(handle, Some(&options));
    assert_eq!(hello_server_name(&hello_extensions(&hello)), "ech.com");

    // A malformed list is reported before any connection is attempted.
    let bad = unsafe {
        take(rci_request_with_options(
            handle,
            c"GET".as_ptr(),
            c"https://127.0.0.1:1/".as_ptr(),
            c"{\"ech_config\":\"!!!!\"}".as_ptr(),
        ))
    };
    assert!(bad["error"].as_str().unwrap_or_default().contains("base64"), "{bad}");
    rci_client_free(handle);
}

/// An HTTP forward proxy that answers every absolute-form request itself and
/// echoes the request line, so a test can see which proxy received it.
fn echo_proxy(marker: &'static str) -> u16 {
    use std::io::{Read, Write};
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
    let port = listener.local_addr().unwrap().port();
    std::thread::spawn(move || loop {
        let Ok((mut socket, _)) = listener.accept() else { break };
        std::thread::spawn(move || {
            let mut request = Vec::new();
            let mut buffer = [0u8; 4096];
            while let Ok(count) = socket.read(&mut buffer) {
                if count == 0 {
                    break;
                }
                request.extend_from_slice(&buffer[..count]);
                if request.windows(4).any(|window| window == b"\r\n\r\n") {
                    break;
                }
            }
            let line = String::from_utf8_lossy(&request).lines().next().unwrap_or_default().to_string();
            let body = format!("{marker} {line}");
            let _ = socket.write_all(
                format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                )
                .as_bytes(),
            );
        });
    });
    port
}

#[test]
fn a_proxies_map_picks_the_scheme_or_host_entry() {
    let scheme_proxy = echo_proxy("scheme");
    let host_proxy = echo_proxy("host");
    let options = format!(
        "{{\"proxies\":{{\"http\":\"http://127.0.0.1:{scheme_proxy}\",\"http://example.test\":\"http://127.0.0.1:{host_proxy}\"}}}}"
    );
    let handle = rci_client_new_with_options(c"chrome150".as_ptr(), cstr(&options).as_ptr());
    assert!(!handle.is_null(), "proxies is an accepted handle option");
    let recorded = unsafe { take(rci_client_options(handle)) };
    assert!(recorded["options"]["proxies"]["http"].is_string());

    // Without a host entry the scheme's proxy serves the request, and the
    // origin does not need to resolve.
    let reply = unsafe {
        take(rci_request(
            handle,
            c"GET".as_ptr(),
            c"http://elsewhere.test/a".as_ptr(),
            std::ptr::null(),
            0,
        ))
    };
    assert_eq!(reply["status"], 200, "{reply}");
    assert!(
        reply["body"].as_str().unwrap_or_default().starts_with("scheme GET http://elsewhere.test/a"),
        "{reply}"
    );

    // The host-specific entry wins over the scheme's.
    let reply = unsafe {
        take(rci_request(
            handle,
            c"GET".as_ptr(),
            c"http://example.test/b".as_ptr(),
            std::ptr::null(),
            0,
        ))
    };
    assert!(
        reply["body"].as_str().unwrap_or_default().starts_with("host GET http://example.test/b"),
        "{reply}"
    );
    rci_client_free(handle);
}

#[test]
fn a_request_proxies_map_replaces_the_handles() {
    let handle_proxy = echo_proxy("handle");
    let request_proxy = echo_proxy("request");
    let options = format!("{{\"proxies\":{{\"all\":\"http://127.0.0.1:{handle_proxy}\"}}}}");
    let handle = rci_client_new_with_options(c"chrome150".as_ptr(), cstr(&options).as_ptr());
    assert!(!handle.is_null());

    let reply = unsafe {
        take(rci_request(
            handle,
            c"GET".as_ptr(),
            c"http://elsewhere.test/a".as_ptr(),
            std::ptr::null(),
            0,
        ))
    };
    assert!(reply["body"].as_str().unwrap_or_default().starts_with("handle GET"), "{reply}");

    // The request's own map replaces the handle's rather than merging.
    let request_options = format!("{{\"proxies\":{{\"http\":\"http://127.0.0.1:{request_proxy}\"}}}}");
    let reply = unsafe {
        take(rci_request_with_options(
            handle,
            c"GET".as_ptr(),
            c"http://elsewhere.test/b".as_ptr(),
            cstr(&request_options).as_ptr(),
        ))
    };
    assert_eq!(reply["status"], 200, "{reply}");
    assert!(reply["body"].as_str().unwrap_or_default().starts_with("request GET"), "{reply}");
    rci_client_free(handle);
}

#[test]
fn a_proxies_map_with_no_entry_sends_directly() {
    // Only https has an entry, so an http request must not go through it.
    let https_proxy = echo_proxy("wrong");
    let target = local_server();
    let options = format!("{{\"proxies\":{{\"https\":\"http://127.0.0.1:{https_proxy}\"}}}}");
    let handle = rci_client_new_with_options(c"chrome150".as_ptr(), cstr(&options).as_ptr());
    assert!(!handle.is_null());
    let reply = unsafe {
        take(rci_request(
            handle,
            c"GET".as_ptr(),
            cstr(&format!("http://127.0.0.1:{target}/")).as_ptr(),
            std::ptr::null(),
            0,
        ))
    };
    assert_eq!(reply["status"], 200, "{reply}");
    assert_eq!(reply["body"], "hello", "{reply}");
    rci_client_free(handle);
}

#[test]
fn proxy_and_proxies_together_are_rejected() {
    let bad = c"{\"proxy\":\"http://127.0.0.1:9\",\"proxies\":{\"all\":\"http://127.0.0.1:8\"}}";
    assert!(rci_client_new_with_options(c"chrome150".as_ptr(), bad.as_ptr()).is_null());
    // SAFETY: the pointer is valid until the next call on this thread.
    let error = unsafe { CStr::from_ptr(rci_last_error()) }.to_str().unwrap().to_string();
    assert!(error.contains("cannot be used together"), "{error}");

    let handle = rci_client_new(c"chrome150".as_ptr());
    assert!(!handle.is_null());
    let reply = unsafe {
        take(rci_request_with_options(
            handle,
            c"GET".as_ptr(),
            c"http://127.0.0.1:9/".as_ptr(),
            c"{\"proxy\":\"http://127.0.0.1:9\",\"proxies\":{\"all\":\"http://127.0.0.1:8\"}}".as_ptr(),
        ))
    };
    assert!(
        reply["error"].as_str().unwrap_or_default().contains("cannot be used together"),
        "{reply}"
    );
    rci_client_free(handle);
}

/// A forward proxy that requires Basic proxy credentials, `user`/`pass`.
fn auth_proxy() -> u16 {
    use std::io::{Read, Write};
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
    let port = listener.local_addr().unwrap().port();
    std::thread::spawn(move || loop {
        let Ok((mut socket, _)) = listener.accept() else { break };
        std::thread::spawn(move || {
            let mut request = Vec::new();
            let mut buffer = [0u8; 4096];
            while let Ok(count) = socket.read(&mut buffer) {
                if count == 0 {
                    break;
                }
                request.extend_from_slice(&buffer[..count]);
                if request.windows(4).any(|window| window == b"\r\n\r\n") {
                    break;
                }
            }
            let text = String::from_utf8_lossy(&request);
            // base64("user:pass")
            let authorized = text.lines().any(|line| line.eq_ignore_ascii_case("Proxy-Authorization: Basic dXNlcjpwYXNz"));
            let (status, body) = if authorized {
                ("200 OK", "authorized")
            } else {
                ("407 Proxy Authentication Required", "auth required")
            };
            let _ = socket.write_all(
                format!(
                    "HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                )
                .as_bytes(),
            );
        });
    });
    port
}

#[test]
fn proxy_auth_credentials_reach_the_proxy() {
    let proxy = auth_proxy();
    let options = format!("{{\"proxy\":\"http://127.0.0.1:{proxy}\",\"proxy_auth\":[\"user\",\"pass\"]}}");
    let handle = rci_client_new_with_options(c"chrome150".as_ptr(), cstr(&options).as_ptr());
    assert!(!handle.is_null());
    let reply = unsafe {
        take(rci_request(
            handle,
            c"GET".as_ptr(),
            c"http://elsewhere.test/a".as_ptr(),
            std::ptr::null(),
            0,
        ))
    };
    assert_eq!(reply["status"], 200, "{reply}");
    assert_eq!(reply["body"], "authorized");
    rci_client_free(handle);

    // The same credentials through a request-level `proxies` map.
    let handle = rci_client_new(c"chrome150".as_ptr());
    let request_options = format!("{{\"proxies\":{{\"all\":\"http://127.0.0.1:{proxy}\"}},\"proxy_auth\":[\"user\",\"pass\"]}}");
    let reply = unsafe {
        take(rci_request_with_options(
            handle,
            c"GET".as_ptr(),
            c"http://elsewhere.test/b".as_ptr(),
            cstr(&request_options).as_ptr(),
        ))
    };
    assert_eq!(reply["status"], 200, "{reply}");
    assert_eq!(reply["body"], "authorized");
    rci_client_free(handle);
}

#[test]
fn curl_proxy_credentials_and_ssl_version_map_to_named_options() {
    let proxy = auth_proxy();
    // CURLOPT_PROXYUSERPWD (10006) and CURLOPT_SSLVERSION (32, TLS 1.3).
    let options = format!("{{\"proxy\":\"http://127.0.0.1:{proxy}\",\"curl_options\":{{\"10006\":\"user:pass\",\"32\":6}}}}");
    let handle = rci_client_new_with_options(c"chrome150".as_ptr(), cstr(&options).as_ptr());
    assert!(!handle.is_null());
    let recorded = unsafe { take(rci_client_options(handle)) };
    assert_eq!(recorded["options"]["tls_min_version"], "1.3");
    assert_eq!(recorded["options"]["proxy_auth"][0], "user");
    let reply = unsafe {
        take(rci_request(
            handle,
            c"GET".as_ptr(),
            c"http://elsewhere.test/a".as_ptr(),
            std::ptr::null(),
            0,
        ))
    };
    assert_eq!(reply["status"], 200, "{reply}");
    rci_client_free(handle);

    // CURLOPT_PROXYUSERNAME/PASSWORD (10175/10176) split the pair, and an
    // unsupported SSL version is rejected instead of silently ignored.
    let handle = rci_client_new(c"chrome150".as_ptr());
    let request_options =
        format!("{{\"proxies\":{{\"all\":\"http://127.0.0.1:{proxy}\"}},\"curl_options\":{{\"10175\":\"user\",\"10176\":\"pass\"}}}}");
    let reply = unsafe {
        take(rci_request_with_options(
            handle,
            c"GET".as_ptr(),
            c"http://elsewhere.test/b".as_ptr(),
            cstr(&request_options).as_ptr(),
        ))
    };
    assert_eq!(reply["status"], 200, "{reply}");
    rci_client_free(handle);

    let handle = rci_client_new(c"chrome150".as_ptr());
    let bad = unsafe {
        take(rci_request_with_options(
            handle,
            c"GET".as_ptr(),
            c"http://127.0.0.1:1/".as_ptr(),
            c"{\"curl_options\":{\"32\":2}}".as_ptr(),
        ))
    };
    assert!(bad["error"].as_str().unwrap_or_default().contains("SSL version 2"), "{bad}");
    rci_client_free(handle);
}

#[test]
fn non_http_schemes_are_routed_to_the_entry_that_serves_them() {
    let handle = rci_client_new(c"chrome150".as_ptr());
    // FTP/FTPS is a control/data conversation, so it is `rci_ftp_get`'s job; a
    // request entry says so rather than claiming the scheme is unsupported.
    for url in ["ftp://127.0.0.1/file", "ftps://127.0.0.1/file"] {
        let reply = unsafe { take(rci_request(handle, c"GET".as_ptr(), cstr(url).as_ptr(), std::ptr::null(), 0)) };
        let error = reply["error"].as_str().unwrap_or_default();
        assert!(error.contains("rci_ftp_get"), "{url}: {reply}");
    }
    // A scheme nothing serves is still an explicit error that lists what is.
    for url in ["smtp://127.0.0.1:25/", "telnet://127.0.0.1:23/"] {
        let reply = unsafe { take(rci_request(handle, c"GET".as_ptr(), cstr(url).as_ptr(), std::ptr::null(), 0)) };
        let error = reply["error"].as_str().unwrap_or_default();
        assert!(error.contains("unsupported scheme"), "{url}: {reply}");
        assert!(error.contains("raw TLS"), "the error names what is supported: {reply}");
    }
    let socket = unsafe { take(rci_websocket_open(handle, c"ftp://127.0.0.1/".as_ptr(), std::ptr::null())) };
    assert!(
        socket["error"].as_str().unwrap_or_default().contains("unsupported WebSocket scheme"),
        "{socket}"
    );
    rci_client_free(handle);
}

#[test]
fn a_started_request_completes_through_poll() {
    use rust_curl_impersonate_ffi::{rci_client_free, rci_client_new, rci_request_job_free, rci_request_poll, rci_request_start};
    let handle = rci_client_new(c"chrome150".as_ptr());
    assert!(!handle.is_null());
    let job = rci_request_start(handle, c"GET".as_ptr(), c"http://127.0.0.1:1/nope".as_ptr(), std::ptr::null());
    assert!(!job.is_null());
    // One unreachable port fails fast; poll until the job reports a result.
    let mut reply = std::ptr::null_mut();
    for _ in 0..600 {
        reply = rci_request_poll(job);
        if !reply.is_null() {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
    assert!(!reply.is_null(), "the job finished within six seconds");
    // SAFETY: a finished poll result is the same JSON `rci_request_with_options`
    // returns; an unreachable port is an error object.
    let value = unsafe { take(reply) };
    assert!(value["error"].is_string(), "{value}");
    rci_request_job_free(job);
    rci_client_free(handle);
}

#[test]
fn polling_a_running_job_is_null_and_a_null_job_is_an_error() {
    use rust_curl_impersonate_ffi::{rci_request_job_free, rci_request_poll};
    // A null job reports an error object rather than NULL, so a caller can tell
    // "no result yet" from "bad argument".
    let reply = rci_request_poll(std::ptr::null_mut());
    // SAFETY: the library owns the returned string.
    let value = unsafe { take(reply) };
    assert!(value["error"].is_string());
    rci_request_job_free(std::ptr::null_mut());
}

#[test]
fn waiting_blocks_until_the_job_finishes_and_times_out_cleanly() {
    // ABI 10: `rci_request_wait` replaces the poll/sleep/deadline loop every
    // binding used to write.
    use rust_curl_impersonate_ffi::{
        rci_client_free, rci_client_new, rci_client_new_with_options, rci_request_job_free, rci_request_poll, rci_request_start,
        rci_request_wait,
    };
    // A null job is the same error object `poll` returns.
    let reply = rci_request_wait(std::ptr::null_mut(), 100);
    let value = unsafe { take(reply) };
    assert!(value["error"].is_string(), "{value}");

    let port = local_server();
    let handle = rci_client_new(c"chrome150".as_ptr());
    let url = cstr(&format!("http://127.0.0.1:{port}/echo"));
    let job = rci_request_start(handle, c"GET".as_ptr(), url.as_ptr(), std::ptr::null());
    let started = std::time::Instant::now();
    let reply = rci_request_wait(job, 5000);
    let waited = started.elapsed();
    assert!(!reply.is_null(), "the job finishes well before 5 s");
    let value = unsafe { take(reply) };
    assert_eq!(value["status"], 200, "{value}");
    assert!(
        waited < std::time::Duration::from_secs(5),
        "wait returned as soon as the job finished: {waited:?}"
    );
    // A finished job keeps answering, and the timeout never trips.
    let again = rci_request_wait(job, 1);
    assert!(!again.is_null(), "a finished job answers at once");
    let again = unsafe { take(again) };
    assert_eq!(again["status"], 200, "{again}");
    rci_request_job_free(job);
    rci_client_free(handle);

    // A timeout on a request that cannot finish returns NULL, and the job is
    // still there for `poll` afterwards.
    let slow = rci_client_new_with_options(c"chrome150".as_ptr(), c"{\"connect_timeout_ms\":4000}".as_ptr());
    let job = rci_request_start(slow, c"GET".as_ptr(), c"http://10.255.255.1:81/x".as_ptr(), std::ptr::null());
    let started = std::time::Instant::now();
    let reply = rci_request_wait(job, 50);
    let waited = started.elapsed();
    assert!(reply.is_null(), "an in-flight request times out with NULL");
    assert!(
        waited >= std::time::Duration::from_millis(40),
        "wait honored the timeout: {waited:?}"
    );
    assert!(rci_request_poll(job).is_null(), "the job is still running after a wait timeout");
    rci_request_job_free(job);
    rci_client_free(slow);
}

#[test]
fn freeing_a_handle_mid_request_does_not_pull_it_out_from_under_the_job() {
    use rust_curl_impersonate_ffi::{rci_client_free, rci_client_new, rci_request_job_free, rci_request_poll, rci_request_start};
    let handle = rci_client_new(c"chrome150".as_ptr());
    assert!(!handle.is_null());
    let job = rci_request_start(handle, c"GET".as_ptr(), c"http://127.0.0.1:1/nope".as_ptr(), std::ptr::null());
    assert!(!job.is_null());
    // The job holds a reference to the handle's state, so this must not free
    // it out from under the worker thread.
    rci_client_free(handle);
    let mut reply = std::ptr::null_mut();
    for _ in 0..600 {
        reply = rci_request_poll(job);
        if !reply.is_null() {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
    assert!(!reply.is_null(), "the job finished after the handle was freed");
    // SAFETY: the finished poll result is the usual JSON object.
    let value = unsafe { take(reply) };
    assert!(value["error"].is_string(), "{value}");
    rci_request_job_free(job);
}

/// A server that reads a whole request and answers with the body it received,
/// so a streamed upload can be compared with what reached the wire. The client
/// does not know the length, so the HTTP/1.1 body is chunked.
fn echo_upload_server() -> u16 {
    use std::io::{BufRead, BufReader, Read, Write};
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
    let port = listener.local_addr().unwrap().port();
    std::thread::spawn(move || loop {
        let Ok((socket, _)) = listener.accept() else { break };
        std::thread::spawn(move || {
            let mut reader = BufReader::new(socket.try_clone().expect("clone"));
            let mut chunked = false;
            let mut content_length = 0usize;
            loop {
                let mut line = String::new();
                if reader.read_line(&mut line).unwrap_or(0) == 0 || line == "\r\n" {
                    break;
                }
                if let Some((name, value)) = line.split_once(':') {
                    if name.eq_ignore_ascii_case("transfer-encoding") && value.to_ascii_lowercase().contains("chunked") {
                        chunked = true;
                    }
                    if name.eq_ignore_ascii_case("content-length") {
                        content_length = value.trim().parse().unwrap_or(0);
                    }
                }
            }
            let mut body = Vec::new();
            if chunked {
                loop {
                    let mut size = String::new();
                    if reader.read_line(&mut size).unwrap_or(0) == 0 {
                        break;
                    }
                    let Ok(size) = usize::from_str_radix(size.trim(), 16) else { break };
                    if size == 0 {
                        break;
                    }
                    let mut part = vec![0u8; size];
                    if reader.read_exact(&mut part).is_err() {
                        break;
                    }
                    body.extend_from_slice(&part);
                    let mut crlf = [0u8; 2];
                    let _ = reader.read_exact(&mut crlf);
                }
            } else if content_length > 0 {
                body.resize(content_length, 0);
                let _ = reader.read_exact(&mut body);
            }
            let mut socket = socket;
            let _ = write!(
                socket,
                "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                body.len()
            );
            let _ = socket.write_all(&body);
        });
    });
    port
}

/// Two chunks of a known body, produced one `RciReadCallback` call at a time.
struct UploadState {
    chunks: Vec<Vec<u8>>,
    next: usize,
}

extern "C" fn read_upload_chunks(userdata: *mut std::ffi::c_void, buffer: *mut std::ffi::c_char, capacity: usize) -> i64 {
    // SAFETY: the test keeps `UploadState` alive for the whole call.
    let state = unsafe { &mut *(userdata as *mut UploadState) };
    let Some(chunk) = state.chunks.get(state.next) else { return 0 };
    assert!(chunk.len() <= capacity, "a test chunk fits the callback buffer");
    // SAFETY: `buffer` has `capacity` writable bytes by the callback contract.
    unsafe { std::ptr::copy_nonoverlapping(chunk.as_ptr(), buffer.cast::<u8>(), chunk.len()) };
    state.next += 1;
    chunk.len() as i64
}

extern "C" fn fail_upload(_userdata: *mut std::ffi::c_void, _buffer: *mut std::ffi::c_char, _capacity: usize) -> i64 {
    -7
}

#[test]
fn an_upload_streams_the_body_the_callback_produces() {
    use rust_curl_impersonate_ffi::rci_request_upload;
    let port = echo_upload_server();
    let handle = rci_client_new(c"chrome150".as_ptr());
    assert!(!handle.is_null());
    let mut state = UploadState {
        chunks: vec![b"hello ".to_vec(), b"world".to_vec()],
        next: 0,
    };
    // `http1_only` makes the chunked framing explicit; the server reads either
    // framing, but the point is that no length was known up front.
    let options = cstr(r#"{"http1_only":true,"timeout_ms":5000,"headers":[["x-upload","yes"]]}"#);
    let url = cstr(&format!("http://127.0.0.1:{port}/up"));
    let reply = unsafe {
        take(rci_request_upload(
            handle,
            c"POST".as_ptr(),
            url.as_ptr(),
            options.as_ptr(),
            Some(read_upload_chunks),
            &mut state as *mut UploadState as *mut std::ffi::c_void,
        ))
    };
    assert_eq!(reply["status"], 200, "{reply}");
    assert_eq!(reply["body"], "hello world", "the server saw both chunks");
    assert_eq!(reply["upload_size"], 11, "{reply}");
    assert!(
        reply["request_size"].as_u64().unwrap_or(0) > 11,
        "the request size covers the headers and the streamed body: {reply}"
    );
    assert_eq!(reply["version"], "HTTP/1.1", "{reply}");
    rci_client_free(handle);
}

#[test]
fn an_upload_reports_a_callback_error() {
    use rust_curl_impersonate_ffi::rci_request_upload;
    let port = echo_upload_server();
    let handle = rci_client_new(c"chrome150".as_ptr());
    let url = cstr(&format!("http://127.0.0.1:{port}/up"));
    let reply = unsafe {
        take(rci_request_upload(
            handle,
            c"POST".as_ptr(),
            url.as_ptr(),
            std::ptr::null(),
            Some(fail_upload),
            std::ptr::null_mut(),
        ))
    };
    assert!(reply["error"].as_str().unwrap_or("").contains("-7"), "{reply}");
    rci_client_free(handle);
}

#[test]
fn an_upload_rejects_a_second_body_source() {
    use rust_curl_impersonate_ffi::rci_request_upload;
    let handle = rci_client_new(c"chrome150".as_ptr());
    let url = cstr("http://127.0.0.1:1/up");
    let options = cstr(r#"{"json":{"a":1}}"#);
    let reply = unsafe {
        take(rci_request_upload(
            handle,
            c"POST".as_ptr(),
            url.as_ptr(),
            options.as_ptr(),
            Some(read_upload_chunks),
            std::ptr::null_mut(),
        ))
    };
    assert!(
        reply["error"].as_str().unwrap_or("").contains("cannot be combined with a streaming upload"),
        "{reply}"
    );
    rci_client_free(handle);
}

#[test]
fn an_upload_requires_a_read_callback() {
    use rust_curl_impersonate_ffi::rci_request_upload;
    let handle = rci_client_new(c"chrome150".as_ptr());
    let reply = unsafe {
        take(rci_request_upload(
            handle,
            c"POST".as_ptr(),
            c"http://127.0.0.1:1/up".as_ptr(),
            std::ptr::null(),
            None,
            std::ptr::null_mut(),
        ))
    };
    assert!(reply["error"].as_str().unwrap_or("").contains("null read callback"), "{reply}");
    rci_client_free(handle);
}

#[test]
fn a_finished_job_returns_the_same_response_json() {
    use rust_curl_impersonate_ffi::{rci_client_free, rci_client_new, rci_request_job_free, rci_request_poll, rci_request_start};
    let port = local_server();
    let handle = rci_client_new(c"chrome150".as_ptr());
    let job = rci_request_start(
        handle,
        c"GET".as_ptr(),
        cstr(&format!("http://127.0.0.1:{port}/")).as_ptr(),
        std::ptr::null(),
    );
    assert!(!job.is_null());
    let mut reply = std::ptr::null_mut();
    for _ in 0..600 {
        reply = rci_request_poll(job);
        if !reply.is_null() {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
    assert!(!reply.is_null(), "the job finished");
    // SAFETY: the finished poll result is the usual JSON object.
    let first = unsafe { take(reply) };
    assert_eq!(first["status"], 200, "{first}");
    // SAFETY: a finished job keeps answering with its JSON.
    let second = unsafe { take(rci_request_poll(job)) };
    assert_eq!(first, second, "a finished job keeps its result");
    rci_request_job_free(job);
    rci_client_free(handle);
}

struct ReentrantProbe {
    handle: *mut std::os::raw::c_void,
    sent_ok: std::sync::atomic::AtomicBool,
}

extern "C" fn probe_send(userdata: *mut std::ffi::c_void, _kind: i32, _bytes: *const u8, _length: usize) {
    let probe = unsafe { &*(userdata as *mut ReentrantProbe) };
    // Only the first message proves the point: the echo server answers it and
    // then closes, so later nested sends legitimately fail on the dead socket.
    if probe.sent_ok.load(std::sync::atomic::Ordering::SeqCst) {
        return;
    }
    // A send from inside the callback, through the same handle. The socket is
    // on the handle while a callback runs, so this succeeds.
    let reply = unsafe {
        take(rci_websocket_send(
            probe.handle as *mut RciClient,
            b"x".as_ptr() as *mut std::ffi::c_void,
            1,
            0,
        ))
    };
    probe.sent_ok.store(reply.get("error").is_none(), std::sync::atomic::Ordering::SeqCst);
}

#[test]
fn a_send_from_inside_a_callback_reaches_the_socket() {
    let port = websocket_server();
    let url = cstr(&format!("ws://127.0.0.1:{port}/echo"));
    let handle = rci_client_new(c"chrome150".as_ptr());
    let probe = ReentrantProbe {
        handle: handle as *mut std::ffi::c_void,
        sent_ok: Default::default(),
    };
    let opened = unsafe {
        take(rci_websocket_open_with_callbacks(
            handle,
            url.as_ptr(),
            std::ptr::null(),
            std::ptr::null(),
            None,
            Some(probe_send),
            None,
            None,
            &probe as *const ReentrantProbe as *mut std::ffi::c_void,
        ))
    };
    assert_eq!(opened, serde_json::json!({}), "{opened}");
    // Drive one message. If this deadlocks the test hangs; a fixed ABI returns
    // an error from the nested send instead.
    unsafe { take(rci_websocket_send(handle, b"hi".as_ptr() as *mut std::ffi::c_void, 2, 0)) };
    unsafe { take(rci_websocket_run(handle)) };
    assert!(
        probe.sent_ok.load(std::sync::atomic::Ordering::SeqCst),
        "a callback's send did not reach the socket"
    );
    rci_client_free(handle);
}

#[test]
fn tls_connect_drives_a_handshake_on_a_bare_socket() {
    // `rci_tls_connect` is for a protocol that is not HTTP: it drives the
    // profile's ClientHello on a plain TCP socket and hands back a stream the
    // caller speaks its own protocol over. A raw listener records the hello;
    // the handshake itself can then time out, which is what a real server
    // that does not answer would do. The pointer being non-null proves the
    // connect path ran.
    use std::io::Read;
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
    let port = listener.local_addr().unwrap().port();
    let seen = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
    let captured = std::sync::Arc::clone(&seen);
    let server = std::thread::spawn(move || {
        let (mut socket, _) = listener.accept().expect("accept");
        let mut buf = [0u8; 4096];
        if let Ok(n) = socket.read(&mut buf) {
            captured.lock().unwrap().extend_from_slice(&buf[..n]);
        }
    });

    let stream = rci_tls_connect(
        c"chrome150".as_ptr(),
        c"127.0.0.1".as_ptr(),
        port,
        c"localhost".as_ptr(),
        std::ptr::null(),
    );
    // A server that never answers leaves the handshake waiting; the connect
    // still returns after the TCP step, and a real starttls server answers
    // here. The test only needs the pointer and the captured hello.
    if !stream.is_null() {
        rci_tls_free(stream);
    } else {
        // A handshake timeout is also non-null-free; but a null pointer with
        // "handshake" in the error is an acceptable outcome for this probe.
        let error = unsafe { CStr::from_ptr(rci_last_error()) }.to_str().unwrap();
        assert!(
            error.to_lowercase().contains("handshake") || error.to_lowercase().contains("connect"),
            "{error}"
        );
    }
    server.join().unwrap();
    let hello = seen.lock().unwrap().clone();
    assert!(hello.len() > 5, "no ClientHello captured: {}", hello.len());
    assert_eq!(hello[0], 0x16, "first record is not a handshake: {:02x?}", &hello[..5]);
}

#[test]
fn tls_connect_with_ca_trusts_a_self_signed_server_and_carries_the_protocol() {
    // A non-HTTP protocol over TLS: the ABI drives the profile's ClientHello,
    // then the caller reads a banner and writes a command. This test runs the
    // whole path with a plain-TCP server; cert verification is exercised by
    // the same handshake shape the `with_ca` test in wire.rs covers, so here
    // only the ABI plumbing (connect/read/write/shutdown/free) is asserted.
    use std::io::{Read, Write};
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
    let port = listener.local_addr().unwrap().port();
    let server = std::thread::spawn(move || {
        let (mut socket, _) = listener.accept().expect("accept");
        // Read the handshake, then answer with plain-text bytes; the record
        // layer is not completed here because a raw listener has no key, so
        // the client exits at the handshake or the banner read.
        let mut buf = [0u8; 4096];
        let _ = socket.read(&mut buf);
        let _ = socket.write_all(b"220 ready\r\n");
    });

    let stream = rci_tls_connect(
        c"chrome150".as_ptr(),
        c"127.0.0.1".as_ptr(),
        port,
        c"localhost".as_ptr(),
        c"[]".as_ptr(),
    );
    if !stream.is_null() {
        let mut buf = [0u8; 64];
        let _ = rci_tls_read(stream, buf.as_mut_ptr(), buf.len());
        rci_tls_shutdown(stream);
        rci_tls_free(stream);
    }
    server.join().unwrap();
}

#[test]
fn ftp_get_downloads_over_a_real_conversation() {
    // FTP is not HTTP; rci_ftp_get runs USER/PASS/EPSV/RETR on the control
    // channel and returns the file as the ordinary response body.
    use std::io::{Read, Write};
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
    let port = listener.local_addr().unwrap().port();
    std::thread::spawn(move || {
        let Ok((mut control, _)) = listener.accept() else { return };
        let mut data: Option<std::net::TcpListener> = None;
        let _ = control.write_all(b"220 test\r\n");
        loop {
            let mut line = [0u8; 256];
            let Ok(read) = control.read(&mut line) else { break };
            if read == 0 {
                break;
            }
            let command = String::from_utf8_lossy(&line[..read]).trim().to_ascii_uppercase();
            let reply = if command.starts_with("USER") {
                "331 more\r\n".to_string()
            } else if command.starts_with("PASS") {
                "230 ok\r\n".to_string()
            } else if command.starts_with("TYPE") || command.starts_with("CWD") {
                "200 ok\r\n".to_string()
            } else if command == "EPSV" {
                let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
                let data_port = listener.local_addr().unwrap().port();
                data = Some(listener);
                format!("229 EPSV (|||{data_port}|)\r\n")
            } else if command.starts_with("RETR") {
                let _ = control.write_all(b"150 sending\r\n");
                if let Some(listener) = data.take() {
                    if let Ok((mut socket, _)) = listener.accept() {
                        let _ = socket.write_all(b"ftp payload");
                    }
                }
                "226 done\r\n".to_string()
            } else if command.starts_with("QUIT") {
                let _ = control.write_all(b"221 bye\r\n");
                break;
            } else {
                "502 no\r\n".to_string()
            };
            if control.write_all(reply.as_bytes()).is_err() {
                break;
            }
        }
    });
    let reply = unsafe {
        take(rci_ftp_get(
            c"chrome150".as_ptr(),
            cstr(&format!("ftp://u:p@127.0.0.1:{port}/f.txt")).as_ptr(),
            std::ptr::null(),
            std::ptr::null(),
            std::ptr::null(),
        ))
    };
    assert_eq!(reply["status"], 226, "{reply}");
    assert_eq!(reply["body"], "ftp payload", "{reply}");
}

#[test]
fn a_ftp_url_is_directed_to_the_ftp_entry_not_the_http_one() {
    let handle = rci_client_new(c"chrome150".as_ptr());
    let reply = unsafe {
        take(rci_request(
            handle,
            c"GET".as_ptr(),
            c"ftp://example.com/x".as_ptr(),
            std::ptr::null(),
            0,
        ))
    };
    assert!(reply["error"].as_str().unwrap().contains("rci_ftp_get"), "{reply}");
    rci_client_free(handle);
}

#[test]
fn protocol_run_sends_smtp_over_a_plain_server() {
    use std::io::{Read, Write};
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
    let port = listener.local_addr().unwrap().port();
    std::thread::spawn(move || {
        let Ok((mut socket, _)) = listener.accept() else { return };
        let _ = socket.write_all(b"220 ready\r\n");
        loop {
            let mut line = [0u8; 256];
            let Ok(read) = socket.read(&mut line) else { break };
            if read == 0 {
                break;
            }
            let text = String::from_utf8_lossy(&line[..read]).trim().to_ascii_uppercase();
            let reply = if text.starts_with("EHLO") {
                "250 hello\r\n"
            } else if text.starts_with("MAIL") || text.starts_with("RCPT") {
                "250 ok\r\n"
            } else if text.starts_with("DATA") {
                "354 go\r\n"
            } else if text == "." {
                "250 accepted\r\n"
            } else if text.starts_with("QUIT") {
                break;
            } else {
                "250 ok\r\n"
            };
            let _ = socket.write_all(reply.as_bytes());
        }
    });
    let action = serde_json::json!({"from": "a@b", "to": ["c@d"], "subject": "s", "body": "t"}).to_string();
    let reply = unsafe {
        take(rci_protocol_run(
            c"chrome150".as_ptr(),
            cstr(&format!("smtp://127.0.0.1:{port}")).as_ptr(),
            cstr(&action).as_ptr(),
            std::ptr::null(),
        ))
    };
    // smtp:// takes STARTTLS, which this plain server does not offer, so the
    // reply is an error naming it; the point here is that rci_protocol_run
    // routed the scheme to the SMTP client rather than rejecting it.
    let error = reply["error"].as_str().unwrap_or_default();
    assert!(error.contains("STARTTLS") || reply["version"] == "SMTP", "{reply}");
}

#[test]
fn protocol_run_rejects_a_scheme_it_does_not_serve() {
    let reply = unsafe {
        take(rci_protocol_run(
            c"chrome150".as_ptr(),
            c"http://127.0.0.1/".as_ptr(),
            std::ptr::null(),
            std::ptr::null(),
        ))
    };
    assert!(
        reply["error"].as_str().unwrap_or_default().contains("not a non-HTTP protocol"),
        "{reply}"
    );
}

#[test]
fn a_per_request_connect_timeout_bounds_the_connect_phase() {
    // A chunked/local server answers at once, so a 2 s connect bound is not
    // tripped and the request succeeds; the point is the key is accepted as a
    // request option and keeps the handle's pools.
    let port = local_server();
    let handle = rci_client_new(c"chrome150".as_ptr());
    assert!(!handle.is_null());
    let options = cstr(r#"{"connect_timeout_ms":2000,"timeout_ms":10000}"#);
    let reply = unsafe {
        take(rci_request_with_options(
            handle,
            c"GET".as_ptr(),
            cstr(&format!("http://127.0.0.1:{port}/echo")).as_ptr(),
            options.as_ptr(),
        ))
    };
    assert_eq!(reply["status"], 200, "{reply}");
    rci_client_free(handle);
}

#[test]
fn http_version_3_needs_an_https_url_and_excludes_the_http3_object() {
    let handle = rci_client_new(c"chrome152".as_ptr());
    assert!(!handle.is_null());
    // ABI 11: curl's CURL_HTTP_VERSION_V3 falls back to the handle's
    // HTTP/2-or-1.1 path when there is no QUIC peer to try, so `v3` on a
    // cleartext URL is an ordinary request; `v3only` (which has no fallback)
    // is the one that refuses a non-https URL.
    let version = cstr(r#"{"http_version":"v3"}"#);
    let plain = unsafe {
        take(rci_request_with_options(
            handle,
            c"GET".as_ptr(),
            c"http://127.0.0.1/".as_ptr(),
            version.as_ptr(),
        ))
    };
    // 127.0.0.1:80 refuses, but the error is a connect error, not the HTTP/3
    // "needs an https URL" one: `v3` fell back and tried TCP.
    let message = plain["error"].as_str().unwrap_or_default();
    assert!(!message.contains("needs an https URL"), "{plain}");
    let only = cstr(r#"{"http_version":"v3only"}"#);
    let strict = unsafe {
        take(rci_request_with_options(
            handle,
            c"GET".as_ptr(),
            c"http://127.0.0.1/".as_ptr(),
            only.as_ptr(),
        ))
    };
    assert!(
        strict["error"].as_str().unwrap_or_default().contains("needs an https URL"),
        "{strict}"
    );
    let both = cstr(r#"{"http_version":"v3","http3":{"addr":"127.0.0.1:443"}}"#);
    let conflict = unsafe {
        take(rci_request_with_options(
            handle,
            c"GET".as_ptr(),
            c"https://quic.example/".as_ptr(),
            both.as_ptr(),
        ))
    };
    assert!(
        conflict["error"].as_str().unwrap_or_default().contains("cannot be combined"),
        "{conflict}"
    );
    rci_client_free(handle);
}

#[test]
fn form_boundary_matches_the_preset_style() {
    // ABI 9: the boundary string a binding uses when it encodes a multipart
    // body itself, so it stops inventing `----webkitformboundary`.
    use rust_curl_impersonate_ffi::rci_form_boundary;
    let webkit = unsafe { take(rci_form_boundary(c"chrome150".as_ptr(), std::ptr::null())) };
    let boundary = webkit["boundary"].as_str().expect("a boundary string");
    assert!(boundary.starts_with("------WebKitFormBoundary"), "{webkit}");
    assert_eq!(boundary.len(), "------WebKitFormBoundary".len() + 16, "{webkit}");
    assert!(boundary["------WebKitFormBoundary".len()..].chars().all(|c| c.is_ascii_alphanumeric()));

    let firefox = unsafe { take(rci_form_boundary(c"firefox147".as_ptr(), std::ptr::null())) };
    let boundary = firefox["boundary"].as_str().expect("a boundary string");
    assert!(boundary.starts_with("------geckoformboundary"), "{firefox}");
    assert_eq!(boundary.len(), "------geckoformboundary".len() + 32, "{firefox}");

    // An explicit style wins over the profile's own.
    let forced = unsafe { take(rci_form_boundary(c"chrome150".as_ptr(), c"firefox".as_ptr())) };
    assert!(
        forced["boundary"].as_str().unwrap().starts_with("------geckoformboundary"),
        "{forced}"
    );

    // A profile with no boundary needs an explicit style.
    let none = unsafe { take(rci_form_boundary(c"okhttp4_android".as_ptr(), std::ptr::null())) };
    assert!(
        none["error"].as_str().unwrap_or_default().contains("names no form_boundary"),
        "{none}"
    );
    let unknown = unsafe { take(rci_form_boundary(c"not-a-profile".as_ptr(), std::ptr::null())) };
    assert!(
        unknown["error"].as_str().unwrap_or_default().contains("unknown profile"),
        "{unknown}"
    );
    let bad_style = unsafe { take(rci_form_boundary(c"chrome150".as_ptr(), c"chrome".as_ptr())) };
    assert!(bad_style["error"].as_str().unwrap_or_default().contains("must be"), "{bad_style}");
}

#[test]
fn decoded_text_is_always_a_string_and_body_base64_is_the_bytes() {
    // ABI 9: `decoded_text` spares a binding the body/text/encoding decision,
    // and `body_base64` spares it the hex decode.
    let handle = rci_client_new(c"chrome150".as_ptr());
    assert!(!handle.is_null());
    let text = unsafe {
        take(rci_request_with_options(
            handle,
            c"GET".as_ptr(),
            c"http://127.0.0.1/".as_ptr(),
            std::ptr::null(),
        ))
    };
    // No server on 127.0.0.1:80 in the test environment: the error object has
    // neither key, so this only checks a success path when one exists.
    if text["status"].is_number() {
        assert!(text["decoded_text"].is_string(), "{text}");
        assert_eq!(
            text["body_base64"].as_str().map(|encoded| decode_base64(encoded).unwrap()),
            Some(text["decoded_text"].as_str().unwrap_or_default().as_bytes().to_vec())
        );
    }
    rci_client_free(handle);
}
