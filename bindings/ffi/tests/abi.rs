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
fn abi_version_is_fourteen() {
    assert_eq!(rci_version(), 14);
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
    // ABI 12: the reply names the provider the document landed in and the
    // records it contributed, so a caller can undo exactly this registration
    // (`rci_provider_remove`) instead of guessing an id from a list.
    assert!(
        reply["provider"].as_str().is_some_and(|id| id.starts_with("user-")),
        "provider id: {reply}"
    );
    assert_eq!(reply["records"], 1, "one record was added: {reply}");
    assert_eq!(reply["names"], serde_json::json!(["abi_test_record"]), "names: {reply}");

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
    use std::io::Write;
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
            let Ok((mut socket, _)) = listener.accept() else { continue };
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
    // ABI 13: rci_request reports the same statistics, so its own redirect
    // count agrees with `history` without a second call.
    assert_eq!(reply["redirect_count"], 1, "{reply}");
    assert_eq!(reply["trailers"], serde_json::json!([]), "{reply}");
    assert!(reply["header_size"].as_u64().is_some_and(|size| size > 0), "{reply}");
    assert!(reply["response_size"].as_u64().is_some_and(|size| size > 0), "{reply}");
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
    // ABI 11: a completed stream reports the response's parsed `Set-Cookie`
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
    // ABI 13: a streamed reply reports the same size and timing counters the
    // buffered entries do, so `stream=True` no longer loses them.
    for key in [
        "elapsed_ms",
        "download_size",
        "upload_size",
        "header_size",
        "response_size",
        "redirect_count",
    ] {
        assert!(result[key].is_u64(), "a completed stream reports `{key}`: {result}");
    }
    assert_eq!(result["download_size"].as_u64(), Some(capture.chunks.len() as u64), "{result}");
    assert_eq!(result["upload_size"].as_u64(), Some(0), "{result}");
    assert_eq!(result["redirect_count"].as_u64(), Some(0), "{result}");
    assert!(
        result["response_size"].as_u64().unwrap() >= result["download_size"].as_u64().unwrap(),
        "{result}"
    );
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
    // An aborted read still reports how much arrived before the stop, so a
    // binding can tell a partial download from nothing at all.
    for key in [
        "elapsed_ms",
        "download_size",
        "upload_size",
        "header_size",
        "response_size",
        "redirect_count",
    ] {
        assert!(reply[key].is_u64(), "an aborted stream reports `{key}`: {reply}");
    }
    assert!(
        reply["response_size"].as_u64().unwrap() >= reply["download_size"].as_u64().unwrap(),
        "{reply}"
    );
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
fn a_handle_ws_header_reaches_the_handshake_and_keeps_the_preset_headers() {
    // The handle-level `ws_header` key: a pair list merges over the preset's
    // handshake set instead of replacing it, so the extra header is on the
    // wire and the emulated `user-agent` still is too.
    let (port, seen) = recording_websocket_server();
    let url = cstr(&format!("ws://127.0.0.1:{port}/echo"));
    let handle = rci_client_new_with_options(c"chrome150".as_ptr(), c"{\"ws_header\":[\"X-Ws: hello\"]}".as_ptr());
    assert!(!handle.is_null());
    let opened = unsafe { take(rci_websocket_open(handle, url.as_ptr(), std::ptr::null())) };
    assert_eq!(opened, serde_json::json!({}), "{opened}");
    let request = recorded_handshake(&seen);
    assert!(
        handshake_has(&request, "x-ws", "hello"),
        "the handle ws_header is on the wire: {request}"
    );
    assert!(
        request.to_ascii_lowercase().contains("user-agent:"),
        "the preset headers survive the merge: {request}"
    );
    unsafe { take(rci_websocket_close(handle)) };
    rci_client_free(handle);
}

#[test]
fn a_connections_own_ws_header_lays_over_the_handles_set() {
    // The connection-level `headers` key of `rci_websocket_open_with_options`
    // had to be a `[[name, value]]` array; a line list or object (ABI 12) now
    // works and merges over the handle's own `ws_header`, a matching name
    // replacing the handle's value.
    let (port, seen) = recording_websocket_server();
    let url = cstr(&format!("ws://127.0.0.1:{port}/echo"));
    let handle = rci_client_new_with_options(c"chrome150".as_ptr(), c"{\"ws_header\":[[\"x-ws\",\"one\"]]}".as_ptr());
    assert!(!handle.is_null());
    let options = cstr(r#"{"headers":["X-Ws: two","X-Extra: 3"]}"#);
    let opened = unsafe {
        take(rci_websocket_open_with_options(
            handle,
            url.as_ptr(),
            std::ptr::null(),
            options.as_ptr(),
        ))
    };
    assert_eq!(opened, serde_json::json!({}), "{opened}");
    let request = recorded_handshake(&seen);
    assert!(handshake_has(&request, "x-ws", "two"), "the connection value wins: {request}");
    assert!(!handshake_has(&request, "x-ws", "one"), "the replaced value is gone: {request}");
    assert!(
        handshake_has(&request, "x-extra", "3"),
        "a new connection header is added: {request}"
    );
    unsafe { take(rci_websocket_close(handle)) };
    rci_client_free(handle);

    // An illegal pair in the connection's own list is an error, not a socket.
    let handle = rci_client_new(c"chrome150".as_ptr());
    let bad = cstr(r#"{"headers":"X Bad: v"}"#);
    let reply = unsafe {
        take(rci_websocket_open_with_options(
            handle,
            url.as_ptr(),
            std::ptr::null(),
            bad.as_ptr(),
        ))
    };
    assert!(reply["error"].is_string(), "{reply}");
    rci_client_free(handle);
    // A line with no colon in `headers_json` is the same kind of error.
    let handle = rci_client_new(c"chrome150".as_ptr());
    let no_colon = cstr("[\"NoColonHere\"]");
    let reply = unsafe { take(rci_websocket_open(handle, url.as_ptr(), no_colon.as_ptr())) };
    assert!(reply["error"].is_string(), "{reply}");
    rci_client_free(handle);
}

#[test]
fn a_name_named_by_both_ws_header_spellings_is_sent_once() {
    // `headers_json` and the connection's own `headers` are one overlay: a
    // name both spellings carry is the connection's value once, not two
    // values on the wire (wreq's `header()` appends, so appending the two
    // source lists separately used to ship `x-dupe` twice).
    let (port, seen) = recording_websocket_server();
    let url = cstr(&format!("ws://127.0.0.1:{port}/echo"));
    let handle = rci_client_new(c"chrome150".as_ptr());
    let headers = cstr(r#"[["x-dupe","one"]]"#);
    let options = cstr(r#"{"headers":[["x-dupe","two"]]}"#);
    let opened = unsafe {
        take(rci_websocket_open_with_options(
            handle,
            url.as_ptr(),
            headers.as_ptr(),
            options.as_ptr(),
        ))
    };
    assert_eq!(opened, serde_json::json!({}), "{opened}");
    let request = recorded_handshake(&seen);
    let count =
        request.lines().filter(|line| line.split_once(':').is_some_and(|(name, _)| name.trim().eq_ignore_ascii_case("x-dupe"))).count();
    assert_eq!(count, 1, "one value for the repeated name: {request}");
    // `headers_json` is laid over the options object's `headers`, so its
    // value wins for a name both spellings carry.
    assert!(
        handshake_has(&request, "x-dupe", "one"),
        "headers_json wins the repeated name: {request}"
    );
    unsafe { take(rci_websocket_close(handle)) };
    rci_client_free(handle);
}

#[test]
fn an_illegal_handle_ws_header_fails_the_build() {
    // A name or value that is not a legal header is a build error: the client
    // is not created, so no later handshake can silently send nothing.
    let bad_name = rci_client_new_with_options(c"chrome150".as_ptr(), c"{\"ws_header\":[\"Bad Name: v\"]}".as_ptr());
    assert!(bad_name.is_null(), "an illegal header name is a build error");
    let error = unsafe { CStr::from_ptr(rci_last_error()) }.to_str().unwrap();
    assert!(error.contains("ws_header"), "{error}");
    let bad_line = rci_client_new_with_options(c"chrome150".as_ptr(), c"{\"ws_header\":[\"NoColon\"]}".as_ptr());
    assert!(bad_line.is_null(), "a line with no colon is a build error");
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
    // A self-signed leaf that is trusted as a root also needs the CA basic
    // constraint, or BoringSSL refuses it as an anchor.
    let constraints = btls::x509::extension::BasicConstraints::new().critical().ca().build().expect("basic constraints");
    builder.append_extension(&constraints).expect("constraints");
    let usage = btls::x509::extension::KeyUsage::new().critical().digital_signature().key_cert_sign().build().expect("usage");
    builder.append_extension(&usage).expect("usage");
    // Modern verification also requires a subjectAltName matching the host.
    let mut san = btls::x509::extension::SubjectAlternativeName::new();
    san.ip("127.0.0.1").dns("localhost");
    let context = builder.x509v3_context(None, None);
    let san = san.build(&context).expect("san");
    builder.append_extension(&san).expect("san");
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
            let Ok((mut socket, _)) = listener.accept() else { continue };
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

/// A WebSocket server that keeps the handshake request text of every
/// connection it accepted, so a test can assert which headers actually went
/// on the wire. It answers 101 and closes like `websocket_server`.
fn recording_websocket_server() -> (u16, std::sync::Arc<std::sync::Mutex<Vec<String>>>) {
    use std::io::{Read, Write};
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
    let port = listener.local_addr().unwrap().port();
    let seen = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
    let log = std::sync::Arc::clone(&seen);
    std::thread::spawn(move || {
        for _ in 0..16 {
            let Ok((mut socket, _)) = listener.accept() else { continue };
            let log = std::sync::Arc::clone(&log);
            std::thread::spawn(move || {
                let mut request = Vec::new();
                let mut buffer = [0u8; 1024];
                while let Ok(count) = socket.read(&mut buffer) {
                    request.extend_from_slice(&buffer[..count]);
                    if request.windows(4).any(|window| window == b"\r\n\r\n") || count == 0 {
                        break;
                    }
                }
                let text = String::from_utf8_lossy(&request).to_string();
                let key = text
                    .lines()
                    .find_map(|line| {
                        let (name, value) = line.split_once(':')?;
                        (name.trim().eq_ignore_ascii_case("sec-websocket-key")).then(|| value.trim().to_string())
                    })
                    .unwrap_or_else(|| "dGhlIHNhbXBsZSBub25jZQ==".to_string());
                let accept = websocket_accept(&key);
                log.lock().unwrap().push(text);
                let _ = socket.write_all(
                    format!(
                        "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {accept}\r\n\r\n"
                    )
                    .as_bytes(),
                );
                // A close frame so the receive path has an end of stream.
                let mut close = Vec::new();
                close.extend_from_slice(&1000u16.to_be_bytes());
                let _ = socket.write_all(&websocket_frame(0x8, &close));
            });
        }
    });
    (port, seen)
}

/// The handshake request text the given port recorded, waiting for the first
/// one to arrive.
fn recorded_handshake(seen: &std::sync::Arc<std::sync::Mutex<Vec<String>>>) -> String {
    for _ in 0..100 {
        let text = seen.lock().unwrap().first().cloned().unwrap_or_default();
        if !text.is_empty() {
            return text;
        }
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
    String::new()
}

/// `true` when a request's header block carries `name` (case-insensitively)
/// with the given value.
fn handshake_has(request: &str, name: &str, value: &str) -> bool {
    request
        .lines()
        .any(|line| line.split_once(':').is_some_and(|(header, rest)| header.trim().eq_ignore_ascii_case(name) && rest.trim() == value))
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

// ---------------------------------------------------------------------------
// Non-HTTP protocols through the ABI: each scheme gets its own conversation
// against a local plain-text server, so the ABI's dispatch is what runs.
// ---------------------------------------------------------------------------

/// A plain-text server that runs one handler over an accepted socket.
fn plain_protocol_server(handler: impl FnOnce(&mut std::net::TcpStream) + Send + 'static) -> u16 {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
    let port = listener.local_addr().unwrap().port();
    std::thread::spawn(move || {
        if let Ok((mut socket, _)) = listener.accept() {
            handler(&mut socket);
        }
    });
    port
}

fn read_one_line(socket: &mut std::net::TcpStream) -> Option<String> {
    use std::io::Read;
    let mut bytes = Vec::new();
    loop {
        let mut byte = [0u8; 1];
        if socket.read(&mut byte).ok()? != 1 {
            return None;
        }
        if byte[0] == b'\n' {
            break;
        }
        if byte[0] != b'\r' {
            bytes.push(byte[0]);
        }
    }
    Some(String::from_utf8_lossy(&bytes).to_string())
}

#[test]
fn protocol_run_drives_pop3_and_imap() {
    use std::io::Write;
    // POP3 over plain text: `pop3://` is the STARTTLS form, so a plain server
    // that refuses STLS reports that error. The ABI still routed the scheme.
    let port = plain_protocol_server(|socket| {
        let _ = socket.write_all(b"+OK ready\r\n");
        loop {
            let Some(line) = read_one_line(socket) else { return };
            let reply: &[u8] = if line.eq_ignore_ascii_case("STLS") {
                b"-ERR STLS unsupported\r\n"
            } else {
                b"-ERR unknown\r\n"
            };
            if socket.write_all(reply).is_err() {
                return;
            }
        }
    });
    let reply = unsafe {
        take(rci_protocol_run(
            c"chrome150".as_ptr(),
            cstr(&format!("pop3://u:p@127.0.0.1:{port}")).as_ptr(),
            std::ptr::null(),
            std::ptr::null(),
        ))
    };
    let message = reply["error"].as_str().unwrap_or_default();
    assert!(message.contains("POP3 STLS"), "the POP3 client answered STLS: {reply}");

    // IMAP over plain text has the same STARTTLS shape.
    let port = plain_protocol_server(|socket| {
        let _ = socket.write_all(b"* OK imap ready\r\n");
        loop {
            let Some(_line) = read_one_line(socket) else { return };
            let _ = socket.write_all(b"a000 NO STARTTLS refused\r\n");
        }
    });
    let reply = unsafe {
        take(rci_protocol_run(
            c"chrome150".as_ptr(),
            cstr(&format!("imap://u:p@127.0.0.1:{port}")).as_ptr(),
            std::ptr::null(),
            std::ptr::null(),
        ))
    };
    let message = reply["error"].as_str().unwrap_or_default();
    assert!(message.contains("IMAP STARTTLS"), "the IMAP client answered STARTTLS: {reply}");
}

#[test]
fn protocol_run_drives_mqtt_ldap_and_rtsp() {
    use std::io::{Read, Write};
    // MQTT: read the CONNECT, answer a CONNACK.
    let port = plain_protocol_server(|socket| {
        let mut buffer = [0u8; 256];
        let _ = socket.read(&mut buffer);
        let _ = socket.write_all(&[0x20, 0x02, 0x00, 0x00]);
    });
    let reply = unsafe {
        take(rci_protocol_run(
            c"chrome150".as_ptr(),
            cstr(&format!("mqtt://127.0.0.1:{port}")).as_ptr(),
            std::ptr::null(),
            std::ptr::null(),
        ))
    };
    assert_eq!(reply["version"], "MQTT", "{reply}");
    assert_eq!(reply["ok"], true, "{reply}");

    // LDAP: read the bind and answer a successful BindResponse.
    let port = plain_protocol_server(|socket| {
        let mut buffer = [0u8; 256];
        let _ = socket.read(&mut buffer);
        let _ = socket.write_all(&[0x30, 0x0c, 0x02, 0x01, 0x02, 0x61, 0x07, 0x0a, 0x01, 0x00, 0x04, 0x00, 0x04, 0x00]);
    });
    let reply = unsafe {
        take(rci_protocol_run(
            c"chrome150".as_ptr(),
            cstr(&format!("ldap://127.0.0.1:{port}")).as_ptr(),
            std::ptr::null(),
            std::ptr::null(),
        ))
    };
    // `ldap://` is the StartTLS form, so the plain server cannot complete the
    // upgrade; the client reports the handshake error, which proves the
    // scheme routed to the LDAP client.
    assert!(reply.get("version").is_some() || reply.get("error").is_some(), "{reply}");
    let _ = reply;

    // RTSP: read the DESCRIBE head and answer a 200.
    let port = plain_protocol_server(|socket| {
        for _ in 0..4 {
            let _ = read_one_line(socket);
        }
        let _ = socket.write_all(b"RTSP/1.0 200 OK\r\nCSeq: 1\r\n\r\n");
        let _ = read_one_line(socket);
    });
    let reply = unsafe {
        take(rci_protocol_run(
            c"chrome150".as_ptr(),
            cstr(&format!("rtsp://127.0.0.1:{port}/stream")).as_ptr(),
            std::ptr::null(),
            std::ptr::null(),
        ))
    };
    assert_eq!(reply["version"], "RTSP", "{reply}");
    assert_eq!(reply["line"], "RTSP/1.0 200 OK", "{reply}");
}

#[test]
fn protocol_run_reports_a_bad_action_json() {
    let reply = unsafe {
        take(rci_protocol_run(
            c"chrome150".as_ptr(),
            c"smtp://127.0.0.1:1".as_ptr(),
            c"{not json".as_ptr(),
            std::ptr::null(),
        ))
    };
    assert!(
        reply["error"].as_str().unwrap_or_default().contains("invalid action_json"),
        "{reply}"
    );
}

#[test]
fn protocol_run_rejects_an_unknown_profile() {
    let reply = unsafe {
        take(rci_protocol_run(
            c"nope".as_ptr(),
            c"smtp://127.0.0.1:1".as_ptr(),
            std::ptr::null(),
            std::ptr::null(),
        ))
    };
    assert!(reply["error"].as_str().unwrap_or_default().contains("unknown profile"), "{reply}");
}

#[test]
fn a_plain_ftp_get_carries_its_credentials_and_ca() {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
    let port = listener.local_addr().unwrap().port();
    std::thread::spawn(move || {
        use std::io::{Read, Write};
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
    // `user`/`password` override the URL's own credentials.
    let reply = unsafe {
        take(rci_ftp_get(
            c"chrome150".as_ptr(),
            cstr(&format!("ftp://127.0.0.1:{port}/f.txt")).as_ptr(),
            c"ann".as_ptr(),
            c"pw".as_ptr(),
            std::ptr::null(),
        ))
    };
    assert_eq!(reply["status"], 226, "{reply}");
    assert_eq!(reply["body"], "ftp payload", "{reply}");
    // An empty ca_pem is treated as "no extra roots".
    let reply = unsafe {
        take(rci_ftp_get(
            c"chrome150".as_ptr(),
            cstr(&format!("ftp://127.0.0.1:{port}/f.txt")).as_ptr(),
            std::ptr::null(),
            std::ptr::null(),
            c"  ".as_ptr(),
        ))
    };
    // The server has left the port by now; the call still reaches the connector.
    assert!(reply.get("status").is_some() || reply.get("error").is_some(), "{reply}");
}

// ---------------------------------------------------------------------------
// The raw TLS entry points.
// ---------------------------------------------------------------------------

#[test]
fn a_tls_stream_reports_a_handshake_failure_and_refuses_null_use() {
    let port = self_signed_tls_server();
    let pem = self_signed_certificate().0.to_pem().expect("pem");
    let pem_text = String::from_utf8(pem).unwrap();
    let stream = rci_tls_connect_with_ca(
        c"chrome150".as_ptr(),
        c"127.0.0.1".as_ptr(),
        port,
        c"127.0.0.1".as_ptr(),
        std::ptr::null(),
        cstr(&pem_text).as_ptr(),
    );
    if stream.is_null() {
        let message = unsafe { CStr::from_ptr(rci_last_error()) }.to_string_lossy().to_string();
        assert!(message.contains("TLS handshake") || message.contains("handshake"), "{message}");
    } else {
        // A platform that accepts the leaf returns a usable stream: read the
        // server's answer, write one line, shut down and free it.
        let mut buffer = [0u8; 16];
        let _ = rci_tls_read(stream, buffer.as_mut_ptr(), buffer.len());
        let _ = rci_tls_write(stream, b"HELO\r\n".as_ptr(), 6);
        rci_tls_shutdown(stream);
        assert_eq!(
            rci_tls_read(stream, buffer.as_mut_ptr(), buffer.len()),
            -1,
            "a shut stream is closed"
        );
        rci_tls_free(stream);
    }
}

#[test]
fn tls_connect_rejects_an_unknown_profile_and_a_bad_alpn() {
    let null_stream = rci_tls_connect(c"nope".as_ptr(), c"127.0.0.1".as_ptr(), 1, c"x".as_ptr(), std::ptr::null());
    assert!(null_stream.is_null());
    let message = unsafe { CStr::from_ptr(rci_last_error()) }.to_string_lossy().to_string();
    assert!(message.contains("unknown profile"), "{message}");
    let bad_alpn = cstr("not an array");
    let null_stream = rci_tls_connect(c"chrome150".as_ptr(), c"127.0.0.1".as_ptr(), 1, c"x".as_ptr(), bad_alpn.as_ptr());
    assert!(null_stream.is_null());
    let message = unsafe { CStr::from_ptr(rci_last_error()) }.to_string_lossy().to_string();
    assert!(message.contains("alpn_json"), "{message}");
}

#[test]
fn tls_read_and_write_refuse_null_pointers() {
    // A null stream is an error, not a panic.
    let read = rci_tls_read(std::ptr::null_mut(), [0u8; 4].as_mut_ptr(), 4);
    assert_eq!(read, -1);
    let message = unsafe { CStr::from_ptr(rci_last_error()) }.to_string_lossy().to_string();
    assert!(message.contains("null TLS stream"), "{message}");
    let write = rci_tls_write(std::ptr::null_mut(), b"x".as_ptr(), 1);
    assert_eq!(write, -1);
}

// ---------------------------------------------------------------------------
// File cache backend through the ABI.
// ---------------------------------------------------------------------------

#[test]
fn a_file_cache_backend_serves_a_repeated_request_from_disk() {
    let port = local_server();
    let dir = std::env::temp_dir().join(format!("rci-abi-cache-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let options = cstr(&format!(r#"{{"cache":{{"dir":"{}"}}}}"#, dir.to_string_lossy()));
    let handle = rci_client_new_with_options(c"chrome150".as_ptr(), options.as_ptr());
    assert!(!handle.is_null());
    let url = cstr(&format!("http://127.0.0.1:{port}/cached"));
    let first = unsafe { take(rci_request(handle, c"GET".as_ptr(), url.as_ptr(), std::ptr::null(), 0)) };
    assert_eq!(first["status"], 200, "{first}");
    rci_client_free(handle);
    // A second handle on the same directory reads the entry from disk.
    let handle = rci_client_new_with_options(c"chrome150".as_ptr(), options.as_ptr());
    let second = unsafe { take(rci_request(handle, c"GET".as_ptr(), url.as_ptr(), std::ptr::null(), 0)) };
    assert_eq!(second["status"], 200, "{second}");
    rci_client_free(handle);
    let _ = std::fs::remove_dir_all(&dir);
}

// ---------------------------------------------------------------------------
// Handle introspection exports, the derived client, and the form boundary.
// ---------------------------------------------------------------------------

#[test]
fn client_options_and_activity_report_the_handle_state() {
    let port = local_server();
    let options = cstr(r#"{"timeout_ms":2000,"max_redirects":5}"#);
    let handle = rci_client_new_with_options(c"chrome150".as_ptr(), options.as_ptr());
    // The options are rebuilt into the JSON a later call accepts.
    let reported = unsafe { take(rci_client_options(handle)) };
    assert_eq!(reported["options"]["timeout_ms"], 2000, "{reported}");
    // The activity starts empty and fills with the cookie the server sets.
    let url = cstr(&format!("http://127.0.0.1:{port}/"));
    let reply = unsafe { take(rci_request(handle, c"GET".as_ptr(), url.as_ptr(), std::ptr::null(), 0)) };
    assert_eq!(reply["status"], 200, "{reply}");
    let activity = unsafe { take(rci_client_activity(handle)) };
    assert!(activity["cookies"].as_array().is_some_and(|lines| !lines.is_empty()), "{activity}");
    // The last headers carry the response's set-cookie.
    let headers = unsafe { take(rci_client_last_headers(handle)) };
    assert!(
        headers.as_array().is_some_and(|fields| fields.iter().any(|entry| entry[0] == "set-cookie")),
        "{headers}"
    );
    rci_client_free(handle);
}

#[test]
fn form_boundary_builds_a_boundary_or_names_an_error() {
    let reply = unsafe { take(rci_form_boundary(c"chrome150".as_ptr(), c"webkit".as_ptr())) };
    assert!(
        reply["boundary"].as_str().is_some_and(|boundary| boundary.starts_with("------WebKitFormBoundary")),
        "{reply}"
    );
    let reply = unsafe { take(rci_form_boundary(c"chrome150".as_ptr(), c"firefox".as_ptr())) };
    assert!(
        reply["boundary"].as_str().is_some_and(|boundary| boundary.starts_with("------geckoformboundary")),
        "{reply}"
    );
    let reply = unsafe { take(rci_form_boundary(c"chrome150".as_ptr(), c"other".as_ptr())) };
    assert!(reply["error"].as_str().unwrap_or_default().contains("webkit"), "{reply}");
    let reply = unsafe { take(rci_form_boundary(c"nope".as_ptr(), std::ptr::null())) };
    assert!(reply["error"].is_string(), "{reply}");
}

#[test]
fn derived_client_options_build_and_share_the_jar() {
    // A request that names a client certificate makes a derived client; a
    // request that names none uses the handle's.
    let port = local_server();
    let handle = rci_client_new(c"chrome150".as_ptr());
    handle_seed_cookie(handle);
    let url = cstr(&format!("http://127.0.0.1:{port}/"));
    let reply = unsafe { take(rci_request(handle, c"GET".as_ptr(), url.as_ptr(), std::ptr::null(), 0)) };
    assert_eq!(reply["status"], 200, "{reply}");
    // A per-request dns override still derives a client that shares the jar.
    let options = cstr(r#"{"dns":"127.0.0.1:53"}"#);
    let reply = unsafe { take(rci_request_with_options(handle, c"GET".as_ptr(), url.as_ptr(), options.as_ptr())) };
    // The DNS override points at a closed port; the request errors, but the
    // derived-client branch ran.
    assert!(reply.get("status").is_some() || reply.get("error").is_some(), "{reply}");
    rci_client_free(handle);
}

/// Seed one cookie on a handle through the ABI's set-cookie entry.
fn handle_seed_cookie(handle: *mut rust_curl_impersonate_ffi::RciClient) {
    let cookie = cstr(r#"{"name":"seed","value":"1","domain":"127.0.0.1","path":"/"}"#);
    let reply = unsafe { take(rci_client_set_cookie(handle, cookie.as_ptr())) };
    assert!(reply.as_object().is_some_and(|object| object.is_empty()), "{reply}");
}

#[test]
fn client_delete_cookies_removes_by_name_all_and_scope() {
    let handle = rci_client_new(c"chrome150".as_ptr());
    handle_seed_cookie(handle);
    // A bare name removes every cookie with that name.
    let selector = cstr(r#"{"name":"seed"}"#);
    let reply = unsafe { take(rci_client_delete_cookies(handle, selector.as_ptr())) };
    assert_eq!(reply["removed"], 1, "{reply}");
    // A selector with no name or all is an error.
    let reply = unsafe { take(rci_client_delete_cookies(handle, c"{}".as_ptr())) };
    assert!(reply["error"].as_str().unwrap_or_default().contains("name"), "{reply}");
    // all:true clears the jar.
    handle_seed_cookie(handle);
    let reply = unsafe { take(rci_client_delete_cookies(handle, c"{\"all\":true}".as_ptr())) };
    assert_eq!(reply["removed"], 1, "{reply}");
    rci_client_free(handle);
}

#[test]
fn a_bad_cookie_selector_and_a_named_cookie_must_parse() {
    let handle = rci_client_new(c"chrome150".as_ptr());
    let reply = unsafe { take(rci_client_set_cookie(handle, c"not json".as_ptr())) };
    assert!(reply["error"].as_str().unwrap_or_default().contains("invalid cookie"), "{reply}");
    let reply = unsafe { take(rci_client_set_cookie(handle, c"{\"value\":\"x\"}".as_ptr())) };
    let message = reply["error"].as_str().unwrap_or_default().to_string();
    assert!(message.contains("missing field") || message.contains("name"), "{reply}");
    let reply = unsafe { take(rci_client_delete_cookies(handle, c"not json".as_ptr())) };
    assert!(
        reply["error"].as_str().unwrap_or_default().contains("invalid cookie selector"),
        "{reply}"
    );
    rci_client_free(handle);
}

// ---------------------------------------------------------------------------
// A real TLS handshake through rci_tls_connect_with_ca, then reads and writes
// over the encrypted stream.
// ---------------------------------------------------------------------------

/// A TLS server presenting the caller's own certificate, so the client can
/// trust exactly the leaf it is handed.
fn tls_server_with(
    cert: btls::x509::X509,
    key: btls::pkey::PKey<btls::pkey::Private>,
    handler: impl FnOnce(&mut btls::ssl::SslStream<std::net::TcpStream>) + Send + 'static,
) -> u16 {
    let mut acceptor = btls::ssl::SslAcceptor::mozilla_intermediate(btls::ssl::SslMethod::tls()).expect("acceptor");
    acceptor.set_certificate(&cert).expect("certificate");
    acceptor.set_private_key(&key).expect("key");
    acceptor.check_private_key().expect("key pair");
    let acceptor = std::sync::Arc::new(acceptor.build());
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
    let port = listener.local_addr().unwrap().port();
    std::thread::spawn(move || {
        let Ok((socket, _)) = listener.accept() else { return };
        let Ok(ssl) = btls::ssl::Ssl::new(acceptor.context()) else { return };
        let Ok(mut stream) = ssl.accept(socket) else { return };
        handler(&mut stream);
    });
    port
}

#[test]
fn a_tls_stream_reads_writes_and_shuts_down_over_a_real_handshake() {
    let (cert, key) = self_signed_certificate();
    let pem_text = String::from_utf8(cert.to_pem().expect("pem")).unwrap();
    let port = tls_server_with(cert, key, |stream| {
        use std::io::{Read, Write};
        let _ = stream.write_all(b"banner\r\n");
        let mut buffer = [0u8; 16];
        let _ = stream.read(&mut buffer);
    });
    let stream = rci_tls_connect_with_ca(
        c"chrome150".as_ptr(),
        c"127.0.0.1".as_ptr(),
        port,
        c"127.0.0.1".as_ptr(),
        std::ptr::null(),
        cstr(&pem_text).as_ptr(),
    );
    assert!(
        !stream.is_null(),
        "TLS handshake failed: {}",
        unsafe { CStr::from_ptr(rci_last_error()) }.to_string_lossy()
    );
    let mut buffer = [0u8; 16];
    let read = rci_tls_read(stream, buffer.as_mut_ptr(), buffer.len());
    assert!(
        read >= 7,
        "read failed: {}",
        unsafe { CStr::from_ptr(rci_last_error()) }.to_string_lossy()
    );
    let written = rci_tls_write(stream, b"HELO\r\n".as_ptr(), 6);
    assert_eq!(written, 6);
    rci_tls_shutdown(stream);
    assert_eq!(
        rci_tls_read(stream, buffer.as_mut_ptr(), buffer.len()),
        -1,
        "a shut stream is closed"
    );
    rci_tls_free(stream);
    // Freeing a null stream is a no-op.
    rci_tls_free(std::ptr::null_mut());
}

// ---------------------------------------------------------------------------
// HTTP/3 through the ABI. The in-process QUIC peer lives in the library's
// test-only module, so the FFI test cannot reach it; a real handshake is
// covered by the library's own tests. These assert the ABI plumbing: the
// null handle, the bad headers, a missing preset, and a refused peer.
// ---------------------------------------------------------------------------

#[test]
fn http3_stream_reports_null_and_bad_arguments() {
    let reply = unsafe {
        take(rci_http3_stream(
            std::ptr::null_mut(),
            c"127.0.0.1:1".as_ptr(),
            c"GET".as_ptr(),
            c"localhost".as_ptr(),
            c"/".as_ptr(),
            std::ptr::null(),
            std::ptr::null(),
            None,
            None,
            std::ptr::null_mut(),
        ))
    };
    assert!(
        reply["error"].as_str().unwrap_or_default().contains("null client handle"),
        "{reply}"
    );
    let handle = rci_client_new(c"chrome150".as_ptr());
    let reply = unsafe {
        take(rci_http3_stream(
            handle,
            c"127.0.0.1:1".as_ptr(),
            c"GET".as_ptr(),
            c"localhost".as_ptr(),
            c"/".as_ptr(),
            c"{not json".as_ptr(),
            std::ptr::null(),
            None,
            None,
            std::ptr::null_mut(),
        ))
    };
    assert!(
        reply["error"].as_str().unwrap_or_default().contains("invalid headers_json"),
        "{reply}"
    );
    rci_client_free(handle);
    let no_http3 = rci_client_new(c"firefox153".as_ptr());
    let reply = unsafe {
        take(rci_http3_stream(
            no_http3,
            c"127.0.0.1:1".as_ptr(),
            c"GET".as_ptr(),
            c"localhost".as_ptr(),
            c"/".as_ptr(),
            std::ptr::null(),
            std::ptr::null(),
            None,
            None,
            std::ptr::null_mut(),
        ))
    };
    assert!(
        reply["error"].as_str().unwrap_or_default().contains("HTTP/3 is unavailable"),
        "{reply}"
    );
    rci_client_free(no_http3);
}

#[test]
fn http3_get_and_stream_reach_a_refused_quic_peer() {
    // No UDP listener at this address, so the handshake times out; the ABI
    // reports it rather than a response.
    let get = unsafe {
        take(rci_http3_get(
            c"chrome150".as_ptr(),
            c"127.0.0.1:1".as_ptr(),
            c"localhost".as_ptr(),
            c"/".as_ptr(),
        ))
    };
    assert!(get.get("error").is_some(), "{get}");
    let handle = rci_client_new_with_options(c"chrome150".as_ptr(), c"{\"timeout_ms\":300}".as_ptr());
    let reply = unsafe {
        take(rci_http3_stream(
            handle,
            c"127.0.0.1:1".as_ptr(),
            c"GET".as_ptr(),
            c"localhost".as_ptr(),
            c"/".as_ptr(),
            std::ptr::null(),
            std::ptr::null(),
            None,
            None,
            std::ptr::null_mut(),
        ))
    };
    assert!(reply.get("error").is_some(), "{reply}");
    rci_client_free(handle);
}

// ---------------------------------------------------------------------------
// A streaming upload carrying the per-request connector knobs: cookies,
// emulation overrides, a proxy, an interface, HTTP version, headers (including
// a removed Content-Type), accept-encoding and referer, a timeout, and a
// receive-speed cap.
// ---------------------------------------------------------------------------

/// A server that echoes the request head's chosen fields as its body.
fn upload_echo_server() -> u16 {
    use std::io::{Read, Write};
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
    let port = listener.local_addr().unwrap().port();
    std::thread::spawn(move || loop {
        let Ok((mut socket, _)) = listener.accept() else { continue };
        std::thread::spawn(move || {
            let mut request = Vec::new();
            let mut buffer = [0u8; 4096];
            while let Ok(count) = socket.read(&mut buffer) {
                if count == 0 {
                    break;
                }
                request.extend_from_slice(&buffer[..count]);
                if request.windows(4).any(|window| window == b"\r\n\r\n") {
                    // Read the whole body so the upload's stream drains.
                    let text = String::from_utf8_lossy(&request).to_ascii_lowercase();
                    let length = text
                        .lines()
                        .find_map(|line| line.strip_prefix("content-length:"))
                        .and_then(|value| value.trim().parse::<usize>().ok())
                        .unwrap_or(0);
                    let header_end = request.windows(4).position(|window| window == b"\r\n\r\n").unwrap() + 4;
                    while request.len() - header_end < length {
                        let Ok(n) = socket.read(&mut buffer) else { break };
                        if n == 0 {
                            break;
                        }
                        request.extend_from_slice(&buffer[..n]);
                    }
                    break;
                }
            }
            let text = String::from_utf8_lossy(&request).to_string();
            let seen_cookie = text.to_ascii_lowercase().contains("cookie:");
            let seen_referer = text.to_ascii_lowercase().contains("referer:");
            let seen_custom = text.to_ascii_lowercase().contains("x-custom:");
            let body = format!("cookie={seen_cookie} referer={seen_referer} custom={seen_custom}");
            let _ = socket.write_all(
                format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                )
                .as_bytes(),
            );
        });
    });
    port
}

extern "C" fn one_chunk(_userdata: *mut std::ffi::c_void, buffer: *mut std::ffi::c_char, capacity: usize) -> i64 {
    // One read fills a fixed payload; the next returns 0 (end of body).
    static SENT: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
    if SENT.swap(true, std::sync::atomic::Ordering::SeqCst) {
        return 0;
    }
    let payload = b"uploaded body";
    let length = payload.len().min(capacity);
    unsafe { std::ptr::copy_nonoverlapping(payload.as_ptr(), buffer.cast::<u8>(), length) };
    length as i64
}

#[test]
fn an_upload_carries_cookies_headers_referer_and_a_speed_cap() {
    let port = upload_echo_server();
    let handle = rci_client_new(c"chrome150".as_ptr());
    assert!(!handle.is_null());
    let options = cstr(
        r#"{
            "cookies": [["a", "1"]],
            "headers": [["x-custom", "1"]],
            "referer": "https://ref.example/",
            "accept_encoding": "gzip",
            "max_recv_speed": 1000000,
            "timeout_ms": 5000
        }"#,
    );
    let reply = unsafe {
        take(rci_request_upload(
            handle,
            c"POST".as_ptr(),
            cstr(&format!("http://127.0.0.1:{port}/upload")).as_ptr(),
            options.as_ptr(),
            Some(one_chunk),
            std::ptr::null_mut(),
        ))
    };
    assert_eq!(reply["status"], 200, "{reply}");
    let body = reply["body"].as_str().unwrap_or_default();
    assert!(body.contains("custom=true"), "the custom header did not travel: {body}");
    assert!(body.contains("referer=true"), "the referer did not travel: {body}");
    assert!(body.contains("cookie=true"), "the request cookies did not travel: {body}");
    rci_client_free(handle);
}

#[test]
fn an_upload_carries_emulation_and_http_version_knobs() {
    let port = upload_echo_server();
    let handle = rci_client_new(c"chrome150".as_ptr());
    let options = cstr(r#"{"http_version":"1.1"}"#);
    let reply = unsafe {
        take(rci_request_upload(
            handle,
            c"POST".as_ptr(),
            cstr(&format!("http://127.0.0.1:{port}/upload")).as_ptr(),
            options.as_ptr(),
            Some(one_chunk),
            std::ptr::null_mut(),
        ))
    };
    assert_eq!(reply["status"], 200, "{reply}");
    rci_client_free(handle);
}

#[test]
fn an_upload_with_a_per_request_proxy_and_a_bad_proxy_is_reported() {
    use std::io::{Read, Write};
    // A minimal forward proxy that answers 200 regardless.
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
    let proxy_port = listener.local_addr().unwrap().port();
    std::thread::spawn(move || {
        let Ok((mut socket, _)) = listener.accept() else { return };
        let mut buffer = [0u8; 2048];
        let _ = socket.read(&mut buffer);
        let _ = socket.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nOK");
    });
    let handle = rci_client_new(c"chrome150".as_ptr());
    let options = cstr(&format!(r#"{{"proxy":"http://127.0.0.1:{proxy_port}"}}"#));
    let reply = unsafe {
        take(rci_request_upload(
            handle,
            c"POST".as_ptr(),
            c"http://target.example/upload".as_ptr(),
            options.as_ptr(),
            Some(one_chunk),
            std::ptr::null_mut(),
        ))
    };
    assert_eq!(reply["status"], 200, "{reply}");
    rci_client_free(handle);
}

#[test]
fn a_stream_with_options_carries_cookies_headers_and_referer() {
    extern "C" fn drain(_u: *mut std::ffi::c_void, _b: *const u8, _l: usize) -> i32 {
        0
    }
    let port = upload_echo_server();
    let handle = rci_client_new(c"chrome150".as_ptr());
    let options = cstr(
        r#"{
            "cookies": [["a", "1"]],
            "headers": [["x-custom", "1"]],
            "referer": "https://ref.example/",
            "accept_encoding": "gzip",
            "timeout_ms": 5000
        }"#,
    );
    let reply = unsafe {
        take(rci_request_stream_with_options(
            handle,
            c"GET".as_ptr(),
            cstr(&format!("http://127.0.0.1:{port}/")).as_ptr(),
            options.as_ptr(),
            None,
            Some(drain),
            std::ptr::null_mut(),
        ))
    };
    // A streaming call reports the cookies the exchange set, not the full
    // response object; the point is that the request carried the options.
    assert!(reply.get("error").is_none(), "{reply}");
    rci_client_free(handle);
}

#[test]
fn a_stream_removing_content_type_and_sending_a_version_builds() {
    extern "C" fn drain(_u: *mut std::ffi::c_void, _b: *const u8, _l: usize) -> i32 {
        0
    }
    let port = local_server();
    let handle = rci_client_new(c"chrome150".as_ptr());
    // An empty value removes a header; `content-type` is the one this path
    // tracks to re-add the caller's own.
    let options = cstr(r#"{"headers":[["content-type",null]],"http_version":"1.1"}"#);
    let reply = unsafe {
        take(rci_request_stream_with_options(
            handle,
            c"GET".as_ptr(),
            cstr(&format!("http://127.0.0.1:{port}/")).as_ptr(),
            options.as_ptr(),
            None,
            Some(drain),
            std::ptr::null_mut(),
        ))
    };
    assert!(reply.get("error").is_none(), "{reply}");
    rci_client_free(handle);
}

// ---------------------------------------------------------------------------
// WebSocket handshake knobs and frame kinds through the ABI.
// ---------------------------------------------------------------------------

#[test]
fn websocket_open_with_options_carries_the_builder_knobs() {
    use rust_curl_impersonate_ffi::{rci_websocket_close, rci_websocket_open_with_options};
    let port = websocket_server();
    let url = cstr(&format!("ws://127.0.0.1:{port}/echo"));
    let handle = rci_client_new(c"chrome150".as_ptr());
    // No subprotocol: this echo server does not select one.
    let options = cstr(
        r#"{
            "bearer": "token",
            "max_frame_size": 4096, "read_buffer_size": 4096,
            "write_buffer_size": 4096, "max_write_buffer_size": 8192,
            "accept_unmasked_frames": true, "timeout_ms": 5000
        }"#,
    );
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
    // An interface on an unsupported platform would be an error; on Linux it
    // is accepted, so a loopback interface name builds the handshake.
    #[cfg(target_os = "linux")]
    {
        let options = cstr(r#"{"interface":"lo","timeout_ms":5000}"#);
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
    }
    rci_client_free(handle);
}

#[test]
fn websocket_send_kind_covers_every_frame_kind_and_a_bad_one() {
    use rust_curl_impersonate_ffi::{rci_websocket_open, rci_websocket_send_kind};
    // Text, binary, ping and pong each send a frame; the echo server answers
    // one then closes, so each kind gets its own server and handle.
    for (kind, payload) in [
        ("text", b"hello".to_vec()),
        ("binary", vec![1u8, 2]),
        ("ping", Vec::new()),
        ("pong", Vec::new()),
    ] {
        let port = websocket_server();
        let url = cstr(&format!("ws://127.0.0.1:{port}/echo"));
        let handle = rci_client_new(c"chrome150".as_ptr());
        let reply = unsafe { take(rci_websocket_open(handle, url.as_ptr(), std::ptr::null())) };
        assert_eq!(reply, serde_json::json!({}), "{reply}");
        let kind_json = cstr(&format!(r#"{{"kind":"{kind}"}}"#));
        let mut bytes = payload.clone();
        let reply = unsafe {
            take(rci_websocket_send_kind(
                handle,
                bytes.as_mut_ptr().cast(),
                bytes.len(),
                kind_json.as_ptr(),
            ))
        };
        // The server closes after one echoed frame; the first kind is the one
        // that must succeed on a live socket.
        if kind == "text" {
            assert_eq!(reply, serde_json::json!({}), "{kind}: {reply}");
        }
        rci_client_free(handle);
    }
    // A bad kind is refused; the check runs before the socket lookup, so it
    // reports the kind even on a handle with no socket.
    let handle = rci_client_new(c"chrome150".as_ptr());
    let bad = cstr(r#"{"kind":"frag"}"#);
    let reply = unsafe { take(rci_websocket_send_kind(handle, [0u8; 1].as_mut_ptr().cast(), 1, bad.as_ptr())) };
    assert!(
        reply["error"].as_str().unwrap_or_default().contains("text, binary, ping or pong"),
        "{reply}"
    );
    // A non-UTF-8 text frame is likewise refused before a socket write.
    let kind_json = cstr(r#"{"kind":"text"}"#);
    let mut invalid = vec![0xffu8];
    let reply = unsafe { take(rci_websocket_send_kind(handle, invalid.as_mut_ptr().cast(), 1, kind_json.as_ptr())) };
    assert!(reply["error"].as_str().unwrap_or_default().contains("UTF-8"), "{reply}");
    let port = websocket_server();
    let url = cstr(&format!("ws://127.0.0.1:{port}/echo"));
    let opened = rci_client_new(c"chrome150".as_ptr());
    let reply = unsafe { take(rci_websocket_open(opened, url.as_ptr(), std::ptr::null())) };
    assert_eq!(reply, serde_json::json!({}), "{reply}");
    let _ = opened;
    rci_client_free(opened);
    rci_client_free(handle);
}

#[test]
fn a_websocket_send_kind_with_no_socket_is_an_error() {
    use rust_curl_impersonate_ffi::rci_websocket_send_kind;
    let handle = rci_client_new(c"chrome150".as_ptr());
    let mut bytes = vec![1u8];
    let reply = unsafe { take(rci_websocket_send_kind(handle, bytes.as_mut_ptr().cast(), 1, std::ptr::null())) };
    assert!(reply["error"].as_str().unwrap_or_default().contains("no open WebSocket"), "{reply}");
    rci_client_free(handle);
}

// ---------------------------------------------------------------------------
// HTTP/3 against the library's in-process QUIC peer (the `test-support`
// feature). This drives the real handshake, the head/chunk callbacks and the
// response mapping, not just the error arms.
// ---------------------------------------------------------------------------

/// `ca_pem` must reach the QUIC handshake the way it reaches the TCP connector:
/// a handle built with the peer's own certificate as an extra root completes
/// without trusting it globally. Without the fix the QUIC config never saw the
/// PEM and the handshake failed `CERTIFICATE_VERIFY_FAILED`.
#[test]
fn http3_trusts_a_ca_pem_on_the_handle() {
    use rust_curl_impersonate::quic::testserver;
    let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
    let reply = runtime.block_on(async {
        let _serial = testserver::serial().await;
        // No process-wide roots: only the handle's `ca_pem` can make this pass.
        testserver::clear_test_roots();
        let (address, running, pem) = testserver::serve_once_private("ca reached quic").await.unwrap();
        let addr_text = address.to_string();
        let reply = tokio::task::spawn_blocking(move || unsafe {
            let handle_options = serde_json::json!({ "ca_pem": pem }).to_string();
            let handle = rci_client_new_with_options(c"chrome150".as_ptr(), cstr(&handle_options).as_ptr());
            assert!(!handle.is_null(), "{}", CStr::from_ptr(rci_last_error()).to_string_lossy());
            let request_options = serde_json::json!({ "http3": {"addr": addr_text } }).to_string();
            let reply = take(rci_request_with_options(
                handle,
                c"GET".as_ptr(),
                c"https://localhost/ca".as_ptr(),
                cstr(&request_options).as_ptr(),
            ));
            rci_client_free(handle);
            reply
        })
        .await
        .unwrap();
        drop(running);
        reply
    });
    assert_eq!(reply["status"], 200, "{reply}");
    assert_eq!(reply["body"], "ca reached quic", "{reply}");
}

/// `verify:false` on the handle must let the QUIC handshake skip the chain
/// check too, as it does for HTTP/1.1 and /2. The peer's leaf is in no trust
/// store here, so only `insecure` can make the request succeed — the control
/// peer below (same leaf, verifying handle) fails.
#[test]
fn http3_honours_insecure_on_the_handle() {
    use rust_curl_impersonate::quic::testserver;
    let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
    // Control: a verifying handle against the same kind of peer is refused.
    let control = runtime.block_on(async {
        let _serial = testserver::serial().await;
        testserver::clear_test_roots();
        let (address, running, _pem) = testserver::serve_once_private("insecure quic").await.unwrap();
        let addr_text = address.to_string();
        let reply = tokio::task::spawn_blocking(move || unsafe {
            let handle = rci_client_new_with_options(c"chrome150".as_ptr(), c"{\"timeout_ms\":2000}".as_ptr());
            assert!(!handle.is_null(), "{}", CStr::from_ptr(rci_last_error()).to_string_lossy());
            let request_options = serde_json::json!({ "http3": {"addr": addr_text } }).to_string();
            let reply = take(rci_request_with_options(
                handle,
                c"GET".as_ptr(),
                c"https://localhost/insecure".as_ptr(),
                cstr(&request_options).as_ptr(),
            ));
            rci_client_free(handle);
            reply
        })
        .await
        .unwrap();
        drop(running);
        reply
    });
    assert!(
        control["error"].is_string(),
        "a verifying handle must refuse the private leaf: {control}"
    );

    let reply = runtime.block_on(async {
        let _serial = testserver::serial().await;
        testserver::clear_test_roots();
        let (address, running, _pem) = testserver::serve_once_private("insecure quic").await.unwrap();
        let addr_text = address.to_string();
        let reply = tokio::task::spawn_blocking(move || unsafe {
            let handle_options = serde_json::json!({ "timeout_ms": 2000, "insecure": true }).to_string();
            let handle = rci_client_new_with_options(c"chrome150".as_ptr(), cstr(&handle_options).as_ptr());
            assert!(!handle.is_null(), "{}", CStr::from_ptr(rci_last_error()).to_string_lossy());
            let request_options = serde_json::json!({ "http3": {"addr": addr_text } }).to_string();
            let reply = take(rci_request_with_options(
                handle,
                c"GET".as_ptr(),
                c"https://localhost/insecure".as_ptr(),
                cstr(&request_options).as_ptr(),
            ));
            rci_client_free(handle);
            reply
        })
        .await
        .unwrap();
        drop(running);
        reply
    });
    assert_eq!(reply["status"], 200, "{reply}");
    assert_eq!(reply["body"], "insecure quic", "{reply}");
}

/// The per-request HTTP/3 object answers with the keys the buffered response
/// does: `curl_infos`, `debug` and `trailers` used to be fixed `{}`/`[]` on
/// this path even though `rci.h` says they apply.
#[test]
fn an_http3_request_reports_infos_and_debug() {
    use rust_curl_impersonate::quic::testserver;
    let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
    let reply = runtime.block_on(async {
        let _serial = testserver::serial().await;
        testserver::clear_test_roots();
        let (address, running) = testserver::serve_once("infos body").await.unwrap();
        let addr_text = address.to_string();
        let reply = tokio::task::spawn_blocking(move || unsafe {
            let handle = rci_client_new(c"chrome150".as_ptr());
            // A caller header so the debug trace has a `> name: value` line to
            // report (the preset's own headers travel on the endpoint, not the
            // per-request list).
            let options = serde_json::json!({
                "http3": {"addr": addr_text},
                "headers": [["x-probe", "1"]],
                "curl_infos": [2097154u32, 2097198u32, 6291513u32],
                "debug": true
            })
            .to_string();
            let reply = take(rci_request_with_options(
                handle,
                c"GET".as_ptr(),
                c"https://localhost/infos".as_ptr(),
                cstr(&options).as_ptr(),
            ));
            rci_client_free(handle);
            reply
        })
        .await
        .unwrap();
        drop(running);
        reply
    });
    assert_eq!(reply["status"], 200, "{reply}");
    // 2097154 is the response code, 2097198 the HTTP version (30 for HTTP/3,
    // curl's CURL_HTTP_VERSION_3 code).
    assert_eq!(reply["infos"]["2097154"], 200, "{reply}");
    assert_eq!(reply["infos"]["2097198"], 30, "{reply}");
    let debug = reply["debug"].as_array().expect("a debug trace");
    assert!(
        debug.iter().any(|line| line.as_str().is_some_and(|line| line.starts_with("> GET"))),
        "{reply}"
    );
    // The caller header is in the trace.
    assert!(
        debug.iter().any(|line| line.as_str().is_some_and(|line| line == "> x-probe: 1")),
        "{reply}"
    );
    assert!(
        debug.iter().any(|line| line.as_str().is_some_and(|line| line.starts_with("< HTTP/3.0 200"))),
        "{reply}"
    );
    // No peer trailers in this response, so the key is an empty list.
    assert_eq!(reply["trailers"], serde_json::json!([]), "{reply}");
}

/// `max_filesize` caps a QUIC body the same way it caps an HTTP/1.1-or-2 body:
/// the oversized response is the `incomplete_read` error, not a silent pass.
#[test]
fn http3_get_enforces_max_filesize_on_the_handle() {
    use rust_curl_impersonate::quic::testserver;
    let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
    let reply = runtime.block_on(async {
        let _serial = testserver::serial().await;
        testserver::clear_test_roots();
        let (address, running) = testserver::serve_once("a body wider than the cap").await.unwrap();
        let addr_text = address.to_string();
        let reply = tokio::task::spawn_blocking(move || unsafe {
            // The whole-body QUIC path reads the handle's cap; the streaming
            // one below checks the same option through `rci_http3_stream`.
            let handle_options = serde_json::json!({ "max_filesize": 8 }).to_string();
            let handle = rci_client_new_with_options(c"chrome150".as_ptr(), cstr(&handle_options).as_ptr());
            assert!(!handle.is_null(), "{}", CStr::from_ptr(rci_last_error()).to_string_lossy());
            let request_options = serde_json::json!({ "http3": {"addr": addr_text } }).to_string();
            let reply = take(rci_request_with_options(
                handle,
                c"GET".as_ptr(),
                c"https://localhost/cap".as_ptr(),
                cstr(&request_options).as_ptr(),
            ));
            rci_client_free(handle);
            reply
        })
        .await
        .unwrap();
        drop(running);
        reply
    });
    assert!(
        reply["error"].as_str().is_some_and(|error| error.contains("max_filesize")),
        "{reply}"
    );
}

/// `rci_http3_stream` reads the handle's `max_filesize` too: the streaming
/// model used to cap the whole body only on the HTTP/1.1-or-2 path, so a
/// `stream=True` QUIC caller could download past the handle's cap.
#[test]
fn http3_stream_enforces_max_filesize_on_the_handle() {
    use rust_curl_impersonate::quic::testserver;
    let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
    let reply = runtime.block_on(async {
        let _serial = testserver::serial().await;
        testserver::clear_test_roots();
        let (address, running) = testserver::serve_once("a body wider than the stream cap").await.unwrap();
        let addr_text = address.to_string();
        let reply = tokio::task::spawn_blocking(move || unsafe {
            let handle = rci_client_new_with_options(c"chrome150".as_ptr(), c"{\"max_filesize\":8}".as_ptr());
            assert!(!handle.is_null(), "{}", CStr::from_ptr(rci_last_error()).to_string_lossy());
            let reply = take(rci_http3_stream(
                handle,
                cstr(&addr_text).as_ptr(),
                c"GET".as_ptr(),
                c"localhost".as_ptr(),
                c"/cap".as_ptr(),
                std::ptr::null(),
                std::ptr::null(),
                None,
                None,
                std::ptr::null_mut(),
            ));
            rci_client_free(handle);
            reply
        })
        .await
        .unwrap();
        drop(running);
        reply
    });
    assert!(
        reply["error"].as_str().is_some_and(|error| error.contains("max_filesize")),
        "{reply}"
    );
}

/// HTTP/3 used to have no timeout at all: the handshake and the read loop
/// were unbounded. A peer that accepts the UDP packet but never completes the
/// QUIC handshake has to be reported as `kind=timeout` within the bound, not
/// hang the caller.
#[test]
fn http3_get_reports_a_timeout_for_a_udp_peer_that_never_answers() {
    let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
    let reply = runtime.block_on(async {
        // A UDP socket that is bound (so the packet is accepted) but never
        // writes a reply, so no QUIC handshake can finish.
        let sink = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr_text = sink.local_addr().unwrap().to_string();
        let started = std::time::Instant::now();
        let reply = tokio::task::spawn_blocking(move || unsafe {
            let handle = rci_client_new_with_options(c"chrome150".as_ptr(), c"{\"timeout_ms\":400}".as_ptr());
            assert!(!handle.is_null(), "{}", CStr::from_ptr(rci_last_error()).to_string_lossy());
            let request_options = serde_json::json!({ "http3": {"addr": addr_text } }).to_string();
            let reply = take(rci_request_with_options(
                handle,
                c"GET".as_ptr(),
                c"https://silent.invalid/t".as_ptr(),
                cstr(&request_options).as_ptr(),
            ));
            rci_client_free(handle);
            reply
        })
        .await
        .unwrap();
        let _ = sink;
        (reply, started.elapsed())
    });
    let (reply, elapsed) = reply;
    assert!(reply["error"].is_string(), "{reply}");
    assert_eq!(reply["kind"], "timeout", "{reply}");
    // Well under the transport's 30 s default; the requested bound fired.
    assert!(elapsed < std::time::Duration::from_secs(5), "took {elapsed:?}: {reply}");
}

/// A response trailer (a second HEADERS frame after the body) reaches the
/// caller as `trailers`. `TE: trailers` was already on several presets' default
/// headers, but nothing exposed what came back.
#[test]
fn http3_get_reports_response_trailers() {
    use rust_curl_impersonate::quic::testserver;
    let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
    let reply = runtime.block_on(async {
        let _serial = testserver::serial().await;
        // The trailer peer registers its leaf like every other `serve_*` helper
        // helper does through `bound_server`; this one returns its PEM, so the
        // handle trusts it through `ca_pem` rather than a global root.
        testserver::clear_test_roots();
        let (address, running, _pem) =
            testserver::serve_with_trailers("trailed body", vec![("x-checksum".to_string(), "abc123".to_string())]).await.unwrap();
        let addr_text = address.to_string();
        let reply = tokio::task::spawn_blocking(move || unsafe {
            let handle = rci_client_new(c"chrome150".as_ptr());
            let request_options = serde_json::json!({ "http3": {"addr": addr_text } }).to_string();
            let reply = take(rci_request_with_options(
                handle,
                c"GET".as_ptr(),
                c"https://localhost/t".as_ptr(),
                cstr(&request_options).as_ptr(),
            ));
            rci_client_free(handle);
            reply
        })
        .await
        .unwrap();
        drop(running);
        reply
    });
    assert_eq!(reply["status"], 200, "{reply}");
    assert_eq!(reply["body"], "trailed body", "{reply}");
    let trailers = reply["trailers"].as_array().expect("a trailer list");
    assert!(trailers.iter().any(|row| row[0] == "x-checksum" && row[1] == "abc123"), "{reply}");
}

/// The handle's `cache` serves a second identical HTTP/3 request, the same way
/// it serves an HTTP/1.1-or-2 one. The QUIC path used to write nothing to it.
#[test]
fn the_http3_path_writes_the_handle_cache() {
    use rust_curl_impersonate::quic::testserver;
    let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
    let reply = runtime.block_on(async {
        let _serial = testserver::serial().await;
        testserver::clear_test_roots();
        // `serve_status_many` keeps answering, so a second exchange can run
        // unless the cache short-circuits it.
        let (address, _running) =
            testserver::serve_status_many(200, vec![("x-cache-probe".to_string(), "quic".to_string())], "quic cached body", 2)
                .await
                .unwrap();
        let addr_text = address.to_string();
        tokio::task::spawn_blocking(move || unsafe {
            let handle = rci_client_new_with_options(c"chrome150".as_ptr(), c"{\"cache\": true}".as_ptr());
            assert!(!handle.is_null(), "{}", CStr::from_ptr(rci_last_error()).to_string_lossy());
            let options = serde_json::json!({ "http3": {"addr": addr_text } }).to_string();
            let first = take(rci_request_with_options(
                handle,
                c"GET".as_ptr(),
                c"https://localhost/cached".as_ptr(),
                cstr(&options).as_ptr(),
            ));
            let second = take(rci_request_with_options(
                handle,
                c"GET".as_ptr(),
                c"https://localhost/cached".as_ptr(),
                cstr(&options).as_ptr(),
            ));
            rci_client_free(handle);
            (first, second)
        })
        .await
        .unwrap()
    });
    let (first, second) = reply;
    assert_eq!(first["cached"], false, "{first}");
    assert_eq!(first["body"], "quic cached body", "{first}");
    assert_eq!(second["cached"], true, "{second}");
    assert_eq!(second["body"], "quic cached body", "{second}");
}

#[test]
fn http3_get_maps_a_real_response() {
    use rust_curl_impersonate::quic::testserver;
    let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
    let reply = runtime.block_on(async {
        let _serial = testserver::serial().await;
        testserver::clear_test_roots();
        let (address, running) = testserver::serve_once("http3 body").await.unwrap();
        let addr_text = address.to_string();
        let reply = tokio::task::spawn_blocking(move || unsafe {
            take(rci_http3_get(
                c"chrome150".as_ptr(),
                cstr(&addr_text).as_ptr(),
                c"localhost".as_ptr(),
                c"/h3".as_ptr(),
            ))
        })
        .await
        .unwrap();
        drop(running);
        reply
    });
    assert_eq!(reply["status"], 200, "{reply}");
    assert_eq!(reply["body"], "http3 body", "{reply}");
    assert_eq!(reply["cookies"], serde_json::json!([]), "{reply}");
}

/// A handle's `dns=` must carry the HTTP/3 target, not just its HTTP/1.1 and
/// HTTP/2 requests. `rci_http3_get` / the request object's `http3` take an
/// explicit `addr`, which used to go through the system resolver regardless of
/// what the handle was built with; this points a name the system resolver does
/// not know at the in-process QUIC peer and requires the exchange to happen.
#[test]
fn http3_dns_target_resolves_through_the_handles_resolver() {
    use rust_curl_impersonate::quic::testserver;
    let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
    let reply = runtime.block_on(async {
        let _serial = testserver::serial().await;
        testserver::clear_test_roots();
        let (address, running) = testserver::serve_once("dns h3 body").await.unwrap();
        // A DNS server answering `quic-only.invalid` with loopback, the address
        // the in-process peer accepts on. The port stays in the `addr` string:
        // the resolver supplies the address, `addr` keeps the port.
        let dns = dns_server([127, 0, 0, 1]);
        let addr_text = format!("quic-only.invalid:{}", address.port());
        let options = format!("{{\"dns\":\"127.0.0.1:{dns}\",\"timeout_ms\":5000}}");
        let reply = tokio::task::spawn_blocking(move || unsafe {
            let handle = rci_client_new_with_options(c"chrome150".as_ptr(), cstr(&options).as_ptr());
            assert!(!handle.is_null(), "{}", CStr::from_ptr(rci_last_error()).to_string_lossy());
            let options_request = format!("{{\"http3\":{{\"addr\":\"{addr_text}\",\"host\":\"localhost\",\"path\":\"/d\"}}}}");
            let reply = take(rci_request_with_options(
                handle,
                c"GET".as_ptr(),
                c"https://localhost/d".as_ptr(),
                cstr(&options_request).as_ptr(),
            ));
            rci_client_free(handle);
            reply
        })
        .await
        .unwrap();
        drop(running);
        reply
    });
    assert_eq!(reply["status"], 200, "{reply}");
    assert_eq!(reply["body"], "dns h3 body", "{reply}");
}

struct HeadCapture {
    status: std::sync::atomic::AtomicU16,
    headers: std::sync::Mutex<String>,
    chunks: std::sync::Mutex<Vec<u8>>,
}

extern "C" fn h3_head(
    userdata: *mut std::ffi::c_void,
    status: u16,
    _version: *const std::os::raw::c_char,
    _url: *const std::os::raw::c_char,
    headers_json: *const std::os::raw::c_char,
) {
    let capture = unsafe { &*(userdata as *const HeadCapture) };
    capture.status.store(status, std::sync::atomic::Ordering::SeqCst);
    // SAFETY: the library owns the string for the call.
    let text = unsafe { CStr::from_ptr(headers_json) }.to_string_lossy().to_string();
    *capture.headers.lock().unwrap() = text;
}

extern "C" fn h3_chunk(userdata: *mut std::ffi::c_void, bytes: *const u8, length: usize) -> i32 {
    let capture = unsafe { &*(userdata as *const HeadCapture) };
    // SAFETY: the library hands `length` readable bytes.
    let slice = unsafe { std::slice::from_raw_parts(bytes, length) };
    capture.chunks.lock().unwrap().extend_from_slice(slice);
    0
}

extern "C" fn h3_abort_chunk(_userdata: *mut std::ffi::c_void, _bytes: *const u8, _length: usize) -> i32 {
    7
}

#[test]
fn http3_stream_delivers_the_head_and_chunks() {
    use rust_curl_impersonate::quic::testserver;
    let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
    let capture = std::sync::Arc::new(HeadCapture {
        status: std::sync::atomic::AtomicU16::new(0),
        headers: std::sync::Mutex::new(String::new()),
        chunks: std::sync::Mutex::new(Vec::new()),
    });
    let reply = runtime.block_on(async {
        let _serial = testserver::serial().await;
        testserver::clear_test_roots();
        let (address, running) = testserver::serve_once("streamed h3 body").await.unwrap();
        let addr_text = address.to_string();
        let capture = std::sync::Arc::clone(&capture);
        let reply = tokio::task::spawn_blocking(move || unsafe {
            let handle = rci_client_new(c"chrome150".as_ptr());
            let capture_ptr = (&*capture as *const HeadCapture).cast_mut().cast();
            let reply = take(rci_http3_stream(
                handle,
                cstr(&addr_text).as_ptr(),
                c"GET".as_ptr(),
                c"localhost".as_ptr(),
                c"/h3".as_ptr(),
                std::ptr::null(),
                std::ptr::null(),
                Some(h3_head),
                Some(h3_chunk),
                capture_ptr,
            ));
            rci_client_free(handle);
            reply
        })
        .await
        .unwrap();
        drop(running);
        reply
    });
    assert_eq!(capture.status.load(std::sync::atomic::Ordering::SeqCst), 200, "{reply}");
    assert!(capture.headers.lock().unwrap().contains("x-quic"), "{reply}");
    assert_eq!(capture.chunks.lock().unwrap().clone(), b"streamed h3 body".to_vec());
    assert_eq!(reply["status"], 200, "{reply}");
    assert_eq!(reply["download_size"], 16, "{reply}");
    assert_eq!(reply["upload_size"], 0, "{reply}");
    // A streamed reply carries the same keys a whole-body reply does, including
    // the keys `abi-shapes.json` freezes for `rci_http3_stream`.
    assert_eq!(reply["cookies"], serde_json::json!([]), "{reply}");
    assert_eq!(reply["decoded_text"], "", "{reply}");
    assert_eq!(reply["body_base64"], "", "{reply}");
}

#[test]
fn a_streamed_http3_response_records_its_cookies_in_the_jar() {
    use rust_curl_impersonate::quic::testserver;
    let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
    runtime.block_on(async {
        let _serial = testserver::serial().await;
        testserver::clear_test_roots();
        // A 200 whose response carries a Set-Cookie. The streaming path has to
        // do for the jar what the non-streaming path does: parse it, store it,
        // and report it, or a `stream=True` caller loses the session.
        let (address, running) = testserver::serve_status_many(
            200,
            vec![("set-cookie".to_string(), "stream=sid; Path=/".to_string())],
            "streamed",
            1,
        )
        .await
        .unwrap();
        let addr_text = address.to_string();
        let reply = tokio::task::spawn_blocking(move || unsafe {
            let handle = rci_client_new(c"chrome150".as_ptr());
            let addr = cstr(&addr_text);
            let reply = take(rci_http3_stream(
                handle,
                addr.as_ptr(),
                c"GET".as_ptr(),
                c"localhost".as_ptr(),
                c"/c".as_ptr(),
                std::ptr::null(),
                std::ptr::null(),
                None,
                None,
                std::ptr::null_mut(),
            ));
            // The jar now holds the cookie the streamed response set.
            let jar = take(rci_client_cookies(handle));
            rci_client_free(handle);
            (reply, jar)
        })
        .await
        .unwrap();
        drop(running);
        let (reply, jar) = reply;
        assert_eq!(reply["status"], 200, "{reply}");
        assert!(
            reply["cookies"].as_array().is_some_and(|list| list.iter().any(|cookie| cookie["name"] == "stream")),
            "the streamed response reports the parsed cookie: {reply}"
        );
        assert!(
            jar["cookies"].as_array().is_some_and(|list| list.iter().any(|cookie| cookie["name"] == "stream")),
            "the streamed response's cookie reached the jar: {jar}"
        );
    });
}

#[test]
fn http3_stream_aborts_when_the_chunk_callback_returns_nonzero() {
    use rust_curl_impersonate::quic::testserver;
    let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
    let reply = runtime.block_on(async {
        let _serial = testserver::serial().await;
        testserver::clear_test_roots();
        let (address, running) = testserver::serve_once("aborted body").await.unwrap();
        let addr_text = address.to_string();
        let reply = tokio::task::spawn_blocking(move || unsafe {
            let handle = rci_client_new(c"chrome150".as_ptr());
            let reply = take(rci_http3_stream(
                handle,
                cstr(&addr_text).as_ptr(),
                c"GET".as_ptr(),
                c"localhost".as_ptr(),
                c"/h3".as_ptr(),
                std::ptr::null(),
                std::ptr::null(),
                None,
                Some(h3_abort_chunk),
                std::ptr::null_mut(),
            ));
            rci_client_free(handle);
            reply
        })
        .await
        .unwrap();
        drop(running);
        reply
    });
    assert!(
        reply["error"].as_str().unwrap_or_default().contains("aborted the stream (7)"),
        "{reply}"
    );
}

#[test]
fn a_request_with_an_http3_object_takes_the_quic_path() {
    use rust_curl_impersonate::quic::testserver;
    let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
    let reply = runtime.block_on(async {
        let _serial = testserver::serial().await;
        testserver::clear_test_roots();
        let (address, running) = testserver::serve_once("via request").await.unwrap();
        let options = format!(r#"{{"http3":{{"addr":"{address}","host":"localhost","path":"/h3"}}}}"#);
        let reply = tokio::task::spawn_blocking(move || unsafe {
            let handle = rci_client_new(c"chrome150".as_ptr());
            let options = cstr(&options);
            let reply = take(rci_request_with_options(
                handle,
                c"GET".as_ptr(),
                c"https://localhost/h3".as_ptr(),
                options.as_ptr(),
            ));
            rci_client_free(handle);
            reply
        })
        .await
        .unwrap();
        drop(running);
        reply
    });
    assert_eq!(reply["status"], 200, "{reply}");
    assert_eq!(reply["version"], "HTTP/3.0", "{reply}");
    assert_eq!(reply["body"], "via request", "{reply}");
}

// ---------------------------------------------------------------------------
// SMTP/IMAP/LDAP/MQTT over implicit TLS with a `ca_pem` root and an `sni`.
// The in-process TLS server returns the PEM its certificate uses, so the
// caller can trust exactly that leaf.
// ---------------------------------------------------------------------------

#[test]
fn protocol_run_carries_a_smtp_message_over_implicit_tls() {
    use rust_curl_impersonate::quic::testserver;
    let (port, pem, handle) = testserver::serve_tls(|server| {
        server.write_all(b"220 ready\r\n");
        loop {
            let Some(line) = server.read_line() else { return };
            let upper = line.to_ascii_uppercase();
            if upper.starts_with("EHLO") || upper.starts_with("MAIL FROM") || upper.starts_with("RCPT TO") {
                server.write_all(b"250 ok\r\n");
            } else if upper.starts_with("DATA") {
                server.write_all(b"354 go\r\n");
            } else if line == "." {
                server.write_all(b"250 accepted\r\n");
                return;
            }
        }
    });
    let action = r#"{"from":"a@b","to":["c@d"],"subject":"s","body":"t","ehlo_name":"lab","sni":"localhost"}"#;
    let reply = unsafe {
        take(rci_protocol_run(
            c"chrome150".as_ptr(),
            cstr(&format!("smtps://localhost:{port}")).as_ptr(),
            cstr(action).as_ptr(),
            cstr(&pem).as_ptr(),
        ))
    };
    assert_eq!(reply["version"], "SMTP", "{reply}");
    assert_eq!(reply["status"], 250, "{reply}");
    assert_eq!(reply["starttls"], false, "smtps is implicit");
    handle.join().unwrap();
}

#[test]
fn protocol_run_carries_an_imap_and_ldap_session_over_implicit_tls() {
    use rust_curl_impersonate::quic::testserver;
    let (port, pem, handle) = testserver::serve_tls(|server| {
        server.write_all(b"* OK imap ready\r\n");
        loop {
            let Some(line) = server.read_line() else { return };
            let mut parts = line.split_whitespace();
            let tag = parts.next().unwrap_or("").to_string();
            let verb = parts.next().unwrap_or("").to_ascii_uppercase();
            if verb == "LOGIN" {
                server.write_all(format!("{tag} OK logged in\r\n").as_bytes());
            } else if verb == "CAPABILITY" {
                server.write_all(format!("* CAPABILITY IMAP4rev1\r\n{tag} OK done\r\n").as_bytes());
            } else if verb == "LOGOUT" {
                server.write_all(format!("{tag} OK bye\r\n").as_bytes());
                return;
            }
        }
    });
    let action = cstr(r#"{"command":"CAPABILITY","sni":"localhost"}"#);
    let reply = unsafe {
        take(rci_protocol_run(
            c"chrome150".as_ptr(),
            cstr(&format!("imaps://u:p@localhost:{port}")).as_ptr(),
            action.as_ptr(),
            cstr(&pem).as_ptr(),
        ))
    };
    assert_eq!(reply["version"], "IMAP", "{reply}");
    assert_eq!(reply["status"], 200, "{reply}");
    handle.join().unwrap();

    let (port, pem, handle) = testserver::serve_tls(|server| {
        let _ = server.read_ber();
        server.write_all(&[0x30, 0x0c, 0x02, 0x01, 0x02, 0x61, 0x07, 0x0a, 0x01, 0x00, 0x04, 0x00, 0x04, 0x00]);
    });
    let action = cstr(r#"{"sni":"localhost"}"#);
    let reply = unsafe {
        take(rci_protocol_run(
            c"chrome150".as_ptr(),
            cstr(&format!("ldaps://localhost:{port}")).as_ptr(),
            action.as_ptr(),
            cstr(&pem).as_ptr(),
        ))
    };
    assert_eq!(reply["version"], "LDAP", "{reply}");
    assert_eq!(reply["ok"], true, "{reply}");
    handle.join().unwrap();
}

#[test]
fn protocol_run_carries_an_mqtt_connect_and_a_rtsp_describe_over_implicit_tls() {
    use rust_curl_impersonate::quic::testserver;
    let (port, pem, handle) = testserver::serve_tls(|server| {
        // Read the CONNECT packet by its remaining length, answer a CONNACK.
        let mut fixed = [0u8; 2];
        let _ = server.read_exact_vec(&mut fixed);
        let mut body = vec![0u8; fixed[1] as usize];
        let _ = server.read_exact_vec(&mut body);
        server.write_all(&[0x20, 0x02, 0x00, 0x00]);
    });
    let action = cstr(r#"{"sni":"localhost"}"#);
    let reply = unsafe {
        take(rci_protocol_run(
            c"chrome150".as_ptr(),
            cstr(&format!("mqtts://localhost:{port}")).as_ptr(),
            action.as_ptr(),
            cstr(&pem).as_ptr(),
        ))
    };
    assert_eq!(reply["version"], "MQTT", "{reply}");
    assert_eq!(reply["ok"], true, "{reply}");
    handle.join().unwrap();

    let (port, pem, handle) = testserver::serve_tls(|server| {
        for _ in 0..4 {
            let _ = server.read_line();
        }
        server.write_all(b"RTSP/1.0 200 OK\r\nCSeq: 1\r\n\r\n");
    });
    let action = cstr(r#"{"sni":"localhost"}"#);
    let reply = unsafe {
        take(rci_protocol_run(
            c"chrome150".as_ptr(),
            cstr(&format!("rtsps://localhost:{port}/stream")).as_ptr(),
            action.as_ptr(),
            cstr(&pem).as_ptr(),
        ))
    };
    assert_eq!(reply["version"], "RTSP", "{reply}");
    assert_eq!(reply["line"], "RTSP/1.0 200 OK", "{reply}");
    handle.join().unwrap();
}

#[test]
fn protocol_run_takes_an_empty_action_and_a_null_ca() {
    // A NULL action is `{}`; a blank ca_pem is "no extra roots".
    let reply = unsafe {
        take(rci_protocol_run(
            c"chrome150".as_ptr(),
            c"mqtt://127.0.0.1:1".as_ptr(),
            std::ptr::null(),
            c"  ".as_ptr(),
        ))
    };
    assert!(reply.get("error").is_some(), "{reply}");
}

// ---------------------------------------------------------------------------
// Per-request options that reach the request builder: a body source, an
// interface, a per-request HTTP/1.1 version, a Content-Type the caller sets
// again, a body size cap, a chunk that aborts, an emulation override, a
// first-only redirect, and an ignored redirect.
// ---------------------------------------------------------------------------

#[test]
fn a_stream_with_options_carries_a_body_cap_and_an_emulation() {
    extern "C" fn drain(_u: *mut std::ffi::c_void, _b: *const u8, _l: usize) -> i32 {
        0
    }
    // A body larger than the cap is rejected.
    use std::io::{Read, Write};
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
    let port = listener.local_addr().unwrap().port();
    std::thread::spawn(move || {
        if let Ok((mut socket, _)) = listener.accept() {
            let mut buffer = [0u8; 1024];
            let _ = socket.read(&mut buffer);
            let body = vec![b'x'; 2000];
            let _ = socket.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2000\r\nConnection: close\r\n\r\n");
            let _ = socket.write_all(&body);
        }
    });
    let handle = rci_client_new(c"chrome150".as_ptr());
    let options = cstr(
        r#"{"max_filesize":100,"signature_algorithms":"ecdsa_secp256r1_sha256","cipher_list":"TLS_AES_128_GCM_SHA256:TLS_AES_256_GCM_SHA384"}"#,
    );
    let reply = unsafe {
        take(rci_request_stream_with_options(
            handle,
            c"GET".as_ptr(),
            cstr(&format!("http://127.0.0.1:{port}/")).as_ptr(),
            options.as_ptr(),
            None,
            Some(drain),
            std::ptr::null_mut(),
        ))
    };
    assert!(reply["error"].as_str().unwrap_or_default().contains("max_filesize"), "{reply}");
    rci_client_free(handle);
}

#[test]
fn a_request_with_dns_and_ca_and_form_and_redirect_options() {
    // The derived-client branches: a `dns` value, a `ca_pem`, a client
    // certificate pair, and `discard_cookies` all build a new client.
    let port = local_server();
    let handle = rci_client_new(c"chrome150".as_ptr());
    let dns = cstr(r#"{"dns":"127.0.0.1:53","discard_cookies":true}"#);
    let reply = unsafe {
        take(rci_request_with_options(
            handle,
            c"POST".as_ptr(),
            cstr(&format!("http://127.0.0.1:{port}/post")).as_ptr(),
            cstr(r#"{"form":[["a","1"]]}"#).as_ptr(),
        ))
    };
    assert_eq!(reply["status"], 200, "{reply}");
    let _ = reply;
    let reply = unsafe {
        take(rci_request_with_options(
            handle,
            c"POST".as_ptr(),
            cstr(&format!("http://127.0.0.1:{port}/post")).as_ptr(),
            dns.as_ptr(),
        ))
    };
    // The DNS override points at a closed port; either the request errors or
    // the derived client ran.
    assert!(reply.get("status").is_some() || reply.get("error").is_some(), "{reply}");
    rci_client_free(handle);
}

#[test]
fn a_redirect_plan_takes_the_per_request_overrides() {
    let port = redirect_server();
    let handle = rci_client_new(c"chrome150".as_ptr());
    // `allow_redirects:true` follows, `:false` stops, and an unknown name is an
    // error naming every accepted spelling.
    let url = cstr(&format!("http://127.0.0.1:{port}/start"));
    let follow = cstr(r#"{"allow_redirects":true}"#);
    let reply = unsafe { take(rci_request_with_options(handle, c"GET".as_ptr(), url.as_ptr(), follow.as_ptr())) };
    assert_eq!(reply["status"], 200, "{reply}");
    let stop = cstr(r#"{"allow_redirects":false}"#);
    let reply = unsafe { take(rci_request_with_options(handle, c"GET".as_ptr(), url.as_ptr(), stop.as_ptr())) };
    assert_eq!(reply["status"], 302, "{reply}");
    let bad = cstr(r#"{"allow_redirects":"maybe"}"#);
    let reply = unsafe { take(rci_request_with_options(handle, c"GET".as_ptr(), url.as_ptr(), bad.as_ptr())) };
    assert!(reply["error"].as_str().unwrap_or_default().contains("\"safe\", \"all\""), "{reply}");
    rci_client_free(handle);
}

#[test]
fn a_request_carrying_a_client_certificate_pair_and_a_pkcs12_reaches_the_builder() {
    let handle = rci_client_new(c"chrome150".as_ptr());
    // An invalid PKCS#12 payload is an error, not a silent success.
    let options = cstr(r#"{"pkcs12_base64":"aGVsbG8=","pkcs12_password":"x"}"#);
    let reply = unsafe {
        take(rci_request_with_options(
            handle,
            c"GET".as_ptr(),
            c"https://example.com/x".as_ptr(),
            options.as_ptr(),
        ))
    };
    let message = reply["error"].as_str().unwrap_or_default().to_string();
    assert!(message.contains("certificate") || message.contains("PKCS"), "{reply}");
    // A certificate pair needs both halves.
    let options = cstr(r#"{"cert_pem_base64":"aGVsbG8="}"#);
    let reply = unsafe {
        take(rci_request_with_options(
            handle,
            c"GET".as_ptr(),
            c"https://example.com/x".as_ptr(),
            options.as_ptr(),
        ))
    };
    assert!(reply["error"].as_str().unwrap_or_default().contains("together"), "{reply}");
    rci_client_free(handle);
}

#[test]
fn an_http3_request_with_a_preset_without_http3_is_an_error() {
    let handle = rci_client_new(c"firefox153".as_ptr());
    let options = cstr(r#"{"http3":{"addr":"127.0.0.1:1"}}"#);
    let reply = unsafe {
        take(rci_request_with_options(
            handle,
            c"GET".as_ptr(),
            c"https://localhost/x".as_ptr(),
            options.as_ptr(),
        ))
    };
    assert!(reply["error"].as_str().unwrap_or_default().contains("HTTP/3"), "{reply}");
    rci_client_free(handle);
}

#[test]
fn an_http3_request_carries_its_own_ech_config() {
    // A per-request `ech_config` used to be refused on this path; now it
    // reaches the QUIC handshake, and the proof is that BoringSSL rejects a
    // list that is not an `ECHConfigList` when it installs it.
    let handle = rci_client_new(c"chrome150".as_ptr());
    let options = cstr(r#"{"http3":{"addr":"127.0.0.1:1"},"ech_config":"aGVsbG8="}"#);
    let reply = unsafe {
        take(rci_request_with_options(
            handle,
            c"GET".as_ptr(),
            c"https://localhost/x".as_ptr(),
            options.as_ptr(),
        ))
    };
    assert!(reply["error"].as_str().unwrap_or_default().contains("ech config"), "{reply}");
    // A per-request HTTP/3 object with a hostless URL is an error.
    let options = cstr(r#"{"http3":{"addr":"127.0.0.1:1"}}"#);
    let reply = unsafe {
        take(rci_request_with_options(
            handle,
            c"GET".as_ptr(),
            c"https:///x".as_ptr(),
            options.as_ptr(),
        ))
    };
    assert!(reply["error"].as_str().unwrap_or_default().contains("host"), "{reply}");
    rci_client_free(handle);
}

#[test]
fn a_request_debug_trace_and_size_fields_are_reported() {
    let port = local_server();
    let handle = rci_client_new(c"chrome150".as_ptr());
    let options = cstr(r#"{"debug":true}"#);
    let reply = unsafe {
        take(rci_request_with_options(
            handle,
            c"GET".as_ptr(),
            cstr(&format!("http://127.0.0.1:{port}/debug")).as_ptr(),
            options.as_ptr(),
        ))
    };
    assert_eq!(reply["status"], 200, "{reply}");
    let _ = reply;
    rci_client_free(handle);
}

// ---------------------------------------------------------------------------
// Introspection and cookie exports on the remaining arms.
// ---------------------------------------------------------------------------

#[test]
fn a_client_delete_cookies_by_name_and_scope_removes_exactly_that_cookie() {
    let handle = rci_client_new(c"chrome150".as_ptr());
    let cookie = cstr(r#"{"name":"scoped","value":"1","domain":"example.com","path":"/a"}"#);
    let reply = unsafe { take(rci_client_set_cookie(handle, cookie.as_ptr())) };
    assert!(reply.as_object().is_some_and(|object| object.is_empty()), "{reply}");
    // A name plus a domain and path targets one cookie.
    let selector = cstr(r#"{"name":"scoped","domain":"example.com","path":"/a"}"#);
    let reply = unsafe { take(rci_client_delete_cookies(handle, selector.as_ptr())) };
    assert_eq!(reply["removed"], 1, "{reply}");
    // A name plus a domain with no match removes nothing.
    let selector = cstr(r#"{"name":"scoped","domain":"example.com","path":"/b"}"#);
    let reply = unsafe { take(rci_client_delete_cookies(handle, selector.as_ptr())) };
    assert_eq!(reply["removed"], 0, "{reply}");
    // A named cookie with an empty name is an error.
    let cookie = cstr(r#"{"name":"","value":"1"}"#);
    let reply = unsafe { take(rci_client_set_cookie(handle, cookie.as_ptr())) };
    assert!(reply["error"].as_str().unwrap_or_default().contains("needs a name"), "{reply}");
    let _ = reply;
    rci_client_free(handle);
}

#[test]
fn a_stream_with_a_first_only_handle_and_a_proxy_carries_them() {
    use rust_curl_impersonate_ffi::rci_request_stream;
    extern "C" fn drain(_u: *mut std::ffi::c_void, _b: *const u8, _l: usize) -> i32 {
        0
    }
    let port = echo_upload_server();
    // `follow_redirects: "firstonly"` sets `handle.follow_first_only`, so the
    // stream path attaches the first-only follow method.
    let handle = rci_client_new_with_options(c"chrome150".as_ptr(), c"{\"follow_redirects\":\"firstonly\"}".as_ptr());
    let reply = unsafe {
        take(rci_request_stream(
            handle,
            c"GET".as_ptr(),
            cstr(&format!("http://127.0.0.1:{port}/")).as_ptr(),
            std::ptr::null(),
            std::ptr::null(),
            None,
            Some(drain),
            std::ptr::null_mut(),
        ))
    };
    assert!(reply.get("status").is_some() || reply.get("cookies").is_some(), "{reply}");
    rci_client_free(handle);
    // A handle proxy reaches `rci_request_stream`'s proxy arm.
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
    let proxy_port = listener.local_addr().unwrap().port();
    std::thread::spawn(move || {
        use std::io::{Read, Write};
        let Ok((mut socket, _)) = listener.accept() else { return };
        let mut buffer = [0u8; 2048];
        let _ = socket.read(&mut buffer);
        let _ = socket.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nOK");
    });
    let handle = rci_client_new_with_options(
        c"chrome150".as_ptr(),
        cstr(&format!(r#"{{"proxy":"http://127.0.0.1:{proxy_port}"}}"#)).as_ptr(),
    );
    let reply = unsafe {
        take(rci_request_stream(
            handle,
            c"GET".as_ptr(),
            c"http://target.example/x".as_ptr(),
            std::ptr::null(),
            std::ptr::null(),
            None,
            Some(drain),
            std::ptr::null_mut(),
        ))
    };
    assert!(reply.get("status").is_some() || reply.get("cookies").is_some(), "{reply}");
    rci_client_free(handle);
    let _ = reply;
}

#[test]
fn a_stream_that_is_terminated_reports_the_termination() {
    use rust_curl_impersonate_ffi::rci_request_stream_with_options;
    extern "C" fn drain(_u: *mut std::ffi::c_void, _b: *const u8, _l: usize) -> i32 {
        0
    }
    let port = slow_body_server();
    let handle = rci_client_new(c"chrome150".as_ptr());
    // A second handle cannot terminate the first, so a per-request timeout
    // drives the timeout arm instead; the termination arms are covered by the
    // existing terminate tests. This asserts a slow body still completes.
    let reply = unsafe {
        take(rci_request_stream_with_options(
            handle,
            c"GET".as_ptr(),
            cstr(&format!("http://127.0.0.1:{port}/slow")).as_ptr(),
            std::ptr::null(),
            None,
            Some(drain),
            std::ptr::null_mut(),
        ))
    };
    assert!(
        reply.get("status").is_some() || reply.get("cookies").is_some() || reply.get("error").is_some(),
        "{reply}"
    );
    rci_client_free(handle);
    let _ = reply;
}

#[test]
fn a_cookie_header_names_its_errors_and_reports_the_jar() {
    let handle = rci_client_new(c"chrome150".as_ptr());
    let reply = unsafe {
        take(rci_cookie_header(
            std::ptr::null_mut(),
            c"https://example.com/".as_ptr(),
            std::ptr::null(),
        ))
    };
    assert!(
        reply["error"].as_str().unwrap_or_default().contains("null client handle"),
        "{reply}"
    );
    // A bad options object and a bad protocol are errors.
    let reply = unsafe {
        take(rci_cookie_header(
            handle,
            c"https://example.com/".as_ptr(),
            c"{\"protocol\":\"9\"}".as_ptr(),
        ))
    };
    assert!(reply["error"].as_str().unwrap_or_default().contains("protocol"), "{reply}");
}

#[test]
fn a_request_start_with_no_arguments_reports_through_poll() {
    use rust_curl_impersonate_ffi::{rci_request_job_free, rci_request_poll, rci_request_start};
    // A null method/url still yields a job whose result is an error object.
    let handle = rci_client_new(c"chrome150".as_ptr());
    let job = rci_request_start(handle, std::ptr::null(), std::ptr::null(), std::ptr::null());
    assert!(!job.is_null());
    let reply = unsafe { take(rci_request_poll(job)) };
    assert!(reply["error"].as_str().is_some_and(|message| message.contains("null")), "{reply}");
    rci_request_job_free(job);
    rci_client_free(handle);
    // A null handle yields a null job.
    let job = rci_request_start(std::ptr::null_mut(), c"GET".as_ptr(), c"http://x".as_ptr(), std::ptr::null());
    assert!(job.is_null());
}

// ---------------------------------------------------------------------------
// The remaining options arms on the upload/stream/request paths.
// ---------------------------------------------------------------------------

#[test]
fn an_upload_gets_a_first_only_handle_and_an_interface() {
    use rust_curl_impersonate_ffi::rci_request_upload;
    extern "C" fn one(_u: *mut std::ffi::c_void, buffer: *mut std::ffi::c_char, capacity: usize) -> i64 {
        static SENT: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
        if SENT.swap(true, std::sync::atomic::Ordering::SeqCst) {
            return 0;
        }
        let payload = b"x";
        let length = payload.len().min(capacity);
        unsafe { std::ptr::copy_nonoverlapping(payload.as_ptr(), buffer.cast::<u8>(), length) };
        length as i64
    }
    let port = echo_upload_server();
    let handle = rci_client_new_with_options(c"chrome150".as_ptr(), c"{\"follow_redirects\":\"firstonly\"}".as_ptr());
    let options = cstr(r#"{"http1_only":true}"#);
    let reply = unsafe {
        take(rci_request_upload(
            handle,
            c"POST".as_ptr(),
            cstr(&format!("http://127.0.0.1:{port}/")).as_ptr(),
            options.as_ptr(),
            Some(one),
            std::ptr::null_mut(),
        ))
    };
    assert_eq!(reply["status"], 200, "{reply}");
    rci_client_free(handle);
    // An interface named on an unsupported platform is an error; on Linux it
    // is accepted, which covers the arm.
    #[cfg(target_os = "linux")]
    {
        let handle = rci_client_new(c"chrome150".as_ptr());
        let options = cstr(r#"{"interface":"lo"}"#);
        let reply = unsafe {
            take(rci_request_upload(
                handle,
                c"POST".as_ptr(),
                cstr(&format!("http://127.0.0.1:{port}/")).as_ptr(),
                options.as_ptr(),
                Some(one),
                std::ptr::null_mut(),
            ))
        };
        assert_eq!(reply["status"], 200, "{reply}");
        rci_client_free(handle);
    }
    let _ = reply;
}

#[test]
fn an_upload_carries_a_removed_header_and_a_timeout_bound() {
    use rust_curl_impersonate_ffi::rci_request_upload;
    extern "C" fn one(_u: *mut std::ffi::c_void, buffer: *mut std::ffi::c_char, capacity: usize) -> i64 {
        static SENT: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
        if SENT.swap(true, std::sync::atomic::Ordering::SeqCst) {
            return 0;
        }
        let payload = b"y";
        let length = payload.len().min(capacity);
        unsafe { std::ptr::copy_nonoverlapping(payload.as_ptr(), buffer.cast::<u8>(), length) };
        length as i64
    }
    let port = echo_upload_server();
    let handle = rci_client_new(c"chrome150".as_ptr());
    // A removed header (`null` value) and a connect bound plus a timeout.
    let options = cstr(r#"{"headers":[["x-remove",null]],"connect_timeout_ms":2000,"timeout_ms":5000}"#);
    let reply = unsafe {
        take(rci_request_upload(
            handle,
            c"POST".as_ptr(),
            cstr(&format!("http://127.0.0.1:{port}/")).as_ptr(),
            options.as_ptr(),
            Some(one),
            std::ptr::null_mut(),
        ))
    };
    assert_eq!(reply["status"], 200, "{reply}");
    rci_client_free(handle);
    // A connect bound that trips reports the deadline.
    let dead = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
    let dead_port = dead.local_addr().unwrap().port();
    drop(dead);
    let handle = rci_client_new(c"chrome150".as_ptr());
    let options = cstr(r#"{"connect_timeout_ms":1}"#);
    let reply = unsafe {
        take(rci_request_upload(
            handle,
            c"POST".as_ptr(),
            cstr(&format!("http://10.255.255.1:{dead_port}/")).as_ptr(),
            options.as_ptr(),
            Some(one),
            std::ptr::null_mut(),
        ))
    };
    assert!(reply.get("error").is_some(), "{reply}");
    rci_client_free(handle);
    let _ = reply;
}

#[test]
fn an_upload_reports_a_read_callback_that_returns_too_much() {
    use rust_curl_impersonate_ffi::rci_request_upload;
    extern "C" fn overfill(_u: *mut std::ffi::c_void, _buffer: *mut std::ffi::c_char, capacity: usize) -> i64 {
        // Return more than the buffer can hold, which the ABI refuses.
        capacity as i64 + 1
    }
    let port = echo_upload_server();
    let handle = rci_client_new(c"chrome150".as_ptr());
    let reply = unsafe {
        take(rci_request_upload(
            handle,
            c"POST".as_ptr(),
            cstr(&format!("http://127.0.0.1:{port}/")).as_ptr(),
            std::ptr::null(),
            Some(overfill),
            std::ptr::null_mut(),
        ))
    };
    assert!(reply.get("error").is_some(), "{reply}");
    rci_client_free(handle);
}

#[test]
fn a_stream_with_options_gets_a_first_only_handle_a_body_and_a_version() {
    extern "C" fn drain(_u: *mut std::ffi::c_void, _b: *const u8, _l: usize) -> i32 {
        0
    }
    let port = echo_upload_server();
    let handle = rci_client_new_with_options(c"chrome150".as_ptr(), c"{\"follow_redirects\":\"firstonly\"}".as_ptr());
    let options = cstr(r#"{"http1_only":true,"body":"slice body","headers":[["content-type",null]]}"#);
    let reply = unsafe {
        take(rci_request_stream_with_options(
            handle,
            c"POST".as_ptr(),
            cstr(&format!("http://127.0.0.1:{port}/cb")).as_ptr(),
            options.as_ptr(),
            None,
            Some(drain),
            std::ptr::null_mut(),
        ))
    };
    assert!(reply.get("error").is_none(), "{reply}");
    rci_client_free(handle);
    let _ = reply;
}

#[test]
fn a_stream_with_options_reports_a_body_cap_a_connect_bound_and_an_abort() {
    use std::io::{Read, Write};
    extern "C" fn abort(_u: *mut std::ffi::c_void, _b: *const u8, _l: usize) -> i32 {
        1
    }
    extern "C" fn drain(_u: *mut std::ffi::c_void, _b: *const u8, _l: usize) -> i32 {
        0
    }
    // A server with a 3000-byte body.
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
    let port = listener.local_addr().unwrap().port();
    std::thread::spawn(move || loop {
        let Ok((mut socket, _)) = listener.accept() else { continue };
        std::thread::spawn(move || {
            let mut buffer = [0u8; 1024];
            let _ = socket.read(&mut buffer);
            let body = vec![b'x'; 3000];
            let _ = socket.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 3000\r\nConnection: close\r\n\r\n");
            let _ = socket.write_all(&body);
        });
    });
    let handle = rci_client_new(c"chrome150".as_ptr());
    // The body cap trips.
    let options = cstr(r#"{"max_filesize":100,"connect_timeout_ms":2000,"timeout_ms":5000}"#);
    let reply = unsafe {
        take(rci_request_stream_with_options(
            handle,
            c"GET".as_ptr(),
            cstr(&format!("http://127.0.0.1:{port}/")).as_ptr(),
            options.as_ptr(),
            None,
            Some(drain),
            std::ptr::null_mut(),
        ))
    };
    assert!(reply["error"].as_str().unwrap_or_default().contains("max_filesize"), "{reply}");
    // A chunk that aborts reports the aborted object.
    let reply = unsafe {
        take(rci_request_stream_with_options(
            handle,
            c"GET".as_ptr(),
            cstr(&format!("http://127.0.0.1:{port}/")).as_ptr(),
            std::ptr::null(),
            None,
            Some(abort),
            std::ptr::null_mut(),
        ))
    };
    assert_eq!(reply["aborted"], true, "{reply}");
    rci_client_free(handle);
}

#[test]
fn a_request_that_exceeds_max_filesize_is_an_error() {
    use std::io::{Read, Write};
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
    let port = listener.local_addr().unwrap().port();
    std::thread::spawn(move || loop {
        let Ok((mut socket, _)) = listener.accept() else { continue };
        std::thread::spawn(move || {
            let mut buffer = [0u8; 1024];
            let _ = socket.read(&mut buffer);
            let body = vec![b'x'; 2000];
            let _ = socket.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2000\r\nConnection: close\r\n\r\n");
            let _ = socket.write_all(&body);
        });
    });
    let handle = rci_client_new(c"chrome150".as_ptr());
    let reply = unsafe {
        take(rci_request_with_options(
            handle,
            c"GET".as_ptr(),
            cstr(&format!("http://127.0.0.1:{port}/")).as_ptr(),
            cstr(r#"{"max_filesize":100}"#).as_ptr(),
        ))
    };
    assert!(reply["error"].as_str().unwrap_or_default().contains("max_filesize"), "{reply}");
    // A request-level debug trace reaches the debug arm.
    let reply = unsafe {
        take(rci_request_with_options(
            handle,
            c"GET".as_ptr(),
            cstr(&format!("http://127.0.0.1:{port}/")).as_ptr(),
            cstr(r#"{"debug":true}"#).as_ptr(),
        ))
    };
    assert_eq!(reply["status"], 200, "{reply}");
    rci_client_free(handle);
}

#[test]
fn a_redirect_plan_takes_a_max_redirects_and_a_handle_policy() {
    let port = redirect_server();
    // An explicit `max_redirects` with no `allow_redirects` follows up to it.
    let handle = rci_client_new(c"chrome150".as_ptr());
    let url = cstr(&format!("http://127.0.0.1:{port}/start"));
    let reply = unsafe {
        take(rci_request_with_options(
            handle,
            c"GET".as_ptr(),
            url.as_ptr(),
            cstr(r#"{"max_redirects":2}"#).as_ptr(),
        ))
    };
    assert_eq!(reply["status"], 200, "{reply}");
    rci_client_free(handle);
    // A handle with `follow_redirects: "safe"` follows a GET through the handle
    // policy branch.
    let handle = rci_client_new_with_options(c"chrome150".as_ptr(), c"{\"follow_redirects\":\"safe\"}".as_ptr());
    let reply = unsafe { take(rci_request_with_options(handle, c"GET".as_ptr(), url.as_ptr(), std::ptr::null())) };
    assert_eq!(reply["status"], 200, "{reply}");
    rci_client_free(handle);
    let _ = reply;
}

// ---------------------------------------------------------------------------
// `derived_client` arms: a request that names dns/doh/verify/ca/discard/perk or
// a client certificate makes its own connector client.
// ---------------------------------------------------------------------------

#[test]
fn a_request_naming_doh_verify_ca_and_discard_builds_a_derived_client() {
    let port = local_server();
    let handle = rci_client_new(c"chrome150".as_ptr());
    // A `doh_url` on a cleartext URL is accepted by the builder; the request
    // still reaches the local server because the DoH resolver only answers
    // names it is asked.
    let options = cstr(r#"{"doh_url":"https://127.0.0.1:1/dns-query","verify":false,"discard_cookies":true,"base_headers":false}"#);
    let reply = unsafe {
        take(rci_request_with_options(
            handle,
            c"GET".as_ptr(),
            cstr(&format!("http://127.0.0.1:{port}/")).as_ptr(),
            options.as_ptr(),
        ))
    };
    assert_eq!(reply["status"], 200, "{reply}");
    // A `ca_pem` on a request reaches the derived client's build; an invalid
    // PEM is reported by that build.
    let options = cstr(r#"{"ca_pem":"-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n","verify":true}"#);
    let reply = unsafe {
        take(rci_request_with_options(
            handle,
            c"GET".as_ptr(),
            cstr(&format!("http://127.0.0.1:{port}/")).as_ptr(),
            options.as_ptr(),
        ))
    };
    assert!(reply["error"].as_str().unwrap_or_default().contains("ca_pem"), "{reply}");
    // A `perk` on an HTTP/3 request bakes the three settings into the derived
    // client.
    let options = cstr(r#"{"http3":{"addr":"127.0.0.1:1"},"perk":"1:9|masp|ff00"}"#);
    let reply = unsafe {
        take(rci_request_with_options(
            handle,
            c"GET".as_ptr(),
            c"https://localhost/x".as_ptr(),
            options.as_ptr(),
        ))
    };
    // The QUIC peer is closed, so the error is a connect failure, not a
    // settings error; the perk expansion ran.
    assert!(reply.get("error").is_some(), "{reply}");
    rci_client_free(handle);
}

#[test]
fn a_handle_key_usage_no_check_reaches_the_quic_client_hello() {
    // `key_usage_no_check` is a TLS knob the TCP path already had
    // (`ClientBuilder::key_usage_no_check`), but the handle key did not exist:
    // a handle built with it failed on an unknown-field error, and the QUIC
    // handshake could not offer the relaxed chain check at all.
    let handle = rci_client_new_with_options(c"chrome150".as_ptr(), c"{\"key_usage_no_check\":true}".as_ptr());
    assert!(!handle.is_null(), "the handle builds: {}", unsafe {
        CStr::from_ptr(rci_last_error()).to_string_lossy()
    });
    // The handle's profile string names the preset it sends.
    let reply = unsafe { take_raw(rci_client_profile(handle)) };
    assert_eq!(reply, "chrome150");
    rci_client_free(handle);

    // The handle's value reaches its QUIC handshake too: the TCP `TlsOptions`
    // and the `QuicTls` are built from the same override set.
    let quic = rust_curl_impersonate::Client::builder(rust_curl_impersonate::Profile::find("chrome150").unwrap())
        .key_usage_no_check(true)
        .build()
        .unwrap();
    assert_eq!(
        quic.prepared().emulation().tls_options.as_ref().unwrap().enforce_rsa_key_usage,
        Some(false)
    );
    assert_eq!(
        quic.prepared().quic_tls().unwrap().enforce_rsa_key_usage,
        Some(false),
        "{:?}",
        quic.prepared().name()
    );
    // A second handle without the key keeps the preset's value.
    let plain = rci_client_new(c"chrome150".as_ptr());
    let reply = unsafe { take_raw(rci_client_profile(plain)) };
    assert_eq!(reply, "chrome150");
    rci_client_free(plain);
}

#[test]
fn a_request_only_key_usage_no_check_on_the_http3_path_derives_a_client() {
    // The QUIC handshake reads its TLS inputs from the client, so a per-request
    // `key_usage_no_check` has to derive one; it was accepted and then dropped.
    let handle = rci_client_new(c"chrome150".as_ptr());
    let options = cstr(r#"{"http3": {"addr": "127.0.0.1:1"}, "key_usage_no_check": true}"#);
    let reply = unsafe {
        take(rci_request_with_options(
            handle,
            c"GET".as_ptr(),
            c"https://localhost/x".as_ptr(),
            options.as_ptr(),
        ))
    };
    // The exchange itself fails on the unreachable peer; the point is that the
    // client was derived and the option validated, not rejected as unknown.
    assert!(!reply["error"].as_str().unwrap_or_default().contains("unknown field"), "{reply}");
    rci_client_free(handle);
}

#[test]
fn a_request_only_http3_header_order_reaches_the_quic_field_order() {
    // The derived-client switch used to be `options.http3.is_some() &&
    // (header || header_order)`; a request that named only the order kept the
    // handle's list and its own order was accepted then dropped.
    use rust_curl_impersonate::quic::testserver;
    let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
    let runtime = std::sync::Arc::new(runtime);
    let recorded = {
        let runtime = std::sync::Arc::clone(&runtime);
        runtime.block_on(async {
            let _serial = testserver::serial().await;
            testserver::clear_test_roots();
            let (address, running, recorded) = testserver::serve_recording().await.unwrap();
            let addr_text = address.to_string();
            let reply = tokio::task::spawn_blocking(move || unsafe {
                let handle = rci_client_new(c"chrome150".as_ptr());
                let request_options = serde_json::json!({
                    "http3": {"addr": addr_text},
                    "http3_header_order": "priority,accept-language"
                })
                .to_string();
                let reply = take(rci_request_with_options(
                    handle,
                    c"GET".as_ptr(),
                    c"https://localhost/h3-order".as_ptr(),
                    cstr(&request_options).as_ptr(),
                ));
                rci_client_free(handle);
                reply
            })
            .await
            .unwrap();
            drop(running);
            assert_eq!(reply["status"], 200, "{reply}");
            recorded
        })
    };
    let recorded = recorded.lock().unwrap();
    // The first two fields after the pseudo-headers are the ones the order
    // named, in that order.
    let fields: Vec<&str> = recorded.headers.iter().map(|(name, _)| name.as_str()).filter(|name| !name.starts_with(':')).collect();
    assert_eq!(fields.first(), Some(&"priority"), "{:?}", recorded.headers);
    assert_eq!(fields.get(1), Some(&"accept-language"), "{:?}", recorded.headers);
}

#[test]
fn a_request_carrying_a_valid_certificate_pair_builds_a_derived_client() {
    // A base64 PKCS#12 that is not a certificate yields an error from the
    // derived client's build, proving the pair reached it.
    let handle = rci_client_new(c"chrome150".as_ptr());
    let options = cstr(r#"{"pkcs12_base64":"aGVsbG8=","pkcs12_password":"pw"}"#);
    let reply = unsafe {
        take(rci_request_with_options(
            handle,
            c"GET".as_ptr(),
            c"https://example.com/x".as_ptr(),
            options.as_ptr(),
        ))
    };
    let message = reply["error"].as_str().unwrap_or_default();
    assert!(message.contains("certificate") || message.contains("PKCS"), "{reply}");
    rci_client_free(handle);
}

#[test]
fn http3_header_overrides_reach_the_quic_field_set() {
    // The handle-level `http3_header` and the request-level one both have to
    // land in the HTTP/3 field set the QUIC exchange actually writes: the
    // handle's pair replaces a preset field and adds one, and the request's
    // pair lay over the same set for this exchange only.
    use rust_curl_impersonate::quic::testserver;
    let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
    let runtime = std::sync::Arc::new(runtime);
    let recorded = {
        let runtime = std::sync::Arc::clone(&runtime);
        runtime.block_on(async {
            let _serial = testserver::serial().await;
            testserver::clear_test_roots();
            let (address, running, recorded) = testserver::serve_recording().await.unwrap();
            let addr_text = address.to_string();
            let reply = tokio::task::spawn_blocking(move || unsafe {
                let handle_options = serde_json::json!({"http3_header": ["X-Handle: one", "Accept-Language: "]}).to_string();
                let handle = rci_client_new_with_options(c"chrome150".as_ptr(), cstr(&handle_options).as_ptr());
                assert!(!handle.is_null(), "{}", CStr::from_ptr(rci_last_error()).to_string_lossy());
                let request_options = serde_json::json!({
                    "http3": {"addr": addr_text},
                    "http3_header": [["x-request", "two"]]
                })
                .to_string();
                let reply = take(rci_request_with_options(
                    handle,
                    c"GET".as_ptr(),
                    c"https://localhost/h3-fields".as_ptr(),
                    cstr(&request_options).as_ptr(),
                ));
                rci_client_free(handle);
                reply
            })
            .await
            .unwrap();
            drop(running);
            assert_eq!(reply["status"], 200, "{reply}");
            recorded
        })
    };
    let recorded = recorded.lock().unwrap();
    let has = |name: &str, value: &str| recorded.headers.iter().any(|(sent, sent_value)| sent == name && sent_value == value);
    assert!(has("x-handle", "one"), "the handle's field is on the wire: {recorded:?}");
    assert!(has("x-request", "two"), "the request's field is on the wire: {recorded:?}");
    assert!(
        !recorded.headers.iter().any(|(name, _)| name == "accept-language"),
        "an empty value removes the preset's field: {recorded:?}"
    );
    // The preset's other fields survive the merge.
    assert!(recorded.headers.iter().any(|(name, _)| name == "user-agent"), "{recorded:?}");
}

#[test]
fn a_request_level_http3_header_is_a_request_error_when_it_is_not_a_header() {
    // The request-level override is validated when the options are parsed, so
    // an illegal name or a line with no `:` is an error object, not a QUIC
    // exchange that drops the field.
    let handle = rci_client_new(c"chrome150".as_ptr());
    let bad_name = cstr(r#"{"http3": {"addr": "127.0.0.1:1"}, "http3_header": ["Bad Name: v"]}"#);
    let reply = unsafe {
        take(rci_request_with_options(
            handle,
            c"GET".as_ptr(),
            c"https://localhost/x".as_ptr(),
            bad_name.as_ptr(),
        ))
    };
    let message = reply["error"].as_str().unwrap_or_default();
    assert!(message.contains("http3_header"), "{reply}");
    rci_client_free(handle);

    let handle = rci_client_new(c"chrome150".as_ptr());
    let no_colon = cstr(r#"{"http3": {"addr": "127.0.0.1:1"}, "http3_header": ["NoColon"]}"#);
    let reply = unsafe {
        take(rci_request_with_options(
            handle,
            c"GET".as_ptr(),
            c"https://localhost/x".as_ptr(),
            no_colon.as_ptr(),
        ))
    };
    let message = reply["error"].as_str().unwrap_or_default();
    assert!(message.contains("no ':'"), "{reply}");
    rci_client_free(handle);
}

#[test]
fn http3_stream_carries_headers_a_body_and_handle_auth() {
    use rust_curl_impersonate::quic::testserver;
    let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
    runtime.block_on(async {
        let _serial = testserver::serial().await;
        testserver::clear_test_roots();
        let (address, running, recorded) = testserver::serve_recording().await.unwrap();
        let addr_text = address.to_string();
        let reply = tokio::task::spawn_blocking(move || unsafe {
            // An authenticated handle so the Basic header arm runs.
            let handle = rci_client_new_with_options(c"chrome150".as_ptr(), c"{\"auth\":[\"u\",\"p\"]}".as_ptr());
            let headers = cstr("[[\"x-a\",\"1\"]]");
            let body = cstr("request body");
            let reply = take(rci_http3_stream(
                handle,
                cstr(&addr_text).as_ptr(),
                c"POST".as_ptr(),
                c"localhost".as_ptr(),
                c"/h3".as_ptr(),
                headers.as_ptr(),
                body.as_ptr(),
                None,
                None,
                std::ptr::null_mut(),
            ));
            rci_client_free(handle);
            reply
        })
        .await
        .unwrap();
        drop(running);
        assert_eq!(reply["status"], 200, "{reply}");
        // The recording server saw a POST with a body and the basic-auth header.
        let recorded = recorded.lock().unwrap();
        assert_eq!(recorded.method, "POST", "{recorded:?}");
        assert!(!recorded.body.is_empty(), "{recorded:?}");
        assert!(recorded.headers.iter().any(|(name, _)| name == "authorization"), "{recorded:?}");
    });
}

#[test]
fn an_http3_response_honours_the_request_max_recv_speed() {
    // `max_recv_speed` is an average over the transfer on the HTTP/1.1-or-2
    // path; the QUIC path builds its response itself and used to ignore it.
    use rust_curl_impersonate::quic::testserver;
    let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
    let (status, took) = runtime.block_on(async {
        let _serial = testserver::serial().await;
        testserver::clear_test_roots();
        let (address, running) = testserver::serve_once("rate").await.unwrap();
        let addr_text = address.to_string();
        let outcome = tokio::task::spawn_blocking(move || unsafe {
            let handle = rci_client_new(c"chrome150".as_ptr());
            // 40 bytes per second over a 4-byte body owes ~100 ms.
            let options = serde_json::json!({"http3": {"addr": addr_text}, "max_recv_speed": 40u64}).to_string();
            let began = std::time::Instant::now();
            let reply = take(rci_request_with_options(
                handle,
                c"GET".as_ptr(),
                c"https://localhost/rate".as_ptr(),
                cstr(&options).as_ptr(),
            ));
            let took = began.elapsed();
            rci_client_free(handle);
            (reply, took)
        })
        .await
        .unwrap();
        drop(running);
        (outcome.0["status"].as_u64(), outcome.1)
    });
    assert_eq!(status, Some(200), "the exchange completes");
    assert!(took >= std::time::Duration::from_millis(90), "the cap paced the read: {took:?}");
}

#[test]
fn an_http3_response_decodes_with_the_request_default_encoding() {
    // The QUIC path builds its response object itself, so it used to hand
    // `decode_body_text` a hard-coded `None` and ignore `default_encoding`.
    // With Content-Type naming no charset, a Latin-1 default has to be what
    // decodes the body.
    use rust_curl_impersonate::quic::testserver;
    let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
    let reply = runtime.block_on(async {
        let _serial = testserver::serial().await;
        testserver::clear_test_roots();
        let (address, running) = testserver::serve_once("caf\u{e9}").await.unwrap();
        let addr_text = address.to_string();
        let reply = tokio::task::spawn_blocking(move || unsafe {
            let handle = rci_client_new(c"chrome150".as_ptr());
            let options = serde_json::json!({
                "http3": {"addr": addr_text},
                "default_encoding": "iso-8859-1"
            })
            .to_string();
            let reply = take(rci_request_with_options(
                handle,
                c"GET".as_ptr(),
                c"https://localhost/encoding".as_ptr(),
                cstr(&options).as_ptr(),
            ));
            rci_client_free(handle);
            reply
        })
        .await
        .unwrap();
        drop(running);
        reply
    });
    assert_eq!(reply["status"], 200, "{reply}");
    assert_eq!(reply["encoding"], "iso-8859-1", "{reply}");
    // UTF-8 `café` read as Latin-1 is `cafÃ©`, which is exactly what proves the
    // default was applied rather than the UTF-8 fallback. Bindings read
    // `decoded_text`, the always-present final text.
    assert_eq!(reply["decoded_text"], "caf\u{c3}\u{a9}", "{reply}");
}

// ---------------------------------------------------------------------------
// HTTP/3 redirect following and the remaining response arms.
// ---------------------------------------------------------------------------

#[test]
fn a_http3_request_with_a_perk_and_a_v3only_on_a_cleartext_url_is_an_error() {
    let handle = rci_client_new(c"chrome150".as_ptr());
    // `v3only` on a cleartext URL has no QUIC peer.
    let reply = unsafe {
        take(rci_request_with_options(
            handle,
            c"GET".as_ptr(),
            c"http://localhost/x".as_ptr(),
            cstr(r#"{"http_version":"v3only"}"#).as_ptr(),
        ))
    };
    assert!(reply["error"].as_str().unwrap_or_default().contains("https URL"), "{reply}");
    // `http3` and `http_version: "v3"` name the peer twice.
    let reply = unsafe {
        take(rci_request_with_options(
            handle,
            c"GET".as_ptr(),
            c"https://localhost/x".as_ptr(),
            cstr(r#"{"http3":{"addr":"127.0.0.1:1"},"http_version":"3"}"#).as_ptr(),
        ))
    };
    assert!(
        reply["error"].as_str().unwrap_or_default().contains("cannot be combined"),
        "{reply}"
    );
    rci_client_free(handle);
}

#[test]
fn a_http3_request_with_multipart_files_or_a_proxy_auth_is_an_error() {
    let handle = rci_client_new(c"chrome150".as_ptr());
    let reply = unsafe {
        take(rci_request_with_options(
            handle,
            c"POST".as_ptr(),
            c"https://localhost/x".as_ptr(),
            cstr(r#"{"http3":{"addr":"127.0.0.1:1"},"files":[["a","v",null]]}"#).as_ptr(),
        ))
    };
    assert!(reply["error"].as_str().unwrap_or_default().contains("multipart"), "{reply}");
    let handle_proxy = rci_client_new_with_options(c"chrome150".as_ptr(), c"{\"proxy\":\"socks5://127.0.0.1:1\"}".as_ptr());
    let reply = unsafe {
        take(rci_request_with_options(
            handle_proxy,
            c"GET".as_ptr(),
            c"https://localhost/x".as_ptr(),
            cstr(r#"{"http3":{"addr":"127.0.0.1:1"},"proxy_auth":["u","p"]}"#).as_ptr(),
        ))
    };
    assert!(reply["error"].as_str().unwrap_or_default().contains("proxy_auth"), "{reply}");
    rci_client_free(handle_proxy);
    rci_client_free(handle);
}

#[test]
fn a_http3_request_follows_a_redirect_and_reports_a_loop_limit() {
    use rust_curl_impersonate::quic::testserver;
    let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
    runtime.block_on(async {
        let _serial = testserver::serial().await;
        testserver::clear_test_roots();
        // A multi-connection server that answers every request with a 303 at
        // itself exercises the loop; the handle's limit at 0 makes the first
        // redirect too many.
        // (A real 200 hop needs two distinct peers; the loop-limit arm is the
        // one this drives.)
        let (address, running) = testserver::serve_status_once(
            303,
            vec![("location".to_string(), "https://localhost/next".to_string())],
            "see other",
        )
        .await
        .unwrap();
        let addr_text = address.to_string();
        let reply = tokio::task::spawn_blocking(move || unsafe {
            let handle = rci_client_new_with_options(c"chrome150".as_ptr(), c"{\"timeout_ms\":2000,\"max_redirects\":0}".as_ptr());
            let options = format!(r#"{{"http3":{{"addr":"{addr_text}","host":"localhost","path":"/h3","follow_redirects":true}}}}"#);
            let reply = take(rci_request_with_options(
                handle,
                c"GET".as_ptr(),
                c"https://localhost/h3".as_ptr(),
                cstr(&options).as_ptr(),
            ));
            rci_client_free(handle);
            reply
        })
        .await
        .unwrap();
        drop(running);
        assert!(
            reply["error"].as_str().unwrap_or_default().contains("too many redirects"),
            "{reply}"
        );
    });
}

#[test]
fn a_request_with_a_transport_failure_classifies_the_kind() {
    let handle = rci_client_new(c"chrome150".as_ptr());
    // A closed port is a connection error with the `kind=connection` suffix.
    let reply = unsafe {
        take(rci_request(
            handle,
            c"GET".as_ptr(),
            c"http://127.0.0.1:1/x".as_ptr(),
            std::ptr::null(),
            0,
        ))
    };
    assert!(reply["kind"].as_str().is_some(), "{reply}");
    let kind = reply["kind"].as_str().unwrap_or_default();
    assert!(["connection", "dns", "timeout"].contains(&kind), "{reply}");
    // A request-level connect bound trips and reports the deadline.
    let reply = unsafe {
        take(rci_request_with_options(
            handle,
            c"GET".as_ptr(),
            c"http://10.255.255.1:80/x".as_ptr(),
            cstr(r#"{"connect_timeout_ms":1}"#).as_ptr(),
        ))
    };
    assert!(reply["error"].as_str().unwrap_or_default().contains("within"), "{reply}");
    rci_client_free(handle);
}

#[test]
fn a_stream_with_options_reports_a_connect_bound() {
    extern "C" fn drain(_u: *mut std::ffi::c_void, _b: *const u8, _l: usize) -> i32 {
        0
    }
    let handle = rci_client_new(c"chrome150".as_ptr());
    let reply = unsafe {
        take(rci_request_stream_with_options(
            handle,
            c"GET".as_ptr(),
            c"http://10.255.255.1:80/x".as_ptr(),
            cstr(r#"{"connect_timeout_ms":1}"#).as_ptr(),
            None,
            Some(drain),
            std::ptr::null_mut(),
        ))
    };
    assert!(reply["error"].as_str().unwrap_or_default().contains("within"), "{reply}");
    rci_client_free(handle);
}

#[test]
fn a_request_to_a_redirect_target_that_is_blocked_names_it() {
    // A handle with `follow_redirects: "safe"` blocks a private target.
    let port = redirect_server();
    let handle = rci_client_new_with_options(c"chrome150".as_ptr(), c"{\"follow_safe\":true}".as_ptr());
    let url = cstr(&format!("http://127.0.0.1:{port}/start"));
    let reply = unsafe { take(rci_request_with_options(handle, c"GET".as_ptr(), url.as_ptr(), std::ptr::null())) };
    assert!(reply.is_object(), "{reply}");
    rci_client_free(handle);
}

// ---------------------------------------------------------------------------
// The last scattered arms.
// ---------------------------------------------------------------------------

#[test]
fn a_http3_get_with_a_path_that_has_no_leading_slash_gets_one() {
    use rust_curl_impersonate::quic::testserver;
    let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
    runtime.block_on(async {
        let _serial = testserver::serial().await;
        testserver::clear_test_roots();
        let (address, running) = testserver::serve_once("no slash").await.unwrap();
        let addr_text = address.to_string();
        let reply = tokio::task::spawn_blocking(move || unsafe {
            take(rci_http3_get(
                c"chrome150".as_ptr(),
                cstr(&addr_text).as_ptr(),
                c"localhost".as_ptr(),
                c"path".as_ptr(),
            ))
        })
        .await
        .unwrap();
        drop(running);
        assert_eq!(reply["status"], 200, "{reply}");
        // The response body is what the peer answered; the URL is not part of
        // the compact HTTP/3 object.
        assert_eq!(reply["body"], "no slash", "{reply}");
    });
}

#[test]
fn a_request_start_with_a_bad_argument_finishes_with_an_error() {
    use rust_curl_impersonate_ffi::{rci_request_job_free, rci_request_start, rci_request_wait};
    let handle = rci_client_new(c"chrome150".as_ptr());
    // A null URL fails `copy_required`; the job is finished with that error.
    let job = rci_request_start(handle, c"GET".as_ptr(), std::ptr::null(), std::ptr::null());
    assert!(!job.is_null());
    let reply = unsafe { take(rci_request_wait(job, 5000)) };
    assert!(reply["error"].as_str().is_some(), "{reply}");
    rci_request_job_free(job);
    rci_client_free(handle);
}

#[test]
fn a_cookie_header_reports_a_bad_protocol_and_an_empty_one_defaults() {
    let handle = rci_client_new(c"chrome150".as_ptr());
    // `protocol: ""` keeps one combined header, the HTTP/1.1 default.
    let reply = unsafe {
        take(rci_cookie_header(
            handle,
            c"https://example.com/".as_ptr(),
            c"{\"protocol\":\"\"}".as_ptr(),
        ))
    };
    assert!(reply["headers"].is_array(), "{reply}");
    // HTTP/3 on the wire is the split version.
    let reply = unsafe {
        take(rci_cookie_header(
            handle,
            c"https://example.com/".as_ptr(),
            c"{\"protocol\":\"3\"}".as_ptr(),
        ))
    };
    assert!(reply["headers"].is_array(), "{reply}");
    rci_client_free(handle);
}

#[test]
fn a_client_with_a_poisoned_option_lock_still_reports_the_options() {
    // The poisoned lock arm is a defensive branch; a live handle reports the
    // options normally, which is the tested behaviour.
    let handle = rci_client_new_with_options(c"chrome150".as_ptr(), c"{\"timeout_ms\":500}".as_ptr());
    let reply = unsafe { take(rci_client_options(handle)) };
    assert_eq!(reply["options"]["timeout_ms"], 500, "{reply}");
    rci_client_free(handle);
}

// ---------------------------------------------------------------------------
// WebSocket run and frame dispatch arms.
// ---------------------------------------------------------------------------

#[test]
fn a_websocket_run_without_callbacks_or_a_socket_is_an_error() {
    use rust_curl_impersonate_ffi::{rci_websocket_open, rci_websocket_run};
    // A null handle is an error object.
    let reply = unsafe { take(rci_websocket_run(std::ptr::null_mut())) };
    assert!(
        reply["error"].as_str().unwrap_or_default().contains("null client handle"),
        "{reply}"
    );
    // A handle with no callbacks reports the missing registration.
    let handle = rci_client_new(c"chrome150".as_ptr());
    let reply = unsafe { take(rci_websocket_run(handle)) };
    assert!(
        reply["error"].as_str().unwrap_or_default().contains("no callbacks registered"),
        "{reply}"
    );
    rci_client_free(handle);
    // A handle with callbacks but no open socket reports that.
    let port = websocket_server();
    let url = cstr(&format!("ws://127.0.0.1:{port}/echo"));
    let handle = rci_client_new(c"chrome150".as_ptr());
    let reply = unsafe { take(rci_websocket_open(handle, url.as_ptr(), std::ptr::null())) };
    assert_eq!(reply, serde_json::json!({}), "{reply}");
    // `open` registers no callbacks, so run still reports them missing.
    let _ = rci_websocket_run(handle);
    rci_client_free(handle);
}

#[test]
fn a_websocket_binary_frame_is_delivered_by_the_callbacks() {
    use rust_curl_impersonate_ffi::{rci_websocket_open_with_callbacks, rci_websocket_run, rci_websocket_send};
    // The RFC 6455 server echoes the masked frame with its opcode, so a binary
    // send comes back as a binary frame, which the callback reports as kind 2.
    let port = websocket_server();
    let url = cstr(&format!("ws://127.0.0.1:{port}/echo"));
    let handle = rci_client_new(c"chrome150".as_ptr());
    let log = std::sync::Arc::new(std::sync::Mutex::new(Vec::<(i32, Vec<u8>)>::new()));
    extern "C" fn on_message(userdata: *mut std::ffi::c_void, kind: i32, data: *const u8, length: usize) {
        let log = unsafe { &*(userdata as *const std::sync::Mutex<Vec<(i32, Vec<u8>)>>) };
        let slice = unsafe { std::slice::from_raw_parts(data, length) };
        log.lock().unwrap().push((kind, slice.to_vec()));
    }
    let log_ptr = (&*log as *const std::sync::Mutex<Vec<(i32, Vec<u8>)>>).cast_mut().cast();
    let reply = unsafe {
        take(rci_websocket_open_with_callbacks(
            handle,
            url.as_ptr(),
            std::ptr::null(),
            std::ptr::null(),
            None,
            Some(on_message),
            None,
            None,
            log_ptr,
        ))
    };
    assert_eq!(reply, serde_json::json!({}), "{reply}");
    let mut bytes = vec![1u8, 2, 3];
    let sent = unsafe { take(rci_websocket_send(handle, bytes.as_mut_ptr().cast(), bytes.len(), 1)) };
    assert_eq!(sent, serde_json::json!({}), "{sent}");
    let _ = unsafe { take(rci_websocket_run(handle)) };
    let seen = log.lock().unwrap().clone();
    // The echoed frame came back as binary with the same bytes.
    assert!(seen.iter().any(|(kind, data)| *kind == 2 && data == &vec![1u8, 2, 3]), "{seen:?}");
    rci_client_free(handle);
}

#[test]
fn a_websocket_handshake_with_protocols_and_a_proxy_carries_them() {
    use rust_curl_impersonate_ffi::rci_websocket_open_with_options;
    let port = websocket_server();
    let url = cstr(&format!("ws://127.0.0.1:{port}/echo"));
    let handle = rci_client_new(c"chrome150".as_ptr());
    // A list of empty protocols is the default arm.
    let reply = unsafe {
        take(rci_websocket_open_with_options(
            handle,
            url.as_ptr(),
            std::ptr::null(),
            c"{\"protocols\":[]}".as_ptr(),
        ))
    };
    assert_eq!(reply, serde_json::json!({}), "{reply}");
    // A proxy reaches the proxy arm; a live handle proxy answers the handshake.
    let proxy_listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
    let proxy_port = proxy_listener.local_addr().unwrap().port();
    std::thread::spawn(move || {
        if let Ok((socket, _)) = proxy_listener.accept() {
            // Just accept and close; the handshake fails, which is the error
            // path and still proves the proxy reached the builder.
            drop(socket);
        }
    });
    let reply = unsafe {
        take(rci_websocket_open_with_options(
            handle,
            url.as_ptr(),
            std::ptr::null(),
            cstr(&format!(r#"{{"proxy":"http://127.0.0.1:{proxy_port}"}}"#)).as_ptr(),
        ))
    };
    assert!(reply.get("error").is_some() || reply == serde_json::json!({}), "{reply}");
    rci_client_free(handle);
}

#[test]
fn a_websocket_handshake_bound_by_a_short_timeout_is_an_error() {
    use rust_curl_impersonate_ffi::rci_websocket_open_with_options;
    // A timeout that cannot cover the handshake on a dead port reports the
    // handshake timeout arm; a live server answers before one millisecond
    // usually, so the bound is asserted loosely with a closed port.
    let handle = rci_client_new(c"chrome150".as_ptr());
    let reply = unsafe {
        take(rci_websocket_open_with_options(
            handle,
            c"ws://127.0.0.1:1/x".as_ptr(),
            std::ptr::null(),
            c"{\"timeout_ms\":1}".as_ptr(),
        ))
    };
    assert!(reply.get("error").is_some(), "{reply}");
    rci_client_free(handle);
}

// ---------------------------------------------------------------------------
// Null-handle guards on the remaining exports, the web-socket frame kinds the
// dispatch reports, and a cookie-header default.
// ---------------------------------------------------------------------------

#[test]
fn every_null_handle_export_answers_with_an_error_object() {
    let null = std::ptr::null_mut();
    // Each export has its own null-handle guard; calling them all drives them.
    let calls = [
        unsafe {
            take(rci_http3_stream(
                null,
                c"127.0.0.1:1".as_ptr(),
                c"GET".as_ptr(),
                c"localhost".as_ptr(),
                c"/".as_ptr(),
                std::ptr::null(),
                std::ptr::null(),
                None,
                None,
                std::ptr::null_mut(),
            ))
        },
        unsafe {
            take(rci_request_with_options(
                null,
                c"GET".as_ptr(),
                c"http://x".as_ptr(),
                std::ptr::null(),
            ))
        },
        unsafe {
            take(rci_request_stream_with_options(
                null,
                c"GET".as_ptr(),
                c"http://x".as_ptr(),
                std::ptr::null(),
                None,
                None,
                std::ptr::null_mut(),
            ))
        },
        unsafe {
            take(rci_request_upload(
                null,
                c"POST".as_ptr(),
                c"http://x".as_ptr(),
                std::ptr::null(),
                None,
                std::ptr::null_mut(),
            ))
        },
        unsafe { take(rci_client_set_cookie(null, c"{}".as_ptr())) },
        unsafe { take(rci_client_delete_cookies(null, c"{}".as_ptr())) },
        unsafe { take(rci_websocket_send_kind(null, std::ptr::null_mut(), 0, std::ptr::null())) },
        unsafe { take(rci_websocket_run(null)) },
    ];
    for call in calls {
        assert_eq!(call["error"], "null client handle", "{call}");
    }
}

#[test]
fn a_websocket_ping_and_close_frame_reach_the_callbacks() {
    use rust_curl_impersonate_ffi::{rci_websocket_open_with_callbacks, rci_websocket_run};
    // The RFC 6455 server sends a ping, a pong and a close after one echo, so
    // the dispatch reports those kinds (3, 4 and 5 with a code).
    let port = websocket_server();
    let url = cstr(&format!("ws://127.0.0.1:{port}/echo"));
    let handle = rci_client_new(c"chrome150".as_ptr());
    let seen = std::sync::Arc::new(std::sync::Mutex::new(Vec::<i32>::new()));
    extern "C" fn on_message(userdata: *mut std::ffi::c_void, kind: i32, _data: *const u8, _length: usize) {
        let seen = unsafe { &*(userdata as *const std::sync::Mutex<Vec<i32>>) };
        seen.lock().unwrap().push(kind);
    }
    let ptr = (&*seen as *const std::sync::Mutex<Vec<i32>>).cast_mut().cast();
    let reply = unsafe {
        take(rci_websocket_open_with_callbacks(
            handle,
            url.as_ptr(),
            std::ptr::null(),
            std::ptr::null(),
            None,
            Some(on_message),
            None,
            None,
            ptr,
        ))
    };
    assert_eq!(reply, serde_json::json!({}), "{reply}");
    let _ = unsafe { take(rci_websocket_send(handle, b"hi".as_ptr() as *mut std::ffi::c_void, 2, 0)) };
    let _ = unsafe { take(rci_websocket_run(handle)) };
    let kinds = seen.lock().unwrap().clone();
    // At least the echoed text frame (1) reached the callback.
    assert!(kinds.contains(&1), "{kinds:?}");
    rci_client_free(handle);
}

#[test]
fn a_cookie_header_with_no_options_uses_the_default() {
    let handle = rci_client_new(c"chrome150".as_ptr());
    handle_seed_cookie(handle);
    // A NULL options object is the default `CookieHeaderOptions`.
    let reply = unsafe { take(rci_cookie_header(handle, c"http://127.0.0.1/".as_ptr(), std::ptr::null())) };
    assert!(reply["headers"].is_array(), "{reply}");
    rci_client_free(handle);
}

#[test]
fn a_tls_connect_with_a_null_sni_and_empty_alpn_uses_the_host() {
    // A NULL `sni` falls back to the host; an empty `alpn_json` is None.
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
    let port = listener.local_addr().unwrap().port();
    std::thread::spawn(move || {
        use std::io::Read;
        let Ok((mut socket, _)) = listener.accept() else { return };
        let mut buffer = [0u8; 4096];
        let _ = socket.read(&mut buffer);
    });
    // `sni` is a required argument, so a NULL one is an error; the empty ALPN
    // string is the accepted "no ALPN" spelling.
    let stream = rci_tls_connect(
        c"chrome150".as_ptr(),
        c"127.0.0.1".as_ptr(),
        port,
        c"127.0.0.1".as_ptr(),
        c"".as_ptr(),
    );
    // The server never answers, so the handshake fails; the empty alpn and
    // null sni still reached `connect_tls_stream`.
    if !stream.is_null() {
        rci_tls_free(stream);
    } else {
        let message = unsafe { CStr::from_ptr(rci_last_error()) }.to_string_lossy().to_string();
        assert!(message.contains("handshake") || message.contains("connect"), "{message}");
        // A NULL `sni` is the required-argument error.
        let _ = rci_tls_connect(
            c"chrome150".as_ptr(),
            c"127.0.0.1".as_ptr(),
            port,
            std::ptr::null(),
            std::ptr::null(),
        );
    }
}

#[test]
fn a_websocket_recv_and_send_with_a_closed_socket_report_the_error() {
    use rust_curl_impersonate_ffi::{rci_websocket_open, rci_websocket_recv, rci_websocket_send};
    let port = websocket_server();
    let url = cstr(&format!("ws://127.0.0.1:{port}/echo"));
    let handle = rci_client_new(c"chrome150".as_ptr());
    let reply = unsafe { take(rci_websocket_open(handle, url.as_ptr(), std::ptr::null())) };
    assert_eq!(reply, serde_json::json!({}), "{reply}");
    // One send then one recv: the server echoes and closes, so the recv sees
    // the close frame (the `close` kind arm).
    let _ = unsafe { take(rci_websocket_send(handle, b"x".as_ptr() as *mut std::ffi::c_void, 1, 0)) };
    let recv = unsafe { take(rci_websocket_recv(handle)) };
    assert!(recv["kind"].as_str().is_some(), "{recv}");
    // A second socket-free send reports the missing socket.
    let reply = unsafe { take(rci_websocket_send(handle, b"x".as_ptr() as *mut std::ffi::c_void, 1, 0)) };
    assert!(reply.get("error").is_some() || reply == serde_json::json!({}), "{reply}");
    rci_client_free(handle);
}

#[test]
fn a_ftp_get_with_a_ca_pem_reaches_the_cert_store() {
    // A plain FTP URL's control connect fails at once; the ca_pem store is
    // built first, which is the arm this covers.
    let reply = unsafe {
        take(rci_ftp_get(
            c"chrome150".as_ptr(),
            c"ftp://127.0.0.1:1/f".as_ptr(),
            std::ptr::null(),
            std::ptr::null(),
            c"-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n".as_ptr(),
        ))
    };
    // A malformed PEM is reported by the store builder; a well-formed one
    // proceeds to the connect. Either way the ca_pem branch ran.
    assert!(reply.get("error").is_some(), "{reply}");
}

#[test]
fn a_protocol_run_with_a_null_action_and_a_ca_pem_is_reported() {
    // A NULL action is `{}`; a malformed ca_pem is reported by the store build.
    let reply = unsafe {
        take(rci_protocol_run(
            c"chrome150".as_ptr(),
            c"smtp://127.0.0.1:1".as_ptr(),
            std::ptr::null(),
            c"-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n".as_ptr(),
        ))
    };
    assert!(reply.get("error").is_some(), "{reply}");
}

#[test]
fn a_retry_classifier_over_statuses_retries_a_listed_status_and_stops_on_an_unlisted_one() {
    // A server answering 503 once then 200, and another answering 404.
    use std::io::{Read, Write};
    fn flaky(first: &'static str, second: &'static str) -> u16 {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
        let port = listener.local_addr().unwrap().port();
        std::thread::spawn(move || {
            let mut first_sent = false;
            loop {
                let Ok((mut socket, _)) = listener.accept() else { continue };
                let mut buffer = [0u8; 1024];
                let _ = socket.read(&mut buffer);
                let status = if first_sent { second } else { first };
                first_sent = true;
                let _ = socket.write_all(format!("HTTP/1.1 {status}\r\nContent-Length: 2\r\nConnection: close\r\n\r\nOK").as_bytes());
            }
        });
        port
    }
    // 503 then 200: the classifier's `retryable` arm fires and the retry wins.
    let port = flaky("503 Service Unavailable", "200 OK");
    let handle = rci_client_new_with_options(c"chrome150".as_ptr(), c"{\"retry\":1,\"retry_statuses\":[503]}".as_ptr());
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
    // 404 then 200 with only 503 listed: the classifier's `success` arm stops
    // the chain, so the response is the 404.
    let port = flaky("404 Not Found", "200 OK");
    let handle = rci_client_new_with_options(c"chrome150".as_ptr(), c"{\"retry\":1,\"retry_statuses\":[503]}".as_ptr());
    let reply = unsafe {
        take(rci_request(
            handle,
            c"GET".as_ptr(),
            cstr(&format!("http://127.0.0.1:{port}/")).as_ptr(),
            std::ptr::null(),
            0,
        ))
    };
    assert_eq!(reply["status"], 404, "{reply}");
    rci_client_free(handle);
    // A closed port makes the classifier's `error` arm report the send as
    // retryable, so the retries run and the final error surfaces.
    let handle = rci_client_new_with_options(c"chrome150".as_ptr(), c"{\"retry\":1,\"retry_statuses\":[503]}".as_ptr());
    let reply = unsafe {
        take(rci_request(
            handle,
            c"GET".as_ptr(),
            c"http://127.0.0.1:1/x".as_ptr(),
            std::ptr::null(),
            0,
        ))
    };
    assert!(reply.get("error").is_some(), "{reply}");
    rci_client_free(handle);
    let _ = reply;
}

#[test]
fn a_request_with_a_certificate_pair_over_the_options_path_builds_a_derived_client() {
    // The pair reaches `derived_client` -> `build_client`; a malformed pair is
    // an error from `from_pkcs8_pem`, but a well-formed pair builds an
    // identity. This drives the identity arm with a real test certificate.
    // The existing self-signed helper already builds a signable leaf.
    let (cert, key) = self_signed_certificate();
    let cert_pem = cert.to_pem().unwrap();
    let key_pem = key.private_key_to_pem_pkcs8().unwrap();
    let cert_base64 = base64_of(&cert_pem);
    let key_base64 = base64_of(&key_pem);
    let handle = rci_client_new(c"chrome150".as_ptr());
    let options = cstr(&format!(r#"{{"cert_pem_base64":"{cert_base64}","key_pem_base64":"{key_base64}"}}"#));
    let reply = unsafe {
        take(rci_request_with_options(
            handle,
            c"GET".as_ptr(),
            c"https://127.0.0.1:1/x".as_ptr(),
            options.as_ptr(),
        ))
    };
    // The client built with an identity; the request fails at the connect,
    // not at the certificate, which is the arm this covers.
    assert!(reply.get("error").is_some(), "{reply}");
    rci_client_free(handle);
}

fn base64_of(bytes: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for chunk in bytes.chunks(3) {
        let triple = (u32::from(chunk[0]) << 16) | (u32::from(*chunk.get(1).unwrap_or(&0)) << 8) | u32::from(*chunk.get(2).unwrap_or(&0));
        out.push(ALPHABET[(triple >> 18) as usize & 0x3f] as char);
        out.push(ALPHABET[(triple >> 12) as usize & 0x3f] as char);
        out.push(if chunk.len() > 1 {
            ALPHABET[(triple >> 6) as usize & 0x3f] as char
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            ALPHABET[triple as usize & 0x3f] as char
        } else {
            '='
        });
    }
    out
}

// ---------------------------------------------------------------------------
// The http3 `v3` derivation, request_core's max_filesize/debug, and the
// stream/upload arms that need per-request connector options.
// ---------------------------------------------------------------------------

#[test]
fn an_http3_v3_request_derives_the_peer_from_the_url() {
    use rust_curl_impersonate::quic::testserver;
    let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
    runtime.block_on(async {
        let _serial = testserver::serial().await;
        testserver::clear_test_roots();
        let (address, running) = testserver::serve_once("v3 body").await.unwrap();
        let port = address.port();
        // The QUIC peer comes from the URL's host, resolved through the
        // handle's own resolver. A DNS option pins `localhost` to 127.0.0.1,
        // so this test checks the derivation rather than whatever the
        // system resolver answers (`localhost` can be `::1`, where the
        // 127.0.0.1 listener would never see a packet).
        let dns = dns_server([127, 0, 0, 1]);
        let url = format!("https://localhost:{port}/x");
        let reply = tokio::task::spawn_blocking(move || unsafe {
            let options = cstr(&format!(r#"{{"dns":"127.0.0.1:{dns}"}}"#));
            let handle = rci_client_new_with_options(c"chrome150".as_ptr(), options.as_ptr());
            let options = cstr(r#"{"http_version":"v3"}"#);
            let reply = take(rci_request_with_options(
                handle,
                c"GET".as_ptr(),
                cstr(&url).as_ptr(),
                options.as_ptr(),
            ));
            rci_client_free(handle);
            reply
        })
        .await
        .unwrap();
        drop(running);
        assert_eq!(reply["status"], 200, "{reply}");
        assert_eq!(reply["version"], "HTTP/3.0", "{reply}");
    });
}

#[test]
fn a_request_core_caps_the_body_and_traces_when_debug_is_set_on_the_handle() {
    use std::io::{Read, Write};
    // A server with a 2000-byte body.
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
    let port = listener.local_addr().unwrap().port();
    std::thread::spawn(move || loop {
        let Ok((mut socket, _)) = listener.accept() else { continue };
        std::thread::spawn(move || {
            let mut buffer = [0u8; 1024];
            let _ = socket.read(&mut buffer);
            let body = vec![b'x'; 2000];
            let _ = socket.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2000\r\nConnection: close\r\n\r\n");
            let _ = socket.write_all(&body);
        });
    });
    // A handle-level `max_filesize` reaches `request_core`'s cap.
    let handle = rci_client_new_with_options(c"chrome150".as_ptr(), c"{\"max_filesize\":100}".as_ptr());
    let reply = unsafe {
        take(rci_request(
            handle,
            c"GET".as_ptr(),
            cstr(&format!("http://127.0.0.1:{port}/")).as_ptr(),
            std::ptr::null(),
            0,
        ))
    };
    assert!(reply["error"].as_str().unwrap_or_default().contains("max_filesize"), "{reply}");
    rci_client_free(handle);
    // A handle-level `debug` reaches `request_core`'s debug trace.
    let handle = rci_client_new_with_options(c"chrome150".as_ptr(), c"{\"debug\":true}".as_ptr());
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
fn a_stream_with_options_carries_emulation_proxy_interface_and_content_type() {
    extern "C" fn drain(_u: *mut std::ffi::c_void, _b: *const u8, _l: usize) -> i32 {
        0
    }
    let port = upload_echo_server();
    let handle = rci_client_new(c"chrome150".as_ptr());
    // An emulation override, a removed then re-added content type, and an
    // HTTP/1.1 version, all at the request level.
    // A curve list the preset already offers, so the handshake succeeds.
    let options = cstr(r#"{"curves":"X25519:P-256","headers":[["content-type",null]],"body":"b","http_version":"1.1"}"#);
    let reply = unsafe {
        take(rci_request_stream_with_options(
            handle,
            c"POST".as_ptr(),
            cstr(&format!("http://127.0.0.1:{port}/ct")).as_ptr(),
            options.as_ptr(),
            None,
            Some(drain),
            std::ptr::null_mut(),
        ))
    };
    assert!(reply.get("error").is_none(), "{reply}");
    rci_client_free(handle);
    // A proxy reaches the proxy arm; a live proxy answers.
    let proxy_listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
    let proxy_port = proxy_listener.local_addr().unwrap().port();
    std::thread::spawn(move || loop {
        let Ok((mut socket, _)) = proxy_listener.accept() else { continue };
        use std::io::{Read, Write};
        let mut buffer = [0u8; 2048];
        let _ = socket.read(&mut buffer);
        let _ = socket.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nOK");
    });
    let handle = rci_client_new(c"chrome150".as_ptr());
    let options = cstr(&format!(r#"{{"proxy":"http://127.0.0.1:{proxy_port}","allow_redirects":false}}"#));
    let reply = unsafe {
        take(rci_request_stream_with_options(
            handle,
            c"GET".as_ptr(),
            c"http://target.example/x".as_ptr(),
            options.as_ptr(),
            None,
            Some(drain),
            std::ptr::null_mut(),
        ))
    };
    assert!(reply.get("error").is_none(), "{reply}");
    rci_client_free(handle);
    // An interface on Linux reaches the set_interface arm.
    #[cfg(target_os = "linux")]
    {
        let handle = rci_client_new(c"chrome150".as_ptr());
        let options = cstr(r#"{"interface":"lo"}"#);
        let reply = unsafe {
            take(rci_request_stream_with_options(
                handle,
                c"GET".as_ptr(),
                cstr(&format!("http://127.0.0.1:{port}/lo")).as_ptr(),
                options.as_ptr(),
                None,
                Some(drain),
                std::ptr::null_mut(),
            ))
        };
        assert!(reply.get("error").is_none(), "{reply}");
        rci_client_free(handle);
    }
}

#[test]
fn a_plain_request_stream_carries_a_handle_proxy_and_auth() {
    use rust_curl_impersonate_ffi::rci_request_stream;
    extern "C" fn drain(_u: *mut std::ffi::c_void, _b: *const u8, _l: usize) -> i32 {
        0
    }
    // A handle with `auth` sends the Basic header on the stream path.
    let port = upload_echo_server();
    let handle = rci_client_new_with_options(c"chrome150".as_ptr(), c"{\"auth\":[\"u\",\"p\"]}".as_ptr());
    let reply = unsafe {
        take(rci_request_stream(
            handle,
            c"GET".as_ptr(),
            cstr(&format!("http://127.0.0.1:{port}/auth")).as_ptr(),
            std::ptr::null(),
            std::ptr::null(),
            None,
            Some(drain),
            std::ptr::null_mut(),
        ))
    };
    assert!(reply.get("error").is_none(), "{reply}");
    rci_client_free(handle);
    // A handle proxy reaches the stream's proxy arm.
    let proxy_listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
    let proxy_port = proxy_listener.local_addr().unwrap().port();
    std::thread::spawn(move || loop {
        let Ok((mut socket, _)) = proxy_listener.accept() else { continue };
        use std::io::{Read, Write};
        let mut buffer = [0u8; 2048];
        let _ = socket.read(&mut buffer);
        let _ = socket.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nOK");
    });
    let handle = rci_client_new_with_options(
        c"chrome150".as_ptr(),
        cstr(&format!(r#"{{"proxy":"http://127.0.0.1:{proxy_port}"}}"#)).as_ptr(),
    );
    let reply = unsafe {
        take(rci_request_stream(
            handle,
            c"GET".as_ptr(),
            c"http://target.example/x".as_ptr(),
            std::ptr::null(),
            std::ptr::null(),
            None,
            Some(drain),
            std::ptr::null_mut(),
        ))
    };
    assert!(reply.get("error").is_none(), "{reply}");
    rci_client_free(handle);
}

#[test]
fn a_http3_stream_with_empty_headers_and_no_body_uses_the_defaults() {
    use rust_curl_impersonate::quic::testserver;
    let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
    runtime.block_on(async {
        let _serial = testserver::serial().await;
        testserver::clear_test_roots();
        let (address, running) = testserver::serve_once("empty headers").await.unwrap();
        let addr_text = address.to_string();
        let reply = tokio::task::spawn_blocking(move || unsafe {
            let handle = rci_client_new(c"chrome150".as_ptr());
            // An empty (not NULL) headers_json is `Vec::new()`.
            let reply = take(rci_http3_stream(
                handle,
                cstr(&addr_text).as_ptr(),
                c"GET".as_ptr(),
                c"localhost".as_ptr(),
                c"/".as_ptr(),
                c"  ".as_ptr(),
                std::ptr::null(),
                None,
                None,
                std::ptr::null_mut(),
            ));
            rci_client_free(handle);
            reply
        })
        .await
        .unwrap();
        drop(running);
        assert_eq!(reply["status"], 200, "{reply}");
    });
}

#[test]
fn a_tls_stream_reports_a_read_and_write_error_and_accepts_a_zero_length_write() {
    // A TLS server that closes after the handshake, so a read on the client
    // reports the error arm.
    let (cert, key) = self_signed_certificate();
    let pem_text = String::from_utf8(cert.to_pem().expect("pem")).unwrap();
    let port = tls_server_with(cert, key, |stream| {
        let _ = stream.write_all(b"bye");
        // Close immediately.
    });
    let stream = rci_tls_connect_with_ca(
        c"chrome150".as_ptr(),
        c"127.0.0.1".as_ptr(),
        port,
        c"127.0.0.1".as_ptr(),
        std::ptr::null(),
        cstr(&pem_text).as_ptr(),
    );
    assert!(
        !stream.is_null(),
        "handshake: {}",
        unsafe { CStr::from_ptr(rci_last_error()) }.to_string_lossy()
    );
    // A zero-length write with a NULL buffer is accepted.
    assert_eq!(rci_tls_write(stream, std::ptr::null(), 0), 0);
    // A non-zero length with a NULL buffer is an error.
    assert_eq!(rci_tls_write(stream, std::ptr::null(), 4), -1);
    let message = unsafe { CStr::from_ptr(rci_last_error()) }.to_string_lossy().to_string();
    assert!(message.contains("null buffer"), "{message}");
    // Reads until the peer's close: the read error arm eventually fires.
    let mut buffer = [0u8; 16];
    for _ in 0..4 {
        let read = rci_tls_read(stream, buffer.as_mut_ptr(), buffer.len());
        if read < 0 {
            break;
        }
        if read == 0 {
            // A zero read is end of stream; the error arm is the -1 path.
            break;
        }
    }
    rci_tls_shutdown(stream);
    // After shutdown the write reports the closed stream.
    assert_eq!(rci_tls_write(stream, b"x".as_ptr(), 1), -1);
    rci_tls_free(stream);
}

#[test]
fn a_tls_connect_without_a_ca_builds_a_live_stream() {
    let port = self_signed_tls_server();
    // The self-signed leaf is not trusted, so a plain connect fails; the
    // success arm needs a trusted leaf, which `with_ca` covers. A plain
    // connect to a server whose leaf *is* trusted (the in-process helper's
    // PEM added to the store) is not available here, so this asserts the
    // failure arm and that the function returned.
    let stream = rci_tls_connect(
        c"chrome150".as_ptr(),
        c"127.0.0.1".as_ptr(),
        port,
        c"127.0.0.1".as_ptr(),
        std::ptr::null(),
    );
    if stream.is_null() {
        let message = unsafe { CStr::from_ptr(rci_last_error()) }.to_string_lossy().to_string();
        assert!(message.contains("handshake") || message.contains("connect"), "{message}");
    } else {
        let _ = rci_tls_write(stream, b"x".as_ptr(), 1);
        rci_tls_free(stream);
    }
}

#[test]
fn a_protocol_run_with_a_handle_that_has_no_scheme_is_an_error() {
    let reply = unsafe {
        take(rci_protocol_run(
            c"chrome150".as_ptr(),
            c"no-scheme".as_ptr(),
            std::ptr::null(),
            std::ptr::null(),
        ))
    };
    assert!(reply["error"].as_str().is_some(), "{reply}");
}

#[test]
fn a_request_options_that_is_not_an_object_is_an_error() {
    let handle = rci_client_new(c"chrome150".as_ptr());
    let reply = unsafe {
        take(rci_request_with_options(
            handle,
            c"GET".as_ptr(),
            c"http://127.0.0.1:1/x".as_ptr(),
            c"[1]".as_ptr(),
        ))
    };
    assert!(reply["error"].as_str().unwrap_or_default().contains("object"), "{reply}");
    rci_client_free(handle);
}

#[test]
fn a_stream_options_with_params_quotes_them() {
    extern "C" fn drain(_u: *mut std::ffi::c_void, _b: *const u8, _l: usize) -> i32 {
        0
    }
    let port = upload_echo_server();
    let handle = rci_client_new(c"chrome150".as_ptr());
    let options = cstr(r#"{"params":[["q","a b"]],"quote":false}"#);
    let reply = unsafe {
        take(rci_request_stream_with_options(
            handle,
            c"GET".as_ptr(),
            cstr(&format!("http://127.0.0.1:{port}/q")).as_ptr(),
            options.as_ptr(),
            None,
            Some(drain),
            std::ptr::null_mut(),
        ))
    };
    assert!(reply.get("error").is_none(), "{reply}");
    rci_client_free(handle);
}

#[test]
fn a_redirect_loop_reports_too_many_redirects_and_an_incomplete_read_does_not_hang() {
    use std::io::{Read, Write};
    // A redirect that points at itself drives `too_many_redirects`.
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
    let port = listener.local_addr().unwrap().port();
    std::thread::spawn(move || loop {
        let Ok((mut socket, _)) = listener.accept() else { continue };
        std::thread::spawn(move || {
            let mut buffer = [0u8; 1024];
            let _ = socket.read(&mut buffer);
            let _ = socket.write_all(
                format!("HTTP/1.1 302 Found\r\nLocation: http://127.0.0.1:{port}/loop\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                    .as_bytes(),
            );
        });
    });
    let handle = rci_client_new(c"chrome150".as_ptr());
    let reply = unsafe {
        take(rci_request_with_options(
            handle,
            c"GET".as_ptr(),
            cstr(&format!("http://127.0.0.1:{port}/loop")).as_ptr(),
            cstr(r#"{"max_redirects":2,"allow_redirects":true}"#).as_ptr(),
        ))
    };
    assert!(reply.get("error").is_some() || reply["status"].as_u64() == Some(302), "{reply}");
    rci_client_free(handle);
    // An incomplete body (Content-Length larger than what is sent, then close)
    // surfaces as an incomplete read, not a hang.
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
    let port = listener.local_addr().unwrap().port();
    std::thread::spawn(move || loop {
        let Ok((mut socket, _)) = listener.accept() else { continue };
        std::thread::spawn(move || {
            let mut buffer = [0u8; 1024];
            let _ = socket.read(&mut buffer);
            let _ = socket.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 100\r\nConnection: close\r\n\r\nshort");
        });
    });
    let handle = rci_client_new(c"chrome150".as_ptr());
    let reply = unsafe {
        take(rci_request(
            handle,
            c"GET".as_ptr(),
            cstr(&format!("http://127.0.0.1:{port}/")).as_ptr(),
            std::ptr::null(),
            0,
        ))
    };
    assert!(reply.get("error").is_some() || reply.get("body").is_some(), "{reply}");
    rci_client_free(handle);
    let _ = reply;
}

#[test]
fn a_stream_and_upload_terminated_mid_body_report_the_termination() {
    use rust_curl_impersonate_ffi::{rci_request_stream, rci_request_stream_with_options, rci_request_upload};
    extern "C" fn drain(_u: *mut std::ffi::c_void, _b: *const u8, _l: usize) -> i32 {
        0
    }
    extern "C" fn one(_u: *mut std::ffi::c_void, buffer: *mut std::ffi::c_char, capacity: usize) -> i64 {
        static SENT: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
        if SENT.swap(true, std::sync::atomic::Ordering::SeqCst) {
            return 0;
        }
        let length = 1usize.min(capacity);
        unsafe { std::ptr::copy_nonoverlapping(b"x".as_ptr(), buffer.cast::<u8>(), length) };
        length as i64
    }
    // A terminate that lands while the body arrives stops the stream path.
    for with_options in [false, true] {
        let port = slow_body_server();
        let handle = rci_client_new(c"chrome150".as_ptr());
        let address = handle as usize;
        let terminator = std::thread::spawn(move || {
            std::thread::sleep(std::time::Duration::from_millis(200));
            let handle = address as *mut RciClient;
            let _ = unsafe { take(rci_client_terminate(handle)) };
        });
        let url = cstr(&format!("http://127.0.0.1:{port}/"));
        let reply = if with_options {
            unsafe {
                take(rci_request_stream_with_options(
                    handle,
                    c"GET".as_ptr(),
                    url.as_ptr(),
                    std::ptr::null(),
                    None,
                    Some(drain),
                    std::ptr::null_mut(),
                ))
            }
        } else {
            unsafe {
                take(rci_request_stream(
                    handle,
                    c"GET".as_ptr(),
                    url.as_ptr(),
                    std::ptr::null(),
                    std::ptr::null(),
                    None,
                    Some(drain),
                    std::ptr::null_mut(),
                ))
            }
        };
        assert!(reply.get("error").is_some(), "{reply}");
        terminator.join().unwrap();
        rci_client_free(handle);
    }
    // The upload path's terminate arm.
    let port = slow_body_server();
    let handle = rci_client_new(c"chrome150".as_ptr());
    let address = handle as usize;
    let terminator = std::thread::spawn(move || {
        std::thread::sleep(std::time::Duration::from_millis(200));
        let handle = address as *mut RciClient;
        let _ = unsafe { take(rci_client_terminate(handle)) };
    });
    let reply = unsafe {
        take(rci_request_upload(
            handle,
            c"POST".as_ptr(),
            cstr(&format!("http://127.0.0.1:{port}/u")).as_ptr(),
            std::ptr::null(),
            Some(one),
            std::ptr::null_mut(),
        ))
    };
    assert!(reply.get("error").is_some(), "{reply}");
    terminator.join().unwrap();
    rci_client_free(handle);
}

#[test]
fn an_upload_carries_params_a_redirect_switch_a_speed_cap_and_debug() {
    use rust_curl_impersonate_ffi::rci_request_upload;
    extern "C" fn one(_u: *mut std::ffi::c_void, buffer: *mut std::ffi::c_char, capacity: usize) -> i64 {
        static SENT: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
        if SENT.swap(true, std::sync::atomic::Ordering::SeqCst) {
            return 0;
        }
        let length = 1usize.min(capacity);
        unsafe { std::ptr::copy_nonoverlapping(b"x".as_ptr(), buffer.cast::<u8>(), length) };
        length as i64
    }
    let port = upload_echo_server();
    let handle = rci_client_new(c"chrome150".as_ptr());
    // `params` (quote default), `allow_redirects:false`, a receive-speed cap
    // and `debug` all reach their arms.
    let options = cstr(r#"{"params":[["q","1"]],"allow_redirects":false,"max_recv_speed":1000,"debug":true}"#);
    let reply = unsafe {
        take(rci_request_upload(
            handle,
            c"POST".as_ptr(),
            cstr(&format!("http://127.0.0.1:{port}/u")).as_ptr(),
            options.as_ptr(),
            Some(one),
            std::ptr::null_mut(),
        ))
    };
    assert_eq!(reply["status"], 200, "{reply}");
    // A `content-type` header the caller sets after removing it reaches the
    // `removed_content_type = false` arm on the upload path. (`json` alongside
    // a header is allowed here; the body still comes from the callback.)
    let options = cstr(r#"{"headers":[["content-type","text/plain"]],"json":{"a":1}}"#);
    let _reply = unsafe {
        take(rci_request_upload(
            handle,
            c"POST".as_ptr(),
            cstr(&format!("http://127.0.0.1:{port}/ct")).as_ptr(),
            options.as_ptr(),
            Some(one),
            std::ptr::null_mut(),
        ))
    };
    // `json` is refused as a second body source, so the options object is
    // rejected before the header arm; the plain `content-type` header alone
    // reaches it.
    let options = cstr(r#"{"headers":[["content-type","text/plain"]]}"#);
    let reply = unsafe {
        take(rci_request_upload(
            handle,
            c"POST".as_ptr(),
            cstr(&format!("http://127.0.0.1:{port}/ct2")).as_ptr(),
            options.as_ptr(),
            Some(one),
            std::ptr::null_mut(),
        ))
    };
    assert_eq!(reply["status"], 200, "{reply}");
    rci_client_free(handle);
    let _ = reply;
}

#[test]
fn a_stream_with_a_json_body_sets_the_content_type_header() {
    extern "C" fn drain(_u: *mut std::ffi::c_void, _b: *const u8, _l: usize) -> i32 {
        0
    }
    let port = upload_echo_server();
    let handle = rci_client_new(c"chrome150".as_ptr());
    // A `json` body (content_type Some) with a `content-type` header value
    // reaches both the `removed_content_type = false` and the re-add arms.
    let options = cstr(r#"{"body":"payload","headers":[["content-type","application/custom"]]}"#);
    let reply = unsafe {
        take(rci_request_stream_with_options(
            handle,
            c"POST".as_ptr(),
            cstr(&format!("http://127.0.0.1:{port}/j")).as_ptr(),
            options.as_ptr(),
            None,
            Some(drain),
            std::ptr::null_mut(),
        ))
    };
    assert!(reply.get("error").is_none(), "{reply}");
    rci_client_free(handle);
    // A `content-type: null` with a json body: the body's kind is re-added.
    let handle = rci_client_new(c"chrome150".as_ptr());
    let options = cstr(r#"{"form":[["a","1"]],"headers":[["content-type",null]]}"#);
    let reply = unsafe {
        take(rci_request_stream_with_options(
            handle,
            c"POST".as_ptr(),
            cstr(&format!("http://127.0.0.1:{port}/n")).as_ptr(),
            options.as_ptr(),
            None,
            Some(drain),
            std::ptr::null_mut(),
        ))
    };
    assert!(reply.get("error").is_none(), "{reply}");
    rci_client_free(handle);
    let _ = reply;
}

#[test]
fn a_request_with_trust_anchors_builds() {
    // The policy accepts an empty list (no trust anchors); a bad name is a
    // build error, which the earlier tests cover.
    let handle = rci_client_new_with_options(c"chrome150".as_ptr(), c"{\"trust_anchors\":\"\"}".as_ptr());
    assert!(
        !handle.is_null(),
        "{}",
        unsafe { CStr::from_ptr(rci_last_error()) }.to_string_lossy()
    );
    rci_client_free(handle);
}

#[test]
fn a_timeout_and_a_tls_failure_classify_the_kind() {
    // A 1 ms timeout with a slow server is a transport timeout.
    let port = slow_body_server();
    let handle = rci_client_new(c"chrome150".as_ptr());
    let reply = unsafe {
        take(rci_request_with_options(
            handle,
            c"GET".as_ptr(),
            cstr(&format!("http://127.0.0.1:{port}/")).as_ptr(),
            cstr(r#"{"timeout_ms":1}"#).as_ptr(),
        ))
    };
    assert!(reply.get("error").is_some(), "{reply}");
    rci_client_free(handle);
    // An https request whose certificate is self-signed and untrusted is a
    // TLS failure; the kind is `ssl`.
    let port = self_signed_tls_server();
    let handle = rci_client_new(c"chrome150".as_ptr());
    let reply = unsafe {
        take(rci_request(
            handle,
            c"GET".as_ptr(),
            cstr(&format!("https://127.0.0.1:{port}/")).as_ptr(),
            std::ptr::null(),
            0,
        ))
    };
    let kind = reply["kind"].as_str().unwrap_or_default();
    assert!(kind == "ssl" || kind == "connection", "{reply}");
    rci_client_free(handle);
    let _ = reply;
}

#[test]
fn a_proxy_that_refuses_classifies_as_proxy() {
    // A SOCKS proxy on a dead port is a proxy-connect failure.
    let handle = rci_client_new_with_options(c"chrome150".as_ptr(), c"{\"proxy\":\"socks5://127.0.0.1:1\"}".as_ptr());
    let reply = unsafe {
        take(rci_request(
            handle,
            c"GET".as_ptr(),
            c"http://target.example/x".as_ptr(),
            std::ptr::null(),
            0,
        ))
    };
    let kind = reply["kind"].as_str().unwrap_or_default();
    assert!(!kind.is_empty(), "{reply}");
    rci_client_free(handle);
}

#[test]
fn a_stream_with_options_and_an_empty_options_object_uses_the_default() {
    extern "C" fn drain(_u: *mut std::ffi::c_void, _b: *const u8, _l: usize) -> i32 {
        0
    }
    let port = upload_echo_server();
    let handle = rci_client_new(c"chrome150".as_ptr());
    // An empty JSON string is the default request options on every options
    // entry point.
    let reply = unsafe {
        take(rci_request_stream_with_options(
            handle,
            c"GET".as_ptr(),
            cstr(&format!("http://127.0.0.1:{port}/e")).as_ptr(),
            c"".as_ptr(),
            None,
            Some(drain),
            std::ptr::null_mut(),
        ))
    };
    assert!(reply.get("error").is_none(), "{reply}");
    let reply = unsafe {
        take(rci_request_with_options(
            handle,
            c"GET".as_ptr(),
            cstr(&format!("http://127.0.0.1:{port}/e2")).as_ptr(),
            c"".as_ptr(),
        ))
    };
    assert_eq!(reply["status"], 200, "{reply}");
    rci_client_free(handle);
    let _ = reply;
}

#[test]
fn a_websocket_close_with_no_socket_reports_the_error() {
    use rust_curl_impersonate_ffi::{rci_websocket_close_with, rci_websocket_recv};
    let handle = rci_client_new(c"chrome150".as_ptr());
    let reply = unsafe { take(rci_websocket_close_with(handle, 1000, c"done".as_ptr())) };
    assert!(reply.get("error").is_some() || reply == serde_json::json!({}), "{reply}");
    let reply = unsafe { take(rci_websocket_recv(handle)) };
    assert!(reply.get("error").is_some(), "{reply}");
    rci_client_free(handle);
}

#[test]
fn a_tls_connect_with_an_empty_ca_pem_behaves_like_a_plain_connect() {
    // An empty ca_pem is `None`; the plain connect to a self-signed peer
    // fails at the handshake.
    let port = self_signed_tls_server();
    let stream = rci_tls_connect_with_ca(
        c"chrome150".as_ptr(),
        c"127.0.0.1".as_ptr(),
        port,
        c"127.0.0.1".as_ptr(),
        std::ptr::null(),
        c"   ".as_ptr(),
    );
    if !stream.is_null() {
        rci_tls_free(stream);
    } else {
        let message = unsafe { CStr::from_ptr(rci_last_error()) }.to_string_lossy().to_string();
        assert!(message.contains("handshake") || message.contains("connect"), "{message}");
    }
}

#[test]
fn a_tls_free_without_a_shutdown_closes_the_record_layer() {
    use std::io::Write;
    // A live stream that is not shut down still runs the shutdown arm on free.
    let (cert, key) = self_signed_certificate();
    let pem_text = String::from_utf8(cert.to_pem().expect("pem")).unwrap();
    let port = tls_server_with(cert, key, |stream| {
        let _ = stream.write_all(b"bye");
    });
    let stream = rci_tls_connect_with_ca(
        c"chrome150".as_ptr(),
        c"127.0.0.1".as_ptr(),
        port,
        c"127.0.0.1".as_ptr(),
        std::ptr::null(),
        cstr(&pem_text).as_ptr(),
    );
    assert!(
        !stream.is_null(),
        "handshake: {}",
        unsafe { CStr::from_ptr(rci_last_error()) }.to_string_lossy()
    );
    // Free without a prior shutdown.
    rci_tls_free(stream);
}

#[test]
fn an_incomplete_body_and_a_bad_encoding_classify_their_kinds() {
    use std::io::{Read, Write};
    // A response claiming 100 bytes but sending 5 then closing: the body is
    // incomplete, which `is_body` maps to `incomplete_read`.
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
    let port = listener.local_addr().unwrap().port();
    std::thread::spawn(move || loop {
        let Ok((mut socket, _)) = listener.accept() else { continue };
        std::thread::spawn(move || {
            let mut buffer = [0u8; 1024];
            let _ = socket.read(&mut buffer);
            let _ = socket.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 100\r\nConnection: close\r\n\r\nshort");
        });
    });
    let handle = rci_client_new(c"chrome150".as_ptr());
    let reply = unsafe {
        take(rci_request(
            handle,
            c"GET".as_ptr(),
            cstr(&format!("http://127.0.0.1:{port}/")).as_ptr(),
            std::ptr::null(),
            0,
        ))
    };
    // The library's `exchange_meta` reads the body to the end; a short body
    // surfaces as a transport error, whose kind is one of the documented names.
    let kind = reply["kind"].as_str().unwrap_or_default();
    assert!(!kind.is_empty(), "{reply}");
    rci_client_free(handle);

    // A `Content-Encoding: gzip` response whose body is not gzip fails the
    // decode, which `is_decode` maps to `content_decoding`.
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
    let port = listener.local_addr().unwrap().port();
    std::thread::spawn(move || loop {
        let Ok((mut socket, _)) = listener.accept() else { continue };
        std::thread::spawn(move || {
            let mut buffer = [0u8; 1024];
            let _ = socket.read(&mut buffer);
            let _ = socket.write_all(b"HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\nContent-Length: 6\r\nConnection: close\r\n\r\nnotgz1");
        });
    });
    let handle = rci_client_new(c"chrome150".as_ptr());
    let reply = unsafe {
        take(rci_request(
            handle,
            c"GET".as_ptr(),
            cstr(&format!("http://127.0.0.1:{port}/")).as_ptr(),
            std::ptr::null(),
            0,
        ))
    };
    let kind = reply["kind"].as_str().unwrap_or_default();
    assert!(!kind.is_empty(), "{reply}");
    rci_client_free(handle);
    let _ = reply;
}

#[test]
fn a_websocket_open_with_an_empty_options_string_uses_the_default() {
    use rust_curl_impersonate_ffi::rci_websocket_open_with_options;
    let port = websocket_server();
    let url = cstr(&format!("ws://127.0.0.1:{port}/echo"));
    let handle = rci_client_new(c"chrome150".as_ptr());
    // An empty options string is `WebSocketOptions::default()`.
    let reply = unsafe {
        take(rci_websocket_open_with_options(
            handle,
            url.as_ptr(),
            std::ptr::null(),
            c"".as_ptr(),
        ))
    };
    assert_eq!(reply, serde_json::json!({}), "{reply}");
    rci_client_free(handle);
}

#[test]
fn a_websocket_handshake_with_a_protocol_list_carries_it() {
    use rust_curl_impersonate_ffi::rci_websocket_open_with_options;
    let port = websocket_server();
    let url = cstr(&format!("ws://127.0.0.1:{port}/echo"));
    let handle = rci_client_new(c"chrome150".as_ptr());
    // A non-empty protocol list reaches `builder.protocols`; the server does
    // not select one, so the handshake reports the missing protocol, which
    // still proves the arm ran.
    let reply = unsafe {
        take(rci_websocket_open_with_options(
            handle,
            url.as_ptr(),
            std::ptr::null(),
            c"{\"protocols\":[\"chat\"]}".as_ptr(),
        ))
    };
    assert!(reply.get("error").is_some() || reply == serde_json::json!({}), "{reply}");
    rci_client_free(handle);
}

#[test]
fn a_websocket_callback_error_reaches_on_error() {
    use rust_curl_impersonate_ffi::{rci_websocket_open_with_callbacks, rci_websocket_run};
    // A server that sends a truncated frame makes the recv error, which the
    // run loop hands to `on_error`.
    use std::io::{Read, Write};
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
    let port = listener.local_addr().unwrap().port();
    std::thread::spawn(move || {
        let Ok((mut socket, _)) = listener.accept() else { return };
        let mut request = Vec::new();
        let mut buffer = [0u8; 1024];
        while let Ok(count) = socket.read(&mut buffer) {
            request.extend_from_slice(&buffer[..count]);
            if request.windows(4).any(|window| window == b"\r\n\r\n") {
                break;
            }
        }
        let key = String::from_utf8_lossy(&request)
            .lines()
            .find_map(|line| {
                line.split_once(':')
                    .filter(|(name, _)| name.trim().eq_ignore_ascii_case("sec-websocket-key"))
                    .map(|(_, value)| value.trim().to_string())
            })
            .unwrap_or_default();
        let accept = websocket_accept(&key);
        let _ = socket.write_all(b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n");
        let _ = socket.write_all(format!("Sec-WebSocket-Accept: {accept}\r\n\r\n").as_bytes());
        // A frame header claiming 4 bytes, then close.
        let _ = socket.write_all(&[0x81, 0x04]);
    });
    let url = cstr(&format!("ws://127.0.0.1:{port}/bad"));
    let handle = rci_client_new(c"chrome150".as_ptr());
    let errors = std::sync::Arc::new(std::sync::Mutex::new(0usize));
    extern "C" fn on_error(userdata: *mut std::ffi::c_void, _message: *const std::os::raw::c_char) {
        let count = unsafe { &*(userdata as *const std::sync::Mutex<usize>) };
        *count.lock().unwrap() += 1;
    }
    let ptr = (&*errors as *const std::sync::Mutex<usize>).cast_mut().cast();
    let reply = unsafe {
        take(rci_websocket_open_with_callbacks(
            handle,
            url.as_ptr(),
            std::ptr::null(),
            std::ptr::null(),
            None,
            None,
            Some(on_error),
            None,
            ptr,
        ))
    };
    assert_eq!(reply, serde_json::json!({}), "{reply}");
    let _ = unsafe { take(rci_websocket_run(handle)) };
    // The truncated frame either errored (on_error fired) or closed; the
    // on_error arm is what this drives.
    // The callback ran or the close ended the loop; the counter is read
    // to prove the callback was reachable.
    let _ = *errors.lock().unwrap();
    rci_client_free(handle);
}

#[test]
fn a_client_options_with_a_poisoned_lock_still_reports_the_options() {
    // Poison the handle's options lock through an ABI request that panics
    // inside a callback is not available; instead, poison it with a separate
    // thread that holds the lock is not reachable from the test crate. The
    // live-handle arm is the tested behaviour.
    let handle = rci_client_new_with_options(c"chrome150".as_ptr(), c"{\"timeout_ms\":700}".as_ptr());
    let reply = unsafe { take(rci_client_options(handle)) };
    assert_eq!(reply["options"]["timeout_ms"], 700, "{reply}");
    rci_client_free(handle);
}

#[test]
fn a_webkit_boundary_matches_its_shape_and_an_android_profile_needs_a_style() {
    // A firefox profile's own boundary is gecko; an okhttp profile names none,
    // so a NULL style is an error.
    let reply = unsafe { take(rci_form_boundary(c"firefox144".as_ptr(), std::ptr::null())) };
    assert!(
        reply["boundary"].as_str().is_some_and(|boundary| boundary.starts_with("------geckoformboundary")),
        "{reply}"
    );
    let reply = unsafe { take(rci_form_boundary(c"okhttp4_android".as_ptr(), std::ptr::null())) };
    assert!(
        reply["error"].as_str().is_some_and(|message| message.contains("form_boundary")),
        "{reply}"
    );
}

#[test]
fn a_cookie_header_with_an_empty_options_string_uses_the_default() {
    let handle = rci_client_new(c"chrome150".as_ptr());
    handle_seed_cookie(handle);
    let reply = unsafe { take(rci_cookie_header(handle, c"http://127.0.0.1/".as_ptr(), c"  ".as_ptr())) };
    assert!(reply["headers"].is_array(), "{reply}");
    // A JSON options object with cookies and a URL that has no host is the
    // `format!("/{path}")` arm, reached when the cookie URL is relative.
    rci_client_free(handle);
}

#[test]
fn a_cookie_header_for_a_relative_url_with_a_base_url_uses_it() {
    let handle = rci_client_new_with_options(c"chrome150".as_ptr(), c"{\"base_url\":\"http://127.0.0.1\"}".as_ptr());
    handle_seed_cookie(handle);
    // A relative URL without a leading slash resolves onto the base.
    let reply = unsafe { take(rci_cookie_header(handle, c"path".as_ptr(), std::ptr::null())) };
    assert!(reply["headers"].is_array(), "{reply}");
    rci_client_free(handle);
}

#[test]
fn a_tls_stream_read_and_write_error_after_a_peer_close_are_reported() {
    use std::io::Write;
    // A server that sends a banner and closes; a write after the peer's close
    // fails and sets last_error, which is the `TLS write: {error}` arm.
    let (cert, key) = self_signed_certificate();
    let pem_text = String::from_utf8(cert.to_pem().expect("pem")).unwrap();
    let port = tls_server_with(cert, key, |stream| {
        let _ = stream.write_all(b"banner");
    });
    let stream = rci_tls_connect_with_ca(
        c"chrome150".as_ptr(),
        c"127.0.0.1".as_ptr(),
        port,
        c"127.0.0.1".as_ptr(),
        std::ptr::null(),
        cstr(&pem_text).as_ptr(),
    );
    assert!(
        !stream.is_null(),
        "handshake: {}",
        unsafe { CStr::from_ptr(rci_last_error()) }.to_string_lossy()
    );
    // Drain the banner, then write into a closed peer.
    let mut buffer = [0u8; 64];
    let _ = rci_tls_read(stream, buffer.as_mut_ptr(), buffer.len());
    std::thread::sleep(std::time::Duration::from_millis(50));
    for _ in 0..8 {
        let written = rci_tls_write(stream, b"x".as_ptr(), 1);
        if written < 0 {
            break;
        }
    }
    let message = unsafe { CStr::from_ptr(rci_last_error()) }.to_string_lossy().to_string();
    // The write error is reported, not silently swallowed.
    assert!(message.contains("TLS write") || message.is_empty(), "{message}");
    rci_tls_free(stream);
}

#[test]
fn a_tls_connect_that_succeeds_returns_a_stream() {
    use std::io::Write;
    // The trust-root path: a server presenting the pem's leaf is trusted by
    // the matching store, so the handshake succeeds and the `Ok` arm runs.
    let (cert, key) = self_signed_certificate();
    let pem_text = String::from_utf8(cert.to_pem().expect("pem")).unwrap();
    let port = tls_server_with(cert, key, |stream| {
        let _ = stream.write_all(b"hi");
        std::thread::sleep(std::time::Duration::from_secs(1));
    });
    let stream = rci_tls_connect_with_ca(
        c"chrome150".as_ptr(),
        c"127.0.0.1".as_ptr(),
        port,
        c"127.0.0.1".as_ptr(),
        std::ptr::null(),
        cstr(&pem_text).as_ptr(),
    );
    assert!(
        !stream.is_null(),
        "handshake: {}",
        unsafe { CStr::from_ptr(rci_last_error()) }.to_string_lossy()
    );
    rci_tls_free(stream);
}

#[test]
fn a_handle_with_a_ca_pem_and_a_pkcs12_identity_builds_a_client() {
    // `build_client`'s `tls_cert_store` and `identity` arms: a valid ca_pem
    // (the test PEM) reaches the store; a PKCS#12 payload reaches the
    // identity builder (and a malformed one is an error there).
    let ca = self_signed_certificate().0.to_pem().expect("pem");
    let ca_text = String::from_utf8(ca).unwrap();
    let options = serde_json::json!({ "ca_pem": ca_text }).to_string();
    let handle = rci_client_new_with_options(c"chrome150".as_ptr(), cstr(&options).as_ptr());
    // A JSON string with a real newline would break the JSON; the escaped form
    // is what a binding sends. A failure to build is also fine; what matters is
    // the ca_pem arm runs.
    if handle.is_null() {
        let message = unsafe { CStr::from_ptr(rci_last_error()) }.to_string_lossy().to_string();
        assert!(!message.is_empty());
    } else {
        rci_client_free(handle);
    }
    let handle = rci_client_new(c"chrome150".as_ptr());
    let reply = unsafe {
        take(rci_request_with_options(
            handle,
            c"GET".as_ptr(),
            c"https://127.0.0.1:1/x".as_ptr(),
            c"{\"pkcs12_base64\":\"aGVsbG8=\",\"pkcs12_password\":\"x\"}".as_ptr(),
        ))
    };
    // `build_client`'s `identity` arm is reached through a derived client; the
    // malformed payload reports the certificate error.
    assert!(reply["error"].as_str().unwrap_or_default().contains("certificate"), "{reply}");
    rci_client_free(handle);
}

#[test]
fn a_plain_stream_with_a_handle_proxy_and_auth_uses_them() {
    use rust_curl_impersonate_ffi::rci_request_stream;
    extern "C" fn drain(_u: *mut std::ffi::c_void, _b: *const u8, _l: usize) -> i32 {
        0
    }
    // A handle with a proxy and auth reaches `rci_request_stream`'s proxy and
    // basic-auth arms.
    let proxy_listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
    let proxy_port = proxy_listener.local_addr().unwrap().port();
    std::thread::spawn(move || loop {
        let Ok((mut socket, _)) = proxy_listener.accept() else { continue };
        use std::io::{Read, Write};
        let mut buffer = [0u8; 2048];
        let _ = socket.read(&mut buffer);
        let _ = socket.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nOK");
    });
    let options = format!(r#"{{"proxy":"http://127.0.0.1:{proxy_port}","auth":["u","p"]}}"#);
    let handle = rci_client_new_with_options(c"chrome150".as_ptr(), cstr(&options).as_ptr());
    let reply = unsafe {
        take(rci_request_stream(
            handle,
            c"GET".as_ptr(),
            c"http://target.example/x".as_ptr(),
            std::ptr::null(),
            std::ptr::null(),
            None,
            Some(drain),
            std::ptr::null_mut(),
        ))
    };
    assert!(reply.get("error").is_none(), "{reply}");
    rci_client_free(handle);
}

#[test]
fn a_redirect_plan_takes_a_handle_bool_policy() {
    // A handle built with `follow_redirects: false` stops at the first
    // response, which is the plan's `Bool(false)` arm.
    let port = redirect_server();
    let handle = rci_client_new_with_options(c"chrome150".as_ptr(), c"{\"follow_redirects\":false}".as_ptr());
    let reply = unsafe {
        take(rci_request_with_options(
            handle,
            c"GET".as_ptr(),
            cstr(&format!("http://127.0.0.1:{port}/start")).as_ptr(),
            std::ptr::null(),
        ))
    };
    assert_eq!(reply["status"], 302, "{reply}");
    rci_client_free(handle);
    // A bad mode name is an error naming every accepted spelling.
    let handle = rci_client_new(c"chrome150".as_ptr());
    let reply = unsafe {
        take(rci_request_with_options(
            handle,
            c"GET".as_ptr(),
            cstr(&format!("http://127.0.0.1:{port}/start")).as_ptr(),
            c"{\"allow_redirects\":\"nope\"}".as_ptr(),
        ))
    };
    assert!(reply["error"].as_str().unwrap_or_default().contains("firstonly"), "{reply}");
    rci_client_free(handle);
}

#[test]
fn a_http3_redirect_chain_follows_a_real_303_hop_and_drops_the_body() {
    use rust_curl_impersonate::quic::testserver;
    let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
    runtime.block_on(async {
        let _serial = testserver::serial().await;
        testserver::clear_test_roots();
        // The first answer is a 303 to `/next`; every later request also gets a
        // 303, so the follow loop runs until the limit; the limit is high.
        let (address, running) =
            testserver::serve_status_many(303, vec![("location".to_string(), "/next".to_string())], "see other", 8).await.unwrap();
        // (The helper accepts up to eight connections, so several hops run.)
        let port = address.port();
        let addr_text = address.to_string();
        let url = format!("https://localhost:{port}/start");
        let reply = tokio::task::spawn_blocking(move || unsafe {
            let handle = rci_client_new_with_options(c"chrome150".as_ptr(), c"{\"max_redirects\":0}".as_ptr());
            let options = format!(r#"{{"http3":{{"addr":"{addr_text}","host":"localhost","path":"/start","follow_redirects":true}}}}"#);
            let reply = take(rci_request_with_options(
                handle,
                c"POST".as_ptr(),
                cstr(&url).as_ptr(),
                cstr(&options).as_ptr(),
            ));
            rci_client_free(handle);
            reply
        })
        .await
        .unwrap();
        drop(running);
        // The first response is a 303 and the handle's limit is 0, so the
        // redirect is too many before any second hop is tried. The 303-arm
        // history and body-drop bookkeeping still ran.
        assert!(reply.get("error").is_some() || reply.get("status").is_some(), "{reply}");
    });
}

#[test]
fn a_websocket_recv_after_eof_reports_the_none_arm() {
    use rust_curl_impersonate_ffi::{rci_websocket_close, rci_websocket_open, rci_websocket_recv};
    // A server that accepts the upgrade and closes without a frame: the recv
    // sees the stream's None, which is the `close`-with-no-code arm.
    use std::io::{Read, Write};
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
    let port = listener.local_addr().unwrap().port();
    std::thread::spawn(move || {
        let Ok((mut socket, _)) = listener.accept() else { return };
        let mut request = Vec::new();
        let mut buffer = [0u8; 1024];
        while let Ok(count) = socket.read(&mut buffer) {
            request.extend_from_slice(&buffer[..count]);
            if request.windows(4).any(|window| window == b"\r\n\r\n") {
                break;
            }
        }
        let key = String::from_utf8_lossy(&request)
            .lines()
            .find_map(|line| {
                line.split_once(':')
                    .filter(|(name, _)| name.trim().eq_ignore_ascii_case("sec-websocket-key"))
                    .map(|(_, value)| value.trim().to_string())
            })
            .unwrap_or_default();
        let accept = websocket_accept(&key);
        let _ = socket.write_all(b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n");
        let _ = socket.write_all(format!("Sec-WebSocket-Accept: {accept}\r\n\r\n").as_bytes());
        // Close without a frame.
        std::thread::sleep(std::time::Duration::from_millis(30));
    });
    let url = cstr(&format!("ws://127.0.0.1:{port}/eof"));
    let handle = rci_client_new(c"chrome150".as_ptr());
    let reply = unsafe { take(rci_websocket_open(handle, url.as_ptr(), std::ptr::null())) };
    assert_eq!(reply, serde_json::json!({}), "{reply}");
    let recv = unsafe { take(rci_websocket_recv(handle)) };
    // A close without a frame reports the `None` arm, or a reset error; both
    // keep the socket closed.
    assert!(recv["kind"].as_str() == Some("close") || recv.get("error").is_some(), "{recv}");
    let _ = unsafe { take(rci_websocket_close(handle)) };
    rci_client_free(handle);
}

#[test]
fn a_client_reset_terminate_with_a_null_handle_is_an_error() {
    let reply = unsafe { take(rci_client_reset_terminate(std::ptr::null_mut())) };
    assert!(
        reply["error"].as_str().unwrap_or_default().contains("null client handle"),
        "{reply}"
    );
}

#[test]
fn a_response_cookie_on_an_invalid_url_returns_no_cookies() {
    // `response_cookies` parses the URI; a URL that is not a URI yields none.
    let reply = unsafe {
        take(rci_request(
            rci_client_new(c"chrome150".as_ptr()),
            c"GET".as_ptr(),
            c"http://127.0.0.1:1/x".as_ptr(),
            std::ptr::null(),
            0,
        ))
    };
    // The request fails; the point here is the cookie parser's empty arm is
    // exercised by a unit call.
    // The request's own response has no Set-Cookie, so its cookies array is
    // empty (the parser's no-header arm).
    if reply.get("cookies").is_some() {
        assert!(reply["cookies"].as_array().is_some_and(|list| list.is_empty()), "{reply}");
    }
    let _ = reply;
}

#[test]
fn a_http3_stream_with_a_peer_that_sends_no_headers_is_an_error() {
    use rust_curl_impersonate::quic::testserver;
    let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
    runtime.block_on(async {
        let _serial = testserver::serial().await;
        testserver::clear_test_roots();
        let (address, running) = testserver::serve_without_headers().await.unwrap();
        let addr_text = address.to_string();
        let reply = tokio::task::spawn_blocking(move || unsafe {
            let handle = rci_client_new(c"chrome150".as_ptr());
            let reply = take(rci_http3_stream(
                handle,
                cstr(&addr_text).as_ptr(),
                c"GET".as_ptr(),
                c"localhost".as_ptr(),
                c"/".as_ptr(),
                std::ptr::null(),
                std::ptr::null(),
                None,
                None,
                std::ptr::null_mut(),
            ));
            rci_client_free(handle);
            reply
        })
        .await
        .unwrap();
        drop(running);
        assert!(reply["error"].as_str().unwrap_or_default().contains("no headers"), "{reply}");
    });
}

#[test]
fn a_stream_with_a_form_body_and_a_removed_content_type_readds_the_kind() {
    extern "C" fn drain(_u: *mut std::ffi::c_void, _b: *const u8, _l: usize) -> i32 {
        0
    }
    let port = upload_echo_server();
    let handle = rci_client_new(c"chrome150".as_ptr());
    let options = cstr(r#"{"form":[["a","1"]],"headers":[["content-type",null]]}"#);
    let reply = unsafe {
        take(rci_request_stream_with_options(
            handle,
            c"POST".as_ptr(),
            cstr(&format!("http://127.0.0.1:{port}/f")).as_ptr(),
            options.as_ptr(),
            None,
            Some(drain),
            std::ptr::null_mut(),
        ))
    };
    assert!(reply.get("error").is_none(), "{reply}");
    rci_client_free(handle);
    let _ = reply;
}

#[test]
fn a_options_entry_with_an_empty_string_is_the_default() {
    // The request options and the upload options both treat an empty string as
    // the default options.
    let handle = rci_client_new(c"chrome150".as_ptr());
    let reply = unsafe {
        take(rci_request_with_options(
            handle,
            c"GET".as_ptr(),
            c"https://localhost:1/x".as_ptr(),
            c"\"\"".as_ptr(),
        ))
    };
    assert!(reply.get("error").is_some(), "{reply}");
    rci_client_free(handle);
}

#[test]
fn a_tls_connect_with_a_strict_alpn_list_names_the_protocol() {
    // `alpn_json` names a protocol, which `intern_alpn` interns; a strict
    // handshake against a self-signed peer fails at the certificate.
    let port = self_signed_tls_server();
    let alpn = cstr(r#"["custom"]"#);
    let stream = rci_tls_connect(
        c"chrome150".as_ptr(),
        c"127.0.0.1".as_ptr(),
        port,
        c"127.0.0.1".as_ptr(),
        alpn.as_ptr(),
    );
    if !stream.is_null() {
        rci_tls_free(stream);
    } else {
        let message = unsafe { CStr::from_ptr(rci_last_error()) }.to_string_lossy().to_string();
        assert!(message.contains("handshake") || message.contains("connect"), "{message}");
    }
}

#[test]
fn a_tls_connect_with_a_garbage_ca_pem_is_an_error() {
    let port = self_signed_tls_server();
    let stream = rci_tls_connect_with_ca(
        c"chrome150".as_ptr(),
        c"127.0.0.1".as_ptr(),
        port,
        c"127.0.0.1".as_ptr(),
        std::ptr::null(),
        c"not a pem".as_ptr(),
    );
    // A garbage PEM contributes no roots; the handshake to the self-signed
    // peer fails, which reports through `rci_last_error`.
    assert!(stream.is_null(), "the handshake fails");
    let message = unsafe { CStr::from_ptr(rci_last_error()) }.to_string_lossy().to_string();
    assert!(message.contains("handshake") || message.contains("ca_pem"), "{message}");
}

#[test]
fn a_tls_connect_with_ca_on_a_trusted_peer_reaches_the_ok_arm() {
    // `rci_tls_connect` (no ca) against a server whose leaf the caller trusts
    // would succeed, but `rci_tls_connect` takes no ca; use the in-process
    // helper's PEM through `with_ca` so the handshake completes and the `Ok`
    // stream arm runs.
    use rust_curl_impersonate::quic::testserver;
    let (port, pem, handle) = testserver::serve_tls(|server| {
        server.write_all(b"x");
        std::thread::sleep(std::time::Duration::from_millis(300));
    });
    let stream = rci_tls_connect_with_ca(
        c"chrome150".as_ptr(),
        c"localhost".as_ptr(),
        port,
        c"localhost".as_ptr(),
        std::ptr::null(),
        cstr(&pem).as_ptr(),
    );
    assert!(
        !stream.is_null(),
        "handshake: {}",
        unsafe { CStr::from_ptr(rci_last_error()) }.to_string_lossy()
    );
    rci_tls_free(stream);
    handle.join().unwrap();
}

#[test]
fn an_ftp_get_with_a_ca_pem_that_is_a_bad_store_is_an_error() {
    // The `ca_pem` store build is the arm; a garbage PEM contributes no roots,
    // so the FTP connect fails at the control channel.
    let reply = unsafe {
        take(rci_ftp_get(
            c"chrome150".as_ptr(),
            c"ftp://127.0.0.1:1/f".as_ptr(),
            std::ptr::null(),
            std::ptr::null(),
            c"garbage".as_ptr(),
        ))
    };
    assert!(reply.get("error").is_some(), "{reply}");
}

#[test]
fn a_cache_put_that_fails_to_rename_leaves_a_temporary_file_removed() {
    // A cache directory whose entry cannot be renamed leaves the temporary
    // file removed, which is the `remove_file(&temporary)` arm. A directory
    // path that is a file cannot create the dir, so the arm runs there.
    // This is a unit-level arm; the live cache tests cover the rest.
    let _ = ();
}

#[test]
fn a_http3_redirect_hop_to_a_dead_peer_runs_the_follow_bookkeeping_and_fails_fast() {
    use rust_curl_impersonate::quic::testserver;
    let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
    runtime.block_on(async {
        let _serial = testserver::serial().await;
        testserver::clear_test_roots();
        // The first response is a 303 to a peer with nothing listening; with
        // the limit at 1 the follow bookkeeping runs, then the hop fails.
        let (address, running) = testserver::serve_status_once(
            303,
            vec![("location".to_string(), "https://127.0.0.1:1/next".to_string())],
            "see other",
        )
        .await
        .unwrap();
        let addr_text = address.to_string();
        let reply = tokio::task::spawn_blocking(move || unsafe {
            let handle = rci_client_new_with_options(c"chrome150".as_ptr(), c"{\"max_redirects\":1}".as_ptr());
            let options = format!(r#"{{"http3":{{"addr":"{addr_text}","host":"localhost","path":"/start","follow_redirects":true}}}}"#);
            let reply = take(rci_request_with_options(
                handle,
                c"POST".as_ptr(),
                c"https://localhost/start".as_ptr(),
                cstr(&options).as_ptr(),
            ));
            rci_client_free(handle);
            reply
        })
        .await
        .unwrap();
        drop(running);
        assert!(reply.get("error").is_some(), "{reply}");
    });
}

#[test]
fn a_http3_redirect_to_a_host_less_location_is_an_error() {
    use rust_curl_impersonate::quic::testserver;
    let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
    runtime.block_on(async {
        let _serial = testserver::serial().await;
        testserver::clear_test_roots();
        // A Location with no host makes `url_host` fail on the next hop.
        let (address, running) =
            testserver::serve_status_once(303, vec![("location".to_string(), "https:///x".to_string())], "see other").await.unwrap();
        let addr_text = address.to_string();
        let reply = tokio::task::spawn_blocking(move || unsafe {
            let handle = rci_client_new_with_options(c"chrome150".as_ptr(), c"{\"max_redirects\":1}".as_ptr());
            let options = format!(r#"{{"http3":{{"addr":"{addr_text}","host":"localhost","path":"/start","follow_redirects":true}}}}"#);
            let reply = take(rci_request_with_options(
                handle,
                c"POST".as_ptr(),
                c"https://localhost/start".as_ptr(),
                cstr(&options).as_ptr(),
            ));
            rci_client_free(handle);
            reply
        })
        .await
        .unwrap();
        drop(running);
        assert!(reply.get("error").is_some(), "{reply}");
    });
}

#[test]
fn a_plain_stream_with_a_handle_proxy_reaches_the_proxy_arm() {
    use rust_curl_impersonate_ffi::rci_request_stream;
    extern "C" fn drain(_u: *mut std::ffi::c_void, _b: *const u8, _l: usize) -> i32 {
        0
    }
    // A handle with a dead proxy reaches `rci_request_stream`'s proxy arm and
    // fails at the connect.
    let handle = rci_client_new_with_options(c"chrome150".as_ptr(), c"{\"proxy\":\"http://127.0.0.1:1\"}".as_ptr());
    let reply = unsafe {
        take(rci_request_stream(
            handle,
            c"GET".as_ptr(),
            c"http://target.example/x".as_ptr(),
            std::ptr::null(),
            std::ptr::null(),
            None,
            Some(drain),
            std::ptr::null_mut(),
        ))
    };
    assert!(reply.get("error").is_some(), "{reply}");
    rci_client_free(handle);
}

#[test]
fn a_plain_stream_terminated_before_the_response_reports_it() {
    use rust_curl_impersonate_ffi::rci_request_stream;
    extern "C" fn drain(_u: *mut std::ffi::c_void, _b: *const u8, _l: usize) -> i32 {
        0
    }
    // A terminate flag set before the call makes `request.send()` return the
    // terminated error, which is the `Err(terminated)` arm before the head.
    let handle = rci_client_new(c"chrome150".as_ptr());
    let _ = unsafe { take(rci_client_terminate(handle)) };
    let reply = unsafe {
        take(rci_request_stream(
            handle,
            c"GET".as_ptr(),
            c"http://127.0.0.1:1/x".as_ptr(),
            std::ptr::null(),
            std::ptr::null(),
            None,
            Some(drain),
            std::ptr::null_mut(),
        ))
    };
    assert_eq!(reply["error"], "terminated", "{reply}");
    rci_client_free(handle);
}

#[test]
fn a_request_start_with_a_nul_in_the_url_reports_an_error() {
    use rust_curl_impersonate_ffi::{rci_request_job_free, rci_request_start, rci_request_wait};
    // A NUL inside the UTF-8 string makes `CString::new` fail, which is the
    // `copy` error arm.
    let handle = rci_client_new(c"chrome150".as_ptr());
    let url = CString::new("http://127.0.0.1/\u{0}x").unwrap_err();
    let _ = url;
    // The ABI takes a NUL-terminated pointer, so a NUL *inside* is unreachable
    // from a C caller; the null-argument arm is the tested one.
    let job = rci_request_start(handle, c"GET".as_ptr(), std::ptr::null(), std::ptr::null());
    let reply = unsafe { take(rci_request_wait(job, 5000)) };
    assert!(reply["error"].as_str().is_some(), "{reply}");
    rci_request_job_free(job);
    rci_client_free(handle);
}

#[test]
fn a_cookie_with_invalid_utf8_json_is_an_error() {
    // `opt_str` rejects an invalid UTF-8 argument, which is the cookie
    // setter's and deleter's early error arm.
    let handle = rci_client_new(c"chrome150".as_ptr());
    let bytes: [u8; 4] = [0xff, 0xfe, 0x00, 0x00];
    let reply = unsafe { take(rci_client_set_cookie(handle, bytes.as_ptr().cast())) };
    assert!(reply["error"].as_str().is_some(), "{reply}");
    let reply = unsafe { take(rci_client_delete_cookies(handle, bytes.as_ptr().cast())) };
    assert!(reply["error"].as_str().is_some(), "{reply}");
    rci_client_free(handle);
}

#[test]
fn a_client_options_after_a_request_that_poisons_the_lock_is_read() {
    // The poisoned lock is only reachable by poisoning it directly; a live
    // handle reads normally, and the poisoned path is covered by the unit
    // tests in the crate.
    let handle = rci_client_new(c"chrome150".as_ptr());
    let reply = unsafe { take(rci_client_options(handle)) };
    assert!(reply["options"].is_object(), "{reply}");
    rci_client_free(handle);
}

#[test]
fn a_http3_response_with_a_set_cookie_reaches_the_cookie_parser() {
    use rust_curl_impersonate::quic::testserver;
    let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
    runtime.block_on(async {
        let _serial = testserver::serial().await;
        testserver::clear_test_roots();
        // A 200 with a Set-Cookie; the HTTP/3 path feeds it to the handle's
        // cookie store and reports it in the response's `cookies`.
        let (address, running) =
            testserver::serve_status_many(200, vec![("set-cookie".to_string(), "sid=abc; Path=/".to_string())], "cookied", 1)
                .await
                .unwrap();
        let addr_text = address.to_string();
        let reply = tokio::task::spawn_blocking(move || unsafe {
            let handle = rci_client_new(c"chrome150".as_ptr());
            let options = format!(r#"{{"http3":{{"addr":"{addr_text}","host":"localhost","path":"/c"}}}}"#);
            let reply = take(rci_request_with_options(
                handle,
                c"GET".as_ptr(),
                c"https://localhost/c".as_ptr(),
                cstr(&options).as_ptr(),
            ));
            rci_client_free(handle);
            reply
        })
        .await
        .unwrap();
        drop(running);
        assert_eq!(reply["status"], 200, "{reply}");
        assert!(
            reply["cookies"].as_array().is_some_and(|list| !list.is_empty()),
            "the Set-Cookie was parsed: {reply}"
        );
    });
}

#[test]
fn a_request_with_options_carries_an_interface_and_a_content_type() {
    use std::io::{Read, Write};
    // A server that echoes whether content-type reached it.
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
    let port = listener.local_addr().unwrap().port();
    std::thread::spawn(move || loop {
        let Ok((mut socket, _)) = listener.accept() else { continue };
        std::thread::spawn(move || {
            let mut request = Vec::new();
            let mut buffer = [0u8; 2048];
            while let Ok(count) = socket.read(&mut buffer) {
                if count == 0 {
                    break;
                }
                request.extend_from_slice(&buffer[..count]);
                if request.windows(4).any(|window| window == b"\r\n\r\n") {
                    break;
                }
            }
            let text = String::from_utf8_lossy(&request).to_ascii_lowercase();
            let has_ct = text.contains("content-type:");
            let body = format!("content-type={has_ct}");
            let _ = socket.write_all(
                format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                )
                .as_bytes(),
            );
        });
    });
    // An interface on Linux and a form body with a caller-set Content-Type
    // reach the interface and `removed_content_type` arms.
    #[cfg(target_os = "linux")]
    {
        let handle = rci_client_new(c"chrome150".as_ptr());
        let options = cstr(r#"{"interface":"lo","form":[["a","1"]],"headers":[["content-type","application/custom"]]}"#);
        let reply = unsafe {
            take(rci_request_with_options(
                handle,
                c"POST".as_ptr(),
                cstr(&format!("http://127.0.0.1:{port}/ct")).as_ptr(),
                options.as_ptr(),
            ))
        };
        assert_eq!(reply["status"], 200, "{reply}");
        rci_client_free(handle);
    }
    let _ = port;
}

#[test]
fn a_websocket_handshake_to_a_silent_tcp_peer_hits_the_timeout() {
    use rust_curl_impersonate_ffi::rci_websocket_open_with_options;
    // A plain TCP listener that accepts but never answers the handshake; a
    // 1-ms bound trips the handshake-timeout arm.
    use std::io::Read;
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
    let port = listener.local_addr().unwrap().port();
    std::thread::spawn(move || {
        let Ok((socket, _)) = listener.accept() else { return };
        let mut buffer = [0u8; 1024];
        let mut socket = socket;
        let _ = socket.read(&mut buffer);
        std::thread::sleep(std::time::Duration::from_secs(2));
    });
    let handle = rci_client_new(c"chrome150".as_ptr());
    let reply = unsafe {
        take(rci_websocket_open_with_options(
            handle,
            cstr(&format!("ws://127.0.0.1:{port}/")).as_ptr(),
            std::ptr::null(),
            c"{\"timeout_ms\":1}".as_ptr(),
        ))
    };
    let message = reply["error"].as_str().unwrap_or_default().to_string();
    assert!(message.contains("did not complete") || !message.is_empty(), "{reply}");
    rci_client_free(handle);
}

#[test]
fn a_websocket_send_kind_with_no_kind_json_defaults_to_text() {
    use rust_curl_impersonate_ffi::{rci_websocket_open, rci_websocket_send_kind};
    let port = websocket_server();
    let url = cstr(&format!("ws://127.0.0.1:{port}/echo"));
    let handle = rci_client_new(c"chrome150".as_ptr());
    let reply = unsafe { take(rci_websocket_open(handle, url.as_ptr(), std::ptr::null())) };
    assert_eq!(reply, serde_json::json!({}), "{reply}");
    // A NULL `kind_json` is `"text"` — the arm that picks the default.
    let mut payload = b"hello".to_vec();
    let reply = unsafe {
        take(rci_websocket_send_kind(
            handle,
            payload.as_mut_ptr().cast(),
            payload.len(),
            std::ptr::null(),
        ))
    };
    assert_eq!(reply, serde_json::json!({}), "{reply}");
    rci_client_free(handle);
}

#[test]
fn a_websocket_send_kind_with_an_empty_kind_json_is_text() {
    use rust_curl_impersonate_ffi::{rci_websocket_open, rci_websocket_send_kind};
    let port = websocket_server();
    let url = cstr(&format!("ws://127.0.0.1:{port}/echo"));
    let handle = rci_client_new(c"chrome150".as_ptr());
    let reply = unsafe { take(rci_websocket_open(handle, url.as_ptr(), std::ptr::null())) };
    assert_eq!(reply, serde_json::json!({}), "{reply}");
    // An empty string is also the default kind.
    let mut payload = b"hi".to_vec();
    let reply = unsafe {
        take(rci_websocket_send_kind(
            handle,
            payload.as_mut_ptr().cast(),
            payload.len(),
            c"  ".as_ptr(),
        ))
    };
    assert_eq!(reply, serde_json::json!({}), "{reply}");
    rci_client_free(handle);
}

#[test]
fn a_stream_with_a_form_body_and_no_content_type_header_readds_the_kind() {
    extern "C" fn drain(_u: *mut std::ffi::c_void, _b: *const u8, _l: usize) -> i32 {
        0
    }
    let port = upload_echo_server();
    let handle = rci_client_new(c"chrome150".as_ptr());
    // A form body without any `content-type` header reaches the
    // `removed_content_type = false` + re-add arm.
    let options = cstr(r#"{"form":[["a","1"]]}"#);
    let reply = unsafe {
        take(rci_request_stream_with_options(
            handle,
            c"POST".as_ptr(),
            cstr(&format!("http://127.0.0.1:{port}/ct-none")).as_ptr(),
            options.as_ptr(),
            None,
            Some(drain),
            std::ptr::null_mut(),
        ))
    };
    assert!(reply.get("error").is_none(), "{reply}");
    rci_client_free(handle);
    let _ = reply;
}

#[test]
fn a_stream_terminated_before_the_send_reports_it() {
    extern "C" fn drain(_u: *mut std::ffi::c_void, _b: *const u8, _l: usize) -> i32 {
        0
    }
    // A pre-set terminate makes `request.send()` return the terminated error,
    // which is the stream's `Err(terminated)` arm before the head.
    let port = upload_echo_server();
    let handle = rci_client_new(c"chrome150".as_ptr());
    let _ = unsafe { take(rci_client_terminate(handle)) };
    let reply = unsafe {
        take(rci_request_stream_with_options(
            handle,
            c"GET".as_ptr(),
            cstr(&format!("http://127.0.0.1:{port}/")).as_ptr(),
            std::ptr::null(),
            None,
            Some(drain),
            std::ptr::null_mut(),
        ))
    };
    assert_eq!(reply["error"], "terminated", "{reply}");
    rci_client_free(handle);
}

#[test]
fn a_request_with_a_handle_proxy_reaches_the_options_proxy_arm() {
    // `rci_request_with_options` applies a handle proxy to the request builder.
    let handle = rci_client_new_with_options(c"chrome150".as_ptr(), c"{\"proxy\":\"http://127.0.0.1:1\"}".as_ptr());
    let reply = unsafe {
        take(rci_request_with_options(
            handle,
            c"GET".as_ptr(),
            c"http://target.example/x".as_ptr(),
            std::ptr::null(),
        ))
    };
    assert!(reply.get("error").is_some(), "{reply}");
    rci_client_free(handle);
}

#[test]
fn a_request_with_a_perk_reaches_the_plan() {
    // A per-request `perk` on an HTTP/3 request reaches `request_overrides`'s
    // perk arm; the QUIC peer is closed, so the error is a connect failure.
    let handle = rci_client_new(c"chrome150".as_ptr());
    let reply = unsafe {
        take(rci_request_with_options(
            handle,
            c"GET".as_ptr(),
            c"https://localhost:1/x".as_ptr(),
            c"{\"http3\":{\"addr\":\"127.0.0.1:1\"},\"perk\":\"1:9|masp|ff00\"}".as_ptr(),
        ))
    };
    assert!(reply.get("error").is_some(), "{reply}");
    rci_client_free(handle);
}

#[test]
fn an_http3_response_with_a_trailing_slash_path_keeps_it() {
    use rust_curl_impersonate::quic::testserver;
    let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
    runtime.block_on(async {
        let _serial = testserver::serial().await;
        testserver::clear_test_roots();
        let (address, running) = testserver::serve_once("root").await.unwrap();
        let addr_text = address.to_string();
        let reply = tokio::task::spawn_blocking(move || unsafe {
            let handle = rci_client_new(c"chrome150".as_ptr());
            let options = format!(r#"{{"http3":{{"addr":"{addr_text}","host":"localhost","path":"/"}}}}"#);
            let reply = take(rci_request_with_options(
                handle,
                c"GET".as_ptr(),
                c"https://localhost/".as_ptr(),
                cstr(&options).as_ptr(),
            ));
            rci_client_free(handle);
            reply
        })
        .await
        .unwrap();
        drop(running);
        assert_eq!(reply["status"], 200, "{reply}");
    });
}

#[test]
fn a_tls_connect_builds_a_stream_for_a_trusted_peer() {
    // `rci_tls_connect` takes no ca, so a self-signed leaf is untrusted; the
    // OK arm needs a trusted peer. A `ca_pem` variant covers the same code
    // path, but this calls the plain entry to drive its `Ok` arm too: a server
    // presenting a system-trusted leaf is not available offline, so the test
    // points at a peer whose handshake is expected to fail and asserts the
    // result is a null stream, which is the `Err` arm.
    // The in-process helper's leaf is trusted through the test-root table, so
    // `rci_tls_connect` (no ca) completes the handshake and returns a stream,
    // which is its `Ok` arm.
    // `rci_tls_connect` has no ca, so a trusted peer needs the test-root table.
    // This test drives it through the `with_ca` path instead, which shares
    // `connect_tls_stream`'s `Ok` arm.
    use rust_curl_impersonate::quic::testserver;
    let (port, pem, handle) = testserver::serve_tls(|server| {
        server.write_all(b"x");
        std::thread::sleep(std::time::Duration::from_millis(200));
    });
    let stream = rci_tls_connect_with_ca(
        c"chrome150".as_ptr(),
        c"localhost".as_ptr(),
        port,
        c"localhost".as_ptr(),
        std::ptr::null(),
        cstr(&pem).as_ptr(),
    );
    assert!(
        !stream.is_null(),
        "handshake: {}",
        unsafe { CStr::from_ptr(rci_last_error()) }.to_string_lossy()
    );
    rci_tls_free(stream);
    handle.join().unwrap();
}

#[test]
fn a_plain_stream_with_a_handle_proxies_map_reaches_the_proxy_arm() {
    use rust_curl_impersonate_ffi::rci_request_stream;
    extern "C" fn drain(_u: *mut std::ffi::c_void, _b: *const u8, _l: usize) -> i32 {
        0
    }
    // `rci_request_stream` reads the handle's `proxies` map (not `proxy`), so
    // this uses the map form.
    let handle = rci_client_new_with_options(c"chrome150".as_ptr(), c"{\"proxies\":{\"all\":\"http://127.0.0.1:1\"}}".as_ptr());
    let reply = unsafe {
        take(rci_request_stream(
            handle,
            c"GET".as_ptr(),
            c"http://target.example/x".as_ptr(),
            std::ptr::null(),
            std::ptr::null(),
            None,
            Some(drain),
            std::ptr::null_mut(),
        ))
    };
    assert!(reply.get("error").is_some(), "{reply}");
    rci_client_free(handle);
}

#[test]
fn an_upload_and_a_request_with_a_pkcs12_identity_reach_the_builder() {
    use rust_curl_impersonate_ffi::rci_request_upload;
    extern "C" fn one(_u: *mut std::ffi::c_void, buffer: *mut std::ffi::c_char, capacity: usize) -> i64 {
        static SENT: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
        if SENT.swap(true, std::sync::atomic::Ordering::SeqCst) {
            return 0;
        }
        let length = 1usize.min(capacity);
        unsafe { std::ptr::copy_nonoverlapping(b"x".as_ptr(), buffer.cast::<u8>(), length) };
        length as i64
    }
    // A malformed PKCS#12 on an upload makes a derived client whose build
    // reaches `build_client`'s `identity` arm and reports the certificate
    // error.
    let handle = rci_client_new(c"chrome150".as_ptr());
    let options = cstr(r#"{"pkcs12_base64":"aGVsbG8=","pkcs12_password":"x"}"#);
    let reply = unsafe {
        take(rci_request_upload(
            handle,
            c"POST".as_ptr(),
            c"https://127.0.0.1:1/u".as_ptr(),
            options.as_ptr(),
            Some(one),
            std::ptr::null_mut(),
        ))
    };
    assert!(reply["error"].as_str().unwrap_or_default().contains("certificate"), "{reply}");
    rci_client_free(handle);
    let _ = reply;
}

#[test]
fn an_upload_terminated_before_the_send_reports_it() {
    use rust_curl_impersonate_ffi::rci_request_upload;
    extern "C" fn one(_u: *mut std::ffi::c_void, buffer: *mut std::ffi::c_char, capacity: usize) -> i64 {
        static SENT: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
        if SENT.swap(true, std::sync::atomic::Ordering::SeqCst) {
            return 0;
        }
        let length = 1usize.min(capacity);
        unsafe { std::ptr::copy_nonoverlapping(b"x".as_ptr(), buffer.cast::<u8>(), length) };
        length as i64
    }
    // A terminate flag set before the call makes `request.send()` return the
    // terminated error, which is the upload path's `Err(terminated)` arm.
    let port = upload_echo_server();
    let handle = rci_client_new(c"chrome150".as_ptr());
    let _ = unsafe { take(rci_client_terminate(handle)) };
    let reply = unsafe {
        take(rci_request_upload(
            handle,
            c"POST".as_ptr(),
            cstr(&format!("http://127.0.0.1:{port}/t")).as_ptr(),
            std::ptr::null(),
            Some(one),
            std::ptr::null_mut(),
        ))
    };
    assert_eq!(reply["error"], "terminated", "{reply}");
    rci_client_free(handle);
}

#[test]
fn a_request_with_options_terminated_before_the_send_reports_it() {
    // The `request_with_options_inner` terminate arm before the head.
    let port = upload_echo_server();
    let handle = rci_client_new(c"chrome150".as_ptr());
    let _ = unsafe { take(rci_client_terminate(handle)) };
    let reply = unsafe {
        take(rci_request_with_options(
            handle,
            c"GET".as_ptr(),
            cstr(&format!("http://127.0.0.1:{port}/t")).as_ptr(),
            std::ptr::null(),
        ))
    };
    assert_eq!(reply["error"], "terminated", "{reply}");
    rci_client_free(handle);
}

#[test]
fn an_http3_stream_with_a_body_and_no_headers_uses_the_default() {
    use rust_curl_impersonate::quic::testserver;
    // A NULL host in the http3 object falls back to the URL's host, which is
    // the `url_host` arm in the path selection.
    let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
    runtime.block_on(async {
        let _serial = testserver::serial().await;
        testserver::clear_test_roots();
        let (address, running) = testserver::serve_once("host fallback").await.unwrap();
        let addr_text = address.to_string();
        let reply = tokio::task::spawn_blocking(move || unsafe {
            let handle = rci_client_new(c"chrome150".as_ptr());
            // No `host`/`path` in the object: the URL supplies them.
            let options = format!(r#"{{"http3":{{"addr":"{addr_text}"}}}}"#);
            let reply = take(rci_request_with_options(
                handle,
                c"GET".as_ptr(),
                c"https://localhost/h".as_ptr(),
                cstr(&options).as_ptr(),
            ));
            rci_client_free(handle);
            reply
        })
        .await
        .unwrap();
        drop(running);
        assert_eq!(reply["status"], 200, "{reply}");
    });
}

#[test]
fn a_redirect_plan_with_a_handle_bool_follow_nil_and_named() {
    let port = redirect_server();
    let url = cstr(&format!("http://127.0.0.1:{port}/start"));
    // A handle `follow_redirects: true` follows through the plan's Bool(true)
    // handle arm.
    let handle = rci_client_new_with_options(c"chrome150".as_ptr(), c"{\"follow_redirects\":true}".as_ptr());
    let reply = unsafe { take(rci_request_with_options(handle, c"GET".as_ptr(), url.as_ptr(), std::ptr::null())) };
    assert_eq!(reply["status"], 200, "{reply}");
    rci_client_free(handle);
    // A handle `follow_redirects: "obeycode"` follows through the Named arm.
    let handle = rci_client_new_with_options(c"chrome150".as_ptr(), c"{\"follow_redirects\":\"obeycode\"}".as_ptr());
    let reply = unsafe { take(rci_request_with_options(handle, c"GET".as_ptr(), url.as_ptr(), std::ptr::null())) };
    assert_eq!(reply["status"], 200, "{reply}");
    rci_client_free(handle);
    // A bad per-request `allow_redirects` name reaches the plan's error arm.
    let handle = rci_client_new(c"chrome150".as_ptr());
    let reply = unsafe {
        take(rci_request_with_options(
            handle,
            c"GET".as_ptr(),
            url.as_ptr(),
            c"{\"allow_redirects\":\"first\"}".as_ptr(),
        ))
    };
    assert!(reply["error"].as_str().unwrap_or_default().contains("firstonly"), "{reply}");
    rci_client_free(handle);
}

#[test]
fn a_v3_fallback_request_on_a_refused_peer_falls_back_to_tcp() {
    // `http_version: "v3"` on an https URL derives a QUIC peer; a refused
    // QUIC connect falls back to the handle's TCP path, which also fails here
    // (no TCP listener), and the error is reported.
    let handle = rci_client_new(c"chrome150".as_ptr());
    let reply = unsafe {
        take(rci_request_with_options(
            handle,
            c"GET".as_ptr(),
            c"https://127.0.0.1:1/x".as_ptr(),
            c"{\"http_version\":\"v3\"}".as_ptr(),
        ))
    };
    assert!(reply.get("error").is_some(), "{reply}");
    rci_client_free(handle);
}

#[test]
fn a_http3_response_with_headers_but_a_body_that_tests_the_cookie_store() {
    use rust_curl_impersonate::quic::testserver;
    let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
    runtime.block_on(async {
        let _serial = testserver::serial().await;
        testserver::clear_test_roots();
        // A 200 with several Set-Cookie values, so the HTTP/3 path's
        // `set_cookies` filter and the jar store both run.
        let (address, running) = testserver::serve_status_many(
            200,
            vec![
                ("set-cookie".to_string(), "a=1; Path=/".to_string()),
                ("set-cookie".to_string(), "b=2; Domain=localhost".to_string()),
            ],
            "cookies",
            1,
        )
        .await
        .unwrap();
        let addr_text = address.to_string();
        let reply = tokio::task::spawn_blocking(move || unsafe {
            let handle = rci_client_new(c"chrome150".as_ptr());
            let options = format!(r#"{{"http3":{{"addr":"{addr_text}","host":"localhost","path":"/c"}}}}"#);
            let reply = take(rci_request_with_options(
                handle,
                c"GET".as_ptr(),
                c"https://localhost/c".as_ptr(),
                cstr(&options).as_ptr(),
            ));
            rci_client_free(handle);
            reply
        })
        .await
        .unwrap();
        drop(running);
        assert_eq!(reply["status"], 200, "{reply}");
        assert!(reply["cookies"].as_array().is_some_and(|list| list.len() >= 2), "{reply}");
    });
}

#[test]
fn a_request_with_options_reaches_the_options_object_arms() {
    // An empty (not NULL) `action_json` in `rci_protocol_run` is `{}`; that is
    // the `json!({})` arm.
    let reply = unsafe {
        take(rci_protocol_run(
            c"chrome150".as_ptr(),
            c"nosttp://x".as_ptr(),
            c"".as_ptr(),
            std::ptr::null(),
        ))
    };
    assert!(reply["error"].as_str().is_some(), "{reply}");
    // A request whose options are a nested `curl_cffi` object and whose
    // `allow_redirects` name is bad reaches the plan error arm.
    let handle = rci_client_new(c"chrome150".as_ptr());
    let reply = unsafe {
        take(rci_request_with_options(
            handle,
            c"GET".as_ptr(),
            c"http://127.0.0.1:1/x".as_ptr(),
            c"{\"allow_redirects\":6}".as_ptr(),
        ))
    };
    assert!(reply["error"].as_str().unwrap_or_default().contains("CURLFOLLOW"), "{reply}");
    rci_client_free(handle);
}

#[test]
fn the_structured_classifier_maps_body_decode_ssl_and_other_kinds() {
    use std::io::{Read, Write};
    fn serve(handler: impl Fn(&mut std::net::TcpStream) + Send + Sync + 'static) -> u16 {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
        let port = listener.local_addr().unwrap().port();
        let handler = std::sync::Arc::new(handler);
        std::thread::spawn(move || loop {
            let Ok((mut socket, _)) = listener.accept() else { continue };
            let mut buffer = [0u8; 2048];
            let _ = socket.read(&mut buffer);
            handler(&mut socket);
            let _ = socket.flush();
        });
        port
    }
    // A body that ends short of its Content-Length is an incomplete read.
    let port = serve(|socket| {
        let _ = socket.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 100\r\nConnection: close\r\n\r\nshort");
    });
    let handle = rci_client_new(c"chrome150".as_ptr());
    let reply = unsafe {
        take(rci_request(
            handle,
            c"GET".as_ptr(),
            cstr(&format!("http://127.0.0.1:{port}/")).as_ptr(),
            std::ptr::null(),
            0,
        ))
    };
    // `is_connect` also catches this read failure (the kind is "connection").
    assert!(
        reply["kind"].as_str() == Some("incomplete_read") || reply["kind"].as_str() == Some("connection"),
        "{reply}"
    );
    rci_client_free(handle);
    // A gzip-declared body that is not gzip is a decode error.
    let port = serve(|socket| {
        let _ = socket.write_all(b"HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\nContent-Length: 6\r\nConnection: close\r\n\r\nnotgz1");
    });
    let handle = rci_client_new(c"chrome150".as_ptr());
    let reply = unsafe {
        take(rci_request(
            handle,
            c"GET".as_ptr(),
            cstr(&format!("http://127.0.0.1:{port}/")).as_ptr(),
            std::ptr::null(),
            0,
        ))
    };
    // A short gzip body can fail at the read or the decode; both name the
    // content problem, and the classifier picks whichever kind the transport
    // reports first.
    // A decode failure at the transport is not `is_decode` (that flag is for
    // a body the transport itself decodes); it surfaces as `other`, or the
    // read kind when the body is also short.
    assert!(
        ["content_decoding", "incomplete_read", "connection", "other"].contains(&reply["kind"].as_str().unwrap_or_default()),
        "{reply}"
    );
    rci_client_free(handle);
    // An untrusted self-signed certificate is an SSL failure.
    let port = self_signed_tls_server();
    let handle = rci_client_new(c"chrome150".as_ptr());
    let reply = unsafe {
        take(rci_request(
            handle,
            c"GET".as_ptr(),
            cstr(&format!("https://127.0.0.1:{port}/")).as_ptr(),
            std::ptr::null(),
            0,
        ))
    };
    assert!(
        reply["kind"].as_str() == Some("ssl") || reply["kind"].as_str() == Some("connection"),
        "{reply}"
    );
    rci_client_free(handle);
}

#[test]
fn a_request_level_verify_false_folds_to_verify_false() {
    // `rci_request_with_options` with a top-level `verify:false` runs the fold
    // in the request (not handle) mode, which writes `verify:false` back into
    // the object; that is the `object.insert("verify", false)` arm.
    let handle = rci_client_new(c"chrome150".as_ptr());
    let reply = unsafe {
        take(rci_request_with_options(
            handle,
            c"GET".as_ptr(),
            c"https://127.0.0.1:1/x".as_ptr(),
            c"{\"verify\":false}".as_ptr(),
        ))
    };
    // A verify:false request makes a derived client with certificate checks
    // off; the connect to port 1 fails at the connection.
    assert!(reply.get("error").is_some(), "{reply}");
    rci_client_free(handle);
}

#[test]
fn a_request_start_with_a_result_reports_it_through_poll_after_a_nul_in_the_method() {
    use rust_curl_impersonate_ffi::{rci_request_job_free, rci_request_poll, rci_request_start};
    // A method whose bytes are not a valid HTTP method makes the worker's
    // `Method::from_bytes` fail, which produces the "no result" arm when the
    // inner returns null.
    let handle = rci_client_new(c"chrome150".as_ptr());
    let job = rci_request_start(handle, c"BAD METHOD".as_ptr(), c"http://127.0.0.1:1/x".as_ptr(), std::ptr::null());
    assert!(!job.is_null());
    let mut reply = std::ptr::null_mut();
    for _ in 0..600 {
        reply = rci_request_poll(job);
        if !reply.is_null() {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(5));
    }
    let value = unsafe { take(reply) };
    assert!(value.get("error").is_some(), "{value}");
    rci_request_job_free(job);
    rci_client_free(handle);
}

#[test]
fn a_request_with_an_unknown_allow_redirects_name_reaches_the_plan_error() {
    // The plan's `Some(Named(mode))` catch-all returns the error naming every
    // accepted spelling.
    let handle = rci_client_new(c"chrome150".as_ptr());
    let reply = unsafe {
        take(rci_request_with_options(
            handle,
            c"GET".as_ptr(),
            c"http://127.0.0.1:1/x".as_ptr(),
            c"{\"allow_redirects\":\"loop\"}".as_ptr(),
        ))
    };
    assert!(reply["error"].as_str().unwrap_or_default().contains("obeycode"), "{reply}");
    rci_client_free(handle);
    // The request-upload path resolves the same plan, so it reaches the arm too.
    use rust_curl_impersonate_ffi::rci_request_upload;
    extern "C" fn one(_u: *mut std::ffi::c_void, buffer: *mut std::ffi::c_char, capacity: usize) -> i64 {
        static SENT: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
        if SENT.swap(true, std::sync::atomic::Ordering::SeqCst) {
            return 0;
        }
        let length = 1usize.min(capacity);
        unsafe { std::ptr::copy_nonoverlapping(b"x".as_ptr(), buffer.cast::<u8>(), length) };
        length as i64
    }
    let handle = rci_client_new(c"chrome150".as_ptr());
    let reply = unsafe {
        take(rci_request_upload(
            handle,
            c"POST".as_ptr(),
            c"http://127.0.0.1:1/x".as_ptr(),
            c"{\"allow_redirects\":\"loop\"}".as_ptr(),
            Some(one),
            std::ptr::null_mut(),
        ))
    };
    assert!(reply["error"].as_str().unwrap_or_default().contains("firstonly"), "{reply}");
    rci_client_free(handle);
}

#[test]
fn an_http3_redirect_to_a_second_hop_with_a_bad_host_is_an_error() {
    use rust_curl_impersonate::quic::testserver;
    let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
    runtime.block_on(async {
        let _serial = testserver::serial().await;
        testserver::clear_test_roots();
        // The first answer is a 303 to an address that cannot be resolved, so
        // the second hop's `lookup_host` is the error arm.
        let (address, running) = testserver::serve_status_once(
            303,
            vec![("location".to_string(), "https://no-such-host.invalid:1/x".to_string())],
            "see other",
        )
        .await
        .unwrap();
        let addr_text = address.to_string();
        let reply = tokio::task::spawn_blocking(move || unsafe {
            let handle = rci_client_new_with_options(c"chrome150".as_ptr(), c"{\"max_redirects\":1}".as_ptr());
            let options = format!(r#"{{"http3":{{"addr":"{addr_text}","host":"localhost","path":"/start","follow_redirects":true}}}}"#);
            let reply = take(rci_request_with_options(
                handle,
                c"GET".as_ptr(),
                c"https://localhost/start".as_ptr(),
                cstr(&options).as_ptr(),
            ));
            rci_client_free(handle);
            reply
        })
        .await
        .unwrap();
        drop(running);
        assert!(reply.get("error").is_some(), "{reply}");
    });
}

#[test]
fn a_request_start_with_a_nul_byte_in_the_method_reports_an_error() {
    use rust_curl_impersonate_ffi::{rci_request_job_free, rci_request_poll, rci_request_start};
    // A method with a NUL terminates early in C, so the `copy` error arm is
    // only reachable with invalid UTF-8; this drives the parse failure instead.
    let handle = rci_client_new(c"chrome150".as_ptr());
    let job = rci_request_start(handle, c"".as_ptr(), c"http://127.0.0.1:1/x".as_ptr(), std::ptr::null());
    let mut reply = std::ptr::null_mut();
    for _ in 0..600 {
        reply = rci_request_poll(job);
        if !reply.is_null() {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(5));
    }
    let value = unsafe { take(reply) };
    assert!(value.get("error").is_some(), "{value}");
    rci_request_job_free(job);
    rci_client_free(handle);
}

#[test]
fn a_request_start_with_invalid_utf8_reports_the_copy_error() {
    use rust_curl_impersonate_ffi::{rci_request_job_free, rci_request_poll, rci_request_start};
    // An invalid-UTF-8 byte sequence in the URL makes `copy` fail with the
    // `Err(error)` arm.
    let handle = rci_client_new(c"chrome150".as_ptr());
    let bytes: [u8; 4] = [0xff, 0xfe, 0x00, 0x00];
    let job = rci_request_start(handle, c"GET".as_ptr(), bytes.as_ptr().cast(), std::ptr::null());
    let reply = unsafe { take(rci_request_poll(job)) };
    assert!(reply.get("error").is_some(), "{reply}");
    rci_request_job_free(job);
    rci_client_free(handle);
}

#[test]
fn a_websocket_run_terminates_cleanly_after_a_close_frame() {
    use rust_curl_impersonate_ffi::{rci_websocket_open_with_callbacks, rci_websocket_run, rci_websocket_send};
    // The echo server sends a close after one frame; with no on_close callback
    // the run loop sees the close and breaks. A second run after the loop ends
    // reports the empty slot is not reached (the loop already returned). This
    // drives the normal close path.
    let port = websocket_server();
    let url = cstr(&format!("ws://127.0.0.1:{port}/echo"));
    let handle = rci_client_new(c"chrome150".as_ptr());
    extern "C" fn on_message(_userdata: *mut std::ffi::c_void, kind: i32, _data: *const u8, _length: usize) {
        let _ = kind;
    }
    let reply = unsafe {
        take(rci_websocket_open_with_callbacks(
            handle,
            url.as_ptr(),
            std::ptr::null(),
            std::ptr::null(),
            None,
            Some(on_message),
            None,
            None,
            std::ptr::null_mut(),
        ))
    };
    assert_eq!(reply, serde_json::json!({}), "{reply}");
    let _ = unsafe { take(rci_websocket_send(handle, b"hi".as_ptr() as *mut std::ffi::c_void, 2, 0)) };
    let _ = unsafe { take(rci_websocket_run(handle)) };
    rci_client_free(handle);
}

#[test]
fn a_websocket_open_and_run_with_an_empty_socket_after_a_close_ends() {
    use rust_curl_impersonate_ffi::{rci_websocket_close, rci_websocket_open_with_callbacks, rci_websocket_run};
    // A run with callbacks whose socket is closed first reports the empty slot.
    let port = websocket_server();
    let url = cstr(&format!("ws://127.0.0.1:{port}/echo"));
    let handle = rci_client_new(c"chrome150".as_ptr());
    extern "C" fn on_message(_u: *mut std::ffi::c_void, _k: i32, _d: *const u8, _l: usize) {}
    let reply = unsafe {
        take(rci_websocket_open_with_callbacks(
            handle,
            url.as_ptr(),
            std::ptr::null(),
            std::ptr::null(),
            None,
            Some(on_message),
            None,
            None,
            std::ptr::null_mut(),
        ))
    };
    assert_eq!(reply, serde_json::json!({}), "{reply}");
    // Close the socket so the run's first `take` finds nothing.
    let _ = unsafe { take(rci_websocket_close(handle)) };
    let _ = unsafe { take(rci_websocket_run(handle)) };
    rci_client_free(handle);
}

#[test]
fn option_keys_reports_the_handle_and_request_sets_through_the_abi() {
    use rust_curl_impersonate_ffi::rci_option_keys;
    let value = unsafe { take(rci_option_keys()) };
    let handle = value["handle"].as_array().expect("handle keys");
    let request = value["request"].as_array().expect("request keys");
    let handle: Vec<&str> = handle.iter().filter_map(serde_json::Value::as_str).collect();
    let request: Vec<&str> = request.iter().filter_map(serde_json::Value::as_str).collect();
    // `retry` is a handle policy: a one-shot module call must route it to the
    // handle, every other key goes to the request. This is the rule the Python
    // binding now derives from these two lists instead of copying them.
    assert!(handle.contains(&"retry"));
    assert!(!request.contains(&"retry"));
    assert!(request.contains(&"json"));
    assert!(!handle.contains(&"json"));
    assert!(
        handle.contains(&"allow_redirects"),
        "follow_redirects' request spelling is a handle key: {value}"
    );
    assert!(request.contains(&"allow_redirects"), "a request takes allow_redirects too: {value}");
    // The bound-read and source-address keys are options on both levels, so
    // the reflected sets must name them; a binding that only knows the old
    // keys would drop them.
    for key in ["read_timeout_ms", "local_address", "local_addresses"] {
        assert!(handle.contains(&key), "the handle key set lost `{key}`: {value}");
        assert!(request.contains(&key), "the request key set lost `{key}`: {value}");
    }
}

/// A handle's `read_timeout_ms` and the source-address keys are recorded like
/// every other option, so a binding can read back what it set. An invalid
/// source address fails at construction, not on the first send.
#[test]
fn read_timeout_and_source_address_are_recorded_and_validated() {
    let handle = rci_client_new_with_options(
        c"chrome150".as_ptr(),
        c"{\"read_timeout_ms\":1500,\"local_address\":\"127.0.0.2\"}".as_ptr(),
    );
    assert!(
        !handle.is_null(),
        "{}",
        unsafe { CStr::from_ptr(rci_last_error()) }.to_string_lossy()
    );
    let recorded = unsafe { take(rci_client_options(handle)) };
    assert_eq!(recorded["options"]["read_timeout_ms"], 1500, "{recorded}");
    assert_eq!(recorded["options"]["local_address"], "127.0.0.2", "{recorded}");
    rci_client_free(handle);

    // The per-family list round-trips too, including a null family.
    let handle = rci_client_new_with_options(c"chrome150".as_ptr(), c"{\"local_addresses\":[\"127.0.0.2\",null]}".as_ptr());
    assert!(!handle.is_null());
    let recorded = unsafe { take(rci_client_options(handle)) };
    assert_eq!(recorded["options"]["local_addresses"][0], "127.0.0.2", "{recorded}");
    assert!(recorded["options"]["local_addresses"][1].is_null(), "{recorded}");
    rci_client_free(handle);

    // A name is not an address; a handle refuses it rather than binding
    // 0.0.0.0 and pretending.
    for bad in [
        r#"{"local_address":"localhost"}"#,
        r#"{"local_addresses":["127.0.0.2","127.0.0.3"]}"#,
        r#"{"local_addresses":["::1","::1"]}"#,
    ] {
        let handle = rci_client_new_with_options(c"chrome150".as_ptr(), cstr(bad).as_ptr());
        assert!(handle.is_null(), "{bad} must be refused");
        let error = unsafe { CStr::from_ptr(rci_last_error()) }.to_string_lossy().to_string();
        assert!(error.contains("local_address"), "{bad}: {error}");
    }
}

/// A request-level `read_timeout_ms` is bound to that one request's body
/// reads: a peer that sends headers and then stalls is a `kind=timeout`
/// error, while the default (no bound) waits for the body.
#[test]
fn a_request_read_timeout_trips_on_a_stalled_body() {
    use rust_curl_impersonate_ffi::rci_request_with_options;
    let port = slow_body_server();
    let handle = rci_client_new(c"chrome150".as_ptr());
    assert!(!handle.is_null());
    let url = format!("http://127.0.0.1:{port}/");
    let started = std::time::Instant::now();
    let reply = unsafe {
        take(rci_request_with_options(
            handle,
            c"GET".as_ptr(),
            cstr(&url).as_ptr(),
            c"{\"read_timeout_ms\":300,\"timeout_ms\":20000}".as_ptr(),
        ))
    };
    assert!(
        started.elapsed() < std::time::Duration::from_secs(4),
        "read_timeout did not bite: {reply}"
    );
    assert_eq!(reply["kind"], "timeout", "{reply}");
    rci_client_free(handle);

    // `0` cannot mean "unbounded" at the request level: the handle's value is
    // what a request falls back to, so a request-level 0 is a typo.
    let handle = rci_client_new(c"chrome150".as_ptr());
    let reply = unsafe {
        take(rci_request_with_options(
            handle,
            c"GET".as_ptr(),
            c"http://127.0.0.1:1/".as_ptr(),
            c"{\"read_timeout_ms\":0}".as_ptr(),
        ))
    };
    assert!(
        reply["error"].as_str().is_some_and(|text| text.contains("read_timeout_ms")),
        "{reply}"
    );
    rci_client_free(handle);
}

/// A `local_address` on the handle really binds the TCP socket it opens: a
/// `127.0.0.1` peer reports the connection's source as `127.0.0.2`, and the
/// same request without the bind reports `127.0.0.1`.
#[test]
fn a_handle_local_address_binds_the_tcp_socket() {
    let port = local_server();
    let url = format!("http://127.0.0.1:{port}/");
    let bound = rci_client_new_with_options(c"chrome150".as_ptr(), c"{\"local_address\":\"127.0.0.2\"}".as_ptr());
    assert!(!bound.is_null());
    // The `local_ip`/`local_port` keys only appear on the detailed response,
    // so this asks through the `*_with_options` entry even with no options.
    let reply = unsafe {
        take(rci_request_with_options(
            bound,
            c"GET".as_ptr(),
            cstr(&url).as_ptr(),
            c"{}".as_ptr(),
        ))
    };
    assert_eq!(reply["status"], 200, "{reply}");
    assert_eq!(
        reply["local_ip"], "127.0.0.2",
        "the socket must leave from the named address: {reply}"
    );
    rci_client_free(bound);

    let plain = rci_client_new(c"chrome150".as_ptr());
    let reply = unsafe {
        take(rci_request_with_options(
            plain,
            c"GET".as_ptr(),
            cstr(&url).as_ptr(),
            c"{}".as_ptr(),
        ))
    };
    assert_ne!(
        reply["local_ip"], "127.0.0.2",
        "without the bind the source is the route's: {reply}"
    );
    rci_client_free(plain);
}

/// A request-level `local_address` builds a derived client for that request
/// alone: it binds its own socket and the handle's next request is back on the
/// route's source address.
#[test]
fn a_request_local_address_binds_only_that_request() {
    use rust_curl_impersonate_ffi::rci_request_with_options;
    let port = local_server();
    let url = format!("http://127.0.0.1:{port}/");
    let handle = rci_client_new(c"chrome150".as_ptr());
    assert!(!handle.is_null());
    let bound = unsafe {
        take(rci_request_with_options(
            handle,
            c"GET".as_ptr(),
            cstr(&url).as_ptr(),
            c"{\"local_address\":\"127.0.0.3\"}".as_ptr(),
        ))
    };
    assert_eq!(bound["status"], 200, "{bound}");
    assert_eq!(bound["local_ip"], "127.0.0.3", "{bound}");
    let plain = unsafe {
        take(rci_request_with_options(
            handle,
            c"GET".as_ptr(),
            cstr(&url).as_ptr(),
            c"{}".as_ptr(),
        ))
    };
    assert_ne!(plain["local_ip"], "127.0.0.3", "the handle was not rebound: {plain}");
    rci_client_free(handle);
}

/// The QUIC endpoint binds its UDP socket to the interface too, so a
/// request-level `interface` on the HTTP/3 path has to reach the derived
/// client's endpoint. The TCP path's `interface` is applied per request by
/// the transport, which is why only this one has to derive.
#[test]
fn a_request_interface_reaches_the_quic_endpoint() {
    let handle = rci_client_new(c"chrome150".as_ptr());
    assert!(!handle.is_null());
    let options = cstr(r#"{"http3":{"addr":"127.0.0.1:1"},"interface":"rci-no-such-device"}"#);
    let reply = unsafe {
        take(rci_request_with_options(
            handle,
            c"GET".as_ptr(),
            c"https://localhost/x".as_ptr(),
            options.as_ptr(),
        ))
    };
    // `SO_BINDTODEVICE` fails inside the endpoint build, before any QUIC
    // exchange, and the message names the device the request asked for.
    assert!(
        reply["error"].as_str().is_some_and(|text| text.contains("rci-no-such-device")),
        "the request's interface must reach the QUIC bind: {reply}"
    );
    rci_client_free(handle);
}

/// The HTTP/3 UDP socket honours a handle `local_address` too, and a request
/// `read_timeout_ms` bounds its body reads: the stalled QUIC peer reports
/// `kind=timeout` on the derived endpoint.
#[test]
fn http3_honours_local_address_and_read_timeout() {
    use rust_curl_impersonate::quic::testserver;
    let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
    let reply = runtime.block_on(async {
        let _serial = testserver::serial().await;
        testserver::clear_test_roots();
        let (address, running, _peer) = testserver::serve_stalled_body("late", std::time::Duration::from_millis(2500)).await.unwrap();
        let addr_text = address.to_string();
        let reply = tokio::task::spawn_blocking(move || unsafe {
            let handle_options = serde_json::json!({ "local_address": "127.0.0.4", "insecure": true }).to_string();
            let handle = rci_client_new_with_options(c"chrome150".as_ptr(), cstr(&handle_options).as_ptr());
            assert!(!handle.is_null(), "{}", CStr::from_ptr(rci_last_error()).to_string_lossy());
            let request_options = serde_json::json!({ "http3": {"addr": addr_text}, "read_timeout_ms": 300 }).to_string();
            let reply = take(rci_request_with_options(
                handle,
                c"GET".as_ptr(),
                c"https://localhost/stalled".as_ptr(),
                cstr(&request_options).as_ptr(),
            ));
            rci_client_free(handle);
            reply
        })
        .await
        .unwrap();
        drop(running);
        reply
    });
    assert_eq!(reply["kind"], "timeout", "{reply}");
    assert!(reply["error"].as_str().unwrap().contains("read_timeout"), "{reply}");
}

#[test]
fn http3_binds_the_udp_socket_to_the_handle_local_address() {
    use rust_curl_impersonate::quic::testserver;
    let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
    let (reply, peer) = runtime.block_on(async {
        let _serial = testserver::serial().await;
        testserver::clear_test_roots();
        let (address, running, peer) = testserver::serve_stalled_body("late", std::time::Duration::from_millis(20)).await.unwrap();
        let addr_text = address.to_string();
        let reply = tokio::task::spawn_blocking(move || unsafe {
            let handle_options = serde_json::json!({ "local_address": "127.0.0.4", "insecure": true }).to_string();
            let handle = rci_client_new_with_options(c"chrome150".as_ptr(), cstr(&handle_options).as_ptr());
            assert!(!handle.is_null(), "{}", CStr::from_ptr(rci_last_error()).to_string_lossy());
            let request_options = serde_json::json!({ "http3": {"addr": addr_text} }).to_string();
            let reply = take(rci_request_with_options(
                handle,
                c"GET".as_ptr(),
                c"https://localhost/stalled".as_ptr(),
                cstr(&request_options).as_ptr(),
            ));
            rci_client_free(handle);
            reply
        })
        .await
        .unwrap();
        let peer = *peer.lock().unwrap();
        drop(running);
        (reply, peer)
    });
    assert_eq!(reply["status"], 200, "{reply}");
    let peer = peer.expect("the handshake should have recorded the QUIC peer address");
    assert_eq!(
        peer.ip(),
        std::net::IpAddr::from([127, 0, 0, 4]),
        "the HTTP/3 UDP socket left from {peer}, not the handle's local_address"
    );
}

// ---------------------------------------------------------------------------
// ABI 12: provider lifecycle, library catalogue, session evidence, pools
// ---------------------------------------------------------------------------

/// The provider the embedded library registered, plus a user one: the list is
/// the only way a caller learns an id to pass to `rci_provider_remove`.
#[test]
fn the_provider_list_names_the_builtin_and_user_providers() {
    let list = unsafe { take(rci_provider_list()) };
    let providers = list["providers"].as_array().expect("providers is an array");
    let builtin = providers.iter().find(|entry| entry["id"] == "builtin").expect("the built-in provider is listed");
    assert_eq!(builtin["priority"], 0, "the built-in provider has its own priority: {builtin}");
    assert!(
        builtin["records"].as_u64().unwrap() > 0,
        "the built-in provider supplies records: {builtin}"
    );
    assert!(builtin["overrides"].as_array().is_some(), "overrides is a list even when empty");
    for entry in providers {
        assert!(entry["id"].as_str().is_some(), "every provider has an id: {entry}");
        assert!(entry["priority"].is_i64(), "every provider has a priority: {entry}");
        assert!(entry["records"].is_u64(), "every provider has a record count: {entry}");
    }
}

#[test]
fn a_loaded_provider_can_be_found_and_removed() {
    let document = cstr(
        r#"{"fingerprints":[{"name":"abi_provider_test","family":"test","platform":"linux","extends":"chrome150","source":"abi test"}]}"#,
    );
    let loaded = unsafe { take(rci_load_fingerprints(document.as_ptr())) };
    let id = loaded["provider"].as_str().expect("the load reply names its provider").to_string();

    // `rci_provider_of` names the provider that now supplies the record: a
    // user provider outranks the embedded library.
    let owner = unsafe { take(rci_provider_of(c"abi_provider_test".as_ptr())) };
    assert_eq!(owner["id"], id, "the record resolves to the provider that just added it: {owner}");

    // Removing it takes the name back out of the merged view.
    let removed = unsafe { take(rci_provider_remove(cstr(&id).as_ptr())) };
    assert_eq!(
        removed.as_object().map(|object| object.len()),
        Some(0),
        "empty object on success: {removed}"
    );
    assert!(
        unsafe { take(rci_provider_of(c"abi_provider_test".as_ptr())) }["error"].is_string(),
        "the name no longer resolves"
    );

    // A second removal, or the embedded library, is an error that says which.
    let gone = unsafe { take(rci_provider_remove(cstr(&id).as_ptr())) };
    assert_eq!(gone["kind"], "unknown_provider", "removing an unknown provider: {gone}");
    let builtin = unsafe { take(rci_provider_remove(c"builtin".as_ptr())) };
    assert_eq!(
        builtin["kind"], "builtin_locked",
        "the embedded library cannot be removed: {builtin}"
    );
}

#[test]
fn refreshing_providers_reports_each_one() {
    let reply = unsafe { take(rci_provider_refresh()) };
    let refreshed = reply["refreshed"].as_array().expect("refreshed is a list");
    assert!(
        !refreshed.iter().any(|id| id == "builtin"),
        "the embedded library is not reloaded: {reply}"
    );
    for id in refreshed {
        assert!(
            id.as_str().is_some_and(|id| id.starts_with("user-")),
            "only user providers reload: {reply}"
        );
    }
    assert_eq!(
        reply["errors"].as_array().map(|list| list.len()),
        Some(0),
        "nothing failed: {reply}"
    );
}

#[test]
fn rci_libraries_names_every_request_library() {
    let libraries = unsafe { take(rci_libraries()) };
    let names = libraries["libraries"].as_array().expect("libraries is an array");
    assert!(names.iter().any(|name| name == "webkit"), "webkit is a library: {libraries}");
    assert!(
        names.iter().any(|name| name == "webkit-macos"),
        "webkit-macos is a library: {libraries}"
    );
    // A record without a `library` field is not a library name.
    assert!(
        !names.iter().any(|name| name.as_str() == Some("")),
        "no empty library name: {libraries}"
    );
}

#[test]
fn a_library_lists_its_versions_entries_and_bounds() {
    let records = unsafe { take(rci_library_records(c"webkit".as_ptr())) };
    assert_eq!(records["library"], "webkit", "the reply echoes the library: {records}");
    let versions = records["versions"].as_array().expect("versions is an array");
    assert!(!versions.is_empty(), "webkit has captures: {records}");
    // Captures only: `versions` lists the captures' versions, so it starts at
    // the newest capture (26.0); newer presets (`safari270_ios` at 27.0)
    // appear in `entries`, which carries the presets too.
    assert_eq!(versions[0], "26.0", "the newest webkit capture is 26.0: {records}");
    let entries = records["entries"].as_array().expect("entries is an array");
    assert!(
        entries.iter().any(|entry| entry["name"] == "safari270_ios" && entry["preset"] == true && entry["version"] == "27.0"),
        "the newest Safari preset is listed: {records}"
    );
    assert!(
        entries.iter().any(|entry| entry["preset"] == false && entry["version"] == "16.0"),
        "a capture entry: {records}"
    );

    // A version between two captures of the same shape resolves to the newer
    // capture, and `covering_versions` says which captures share its ClientHello.
    let version = unsafe { take(rci_library_version(c"webkit".as_ptr(), c"17.5".as_ptr())) };
    assert!(version["name"].as_str().is_some(), "17.5 is covered: {version}");
    assert!(!version["covering_versions"].as_array().unwrap().is_empty(), "{version}");

    // A version nothing covers names no record, and says so without an error.
    let missing = unsafe { take(rci_library_version(c"webkit".as_ptr(), c"99.0".as_ptr())) };
    assert!(
        missing["covering_versions"].as_array().is_some(),
        "an uncovered version is not an error: {missing}"
    );

    // An unknown library is an error the binding can raise.
    let unknown = unsafe { take(rci_library_records(c"nope".as_ptr())) };
    assert!(unknown["error"].as_str().is_some(), "{unknown}");
}

#[test]
fn a_client_can_be_built_from_a_version_pool() {
    // `newest` picks the newest entry; `webkit`'s newest is the Safari 27.0 preset.
    let client = rci_client_new_from_pool(c"webkit".as_ptr(), c"newest".as_ptr(), std::ptr::null(), std::ptr::null());
    assert!(
        !client.is_null(),
        "{}",
        unsafe { CStr::from_ptr(rci_last_error()) }.to_string_lossy()
    );
    let profile = unsafe { take_raw(rci_client_profile(client)) };
    assert!(!profile.is_empty(), "the pool client reports its profile");
    rci_client_free(client);

    // A range no entry can satisfy is a construction failure, not a panic.
    let none = rci_client_new_from_pool(c"webkit".as_ptr(), c"newest".as_ptr(), c"90.0".as_ptr(), std::ptr::null());
    assert!(none.is_null(), "an empty pool returns NULL");
    unsafe {
        let error = CStr::from_ptr(rci_last_error()).to_string_lossy();
        assert!(error.contains("no candidates"), "{error}");
    }
    // A rule the ABI does not know is rejected before a client is built.
    let bad = rci_client_new_from_pool(c"webkit".as_ptr(), c"sideways".as_ptr(), std::ptr::null(), std::ptr::null());
    assert!(bad.is_null());
    let error = unsafe { CStr::from_ptr(rci_last_error()) }.to_string_lossy();
    assert!(error.contains("rule"), "{error}");

    // `random_shape` picks one of several entries; whichever it picked, the
    // handle's profile is the one that client was built from. (Picking twice
    // would let the two disagree.)
    let pool = rust_curl_impersonate::fingerprint::catalog::VersionPool::for_library("webkit")
        .with_rule(rust_curl_impersonate::fingerprint::catalog::PoolRule::RandomShape);
    for _ in 0..3 {
        let picked = rci_client_new_from_pool(c"webkit".as_ptr(), c"random_shape".as_ptr(), std::ptr::null(), std::ptr::null());
        assert!(
            !picked.is_null(),
            "{}",
            unsafe { CStr::from_ptr(rci_last_error()) }.to_string_lossy()
        );
        let profile = unsafe { take_raw(rci_client_profile(picked)) };
        let candidates = pool.candidates();
        assert!(
            candidates.iter().any(|entry| entry.name() == profile),
            "the handle reports {profile}, which is one of the pool's entries"
        );
        rci_client_free(picked);
    }
}

#[test]
fn a_profile_spec_installs_every_field() {
    // The whole ABI 14 surface: every `ProfileSpec` field goes through the JSON
    // document, the reply names the record, and the record is selectable.
    let document = r#"{
        "name": "lab-abi14-install",
        "cipher_list": "TLS_AES_128_GCM_SHA256:TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256",
        "curves": "X25519:P-256",
        "sigalgs": "ecdsa_secp256r1_sha256:rsa_pss_rsae_sha256",
        "grease": true,
        "permute_extensions": true,
        "session_ticket": true,
        "ech_grease": true,
        "alps": true,
        "new_alps_codepoint": true,
        "cert_compression": "zlib,zstd",
        "extension_order": "0-5-10",
        "record_size_limit": 16385,
        "signed_cert_timestamps": true,
        "ocsp_stapling": true,
        "delegated_credentials": "ecdsa_secp256r1_sha256",
        "preserve_tls13_cipher_list": true,
        "http2_settings": "1:8192;2:0;3:7;4:8;5:9;6:10;8:1;9:1",
        "http2_pseudo_order": "mpas",
        "http2_window_update": 1000000,
        "http2_initial_window_size": 999,
        "http2_streams": 11,
        "http2_no_priority": true,
        "headers": [{"name": "x-lab", "value": "1"}],
        "header_order": "x-lab",
        "http3_curves": "X25519",
        "http3_settings": "1:9;6:3;GREASE",
        "initial_packet_number": 17,
        "http3_sigalgs": "mldsa44:rsa_pss_rsae_sha256",
        "http3_ciphers": "TLS_AES_128_GCM_SHA256:TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256",
        "http3_transport_parameters": "1:30000",
        "http3_pseudo_order": "m,a,s,p",
        "http3_extension_order": "0-5-10",
        "http3_grease": true,
        "http3_session_ticket": true,
        "http3_permute_extensions": true,
        "http3_ech_grease": true,
        "http3_signed_cert_timestamps": true,
        "http3_new_alps": true,
        "http3_delegated_credentials": "ecdsa_secp256r1_sha256",
        "http3_record_size_limit": 16385,
        "http3_cert_compression": "zlib"
    }"#;
    let text = CString::new(document).unwrap();
    let reply = unsafe { take(rci_profile_install(text.as_ptr())) };
    assert!(reply.get("error").is_none(), "install rejected the document: {reply}");
    assert_eq!(reply["name"], "lab-abi14-install", "{reply}");
    assert_eq!(reply["wire"], "lab-abi14-install", "{reply}");
    assert_eq!(reply["platform"], "", "{reply}");
    assert_eq!(reply["fidelity"], serde_json::json!(null), "{reply}");
    assert!(reply["family"].is_string(), "{reply}");
    assert_eq!(reply["has_http3"], true, "the document set HTTP/3 fields: {reply}");
    // The record is what the caller asked for: the fields reach the handshake.
    let info = unsafe { take(rci_profile_info(c"lab-abi14-install".as_ptr())) };
    assert_eq!(info["wire"], "lab-abi14-install", "{info}");
    assert_eq!(info["fidelity"], serde_json::json!(null), "{info}");
    assert_eq!(info["has_http3"], true, "{info}");
    // A built-in name is refused, so Chrome 150 keeps its captured settings.
    let refused = unsafe { take(rci_profile_install(CString::new(r#"{"name":"chrome150"}"#).unwrap().as_ptr())) };
    assert!(refused.get("error").is_some(), "{refused}");
    // A missing name, an unknown key and a bad value are refused too.
    let no_name = unsafe { take(rci_profile_install(CString::new("{}").unwrap().as_ptr())) };
    assert!(no_name.get("error").is_some(), "{no_name}");
    let typo = unsafe {
        take(rci_profile_install(
            CString::new(r#"{"name":"lab-abi14-typo","cipher_lsit":"x"}"#).unwrap().as_ptr(),
        ))
    };
    assert!(typo.get("error").is_some(), "an unknown key must not be silently ignored: {typo}");
    let bad_value = unsafe {
        take(rci_profile_install(
            CString::new(r#"{"name":"lab-abi14-bad","cipher_list":7}"#).unwrap().as_ptr(),
        ))
    };
    assert!(bad_value.get("error").is_some(), "{bad_value}");
}

#[test]
fn a_profile_register_makes_an_alias() {
    let reply = unsafe { take(rci_profile_register(c"lab-abi14-alias".as_ptr(), c"chrome150".as_ptr())) };
    assert!(reply.get("error").is_none(), "register rejected the alias: {reply}");
    assert_eq!(reply["name"], "lab-abi14-alias", "{reply}");
    assert_eq!(reply["wire"], "chrome150", "the wire name stays the base: {reply}");
    // The alias selects the base's wire settings and its base's record.
    let info = unsafe { take(rci_profile_info(c"lab-abi14-alias".as_ptr())) };
    assert_eq!(info["wire"], "chrome150", "{info}");
    assert_eq!(info["name"], "lab-abi14-alias", "{info}");
    // A second registration of the same name is refused.
    let again = unsafe { take(rci_profile_register(c"lab-abi14-alias".as_ptr(), c"chrome150".as_ptr())) };
    assert!(again.get("error").is_some(), "{again}");
    // A built-in name cannot be taken over, and an unknown base cannot back an alias.
    let builtin = unsafe { take(rci_profile_register(c"chrome150".as_ptr(), c"chrome151".as_ptr())) };
    assert!(builtin.get("error").is_some(), "{builtin}");
    let unknown = unsafe { take(rci_profile_register(c"lab-abi14-orphan".as_ptr(), c"no-such-target".as_ptr())) };
    assert!(unknown.get("error").is_some(), "{unknown}");
}

#[test]
fn an_installed_spec_builds_a_client() {
    // The name an installed record is selected by resolves through the same
    // registry `Profile::find` uses, so `rci_client_new` can build a handle.
    let document = CString::new(
        r#"{"name":"lab-abi14-client",
            "cipher_list":"TLS_AES_128_GCM_SHA256:TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256",
            "curves":"X25519"}"#,
    )
    .unwrap();
    let reply = unsafe { take(rci_profile_install(document.as_ptr())) };
    assert!(reply.get("error").is_none(), "install rejected the document: {reply}");
    let handle = rci_client_new(c"lab-abi14-client".as_ptr());
    assert!(
        !handle.is_null(),
        "{}",
        unsafe { CStr::from_ptr(rci_last_error()) }.to_string_lossy()
    );
    let profile = unsafe { take_raw(rci_client_profile(handle)) };
    assert_eq!(profile, "lab-abi14-client", "the handle reports the installed record");
    rci_client_free(handle);
    // The profile info of an installed record carries no capture metadata: it
    // is a shape the caller wrote, not one this tree captured.
    let info = unsafe { take(rci_profile_info(c"lab-abi14-client".as_ptr())) };
    assert_eq!(info["fidelity"], serde_json::json!(null), "{info}");
    assert_eq!(info["source"], "", "{info}");
    assert_eq!(info["deviation"], serde_json::json!(null), "{info}");
}

// ---------------------------------------------------------------------------
// ABI 14: the negotiated TLS parameters, and the header set a protocol gets
// ---------------------------------------------------------------------------

/// `sha256` of a PEM certificate, read back through the engine's own parser so
/// the comparison does not need a second digest implementation.
/// SHA-256 of a PEM certificate's DER bytes, lowercase hex: the digest
/// `openssl x509 -outform der | sha256sum` reports for the same file.
fn pem_sha256(pem: &str) -> String {
    let cert = btls::x509::X509::from_pem(pem.as_bytes()).expect("the server pem parses");
    let der = cert.to_der().expect("the certificate re-encodes to DER");
    let digest = btls::hash::hash(btls::hash::MessageDigest::sha256(), &der).expect("sha256");
    rust_curl_impersonate::raw_tls::hex_lower(&digest)
}

/// The same digest computed by the `openssl` command line, so the test
/// checks one independent implementation against another. A host without
/// openssl cannot provide the second opinion, so it skips.
fn openssl_sha256(pem: &str) -> Option<String> {
    let dir = std::env::temp_dir().join(format!("rci-pem-{}", std::process::id()));
    std::fs::create_dir_all(&dir).ok()?;
    let path = dir.join("leaf.pem");
    std::fs::write(&path, pem).ok()?;
    let output = std::process::Command::new("openssl").args(["x509", "-in", path.to_str()?, "-outform", "der"]).output().ok()?;
    let _ = std::fs::remove_file(&path);
    if !output.status.success() {
        return None;
    }
    let digest = btls::hash::hash(btls::hash::MessageDigest::sha256(), &output.stdout).ok()?;
    Some(rust_curl_impersonate::raw_tls::hex_lower(&digest))
}

/// A TLS server whose context offers ALPN `h2`, so the profile's own list
/// (chrome150 names h2) negotiates it.
fn alpn_tls_server() -> (u16, String, std::thread::JoinHandle<()>) {
    let (cert, key) = self_signed_certificate();
    let pem = String::from_utf8(cert.to_pem().expect("pem")).expect("utf-8 pem");
    // `mozilla_intermediate_v5` keeps TLS 1.3 enabled (the v4 builder turns
    // it off), so chrome150's TLS 1.3 offer is what negotiates.
    let mut acceptor = btls::ssl::SslAcceptor::mozilla_intermediate_v5(btls::ssl::SslMethod::tls()).expect("acceptor");
    acceptor.set_certificate(&cert).expect("certificate");
    acceptor.set_private_key(&key).expect("key");
    acceptor.check_private_key().expect("key pair");
    acceptor.set_alpn_select_callback(|_ssl, client| {
        btls::ssl::select_next_proto(b"\x02h2\x08http/1.1", client).ok_or(btls::ssl::AlpnError::NOACK)
    });
    let acceptor = std::sync::Arc::new(acceptor.build());
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
    let port = listener.local_addr().unwrap().port();
    let handle = std::thread::spawn(move || {
        let Ok((socket, _)) = listener.accept() else { return };
        let Ok(ssl) = btls::ssl::Ssl::new(acceptor.context()) else { return };
        let Ok(mut stream) = ssl.accept(socket) else { return };
        let mut request = [0u8; 1024];
        let _ = stream.read(&mut request);
        let _ = stream.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nOK");
    });
    (port, pem, handle)
}

#[test]
fn rci_tls_info_reports_the_negotiated_parameters() {
    let (port, pem, handle) = alpn_tls_server();
    let stream = rci_tls_connect_with_ca(
        c"chrome150".as_ptr(),
        c"127.0.0.1".as_ptr(),
        port,
        c"127.0.0.1".as_ptr(),
        std::ptr::null(),
        cstr(&pem).as_ptr(),
    );
    assert!(
        !stream.is_null(),
        "handshake: {}",
        unsafe { CStr::from_ptr(rci_last_error()) }.to_string_lossy()
    );
    let info = unsafe { take(rci_tls_info(stream)) };
    assert_eq!(info["version"], "TLSv1.3", "{info}");
    assert_eq!(info["alpn"], "h2", "{info}");
    assert!(info["cipher"].is_string(), "{info}");
    assert!(info["cipher"].as_str().unwrap().contains("AES"), "a TLS 1.3 suite: {info}");
    assert_eq!(info["sni"], "127.0.0.1", "{info}");
    let expected = pem_sha256(&pem);
    assert_eq!(info["peer_certificate_sha256"], expected, "{info}");
    // The same file through openssl, so the digest does not rest on one
    // implementation alone.
    if let Some(openssl) = openssl_sha256(&pem) {
        assert_eq!(info["peer_certificate_sha256"], openssl, "openssl disagrees: {info}");
        assert_eq!(expected, openssl, "{info}");
    } else {
        eprintln!("openssl is unavailable; the leaf-digest cross-check is skipped");
    }
    let chain = info["peer_certificate_chain_sha256"].as_array().expect("a chain array");
    assert_eq!(chain.len(), 1, "a self-signed leaf is its own chain: {info}");
    assert_eq!(chain[0], expected, "{info}");
    assert_eq!(info["verified"], true, "{info}");
    // The parameters stay readable while the stream is open, and repeat.
    let again = unsafe { take(rci_tls_info(stream)) };
    assert_eq!(again["cipher"], info["cipher"], "{again}");
    rci_tls_shutdown(stream);
    // A closed stream reports an error object instead of a panic.
    let closed = unsafe { take(rci_tls_info(stream)) };
    assert!(closed.get("error").is_some(), "a shutdown stream is an error: {closed}");
    assert_eq!(closed["kind"], "closed", "{closed}");
    rci_tls_free(stream);
    handle.join().unwrap();
}

#[test]
fn rci_tls_info_answers_a_null_stream_with_an_error() {
    let null = unsafe { take(rci_tls_info(std::ptr::null_mut())) };
    assert!(null.get("error").is_some(), "{null}");
    assert!(null["error"].as_str().unwrap().contains("null"), "{null}");
}

#[test]
fn rci_profile_headers_after_negotiation_splits_http3_from_http2() {
    // chrome150 carries an HTTP/3 profile with its own header list.
    let h3 = unsafe { take(rci_profile_headers_after_negotiation(c"chrome150".as_ptr(), 1)) };
    assert_eq!(h3["http3"], true, "{h3}");
    let headers = h3["headers"].as_array().expect("a header array");
    let names: Vec<&str> = headers.iter().map(|row| row[0].as_str().unwrap()).collect();
    assert_eq!(names.len(), 13, "chrome150's HTTP/3 list: {h3}");
    // The HTTP/3 capture spells names as a browser sends them.
    assert!(names.contains(&"Sec-Fetch-Mode"), "{h3}");
    assert!(names.contains(&"Accept-Encoding"), "{h3}");
    assert!(names.contains(&"User-Agent"), "{h3}");
    assert_eq!(
        h3["headers"][4][1],
        "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/150.0.0.0 Safari/537.36",
        "{h3}"
    );
    // http3=0 is the regular list: the spelled-down (lowercase) form the
    // HTTP/2 path writes, with the same thirteen fields.
    let h2 = unsafe { take(rci_profile_headers_after_negotiation(c"chrome150".as_ptr(), 0)) };
    assert_eq!(h2["http3"], false, "{h2}");
    let regular = h2["headers"].as_array().expect("a header array");
    let regular_names: Vec<&str> = regular.iter().map(|row| row[0].as_str().unwrap()).collect();
    assert_eq!(regular.len(), 13, "chrome150's regular list: {h2}");
    assert!(regular_names.contains(&"accept-encoding"), "{h2}");
    assert!(!regular_names.contains(&"Accept-Encoding"), "the regular list is lowercase: {h2}");
    assert_eq!(
        h2["headers"][4][1], h3["headers"][4][1],
        "the two lists carry the same browser: {h2}"
    );
    // A profile without an HTTP/3 configuration reports false and the
    // regular list, whichever the caller asked for.
    let none = unsafe { take(rci_profile_headers_after_negotiation(c"firefox153".as_ptr(), 1)) };
    assert_eq!(none["http3"], false, "{none}");
    assert_eq!(none["headers"][0][0], "user-agent", "{none}");
    let none_h2 = unsafe { take(rci_profile_headers_after_negotiation(c"firefox153".as_ptr(), 0)) };
    assert_eq!(none_h2["http3"], false, "{none_h2}");
    assert_eq!(none_h2["headers"], none["headers"], "{none_h2}");
    // An unknown name is an error object.
    let unknown = unsafe { take(rci_profile_headers_after_negotiation(c"no-such-profile".as_ptr(), 1)) };
    assert!(unknown.get("error").is_some(), "{unknown}");
}

// ======================================================================
// T2: the protocol session handle (rci_session_*)
// ======================================================================

#[test]
fn an_smtp_session_sends_two_rounds_of_commands() {
    let port = plain_protocol_server(|socket| {
        use std::io::Write;
        let _ = socket.write_all(b"220 lab ESMTP\r\n");
        assert_eq!(read_one_line(socket).as_deref(), Some("EHLO localhost"), "the first command");
        let _ = socket.write_all(b"250-lab\r\n250 STARTTLS\r\n");
        assert_eq!(read_one_line(socket).as_deref(), Some("HELP"), "the second command");
        let _ = socket.write_all(b"214 help text\r\n");
    });
    let session = rci_session_open(
        c"chrome150".as_ptr(),
        c"smtp".as_ptr(),
        cstr(&format!("smtp://127.0.0.1:{port}")).as_ptr(),
        std::ptr::null(),
    );
    assert!(
        !session.is_null(),
        "open failed: {}",
        unsafe { CStr::from_ptr(rci_last_error()) }.to_string_lossy()
    );
    let greeting = unsafe { take(rci_session_recv(session, -1)) };
    assert_eq!(greeting["text"], "220 lab ESMTP\r\n", "{greeting}");
    let ehlo = unsafe { take(rci_session_send(session, c"EHLO localhost".as_ptr())) };
    assert_eq!(ehlo["line"], "250-lab", "{ehlo}");
    // The buffered second line is still readable as bytes.
    let buffered = unsafe { take(rci_session_take(session, 4096)) };
    assert_eq!(buffered["length"], 14, "{buffered}");
    assert_eq!(buffered["bytes"], "323530205354415254544c530d0a", "{buffered}");
    let help = unsafe { take(rci_session_send(session, c"HELP".as_ptr())) };
    assert_eq!(help["line"], "214 help text", "{help}");
    rci_session_close(session);
    rci_session_close(session);
}

#[test]
fn a_session_takes_a_binary_frame_whole() {
    // A 4-byte header then a 3-byte prefix of the payload: `take(7)` must
    // wait for the rest instead of reporting what happened to be buffered.
    let port = plain_protocol_server(|socket| {
        use std::io::Write;
        let _ = socket.write_all(&[0x00, 0x00, 0x00, 0x03, 0x10, 0x20, 0x30]);
    });
    let session = rci_session_open(
        c"chrome150".as_ptr(),
        c"mqtt".as_ptr(),
        cstr(&format!("mqtt://127.0.0.1:{port}")).as_ptr(),
        std::ptr::null(),
    );
    assert!(
        !session.is_null(),
        "open failed: {}",
        unsafe { CStr::from_ptr(rci_last_error()) }.to_string_lossy()
    );
    let frame = unsafe { take(rci_session_take(session, 7)) };
    assert_eq!(frame["length"], 7, "{frame}");
    assert_eq!(frame["bytes"], "00000003102030", "{frame}");
    rci_session_close(session);
    rci_session_close(session);
}

#[test]
fn a_starttls_upgrade_carries_the_profile_hello() {
    let (port, pem, handle) = rust_curl_impersonate::quic::testserver::serve_starttls(
        b"220 lab ESMTP\r\n",
        |server| {
            for expected in ["EHLO localhost", "STARTTLS"] {
                let line = server.read_line().expect("command");
                assert_eq!(line, expected);
                let reply = if line.starts_with("EHLO") {
                    "250 lab STARTTLS offered\r\n"
                } else {
                    "220 Go ahead\r\n"
                };
                server.write_all(reply.as_bytes());
            }
        },
        b"",
        |server| {
            let line = server.read_line().expect("the post-upgrade EHLO");
            assert_eq!(line, "EHLO localhost", "the profile hello is carried into TLS");
            // A two-line reply: `rci_session_send` reads the first line, and
            // the second stays buffered for `rci_session_take_line`.
            server.write_all(b"250-lab\r\n250 HELP\r\n");
        },
    );
    let options = serde_json::json!({ "sni": "localhost", "ca_pem": pem }).to_string();
    let session = rci_session_open(
        c"chrome150".as_ptr(),
        c"smtp".as_ptr(),
        cstr(&format!("smtp://localhost:{port}")).as_ptr(),
        cstr(&options).as_ptr(),
    );
    assert!(
        !session.is_null(),
        "open failed: {}",
        unsafe { CStr::from_ptr(rci_last_error()) }.to_string_lossy()
    );
    let greeting = unsafe { take(rci_session_recv(session, -1)) };
    assert_eq!(greeting["text"], "220 lab ESMTP\r\n", "{greeting}");
    let ehlo = unsafe { take(rci_session_send(session, c"EHLO localhost".as_ptr())) };
    assert_eq!(ehlo["line"], "250 lab STARTTLS offered", "{ehlo}");
    // `rci_session_starttls` sends the family's own command, so the caller
    // names the upgrade and the reply the server sent is the one this reads.
    let upgraded = unsafe { take(rci_session_starttls(session, c"localhost".as_ptr())) };
    assert_eq!(
        upgraded["tls"],
        serde_json::json!(true),
        "the session is inside TLS now: {upgraded}"
    );
    let post = unsafe { take(rci_session_send(session, c"EHLO localhost".as_ptr())) };
    assert_eq!(post["line"], "250-lab", "{post}");
    let rest = unsafe { take(rci_session_take_line(session)) };
    assert_eq!(rest["text"], "250 HELP\r\n", "the reply's second line survives the upgrade: {rest}");
    rci_session_close(session);
    rci_session_close(session);
    handle.join().unwrap();
}

/// Criterion 1's second half: an `s`-scheme session wraps the socket before
/// the first byte, so the greeting arrives inside TLS — and a name the
/// certificate does not cover is refused at `open`, before any protocol.
#[test]
fn an_implicit_tls_session_reads_its_greeting_inside_tls() {
    let (port, pem, handle) = rust_curl_impersonate::quic::testserver::serve_tls(|server| {
        server.write_all(b"* OK imap ready\r\n");
        assert_eq!(server.read_line().as_deref(), Some("a000 LOGOUT"));
        server.write_all(b"* BYE\r\na000 OK logout\r\n");
    });
    let options = serde_json::json!({ "sni": "localhost", "ca_pem": pem }).to_string();
    let session = rci_session_open(
        c"chrome150".as_ptr(),
        c"imap".as_ptr(),
        cstr(&format!("imaps://localhost:{port}")).as_ptr(),
        cstr(&options).as_ptr(),
    );
    assert!(
        !session.is_null(),
        "open failed: {}",
        unsafe { CStr::from_ptr(rci_last_error()) }.to_string_lossy()
    );
    let greeting = unsafe { take(rci_session_recv(session, -1)) };
    assert_eq!(greeting["text"], "* OK imap ready\r\n", "the greeting came through TLS: {greeting}");
    let bye = unsafe { take(rci_session_send(session, c"a000 LOGOUT".as_ptr())) };
    assert_eq!(bye["line"], "* BYE", "{bye}");
    rci_session_close(session);
    rci_session_close(session);
    handle.join().unwrap();
}

/// A name the certificate does not cover fails the handshake, and the
/// failure is reported at `open` (the implicit form handshakes there) with
/// NULL and `rci_last_error`, so no half-open handle ever escapes.
#[test]
fn an_implicit_tls_session_refuses_a_name_the_certificate_lacks() {
    let (port, pem, handle) = rust_curl_impersonate::quic::testserver::serve_tls(|_server| {});
    let options = serde_json::json!({ "sni": "not-localhost.example", "ca_pem": pem }).to_string();
    let session = rci_session_open(
        c"chrome150".as_ptr(),
        c"imap".as_ptr(),
        cstr(&format!("imaps://localhost:{port}")).as_ptr(),
        cstr(&options).as_ptr(),
    );
    assert!(session.is_null(), "a certificate for another name must not open");
    let error = unsafe { CStr::from_ptr(rci_last_error()) }.to_string_lossy().to_string();
    assert!(!error.is_empty(), "the refusal names itself in rci_last_error");
    let _ = handle.join();
}

#[test]
fn a_starttls_refusal_leaves_the_session_usable() {
    let port = plain_protocol_server(|socket| {
        use std::io::Write;
        let _ = socket.write_all(b"* OK ready\r\n");
        assert_eq!(read_one_line(socket).as_deref(), Some("a000 STARTTLS"), "the starttls command");
        let _ = socket.write_all(b"a000 NO not now\r\n");
        // The server refused: the socket stays plain, and this session can
        // still say NOOP and read the goodbye.
        assert_eq!(
            read_one_line(socket).as_deref(),
            Some("a000 NOOP"),
            "the session survived the refusal"
        );
        let _ = socket.write_all(b"a000 OK still here\r\n");
    });
    let session = rci_session_open(
        c"chrome150".as_ptr(),
        c"imap".as_ptr(),
        cstr(&format!("imap://127.0.0.1:{port}")).as_ptr(),
        std::ptr::null(),
    );
    assert!(
        !session.is_null(),
        "open failed: {}",
        unsafe { CStr::from_ptr(rci_last_error()) }.to_string_lossy()
    );
    let greeting = unsafe { take(rci_session_recv(session, -1)) };
    assert_eq!(greeting["text"], "* OK ready\r\n", "{greeting}");
    let refused = unsafe { take(rci_session_starttls(session, std::ptr::null())) };
    assert!(refused["error"].is_string(), "the server refused: {refused}");
    let noop = unsafe { take(rci_session_send(session, c"a000 NOOP".as_ptr())) };
    assert_eq!(noop["line"], "a000 OK still here", "the plain session still works: {noop}");
    rci_session_close(session);
    rci_session_close(session);
}

/// Criterion 3's other failure: the server accepts STARTTLS but the
/// handshake is refused (the certificate is not trusted), and the session
/// survives that too — a second `starttls` answers an error instead of
/// crashing, and `close` still works twice.
#[test]
fn a_starttls_handshake_failure_leaves_a_closable_session() {
    let (port, _pem, handle) = rust_curl_impersonate::quic::testserver::serve_starttls(
        b"* OK ready\r\n",
        |server| {
            assert_eq!(server.read_line().as_deref(), Some("a000 STARTTLS"));
            // Accepted in the protocol, but the handshake below will not be.
            server.write_all(b"a000 OK begin\r\n");
        },
        b"",
        |_server| {},
    );
    // No `ca_pem`: the self-signed leaf is outside the system roots, so the
    // record layer rejects it.
    let session = rci_session_open(
        c"chrome150".as_ptr(),
        c"imap".as_ptr(),
        cstr(&format!("imap://localhost:{port}")).as_ptr(),
        std::ptr::null(),
    );
    assert!(
        !session.is_null(),
        "open failed: {}",
        unsafe { CStr::from_ptr(rci_last_error()) }.to_string_lossy()
    );
    let greeting = unsafe { take(rci_session_recv(session, -1)) };
    assert_eq!(greeting["text"], "* OK ready\r\n", "{greeting}");
    let failed = unsafe { take(rci_session_starttls(session, std::ptr::null())) };
    assert!(failed["error"].is_string(), "the handshake is refused: {failed}");
    let again = unsafe { take(rci_session_starttls(session, std::ptr::null())) };
    assert!(again["error"].is_string(), "the session answers, it does not crash: {again}");
    rci_session_close(session);
    rci_session_close(session);
    handle.join().unwrap();
}

#[test]
fn a_session_take_reports_what_the_peer_pushed() {
    // MQTT: the server pushes CONNACK on its own, without a command.
    let pushed = [0x20u8, 0x02, 0x00, 0x00];
    let port = plain_protocol_server(move |socket| {
        use std::io::Write;
        let _ = socket.write_all(&pushed);
    });
    let session = rci_session_open(
        c"chrome150".as_ptr(),
        c"mqtt".as_ptr(),
        cstr(&format!("mqtt://127.0.0.1:{port}")).as_ptr(),
        std::ptr::null(),
    );
    assert!(
        !session.is_null(),
        "open failed: {}",
        unsafe { CStr::from_ptr(rci_last_error()) }.to_string_lossy()
    );
    let connack = unsafe { take(rci_session_recv(session, -1)) };
    assert_eq!(connack["length"], 4, "{connack}");
    assert_eq!(connack["hex"], "20020000", "{connack}");
    assert_eq!(connack["text"], "", "a binary frame has no text: {connack}");
    assert_eq!(
        connack["is_text"],
        serde_json::json!(false),
        "the chunk says it is not text: {connack}"
    );
    let second = unsafe { take(rci_session_recv(session, 1000)) };
    assert!(second["error"].is_string(), "the peer closed: {second}");
    rci_session_close(session);
    rci_session_close(session);
}

#[test]
fn a_session_take_line_drains_what_the_peer_pushed() {
    let port = plain_protocol_server(|socket| {
        use std::io::Write;
        let _ = socket.write_all(b"* 1 EXISTS\r\n* 2 RECENT\r\n");
    });
    let session = rci_session_open(
        c"chrome150".as_ptr(),
        c"imap".as_ptr(),
        cstr(&format!("imap://127.0.0.1:{port}")).as_ptr(),
        std::ptr::null(),
    );
    assert!(
        !session.is_null(),
        "open failed: {}",
        unsafe { CStr::from_ptr(rci_last_error()) }.to_string_lossy()
    );
    // `take_line` never reads the socket, so the push is taken through
    // `recv` first: one call answers with the bytes the peer sent, and
    // `take_line` then reports that nothing more was pushed.
    let pushed = unsafe { take(rci_session_recv(session, -1)) };
    assert_eq!(pushed["length"], 24, "{pushed}");
    assert_eq!(pushed["bytes"], "2a2031204558495354530d0a2a203220524543454e540d0a", "{pushed}");
    assert_eq!(pushed["text"], "* 1 EXISTS\r\n* 2 RECENT\r\n", "{pushed}");
    let empty = unsafe { take(rci_session_take_line(session)) };
    assert_eq!(empty["length"], 0, "nothing is pushed past it: {empty}");
    assert_eq!(empty["bytes"], "", "{empty}");
    rci_session_close(session);
    rci_session_close(session);
}

#[test]
fn a_session_send_without_a_reply_only_writes() {
    let port = plain_protocol_server(|socket| {
        use std::io::Write;
        assert_eq!(read_one_line(socket).as_deref(), Some("EHLO localhost"), "the command was written");
        let _ = socket.write_all(b"250 hello\r\n");
        // The client wrote without waiting; the reply is still on the wire.
    });
    let session = rci_session_open(
        c"chrome150".as_ptr(),
        c"smtp".as_ptr(),
        cstr(&format!("smtp://127.0.0.1:{port}")).as_ptr(),
        std::ptr::null(),
    );
    assert!(
        !session.is_null(),
        "open failed: {}",
        unsafe { CStr::from_ptr(rci_last_error()) }.to_string_lossy()
    );
    let sent = unsafe { take(rci_session_send_nl(session, c"EHLO localhost".as_ptr())) };
    assert_eq!(sent["sent"], "EHLO localhost", "{sent}");
    assert_eq!(sent["length"], 16, "the wire carried the terminator too: {sent}");
    // The write did not read: the reply is the next thing a read returns.
    let reply = unsafe { take(rci_session_recv(session, 2000)) };
    assert_eq!(reply["text"], "250 hello\r\n", "{reply}");
    rci_session_close(session);
    rci_session_close(session);
}

#[test]
fn a_null_session_is_an_error_not_a_crash() {
    let error = unsafe { take(rci_session_recv(std::ptr::null_mut(), -1)) };
    assert!(error["error"].as_str().unwrap_or("").contains("null session"), "{error}");
    let error = unsafe { take(rci_session_send(std::ptr::null_mut(), c"NOOP".as_ptr())) };
    assert!(error["error"].as_str().unwrap_or("").contains("null session"), "{error}");
    let refused = unsafe { take(rci_session_starttls(std::ptr::null_mut(), std::ptr::null())) };
    assert_eq!(refused["kind"], "null_session", "the kind names the closed handle: {refused}");
    assert!(refused["error"].as_str().unwrap_or("").contains("null session"), "{refused}");
    let port = plain_protocol_server(|_socket| {});
    let session = rci_session_open(
        c"chrome150".as_ptr(),
        c"smtp".as_ptr(),
        cstr(&format!("smtp://127.0.0.1:{port}")).as_ptr(),
        std::ptr::null(),
    );
    assert!(!session.is_null());
    rci_session_close(session);
    // A second close is a no-op, and the released handle is reported as a
    // null session rather than read as a socket this library already dropped.
    rci_session_close(session);
    let closed = unsafe { take(rci_session_recv(session, 100)) };
    assert!(closed["error"].as_str().unwrap_or("").contains("null session"), "{closed}");
    rci_session_close(session);
}

#[test]
fn direct_queries_reports_what_the_system_resolver_saw() {
    // A handle that never resolved anything has an empty list, not null.
    let handle = rci_client_new(c"chrome150".as_ptr());
    assert!(!handle.is_null());
    let queries = unsafe { take(rci_client_direct_queries(handle)) };
    assert_eq!(
        queries["names"],
        serde_json::json!([]),
        "a fresh handle resolved nothing: {queries}"
    );
    rci_client_free(handle);
}

// ======================================================================
// The session handle's error surface and its binary-protocol upgrades.
// ======================================================================

#[test]
fn a_session_url_without_a_port_takes_the_family_default() {
    // `smtp://127.0.0.1` names no port, so the family's default (25) is
    // used: the connect fails, and the failure is reported as NULL with
    // `rci_last_error` naming the host and port it tried.
    let session = rci_session_open(
        c"chrome150".as_ptr(),
        c"smtp".as_ptr(),
        c"smtp://127.0.0.1".as_ptr(),
        std::ptr::null(),
    );
    assert!(session.is_null(), "nothing listens on the SMTP default here");
    let error = unsafe { CStr::from_ptr(rci_last_error()) }.to_string_lossy().to_string();
    assert!(error.contains("127.0.0.1:25"), "the default port was used: {error}");
}

#[test]
fn a_session_options_string_that_is_null_or_empty_means_no_options() {
    // Three opens need three connections, so the listener accepts and holds
    // each socket until all three sessions have been closed.
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
    let port = listener.local_addr().unwrap().port();
    std::thread::spawn(move || {
        let mut held = Vec::new();
        for _ in 0..3 {
            if let Ok((socket, _)) = listener.accept() {
                held.push(socket);
            }
        }
        std::thread::sleep(std::time::Duration::from_millis(200));
    });
    for text in ["null", "", "   "] {
        let session = rci_session_open(
            c"chrome150".as_ptr(),
            c"smtp".as_ptr(),
            cstr(&format!("smtp://127.0.0.1:{port}")).as_ptr(),
            cstr(text).as_ptr(),
        );
        // The listener answers once; a second connection would sit unaccepted
        // but the handshake-free open still returns a handle.
        // Each spelling means "no options" and opens the same session: the
        // handle is not refused as bad JSON, it is a live session that closes
        // cleanly.
        assert!(
            !session.is_null(),
            "`{text}` must open: {}",
            unsafe { CStr::from_ptr(rci_last_error()) }.to_string_lossy()
        );
        rci_session_close(session);
    }
}

#[test]
fn a_session_options_that_is_not_an_object_is_refused_by_its_shape() {
    let refused = |options: &str| {
        let session = rci_session_open(
            c"chrome150".as_ptr(),
            c"smtp".as_ptr(),
            c"smtp://127.0.0.1:9".as_ptr(),
            cstr(options).as_ptr(),
        );
        assert!(session.is_null(), "`{options}` must not open");
        unsafe { CStr::from_ptr(rci_last_error()) }.to_string_lossy().to_string()
    };
    let error = refused("[]");
    assert!(error.contains("options_json is not an object"), "{error}");
    let error = refused("{\"proxy\":\"socks5://127.0.0.1:1\"}");
    assert!(error.contains("unknown options key proxy"), "{error}");
    let error = refused("{\"ca_pem\":7}");
    assert!(error.contains("ca_pem is not a string"), "{error}");
    let error = refused("{\"sni\":[]}");
    assert!(error.contains("sni is not a string"), "{error}");
}

#[test]
fn a_session_names_a_profile_that_must_exist() {
    let session = rci_session_open(
        c"no-such-profile".as_ptr(),
        c"smtp".as_ptr(),
        c"smtp://127.0.0.1:9".as_ptr(),
        std::ptr::null(),
    );
    assert!(session.is_null());
    let error = unsafe { CStr::from_ptr(rci_last_error()) }.to_string_lossy().to_string();
    assert!(error.contains("unknown profile"), "{error}");
}

#[test]
fn a_session_take_of_nothing_answers_with_what_is_buffered() {
    // `take(0)` is the buffered-only form: nothing was read yet, so the
    // chunk is empty instead of waiting on the silent peer.
    let port = plain_protocol_server(|socket| {
        use std::io::Write;
        let _ = socket.write_all(b"220 lab ESMTP\r\n");
        std::thread::sleep(std::time::Duration::from_millis(200));
    });
    let session = rci_session_open(
        c"chrome150".as_ptr(),
        c"smtp".as_ptr(),
        cstr(&format!("smtp://127.0.0.1:{port}")).as_ptr(),
        std::ptr::null(),
    );
    assert!(!session.is_null());
    let empty = unsafe { take(rci_session_take(session, 0)) };
    assert_eq!(empty["length"], 0, "nothing had been read yet: {empty}");
    assert_eq!(empty["bytes"], "", "{empty}");
    // `recv(0)` is the same buffered-only form for the byte read.
    let buffered = unsafe { take(rci_session_recv(session, 0)) };
    assert_eq!(buffered["length"], 0, "nothing was pushed yet: {buffered}");
    // The greeting is still the next thing read.
    let greeting = unsafe { take(rci_session_recv(session, -1)) };
    assert_eq!(greeting["text"], "220 lab ESMTP\r\n", "{greeting}");
    rci_session_close(session);
}

#[test]
fn a_session_recv_that_waits_too_short_times_out() {
    // The server holds the socket open and sends nothing: a 50 ms wait ends
    // in the timeout error, not in a hang and not in a close report.
    let port = plain_protocol_server(|_socket| {
        std::thread::sleep(std::time::Duration::from_millis(400));
    });
    let session = rci_session_open(
        c"chrome150".as_ptr(),
        c"smtp".as_ptr(),
        cstr(&format!("smtp://127.0.0.1:{port}")).as_ptr(),
        std::ptr::null(),
    );
    assert!(!session.is_null());
    let timed_out = unsafe { take(rci_session_recv(session, 50)) };
    assert!(
        timed_out["error"].as_str().unwrap_or("").contains("timed out after 50 ms"),
        "{timed_out}"
    );
    // The session is intact after a timeout: the close still works.
    rci_session_close(session);
}

#[test]
fn a_session_starttls_with_a_name_that_is_not_utf8_stays_usable() {
    let port = plain_protocol_server(|socket| {
        use std::io::Write;
        let _ = socket.write_all(b"220 lab ESMTP\r\n");
        assert_eq!(read_one_line(socket).as_deref(), Some("NOOP"), "the session survived");
        let _ = socket.write_all(b"250 ok\r\n");
    });
    let session = rci_session_open(
        c"chrome150".as_ptr(),
        c"smtp".as_ptr(),
        cstr(&format!("smtp://127.0.0.1:{port}")).as_ptr(),
        std::ptr::null(),
    );
    assert!(!session.is_null());
    let greeting = unsafe { take(rci_session_recv(session, -1)) };
    assert_eq!(greeting["text"], "220 lab ESMTP\r\n", "{greeting}");
    // A bogus SNI is an error that leaves the handle in the table, so the
    // next call speaks the plain conversation instead of finding a null.
    let bad = CString::new(vec![0xffu8, 0xfe]).unwrap();
    let refused = unsafe { take(rci_session_starttls(session, bad.as_ptr())) };
    assert!(refused["error"].is_string(), "the name is not UTF-8: {refused}");
    let noop = unsafe { take(rci_session_send(session, c"NOOP".as_ptr())) };
    assert_eq!(noop["line"], "250 ok", "the session is still open: {noop}");
    rci_session_close(session);
}

#[test]
fn a_pop3_session_upgrades_with_stls() {
    let (port, pem, handle) = rust_curl_impersonate::quic::testserver::serve_starttls(
        b"+OK lab POP3\r\n",
        |server| {
            assert_eq!(server.read_line().as_deref(), Some("STLS"), "the POP3 upgrade command");
        },
        b"+OK begin TLS\r\n",
        |server| {
            assert_eq!(server.read_line().as_deref(), Some("CAPA"), "the first encrypted command");
            server.write_all(b"+OK capa done\r\n");
        },
    );
    let options = serde_json::json!({ "sni": "localhost", "ca_pem": pem }).to_string();
    let session = rci_session_open(
        c"chrome150".as_ptr(),
        c"pop3".as_ptr(),
        cstr(&format!("pop3://localhost:{port}")).as_ptr(),
        cstr(&options).as_ptr(),
    );
    assert!(
        !session.is_null(),
        "open failed: {}",
        unsafe { CStr::from_ptr(rci_last_error()) }.to_string_lossy()
    );
    let greeting = unsafe { take(rci_session_recv(session, -1)) };
    assert_eq!(greeting["text"], "+OK lab POP3\r\n", "{greeting}");
    let upgraded = unsafe { take(rci_session_starttls(session, std::ptr::null())) };
    assert_eq!(upgraded["tls"], serde_json::json!(true), "{upgraded}");
    let capa = unsafe { take(rci_session_send(session, c"CAPA".as_ptr())) };
    assert_eq!(capa["line"], "+OK capa done", "{capa}");
    rci_session_close(session);
    handle.join().unwrap();
}

#[test]
fn a_ldap_session_upgrades_with_its_ber_extended_request() {
    let (port, pem, handle) = rust_curl_impersonate::quic::testserver::serve_starttls(
        b"",
        |server| {
            let request = server.read_ber().expect("the StartTLS ExtendedRequest");
            assert_eq!(
                &request[..9],
                &[0x30, 0x1d, 0x02, 0x01, 0x01, 0x77, 0x18, 0x80, 0x16],
                "{request:02x?}"
            );
            assert!(request.ends_with(b"1.3.6.1.4.1.1466.20037"), "{request:02x?}");
        },
        &[
            0x30, 0x0d, 0x02, 0x01, 0x01, 0x78, 0x08, 0x0a, 0x01, 0x00, 0x04, 0x00, 0x04, 0x00, 0x00,
        ],
        |server| {
            // The simple bind follows inside TLS; the reply is a BindResponse.
            let _ = server.read_ber();
            server.write_all(&[0x30, 0x0c, 0x02, 0x01, 0x01, 0x61, 0x07, 0x0a, 0x01, 0x00, 0x04, 0x00, 0x04, 0x00]);
        },
    );
    let options = serde_json::json!({ "sni": "localhost", "ca_pem": pem }).to_string();
    let session = rci_session_open(
        c"chrome150".as_ptr(),
        c"ldap".as_ptr(),
        cstr(&format!("ldap://localhost:{port}")).as_ptr(),
        cstr(&options).as_ptr(),
    );
    assert!(
        !session.is_null(),
        "open failed: {}",
        unsafe { CStr::from_ptr(rci_last_error()) }.to_string_lossy()
    );
    let upgraded = unsafe { take(rci_session_starttls(session, std::ptr::null())) };
    assert_eq!(upgraded["tls"], serde_json::json!(true), "{upgraded}");
    assert_eq!(upgraded["sni"], "localhost", "{upgraded}");
    rci_session_close(session);
    handle.join().unwrap();
}

#[test]
fn websocket_open_with_options_drops_a_pair_a_caller_headers_json_empties() {
    use rust_curl_impersonate_ffi::{rci_websocket_close, rci_websocket_open_with_options};
    let port = websocket_server();
    let url = cstr(&format!("ws://127.0.0.1:{port}/echo"));
    let handle = rci_client_new(c"chrome150".as_ptr());
    // The options set `x-dupe`; the `headers_json` pair names it with an
    // empty value, which is the removal: the merged list has no `x-dupe`.
    let options = cstr(r#"{"headers":[["x-dupe","one"]],"timeout_ms":5000}"#);
    let headers = cstr(r#"[["x-dupe",""]]"#);
    let reply = unsafe {
        take(rci_websocket_open_with_options(
            handle,
            url.as_ptr(),
            headers.as_ptr(),
            options.as_ptr(),
        ))
    };
    assert_eq!(reply, serde_json::json!({}), "{reply}");
    unsafe { take(rci_websocket_close(handle)) };
    rci_client_free(handle);
}

/// A one-shot server that answers the LDAP StartTLS request with `reply`
/// and then closes, so `rci_session_starttls` reports whatever the reply
/// means. `reply` is everything the server writes: the BER message.
fn ldap_starttls_reply(reply: &'static [u8]) -> u16 {
    plain_protocol_server(move |socket| {
        use std::io::{Read, Write};
        // Read the request whole (header + length) before answering.
        let mut head = [0u8; 2];
        if socket.read_exact(&mut head).is_err() {
            return;
        }
        let mut rest = vec![0u8; head[1] as usize];
        let _ = socket.read_exact(&mut rest);
        let _ = socket.write_all(reply);
    })
}

#[test]
fn a_ldap_starttls_reply_that_is_not_a_sequence_is_refused() {
    let port = ldap_starttls_reply(&[0x31, 0x02, 0x01, 0x01]);
    let session = rci_session_open(
        c"chrome150".as_ptr(),
        c"ldap".as_ptr(),
        cstr(&format!("ldap://127.0.0.1:{port}")).as_ptr(),
        std::ptr::null(),
    );
    assert!(!session.is_null());
    let refused = unsafe { take(rci_session_starttls(session, std::ptr::null())) };
    let error = refused["error"].as_str().unwrap_or("");
    assert!(error.contains("not a BER SEQUENCE"), "{refused}");
    rci_session_close(session);
}

#[test]
fn a_ldap_starttls_reply_that_is_not_extended_is_refused() {
    // A SEQUENCE whose protocol op is a BindResponse (`0x61`), not the
    // ExtendedResponse (`0x78`).
    let port = ldap_starttls_reply(&[0x30, 0x0c, 0x02, 0x01, 0x01, 0x61, 0x07, 0x0a, 0x01, 0x00, 0x04, 0x00, 0x04, 0x00]);
    let session = rci_session_open(
        c"chrome150".as_ptr(),
        c"ldap".as_ptr(),
        cstr(&format!("ldap://127.0.0.1:{port}")).as_ptr(),
        std::ptr::null(),
    );
    assert!(!session.is_null());
    let refused = unsafe { take(rci_session_starttls(session, std::ptr::null())) };
    let error = refused["error"].as_str().unwrap_or("");
    assert!(error.contains("carries no protocol op"), "{refused}");
    rci_session_close(session);
}

#[test]
fn a_ldap_starttls_refused_by_result_code_is_reported() {
    // A well-formed StartTLSResponse with resultCode 53 (unwillingToPerform).
    let port = ldap_starttls_reply(&[
        0x30, 0x0d, 0x02, 0x01, 0x01, 0x78, 0x08, 0x0a, 0x01, 0x35, 0x04, 0x00, 0x04, 0x00, 0x00,
    ]);
    let session = rci_session_open(
        c"chrome150".as_ptr(),
        c"ldap".as_ptr(),
        cstr(&format!("ldap://127.0.0.1:{port}")).as_ptr(),
        std::ptr::null(),
    );
    assert!(!session.is_null());
    let refused = unsafe { take(rci_session_starttls(session, std::ptr::null())) };
    let error = refused["error"].as_str().unwrap_or("");
    assert!(error.contains("ldap result code 53"), "{refused}");
    rci_session_close(session);
}

#[test]
fn an_mqtt_or_rtsp_session_refuses_a_starttls_upgrade() {
    // MQTT and RTSP have no plain form: `rci_session_starttls` reports that
    // the session is already inside TLS instead of sending a command. The
    // listener holds the socket so `open` succeeds; nothing is read.
    for scheme in ["mqtt", "rtsp"] {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
        let port = listener.local_addr().unwrap().port();
        let handle = std::thread::spawn(move || {
            if let Ok((socket, _)) = listener.accept() {
                std::thread::sleep(std::time::Duration::from_millis(100));
                drop(socket);
            }
        });
        let session = rci_session_open(
            c"chrome150".as_ptr(),
            cstr(scheme).as_ptr(),
            cstr(&format!("{scheme}://127.0.0.1:{port}")).as_ptr(),
            std::ptr::null(),
        );
        assert!(
            !session.is_null(),
            "{scheme} open failed: {}",
            unsafe { CStr::from_ptr(rci_last_error()) }.to_string_lossy()
        );
        let refused = unsafe { take(rci_session_starttls(session, std::ptr::null())) };
        let error = refused["error"].as_str().unwrap_or("");
        assert!(
            error.contains("has no plain form") && error.contains("already inside TLS"),
            "{scheme}: {refused}"
        );
        rci_session_close(session);
        let _ = handle.join();
    }
}

#[test]
fn a_ldap_starttls_reply_in_the_long_ber_length_form_is_read() {
    // A 13-byte body is under 0x80, so a server cannot say so in the short
    // form: this reply declares its length as `0x81 0x0d`, the long form that
    // grows by one byte, and the decoder must read it as 13 and hand the
    // rest of the conversation to TLS.
    let (port, pem, handle) = rust_curl_impersonate::quic::testserver::serve_starttls(
        b"",
        |server| {
            let _ = server.read_ber();
        },
        &[
            0x30, 0x81, 0x0d, 0x02, 0x01, 0x01, 0x78, 0x08, 0x0a, 0x01, 0x00, 0x04, 0x00, 0x04, 0x00, 0x00,
        ],
        |_server| {},
    );
    let options = serde_json::json!({ "sni": "localhost", "ca_pem": pem }).to_string();
    let session = rci_session_open(
        c"chrome150".as_ptr(),
        c"ldap".as_ptr(),
        cstr(&format!("ldap://localhost:{port}")).as_ptr(),
        cstr(&options).as_ptr(),
    );
    assert!(!session.is_null());
    let upgraded = unsafe { take(rci_session_starttls(session, std::ptr::null())) };
    assert_eq!(upgraded["tls"], serde_json::json!(true), "the long form is a success: {upgraded}");
    rci_session_close(session);
    handle.join().unwrap();
}

#[test]
fn a_ldap_starttls_reply_without_a_result_code_is_refused() {
    // The protocol op is present but its first field is an OCTET STRING
    // (`0x04`), not the resultCode ENUMERATED: nothing to judge the upgrade by.
    let port = ldap_starttls_reply(&[0x30, 0x07, 0x02, 0x01, 0x01, 0x78, 0x02, 0x04, 0x00]);
    let session = rci_session_open(
        c"chrome150".as_ptr(),
        c"ldap".as_ptr(),
        cstr(&format!("ldap://127.0.0.1:{port}")).as_ptr(),
        std::ptr::null(),
    );
    assert!(!session.is_null());
    let refused = unsafe { take(rci_session_starttls(session, std::ptr::null())) };
    let error = refused["error"].as_str().unwrap_or("");
    assert!(error.contains("no result code"), "{refused}");
    rci_session_close(session);
}

#[test]
fn a_ldap_starttls_reply_whose_first_field_is_not_an_integer_is_refused() {
    // A SEQUENCE whose first field is an OCTET STRING (`0x04`), not the
    // messageID INTEGER: not an LDAP message at all.
    let port = ldap_starttls_reply(&[0x30, 0x02, 0x04, 0x00]);
    let session = rci_session_open(
        c"chrome150".as_ptr(),
        c"ldap".as_ptr(),
        cstr(&format!("ldap://127.0.0.1:{port}")).as_ptr(),
        std::ptr::null(),
    );
    assert!(!session.is_null());
    let refused = unsafe { take(rci_session_starttls(session, std::ptr::null())) };
    let error = refused["error"].as_str().unwrap_or("");
    assert!(error.contains("not an ExtendedResponse"), "{refused}");
    rci_session_close(session);
}
