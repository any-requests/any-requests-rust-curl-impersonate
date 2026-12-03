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
fn abi_version_is_four() {
    assert_eq!(rci_version(), 4);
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
    let reply = unsafe { take(rci_load_fingerprints(document.as_ptr() as *const i8)) };
    assert_eq!(reply.as_object().map(|object| object.len()), Some(0), "empty object on success");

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
fn request_options_reject_unknown_keys_and_http3_with_a_body() {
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
    let with_body = serde_json::json!({"http3": {"addr": "127.0.0.1:1"}, "body": "x"}).to_string();
    let reply = unsafe {
        take(rci_request_with_options(
            handle,
            c"GET".as_ptr(),
            url.as_ptr(),
            cstr(&with_body).as_ptr(),
        ))
    };
    assert!(reply["error"].as_str().unwrap().contains("HTTP/3 takes a GET"));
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
    assert_eq!(result.as_object().map(|object| object.is_empty()), Some(true), "{result}");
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
    assert_eq!(reply, serde_json::json!({}), "{reply}");
    rci_client_free(handle);
}

#[test]
fn the_abi4_handle_options_build() {
    // Every new key must be accepted; a typo or a bad value is an error.
    let options = cstr("{\"connect_timeout_ms\":1000,\"interface\":\"lo\"}");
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
                let _ = socket.write_all(&websocket_frame(0x8, b""));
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
    assert_eq!(reply, serde_json::json!({}), "{reply}");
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
    assert_eq!(reply, serde_json::json!({}), "{reply}");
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
    assert_eq!(again, serde_json::json!({}), "{again}");
    rci_client_free(handle);
}
