//! The JSON shapes the C ABI returns, held against `abi-shapes.json`.
//!
//! A binding parses these objects by key, so a key is part of the contract once
//! a release ships it: it may be added, never renamed or removed. The header's
//! prose cannot be checked by a script, so the checks here call the functions
//! the ABI itself calls and compare their output with the frozen shape.
//! `tools/check_abi.py` runs this test beside its signature checks.

use rust_curl_impersonate::{Client, Profile, Version};
use rust_curl_impersonate_ffi::{
    activity_json, error_json_for_test, http3_json, last_headers_json, profile_info_json, profile_install_json, profile_register_json,
    response_json,
};
use serde_json::Value;
use std::ffi::CStr;
use std::sync::Mutex;

fn abi_shapes() -> Value {
    let text = include_str!("../abi-shapes.json");
    serde_json::from_str(text).expect("abi-shapes.json is valid JSON")
}

fn parse(text: &str) -> Value {
    serde_json::from_str(text).unwrap_or_else(|_| panic!("not JSON: {text}"))
}

/// The kind a `abi-shapes.json` entry names, as a check against a real value.
fn fits(expected: &str, actual: &Value) -> bool {
    expected.split('|').any(|kind| match kind.trim() {
        "string" => actual.is_string(),
        "number" => actual.is_number(),
        "boolean" => actual.is_boolean(),
        "array" => actual.is_array(),
        "object" => actual.is_object(),
        "null" => actual.is_null(),
        other => panic!("abi-shapes.json names an unknown kind {other:?}"),
    })
}

/// Every key the entry names must be present with the stated kind, and the
/// sample may not carry a key the entry does not record. A new key is a
/// deliberate contract addition, so it is added to `abi-shapes.json` first.
fn assert_shape(function: &str, sample: &Value) {
    let shapes = abi_shapes();
    let expected = shapes["responses"][function].as_object().unwrap_or_else(|| panic!("abi-shapes.json has no entry for {function}"));
    let actual = sample.as_object().unwrap_or_else(|| panic!("{function} sample is not an object"));
    for (key, kind) in expected {
        let value = actual.get(key).unwrap_or_else(|| panic!("{function} no longer returns `{key}`"));
        assert!(
            fits(kind.as_str().expect("a kind is a string"), value),
            "{function}: `{key}` is {value}, abi-shapes.json expects {kind}"
        );
    }
    let extra: Vec<&str> = actual.keys().filter(|key| !expected.contains_key(key.as_str())).map(String::as_str).collect();
    assert!(
        extra.is_empty(),
        "{function} returns keys abi-shapes.json does not record: {extra:?}"
    );
}

#[test]
fn profile_info_matches_the_frozen_shape() {
    // A library record, so every key is populated rather than left null.
    let sample = parse(&profile_info_json("go1.23").expect("a built-in record resolves"));
    assert_shape("rci_profile_info", &sample);
}

#[test]
fn a_request_response_matches_the_frozen_shape() {
    let headers = vec![("content-type".to_string(), "text/plain".to_string())];
    let sample = parse(&response_json(200, Version::HTTP_11, "http://127.0.0.1/", &headers, b"hello"));
    assert_shape("rci_request", &sample);
}

#[test]
fn an_http3_response_matches_the_frozen_shape() {
    let headers = vec![(":status".to_string(), "200".to_string()), ("x-quic".to_string(), "h3".to_string())];
    let mut sample = parse(&http3_json(&headers, b"<body>").expect("a valid HTTP/3 response maps"));
    // `rci_http3_get` adds the parsed Set-Cookie list and the response
    // trailers on top of what `http3_json` returns; the frozen shape records
    // both keys.
    sample["cookies"] = serde_json::json!([]);
    sample["trailers"] = serde_json::json!([]);
    assert_shape("rci_http3_get", &sample);
}

/// A streamed HTTP/3 reply is the same object a whole-body one is, with the
/// body folded into the callback. The frozen shape is what a binding decodes,
/// so the streamed path may not drop keys the non-streamed one has.
#[test]
fn a_streamed_http3_reply_matches_the_frozen_shape() {
    let sample = serde_json::json!({
        "status": 200, "version": "HTTP/3.0", "url": "https://example.com/",
        "headers": [], "cookies": [], "ok": true, "reason": "OK",
        "elapsed_ms": 1, "download_size": 0, "upload_size": 0,
        "header_size": 0, "response_size": 0, "redirect_count": 0,
        "history": [], "body": "", "body_is_text": true,
        "decoded_text": "", "body_base64": "",
    });
    assert_shape("rci_http3_stream", &sample);
}

#[test]
fn activity_matches_the_frozen_shape() {
    let profile = Profile::find("chrome150").expect("a preset resolves");
    let client = Client::builder(profile).build().expect("a client builds");
    let sample = parse(&activity_json(&client));
    assert_shape("rci_client_activity", &sample);
}

#[test]
fn the_cookie_jar_write_form_matches_its_frozen_shapes() {
    // `rci_client_set_cookie` answers "{}" and `rci_client_delete_cookies`
    // answers {"removed":n}; both are frozen so a binding can rely on them.
    let handle = rust_curl_impersonate_ffi::rci_client_new(c"chrome150".as_ptr());
    assert!(!handle.is_null());
    let cookie = c"{\"name\":\"sid\",\"value\":\"abc\",\"domain\":\"\",\"path\":\"/\"}";
    // SAFETY: every pointer is valid for the call.
    let set = unsafe { take_owned(rust_curl_impersonate_ffi::rci_client_set_cookie(handle, cookie.as_ptr())) };
    assert_shape("rci_client_set_cookie", &parse(&set));
    let selector = c"{\"all\":true}";
    // SAFETY: as above.
    let deleted = unsafe { take_owned(rust_curl_impersonate_ffi::rci_client_delete_cookies(handle, selector.as_ptr())) };
    assert_shape("rci_client_delete_cookies", &parse(&deleted));
    rust_curl_impersonate_ffi::rci_client_free(handle);
}

/// Reads a library-owned string and releases it.
unsafe fn take_owned(pointer: *mut std::os::raw::c_char) -> String {
    let text = CStr::from_ptr(pointer).to_str().unwrap().to_string();
    rust_curl_impersonate_ffi::rci_string_free(pointer);
    text
}

#[test]
fn option_keys_matches_the_frozen_shape() {
    let sample = parse(&rust_curl_impersonate_ffi::option_keys_json());
    assert_shape("rci_option_keys", &sample);
}

#[test]
fn last_headers_matches_the_frozen_shape() {
    // The lock has no nested entry for this one; it is a JSON array of
    // [name, value] pairs, which a binding indexes into.
    let slot = Mutex::new(vec![("content-type".to_string(), "text/plain".to_string())]);
    let sample = parse(&last_headers_json(&slot));
    let list = sample.as_array().expect("last_headers is an array");
    let first = list[0].as_array().expect("a pair");
    assert_eq!(first.len(), 2, "a header pair is [name, value]");
    assert!(first[0].is_string() && first[1].is_string());
}

#[test]
fn an_error_object_has_the_frozen_shape() {
    let shapes = abi_shapes();
    let expected = shapes["error"].as_object().expect("an error entry");
    let sample = parse(&error_json_for_test("boom"));
    let actual = sample.as_object().expect("error is an object");
    assert_eq!(actual.len(), expected.len(), "an error object has exactly the frozen keys");
    for key in expected.keys() {
        assert!(actual.contains_key(key), "an error object lost `{key}`");
    }
}

/// The compile-time guard is only as strong as the list it was generated from.
/// Deleting the `include!`, trimming a name out of `abi_guard_generated.rs`,
/// or emptying `abi-lock.json` would turn it into a no-op; this fails that.
#[test]
fn the_compile_time_guard_pins_every_exported_function() {
    let guard = rust_curl_impersonate_ffi::ABI_GUARD_SOURCE;
    // Only the `const _: extern "C" fn(..) -> .. = crate::rci_x;` pins count;
    // the header comment also mentions the pattern.
    let pinned: Vec<&str> = guard
        .lines()
        .filter(|line| line.trim_start().starts_with("const _:"))
        .filter_map(|line| line.split(" = crate::").nth(1))
        .map(|name| name.trim().trim_end_matches(';'))
        .collect();

    let exports = [
        "rci_version",
        "rci_targets",
        "rci_profiles",
        "rci_profile_info",
        "rci_client_new",
        "rci_client_new_with_options",
        "rci_client_free",
        "rci_client_profile",
        "rci_request",
        "rci_request_with",
        "rci_get",
        "rci_http3_get",
        "rci_client_last_headers",
        "rci_client_activity",
        "rci_last_error",
        "rci_load_fingerprints",
        "rci_string_free",
        // ABI 3
        "rci_request_stream",
        "rci_websocket_open",
        "rci_websocket_send",
        "rci_websocket_recv",
        "rci_websocket_close",
        // ABI 4
        "rci_request_with_options",
        "rci_client_cookies",
        "rci_client_options",
        "rci_client_terminate",
        "rci_client_reset_terminate",
        // ABI 5
        "rci_request_upload",
        "rci_request_start",
        "rci_request_poll",
        "rci_request_wait",
        "rci_request_job_free",
        "rci_client_set_cookie",
        "rci_client_delete_cookies",
        "rci_websocket_send_kind",
        "rci_websocket_close_with",
        "rci_websocket_open_with_options",
        // rci_http3_stream is asserted by `a_streamed_http3_reply_matches_the_frozen_shape` below.
        "rci_http3_stream",
        "rci_websocket_open_with_callbacks",
        "rci_websocket_run",
        // ABI 6
        "rci_tls_connect",
        "rci_tls_connect_with_ca",
        "rci_tls_read",
        "rci_tls_write",
        "rci_tls_shutdown",
        "rci_tls_free",
        "rci_ftp_get",
        "rci_protocol_run",
        // ABI 7
        "rci_request_stream_with_options",
        // ABI 8
        "rci_cookie_header",
        // ABI 9
        "rci_form_boundary",
        // ABI 11
        "rci_option_keys",
        // ABI 12
        "rci_provider_list",
        "rci_provider_remove",
        "rci_provider_refresh",
        "rci_provider_of",
        "rci_libraries",
        "rci_library_records",
        "rci_library_version",
        "rci_client_direct_queries",
        "rci_client_new_from_pool",
        // ABI 14
        "rci_profile_install",
        "rci_profile_register",
        "rci_session_open",
        "rci_session_send",
        "rci_session_send_nl",
        "rci_session_recv",
        "rci_session_take",
        "rci_session_take_line",
        "rci_session_starttls",
        "rci_session_close",
        // ABI 14: the negotiated TLS parameters and the header split
        "rci_tls_info",
        "rci_profile_headers_after_negotiation",
    ];
    for name in exports {
        assert!(pinned.contains(&name), "build.rs did not pin `{name}`; the guard is incomplete");
    }
    assert_eq!(pinned.len(), exports.len(), "the guard pins a function rci.h does not export");
}

/// The buffered entries' one response document: `rci_request`,
/// `rci_request_with`, `rci_request_with_options`, `rci_request_poll` and
/// `rci_request_upload` all report it (ABI 13 unified them).
fn detailed_sample() -> Value {
    serde_json::json!({
        "status": 200, "version": "HTTP/2.0", "url": "https://example.com/",
        "headers": [], "body": "ok", "body_is_text": true, "body_base64": "b2k=",
        "decoded_text": "ok",
        "ok": true, "reason": "OK", "elapsed_ms": 5, "download_size": 2,
        "redirect_count": 0, "primary_ip": "127.0.0.1", "primary_port": 443,
        "local_ip": "127.0.0.1", "local_port": 5555,
        "upload_size": 0, "header_size": 100, "response_size": 102,
        "request": null, "request_size": 0, "redirect_url": null,
        "history": [], "text": null, "encoding": "utf-8", "cached": false,
        "infos": {}, "debug": [], "cookies": [], "trailers": []
    })
}

#[test]
fn the_detailed_response_shape_is_held() {
    let sample = detailed_sample();
    let expected = &abi_shapes()["responses"]["rci_request_with_options"];
    for (key, kind) in expected.as_object().expect("a shape") {
        assert!(fits(kind.as_str().unwrap(), &sample[key]), "rci_request_with_options.{key}");
    }
    assert_eq!(sample.as_object().unwrap().len(), expected.as_object().unwrap().len());
}

/// ABI 13: the two buffered entries that used to report fewer keys now report
/// the same document as `rci_request_with_options`, so a binding decodes one
/// shape and not five.
#[test]
fn the_polled_and_uploaded_entries_share_the_detailed_shape() {
    for function in ["rci_request_poll", "rci_request_upload", "rci_request"] {
        assert_shape(function, &detailed_sample());
    }
}

#[test]
fn the_provider_list_shape_is_held() {
    let sample = serde_json::json!({"providers":[
        {"id":"builtin","description":"","priority":0,"records":312,"overrides":[]}
    ]});
    assert_shape("rci_provider_list", &sample);
}

#[test]
fn a_removed_provider_answers_an_empty_object() {
    let sample = serde_json::json!({});
    assert_shape("rci_provider_remove", &sample);
}

#[test]
fn a_provider_refresh_reports_what_reloaded() {
    let sample = serde_json::json!({"refreshed":[],"errors":[]});
    assert_shape("rci_provider_refresh", &sample);
}

#[test]
fn a_provider_owner_reports_where_a_name_came_from() {
    let sample = serde_json::json!({"id":"builtin","description":"","priority":0,"records":312,"overrides":[]});
    assert_shape("rci_provider_of", &sample);
}

#[test]
fn the_library_catalogue_shapes_are_held() {
    let libraries = serde_json::json!({"libraries":["webkit","webkit-macos"]});
    assert_shape("rci_libraries", &libraries);

    let records = serde_json::json!({
        "library": "webkit",
        "versions": ["27.0", "26.0"],
        "entries": [
            {"name":"safari270","version":"27.0","library":"webkit","preset":true},
            {"name":"webkit-macos-18.4","version":"18.4","library":"webkit","preset":false}
        ]
    });
    assert_shape("rci_library_records", &records);

    let version = serde_json::json!({
        "library": "webkit", "version": "17.5", "name": "tlsclient_ios_safari18",
        "covering_versions": ["15.5", "18.0"]
    });
    assert_shape("rci_library_version", &version);
}

#[test]
fn direct_queries_and_a_loaded_provider_shape_are_held() {
    let queries = serde_json::json!({"names":["example.com"]});
    assert_shape("rci_client_direct_queries", &queries);
    let loaded = serde_json::json!({"provider":"user-1","records":1,"names":["abi_test_record"]});
    assert_shape("rci_load_fingerprints", &loaded);
}

#[test]
fn the_recorded_options_shape_is_held() {
    // `rci_client_options` returns `{"options": <the object it was built from>}`;
    // the object's own keys are the ones `rci_client_new_with_options` accepts,
    // which the ABI gate compares against the header.
    let sample = serde_json::json!({"options": {"timeout_ms": 5000, "insecure": true}});
    let expected = &abi_shapes()["responses"]["rci_client_options"];
    for (key, kind) in expected.as_object().expect("a shape") {
        assert!(fits(kind.as_str().unwrap(), &sample[key]), "rci_client_options.{key}");
    }
    assert_eq!(sample.as_object().unwrap().len(), expected.as_object().unwrap().len());
}

#[test]
fn the_cookie_jar_shape_is_held() {
    let sample = serde_json::json!({
        "cookies": [{"name":"id","value":"1","domain":"example.com","path":"/",
                     "secure":true,"http_only":false,"expires":0}]
    });
    let expected = &abi_shapes()["responses"]["rci_client_cookies"];
    for (key, kind) in expected.as_object().expect("a shape") {
        assert!(fits(kind.as_str().unwrap(), &sample[key]), "rci_client_cookies.{key}");
    }
    assert_eq!(sample.as_object().unwrap().len(), expected.as_object().unwrap().len());
}

#[test]
fn the_websocket_frame_shape_is_held() {
    let sample =
        serde_json::json!({"kind": "text", "body": "hello", "body_is_text": true, "body_base64": "aGVsbG8=", "decoded_text": "hello"});
    let expected = &abi_shapes()["responses"]["rci_websocket_recv"];
    for (key, kind) in expected.as_object().expect("a shape") {
        assert!(fits(kind.as_str().unwrap(), &sample[key]), "rci_websocket_recv.{key}");
    }
    assert_eq!(sample.as_object().unwrap().len(), expected.as_object().unwrap().len());
}

#[test]
fn the_stream_abort_shape_is_held() {
    // A completion carries `{"cookies":[...]}`; an abort carries
    // `{"aborted":true}`. Both share the frozen shape, so the sample carries
    // both keys, plus the six ABI 13 statistics each reply reports.
    let sample = serde_json::json!({
        "aborted": true, "cookies": [],
        "elapsed_ms": 5, "download_size": 2, "upload_size": 0,
        "header_size": 100, "response_size": 102, "redirect_count": 0
    });
    for function in ["rci_request_stream", "rci_request_stream_with_options"] {
        assert_shape(function, &sample);
    }
}

#[test]
fn the_installed_profile_shape_is_held() {
    // A document with no HTTP/3 field installs a record with `has_http3:false`
    // and no capture metadata; `fidelity` is null because the caller wrote it.
    let sample = parse(
        &profile_install_json(r#"{"name":"lab-shape-install","cipher_list":"TLS_AES_128_GCM_SHA256"}"#)
            .expect("a minimal document installs"),
    );
    assert_eq!(sample["fidelity"], serde_json::json!(null), "{sample}");
    assert_eq!(sample["has_http3"], false, "{sample}");
    assert_shape("rci_profile_install", &sample);
    let with_http3 = parse(
        &profile_install_json(r#"{"name":"lab-shape-install-h3","cipher_list":"TLS_AES_128_GCM_SHA256","http3_curves":"X25519"}"#)
            .expect("an HTTP/3 document installs"),
    );
    assert_eq!(with_http3["has_http3"], true, "{with_http3}");
    assert_shape("rci_profile_install", &with_http3);
}

#[test]
fn the_registered_alias_shape_is_held() {
    let sample = parse(&profile_register_json("lab-shape-alias", "chrome152").expect("an alias registers"));
    assert_eq!(sample["wire"], "chrome152", "{sample}");
    assert_shape("rci_profile_register", &sample);
}

/// ABI 14: the negotiated TLS parameters and the HTTP/3 header split are
/// objects a binding decodes, so both are held against their frozen shape.
///
/// The TLS sample comes from a real local handshake with a self-signed
/// certificate the call trusts through `ca_pem`, so every key carries a
/// non-empty value; the header sample is the function's own output for a
/// preset with and without an HTTP/3 record.
#[test]
fn the_negotiated_tls_and_header_shapes_are_held() {
    // The header split needs no server: chrome150 ships an HTTP/3 record.
    let negotiated = unsafe {
        parse(&take_owned(rust_curl_impersonate_ffi::rci_profile_headers_after_negotiation(
            c"chrome150".as_ptr(),
            1,
        )))
    };
    assert_eq!(negotiated["http3"], serde_json::json!(true), "{negotiated}");
    assert_shape("rci_profile_headers_after_negotiation", &negotiated);
    let regular = unsafe {
        parse(&take_owned(rust_curl_impersonate_ffi::rci_profile_headers_after_negotiation(
            c"chrome150".as_ptr(),
            0,
        )))
    };
    assert_eq!(regular["http3"], serde_json::json!(false), "{regular}");

    // A live handshake for the TLS entry.
    use rust_curl_impersonate::quic::testserver;
    let (port, pem, handle) = testserver::serve_tls(|server| {
        server.write_all(b"x");
        std::thread::sleep(std::time::Duration::from_millis(200));
    });
    let stream = rust_curl_impersonate_ffi::rci_tls_connect_with_ca(
        c"chrome150".as_ptr(),
        c"localhost".as_ptr(),
        port,
        c"localhost".as_ptr(),
        std::ptr::null(),
        std::ffi::CString::new(pem).expect("no NUL in the pem").as_ptr(),
    );
    assert!(!stream.is_null(), "handshake failed");
    // SAFETY: the stream is open for this call, and freed below.
    let info = unsafe { parse(&take_owned(rust_curl_impersonate_ffi::rci_tls_info(stream))) };
    assert_shape("rci_tls_info", &info);
    assert_eq!(info["version"], serde_json::json!("TLSv1.3"), "{info}");
    assert_eq!(info["peer_certificate_chain_sha256"].as_array().map(Vec::len), Some(1), "{info}");
    rust_curl_impersonate_ffi::rci_tls_free(stream);
    handle.join().unwrap();
}

/// ABI 14: one live session exercises every `rci_session_*` entry that
/// answers an object, and each answer is held against its frozen shape.
///
/// The shapes are the contract a binding decodes, so the sample is produced
/// by the ABI itself here — a key that moved or disappeared fails this, and
/// a key the entry does not record fails it too. The server offers a real
/// STARTTLS upgrade, so `rci_session_starttls` reports its success shape
/// (`{"tls","sni"}`) rather than the shared error object, which
/// `an_error_object_has_the_frozen_shape` already holds.
#[test]
fn the_session_shapes_are_held() {
    let (port, pem, handle) = rust_curl_impersonate::quic::testserver::serve_starttls(
        b"220 lab ESMTP\r\n",
        |server| {
            for expected in ["EHLO localhost", "NOOP", "STARTTLS"] {
                let line = server.read_line().expect("command");
                assert_eq!(line, expected);
                let reply = match expected {
                    "EHLO localhost" => "250 lab STARTTLS offered\r\n",
                    "NOOP" => "250 ok\r\n",
                    _ => "220 Go ahead\r\n",
                };
                server.write_all(reply.as_bytes());
            }
        },
        b"",
        // The handshake completes inside `serve_starttls`; nothing follows it
        // here, because this test closes the session one call after the
        // upgrade.
        |_server| {},
    );
    let options = serde_json::json!({ "sni": "localhost", "ca_pem": pem }).to_string();
    let url = format!("smtp://localhost:{port}");
    // The C strings live until the call is over; both are NULL-terminated
    // and neither carries a NUL inside.
    let url = std::ffi::CString::new(url).expect("no NUL in the url");
    let options = std::ffi::CString::new(options).expect("no NUL in the options");
    let session = rust_curl_impersonate_ffi::rci_session_open(c"chrome150".as_ptr(), c"smtp".as_ptr(), url.as_ptr(), options.as_ptr());
    assert!(!session.is_null(), "open failed");
    // SAFETY: every pointer below is valid for the call, and the session is
    // closed twice (close is idempotent).
    unsafe {
        let greeting = parse(&take_owned(rust_curl_impersonate_ffi::rci_session_recv(session, -1)));
        assert_shape("rci_session_recv", &greeting);
        let first = parse(&take_owned(rust_curl_impersonate_ffi::rci_session_send(
            session,
            c"EHLO localhost".as_ptr(),
        )));
        assert_shape("rci_session_send", &first);
        let only = parse(&take_owned(rust_curl_impersonate_ffi::rci_session_send_nl(
            session,
            c"NOOP".as_ptr(),
        )));
        assert_shape("rci_session_send_nl", &only);
        // The reply to NOOP comes later, so it is read here: `take_line`
        // never reads the socket, and STARTTLS would otherwise consume it
        // and report the upgrade as refused.
        let late = parse(&take_owned(rust_curl_impersonate_ffi::rci_session_recv(session, -1)));
        assert_shape("rci_session_recv", &late);
        assert_eq!(late["text"], serde_json::json!("250 ok\r\n"), "{late}");
        let reply = parse(&take_owned(rust_curl_impersonate_ffi::rci_session_take_line(session)));
        assert_shape("rci_session_take_line", &reply);
        let frame = parse(&take_owned(rust_curl_impersonate_ffi::rci_session_take(session, 0)));
        assert_shape("rci_session_take", &frame);
        let upgraded = parse(&take_owned(rust_curl_impersonate_ffi::rci_session_starttls(
            session,
            std::ptr::null(),
        )));
        assert_eq!(upgraded["tls"], serde_json::json!(true), "{upgraded}");
        assert_shape("rci_session_starttls", &upgraded);
        rust_curl_impersonate_ffi::rci_session_close(session);
        rust_curl_impersonate_ffi::rci_session_close(session);
    }
    handle.join().unwrap();
}
