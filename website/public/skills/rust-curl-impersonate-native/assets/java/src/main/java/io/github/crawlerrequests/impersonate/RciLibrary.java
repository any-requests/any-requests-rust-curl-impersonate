package io.github.crawlerrequests.impersonate;

import com.sun.jna.Library;
import com.sun.jna.Pointer;

/**
 * * The functions of the rust-curl-impersonate C ABI (version 8), declared for
 * JNA. Signatures mirror {@code rci.h} exactly; the ownership rules below are
 * the ones a JNA caller gets wrong most often.
 *
 * <pre>
 * - Every {@code char *} RESULT is owned by the library. JNA must not convert
 *   it to a String on the way out: declare the return as {@link Pointer}, read
 *   the text with {@link #stringOf}, then call {@link #rci_string_free}.
 * - {@code const char *rci_last_error()} is the exception: the caller does not
 *   free it, so a String result is safe and convenient.
 * - {@code RciClient *} is an opaque handle: a {@link Pointer} the caller frees
 *   with {@link #rci_client_free}.
 * - One handle per thread: the library's handle is not thread-safe.
 * </pre>
 *
 * Load with {@link RciNative}. This interface is only the raw ABI; use
 * {@link RustCurlImpersonate} for the typed facade.
 */
public interface RciLibrary extends Library {

    /** ABI version reported by {@link #rci_version()}. */
    int ABI_VERSION = 13;

    // -- version and library ------------------------------------------------

    int rci_version();

    Pointer rci_targets();

    Pointer rci_profiles();

    Pointer rci_profile_info(String profile);

    // -- ABI 12: the record catalogue ---------------------------------------
    //
    // `rci_profiles` names every profile a caller can pass to
    // `rci_client_new`; these three name the libraries those profiles came
    // from and the versions each library was captured at, so a caller can
    // pick a version instead of hard-coding a profile name.

    /** Every request-library name the built-in records distinguish; {"libraries":[...]}. */
    Pointer rci_libraries();

    /** One library's versions and entries, newest first:
     *  {"library","versions":[...],"entries":[{"name","version","library","preset"}]}. */
    Pointer rci_library_records(String library);

    /** The entry covering one version, and the captures sharing its shape:
     *  {"library","version","name","covering_versions":[...]}. */
    Pointer rci_library_version(String library, String version);

    /** Build a handle from a library's version pool. `rule` is "newest",
     *  "random_shape", "random_version" or "fixed"; NULL min/max are unbounded. */
    Pointer rci_client_new_from_pool(String library, String rule,
                                     String min_version, String max_version);

    // -- client construction -------------------------------------------------

    Pointer rci_client_new(String profile);

    Pointer rci_client_new_with_options(String profile, String options_json);

    void rci_client_free(Pointer handle);

    Pointer rci_client_profile(Pointer handle);

    /**
     * ABI 11: the option keys each entry point accepts, as
     * {@code {"handle":[...], "request":[...]}}. Lets a one-shot call route a
     * keyword to the handle or to the request without a copied list.
     */
    Pointer rci_option_keys();

    // -- requests ------------------------------------------------------------

    /**
     * @param body     a byte array or {@code null} when {@code body_len} is 0
     * @param body_len number of bytes in {@code body}
     */
    Pointer rci_request(Pointer handle, String method, String url, byte[] body, long body_len);

    Pointer rci_request_with(Pointer handle, String method, String url,
                             String headers_json, String body);

    Pointer rci_get(String profile, String url);

    Pointer rci_http3_get(String profile, String addr, String host, String path);

    // -- ABI 3: streaming and WebSocket ---------------------------------------

    /**
     * Streamed request. The two callbacks are raw function pointers a caller
     * hands in as {@code Pointer}; a JNA caller marshals them with
     * {@code Callback#getFunctionPointer}. {@code userdata} comes back to both.
     */
    Pointer rci_request_stream(Pointer handle, String method, String url, String headers_json,
                               String body, Pointer head, Pointer chunk, Pointer userdata);

    Pointer rci_request_stream_with_options(Pointer handle, String method, String url, String options_json,
                                            Pointer head, Pointer chunk, Pointer userdata);

    Pointer rci_websocket_open(Pointer handle, String url, String headers_json);

    Pointer rci_websocket_send(Pointer handle, Pointer payload, long length, int binary);

    Pointer rci_websocket_recv(Pointer handle);

    Pointer rci_websocket_close(Pointer handle);

    // -- per-request options (ABI 4) -----------------------------------------

    /**
     * One request with per-request options (query params, JSON/form bodies,
     * Basic auth, a timeout, a redirect override, HTTP/3). See rci.h.
     */
    Pointer rci_request_with_options(Pointer handle, String method, String url, String options_json);

    // -- ABI 5: streaming upload and background jobs --------------------------

    /**
     * rci_request_upload's body source. A positive return is the byte count
     * just written into {@code buffer}, 0 ends the body and a negative value
     * fails the request. Declaring it as a JNA callback (rather than a raw
     * Pointer) is what lets a Java method be handed in directly.
     */
    interface Read extends com.sun.jna.Callback {
        long invoke(Pointer userdata, Pointer buffer, long capacity);
    }

    /** curl_cffi's `on_open`: the handshake succeeded. */
    interface RciEventCallback extends com.sun.jna.Callback {
        void invoke(Pointer userdata);
    }

    /** curl_cffi's `on_message`: kind 1 text, 2 binary, 3 ping, 4 pong, 5 close. */
    interface RciMessageCallback extends com.sun.jna.Callback {
        void invoke(Pointer userdata, int kind, Pointer bytes, long length);
    }

    /** curl_cffi's `on_error`: the error's text. */
    interface RciTextCallback extends com.sun.jna.Callback {
        void invoke(Pointer userdata, String text);
    }

    /** curl_cffi's `on_close`: the peer's close code and reason. */
    interface RciCloseCallback extends com.sun.jna.Callback {
        void invoke(Pointer userdata, short code, String reason);
    }

    /** Open with callbacks; run with {@link #rci_websocket_run}. */
    Pointer rci_websocket_open_with_callbacks(Pointer handle, String url, String headers_json,
                                              String options_json, RciEventCallback on_open,
                                              RciMessageCallback on_message, RciTextCallback on_error,
                                              RciCloseCallback on_close, Pointer userdata);

    /** Drive the callback loop until the peer closes (curl_cffi's run_forever). */
    Pointer rci_websocket_run(Pointer handle);

    /**
     * The body comes from {@code read}, called with a buffer to fill: a
     * positive return is the byte count, 0 ends the body and a negative value
     * fails the request. {@code options_json} must not name another body.
     */
    Pointer rci_request_upload(Pointer handle, String method, String url, String options_json,
                               Read read, Pointer userdata);

    /** Stream one HTTP/3 request: head once, then a chunk per DATA frame. */
    Pointer rci_http3_stream(Pointer handle, String addr, String method, String host, String path,
                             String headers_json, String body, Pointer head, Pointer chunk, Pointer userdata);

    /** Start a request on a background thread; poll the returned job. */
    Pointer rci_request_start(Pointer handle, String method, String url, String options_json);

    /** NULL while running, the response JSON once finished. */
    Pointer rci_request_poll(Pointer job);

    /** Block until finished or `timeout_ms` elapses; NULL on timeout (ABI 10). */
    Pointer rci_request_wait(Pointer job, long timeout_ms);

    /** Open a WebSocket with the full connection-level option set (ABI 5). */
    Pointer rci_websocket_open_with_options(Pointer handle, String url, String headers_json,
                                            String options_json);

    /** Send one frame of any kind: {"kind":"text"|"binary"|"ping"|"pong"}. */
    Pointer rci_websocket_send_kind(Pointer handle, Pointer payload, long length, String kind_json);

    /** Close with an RFC 6455 code (0 means 1000) and an optional reason. */
    Pointer rci_websocket_close_with(Pointer handle, short code, String reason);

    void rci_request_job_free(Pointer job);

    // -- handle introspection -------------------------------------------------

    Pointer rci_client_last_headers(Pointer handle);

    Pointer rci_client_activity(Pointer handle);

    /** Host names this handle passed to the system resolver; {"names":[...]}.
     *  Empty when a proxy answered or nothing resolved (ABI 12). */
    Pointer rci_client_direct_queries(Pointer handle);

    /** The cookie jar: name/value/domain/path/secure/http_only/expires. */
    Pointer rci_client_cookies(Pointer handle);

    /** The options the handle was built from. */
    Pointer rci_client_options(Pointer handle);

    /** Add or replace one cookie (the jar's write form). */
    Pointer rci_client_set_cookie(Pointer handle, String cookie_json);

    /** Remove cookies by name, by name/domain/path or all; {"removed":n}. */
    Pointer rci_client_delete_cookies(Pointer handle, String selector_json);

    /** The Cookie header values curl_cffi would send, in its last-in-first-out
     *  wire order; {"headers":["c=3; b=2; a=1"]} (ABI 8). */
    Pointer rci_cookie_header(Pointer handle, String url, String options_json);
    Pointer rci_form_boundary(String profile, String style);

    /** Stop an in-flight request from another thread. */
    Pointer rci_client_terminate(Pointer handle);

    /** Clear the terminate flag. */
    Pointer rci_client_reset_terminate(Pointer handle);

    // -- ABI 6: TLS on a caller-owned stream (non-HTTP protocols) ------------
    //
    // The fingerprint is a TLS-record-layer property, not an HTTP one. These
    // calls drive a profile's ClientHello on a plain TCP socket and hand back
    // an opaque stream the caller speaks its own protocol over (FTP, SMTP
    // STARTTLS, a custom protocol). The stream is used from the thread that
    // created it; free it with `rci_tls_free`.

    Pointer rci_tls_connect(String profile, String host, short port,
                            String sni, String alpn_json);

    Pointer rci_tls_connect_with_ca(String profile, String host, short port,
                                    String sni, String alpn_json, String ca_pem);

    long rci_tls_read(Pointer stream, Pointer buffer, long length);

    long rci_tls_write(Pointer stream, byte[] buffer, long length);

    void rci_tls_shutdown(Pointer stream);

    void rci_tls_free(Pointer stream);

    // -- ABI 6: FTP / FTPS with the profile's fingerprint ---------------------

    Pointer rci_ftp_get(String profile, String url, String user,
                        String password, String ca_pem);

    Pointer rci_protocol_run(String profile, String url, String action_json,
                             String ca_pem);

    // -- errors and memory ----------------------------------------------------

    String rci_last_error();

    /** Append a JSON document to the library; {"provider","records","names"}.
     *  ABI 12 names the provider and the records the document added. */
    Pointer rci_load_fingerprints(String json);

    // -- ABI 12: provider lifecycle ------------------------------------------

    /** Every registered provider; {"providers":[{"id","description","priority","records","overrides"}]}. */
    Pointer rci_provider_list();

    /** Remove a provider by id; "{}" on success, kind "builtin_locked" for the
     *  embedded library, "unknown_provider" for an id nobody registered. */
    Pointer rci_provider_remove(String id);

    /** Reload every provider but the embedded library; {"refreshed":[...],"errors":[{"id","error"}]}. */
    Pointer rci_provider_refresh();

    /** The provider whose records win one name; {"id","description","priority","records","overrides"},
     *  or kind "unknown_name". */
    Pointer rci_provider_of(String name);

    // -- ABI 14: caller-written profiles, sessions, negotiation -----------------

    /** Install a profile record from a JSON document; the name then selects it
     *  through rci_client_new. {"name","wire","family","platform","fidelity",
     *  "has_http3"}. A built-in name is refused (ABI 14). */
    Pointer rci_profile_install(String document);

    /** Register name as another way to select base; {"name","wire"}. */
    Pointer rci_profile_register(String name, String base);

    // -- ABI 14: an open protocol session ------------------------------------
    //
    // rci_protocol_run runs one action per connection. A session keeps the
    // socket, its buffer and its TLS state across calls, so a caller speaks
    // SMTP/IMAP/POP3/LDAP/MQTT/RTSP itself and can STARTTLS midway. One
    // session per thread; close with `rci_session_close`, which is also the
    // free. Every `Pointer` result is freed with `rci_string_free`.

    /** Open a session; NULL when the profile, kind, URL or options are refused
     *  (the reason is in `rci_last_error`). `options_json` is
     *  {"sni","ca_pem"} or null. */
    Pointer rci_session_open(String profile, String kind, String url,
                             String options_json);

    /** Write one line and read the next; {"line","length"}. A null line
     *  reads the reply of an earlier `rci_session_send_nl`. */
    Pointer rci_session_send(Pointer session, String line);

    /** Write one line without reading; {"sent","length"}. */
    Pointer rci_session_send_nl(Pointer session, String line);

    /** The next bytes the server sends; {"bytes","length","hex","text"}.
     *  timeout -1 waits forever, 0 answers only what is buffered. */
    Pointer rci_session_recv(Pointer session, long timeout_ms);

    /** Exactly `length` bytes, waiting for the rest of the frame. */
    Pointer rci_session_take(Pointer session, int length);

    /** What the server pushed past the last consumed byte, terminators
     *  intact (an IMAP `* 1 EXISTS` before its tagged OK). */
    Pointer rci_session_take_line(Pointer session);

    /** Upgrade a plain session to TLS in place; {"tls":true,"sni":...}.
     *  A refusal is an error and leaves the session plain and usable. */
    Pointer rci_session_starttls(Pointer session, String sni);

    /** Close and free a session. NULL is a no-op, and a second close of the
     *  same pointer is a no-op too. */
    void rci_session_close(Pointer session);

    /** The parameters the handshake on a TLS stream negotiated:
     *  {"version","alpn","cipher","sni","verified",
     *  "peer_certificate_sha256","peer_certificate_chain_sha256"}. A closed
     *  stream answers {"error":...,"kind":"closed"}. */
    Pointer rci_tls_info(Pointer stream);

    /** The header list the profile sends once a protocol is negotiated:
     *  {"http3":bool,"headers":[[name,value],...]}. http3=1 asks for the
     *  HTTP/3 list; a profile without one, or http3=0, answers the regular
     *  list with http3=false. */
    Pointer rci_profile_headers_after_negotiation(String profile, long http3);

    void rci_string_free(Pointer text);
}
