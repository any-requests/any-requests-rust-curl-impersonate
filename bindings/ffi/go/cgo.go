//go:build cgo

// Package rci is a Go binding for the rust-curl-impersonate C ABI (ABI v10+).
//
// The library is linked at build time by cgo; the process needs to find it at
// run time (rpath / LD_LIBRARY_PATH / beside the executable). Build with:
//
//	CGO_LDFLAGS="-L/path/to/lib -lrust_curl_impersonate_ffi -Wl,-rpath,/path/to/lib"
//
// Then:
//
//	info, err := rci.LookupProfile("chrome150")
//	client, err := rci.NewClient("chrome150", nil)
//	defer client.Close()
//	reply, err := client.Get("https://tls.peet.ws/api/all")
//
// Every returned string is owned by the library and freed with
// rci_string_free, which this binding does for you. One Client shares its
// cookie jar and connection pool across goroutines (the ABI serializes its own
// runtime, exercised with eight goroutines); one Client per goroutine keeps
// pools separate.
package rci

/*
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>

typedef struct RciClient RciClient;
typedef struct RciRequestJob RciRequestJob;
typedef struct RciTlsStream RciTlsStream;
typedef struct RciSession RciSession;

extern uint32_t rci_version(void);
extern char *rci_targets(void);
extern char *rci_profiles(void);
extern char *rci_profile_info(const char * profile);
extern RciClient *rci_client_new(const char * profile);
extern RciClient *rci_client_new_with_options(const char * profile, const char * options_json);
extern void rci_client_free(RciClient * handle);
extern char *rci_client_profile(RciClient * handle);
extern char *rci_option_keys(void);
extern char *rci_request(RciClient * handle, const char * method, const char * url, const uint8_t * body, size_t body_len);
extern char *rci_request_with(RciClient * handle, const char * method, const char * url, const char * headers_json, const char * body);
extern char *rci_get(const char * profile, const char * url);
extern char *rci_http3_get(const char * profile, const char * addr, const char * host, const char * path);
extern char *rci_client_last_headers(RciClient * handle);
extern char *rci_client_activity(RciClient * handle);
extern char *rci_client_cookies(RciClient * handle);
extern char *rci_client_set_cookie(RciClient * handle, const char * cookie_json);
extern char *rci_client_delete_cookies(RciClient * handle, const char * selector_json);
extern char *rci_cookie_header(RciClient * handle, const char * url, const char * options_json);
// ABI 9: the multipart boundary a profile\'s browser would use.
extern char *rci_form_boundary(const char * profile, const char * style);
extern char *rci_client_options(RciClient * handle);
extern char *rci_client_terminate(RciClient * handle);
extern char *rci_client_reset_terminate(RciClient * handle);
extern char *rci_request_stream(RciClient * handle, const char * method, const char * url, const char * headers_json, const char * body, void * head, void * chunk, void * userdata);
extern char *rci_request_stream_with_options(RciClient * handle, const char * method, const char * url, const char * options_json, void * head, void * chunk, void * userdata);
extern char * rci_websocket_open(RciClient * handle, const char * url, const char * headers_json);
extern char * rci_websocket_send(RciClient * handle, void * payload, size_t length, int binary);
extern char * rci_websocket_recv(RciClient * handle);
extern char * rci_websocket_close(RciClient * handle);
extern char * rci_websocket_send_kind(RciClient * handle, void * payload, size_t length, const char * kind_json);
extern char * rci_websocket_close_with(RciClient * handle, uint16_t code, const char * reason);
extern char * rci_websocket_open_with_options(RciClient * handle, const char * url, const char * headers_json, const char * options_json);
extern char *rci_request_with_options(RciClient * handle, const char * method, const char * url, const char * options_json);
extern char *rci_request_upload(RciClient * handle, const char * method, const char * url, const char * options_json,
                                long long (*read)(void * userdata, char * buffer, size_t capacity), void * userdata);
extern RciRequestJob *rci_request_start(RciClient * handle, const char * method, const char * url, const char * options_json);
extern char *rci_request_poll(RciRequestJob * job);
extern char *rci_request_wait(RciRequestJob * job, uint64_t timeout_ms);
extern void rci_request_job_free(RciRequestJob * job);
extern char *rci_http3_stream(RciClient * handle, const char * addr, const char * method, const char * host, const char * path,
                              const char * headers_json, const char * body, void * head, void * chunk, void * userdata);
extern char *rci_websocket_open_with_callbacks(RciClient * handle, const char * url, const char * headers_json, const char * options_json,
                                               void * on_open, void * on_message, void * on_error, void * on_close, void * userdata);
extern char *rci_websocket_run(RciClient * handle);
extern RciTlsStream *rci_tls_connect(const char * profile, const char * host, unsigned short port, const char * sni, const char * alpn_json);
extern RciTlsStream *rci_tls_connect_with_ca(const char * profile, const char * host, unsigned short port, const char * sni,
                                             const char * alpn_json, const char * ca_pem);
extern int64_t rci_tls_read(RciTlsStream * stream, unsigned char * buffer, size_t length);
extern int64_t rci_tls_write(RciTlsStream * stream, const unsigned char * buffer, size_t length);
extern void rci_tls_shutdown(RciTlsStream * stream);
extern void rci_tls_free(RciTlsStream * stream);
extern char *rci_ftp_get(const char * profile, const char * url, const char * user, const char * password, const char * ca_pem);
extern char *rci_protocol_run(const char * profile, const char * url, const char * action_json, const char * ca_pem);
extern const char *rci_last_error(void);
extern char *rci_load_fingerprints(const char * json);
extern void rci_string_free(char * text);
// ABI 12: the request-library catalogue and the provider registry.
extern char *rci_libraries(void);
extern char *rci_library_records(const char * library);
extern char *rci_library_version(const char * library, const char * version);
extern RciClient *rci_client_new_from_pool(const char * library, const char * rule, const char * min_version, const char * max_version);
extern char *rci_client_direct_queries(RciClient * handle);
extern char *rci_provider_list(void);
extern char *rci_provider_remove(const char * id);
extern char *rci_provider_refresh(void);
extern char *rci_provider_of(const char * name);
// ABI 14: caller-written records, the negotiated header set, and a session
// that stays open across calls.
extern char *rci_profile_install(const char * document);
extern char *rci_profile_register(const char * name, const char * base);
extern RciSession *rci_session_open(const char * profile, const char * kind, const char * url, const char * options_json);
extern char *rci_session_send(RciSession * session, const char * line);
extern char *rci_session_send_nl(RciSession * session, const char * line);
extern char *rci_session_recv(RciSession * session, int64_t timeout_ms);
extern char *rci_session_take(RciSession * session, uint32_t length);
extern char *rci_session_take_line(RciSession * session);
extern char *rci_session_starttls(RciSession * session, const char * sni);
extern void rci_session_close(RciSession * session);
extern char *rci_tls_info(RciTlsStream * stream);
extern char *rci_profile_headers_after_negotiation(const char * profile, int64_t http3);

// The body source is a Go function exported below; cgo cannot hand a Go
// function straight to a C function pointer, so this C shim takes the address.
extern long long rciGoRead(void *userdata, char *buffer, size_t capacity);
static char *rci_upload_go(RciClient *handle, const char *method, const char *url,
                           const char *options, long long id) {
    // `id` names a Go-side source in a registry. A Go pointer cannot cross
    // into C when the value it points at holds further Go pointers (the
    // cgo pointer-passing rule), and a ReadSource is an interface, so the
    // registry is the only safe hand-off.
    return rci_request_upload(handle, method, url, options, rciGoRead, (void *)id);
}
*/
import "C"

import (
	"fmt"
	"runtime"
	"unsafe"
)

// The C types stay in this file. Everything the public API needs is re-exported
// under a Go name so the rest of the package never mentions C — cgo's `import
// "C"` is per-file, and keeping it to one file is what lets the other files be
// ordinary Go.
type (
	cHandle = *C.RciClient
	cChar   = *C.char
	cByte   = *C.uint8_t
	cSize   = C.size_t
	cJob     = *C.RciRequestJob
	cTls     = *C.RciTlsStream
	cSession = *C.RciSession
)

// takeString reads a NUL-terminated string the library returned and releases it.
// Every `char *` result belongs to the library; this is the only correct way to
// free it. Declaring the return as *C.char and calling C.GoString copies the
// bytes, and this then releases the original.
func takeString(pointer cChar) string {
	if pointer == nil {
		return ""
	}
	text := C.GoString(pointer)
	C.rci_string_free(pointer)
	return text
}

// lastError reads rci_last_error, which is borrowed: never freed.
func lastError() string {
	return C.GoString(C.rci_last_error())
}

// cstring returns a NUL-terminated copy of `text` and a function that releases
// it. An empty string becomes a NULL pointer, which the ABI reads as "not set"
// for options, headers and bodies.
func cstring(text string) (cChar, func()) {
	if text == "" {
		return nil, func() {}
	}
	pointer := C.CString(text)
	return pointer, func() { C.free(unsafe.Pointer(pointer)) }
}

func cVersion() int {
	return int(C.rci_version())
}

func cTargets() string  { return takeString(C.rci_targets()) }
func cProfiles() string { return takeString(C.rci_profiles()) }

func cProfileInfo(name string) string {
	pointer, done := cstring(name)
	defer done()
	return takeString(C.rci_profile_info(pointer))
}

func cClientNew(profile, options string) (cHandle, string) {
	pointer, done := cstring(profile)
	defer done()
	encoded, doneOptions := cstring(options)
	defer doneOptions()
	handle := C.rci_client_new_with_options(pointer, encoded)
	if handle == nil {
		return nil, lastError()
	}
	return handle, ""
}

func cClientFree(handle cHandle) {
	C.rci_client_free(handle)
}

func cClientProfile(handle cHandle) string {
	return takeString(C.rci_client_profile(handle))
}

// cRequest sends a byte body, held alive until the C call returns.
func cRequest(handle cHandle, method, url string, body []byte) string {
	name, doneName := cstring(method)
	defer doneName()
	target, doneTarget := cstring(url)
	defer doneTarget()

	var bodyPointer cByte
	var length cSize
	if len(body) > 0 {
		buffer := make([]byte, len(body))
		copy(buffer, body)
		bodyPointer = (cByte)(unsafe.Pointer(&buffer[0]))
		length = cSize(len(body))
		defer runtime.KeepAlive(buffer)
	}
	return takeString(C.rci_request(handle, name, target, bodyPointer, length))
}

func cRequestWithHeaders(handle cHandle, method, url, headersJSON, body string) string {
	name, doneName := cstring(method)
	defer doneName()
	target, doneTarget := cstring(url)
	defer doneTarget()
	headers, doneHeaders := cstring(headersJSON)
	defer doneHeaders()
	payload, doneBody := cstring(body)
	defer doneBody()
	return takeString(C.rci_request_with(handle, name, target, headers, payload))
}

func cGet(profile, url string) string {
	pointer, done := cstring(profile)
	defer done()
	target, doneTarget := cstring(url)
	defer doneTarget()
	return takeString(C.rci_get(pointer, target))
}

func cHTTP3Get(profile, addr, host, path string) string {
	name, doneName := cstring(profile)
	defer doneName()
	address, doneAddress := cstring(addr)
	defer doneAddress()
	authority, doneAuthority := cstring(host)
	defer doneAuthority()
	resource, doneResource := cstring(path)
	defer doneResource()
	return takeString(C.rci_http3_get(name, address, authority, resource))
}

func cRequestWithOptions(handle cHandle, method, url, options string) string {
	name, doneName := cstring(method)
	defer doneName()
	target, doneTarget := cstring(url)
	defer doneTarget()
	encoded, doneOptions := cstring(options)
	defer doneOptions()
	return takeString(C.rci_request_with_options(handle, name, target, encoded))
}

//export rciGoRead
func rciGoRead(userdata unsafe.Pointer, buffer *C.char, capacity C.size_t) C.longlong {
	// The callback runs on the thread inside the C ABI; userdata is the id
	// rci_upload_go put in, not a Go pointer.
	holder := readHolder(int64(uintptr(userdata)))
	if holder == nil {
		return -1
	}
	written, err := holder.source.Read(unsafe.Slice((*byte)(unsafe.Pointer(buffer)), int(capacity)))
	if err != nil {
		holder.trouble = err
		return -1
	}
	return C.longlong(written)
}

// cRequestUpload streams the body the source produces. The source lives in the
// read registry for the duration of the call; only its id crosses into C.
func cRequestUpload(handle cHandle, method, url, options string, source *goReadSource) string {
	name, doneName := cstring(method)
	defer doneName()
	target, doneTarget := cstring(url)
	defer doneTarget()
	encoded, doneOptions := cstring(options)
	defer doneOptions()
	id := putReadHolder(source)
	defer dropReadHolder(id)
	text := takeString(C.rci_upload_go(handle, name, target, encoded, C.longlong(id)))
	runtime.KeepAlive(source)
	return text
}

func cJobStart(handle cHandle, method, url, options string) *C.RciRequestJob {
	name, doneName := cstring(method)
	defer doneName()
	target, doneTarget := cstring(url)
	defer doneTarget()
	encoded, doneOptions := cstring(options)
	defer doneOptions()
	return C.rci_request_start(handle, name, target, encoded)
}

// cJobPoll returns the response text and whether the job has finished. A zero
// pointer is the running signal; takeString would read it as the empty string,
// which is the same as "finished with a NULL result".

func cWSConnect(handle cHandle, url, headers, options string) string {
	target, done := cstring(url)
	defer done()
	encoded, doneHeaders := cstring(headers)
	defer doneHeaders()
	settings, doneOptions := cstring(options)
	defer doneOptions()
	if options == "" {
		return takeString(C.rci_websocket_open(handle, target, encoded))
	}
	return takeString(C.rci_websocket_open_with_options(handle, target, encoded, settings))
}

func cWSSendKind(handle cHandle, payload []byte, kind string) string {
	var pointer *C.uchar
	var length cSize
	if len(payload) > 0 {
		pointer = (*C.uchar)(unsafe.Pointer(&payload[0]))
		length = cSize(len(payload))
		defer runtime.KeepAlive(payload)
	}
	spec, done := cstring(kind)
	defer done()
	return takeString(C.rci_websocket_send_kind(handle, unsafe.Pointer(pointer), length, spec))
}

func cWSRecv(handle cHandle) string { return takeString(C.rci_websocket_recv(handle)) }

func cWSCloseWith(handle cHandle, code int, reason string) string {
	text, done := cstring(reason)
	defer done()
	return takeString(C.rci_websocket_close_with(handle, C.uint16_t(code), text))
}

func cJobPoll(job *C.RciRequestJob) (string, bool) {
	pointer := C.rci_request_poll(job)
	if pointer == nil {
		return "", false
	}
	return takeString(pointer), true
}

// cJobWait blocks on rci_request_wait: the finished response text, or "" and
// false when the timeout elapsed first.
func cJobWait(job *C.RciRequestJob, timeoutMs uint64) (string, bool) {
	pointer := C.rci_request_wait(job, C.uint64_t(timeoutMs))
	if pointer == nil {
		return "", false
	}
	return takeString(pointer), true
}
func cJobFree(job *C.RciRequestJob)        { C.rci_request_job_free(job) }

func cClientOptions(handle cHandle) string { return takeString(C.rci_client_options(handle)) }
func cClientCookies(handle cHandle) string { return takeString(C.rci_client_cookies(handle)) }

func cSetCookie(handle cHandle, cookieJSON string) string {
	encoded, done := cstring(cookieJSON)
	defer done()
	return takeString(C.rci_client_set_cookie(handle, encoded))
}

func cDeleteCookies(handle cHandle, selectorJSON string) string {
	encoded, done := cstring(selectorJSON)
	defer done()
	return takeString(C.rci_client_delete_cookies(handle, encoded))
}
func cFormBoundary(profile, style string) string {
	p, doneProfile := cstring(profile)
	defer doneProfile()
	st, doneStyle := cstring(style)
	defer doneStyle()
	return takeString(C.rci_form_boundary(p, st))
}

func cCookieHeader(handle cHandle, url, optionsJSON string) string {
	u, doneURL := cstring(url)
	defer doneURL()
	o, doneOptions := cstring(optionsJSON)
	defer doneOptions()
	return takeString(C.rci_cookie_header(handle, u, o))
}
func cTerminate(handle cHandle) string     { return takeString(C.rci_client_terminate(handle)) }
func cResetTerminate(handle cHandle) string { return takeString(C.rci_client_reset_terminate(handle)) }

func cLastHeaders(handle cHandle) string { return takeString(C.rci_client_last_headers(handle)) }
func cActivity(handle cHandle) string    { return takeString(C.rci_client_activity(handle)) }

func cLoadFingerprints(document string) string {
	pointer, done := cstring(document)
	defer done()
	return takeString(C.rci_load_fingerprints(pointer))
}

// -- ABI 12: the request-library catalogue and the provider registry --------

func cLibraries() string { return takeString(C.rci_libraries()) }

func cLibraryRecords(library string) string {
	pointer, done := cstring(library)
	defer done()
	return takeString(C.rci_library_records(pointer))
}

func cLibraryVersion(library, version string) string {
	l, doneLibrary := cstring(library)
	defer doneLibrary()
	v, doneVersion := cstring(version)
	defer doneVersion()
	return takeString(C.rci_library_version(l, v))
}

func cClientNewFromPool(library, rule, minVersion, maxVersion string) (cHandle, string) {
	l, doneLibrary := cstring(library)
	defer doneLibrary()
	r, doneRule := cstring(rule)
	defer doneRule()
	lo, doneMin := cstring(minVersion)
	defer doneMin()
	hi, doneMax := cstring(maxVersion)
	defer doneMax()
	handle := C.rci_client_new_from_pool(l, r, lo, hi)
	if handle == nil {
		return nil, lastError()
	}
	return handle, ""
}

func cClientDirectQueries(handle cHandle) string {
	return takeString(C.rci_client_direct_queries(handle))
}

func cProviderList() string { return takeString(C.rci_provider_list()) }

func cProviderRemove(id string) string {
	pointer, done := cstring(id)
	defer done()
	return takeString(C.rci_provider_remove(pointer))
}

func cProviderRefresh() string { return takeString(C.rci_provider_refresh()) }

func cProviderOf(name string) string {
	pointer, done := cstring(name)
	defer done()
	return takeString(C.rci_provider_of(pointer))
}

// -- ABI 14: caller-written records, the negotiated header set, sessions ----

func cInstallProfile(document string) string {
	pointer, done := cstring(document)
	defer done()
	return takeString(C.rci_profile_install(pointer))
}

func cRegisterProfile(name, base string) string {
	n, doneName := cstring(name)
	defer doneName()
	b, doneBase := cstring(base)
	defer doneBase()
	return takeString(C.rci_profile_register(n, b))
}

func cProfileHeadersAfterNegotiation(profile string, http3 bool) string {
	pointer, done := cstring(profile)
	defer done()
	flag := C.int64_t(0)
	if http3 {
		flag = 1
	}
	return takeString(C.rci_profile_headers_after_negotiation(pointer, flag))
}

func cTLSInfo(stream cTls) string { return takeString(C.rci_tls_info(stream)) }

func cTLSConnect(profile, host string, port int, sni, alpnJSON, caPEM string) (cTls, string) {
	p, doneProfile := cstring(profile)
	defer doneProfile()
	h, doneHost := cstring(host)
	defer doneHost()
	s, doneSNI := cstring(sni)
	defer doneSNI()
	a, doneALPN := cstring(alpnJSON)
	defer doneALPN()
	c, doneCA := cstring(caPEM)
	defer doneCA()
	var stream cTls
	if caPEM == "" {
		stream = C.rci_tls_connect(p, h, C.ushort(port), s, a)
	} else {
		stream = C.rci_tls_connect_with_ca(p, h, C.ushort(port), s, a, c)
	}
	if stream == nil {
		return nil, lastError()
	}
	return stream, ""
}

func cTLSFree(stream cTls) { C.rci_tls_free(stream) }

func cOptionKeys() string { return takeString(C.rci_option_keys()) }

func cSessionOpen(profile, kind, url, optionsJSON string) (cSession, string) {
	p, doneProfile := cstring(profile)
	defer doneProfile()
	k, doneKind := cstring(kind)
	defer doneKind()
	u, doneURL := cstring(url)
	defer doneURL()
	o, doneOptions := cstring(optionsJSON)
	defer doneOptions()
	handle := C.rci_session_open(p, k, u, o)
	if handle == nil {
		return nil, lastError()
	}
	return handle, ""
}

func cSessionSend(handle cSession, line string) string {
	l, done := cstring(line)
	defer done()
	return takeString(C.rci_session_send(handle, l))
}

func cSessionSendNL(handle cSession, line string) string {
	l, done := cstring(line)
	defer done()
	return takeString(C.rci_session_send_nl(handle, l))
}

func cSessionRecv(handle cSession, timeoutMs int64) string {
	return takeString(C.rci_session_recv(handle, C.int64_t(timeoutMs)))
}

func cSessionTake(handle cSession, length uint32) string {
	return takeString(C.rci_session_take(handle, C.uint32_t(length)))
}

func cSessionTakeLine(handle cSession) string { return takeString(C.rci_session_take_line(handle)) }

func cSessionStartTLS(handle cSession, sni string) string {
	s, done := cstring(sni)
	defer done()
	return takeString(C.rci_session_starttls(handle, s))
}

func cSessionClose(handle cSession) { C.rci_session_close(handle) }

func cSessionTLSInfo(handle cSession) string {
	// rci_tls_info takes an RciTlsStream; the ABI treats both opaque handles
	// the same way, so the cast is the documented bridge.
	return takeString(C.rci_tls_info((*C.RciTlsStream)(unsafe.Pointer(handle))))
}

// loadAt is Load for the cgo build: the symbols are linked at build time, so
// there is nothing to open. It only confirms the library is the expected ABI.
func loadAt(path string) error {
	if cVersion() < 4 {
		return fmt.Errorf("library at %s reports ABI %d, this binding needs >= 4", path, cVersion())
	}
	return nil
}
