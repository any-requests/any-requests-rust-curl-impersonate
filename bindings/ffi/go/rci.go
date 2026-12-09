//go:build cgo

package rci

import (
	"encoding/base64"
	"fmt"
	"sync"
)

// Version is rci_version: the ABI version the linked library reports.
func Version() int { return cVersion() }

func takeNames(text string) ([]string, error) {
	var names []string
	if err := jsonUnmarshal(text, &names); err != nil {
		return nil, fmt.Errorf("library returned a non-array: %w (%s)", err, text)
	}
	return names, nil
}

// Targets is the 48 curl-impersonate preset names.
func Targets() ([]string, error) { return takeNames(cTargets()) }

// Profiles is every selectable name: the 48 presets plus the fingerprint
// library's records.
func Profiles() ([]string, error) { return takeNames(cProfiles()) }

// ProfileInfo is the metadata rci_profile_info returns for a name.
type ProfileInfo struct {
	Name      string  `json:"name"`
	Wire      string  `json:"wire"`
	Family    string  `json:"family"`
	Platform  string  `json:"platform"`
	Fidelity  *string `json:"fidelity"`
	Deviation *string `json:"deviation"`
	HTTP1Only bool    `json:"http1_only"`
	HasHTTP3  bool    `json:"has_http3"`
	Source    string  `json:"source"`
}

// LookupProfile asks for one profile's metadata. Unknown names come back as the
// library's {"error": ...} object, which becomes a Go error.
func LookupProfile(name string) (*ProfileInfo, error) {
	text := cProfileInfo(name)
	var reply map[string]any
	if err := jsonUnmarshal(text, &reply); err != nil {
		return nil, fmt.Errorf("profile_info: %w (%s)", err, text)
	}
	if message, ok := reply["error"].(string); ok {
		return nil, fmt.Errorf("%s", message)
	}
	var info ProfileInfo
	if err := jsonUnmarshal(text, &info); err != nil {
		return nil, err
	}
	return &info, nil
}

// FormBoundary is rci_form_boundary: the multipart boundary a profile's
// browser would use, so a caller that builds a multipart/form-data body itself
// carries the browser's boundary instead of inventing one. `style` is
// "webkit", "firefox", or "" for the profile's own form_boundary.
func FormBoundary(profile, style string) (string, error) {
	text := cFormBoundary(profile, style)
	var reply struct {
		Boundary string `json:"boundary"`
		Error    string `json:"error"`
	}
	if err := jsonUnmarshal(text, &reply); err != nil {
		return "", fmt.Errorf("form_boundary: %w (%s)", err, text)
	}
	if reply.Error != "" {
		return "", fmt.Errorf("%s", reply.Error)
	}
	return reply.Boundary, nil
}

// Response is one request's result, in the ABI's JSON shape.
type Response struct {
	Status      int         `json:"status"`
	Version     string      `json:"version"`
	URL         string      `json:"url"`
	Headers     [][2]string `json:"headers"`
	Body        string      `json:"body"`
	BodyIsText  bool        `json:"body_is_text"`
	BodyBase64  string      `json:"body_base64"`
	DecodedText string      `json:"decoded_text"`
}

// Text returns the final text the library decoded (curl_cffi's Response.text):
// `decoded_text` on ABI 9, else `body` when the body is UTF-8.
func (r *Response) Text() (string, error) {
	if r.DecodedText != "" || r.BodyIsText {
		return r.DecodedText, nil
	}
	if !r.BodyIsText {
		return "", fmt.Errorf("body is binary; call Content")
	}
	return r.Body, nil
}

// Header returns the first value for a name, case-insensitively.
func (r *Response) Header(name string) string {
	for _, pair := range r.Headers {
		if equalFold(pair[0], name) {
			return pair[1]
		}
	}
	return ""
}

// Content decodes the body: `body_base64` on ABI 9, else text as bytes or the
// lowercase hex the library uses for anything that is not UTF-8.
func (r *Response) Content() ([]byte, error) {
	if r.BodyBase64 != "" {
		return base64.StdEncoding.DecodeString(r.BodyBase64)
	}
	if r.BodyIsText {
		return []byte(r.Body), nil
	}
	return hexDecode(r.Body)
}

// Client is one handle: a profile, a connection pool and a cookie jar.
// Calls block the calling goroutine until the response arrives. Close it with
// defer, exactly once.
type Client struct {
	handle  cHandle
	profile string
	freed   bool
}

// Options map to rci_client_new_with_options. Pass nil for the defaults.
// Unknown keys are rejected by the library, so a typo surfaces as an error
// from NewClient instead of a silently ignored setting.
//
// Extra carries any other handle option from rci.h verbatim (snake_case), so
// an option added to a later ABI works without a new binding release.
type Options struct {
	TimeoutMS          *int
	Proxy              *string
	Proxies            map[string]string
	ProxyAuth          *[2]string
	FollowRedirects    *bool
	FollowSafe         *bool
	PoolMaxIdlePerHost *int
	Headers            [][2]string
	SplitCookies       *bool
	HTTP1Only          *bool
	NoSystemProxy      *bool
	DefaultHeaders     *bool
	BaseHeaders        *bool
	ECHConfig          *string
	Extra              map[string]any
}

func (o *Options) json() (string, error) {
	if o == nil {
		return "", nil
	}
	payload := map[string]any{}
	if o.TimeoutMS != nil {
		payload["timeout_ms"] = *o.TimeoutMS
	}
	if o.Proxy != nil {
		payload["proxy"] = *o.Proxy
	}
	if len(o.Proxies) > 0 {
		payload["proxies"] = o.Proxies
	}
	if o.ProxyAuth != nil {
		payload["proxy_auth"] = *o.ProxyAuth
	}
	if o.FollowRedirects != nil {
		payload["follow_redirects"] = *o.FollowRedirects
	}
	if o.FollowSafe != nil {
		payload["follow_safe"] = *o.FollowSafe
	}
	if o.PoolMaxIdlePerHost != nil {
		payload["pool_max_idle_per_host"] = *o.PoolMaxIdlePerHost
	}
	if len(o.Headers) > 0 {
		pairs := make([][2]string, len(o.Headers))
		copy(pairs, o.Headers)
		payload["headers"] = pairs
	}
	if o.SplitCookies != nil {
		payload["split_cookies"] = *o.SplitCookies
	}
	if o.HTTP1Only != nil {
		payload["http1_only"] = *o.HTTP1Only
	}
	if o.NoSystemProxy != nil {
		payload["no_system_proxy"] = *o.NoSystemProxy
	}
	if o.DefaultHeaders != nil {
		payload["default_headers"] = *o.DefaultHeaders
	}
	if o.BaseHeaders != nil {
		payload["base_headers"] = *o.BaseHeaders
	}
	if o.ECHConfig != nil {
		payload["ech_config"] = *o.ECHConfig
	}
	for key, value := range o.Extra {
		if _, taken := payload[key]; taken {
			return "", fmt.Errorf("Extra key %q is already set by a typed field", key)
		}
		payload[key] = value
	}
	if len(payload) == 0 {
		return "", nil
	}
	return jsonMarshal(payload)
}

// NewClient creates a handle. An unknown profile or an invalid option comes
// back as an error built from rci_last_error, which is where the library
// reports handle-construction failures.
func NewClient(profile string, options *Options) (*Client, error) {
	encoded, err := options.json()
	if err != nil {
		return nil, err
	}
	handle, message := cClientNew(profile, encoded)
	if handle == nil {
		if message == "" {
			message = "rci_client_new_with_options returned NULL"
		}
		return nil, fmt.Errorf("%s", message)
	}
	return &Client{handle: handle, profile: profile}, nil
}

// WireProfile is rci_client_profile: the preset whose bytes this handle sends.
func (c *Client) WireProfile() (string, error) {
	if err := c.check(); err != nil {
		return "", err
	}
	return cClientProfile(c.handle), nil
}

// Request sends one request with a byte body. `method` is sent verbatim: the
// ABI does not validate it, so a typo reaches the server (a 501) instead of
// failing here.
func (c *Client) Request(method, url string, body []byte) (*Response, error) {
	if err := c.check(); err != nil {
		return nil, err
	}
	return decodeResponse(cRequest(c.handle, method, url, body))
}

// RequestWithHeaders sends one request with per-request headers and a string
// body. It is the ABI's only per-request-header path, and its body is
// NUL-terminated, so the combination refuses binary bodies rather than
// truncating them.
func (c *Client) RequestWithHeaders(
	method, url string,
	headers [][2]string,
	body string,
) (*Response, error) {
	if err := c.check(); err != nil {
		return nil, err
	}
	headersJSON := ""
	if len(headers) > 0 {
		encoded, err := jsonMarshal(headers)
		if err != nil {
			return nil, err
		}
		headersJSON = encoded
	}
	return decodeResponse(cRequestWithHeaders(c.handle, method, url, headersJSON, body))
}

// RequestWithOptions sends one request with the per-request options object
// (`rci_request_with_options`): query params, JSON/form bodies, Basic auth, a
// timeout, a redirect override, multipart `files`, per-request TLS lists and
// HTTP/3. `options` is any value JSON-marshalable into that object.
func (c *Client) RequestWithOptions(method, url string, options any) (*Response, error) {
	if err := c.check(); err != nil {
		return nil, err
	}
	encoded := ""
	if options != nil {
		text, err := jsonMarshal(options)
		if err != nil {
			return nil, err
		}
		encoded = text
	}
	return decodeResponse(cRequestWithOptions(c.handle, method, url, encoded))
}

// ReadSource produces the next body chunk for RequestUpload: write at most
// capacity bytes into buffer and return their count, or return 0 to end the
// body. A read that wants to fail can return -1 after storing the reason on the
// source; RequestUpload then reports it.
type ReadSource interface {
	Read(buffer []byte) (int, error)
}

// sliceSource is the iterable form: a channel of byte slices, drained on demand.
type sliceSource struct {
	pieces  [][]byte
	index   int
	trouble error
}

func (s *sliceSource) Read(buffer []byte) (int, error) {
	if s.trouble != nil {
		return -1, s.trouble
	}
	for s.index < len(s.pieces) {
		piece := s.pieces[s.index]
		s.index++
		if len(piece) == 0 {
			continue
		}
		return copy(buffer, piece), nil
	}
	return 0, nil
}

// failingSource reports an error on the first call.
type failingSource struct{ err error }

func (s *failingSource) Read(buffer []byte) (int, error) { return -1, s.err }

// readHolders maps the id handed to C to the source it names. A Go pointer
// cannot be passed to C when the value holds further Go pointers (a ReadSource
// is an interface), so cgo gets an integer id and the callback looks it up.
var (
	readHoldersMu sync.Mutex
	readHolders   = map[int64]*goReadSource{}
	nextReadID    int64
)

func putReadHolder(source *goReadSource) int64 {
	readHoldersMu.Lock()
	defer readHoldersMu.Unlock()
	nextReadID++
	readHolders[nextReadID] = source
	return nextReadID
}

func readHolder(id int64) *goReadSource {
	readHoldersMu.Lock()
	defer readHoldersMu.Unlock()
	return readHolders[id]
}

func dropReadHolder(id int64) {
	readHoldersMu.Lock()
	defer readHoldersMu.Unlock()
	delete(readHolders, id)
}

// goReadSource is what rciGoRead sees as userdata: the same object, so its
// trouble survives the callback and the caller reads it after the call.
type goReadSource struct {
	source   ReadSource
	capacity int
	trouble  error
}

// RequestUpload streams the body `pieces` produces (rci_request_upload): each
// piece is pulled on demand, 64 KiB at a time, so a large body never sits in
// memory whole. HTTP/1.1 sends it chunked. `options` is the RequestWithOptions
// object and must not name a second body source.
func (c *Client) RequestUpload(method, url string, pieces [][]byte, options any) (*Response, error) {
	if err := c.check(); err != nil {
		return nil, err
	}
	return c.requestUpload(method, url, &sliceSource{pieces: pieces}, options)
}

// RequestUploadFrom streams from any ReadSource.
func (c *Client) RequestUploadFrom(method, url string, source ReadSource, options any) (*Response, error) {
	if err := c.check(); err != nil {
		return nil, err
	}
	return c.requestUpload(method, url, source, options)
}

func (c *Client) requestUpload(method, url string, source ReadSource, options any) (*Response, error) {
	encoded := ""
	if options != nil {
		text, err := jsonMarshal(options)
		if err != nil {
			return nil, err
		}
		encoded = text
	}
	holder := &goReadSource{source: source, capacity: 64 * 1024}
	text := cRequestUpload(c.handle, method, url, encoded, holder)
	// The callback's error is the cause; the ABI's own message only says the
	// callback returned -1.
	if holder.trouble != nil {
		return nil, holder.trouble
	}
	return decodeResponse(text)
}

// Job is a request running on the library's own thread (rci_request_start).
// Poll returns (nil, nil) while it runs and the response once it finished; Free
// releases it, detaching a running request so it finishes in the background.
type Job struct {
	handle cJob
	freed  bool
}

// Start begins a request on the library's own thread. `options` is the
// RequestWithOptions object.
func (c *Client) Start(method, url string, options any) (*Job, error) {
	if err := c.check(); err != nil {
		return nil, err
	}
	encoded := ""
	if options != nil {
		text, err := jsonMarshal(options)
		if err != nil {
			return nil, err
		}
		encoded = text
	}
	handle := cJobStart(c.handle, method, url, encoded)
	if handle == nil {
		return nil, fmt.Errorf("rci_request_start returned NULL")
	}
	return &Job{handle: handle}, nil
}

// Poll asks once: (nil, nil) while running, the response once finished.
func (j *Job) Poll() (*Response, error) {
	if j == nil || j.freed {
		return nil, fmt.Errorf("rci: job is freed")
	}
	text, finished := cJobPoll(j.handle)
	if !finished {
		return nil, nil
	}
	return decodeResponse(text)
}

// Wait blocks on rci_request_wait until the job finishes or timeoutMS elapses;
// a timeout is an error. It replaces the poll/sleep loop a caller used to write.
func (j *Job) Wait(timeoutMS uint64) (*Response, error) {
	if j == nil || j.freed {
		return nil, fmt.Errorf("rci: job is freed")
	}
	text, finished := cJobWait(j.handle, timeoutMS)
	if !finished {
		return nil, fmt.Errorf("the job did not finish within %d ms", timeoutMS)
	}
	return decodeResponse(text)
}

// Free releases the job. A running request detaches and its result is dropped.
func (j *Job) Free() {
	if j == nil || j.freed {
		return
	}
	cJobFree(j.handle)
	j.freed = true
	j.handle = nil
}

// WebSocket is a socket opened by Client.WSConnect. Receive is blocking and
// returns the next frame; a close frame fills CloseCode/CloseReason.
type WebSocket struct {
	client *Client
	code   int
	reason string
}

// WSFrame is one received frame: Kind is text, binary, ping, pong or close.
type WSFrame struct {
	Kind    string
	Payload []byte
}

// WSConnect opens a WebSocket through the handle's emulated client
// (curl_cffi's ws_connect).
func (c *Client) WSConnect(url string, headers [][2]string) (*WebSocket, error) {
	return c.WSConnectWithOptions(url, headers, nil)
}

// WSConnectWithOptions opens a WebSocket with the connection-level options
// (cookies, auth, params, timeout_ms, interface, proxy, protocols, sizes).
func (c *Client) WSConnectWithOptions(url string, headers [][2]string, options any) (*WebSocket, error) {
	if err := c.check(); err != nil {
		return nil, err
	}
	headersJSON := ""
	if len(headers) > 0 {
		encoded, err := jsonMarshal(headers)
		if err != nil {
			return nil, err
		}
		headersJSON = encoded
	}
	optionsJSON := ""
	if options != nil {
		encoded, err := jsonMarshal(options)
		if err != nil {
			return nil, err
		}
		optionsJSON = encoded
	}
	reply := cWSConnect(c.handle, url, headersJSON, optionsJSON)
	if message, ok := errorField(reply); ok {
		return nil, fmt.Errorf("%s", message)
	}
	return &WebSocket{client: c}, nil
}

// CloseCode reports the last close frame's code (0 before one arrives).
func (w *WebSocket) CloseCode() int { return w.code }

// CloseReason reports the last close frame's reason.
func (w *WebSocket) CloseReason() string { return w.reason }

// SendKind sends one frame of the given kind (text, binary, ping or pong).
func (w *WebSocket) SendKind(kind string, payload []byte) error {
	encoded, err := jsonMarshal(map[string]string{"kind": kind})
	if err != nil {
		return err
	}
	reply := cWSSendKind(w.client.handle, payload, encoded)
	if message, ok := errorField(reply); ok {
		return fmt.Errorf("%s", message)
	}
	return nil
}

// SendText and SendBinary are the two data frames.
func (w *WebSocket) SendText(text string) error   { return w.SendKind("text", []byte(text)) }
func (w *WebSocket) SendBinary(data []byte) error { return w.SendKind("binary", data) }
func (w *WebSocket) Ping(payload []byte) error    { return w.SendKind("ping", payload) }
func (w *WebSocket) Pong(payload []byte) error    { return w.SendKind("pong", payload) }

// Receive blocks until the next frame arrives.
func (w *WebSocket) Receive() (WSFrame, error) {
	text := cWSRecv(w.client.handle)
	if message, ok := errorField(text); ok {
		return WSFrame{}, fmt.Errorf("%s", message)
	}
	var record struct {
		Kind       string `json:"kind"`
		Body       string `json:"body"`
		BodyIsText *bool  `json:"body_is_text"`
		Close      *struct {
			Code   int    `json:"code"`
			Reason string `json:"reason"`
		} `json:"close"`
	}
	if err := jsonUnmarshal(text, &record); err != nil {
		return WSFrame{}, fmt.Errorf("websocket_recv: %w (%s)", err, text)
	}
	payload := []byte(record.Body)
	if record.BodyIsText != nil && !*record.BodyIsText {
		decoded, err := hexDecode(record.Body)
		if err != nil {
			return WSFrame{}, fmt.Errorf("websocket_recv: %w", err)
		}
		payload = decoded
	}
	if record.Close != nil {
		w.code = record.Close.Code
		w.reason = record.Close.Reason
	}
	return WSFrame{Kind: record.Kind, Payload: payload}, nil
}

// Close closes the socket with an RFC 6455 code (0 means 1000) and a reason.
func (w *WebSocket) Close(code int, reason string) error {
	reply := cWSCloseWith(w.client.handle, code, reason)
	if message, ok := errorField(reply); ok {
		return fmt.Errorf("%s", message)
	}
	return nil
}

// Options is the options the handle was built from (rci_client_options).
func (c *Client) Options() (map[string]any, error) {
	if err := c.check(); err != nil {
		return nil, err
	}
	text := cClientOptions(c.handle)
	var reply struct {
		Options map[string]any `json:"options"`
	}
	if err := jsonUnmarshal(text, &reply); err != nil {
		return nil, fmt.Errorf("options: %w (%s)", err, text)
	}
	return reply.Options, nil
}

// Cookies is the handle's cookie jar with every attribute (rci_client_cookies).
type StoredCookie struct {
	Name     string `json:"name"`
	Value    string `json:"value"`
	Domain   string `json:"domain"`
	Path     string `json:"path"`
	Secure   bool   `json:"secure"`
	HTTPOnly bool   `json:"http_only"`
	Expires  int64  `json:"expires"`
}

// Cookies reads rci_client_cookies.
// SetCookie adds or replaces one cookie in the jar (rci_client_set_cookie).
func (c *Client) SetCookie(cookie StoredCookie) error {
	if err := c.check(); err != nil {
		return err
	}
	if cookie.Path == "" {
		cookie.Path = "/"
	}
	encoded, err := jsonMarshal(cookie)
	if err != nil {
		return err
	}
	text := cSetCookie(c.handle, encoded)
	if message, ok := errorField(text); ok {
		return fmt.Errorf("%s", message)
	}
	return nil
}

// DeleteCookies removes cookies: every cookie with `name` when domain and
// path are empty, one exact key otherwise, or the whole jar when name is
// empty (rci_client_delete_cookies). Returns the count removed.
func (c *Client) DeleteCookies(name, domain, path string) (int, error) {
	if err := c.check(); err != nil {
		return 0, err
	}
	selector := map[string]any{}
	if name == "" {
		selector["all"] = true
	} else {
		selector["name"] = name
		if domain != "" {
			selector["domain"] = domain
		}
		if path != "" {
			selector["path"] = path
		}
	}
	encoded, err := jsonMarshal(selector)
	if err != nil {
		return 0, err
	}
	text := cDeleteCookies(c.handle, encoded)
	if message, ok := errorField(text); ok {
		return 0, fmt.Errorf("%s", message)
	}
	var reply struct {
		Removed int `json:"removed"`
	}
	if err := jsonUnmarshal(text, &reply); err != nil {
		return 0, fmt.Errorf("delete_cookies: %w (%s)", err, text)
	}
	return reply.Removed, nil
}

func (c *Client) Cookies() ([]StoredCookie, error) {
	if err := c.check(); err != nil {
		return nil, err
	}
	text := cClientCookies(c.handle)
	var reply struct {
		Cookies []StoredCookie `json:"cookies"`
	}
	if err := jsonUnmarshal(text, &reply); err != nil {
		return nil, fmt.Errorf("cookies: %w (%s)", err, text)
	}
	return reply.Cookies, nil
}

// Terminate stops an in-flight request on another goroutine
// (rci_client_terminate). The call in progress returns a "terminated" error.
func (c *Client) Terminate() error { return c.terminateCall(cTerminate) }

// ResetTerminate clears the flag so the handle sends again.
func (c *Client) ResetTerminate() error { return c.terminateCall(cResetTerminate) }

func (c *Client) terminateCall(call func(cHandle) string) error {
	if err := c.check(); err != nil {
		return err
	}
	text := call(c.handle)
	var reply map[string]any
	if err := jsonUnmarshal(text, &reply); err != nil {
		return fmt.Errorf("%w (%s)", err, text)
	}
	if message, ok := reply["error"].(string); ok {
		return fmt.Errorf("%s", message)
	}
	return nil
}

// Get is Request("GET", url, nil).
func (c *Client) Get(url string) (*Response, error) {
	return c.Request("GET", url, nil)
}

// Post is a UTF-8 body with no per-request headers.
func (c *Client) Post(url, body string) (*Response, error) {
	return c.RequestWithHeaders("POST", url, nil, body)
}

// LastHeaders is the most recent response's headers.
func (c *Client) LastHeaders() ([][2]string, error) {
	if err := c.check(); err != nil {
		return nil, err
	}
	text := cLastHeaders(c.handle)
	var pairs [][2]string
	if err := jsonUnmarshal(text, &pairs); err != nil {
		return nil, fmt.Errorf("last_headers: %w (%s)", err, text)
	}
	return pairs, nil
}

// Activity is what the handle recorded: cookie changes and redirect history.
type Activity struct {
	Cookies   []string `json:"cookies"`
	Redirects []string `json:"redirects"`
}

// Activity reads rci_client_activity.
func (c *Client) Activity() (*Activity, error) {
	if err := c.check(); err != nil {
		return nil, err
	}
	text := cActivity(c.handle)
	var activity Activity
	if err := jsonUnmarshal(text, &activity); err != nil {
		return nil, fmt.Errorf("activity: %w (%s)", err, text)
	}
	return &activity, nil
}

// Close releases the handle. Calling it twice is safe.
func (c *Client) Close() {
	if c == nil || c.freed || c.handle == nil {
		return
	}
	cClientFree(c.handle)
	c.freed = true
	c.handle = nil
}

func (c *Client) check() error {
	if c == nil || c.freed || c.handle == nil {
		return fmt.Errorf("rci: client is closed")
	}
	return nil
}

// OneShotGet is rci_get: it creates a handle, sends the GET and frees the
// handle. It keeps no cookie and no connection between calls; use NewClient
// and Client.Get for anything sent more than once.
func OneShotGet(profile, url string) (*Response, error) {
	return decodeResponse(cGet(profile, url))
}

// HTTP3Get is rci_http3_get. addr is "host:port" (a name is resolved first),
// host is the SNI and :authority, path is the request target. The profile must
// carry an HTTP/3 record; ProfileInfo.HasHTTP3 says whether it does.
func HTTP3Get(profile, addr, host, path string) (*Response, error) {
	return decodeResponse(cHTTP3Get(profile, addr, host, path))
}

// LoadFingerprints registers a library-schema JSON document for this process.
// A record it adds can shadow a built-in one of the same name until the
// process exits. The whole document is validated first, so success means the
// records can actually be sent.
func LoadFingerprints(document string) error {
	text := cLoadFingerprints(document)
	var reply map[string]any
	if err := jsonUnmarshal(text, &reply); err != nil {
		return fmt.Errorf("load_fingerprints: %w (%s)", err, text)
	}
	if message, ok := reply["error"].(string); ok {
		return fmt.Errorf("%s", message)
	}
	return nil
}

func decodeResponse(text string) (*Response, error) {
	var response Response
	if err := jsonUnmarshal(text, &response); err != nil {
		return nil, fmt.Errorf("library returned non-JSON: %w (%s)", err, text)
	}
	// A failed request still comes back as {"error": ...}; every other binding
	// turns that into an exception, and a Go caller checks err first.
	if message, ok := errorField(text); ok {
		return &response, fmt.Errorf("%s", message)
	}
	return &response, nil
}

// Load opens the library. With cgo the symbols are linked at build time, so it
// only confirms the ABI version; the path is used for the error message.
func Load(path string) error {
	resolved, err := resolve(path)
	if err != nil {
		return err
	}
	return loadAt(resolved)
}
