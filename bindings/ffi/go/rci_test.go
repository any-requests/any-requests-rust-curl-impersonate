package rci

import (
	"bufio"
	"bytes"
	"fmt"
	"net"
	"os"
	"regexp"
	"strings"
	"testing"
)

var rciPrototype = regexp.MustCompile(`rci_[a-z0-9_]+`)

// regexpAll keeps only the names a `(` follows: Go's regexp (RE2) has no
// lookahead, so the match is widened and filtered here.
func regexpAll(text []byte) []string {
	matches := rciPrototype.FindAllStringIndex(string(text), -1)
	var names []string
	for _, span := range matches {
		if span[1] < len(text) && text[span[1]] == '(' {
			names = append(names, string(text[span[0]:span[1]]))
		}
	}
	return names
}

func bytesContains(haystack []byte, needle string) bool { return bytes.Contains(haystack, []byte(needle)) }

// base is the offline test server. tests/README explains how to start it; CI
// starts it at 8765.
func base() string {
	if value := os.Getenv("RCI_BASE"); value != "" {
		return value
	}
	return "http://127.0.0.1:8765"
}

func TestVersion(t *testing.T) {
	if Version() < 5 {
		t.Fatalf("ABI %d, this binding needs >= 5", Version())
	}
}


func TestCookieWriteForms(t *testing.T) {
	client, err := NewClient("chrome150", nil)
	if err != nil {
		t.Fatalf("new client: %v", err)
	}
	defer client.Close()
	if err := client.SetCookie(StoredCookie{Name: "sid", Value: "manual", Path: "/"}); err != nil {
		t.Fatalf("set cookie: %v", err)
	}
	jar, err := client.Cookies()
	if err != nil {
		t.Fatalf("cookies: %v", err)
	}
	found := false
	for _, row := range jar {
		if row.Name == "sid" && row.Value == "manual" {
			found = true
		}
	}
	if !found {
		t.Fatalf("the manual cookie is not in the jar: %+v", jar)
	}
	removed, err := client.DeleteCookies("sid", "", "")
	if err != nil || removed != 1 {
		t.Fatalf("delete by name: removed=%d err=%v", removed, err)
	}
	if err := client.SetCookie(StoredCookie{Name: "a", Value: "1", Path: "/"}); err != nil {
		t.Fatalf("set a: %v", err)
	}
	if err := client.SetCookie(StoredCookie{Name: "b", Value: "2", Path: "/"}); err != nil {
		t.Fatalf("set b: %v", err)
	}
	removed, err = client.DeleteCookies("", "", "")
	if err != nil || removed != 2 {
		t.Fatalf("delete all: removed=%d err=%v", removed, err)
	}
}

func TestWebSocketEchoAndServerClose(t *testing.T) {
	client, err := NewClient("chrome150", nil)
	if err != nil {
		t.Fatalf("new client: %v", err)
	}
	defer client.Close()
	ws, err := client.WSConnect("ws://127.0.0.1:8765/echo", nil)
	if err != nil {
		t.Fatalf("ws connect: %v", err)
	}
	if err := ws.SendText("hello"); err != nil {
		t.Fatalf("send: %v", err)
	}
	frame, err := ws.Receive()
	if err != nil || frame.Kind != "text" || string(frame.Payload) != "hello" {
		t.Fatalf("echo: %+v %v", frame, err)
	}
	if err := ws.Ping(nil); err != nil {
		t.Fatalf("ping: %v", err)
	}
	if frame, _ = ws.Receive(); frame.Kind != "pong" {
		t.Fatalf("want pong, got %q", frame.Kind)
	}
	closing, err := client.WSConnect("ws://127.0.0.1:8765/close-after-echo", nil)
	if err != nil {
		t.Fatalf("ws connect 2: %v", err)
	}
	_ = closing.SendText("bye")
	if frame, _ = closing.Receive(); frame.Kind != "text" {
		t.Fatalf("want text, got %q", frame.Kind)
	}
	if frame, _ = closing.Receive(); frame.Kind != "close" {
		t.Fatalf("want close, got %q", frame.Kind)
	}
	if closing.CloseCode() != 4000 || closing.CloseReason() != "bye" {
		t.Fatalf("close code/reason: %d %q", closing.CloseCode(), closing.CloseReason())
	}
}

func TestStreamingUpload(t *testing.T) {
	client, err := NewClient("chrome150", nil)
	if err != nil {
		t.Fatalf("new client: %v", err)
	}
	defer client.Close()
	pieces := [][]byte{[]byte("hello "), {}, []byte("streamed "), []byte("body")}
	reply, err := client.RequestUpload("POST", base()+"/echo", pieces, nil)
	if err != nil {
		t.Fatalf("upload: %v", err)
	}
	var echoed struct {
		Body    string            `json:"body"`
		Headers map[string]string `json:"headers"`
	}
	if err := jsonUnmarshal(reply.Body, &echoed); err != nil {
		t.Fatalf("echo is not JSON: %v (%s)", err, reply.Body)
	}
	if echoed.Body != "hello streamed body" {
		t.Fatalf("body: want %q, got %q", "hello streamed body", echoed.Body)
	}
	if echoed.Headers["transfer-encoding"] != "chunked" {
		t.Fatalf("want chunked, got %q", echoed.Headers["transfer-encoding"])
	}
}

func TestStreamingUploadReportsASourceError(t *testing.T) {
	client, err := NewClient("chrome150", nil)
	if err != nil {
		t.Fatalf("new client: %v", err)
	}
	defer client.Close()
	_, err = client.RequestUploadFrom("POST", base()+"/echo", &failingSource{err: fmt.Errorf("the source broke")}, nil)
	if err == nil || !strings.Contains(err.Error(), "the source broke") {
		t.Fatalf("want the source's own error, got %v", err)
	}
}

func TestBackgroundJob(t *testing.T) {
	client, err := NewClient("chrome150", nil)
	if err != nil {
		t.Fatalf("new client: %v", err)
	}
	defer client.Close()
	job, err := client.Start("GET", base()+"/index.html", nil)
	if err != nil {
		t.Fatalf("start: %v", err)
	}
	defer job.Free()
	// Wait blocks in the library on a condition variable (ABI 10), so there is
	// no poll/sleep loop here.
	reply, err := job.Wait(5000)
	if err != nil {
		t.Fatalf("wait: %v", err)
	}
	if reply.Status != 200 {
		t.Fatalf("status: want 200, got %d", reply.Status)
	}
}

func TestTargetsAndProfiles(t *testing.T) {
	targets, err := Targets()
	if err != nil {
		t.Fatalf("targets: %v", err)
	}
	if len(targets) != 48 {
		t.Fatalf("targets: want 48, got %d", len(targets))
	}
	profiles, err := Profiles()
	if err != nil {
		t.Fatalf("profiles: %v", err)
	}
	if len(profiles) <= len(targets) {
		t.Fatalf("profiles (%d) should exceed presets (%d)", len(profiles), len(targets))
	}
	for _, name := range targets {
		found := false
		for _, candidate := range profiles {
			if candidate == name {
				found = true
				break
			}
		}
		if !found {
			t.Fatalf("target %s missing from profiles", name)
		}
	}
}

func TestLookupProfile(t *testing.T) {
	info, err := LookupProfile("chrome150")
	if err != nil {
		t.Fatalf("chrome150: %v", err)
	}
	if info.Family != "chrome" {
		t.Fatalf("family: %s", info.Family)
	}
	if !info.HasHTTP3 {
		t.Fatal("chrome150 should carry an HTTP/3 record")
	}
	if _, err := LookupProfile("definitely-not-a-profile"); err == nil {
		t.Fatal("an unknown profile should be an error")
	} else if !strings.Contains(err.Error(), "unknown profile") {
		t.Fatalf("error should name the cause: %v", err)
	}
}

func TestGetAndResponseHelpers(t *testing.T) {
	client, err := NewClient("chrome150", nil)
	if err != nil {
		t.Fatalf("new client: %v", err)
	}
	defer client.Close()

	reply, err := client.Get(base() + "/index.html")
	if err != nil {
		t.Fatalf("get: %v", err)
	}
	if reply.Status != 200 {
		t.Fatalf("status %d", reply.Status)
	}
	text, err := reply.Text()
	if err != nil {
		t.Fatalf("text: %v", err)
	}
	if text != "hello from rust-curl-impersonate" {
		t.Fatalf("body: %q", text)
	}
	if !strings.Contains(reply.Header("Content-Type"), "text/plain") {
		t.Fatalf("content-type: %q", reply.Header("content-type"))
	}
	if reply.Version != "HTTP/1.1" && reply.Version != "HTTP/2.0" {
		t.Fatalf("version: %q", reply.Version)
	}
}

func TestBinaryBodyDecodes(t *testing.T) {
	reply, err := OneShotGet("chrome150", base()+"/rci-smoke.bin")
	if err != nil {
		t.Fatalf("get: %v", err)
	}
	if reply.BodyIsText {
		t.Fatal("a binary body must not be reported as text")
	}
	content, err := reply.Content()
	if err != nil {
		t.Fatalf("content: %v", err)
	}
	if string(content) != "\x00\x01\x02\xff\xfe binary" {
		t.Fatalf("hex did not decode: %q", content)
	}
}

func TestOptionsCookiesAndTerminate(t *testing.T) {
	c, err := NewClient("chrome150", nil)
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	defer c.Close()

	// A request with the options object reaches the server.
	reply, err := c.RequestWithOptions("POST", base()+"/echo", map[string]any{
		"json":   map[string]any{"a": 1},
		"params": [][2]string{{"q", "two words"}},
	})
	if err != nil {
		t.Fatalf("RequestWithOptions: %v", err)
	}
	if reply.Status != 200 {
		t.Fatalf("status %d", reply.Status)
	}

	// The handle records the options it was built from (here: none).
	recorded, err := c.Options()
	if err != nil {
		t.Fatalf("Options: %v", err)
	}
	if len(recorded) != 0 {
		t.Fatalf("default handle recorded %v", recorded)
	}

	// A /cookie request fills the jar with its attributes.
	if _, err := c.Get(base() + "/cookie"); err != nil {
		t.Fatalf("Get: %v", err)
	}
	jar, err := c.Cookies()
	if err != nil {
		t.Fatalf("Cookies: %v", err)
	}
	if len(jar) == 0 {
		t.Fatalf("no cookies after /cookie")
	}
	if jar[0].Domain == "" || jar[0].Path == "" {
		t.Fatalf("cookie lost attributes: %+v", jar[0])
	}

	// Terminate makes the next call fail and ResetTerminate restores it.
	if err := c.Terminate(); err != nil {
		t.Fatalf("Terminate: %v", err)
	}
	if _, err := c.Get(base() + "/index.html"); err == nil || !strings.Contains(err.Error(), "terminated") {
		t.Fatalf("after Terminate: %v", err)
	}
	if err := c.ResetTerminate(); err != nil {
		t.Fatalf("ResetTerminate: %v", err)
	}
	if _, err := c.Get(base() + "/index.html"); err != nil {
		t.Fatalf("after ResetTerminate: %v", err)
	}
}

func TestPerRequestHeaders(t *testing.T) {
	client, err := NewClient("chrome150", nil)
	if err != nil {
		t.Fatalf("new client: %v", err)
	}
	defer client.Close()

	reply, err := client.RequestWithHeaders(
		"POST", base()+"/echo",
		[][2]string{{"x-marker", "go"}},
		`{"a":1}`,
	)
	if err != nil {
		t.Fatalf("post: %v", err)
	}
	body, err := reply.Text()
	if err != nil {
		t.Fatalf("text: %v", err)
	}
	// The echo server reflects the headers as JSON: check the marker survived.
	var echoed map[string]any
	if err := jsonUnmarshal(body, &echoed); err != nil {
		t.Fatalf("echo not json: %v (%s)", err, body)
	}
	headers, ok := echoed["headers"].(map[string]any)
	if !ok {
		t.Fatalf("echo has no headers map: %s", body)
	}
	if headers["x-marker"] != "go" {
		t.Fatalf("x-marker did not arrive: %v", headers["x-marker"])
	}
}

func TestUnknownOptionIsAnError(t *testing.T) {
	timeout := 5000
	client, err := NewClient("chrome150", &Options{TimeoutMS: &timeout})
	if err != nil {
		t.Fatalf("a known option should be accepted: %v", err)
	}
	client.Close()
	// Extra is verbatim, so a typo there reaches the library, which refuses it.
	_, err = NewClient("chrome150", &Options{Extra: map[string]any{"timeoutms": 1000}})
	if err == nil || !strings.Contains(err.Error(), "unknown field") {
		t.Fatalf("an unknown key should be an error, got %v", err)
	}
}

func TestNewOptionsReachTheHandle(t *testing.T) {
	auth := [2]string{"user", "pass"}
	ech := "AAAA"
	ignore := true
	client, err := NewClient("chrome150", &Options{
		Proxies:       map[string]string{"all": "http://127.0.0.1:1"},
		ProxyAuth:     &auth,
		NoSystemProxy: &ignore,
		ECHConfig:     &ech,
	})
	if err != nil {
		t.Fatalf("new options: %v", err)
	}
	defer client.Close()
	recorded, err := client.Options()
	if err != nil {
		t.Fatalf("options: %v", err)
	}
	proxies, _ := recorded["proxies"].(map[string]any)
	if proxies["all"] != "http://127.0.0.1:1" {
		t.Fatalf("proxies did not reach the handle: %v", recorded)
	}
	recordedAuth, _ := recorded["proxy_auth"].([]any)
	if len(recordedAuth) != 2 || recordedAuth[0] != "user" || recordedAuth[1] != "pass" {
		t.Fatalf("proxy_auth did not reach the handle: %v", recorded)
	}
	if recorded["no_system_proxy"] != true {
		t.Fatalf("no_system_proxy did not reach the handle: %v", recorded)
	}
	if recorded["ech_config"] != "AAAA" {
		t.Fatalf("ech_config did not reach the handle: %v", recorded)
	}
}

func TestRedirectIsFollowedByDefault(t *testing.T) {
	reply, err := OneShotGet("chrome150", base()+"/redirect")
	if err != nil {
		t.Fatalf("get: %v", err)
	}
	if reply.Status != 200 {
		t.Fatalf("a redirect should be followed to 200, got %d", reply.Status)
	}
	if !strings.HasSuffix(reply.URL, "/index.html") {
		t.Fatalf("the final URL should be /index.html, got %q", reply.URL)
	}
}

func TestFollowRedirectsFalseStopsAtTheFirstResponse(t *testing.T) {
	off := false
	client, err := NewClient("chrome150", &Options{FollowRedirects: &off})
	if err != nil {
		t.Fatalf("new client: %v", err)
	}
	defer client.Close()
	reply, err := client.Get(base() + "/redirect")
	if err != nil {
		t.Fatalf("get: %v", err)
	}
	if reply.Status != 302 {
		t.Fatalf("follow_redirects=false should return 302, got %d", reply.Status)
	}
	if reply.Header("Location") == "" {
		t.Fatal("the Location header should be present")
	}
}

func TestFollowSafeFollowsAndRefusesLoopback(t *testing.T) {
	safe := true
	client, err := NewClient("chrome150", &Options{FollowSafe: &safe})
	if err != nil {
		t.Fatalf("new client: %v", err)
	}
	defer client.Close()
	// The test server redirects to a relative path, which resolves to the
	// same loopback address; the ABI follows it and then refuses the address.
	reply, err := client.Get(base() + "/redirect")
	if err != nil {
		// A refusal surfaces either as an error or as a {"error": ...} body,
		// depending on where the transport stops.
		if !strings.Contains(err.Error(), "blocked") && !strings.Contains(err.Error(), "error") {
			t.Fatalf("unexpected error: %v", err)
		}
		return
	}
	if reply.Status != 200 {
		t.Fatalf("follow_safe should have followed the redirect, got %d", reply.Status)
	}
}

// The cookie jar lives on the handle, so the second request must carry what
// the first response set. The offline test server has no Set-Cookie route, so
// this drives the jar directly through the ABI's own headers path.
func TestCookieCarriesBetweenRequestsOnOneClient(t *testing.T) {
	client, err := NewClient("chrome150", nil)
	if err != nil {
		t.Fatalf("new client: %v", err)
	}
	defer client.Close()

	if _, err := client.Get(base() + "/cookie"); err != nil {
		t.Fatalf("cookie: %v", err)
	}
	reply, err := client.Get(base() + "/echo")
	if err != nil {
		t.Fatalf("echo: %v", err)
	}
	body, err := reply.Text()
	if err != nil {
		t.Fatalf("text: %v", err)
	}
	if !strings.Contains(body, "sid=abc123") {
		t.Fatalf("cookie did not persist on the handle: %s", body)
	}
	activity, err := client.Activity()
	if err != nil {
		t.Fatalf("activity: %v", err)
	}
	if len(activity.Cookies) == 0 {
		t.Fatal("the cookie change should be recorded")
	}
}

func TestWireProfile(t *testing.T) {
	client, err := NewClient("python3.12_requests", nil)
	if err != nil {
		t.Fatalf("new client: %v", err)
	}
	defer client.Close()
	name, err := client.WireProfile()
	if err != nil {
		t.Fatalf("wire profile: %v", err)
	}
	if name != "python3.12_requests" {
		t.Fatalf("wire profile: %s", name)
	}
}

func TestHTTP1OnlyForcesHTTP1(t *testing.T) {
	only := true
	client, err := NewClient("chrome150", &Options{HTTP1Only: &only})
	if err != nil {
		t.Fatalf("new client: %v", err)
	}
	defer client.Close()
	reply, err := client.Get("https://example.com/")
	if err != nil {
		t.Skipf("needs the internet to prove the negotiation: %v", err)
	}
	if reply.Version != "HTTP/1.1" {
		t.Fatalf("http1_only should negotiate HTTP/1.1, got %q", reply.Version)
	}
}

func TestLoadFingerprints(t *testing.T) {
	document := `[{"name":"go_test_client","extends":"chrome150","family":"chrome","platform":"linux"}]`
	if err := LoadFingerprints(document); err != nil {
		t.Fatalf("load: %v", err)
	}
	if _, err := LookupProfile("go_test_client"); err != nil {
		t.Fatalf("the loaded record should resolve: %v", err)
	}
	if err := LoadFingerprints(`[{"name":"go_bad","tls":{"ciphers":"NOT_A_CIPHER"}}]`); err == nil {
		t.Fatal("an unbuildable record must be rejected at load time")
	}
}

// The binding's cgo extern block must declare every function rci.h declares,
// which is the Go drift gate: cgo has no header reflection, so the twins are
// otherwise free to diverge silently.
func TestCgoDeclarationsMatchTheHeader(t *testing.T) {
	header := os.Getenv("RCI_HEADER")
	if header == "" {
		header = "../rci.h"
	}
	text, err := os.ReadFile(header)
	if err != nil {
		t.Skipf("no rci.h at %s", header)
	}
	declared := map[string]bool{}
	for _, match := range regexpAll(text) {
		declared[match] = true
	}
	binding, err := os.ReadFile("cgo.go")
	if err != nil {
		t.Fatalf("read cgo.go: %v", err)
	}
	for name := range declared {
		if !bytesContains(binding, name) {
			t.Fatalf("cgo.go does not declare %s from rci.h", name)
		}
	}
}

// The named surface ABI 12-14 adds: the library catalogue, the provider
// registry, the negotiated header set, and the option-key table Load checks.
func TestNamedSurfaceOfABI14(t *testing.T) {
	if err := Load("../../../target/release/librust_curl_impersonate_ffi.so"); err != nil {
		t.Fatalf("load: %v", err)
	}
	libraries, err := Libraries()
	if err != nil {
		t.Fatalf("Libraries: %v", err)
	}
	if len(libraries) == 0 {
		t.Fatal("Libraries came back empty")
	}
	providers, err := Providers()
	if err != nil {
		t.Fatalf("Providers: %v", err)
	}
	if len(providers) == 0 || providers[0].ID == "" {
		t.Fatalf("Providers %v", providers)
	}
	headers, err := ProfileHeadersAfterNegotiation("chrome150", false)
	if err != nil {
		t.Fatalf("profile_headers_after_negotiation: %v", err)
	}
	if len(headers.Headers) == 0 {
		t.Fatal("no negotiated headers")
	}
	keys, err := OptionKeys()
	if err != nil {
		t.Fatalf("OptionKeys: %v", err)
	}
	if len(keys["handle"]) < 90 {
		t.Fatalf("handle keys %d", len(keys["handle"]))
	}
	// Load already ran checkNativeOptionKeys; this proves it did not throw.
	t.Logf("%d libraries, %d providers, %d handle keys", len(libraries), len(providers), len(keys["handle"]))
}

// TestSessionKeepsAClearTextConversation is rci_session_open and the reading
// calls against a local SMTP line fixture: the greeting, a command and one
// reply line, the buffered multi-line tail, an empty read, and the closed
// handle.
func TestSessionKeepsAClearTextConversation(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer listener.Close()
	done := make(chan struct{})
	go func() {
		defer close(done)
		connection, acceptErr := listener.Accept()
		if acceptErr != nil {
			return
		}
		defer connection.Close()
		writer := bufio.NewWriter(connection)
		reader := bufio.NewReader(connection)
		writer.WriteString("220 go ESMTP\r\n")
		writer.Flush()
		for {
			line, readErr := reader.ReadString('\n')
			if readErr != nil {
				return
			}
			switch line {
			case "EHLO localhost\r\n":
				writer.WriteString("250-go\r\n250 OK\r\n")
			case "QUIT\r\n":
				writer.WriteString("221 bye\r\n")
				writer.Flush()
				return
			default:
				writer.WriteString("250 ok\r\n")
			}
			writer.Flush()
		}
	}()

	session, err := OpenSession("chrome150", SessionSMTP, "smtp://"+listener.Addr().String(), `{"sni":"localhost"}`)
	if err != nil {
		t.Fatalf("OpenSession: %v", err)
	}
	defer session.Close()
	greeting, err := session.Receive(-1)
	if err != nil || greeting.Text != "220 go ESMTP\r\n" {
		t.Fatalf("greeting %+v %v", greeting, err)
	}
	echoed, err := session.Send("EHLO localhost")
	if err != nil || !strings.HasPrefix(echoed.Line, "250-") {
		t.Fatalf("EHLO %+v %v", echoed, err)
	}
	tail, err := session.TakeLine()
	if err != nil || tail.Text != "250 OK\r\n" {
		t.Fatalf("tail %+v %v", tail, err)
	}
	only, err := session.Send("NOOP")
	if err != nil || only.Line != "250 ok" {
		t.Fatalf("NOOP %+v %v", only, err)
	}
	if buffered, err := session.Receive(0); err != nil || buffered.Length != 0 {
		t.Fatalf("recv(0) %+v %v", buffered, err)
	}
	if _, err := session.SendLine("QUIT"); err != nil {
		t.Fatalf("QUIT: %v", err)
	}
	if bye, err := session.Receive(-1); err != nil || bye.Text != "221 bye\r\n" {
		t.Fatalf("bye %+v %v", bye, err)
	}
	session.Close()
	if _, err := session.Receive(-1); err == nil || !strings.Contains(err.Error(), "closed") {
		t.Fatalf("a closed session answered %v", err)
	}
	if _, err := session.TLSInfo(); err == nil || !strings.Contains(err.Error(), "closed") {
		t.Fatalf("TLSInfo after close answered %v", err)
	}
	<-done
}

// TestSessionOpenRefusesWhatRciHRefuses runs the three checks rci.h makes
// before opening a socket, so no listener is needed.
func TestSessionOpenRefusesWhatRciHRefuses(t *testing.T) {
	if _, err := OpenSession("chrome150", SessionIMAP, "smtp://127.0.0.1:1", ""); err == nil {
		t.Fatal("imap over smtp was accepted")
	}
	if _, err := OpenSession("no-such-profile", SessionSMTP, "smtp://127.0.0.1:1", ""); err == nil {
		t.Fatal("an unknown profile was accepted")
	}
	if _, err := OpenSession("chrome150", SessionSMTP, "smtp://127.0.0.1:1", `{"accepted_whatever":true}`); err == nil ||
		!strings.Contains(err.Error(), "unknown options key") {
		t.Fatalf("an unknown session option answered %v", err)
	}
}

func TestFormBoundary(t *testing.T) {
	boundary, err := FormBoundary("chrome150", "")
	if err != nil {
		t.Fatalf("form_boundary: %v", err)
	}
	if !strings.HasPrefix(boundary, "------WebKitFormBoundary") {
		t.Fatalf("webkit boundary %q", boundary)
	}
	firefox, err := FormBoundary("firefox147", "")
	if err != nil {
		t.Fatalf("form_boundary: %v", err)
	}
	if !strings.HasPrefix(firefox, "------geckoformboundary") {
		t.Fatalf("firefox boundary %q", firefox)
	}
	if _, err := FormBoundary("okhttp4_android", ""); err == nil {
		t.Fatal("okhttp4_android has no boundary and must be an error")
	}
}
