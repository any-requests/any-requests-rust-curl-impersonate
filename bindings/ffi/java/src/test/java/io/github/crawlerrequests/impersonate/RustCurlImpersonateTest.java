package io.github.crawlerrequests.impersonate;

import org.junit.jupiter.api.Assumptions;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.function.Executable;

import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Exercises the JNA wrapper against a locally built library and the HTTP test
 * server from {@code bindings/ffi/python/testserver.py}.
 *
 * <pre>
 * cargo build -p rust-curl-impersonate-ffi --release
 * python3 bindings/ffi/python/testserver.py 8765 &amp;
 * RCI_LIB=target/release/librust_curl_impersonate_ffi.so mvn test
 * </pre>
 */
class RustCurlImpersonateTest {

    private static String setting(String property, String environment, String fallback) {
        String value = System.getProperty(property);
        if (value == null || value.isBlank()) {
            value = System.getenv(environment);
        }
        return value == null || value.isBlank() ? fallback : value;
    }

    private static final String BASE = setting("rci.base", "RCI_BASE",
            "http://127.0.0.1:8765");

    @Test
    void abiVersionIsAtLeastTheMinimum() {
        // The binding needs ABI 2; every later ABI is additive, so a newer
        // library is compatible and the test must not pin the current number.
        assertTrue(RustCurlImpersonate.abiVersion() >= RciLibrary.ABI_VERSION);
    }

    @Test
    void formBoundary() {
        assertTrue(RustCurlImpersonate.formBoundary("chrome150", null).startsWith("------WebKitFormBoundary"));
        assertTrue(RustCurlImpersonate.formBoundary("firefox147", null).startsWith("------geckoformboundary"));
        assertTrue(RustCurlImpersonate.formBoundary("chrome150", "firefox").startsWith("------geckoformboundary"));
        RciException error = assertThrows(RciException.class,
                () -> RustCurlImpersonate.formBoundary("okhttp4_android", null));
        assertTrue(error.getMessage().contains("no form_boundary"));
    }

    @Test
    void targetsAndProfiles() {
        List<String> targets = RustCurlImpersonate.targets();
        List<String> profiles = RustCurlImpersonate.profiles();
        assertEquals(48, targets.size());
        assertTrue(profiles.containsAll(targets));
        assertTrue(profiles.size() > targets.size());
    }

    @Test
    void profileInfo() {
        RustCurlImpersonate.Profile chrome = RustCurlImpersonate.profileInfo("chrome150");
        assertEquals("chrome", chrome.family());
        assertTrue(chrome.hasHttp3());
        assertEquals("chrome150", chrome.wire());

        RustCurlImpersonate.Profile go = RustCurlImpersonate.profileInfo("go1.26");
        assertEquals("go", go.family());
        assertEquals("close", go.fidelity());
        assertFalse(go.hasHttp3());
        assertTrue(go.deviation().contains("BoringSSL"));
    }

    @Test
    void unknownProfileIsAnException() {
        assertThrows(RciException.class,
                () -> RustCurlImpersonate.profileInfo("definitely-not-a-profile"));
    }

    @Test
    void oneShotGet() {
        RustCurlImpersonate.Response reply =
                RustCurlImpersonate.get("chrome150", BASE + "/index.html");
        assertEquals(200, reply.status());
        assertTrue(reply.ok());
        assertEquals("hello from rust-curl-impersonate", reply.bodyText());
        assertTrue(reply.header("Content-Type").startsWith("text/plain"));
    }

    @Test
    void binaryBodyIsDecodedFromHex() {
        RustCurlImpersonate.Response reply =
                RustCurlImpersonate.get("chrome150", BASE + "/rci-smoke.bin");
        assertFalse(reply.bodyIsText());
        assertNotNull(reply.content());
        assertEquals(12, reply.content().length);
    }

    @Test
    void clientSendsPostWithHeaders() {
        try (RustCurlImpersonate.Client client =
                     RustCurlImpersonate.client("chrome150", new RustCurlImpersonate.Settings()
                             .header("accept-language", "zh-CN"))) {
            RustCurlImpersonate.Response reply = client.send(
                    "POST", BASE + "/echo", "{\"a\":1}", "[[\"x-test\",\"yes\"]]");
            assertEquals(200, reply.status());
            Map<String, Object> echo = RciJson.parseObject(reply.bodyText());
            assertEquals("POST", echo.get("method"));
            assertTrue(((Map<?, ?>) echo.get("headers")).get("x-test") != null);
        }
    }

    @Test
    void headersOptionBlocksDefaultHeader() {
        try (RustCurlImpersonate.Client client =
                     RustCurlImpersonate.client("chrome150", new RustCurlImpersonate.Settings()
                             .header("user-agent", ""))) {
            RustCurlImpersonate.Response reply = client.send("POST", BASE + "/echo", "x", null);
            Map<?, ?> headers = (Map<?, ?>) RciJson.parseObject(reply.bodyText()).get("headers");
            assertFalse(headers.containsKey("user-agent"));
            assertTrue(headers.containsKey("accept-language"));
        }
    }

    @Test
    void unknownOptionIsRejected() {
        assertThrows(RciException.class,
                () -> RustCurlImpersonate.client("chrome150", "{\"nonesuch\":true}"));
        assertThrows(RciException.class,
                () -> RustCurlImpersonate.client("chrome150",
                        new RustCurlImpersonate.Settings().extra("timeoutms", 1000)));
    }

    @Test
    void newOptionsReachTheHandle() {
        try (RustCurlImpersonate.Client client =
                     RustCurlImpersonate.client("chrome150", new RustCurlImpersonate.Settings()
                             .proxies(Map.of("all", "http://127.0.0.1:1"))
                             .proxyAuth("user", "pass")
                             .noSystemProxy(true)
                             .echConfig("AAAA"))) {
            Map<String, Object> recorded = client.options();
            assertEquals(Map.of("all", "http://127.0.0.1:1"), recorded.get("proxies"));
            assertEquals(List.of("user", "pass"), recorded.get("proxy_auth"));
            assertEquals(true, recorded.get("no_system_proxy"));
            assertEquals("AAAA", recorded.get("ech_config"));
        }
    }

    @Test
    void requestErrorIsAnException() {
        Executable call = () -> RustCurlImpersonate.client("chrome150", new RustCurlImpersonate.Settings()
                .timeoutMs(2000)).get("http://127.0.0.1:1/");
        assertThrows(RciException.class, call);
    }

    @Test
    void redirectFollowedByDefault() {
        RustCurlImpersonate.Response reply =
                RustCurlImpersonate.get("chrome150", BASE + "/redirect");
        assertEquals(200, reply.status());
        assertTrue(reply.url().endsWith("/index.html"));
    }

    @Test
    void followRedirectsFalseStopsAtTheFirstResponse() {
        try (RustCurlImpersonate.Client client =
                     RustCurlImpersonate.client("chrome150", new RustCurlImpersonate.Settings()
                             .followRedirects(false))) {
            RustCurlImpersonate.Response reply = client.get(BASE + "/redirect");
            assertEquals(302, reply.status());
            assertTrue(reply.url().endsWith("/redirect"));
        }
    }

    @Test
    void followSafeRefusesLoopback() {
        try (RustCurlImpersonate.Client client =
                     RustCurlImpersonate.client("chrome150", new RustCurlImpersonate.Settings()
                             .followSafe(true))) {
            assertThrows(RciException.class, () -> client.get(BASE + "/redirect"));
            assertFalse(((List<?>) client.activity().get("redirects")).isEmpty());
        }
    }

    @Test
    void lastHeadersAndWireProfile() {
        try (RustCurlImpersonate.Client client = RustCurlImpersonate.client("chrome150")) {
            assertEquals("chrome150", client.wireProfile());
            assertTrue(client.lastHeaders().isEmpty());
            client.get(BASE + "/index.html");
            assertFalse(client.lastHeaders().isEmpty());
        }
    }

    @Test
    void loadFingerprintsAddsAName() {
        RustCurlImpersonate.loadFingerprints(
                "[{\"name\":\"java_test_record\",\"family\":\"test\",\"platform\":\"linux\","
                        + "\"extends\":\"chrome150\",\"source\":\"junit\"}]");
        RustCurlImpersonate.Profile record = RustCurlImpersonate.profileInfo("java_test_record");
        assertEquals("chrome150", record.wire());
        assertEquals("test", record.family());
    }

    @Test
    void aStreamedUploadSendsTheBodyTheProducerYields() throws Exception {
        try (RustCurlImpersonate.Client client =
                     RustCurlImpersonate.client("chrome150")) {
            java.util.List<byte[]> pieces = new java.util.ArrayList<>(java.util.List.of(
                    "hello ".getBytes(java.nio.charset.StandardCharsets.UTF_8),
                    new byte[0],
                    "streamed ".getBytes(java.nio.charset.StandardCharsets.UTF_8),
                    "body".getBytes(java.nio.charset.StandardCharsets.UTF_8)));
            java.util.Iterator<byte[]> iterator = pieces.iterator();
            RustCurlImpersonate.Response reply = client.requestUpload(
                    "POST", BASE + "/echo", () -> iterator.hasNext() ? iterator.next() : null, null);
            Object echoed = reply.raw().get("body");
            @SuppressWarnings("unchecked")
            java.util.Map<String, Object> parsed = (java.util.Map<String, Object>) RciJson.parse(String.valueOf(echoed));
            assertEquals("hello streamed body", parsed.get("body"));
            @SuppressWarnings("unchecked")
            java.util.Map<String, Object> headers = (java.util.Map<String, Object>) parsed.get("headers");
            assertEquals("chunked", headers.get("transfer-encoding"));
        }
    }

    @Test
    void aFailingProducerRethrowsItsOwnException() throws Exception {
        try (RustCurlImpersonate.Client client =
                     RustCurlImpersonate.client("chrome150")) {
            RciException failure = assertThrows(RciException.class, () -> client.requestUpload(
                    "POST", BASE + "/echo", () -> {
                        throw new RciException("the producer broke");
                    }, null));
            assertTrue(failure.getMessage().contains("the producer broke"), failure.getMessage());
        }
    }

    @Test
    void aBackgroundJobReturnsTheResponse() throws Exception {
        try (RustCurlImpersonate.Client client =
                     RustCurlImpersonate.client("chrome150")) {
            try (RustCurlImpersonate.Job job = client.start("GET", BASE + "/index.html", null)) {
                RustCurlImpersonate.Response reply = job.waitFor();
                assertEquals(200, reply.status());
            }
        }
    }

    @Test
    void aManuallySetCookieIsSentAndCanBeDeleted() throws Exception {
        try (RustCurlImpersonate.Client client = RustCurlImpersonate.client("chrome150")) {
            client.setCookie("sid", "manual", Map.of());
            assertTrue(client.cookies().stream().anyMatch(row ->
                    "sid".equals(row.get("name")) && "manual".equals(row.get("value"))), client.cookies().toString());
            RustCurlImpersonate.Response echo = client.get(BASE + "/echo");
            String echoed = String.valueOf(echo.raw().get("body"));
            assertTrue(echoed.contains("sid=manual"), echoed);
            assertEquals(1, client.deleteCookies("sid", null, null));
            client.setCookie("a", "1", Map.of());
            client.setCookie("b", "2", Map.of());
            assertEquals(2, client.deleteCookies(null, null, null));
        }
    }

    @Test
    void http3UnavailableIsAnError() {
        assertThrows(RciException.class,
                () -> RustCurlImpersonate.http3Get("go1.26", "quic.nginx.org:443",
                        "quic.nginx.org", "/"));
    }

    @Test
    void http3AgainstAPublicPeer() {
        Assumptions.assumeTrue(System.getProperty("rci.h3") != null,
                "needs outbound UDP; pass -Drci.h3=1");
        // quic.nginx.org rate-limits and closes streams intermittently.
        for (int attempt = 0; attempt < 6; attempt++) {
            try {
                RustCurlImpersonate.Response reply = RustCurlImpersonate.http3Get(
                        "chrome152", "quic.nginx.org:443", "quic.nginx.org", "/");
                assertEquals(200, reply.status());
                assertEquals("h3", reply.header("x-quic"));
                return;
            } catch (RciException error) {
                // try again
            }
        }
        Assumptions.abort("no successful HTTP/3 exchange from this network");
    }
}
