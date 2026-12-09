package io.github.crawlerrequests.impersonate;

import com.sun.jna.Pointer;

import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.function.Supplier;

/**
 * The typed facade over {@link RciLibrary}: the entry point every Java caller
 * uses.
 *
 * <pre>
 * try (RustCurlImpersonate.Client client = RustCurlImpersonate.client("chrome150")) {
 *     RustCurlImpersonate.Response reply = client.get("https://tls.peet.ws/api/all");
 *     System.out.println(reply.status() + " " + reply.version());
 * }
 * </pre>
 *
 * Every method is a synchronous native call. One {@code Client} per thread: the
 * handle owns a runtime and is not thread-safe.
 */
public final class RustCurlImpersonate {

    private RustCurlImpersonate() {}

    // -- library-wide queries ---------------------------------------------------

    public static int abiVersion() {
        return RciNative.library().rci_version();
    }

    /**
     * The multipart boundary a profile's browser would use (ABI 9). Use this
     * when building a multipart/form-data body yourself: the boundary is part
     * of the bytes a fingerprint sees, so it must not be invented.
     */
    public static String formBoundary(String profile, String style) {
        Map<String, Object> reply = object(RciNative.library().rci_form_boundary(profile, style));
        if (reply.containsKey("error")) {
            throw new RciException(String.valueOf(reply.get("error")));
        }
        return String.valueOf(reply.get("boundary"));
    }

    /** The 48 curl-impersonate preset names. */
    public static List<String> targets() {
        return strings(RciNative.library().rci_targets());
    }

    /** Every selectable name: the presets plus the fingerprint library's records. */
    public static List<String> profiles() {
        return strings(RciNative.library().rci_profiles());
    }

    /** Metadata for one profile name; unknown names raise {@link RciException}. */
    public static Profile profileInfo(String name) {
        Map<String, Object> info = object(RciNative.library().rci_profile_info(name));
        if (info.containsKey("error")) {
            throw new RciException(String.valueOf(info.get("error")));
        }
        return new Profile(name, info);
    }

    /** Register a library-schema JSON document for this process. */
    public static void loadFingerprints(String json) {
        Map<String, Object> reply = object(RciNative.library().rci_load_fingerprints(json));
        if (reply.containsKey("error")) {
            throw new RciException(String.valueOf(reply.get("error")));
        }
    }

    /** Register one record as a one-record library document. */
    public static void loadFingerprints(Map<String, Object> record) {
        loadFingerprints(RciJsonWriter.wrap(record));
    }

    // -- clients ----------------------------------------------------------------

    /** A client on the profile's default settings (30 s timeout). */
    public static Client client(String profile) {
        return new Client(profile, null);
    }

    /** A client with options JSON (see {@code rci.h}, NULL for defaults). */
    public static Client client(String profile, String optionsJson) {
        return new Client(profile, optionsJson);
    }

    /** A client from typed settings; unknown fields raise {@link RciException}. */
    public static Client client(String profile, Settings settings) {
        return new Client(profile, settings.toJson());
    }

    /** One-shot GET: builds a client, sends the request, frees the client. */
    public static Response get(String profile, String url) {
        Map<String, Object> reply = object(RciNative.library().rci_get(profile, url));
        return new Response(reply);
    }

    /** GET over HTTP/3. {@code addr} is "ip:port" or a resolvable host. */
    public static Response http3Get(String profile, String addr, String host, String path) {
        Map<String, Object> reply = object(
                RciNative.library().rci_http3_get(profile, addr, host, path));
        return new Response(reply);
    }

    // -- helpers ------------------------------------------------------------------

    static List<String> strings(Pointer pointer) {
        Object parsed = RciJson.parse(RciNative.peek(pointer));
        // Read before freeing: the pointer is the library's allocation.
        RciNative.freeIfAny(pointer);
        List<String> names = new ArrayList<>();
        if (parsed instanceof List) {
            for (Object item : (List<?>) parsed) {
                names.add(String.valueOf(item));
            }
        }
        return names;
    }

    static Map<String, Object> object(Pointer pointer) {
        String text = RciNative.peek(pointer);
        RciNative.freeIfAny(pointer);
        if (text == null) {
            throw new IllegalStateException("library returned a null string");
        }
        return RciJson.parseObject(text);
    }

    /** object() plus the ABI's {"error": ...} to RciException conversion. */
    static Map<String, Object> checked(Pointer pointer) {
        Map<String, Object> reply = object(pointer);
        Object error = reply.get("error");
        if (error != null) {
            throw new RciException(String.valueOf(error));
        }
        return reply;
    }

    // -- nested types ---------------------------------------------------------------

    /** One profile's metadata, with accessors for each documented field. */
    public static final class Profile {
        private final String name;
        private final Map<String, Object> info;

        Profile(String name, Map<String, Object> info) {
            this.name = name;
            this.info = info;
        }

        public String name() { return name; }
        public String wire() { return string("wire"); }
        public String family() { return string("family"); }
        public String platform() { return string("platform"); }
        public String fidelity() { return string("fidelity"); }
        public String deviation() { return string("deviation"); }
        public String source() { return string("source"); }
        public boolean http1Only() { return Boolean.TRUE.equals(info.get("http1_only")); }
        public boolean hasHttp3() { return Boolean.TRUE.equals(info.get("has_http3")); }

        /** The raw JSON object, including fields added by a later ABI. */
        public Map<String, Object> raw() { return new LinkedHashMap<>(info); }

        private String string(String key) {
            Object value = info.get(key);
            return value == null ? null : String.valueOf(value);
        }

        @Override
        public String toString() {
            return "Profile(" + name + ", family=" + family() + ")";
        }
    }

    /**
     * Typed form of {@code rci_client_new_with_options}' JSON object.
     * {@link #extra} carries any other handle option from {@code rci.h}
     * verbatim (snake_case), so an option added to a later ABI needs no new
     * binding release.
     */
    public static final class Settings {
        Long timeoutMs;
        String proxy;
        Map<String, String> proxies;
        List<String> proxyAuth;
        Boolean followRedirects;
        Boolean followSafe;
        Integer poolMaxIdlePerHost;
        List<String[]> headers = new ArrayList<>();
        Boolean splitCookies;
        Boolean http1Only;
        Boolean noSystemProxy;
        Boolean defaultHeaders;
        Boolean baseHeaders;
        String echConfig;
        Map<String, Object> extra = new LinkedHashMap<>();

        public Settings timeoutMs(long value) { this.timeoutMs = value; return this; }
        public Settings proxy(String value) { this.proxy = value; return this; }
        public Settings proxies(Map<String, String> value) { this.proxies = value; return this; }
        public Settings proxyAuth(String user, String password) {
            this.proxyAuth = java.util.List.of(user, password);
            return this;
        }
        public Settings followRedirects(boolean value) { this.followRedirects = value; return this; }
        public Settings followSafe(boolean value) { this.followSafe = value; return this; }
        public Settings poolMaxIdlePerHost(int value) { this.poolMaxIdlePerHost = value; return this; }
        public Settings header(String name, String value) {
            this.headers.add(new String[] {name, value});
            return this;
        }
        public Settings splitCookies(boolean value) { this.splitCookies = value; return this; }
        public Settings http1Only(boolean value) { this.http1Only = value; return this; }
        public Settings noSystemProxy(boolean value) { this.noSystemProxy = value; return this; }
        public Settings defaultHeaders(boolean value) { this.defaultHeaders = value; return this; }
        public Settings baseHeaders(boolean value) { this.baseHeaders = value; return this; }
        public Settings echConfig(String value) { this.echConfig = value; return this; }
        /** One more handle option, written as JSON by {@link RciJsonWriter}. */
        public Settings extra(String key, Object value) { this.extra.put(key, value); return this; }

        String toJson() {
            Map<String, String> fields = new LinkedHashMap<>();
            if (timeoutMs != null) fields.put("timeout_ms", timeoutMs.toString());
            if (proxy != null) fields.put("proxy", RciJsonWriter.quote(proxy));
            if (proxies != null && !proxies.isEmpty()) fields.put("proxies", RciJsonWriter.value(proxies));
            if (proxyAuth != null) fields.put("proxy_auth", RciJsonWriter.value(proxyAuth));
            if (followRedirects != null) fields.put("follow_redirects", followRedirects.toString());
            if (followSafe != null) fields.put("follow_safe", followSafe.toString());
            if (poolMaxIdlePerHost != null) fields.put("pool_max_idle_per_host", poolMaxIdlePerHost.toString());
            if (!headers.isEmpty()) {
                List<String> pairs = new ArrayList<>();
                for (String[] pair : headers) {
                    pairs.add("[" + RciJsonWriter.quote(pair[0]) + "," + RciJsonWriter.quote(pair[1]) + "]");
                }
                fields.put("headers", "[" + String.join(",", pairs) + "]");
            }
            if (splitCookies != null) fields.put("split_cookies", splitCookies.toString());
            if (http1Only != null) fields.put("http1_only", http1Only.toString());
            if (noSystemProxy != null) fields.put("no_system_proxy", noSystemProxy.toString());
            if (defaultHeaders != null) fields.put("default_headers", defaultHeaders.toString());
            if (baseHeaders != null) fields.put("base_headers", baseHeaders.toString());
            if (echConfig != null) fields.put("ech_config", RciJsonWriter.quote(echConfig));
            for (Map.Entry<String, Object> entry : extra.entrySet()) {
                String previous = fields.put(entry.getKey(), RciJsonWriter.value(entry.getValue()));
                if (previous != null) {
                    throw new IllegalArgumentException("extra key '" + entry.getKey() + "' is already set by a typed field");
                }
            }
            List<String> members = new ArrayList<>();
            for (Map.Entry<String, String> entry : fields.entrySet()) {
                members.add(RciJsonWriter.quote(entry.getKey()) + ":" + entry.getValue());
            }
            return "{" + String.join(",", members) + "}";
        }
    }

    /** One profile's handle. Close it, or use it in try-with-resources. */
    public static final class Client implements AutoCloseable {
        private final RciLibrary library;
        private final String profile;
        private Pointer handle;

        Client(String profile, String optionsJson) {
            this.library = RciNative.library();
            this.profile = profile;
            this.handle = library.rci_client_new_with_options(profile, optionsJson);
            if (this.handle == null) {
                throw new RciException(RciNative.lastError());
            }
        }

        /** Send one request with a string body (NUL-terminated, UTF-8). */
        public Response send(String method, String url, String body) {
            return send(method, url, body, (String) null);
        }

        /** Send one request with per-request headers JSON ({@code [["n","v"],...]}). */
        public Response send(String method, String url, String body, String headersJson) {
            ensureOpen();
            Map<String, Object> reply = RustCurlImpersonate.object(
                    library.rci_request_with(handle, method, url, headersJson, body));
            return new Response(reply);
        }

        /**
         * One request whose body {@code producer} yields while it is sent
         * (rci_request_upload). The producer returns the next chunk, or null
         * to end the body; an exception it throws stops the upload and is
         * re-thrown here, because the ABI only reports a negative return.
         * {@code optionsJson} is the requestWithOptions object and must not
         * name a second body source.
         */
        public Response requestUpload(String method, String url, Supplier<byte[]> producer, String optionsJson) {
            ensureOpen();
            RuntimeException[] stopped = new RuntimeException[1];
            RciLibrary.Read read = (userdata, buffer, capacity) -> {
                // A JNA callback receives the byte buffer as a Pointer; write
                // through it directly and only for the bytes produced. JNA
                // swallows a throwable raised inside a callback, so the failure
                // is stored and re-thrown after the C call returns.
                try {
                    for (;;) {
                        byte[] chunk = producer.get();
                        if (chunk == null) {
                            return 0;
                        }
                        if (chunk.length == 0) {
                            continue;
                        }
                        if (chunk.length > capacity) {
                            throw new RciException("an upload chunk is " + chunk.length
                                    + " bytes, over the " + capacity + "-byte callback buffer");
                        }
                        buffer.write(0, chunk, 0, chunk.length);
                        return chunk.length;
                    }
                } catch (RuntimeException failure) {
                    stopped[0] = failure;
                    return -1;
                }
            };
            Map<String, Object> reply = RustCurlImpersonate.object(
                    library.rci_request_upload(handle, method, url, optionsJson, read, null));
            if (stopped[0] != null) {
                throw stopped[0];
            }
            return new Response(reply);
        }

        /** Start a request on the library's own thread (rci_request_start). */
        public Job start(String method, String url, String optionsJson) {
            ensureOpen();
            Pointer job = library.rci_request_start(handle, method, url, optionsJson);
            if (job == null) {
                throw new RciException("rci_request_start returned NULL");
            }
            return new Job(library, job);
        }

        /** Send one request with the per-request options object. */
        public Response requestWithOptions(String method, String url, String optionsJson) {
            ensureOpen();
            Map<String, Object> reply = RustCurlImpersonate.object(
                    library.rci_request_with_options(handle, method, url, optionsJson));
            return new Response(reply);
        }

        /** The options the handle was built from (rci_client_options). */
        @SuppressWarnings("unchecked")
        public Map<String, Object> options() {
            ensureOpen();
            Map<String, Object> reply = checked(library.rci_client_options(handle));
            Object options = reply.get("options");
            return options instanceof Map ? (Map<String, Object>) options : Map.of();
        }

        /** Add or replace one cookie in the jar (rci_client_set_cookie). */
        public void setCookie(String name, String value, Map<String, Object> attributes) {
            ensureOpen();
            Map<String, Object> payload = new LinkedHashMap<>();
            payload.put("name", name);
            payload.put("value", value);
            payload.put("domain", attributes.getOrDefault("domain", ""));
            payload.put("path", attributes.getOrDefault("path", "/"));
            if (attributes.containsKey("secure")) {
                payload.put("secure", attributes.get("secure"));
            }
            if (attributes.containsKey("http_only")) {
                payload.put("http_only", attributes.get("http_only"));
            }
            if (attributes.containsKey("expires")) {
                payload.put("expires", attributes.get("expires"));
            }
            checked(library.rci_client_set_cookie(handle, RciJsonWriter.value(payload)));
        }

        /** Remove cookies by name (all scopes), an exact key, or all when name is null. */
        public int deleteCookies(String name, String domain, String path) {
            ensureOpen();
            Map<String, Object> selector = new LinkedHashMap<>();
            if (name == null) {
                selector.put("all", true);
            } else {
                selector.put("name", name);
                if (domain != null) {
                    selector.put("domain", domain);
                }
                if (path != null) {
                    selector.put("path", path);
                }
            }
            Map<String, Object> reply = checked(
                    library.rci_client_delete_cookies(handle, RciJsonWriter.value(selector)));
            Object removed = reply.get("removed");
            return removed instanceof Number ? ((Number) removed).intValue() : 0;
        }

        /** The handle's cookie jar with attributes (rci_client_cookies). */
        @SuppressWarnings("unchecked")
        public List<Map<String, Object>> cookies() {
            ensureOpen();
            Map<String, Object> reply = checked(library.rci_client_cookies(handle));
            Object rows = reply.get("cookies");
            return rows instanceof List ? (List<Map<String, Object>>) rows : List.of();
        }

        /** Stop the handle from reusing its connections (rci_client_terminate). */
        public void terminate() {
            ensureOpen();
            checked(library.rci_client_terminate(handle));
        }

        public void resetTerminate() {
            ensureOpen();
            checked(library.rci_client_reset_terminate(handle));
        }

        /** Send one request with a byte body, no per-request headers. */
        public Response sendBytes(String method, String url, byte[] body) {
            ensureOpen();
            Map<String, Object> reply = RustCurlImpersonate.object(
                    library.rci_request(handle, method, url, body,
                            body == null ? 0 : body.length));
            return new Response(reply);
        }

        public Response get(String url) {
            return send("GET", url, null, null);
        }

        public Response post(String url, String body) {
            return send("POST", url, body, null);
        }

        /** Headers of the most recent response as name/value pairs. */
        public List<String[]> lastHeaders() {
            ensureOpen();
            Pointer pointer = library.rci_client_last_headers(handle);
            String text = RciNative.peek(pointer);
            RciNative.freeIfAny(pointer);
            Object parsed = RciJson.parse(text);
            List<String[]> pairs = new ArrayList<>();
            if (parsed instanceof List) {
                for (Object item : (List<?>) parsed) {
                    List<?> pair = (List<?>) item;
                    pairs.add(new String[] {
                            String.valueOf(pair.get(0)), String.valueOf(pair.get(1))
                    });
                }
            }
            return pairs;
        }

        /** The preset whose bytes this handle sends. */
        public String wireProfile() {
            ensureOpen();
            Pointer pointer = library.rci_client_profile(handle);
            String text = RciNative.peek(pointer);
            RciNative.freeIfAny(pointer);
            return text;
        }

        /**
         * Cookie changes and redirect history recorded by this handle:
         * {@code {"cookies":[...], "redirects":[...]}}.
         */
        public Map<String, Object> activity() {
            ensureOpen();
            return RustCurlImpersonate.object(library.rci_client_activity(handle));
        }

        @Override
        public void close() {
            if (handle != null) {
                library.rci_client_free(handle);
                handle = null;
            }
        }

        private void ensureOpen() {
            if (handle == null) {
                throw new IllegalStateException("client is closed");
            }
        }
    }

    /**
     * A request running off the calling thread. {@code poll()} returns null
     * while it runs and the response once finished; {@code close()} frees the
     * job, and freeing a running one detaches it so the request finishes in
     * the background with its response dropped.
     */
    public static final class Job implements AutoCloseable {
        private final RciLibrary library;
        private Pointer handle;
        private Response reply;

        Job(RciLibrary library, Pointer handle) {
            this.library = library;
            this.handle = handle;
        }

        /** null while the job runs, the response once finished. */
        public Response poll() {
            if (reply != null) {
                return reply;
            }
            if (handle == null) {
                throw new IllegalStateException("the job is closed");
            }
            Pointer pointer = library.rci_request_poll(handle);
            if (pointer == null) {
                return null;
            }
            reply = new Response(RustCurlImpersonate.object(pointer));
            return reply;
        }

        /** Blocks until the response is ready (30 s cap), on the library's condition variable. */
        public Response waitFor() {
            return waitFor(30_000);
        }

        /** Blocks until the response is ready or `timeoutMs` elapses. */
        public Response waitFor(long timeoutMs) {
            if (reply != null) {
                return reply;
            }
            if (handle == null) {
                throw new IllegalStateException("the job is closed");
            }
            Pointer pointer = library.rci_request_wait(handle, timeoutMs < 1 ? 1 : timeoutMs);
            if (pointer == null) {
                throw new RciException("the job did not finish within " + (timeoutMs / 1000.0) + " s");
            }
            reply = new Response(RustCurlImpersonate.object(pointer));
            return reply;
        }

        @Override
        public void close() {
            if (handle != null) {
                library.rci_request_job_free(handle);
                handle = null;
            }
        }
    }

    /** A response JSON object. {@code content()} decodes the hex form of a binary body. */
    public static final class Response {
        private final Map<String, Object> reply;

        Response(Map<String, Object> reply) {
            if (reply.containsKey("error")) {
                throw new RciException(String.valueOf(reply.get("error")));
            }
            this.reply = reply;
        }

        public int status() { return ((Number) reply.get("status")).intValue(); }
        public boolean ok() {
            Object reported = reply.get("ok");
            if (reported instanceof Boolean) return (Boolean) reported;
            int s = status();
            return s >= 200 && s < 400;
        }
        public String version() { return (String) reply.get("version"); }
        public String url() { return (String) reply.get("url"); }
        public boolean bodyIsText() { return Boolean.TRUE.equals(reply.get("body_is_text")); }
        /** The final text (ABI 9): body when UTF-8, else the charset decode. */
        public String decodedText() {
            Object decoded = reply.get("decoded_text");
            return decoded instanceof String ? (String) decoded : null;
        }
        public String bodyText() {
            String decoded = decodedText();
            if (decoded != null) {
                return decoded;
            }
            return (String) reply.get("body");
        }

        /** The body as bytes; a binary body arrives as lowercase hex and is decoded. */
        public byte[] content() {
            Object encoded = reply.get("body_base64");
            if (encoded instanceof String && !((String) encoded).isEmpty()) {
                return java.util.Base64.getDecoder().decode((String) encoded);
            }
            String body = (String) reply.get("body");
            if (bodyIsText()) {
                return body == null ? new byte[0] : body.getBytes(StandardCharsets.UTF_8);
            }
            return hexToBytes(body);
        }

        public List<String[]> headers() {
            List<String[]> pairs = new ArrayList<>();
            Object raw = reply.get("headers");
            if (raw instanceof List) {
                for (Object item : (List<?>) raw) {
                    List<?> pair = (List<?>) item;
                    pairs.add(new String[] {
                            String.valueOf(pair.get(0)), String.valueOf(pair.get(1))
                    });
                }
            }
            return pairs;
        }

        /** First value of a header (case-insensitive), or null. */
        public String header(String name) {
            for (String[] pair : headers()) {
                if (pair[0].equalsIgnoreCase(name)) {
                    return pair[1];
                }
            }
            return null;
        }

        public Map<String, Object> raw() { return new LinkedHashMap<>(reply); }

        private static byte[] hexToBytes(String hex) {
            if (hex == null) {
                return new byte[0];
            }
            int length = hex.length() / 2;
            byte[] bytes = new byte[length];
            for (int i = 0; i < length; i++) {
                bytes[i] = (byte) Integer.parseInt(hex.substring(i * 2, i * 2 + 2), 16);
            }
            return bytes;
        }
    }
}
