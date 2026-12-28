<?php
/**
 * rust-curl-impersonate C ABI (ABI v14) binding for PHP 7.4+ FFI.
 *
 *     require 'rci.php';
 *     $rci = new Rci('/path/to/librust_curl_impersonate_ffi.so');
 *     $client = $rci->client('chrome150');
 *     $reply = $client->get('https://tls.peet.ws/api/all');
 *     echo $reply->status, ' ', $reply->version, "\n";
 *     $client->close();
 *
 * PHP's FFI::cdef cannot parse the comments and #include lines in rci.h, so the
 * declarations below are an inline copy of the 73 prototypes. They are asserted
 * against rci.h's function names by the binding's test suite, which is the
 * point: PHP is the one language where the declarations are hand-held.
 */

const RCI_ABI_VERSION = 14;

/**
 * The option keys this binding names in its own signatures and convenience
 * arguments. The constructor reads rci_option_keys and refuses a key name the
 * library no longer accepts, so a rename in the ABI is caught at load rather
 * than as a silently ignored setting at request time.
 */
const RCI_NAMED_OPTION_KEYS = [
    'timeout_ms', 'read_timeout_ms', 'local_address', 'follow_redirects',
    'follow_safe', 'split_cookies', 'http1_only', 'no_system_proxy',
    'default_headers', 'base_headers', 'ech_config', 'pool_max_idle_per_host',
    'http2_pseudo_order', 'retry_delay_ms', 'proxies', 'proxy',
];

/** The protocols rci_session_open speaks. */
const RCI_SESSION_KINDS = ['smtp', 'imap', 'pop3', 'ldap', 'mqtt', 'rtsp'];

class RciError extends RuntimeException {}

/** One request's result, in the ABI's JSON shape. */
class RciResponse
{
    public $status;
    public $version;
    public $url;
    /** @var array<int, array{0:string,1:string}> */
    public $headers;
    public $body;
    public $bodyIsText;
    /** @var string the final text (ABI 9), always for display. */
    public $decodedText;
    /** @var string the raw body bytes, standard base64 (ABI 9). */
    public $bodyBase64;
    /** @var string the charset used to decode the body. */
    public $encoding;

    public function __construct(array $reply)
    {
        $this->status = $reply['status'] ?? 0;
        $this->version = $reply['version'] ?? 'unknown';
        $this->url = $reply['url'] ?? '';
        $this->headers = $reply['headers'] ?? [];
        $this->body = $reply['body'] ?? '';
        $this->bodyIsText = $reply['body_is_text'] ?? true;
        $this->decodedText = (string) ($reply['decoded_text'] ?? '');
        $this->bodyBase64 = (string) ($reply['body_base64'] ?? '');
        $this->encoding = (string) ($reply['encoding'] ?? 'utf-8');
    }

    /** First value for a header name, case-insensitively. */
    public function header(string $name): ?string
    {
        foreach ($this->headers as $pair) {
            if (strcasecmp($pair[0], $name) === 0) {
                return $pair[1];
            }
        }
        return null;
    }

    /**
     * The body as bytes. The ABI sends anything that is not valid UTF-8 as
     * lowercase hex, so this decodes it; text passes through.
     */
    public function content(): string
    {
        if ($this->bodyBase64 !== '') {
            $decoded = @base64_decode($this->bodyBase64, true);
            if ($decoded !== false) {
                return $decoded;
            }
        }
        if ($this->bodyIsText) {
            return $this->body;
        }
        $decoded = @hex2bin($this->body);
        if ($decoded === false) {
            throw new RciError('binary body is not valid hex');
        }
        return $decoded;
    }

    public function text(): string
    {
        if ($this->decodedText !== '') {
            return $this->decodedText;
        }
        if (!$this->bodyIsText) {
            throw new RciError('body is binary; call content()');
        }
        return $this->body;
    }
}

class RciClient
{
    /** @var Rci */
    private $rci;
    private $handle;
    public $profile;
    private $closed = false;

    public function __construct(Rci $rci, $handle, string $profile)
    {
        $this->rci = $rci;
        $this->handle = $handle;
        $this->profile = $profile;
    }

    private function check(): void
    {
        if ($this->closed || $this->handle === null) {
            throw new RciError('rci: client is closed');
        }
    }

    /** Send a request with a byte body. */
    public function request(string $method, string $url, ?string $body = null): RciResponse
    {
        $this->check();
        $pointer = $this->rci->ffi->rci_request(
            $this->handle,
            $method,
            $url,
            $body,                              // null means "no body"
            $body === null ? 0 : strlen($body)
        );
        return $this->rci->response($pointer, 'request');
    }

    /**
     * The ABI's per-request-header path. Its body is NUL-terminated, so it
     * cannot carry binary data; `request` is the one for that.
     */
    public function requestWithHeaders(string $method, string $url, array $headers = [], ?string $body = null): RciResponse
    {
        $this->check();
        $pointer = $this->rci->ffi->rci_request_with(
            $this->handle,
            $method,
            $url,
            $headers === [] ? null : json_encode($headers),
            $body
        );
        return $this->rci->response($pointer, 'request_with');
    }

    public function get(string $url): RciResponse
    {
        return $this->request('GET', $url);
    }

    public function post(string $url, string $body): RciResponse
    {
        return $this->requestWithHeaders('POST', $url, [], $body);
    }

    public function lastHeaders(): array
    {
        $this->check();
        return $this->rci->json($this->rci->ffi->rci_client_last_headers($this->handle), 'last_headers');
    }

    /** The cookie jar: name/value/domain/path/secure/http_only/expires. */
    public function cookies(): array
    {
        $this->check();
        return $this->rci->json($this->rci->ffi->rci_client_cookies($this->handle), 'cookies')['cookies'] ?? [];
    }

    /** Add or replace one cookie in the jar (rci_client_set_cookie). */
    public function setCookie(string $name, string $value, array $attributes = []): void
    {
        $this->check();
        $payload = array_merge(
            ['name' => $name, 'value' => $value, 'domain' => '', 'path' => '/'],
            $attributes
        );
        $this->rci->json(
            $this->rci->ffi->rci_client_set_cookie($this->handle, json_encode($payload)),
            'set_cookie'
        );
    }

    /** Remove cookies: by name (all scopes), an exact key, or all when $name is null. */
    public function deleteCookies(?string $name = null, array $scope = []): int
    {
        $this->check();
        $selector = $name === null ? ['all' => true] : array_merge(['name' => $name], $scope);
        $reply = $this->rci->json(
            $this->rci->ffi->rci_client_delete_cookies($this->handle, json_encode($selector)),
            'delete_cookies'
        );
        return (int) ($reply['removed'] ?? 0);
    }

    /** One request with per-request options (query, JSON/form body, auth, timeout, redirect, HTTP/3). */
    public function requestWithOptions(string $method, string $url, array $options = []): RciResponse
    {
        $this->check();
        $encoded = $options === [] ? '{}' : json_encode($options);
        return new RciResponse(
            $this->rci->json(
                $this->rci->ffi->rci_request_with_options($this->handle, $method, $url, $encoded),
                'response'
            )
        );
    }

    /**
     * One request whose body `$producer` yields while it is sent
     * (rci_request_upload). The producer is called with the capacity of the
     * buffer it may fill and returns the next chunk as a string, '' to pull
     * again, or null to end the body; an exception it throws stops the upload
     * and is re-thrown here. `$options` is the requestWithOptions object and
     * must not name a second body source.
     */
    public function requestUpload(string $method, string $url, callable $producer, array $options = []): RciResponse
    {
        $this->check();
        $encoded = $options === [] ? null : json_encode($options);
        $stopped = null;
        $read = function ($userdata, $buffer, $capacity) use ($producer, &$stopped) {
            try {
                for (;;) {
                    $chunk = $producer((int) $capacity);
                    if ($chunk === null) {
                        return 0;
                    }
                    if (!is_string($chunk)) {
                        throw new RuntimeException('the upload producer must return a string or null');
                    }
                    if ($chunk === '') {
                        continue;
                    }
                    if (strlen($chunk) > $capacity) {
                        throw new RuntimeException(
                            'an upload chunk is ' . strlen($chunk) . ' bytes, over the ' . $capacity . '-byte callback buffer'
                        );
                    }
                    FFI::memcpy($buffer, $chunk, strlen($chunk));
                    return strlen($chunk);
                }
            } catch (Throwable $error) {
                $stopped = $error;
                return -1;
            }
        };
        $pointer = $this->rci->ffi->rci_request_upload($this->handle, $method, $url, $encoded, $read, null);
        $text = $pointer === null ? '' : FFI::string($pointer);
        if ($pointer !== null) {
            $this->rci->ffi->rci_string_free($pointer);
        }
        if ($stopped !== null) {
            throw $stopped;
        }
        return new RciResponse($this->rci->jsonText($text, 'request_upload'));
    }

    /** Start a request on the library's own thread (rci_request_start). */
    public function start(string $method, string $url, array $options = []): RciJob
    {
        $this->check();
        $encoded = $options === [] ? null : json_encode($options);
        $job = $this->rci->ffi->rci_request_start($this->handle, $method, $url, $encoded);
        if ($job === null) {
            throw new RciError('rci_request_start returned NULL');
        }
        return new RciJob($this->rci, $job);
    }

    /** The options the handle was built from (rci_client_options). */
    public function options(): array
    {
        $this->check();
        return $this->rci->json($this->rci->ffi->rci_client_options($this->handle), 'client_options')['options'] ?? [];
    }

    public function activity(): array
    {
        $this->check();
        return $this->rci->json($this->rci->ffi->rci_client_activity($this->handle), 'activity');
    }

    public function wireProfile(): string
    {
        $this->check();
        return $this->rci->text($this->rci->ffi->rci_client_profile($this->handle));
    }

    /**
     * The names this handle handed to the system resolver (rci_client_direct_queries,
     * ABI 12). Empty when origin DNS was delegated or answered by a custom resolver.
     */
    public function directQueries(): array
    {
        $this->check();
        return $this->rci->json($this->rci->ffi->rci_client_direct_queries($this->handle), 'direct_queries')['names'] ?? [];
    }

    public function close(): void
    {
        if ($this->closed) {
            return;
        }
        $this->rci->ffi->rci_client_free($this->handle);
        $this->closed = true;
        $this->handle = null;
    }

    public function __destruct()
    {
        $this->close();
    }
}

/**
 * A request running off the calling thread (rci_request_start). poll() returns
 * null while it runs and the response once finished; free() releases it, and
 * freeing a running job detaches it so the request finishes in the background.
 */
class RciJob
{
    /** @var Rci */
    private $rci;
    private $handle;
    private $reply = null;
    private $freed = false;

    public function __construct(Rci $rci, $handle)
    {
        $this->rci = $rci;
        $this->handle = $handle;
    }

    public function poll(): ?RciResponse
    {
        if ($this->reply !== null) {
            return $this->reply;
        }
        if ($this->freed) {
            throw new RciError('the job is freed');
        }
        $pointer = $this->rci->ffi->rci_request_poll($this->handle);
        if ($pointer === null) {
            return null;
        }
        $this->reply = new RciResponse($this->rci->json($pointer, 'request_poll'));
        return $this->reply;
    }

    /** wait blocks until the response is ready (30 s cap), on the library's condition variable. */
    public function wait(int $timeoutMs = 30000): RciResponse
    {
        if ($this->reply !== null) {
            return $this->reply;
        }
        if ($this->freed) {
            throw new RciError('the job is freed');
        }
        $pointer = $this->rci->ffi->rci_request_wait($this->handle, max(1, $timeoutMs));
        if ($pointer === null) {
            throw new RciError(sprintf('the job did not finish within %.1f s', $timeoutMs / 1000));
        }
        $this->reply = new RciResponse($this->rci->json($pointer, 'request_wait'));
        return $this->reply;
    }

    public function free(): void
    {
        if ($this->freed) {
            return;
        }
        $this->rci->ffi->rci_request_job_free($this->handle);
        $this->freed = true;
        $this->handle = null;
    }
}

/**
 * An open protocol conversation (rci_session_open, ABI 14). It keeps one
 * socket across calls: an SMTP message loop, a paged IMAP search, a MQTT
 * subscribe. The greeting is the first recv(), not the open.
 */
class RciSession
{
    /** @var Rci */
    private $rci;
    private $handle;
    public $kind;
    public $url;
    private $closed = false;

    public function __construct(Rci $rci, $handle, string $kind, string $url)
    {
        $this->rci = $rci;
        $this->handle = $handle;
        $this->kind = $kind;
        $this->url = $url;
    }

    private function check(): void
    {
        if ($this->closed || $this->handle === null) {
            throw new RciError('rci: session is closed');
        }
    }

    /**
     * Write one line and read the next line the server sends. A null line
     * reads without writing: the reply to an earlier sendLine().
     */
    public function send(?string $line = null): array
    {
        $this->check();
        return $this->rci->json($this->rci->ffi->rci_session_send($this->handle, $line), 'session_send');
    }

    /** Write one line without reading its reply (rci_session_send_nl). */
    public function sendLine(string $line): array
    {
        $this->check();
        return $this->rci->json($this->rci->ffi->rci_session_send_nl($this->handle, $line), 'session_send_nl');
    }

    /** The next bytes the server sends. -1 waits indefinitely, 0 only buffered. */
    public function recv(int $timeoutMs = -1): array
    {
        $this->check();
        return $this->rci->json($this->rci->ffi->rci_session_recv($this->handle, $timeoutMs), 'session_recv');
    }

    /** Exactly $length bytes, waiting for the rest of the frame; 0 answers what is held. */
    public function take(int $length = 0): array
    {
        $this->check();
        return $this->rci->json($this->rci->ffi->rci_session_take($this->handle, $length), 'session_take');
    }

    /** What the server pushed past the last consumed byte; nothing is read from the socket. */
    public function takeLine(): array
    {
        $this->check();
        return $this->rci->json($this->rci->ffi->rci_session_take_line($this->handle), 'session_take_line');
    }

    /** Upgrade a plain session to TLS in place with the protocol's own ask. */
    public function startTls(?string $sni = null): array
    {
        $this->check();
        return $this->rci->json($this->rci->ffi->rci_session_starttls($this->handle, $sni), 'session_starttls');
    }

    /** What this session's TLS channel negotiated (rci_tls_info, ABI 14). */
    public function tlsInfo(): array
    {
        $this->check();
        return $this->rci->json($this->rci->ffi->rci_tls_info($this->handle), 'tls_info');
    }

    /** A close_notify inside TLS, then the socket and the handle; a second close is a no-op. */
    public function close(): void
    {
        if ($this->closed || $this->handle === null) {
            return;
        }
        $this->rci->ffi->rci_session_close($this->handle);
        $this->closed = true;
        $this->handle = null;
    }

    public function __destruct()
    {
        $this->close();
    }
}

class Rci
{

    /** @var FFI */
    public $ffi;
    public $libraryPath;
    public $abiVersion;

    public function __construct(?string $path = null)
    {
        $this->libraryPath = self::resolveLibrary($path);
        // An inline copy of rci.h: FFI::cdef cannot read the header's comments
        // and #include lines. The function names and parameter types are
        // identical; the binding's tests compare the two.
        $this->ffi = FFI::cdef(<<<'C'
typedef struct RciClient RciClient;
typedef struct RciRequestJob RciRequestJob;
typedef struct RciTlsStream RciTlsStream;
typedef struct RciSession RciSession;
typedef unsigned int uint32_t;
typedef unsigned long size_t;
typedef unsigned char uint8_t;
typedef long long int64_t;
typedef unsigned short uint16_t;

uint32_t rci_version(void);
char *rci_targets(void);
char *rci_profiles(void);
char *rci_profile_info(const char *profile);
RciClient *rci_client_new(const char *profile);
RciClient *rci_client_new_with_options(const char *profile, const char *options_json);
void rci_client_free(RciClient *handle);
char *rci_client_profile(RciClient *handle);
char *rci_option_keys(void);
char *rci_request(RciClient *handle, const char *method, const char *url, const uint8_t *body, size_t body_len);
char *rci_request_with(RciClient *handle, const char *method, const char *url, const char *headers_json, const char *body);
char *rci_get(const char *profile, const char *url);
char *rci_http3_get(const char *profile, const char *addr, const char *host, const char *path);
char *rci_request_stream(RciClient *handle, const char *method, const char *url, const char *headers_json, const char *body,
                         int (*head)(void *, uint16_t, const char *, const char *, const char *),
                         int (*chunk)(void *, const uint8_t *, size_t), void *userdata);
char *rci_request_stream_with_options(RciClient *handle, const char *method, const char *url, const char *options_json,
                                      int (*head)(void *, uint16_t, const char *, const char *, const char *),
                                      int (*chunk)(void *, const uint8_t *, size_t), void *userdata);
char *rci_websocket_open(RciClient *handle, const char *url, const char *headers_json);
char *rci_websocket_send(RciClient *handle, void *payload, size_t length, int binary);
char *rci_websocket_recv(RciClient *handle);
char *rci_websocket_close(RciClient *handle);
char *rci_websocket_send_kind(RciClient *handle, void *payload, size_t length, const char *kind_json);
char *rci_websocket_close_with(RciClient *handle, uint16_t code, const char *reason);
char *rci_websocket_open_with_options(RciClient *handle, const char *url, const char *headers_json, const char *options_json);
char *rci_request_with_options(RciClient *handle, const char *method, const char *url, const char *options_json);
char *rci_client_last_headers(RciClient *handle);
char *rci_client_cookies(RciClient *handle);
char *rci_client_set_cookie(RciClient *handle, const char *cookie_json);
char *rci_client_delete_cookies(RciClient *handle, const char *selector_json);
char *rci_cookie_header(RciClient *handle, const char *url, const char *options_json);
char *rci_form_boundary(const char *profile, const char *style);
char *rci_client_options(RciClient *handle);
char *rci_client_terminate(RciClient *handle);
char *rci_client_reset_terminate(RciClient *handle);
char *rci_client_activity(RciClient *handle);
char *rci_request_upload(RciClient *handle, const char *method, const char *url, const char *options_json,
                         long long (*read)(void *userdata, unsigned char *buffer, size_t capacity), void *userdata);
RciRequestJob *rci_request_start(RciClient *handle, const char *method, const char *url, const char *options_json);
char *rci_request_poll(RciRequestJob *job);
char *rci_request_wait(RciRequestJob *job, uint64_t timeout_ms);
void rci_request_job_free(RciRequestJob *job);
char *rci_http3_stream(RciClient *handle, const char *addr, const char *method, const char *host, const char *path,
                       const char *headers_json, const char *body,
                       void (*head)(void *, uint16_t, const char *, const char *, const char *),
                       int (*chunk)(void *, const uint8_t *, size_t), void *userdata);
char *rci_websocket_open_with_callbacks(RciClient *handle, const char *url, const char *headers_json, const char *options_json,
                                        void (*on_open)(void *), void (*on_message)(void *, int, const void *, size_t),
                                        void (*on_error)(void *, const char *), void (*on_close)(void *, uint16_t, const char *),
                                        void *userdata);
char *rci_websocket_run(RciClient *handle);
RciTlsStream *rci_tls_connect(const char *profile, const char *host, unsigned short port, const char *sni, const char *alpn_json);
RciTlsStream *rci_tls_connect_with_ca(const char *profile, const char *host, unsigned short port, const char *sni,
                                      const char *alpn_json, const char *ca_pem);
int64_t rci_tls_read(RciTlsStream *stream, unsigned char *buffer, size_t length);
int64_t rci_tls_write(RciTlsStream *stream, const unsigned char *buffer, size_t length);
void rci_tls_shutdown(RciTlsStream *stream);
void rci_tls_free(RciTlsStream *stream);
char *rci_ftp_get(const char *profile, const char *url, const char *user, const char *password, const char *ca_pem);
char *rci_protocol_run(const char *profile, const char *url, const char *action_json, const char *ca_pem);
const char *rci_last_error(void);
char *rci_load_fingerprints(const char *json);
void rci_string_free(char *text);

char *rci_libraries(void);
char *rci_library_records(const char *library);
char *rci_library_version(const char *library, const char *version);
RciClient *rci_client_new_from_pool(const char *library, const char *rule, const char *min_version, const char *max_version);
char *rci_client_direct_queries(RciClient *handle);
char *rci_provider_list(void);
char *rci_provider_remove(const char *id);
char *rci_provider_refresh(void);
char *rci_provider_of(const char *name);

char *rci_profile_install(const char *document);
char *rci_profile_register(const char *name, const char *base);
char *rci_profile_headers_after_negotiation(const char *profile, int64_t http3);
char *rci_tls_info(RciTlsStream *stream);
RciSession *rci_session_open(const char *profile, const char *kind, const char *url, const char *options_json);
char *rci_session_send(RciSession *session, const char *line);
char *rci_session_send_nl(RciSession *session, const char *line);
char *rci_session_recv(RciSession *session, int64_t timeout_ms);
char *rci_session_take(RciSession *session, uint32_t length);
char *rci_session_take_line(RciSession *session);
char *rci_session_starttls(RciSession *session, const char *sni);
void rci_session_close(RciSession *session);
C, $this->libraryPath);

        $this->abiVersion = $this->ffi->rci_version();
        if ($this->abiVersion < RCI_ABI_VERSION) {
            throw new RciError(sprintf(
                'library at %s reports ABI %d, this binding needs >= %d',
                $this->libraryPath,
                $this->abiVersion,
                RCI_ABI_VERSION
            ));
        }
        $this->checkOptionKeys();
    }

    /**
     * Refuse to load when the library's `handle` option keys no longer include
     * one this binding names. A rename in the ABI then fails here, at load, and
     * not as a setting that is silently ignored on every request.
     */
    private function checkOptionKeys(): void
    {
        $known = array_flip($this->optionKeys()['handle'] ?? []);
        $stale = [];
        foreach (RCI_NAMED_OPTION_KEYS as $key) {
            if (!isset($known[$key])) {
                $stale[] = $key;
            }
        }
        if ($stale !== []) {
            throw new RciError(sprintf(
                'this binding names %s, which the library (ABI %d) does not accept',
                implode(', ', $stale),
                $this->abiVersion
            ));
        }
    }

    /** The keys each entry point accepts (rci_option_keys, ABI 3). */
    public function optionKeys(): array
    {
        return $this->json($this->ffi->rci_option_keys(), 'option_keys');
    }

    public static function libraryName(): string
    {
        if (PHP_OS_FAMILY === 'Darwin') {
            return 'librust_curl_impersonate_ffi.dylib';
        }
        if (PHP_OS_FAMILY === 'Windows') {
            return 'rust_curl_impersonate_ffi.dll';
        }
        return 'librust_curl_impersonate_ffi.so';
    }

    /** Candidate locations, covering the archive layout and a cargo build. */
    public static function candidateDirs(): array
    {
        $here = __DIR__;
        return array_values(array_filter([
            getenv('RCI_LIB_DIR') ?: null,
            $here . '/lib',
            $here . '/../lib',
            $here . '/../../../target/release',
            getcwd() . '/lib',
        ]));
    }

    public static function resolveLibrary(?string $explicit = null): string
    {
        $name = self::libraryName();
        $explicit = $explicit ?: (getenv('RCI_LIB') ?: null);
        if ($explicit !== null) {
            if (is_dir($explicit)) {
                $explicit .= '/' . $name;
            }
            if (!is_file($explicit)) {
                throw new RciError("no shared library at $explicit");
            }
            return $explicit;
        }
        foreach (self::candidateDirs() as $dir) {
            $candidate = $dir . '/' . $name;
            if (is_file($candidate)) {
                return $candidate;
            }
        }
        throw new RciError(sprintf(
            '%s not found; set RCI_LIB or RCI_LIB_DIR (looked in %s)',
            $name,
            implode(', ', self::candidateDirs())
        ));
    }

    /**
     * Read a library-owned string and free it. Every `char *` the ABI returns
     * is released this way; `rci_last_error` is borrowed and never freed.
     */
    public function text($pointer): string
    {
        if ($pointer === null) {
            return '';
        }
        $text = FFI::string($pointer);
        $this->ffi->rci_string_free($pointer);
        return $text;
    }

    public function json($pointer, string $label): array
    {
        return $this->jsonText($this->text($pointer), $label);
    }

    /** jsonText parses an already-freed string. */
    public function jsonText(string $text, string $label): array
    {
        $value = json_decode($text, true);
        if (!is_array($value)) {
            throw new RciError("$label: library returned non-JSON (" . substr($text, 0, 120) . ')');
        }
        if (isset($value['error']) && is_string($value['error'])) {
            throw new RciError($value['error']);
        }
        return $value;
    }

    public function response($pointer, string $label): RciResponse
    {
        return new RciResponse($this->json($pointer, $label));
    }

    public function targets(): array
    {
        return $this->json($this->ffi->rci_targets(), 'targets');
    }

    public function profiles(): array
    {
        return $this->json($this->ffi->rci_profiles(), 'profiles');
    }

    public function profileInfo(string $name): array
    {
        return $this->json($this->ffi->rci_profile_info($name), 'profile_info');
    }

    public function lastError(): string
    {
        return (string) $this->ffi->rci_last_error();
    }

    /**
     * Create a handle. The options array is passed to
     * rci_client_new_with_options as JSON; keys are the snake_case names rci.h
     * documents. A key the ABI does not know is refused by the library, so a
     * typo is an error rather than a silently ignored setting, and an option
     * added to a later ABI needs no binding release.
     */
    public function client(string $profile, array $options = []): RciClient
    {
        $encoded = self::encodeOptions($options);
        $handle = $encoded === null
            ? $this->ffi->rci_client_new($profile)
            : $this->ffi->rci_client_new_with_options($profile, $encoded);
        if ($handle === null) {
            $message = $this->lastError();
            throw new RciError($message !== '' ? $message : 'rci_client_new returned NULL');
        }
        return new RciClient($this, $handle, $profile);
    }

    /** The multipart boundary a profile's browser would use (ABI 9). */
    public function formBoundary(string $profile, ?string $style = null): string
    {
        $reply = $this->json($this->ffi->rci_form_boundary($profile, $style), 'form_boundary');
        if (isset($reply['error'])) {
            throw new RciError((string) $reply['error']);
        }
        return (string) $reply['boundary'];
    }

    public function get(string $profile, string $url): RciResponse
    {
        return $this->response($this->ffi->rci_get($profile, $url), 'get');
    }

    public function http3Get(string $profile, string $addr, string $host, string $path): RciResponse
    {
        return $this->response($this->ffi->rci_http3_get($profile, $addr, $host, $path), 'http3_get');
    }

    /**
     * Register a library-schema JSON document for this process. The whole
     * document is validated before anything is kept, so success means the
     * records can be sent.
     */
    public function loadFingerprints(string $document): void
    {
        $this->json($this->ffi->rci_load_fingerprints($document), 'load_fingerprints');
    }

    // -- ABI 12: the library catalogue and the provider registry ---------------

    /** Every request library the built-in records distinguish. */
    public function libraries(): array
    {
        return $this->json($this->ffi->rci_libraries(), 'libraries')['libraries'] ?? [];
    }

    /** One library's catalogue: its versions and every entry that can name it. */
    public function libraryRecords(string $library): array
    {
        return $this->json($this->ffi->rci_library_records($library), 'library_records');
    }

    /** The entry that covers one version of a library, and every capture of its shape. */
    public function libraryVersion(string $library, string $version): array
    {
        return $this->json($this->ffi->rci_library_version($library, $version), 'library_version');
    }

    /**
     * Create a client from a library's version pool. `$rule` is "newest",
     * "random_shape", "random_version" or "fixed"; the bounds are optional.
     * This handle shares nothing with other clients.
     */
    public function clientFromPool(string $library, string $rule = 'newest', ?string $minVersion = null, ?string $maxVersion = null): RciClient
    {
        $handle = $this->ffi->rci_client_new_from_pool($library, $rule, $minVersion, $maxVersion);
        if ($handle === null) {
            $message = $this->lastError();
            throw new RciError($message !== '' ? $message : 'rci_client_new_from_pool returned NULL');
        }
        return new RciClient($this, $handle, $library);
    }

    /** Every registered provider, in registration order (rci_provider_list). */
    public function providers(): array
    {
        return $this->json($this->ffi->rci_provider_list(), 'provider_list')['providers'] ?? [];
    }

    /** The provider whose records win $name right now, or {"error":...,"kind":"unknown_name"}. */
    public function providerOf(string $name): array
    {
        return $this->json($this->ffi->rci_provider_of($name), 'provider_of');
    }

    /** Remove a run-time provider by its id; the embedded library answers "builtin_locked". */
    public function removeProvider(string $id): void
    {
        $this->json($this->ffi->rci_provider_remove($id), 'provider_remove');
    }

    /** Reload every provider except the embedded library: {"refreshed":[...],"errors":[...]}. */
    public function refreshProviders(): array
    {
        return $this->json($this->ffi->rci_provider_refresh(), 'provider_refresh');
    }

    // -- ABI 14: custom targets, negotiation, a protocol session ---------------

    /** Install a caller-written profile record from a ProfileSpec JSON document. */
    public function installProfile(string $document): array
    {
        return $this->json($this->ffi->rci_profile_install($document), 'profile_install');
    }

    /** Register $name as another way to select $base. */
    public function registerProfile(string $name, string $base): array
    {
        return $this->json($this->ffi->rci_profile_register($name, $base), 'profile_register');
    }

    /**
     * The header set a profile sends when a protocol is negotiated:
     * {"http3":true|false,"headers":[[name,value],...]}. `$http3` asks for the
     * QUIC field set; a profile without one falls back to the regular list.
     */
    public function profileHeadersAfterNegotiation(string $profile, bool $http3 = false): array
    {
        return $this->json(
            $this->ffi->rci_profile_headers_after_negotiation($profile, $http3 ? 1 : 0),
            'profile_headers_after_negotiation'
        );
    }

    /** What a TLS stream from tls_connect() negotiated (rci_tls_info). */
    public function tlsInfo($stream): array
    {
        return $this->json($this->ffi->rci_tls_info($stream), 'tls_info');
    }

    /**
     * Open an SMTP/IMAP/POP3/LDAP/MQTT/RTSP session and keep it open. `$options`
     * is ['sni' => ..., 'ca_pem' => ...] or []; the URL's scheme names the
     * protocol and its TLS form. Nothing is read at open.
     */
    public function sessionOpen(string $profile, string $kind, string $url, array $options = []): RciSession
    {
        if (!in_array($kind, RCI_SESSION_KINDS, true)) {
            throw new RciError('unknown session kind ' . $kind . '; one of ' . implode(', ', RCI_SESSION_KINDS));
        }
        $handle = $this->ffi->rci_session_open(
            $profile,
            $kind,
            $url,
            $options === [] ? null : json_encode($options)
        );
        if ($handle === null) {
            $message = $this->lastError();
            throw new RciError($message !== '' ? $message : 'rci_session_open returned NULL');
        }
        return new RciSession($this, $handle, $kind, $url);
    }

    public static function encodeOptions(array $options): ?string
    {
        if ($options === []) {
            return null;
        }
        return json_encode($options);
    }
}
