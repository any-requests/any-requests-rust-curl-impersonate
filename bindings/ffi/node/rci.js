'use strict';

// A Node binding for the rust-curl-impersonate C ABI (ABI v10+), on top of koffi
// (or ffi-napi, which exposes the same `ffi.Library` shape closely enough that
// the declaration below is translatable).
//
// The library is opened at run time, so `npm install` does not need native
// build tools; koffi ships a prebuilt binary.
//
//     const { Rci } = require('./rci');
//     const rci = Rci.load();                 // RCI_LIB, then lib/
//     const client = rci.client('chrome150');
//     const reply = client.get('https://tls.peet.ws/api/all');
//     console.log(reply.status, reply.version);
//     client.close();

const fs = require('fs');
const os = require('os');
const path = require('path');

const LIB_NAMES = {
  darwin: 'librust_curl_impersonate_ffi.dylib',
  win32: 'rust_curl_impersonate_ffi.dll',
  linux: 'librust_curl_impersonate_ffi.so',
};
const ABI_VERSION = 14;

function libraryName() {
  return LIB_NAMES[process.platform] || LIB_NAMES.linux;
}

// candidatePaths covers both layouts the library ships in: the release archive
// (lib/ beside this file) and a `cargo build` inside the repository
// (target/release three directories up).
function candidatePaths() {
  const here = __dirname;
  const name = libraryName();
  const from = (dir) => path.join(dir, name);
  return [
    process.env.RCI_LIB || '',
    process.env.RCI_LIB_DIR ? from(process.env.RCI_LIB_DIR) : '',
    from(path.join(here, 'lib')),
    from(path.join(here, '..', 'lib')),
    from(path.join(here, '..', '..', '..', 'target', 'release')),
    from(path.join(process.cwd(), 'lib')),
    from(process.cwd()),
  ].filter(Boolean);
}

function resolveLibrary(explicit) {
  if (explicit) {
    const info = fs.existsSync(explicit) && fs.statSync(explicit);
    if (info && info.isDirectory()) {
      explicit = path.join(explicit, libraryName());
    }
    if (!fs.existsSync(explicit)) {
      throw new Error(`no shared library at ${explicit}`);
    }
    return explicit;
  }
  for (const candidate of candidatePaths()) {
    if (fs.existsSync(candidate)) return candidate;
  }
  throw new Error(
    `${libraryName()} not found; set RCI_LIB or RCI_LIB_DIR (looked in ${candidatePaths().join(', ')})`,
  );
}

// The 73 declarations, exactly as rci.h declares them. `char *` returns are
// declared `void *` so koffi hands back the raw pointer; declaring them `char *`
// would let koffi copy and drop it, and rci_string_free would then free memory
// the library never allocated for us.
const DECLARATIONS = {
  rci_version: ['uint32_t', []],
  rci_targets: ['void *', []],
  rci_profiles: ['void *', []],
  rci_profile_info: ['void *', ['const char *']],
  rci_client_new: ['void *', ['const char *']],
  rci_client_new_with_options: ['void *', ['const char *', 'const char *']],
  rci_client_free: ['void', ['void *']],
  rci_client_profile: ['void *', ['void *']],
  rci_option_keys: ['void *', []],
  rci_request: ['void *', ['void *', 'const char *', 'const char *', 'const void *', 'size_t']],
  rci_request_with: ['void *', ['void *', 'const char *', 'const char *', 'const char *', 'const char *']],
  rci_get: ['void *', ['const char *', 'const char *']],
  rci_http3_get: ['void *', ['const char *', 'const char *', 'const char *', 'const char *']],
  rci_client_last_headers: ['void *', ['void *']],
  rci_client_activity: ['void *', ['void *']],
  rci_client_cookies: ['void *', ['void *']],
  rci_request_with_options: ['void *', ['void *', 'const char *', 'const char *', 'const char *']],
  rci_client_options: ['void *', ['void *']],
  rci_client_terminate: ['void *', ['void *']],
  rci_client_reset_terminate: ['void *', ['void *']],
  rci_request_stream: ['void *', ['void *', 'const char *', 'const char *', 'const char *', 'const char *', 'void *', 'void *', 'void *']],
  rci_request_stream_with_options: ['void *', ['void *', 'const char *', 'const char *', 'const char *', 'void *', 'void *', 'void *']],
  rci_websocket_open: ['void *', ['void *', 'const char *', 'const char *']],
  rci_websocket_send: ['void *', ['void *', 'void *', 'size_t', 'int']],
  rci_websocket_recv: ['void *', ['void *']],
  rci_websocket_close: ['void *', ['void *']],
  rci_websocket_send_kind: ['void *', ['void *', 'void *', 'size_t', 'const char *']],
  rci_websocket_close_with: ['void *', ['void *', 'uint16_t', 'const char *']],
  rci_websocket_open_with_options: ['void *', ['void *', 'const char *', 'const char *', 'const char *']],
  rci_request_upload: ['void *', ['void *', 'const char *', 'const char *', 'const char *', 'void *', 'void *']],
  rci_request_start: ['void *', ['void *', 'const char *', 'const char *', 'const char *']],
  rci_request_poll: ['void *', ['void *']],
  rci_request_wait: ['void *', ['void *', 'uint64_t']],
  rci_request_job_free: ['void', ['void *']],
  rci_client_set_cookie: ['void *', ['void *', 'const char *']],
  rci_client_delete_cookies: ['void *', ['void *', 'const char *']],
  rci_cookie_header: ['void *', ['void *', 'const char *', 'const char *']],
  rci_http3_stream: ['void *', ['void *', 'const char *', 'const char *', 'const char *', 'const char *',
    'const char *', 'const char *', 'void *', 'void *', 'void *']],
  rci_websocket_open_with_callbacks: ['void *', ['void *', 'const char *', 'const char *', 'const char *',
    'void *', 'void *', 'void *', 'void *', 'void *']],
  rci_websocket_run: ['void *', ['void *']],
  rci_tls_connect: ['void *', ['const char *', 'const char *', 'uint16_t', 'const char *', 'const char *']],
  rci_tls_connect_with_ca: ['void *', ['const char *', 'const char *', 'uint16_t', 'const char *', 'const char *', 'const char *']],
  rci_tls_read: ['int64_t', ['void *', 'void *', 'size_t']],
  rci_tls_write: ['int64_t', ['void *', 'void *', 'size_t']],
  rci_tls_shutdown: ['void', ['void *']],
  rci_tls_free: ['void', ['void *']],
  rci_ftp_get: ['void *', ['const char *', 'const char *', 'const char *', 'const char *', 'const char *']],
  rci_protocol_run: ['void *', ['const char *', 'const char *', 'const char *', 'const char *']],
  rci_form_boundary: ['void *', ['const char *', 'const char *']],
  rci_last_error: ['const char *', []],
  rci_load_fingerprints: ['void *', ['const char *']],
  rci_string_free: ['void', ['void *']],
  // ABI 12: the library catalogue and the provider registry.
  rci_libraries: ['void *', []],
  rci_library_records: ['void *', ['const char *']],
  rci_library_version: ['void *', ['const char *', 'const char *']],
  rci_client_new_from_pool: ['void *', ['const char *', 'const char *', 'const char *', 'const char *']],
  rci_client_direct_queries: ['void *', ['void *']],
  rci_provider_list: ['void *', []],
  rci_provider_remove: ['void *', ['const char *']],
  rci_provider_refresh: ['void *', []],
  rci_provider_of: ['void *', ['const char *']],
  // ABI 14: custom targets, the protocol session, and the negotiated TLS
  // facts. RciSession is an opaque pointer here, as RciClient already is.
  rci_profile_install: ['void *', ['const char *']],
  rci_profile_register: ['void *', ['const char *', 'const char *']],
  rci_profile_headers_after_negotiation: ['void *', ['const char *', 'int64_t']],
  rci_tls_info: ['void *', ['void *']],
  rci_session_open: ['void *', ['const char *', 'const char *', 'const char *', 'const char *']],
  rci_session_send: ['void *', ['void *', 'const char *']],
  rci_session_send_nl: ['void *', ['void *', 'const char *']],
  rci_session_recv: ['void *', ['void *', 'int64_t']],
  rci_session_take: ['void *', ['void *', 'uint32_t']],
  rci_session_take_line: ['void *', ['void *']],
  rci_session_starttls: ['void *', ['void *', 'const char *']],
  rci_session_close: ['void', ['void *']],
};

// NAMED_OPTION_KEYS is what the typed fields in encodeOptions spell. The
// constructor checks them against rci_option_keys once, so a key the library
// stops accepting fails at load rather than at the first request that uses it.
const NAMED_OPTION_KEYS = [
  'timeout_ms', 'read_timeout_ms', 'local_address', 'follow_redirects',
  'follow_safe', 'split_cookies', 'http1_only', 'no_system_proxy',
  'default_headers', 'base_headers', 'ech_config', 'pool_max_idle_per_host',
  'http2_pseudo_order', 'retry_delay_ms', 'proxies', 'proxy',
];

// SESSION_KINDS are the protocols rci_session_open speaks.
const SESSION_KINDS = ['smtp', 'imap', 'pop3', 'ldap', 'mqtt', 'rtsp'];

class Rci {
  constructor(ffi, library, libraryPath) {
    this.ffi = ffi;
    this.libraryPath = libraryPath;
    this.fn = {};
    for (const [name, [returns, args]] of Object.entries(DECLARATIONS)) {
      this.fn[name] = library.func(`${returns} ${name}(${args.join(', ')})`);
    }
    const version = this.fn.rci_version();
    if (version < ABI_VERSION) {
      throw new Error(`library at ${libraryPath} reports ABI ${version}, this binding needs >= ${ABI_VERSION}`);
    }
    this.abiVersion = version;
    this.checkOptionKeys();
  }

  // checkOptionKeys reads rci_option_keys once and fails on a named key the
  // library no longer accepts. Without it the stale key would be copied through
  // encodeOptions and only the library would complain, at the first request.
  checkOptionKeys() {
    const known = new Set(this.optionKeys().handle || []);
    const stale = NAMED_OPTION_KEYS.filter((key) => !known.has(key));
    if (stale.length) {
      throw new Error(
        `this binding names ${stale.join(', ')}, which the library (ABI ${this.abiVersion}) does not accept`,
      );
    }
  }

  // optionKeys is rci_option_keys: the keys each entry point accepts. `handle`
  // is what client() reads, `request` what the options-carrying requests read.
  optionKeys() {
    return this.decodeJSON(this.fn.rci_option_keys(), 'option_keys');
  }

  // formBoundary is rci_form_boundary: the multipart boundary a profile's
  // browser would use, so a binding that builds a multipart body itself does
  // not invent one (and does not diverge from the preset).
  formBoundary(profile, style = null) {
    return this.decodeJSON(
      this.fn.rci_form_boundary(profile, style),
      'form_boundary',
    ).boundary;
  }

  static load(options = {}) {
    const { ffi, libraryPath } = options;
    const backend = ffi || require('koffi');
    const resolved = resolveLibrary(libraryPath);
    const library = backend.load(resolved);
    return new Rci(backend, library, resolved);
  }

  // decode reads a library-owned string and frees it. Every `char *` the ABI
  // returns is freed this way and only this way.
  decode(pointer) {
    if (!pointer) return '';
    const text = this.ffi.decode(pointer, 'char', -1);
    this.fn.rci_string_free(pointer);
    return text;
  }

  // decodeJSON is decode plus the one failure shape every query shares.
  decodeJSON(pointer, label) {
    return this.decodeJSONText(this.decode(pointer), label);
  }

  // decodeJSONText parses an already-freed string, for a caller that has to
  // inspect a callback failure before the reply's own error is thrown.
  decodeJSONText(text, label) {
    let value;
    try {
      value = JSON.parse(text);
    } catch (error) {
      throw new Error(`${label}: library returned non-JSON (${text.slice(0, 120)})`);
    }
    if (value && typeof value === 'object' && typeof value.error === 'string') {
      throw new Error(value.error);
    }
    return value;
  }

  targets() {
    return this.decodeJSON(this.fn.rci_targets(), 'targets');
  }

  profiles() {
    return this.decodeJSON(this.fn.rci_profiles(), 'profiles');
  }

  profileInfo(name) {
    return this.decodeJSON(this.fn.rci_profile_info(name), 'profile_info');
  }

  // errorText reads rci_last_error, which is borrowed: never freed.
  errorText() {
    return this.fn.rci_last_error() || '';
  }

  // client creates a handle. `options` maps the camelCase fields below to the
  // ABI's keys and copies every other key through as written, so a key added to
  // rci.h works without a binding release. The library rejects unknown keys.
  client(profile, options) {
    const encoded = encodeOptions(options);
    const handle = encoded === null
      ? this.fn.rci_client_new(profile)
      : this.fn.rci_client_new_with_options(profile, encoded);
    if (!handle) {
      const message = this.errorText() || 'rci_client_new returned NULL';
      throw new Error(message);
    }
    return new Client(this, handle, profile);
  }

  // readProto is rci_request_upload's `read` callback, declared once per
  // process: koffi refuses a duplicate type name, and a second call would throw.
  // A uint8_t * buffer is what koffi can write into (koffi.encode); a char *
  // one is only readable, so the byte buffer type is chosen deliberately.
  readProto() {
    if (!this.callbackType) {
      this.callbackType = this.ffi.proto(
        'long long RciRead(void *userdata, uint8_t *buffer, size_t capacity)',
      );
    }
    return this.callbackType;
  }

  get(profile, url) {
    return this.decodeJSON(this.fn.rci_get(profile, url), 'get');
  }

  http3Get(profile, addr, host, requestPath) {
    return this.decodeJSON(this.fn.rci_http3_get(profile, addr, host, requestPath), 'http3_get');
  }

  // loadFingerprints registers a library-schema JSON document for this process.
  // The whole document is validated first, so success means the records can be
  // sent. A name it shares with a built-in record resolves to this one.
  loadFingerprints(document) {
    this.decodeJSON(this.fn.rci_load_fingerprints(document), 'load_fingerprints');
    return true;
  }

  // libraries is rci_libraries: every request library the records
  // distinguish, for a caller that filters by stack rather than by name.
  libraries() {
    return this.decodeJSON(this.fn.rci_libraries(), 'libraries').libraries;
  }

  // libraryRecords is rci_library_records: one library's versions and the
  // entries that can name each of them, newest first.
  libraryRecords(library) {
    return this.decodeJSON(this.fn.rci_library_records(library), 'library_records');
  }

  // libraryVersion is rci_library_version: the entry covering one version
  // and every capture sharing its ClientHello.
  libraryVersion(library, version) {
    return this.decodeJSON(this.fn.rci_library_version(library, version), 'library_version');
  }

  // providers is rci_provider_list: every registered provider, in
  // registration order, with the names each takes over.
  providers() {
    return this.decodeJSON(this.fn.rci_provider_list(), 'provider_list').providers;
  }

  // providerOf is rci_provider_of: which provider's record wins `name` now.
  providerOf(name) {
    return this.decodeJSON(this.fn.rci_provider_of(name), 'provider_of');
  }

  // removeProvider is rci_provider_remove: undo a run-time registration by
  // the id providers() reported.
  removeProvider(id) {
    this.decodeJSON(this.fn.rci_provider_remove(id), 'provider_remove');
  }

  // refreshProviders is rci_provider_refresh: reload every provider except
  // the embedded library, keeping a failing one's previous records.
  refreshProviders() {
    return this.decodeJSON(this.fn.rci_provider_refresh(), 'provider_refresh');
  }

  // clientFromPool is rci_client_new_from_pool: a handle picked out of a
  // library's versions. `rule` is newest/random_shape/random_version/fixed;
  // minVersion and maxVersion are null for no bound.
  clientFromPool(library, rule = 'newest', minVersion = null, maxVersion = null) {
    const handle = this.fn.rci_client_new_from_pool(library, rule, minVersion, maxVersion);
    if (!handle) {
      throw new Error(this.errorText() || 'rci_client_new_from_pool returned NULL');
    }
    return new Client(this, handle, library);
  }

  // installProfile is rci_profile_install: a caller-written ProfileSpec
  // document, selectable with client() immediately. Returns the record.
  installProfile(document) {
    return this.decodeJSON(this.fn.rci_profile_install(document), 'profile_install');
  }

  // registerProfile is rci_profile_register: `name` becomes another way to
  // select `base`, without copying the capture.
  registerProfile(name, base) {
    this.decodeJSON(this.fn.rci_profile_register(name, base), 'profile_register');
  }

  // profileHeadersAfterNegotiation is rci_profile_headers_after_negotiation:
  // the header set a profile sends once a protocol is negotiated. `http3`
  // asks for the HTTP/3 list; the reply's http3 field says whether it got one.
  profileHeadersAfterNegotiation(profile, http3 = false) {
    return this.decodeJSON(
      this.fn.rci_profile_headers_after_negotiation(profile, http3 ? 1 : 0),
      'profile_headers_after_negotiation',
    );
  }

  // sessionOpen is rci_session_open: an SMTP/IMAP/POP3/LDAP/MQTT/RTSP
  // conversation kept open across calls. `options` is {sni, caPem} or null;
  // nothing is read at open, the greeting is the first recv().
  sessionOpen(profile, kind, url, options = null) {
    if (!SESSION_KINDS.includes(kind)) {
      throw new Error(`unknown session kind ${kind}; one of ${SESSION_KINDS.join(', ')}`);
    }
    let encoded = null;
    if (options) {
      const payload = encodeSessionOptions(options);
      if (Object.keys(payload).length) encoded = JSON.stringify(payload);
    }
    const handle = this.fn.rci_session_open(profile, kind, url, encoded);
    if (!handle) {
      throw new Error(this.errorText() || 'rci_session_open returned NULL');
    }
    return new Session(this, handle, kind, url);
  }

  // tlsInfo is rci_tls_info: what a TLS stream's handshake negotiated. `stream`
  // is a pointer from rci_tls_connect, or a Session that upgraded with
  // starttls(); both are RciTlsStream-compatible on the wire.
  tlsInfo(stream) {
    const handle = stream instanceof Session ? stream.handle : stream;
    return this.decodeJSON(this.fn.rci_tls_info(handle), 'tls_info');
  }

  // tlsConnect is rci_tls_connect: a bare TCP socket carrying the profile's
  // TLS handshake. `alpn` is a list or null for the profile's own one; caPem
  // (PEM text) adds trust roots. Free it with tlsFree.
  tlsConnect(profile, host, port, sni = null, alpn = null, caPem = null) {
    let handle;
    if (caPem) {
      handle = this.fn.rci_tls_connect_with_ca(
        profile, host, port, sni || host, alpn ? JSON.stringify(alpn) : null, caPem,
      );
    } else {
      handle = this.fn.rci_tls_connect(profile, host, port, sni || host, alpn ? JSON.stringify(alpn) : null);
    }
    if (!handle) throw new Error(this.errorText() || 'rci_tls_connect returned NULL');
    return handle;
  }

  // tlsFree is rci_tls_free: a null pointer is a no-op.
  tlsFree(stream) {
    const handle = stream instanceof Session ? stream.handle : stream;
    if (handle) this.fn.rci_tls_free(handle);
  }
}

// encodeSessionOptions maps a session's camelCase options to the ABI's keys.
// Any other key is copied through unchanged (snake_case, as rci.h spells it),
// so the library — not this binding — is the one that rejects an unknown key.
function encodeSessionOptions(options) {
  const payload = {};
  for (const [key, value] of Object.entries(options)) {
    if (value === undefined) continue;
    if (key === 'caPem') payload.ca_pem = value;
    else payload[key] = value;
  }
  return payload;
}

// Session is an open protocol conversation (rci_session_open, ABI 14).
class Session {
  constructor(rci, handle, kind, url) {
    this.rci = rci;
    this.handle = handle;
    this.kind = kind;
    this.url = url;
    this.closed = false;
  }

  check() {
    if (this.closed || !this.handle) throw new Error('rci: session is closed');
  }

  // send is rci_session_send: write one line and read the next one. line null
  // reads without writing (the reply to an earlier sendLine()).
  send(line = null) {
    this.check();
    return this.rci.decodeJSON(this.rci.fn.rci_session_send(this.handle, line), 'session_send');
  }

  // sendLine is rci_session_send_nl: write one line without reading its reply.
  sendLine(line) {
    this.check();
    return this.rci.decodeJSON(this.rci.fn.rci_session_send_nl(this.handle, line), 'session_send_nl');
  }

  // recv is rci_session_recv: the next bytes the server sends, whatever they
  // are. timeoutMs -1 waits indefinitely, 0 returns only what is buffered.
  recv(timeoutMs = -1) {
    this.check();
    return this.rci.decodeJSON(this.rci.fn.rci_session_recv(this.handle, timeoutMs), 'session_recv');
  }

  // take is rci_session_take: exactly length bytes, waiting for the rest of
  // the frame; 0 answers with what the channel holds right now.
  take(length) {
    this.check();
    return this.rci.decodeJSON(this.rci.fn.rci_session_take(this.handle, length), 'session_take');
  }

  // takeLine is rci_session_take_line: what the server pushed past the last
  // consumed byte, terminators intact. Nothing is read from the socket.
  takeLine() {
    this.check();
    return this.rci.decodeJSON(this.rci.fn.rci_session_take_line(this.handle), 'session_take_line');
  }

  // starttls is rci_session_starttls: upgrade a plain session in place with
  // the protocol's own ask. A refusal leaves the session plain and usable.
  starttls(sni = null) {
    this.check();
    return this.rci.decodeJSON(this.rci.fn.rci_session_starttls(this.handle, sni), 'session_starttls');
  }

  // tlsInfo is rci_tls_info for this session's TLS channel (ABI 14).
  tlsInfo() {
    this.check();
    return this.rci.decodeJSON(this.rci.fn.rci_tls_info(this.handle), 'tls_info');
  }

  // close is rci_session_close: a close_notify inside TLS, then the socket.
  close() {
    if (this.closed || !this.handle) return;
    this.rci.fn.rci_session_close(this.handle);
    this.closed = true;
    this.handle = null;
  }
}

// encodeOptions maps the typed option fields to the ABI's keys. Values that are
// `undefined` are left out so the library keeps its own default. Any other key
// is copied through unchanged (snake_case, as rci.h spells it), and the library
// is the one that rejects a key it does not know.
function encodeOptions(options) {
  if (!options) return null;
  const payload = {};
  const keys = [
    ['timeoutMs', 'timeout_ms'],
    ['proxy', 'proxy'],
    ['proxies', 'proxies'],
    ['proxyAuth', 'proxy_auth'],
    ['followRedirects', 'follow_redirects'],
    ['followSafe', 'follow_safe'],
    ['poolMaxIdlePerHost', 'pool_max_idle_per_host'],
    ['headers', 'headers'],
    ['splitCookies', 'split_cookies'],
    ['http1Only', 'http1_only'],
    ['noSystemProxy', 'no_system_proxy'],
    ['defaultHeaders', 'default_headers'],
    ['baseHeaders', 'base_headers'],
    ['echConfig', 'ech_config'],
  ];
  for (const [field, key] of keys) {
    if (options[field] !== undefined) payload[key] = options[field];
  }
  const known = new Set(keys.map(([field]) => field));
  for (const field of Object.keys(options)) {
    if (!known.has(field) && options[field] !== undefined) payload[field] = options[field];
  }
  return JSON.stringify(payload);
}

class Client {
  constructor(rci, handle, profile) {
    this.rci = rci;
    this.handle = handle;
    this.profile = profile;
    this.closed = false;
  }

  check() {
    if (this.closed || !this.handle) throw new Error('rci: client is closed');
  }

  // request sends a byte body. The method is sent verbatim: the ABI does not
  // validate it, so a typo reaches the server rather than failing here.
  request(method, url, body) {
    this.check();
    const payload = body === undefined || body === null ? null : Buffer.from(body);
    const pointer = payload
      ? this.rci.fn.rci_request(this.handle, method, url, payload, payload.length)
      : this.rci.fn.rci_request(this.handle, method, url, null, 0);
    const reply = this.rci.decodeJSON(pointer, 'request');
    keepAlive(payload);
    return reply;
  }

  // requestWithHeaders is the ABI's per-request-header path; its body is
  // NUL-terminated, so it cannot carry binary data.
  requestWithHeaders(method, url, headers, body) {
    this.check();
    const headersJSON = headers && headers.length ? JSON.stringify(headers) : null;
    const payload = typeof body === 'string' ? body : null;
    return this.rci.decodeJSON(
      this.rci.fn.rci_request_with(this.handle, method, url, headersJSON, payload),
      'request_with',
    );
  }

  // requestUpload sends one request whose body is produced while it is sent
  // (rci_request_upload). `content` is an iterable of bytes-like pieces, a
  // generator, or an object with a .read(size) method; each piece is pulled on
  // demand, 64 KiB at a time, so a large body never sits in memory whole.
  // options must not name a second body source.
  requestUpload(method, url, content, options) {
    this.check();
    if (content && typeof content[Symbol.asyncIterator] === 'function') {
      // The ABI pulls synchronously from the calling thread, so an async
      // source has to be collected first. Callers that can await get the
      // async form; the promise rejects with the source's own error.
      return (async () => {
        const pieces = [];
        for await (const piece of content) {
          const bytes = typeof piece === 'string' ? Buffer.from(piece) : Buffer.from(piece);
          if (bytes.length) pieces.push(bytes);
        }
        return this.requestUploadSync(method, url, pieces, options);
      })();
    }
    return this.requestUploadSync(method, url, content, options);
  }

  requestUploadSync(method, url, content, options) {
    this.check();
    let pieces;
    if (content && typeof content.read === 'function') {
      pieces = filePieces(content, 64 * 1024);
    } else {
      pieces = asIterator(content);
    }
    const failure = { error: undefined };
    const read = this.rci.ffi.register((_userdata, buffer, capacity) => {
      try {
        for (;;) {
          const next = pieces.next();
          if (next.done) return 0;
          const piece = typeof next.value === 'string' ? Buffer.from(next.value) : Buffer.from(next.value);
          if (!piece.length) continue;
          if (piece.length > capacity) {
            throw new Error(
              `an upload chunk is ${piece.length} bytes, over the ${capacity}-byte callback buffer`,
            );
          }
          this.rci.ffi.encode(buffer, 'uint8_t', piece, piece.length);
          return piece.length;
        }
      } catch (error) {
        failure.error = error;
        return -1;
      }
    }, this.rci.ffi.pointer(this.rci.readProto()));
    const encoded = options ? JSON.stringify(options) : null;
    const pointer = this.rci.fn.rci_request_upload(this.handle, method, url, encoded, read, null);
    const text = this.rci.decode(pointer);
    this.rci.ffi.unregister(read);
    // The callback's own error is the cause: the ABI's "the read callback
    // failed with -1" message would hide it.
    if (failure.error !== undefined) throw failure.error;
    return this.rci.decodeJSONText(text, 'request_upload');
  }

  // start begins a request on the library's own thread (rci_request_start) and
  // returns a Job; poll it, then free it.
  start(method, url, options) {
    this.check();
    const encoded = options ? JSON.stringify(options) : null;
    const job = this.rci.fn.rci_request_start(this.handle, method, url, encoded);
    if (!job) throw new Error('rci_request_start returned NULL');
    return new Job(this.rci, job);
  }

  // requestWithOptions sends one request with the per-request options object
  // (rci_request_with_options): query params, JSON/form bodies, Basic auth,
  // multipart files, per-request TLS lists and HTTP/3.
  requestWithOptions(method, url, options) {
    this.check();
    const encoded = options ? JSON.stringify(options) : null;
    return this.rci.decodeJSON(
      this.rci.fn.rci_request_with_options(this.handle, method, url, encoded),
      'request_with_options',
    );
  }

  /** Open a WebSocket through the handle's emulated client (curl_cffi's ws_connect). */
  wsConnect(url, headers, options) {
    this.check();
    const headersJSON = headers ? JSON.stringify(headers) : null;
    const optionsJSON = options && Object.keys(options).length ? JSON.stringify(options) : null;
    this.rci.decodeJSON(
      optionsJSON
        ? this.rci.fn.rci_websocket_open_with_options(this.handle, url, headersJSON, optionsJSON)
        : this.rci.fn.rci_websocket_open(this.handle, url, headersJSON),
      'websocket_open',
    );
    return new WebSocket(this.rci, this.handle);
  }

  // options returns the object the handle was built from (rci_client_options).
  options() {
    this.check();
    return this.rci.decodeJSON(this.rci.fn.rci_client_options(this.handle), 'options').options;
  }

  cookies() {
    this.check();
    return this.rci.decodeJSON(this.rci.fn.rci_client_cookies(this.handle), 'cookies');
  }

  /** Add or replace one cookie in the jar (rci_client_set_cookie). */
  setCookie(name, value, options = {}) {
    this.check();
    const payload = { name, value, ...options };
    if (payload.path === undefined) payload.path = '/';
    if (payload.domain === undefined) payload.domain = '';
    this.rci.decodeJSON(this.rci.fn.rci_client_set_cookie(this.handle, JSON.stringify(payload)), 'set_cookie');
  }

  /**
   * Remove cookies: one by name (all scopes), one exact key (name+domain+path),
   * or every cookie when name is undefined (rci_client_delete_cookies).
   */
  /** The Cookie header values curl_cffi would send (ABI 8), last-in first-out. */
  cookieHeader(url, cookies = null, protocol = null) {
    this.check();
    const options = {};
    if (cookies) options.cookies = Array.isArray(cookies) ? cookies : Object.entries(cookies);
    if (protocol) options.protocol = String(protocol);
    const encoded = Object.keys(options).length ? JSON.stringify(options) : null;
    const reply = this.rci.decodeJSON(
      this.rci.fn.rci_cookie_header(this.handle, String(url), encoded), 'cookie_header');
    return reply.headers || [];
  }

  deleteCookies(name, options = {}) {
    this.check();
    const selector = name === undefined ? { all: true } : { name, ...options };
    return this.rci.decodeJSON(
      this.rci.fn.rci_client_delete_cookies(this.handle, JSON.stringify(selector),
      ), 'delete_cookies').removed;
  }

  terminate() {
    this.check();
    const reply = this.rci.decodeJSON(this.rci.fn.rci_client_terminate(this.handle), 'terminate');
    if (reply.error) throw new Error(reply.error);
  }

  resetTerminate() {
    this.check();
    const reply = this.rci.decodeJSON(this.rci.fn.rci_client_reset_terminate(this.handle), 'reset_terminate');
    if (reply.error) throw new Error(reply.error);
  }

  get(url) {
    return this.request('GET', url, null);
  }

  post(url, body) {
    return this.requestWithHeaders('POST', url, null, body);
  }

  lastHeaders() {
    this.check();
    return this.rci.decodeJSON(this.rci.fn.rci_client_last_headers(this.handle), 'last_headers');
  }

  activity() {
    this.check();
    return this.rci.decodeJSON(this.rci.fn.rci_client_activity(this.handle), 'activity');
  }

  wireProfile() {
    this.check();
    return this.rci.decode(this.rci.fn.rci_client_profile(this.handle));
  }

  close() {
    if (this.closed) return;
    this.rci.fn.rci_client_free(this.handle);
    this.closed = true;
    this.handle = null;
  }
}

/**
 * A WebSocket opened by Client#wsConnect. recv() is blocking and returns
 * `{kind, payload}`; a close frame sets `closeCode`/`closeReason`.
 */
class WebSocket {
  constructor(rci, handle) {
    this.rci = rci;
    this.handle = handle;
    this.closeCode = null;
    this.closeReason = null;
  }

  sendKind(kind, payload) {
    const buffer = payload && payload.length ? Buffer.from(payload) : null;
    this.rci.decodeJSON(
      this.rci.fn.rci_websocket_send_kind(this.handle, buffer, buffer ? buffer.length : 0, JSON.stringify({ kind })),
      'websocket_send_kind',
    );
  }

  sendText(text) { this.sendKind('text', Buffer.from(text)); }
  sendBinary(payload) { this.sendKind('binary', Buffer.from(payload)); }
  ping(payload = Buffer.alloc(0)) { this.sendKind('ping', Buffer.from(payload)); }
  pong(payload = Buffer.alloc(0)) { this.sendKind('pong', Buffer.from(payload)); }

  recv() {
    const record = this.rci.decodeJSON(this.rci.fn.rci_websocket_recv(this.handle), 'websocket_recv');
    if (record.kind === 'close' && record.close) {
      this.closeCode = record.close.code;
      this.closeReason = record.close.reason;
    }
    const payload = record.body_is_text === false
      ? Buffer.from(record.body || '', 'hex')
      : Buffer.from(record.body || '');
    return { kind: record.kind, payload };
  }

  close(code = 1000, reason = '') {
    this.rci.decodeJSON(
      this.rci.fn.rci_websocket_close_with(this.handle, code, reason || null), 'websocket_close_with',
    );
  }
}

// A request running off the calling thread (rci_request_start). poll returns
// null while it runs and the reply once it finished; freeing a running job
// detaches it, so the request finishes in the background with its reply dropped.
class Job {
  constructor(rci, handle) {
    this.rci = rci;
    this.handle = handle;
    this.reply = null;
  }

  poll() {
    if (this.reply !== null) return this.reply;
    if (!this.handle) return null;
    const pointer = this.rci.fn.rci_request_poll(this.handle);
    if (!pointer) return null;
    this.reply = this.rci.decodeJSON(pointer, 'request_poll');
    return this.reply;
  }

  // wait blocks until the reply is ready, on the library's condition variable
  // (rci_request_wait), so there is no poll/sleep loop here.
  wait(timeoutMs = 30000) {
    if (this.reply !== null) return this.reply;
    if (!this.handle) throw new Error('rci: job is freed');
    const pointer = this.rci.fn.rci_request_wait(this.handle, Math.max(1, Math.floor(timeoutMs)));
    if (!pointer) throw new Error(`the job did not finish within ${Math.round(timeoutMs / 1000)} s`);
    this.reply = this.rci.decodeJSON(pointer, 'request_wait');
    return this.reply;
  }

  free() {
    if (!this.handle) return;
    this.rci.fn.rci_request_job_free(this.handle);
    this.handle = null;
  }
}

// asIterator accepts an iterable or a plain iterator and returns an iterator.
function asIterator(content) {
  if (content && typeof content[Symbol.iterator] === 'function') return content[Symbol.iterator]();
  if (content && typeof content.next === 'function') return content;
  throw new TypeError('a streaming upload needs an iterable of bytes or an object with .read(size)');
}

function* filePieces(file, size) {
  for (;;) {
    const piece = file.read(size);
    if (!piece) return;
    yield piece;
  }
}

// keepAlive stops the collector from reusing the body buffer while the C side
// may still be reading it. koffi copies synchronously, but this documents the
// obligation and costs a macro task.
function keepAlive(value) {
  if (value !== null && value !== undefined) {
    setImmediate(() => value);
  }
}

module.exports = {
  Rci, Client, Job, WebSocket, Session, SESSION_KINDS, NAMED_OPTION_KEYS,
  ABI_VERSION, libraryName, resolveLibrary, candidatePaths,
};
