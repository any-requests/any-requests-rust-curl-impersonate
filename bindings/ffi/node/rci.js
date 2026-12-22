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
const ABI_VERSION = 11;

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

// The 50 declarations, exactly as rci.h declares them. `char *` returns are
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
};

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

module.exports = { Rci, Client, Job, WebSocket, ABI_VERSION, libraryName, resolveLibrary, candidatePaths };
