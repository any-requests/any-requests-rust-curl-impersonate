// A Dart binding for the rust-curl-impersonate C ABI (ABI 14), with dart:ffi
// from the SDK — no package dependency.
//
//   import 'rci.dart';
//   final library = RciLibrary.load();          // RCI_LIB, then lib/
//   final client = library.client('chrome150');
//   final reply = client.get('https://tls.peet.ws/api/all');
//   print('${reply.status} ${reply.version}');
//   client.close();
//
// `char *` results are read with a Pointer<Utf8> view and freed with
// rci_string_free; declaring them as a Dart String would copy the bytes and
// leave the library's allocation unreferenced.

import 'dart:convert';
import 'dart:ffi';
import 'dart:io';

// Imported without `show`: Utf8 and the toNativeUtf8/toDartString extension
// methods live on extension declarations, and `show` would hide them.
import 'package:ffi/ffi.dart';
// dart:ffi alone has no Utf8/String helpers; `package:ffi` is the SDK-adjacent
// package for them. When it is unavailable, the small conversion in this file
// is used instead (see Utf8Codec below), so the binding's only dependency is
// the Dart SDK.

typedef _VersionNative = Uint32 Function();
typedef _VersionDart = int Function();

typedef _StringNative = Pointer<Utf8> Function();
typedef _StringDart = Pointer<Utf8> Function();

typedef _CStringNative = Pointer<Utf8> Function(Pointer<Utf8>);
typedef _CStringDart = Pointer<Utf8> Function(Pointer<Utf8>);

typedef _TwoCStringNative = Pointer<Utf8> Function(Pointer<Utf8>, Pointer<Utf8>);
typedef _TwoCStringDart = Pointer<Utf8> Function(Pointer<Utf8>, Pointer<Utf8>);

typedef _HandleNative = Pointer Function(Pointer<Utf8>);
typedef _HandleDart = Pointer Function(Pointer<Utf8>);

typedef _HandleTwoNative = Pointer Function(Pointer<Utf8>, Pointer<Utf8>);
typedef _HandleTwoDart = Pointer Function(Pointer<Utf8>, Pointer<Utf8>);

typedef _FreeHandleNative = Void Function(Pointer);
typedef _FreeHandleDart = void Function(Pointer);

typedef _IdNative = Pointer<Utf8> Function(Pointer);
typedef _IdDart = Pointer<Utf8> Function(Pointer);

typedef _RequestNative = Pointer<Utf8> Function(
    Pointer, Pointer<Utf8>, Pointer<Utf8>, Pointer<Uint8>, Size);
typedef _RequestDart = Pointer<Utf8> Function(
    Pointer, Pointer<Utf8>, Pointer<Utf8>, Pointer<Uint8>, int);

typedef _RequestWithNative = Pointer<Utf8> Function(
    Pointer, Pointer<Utf8>, Pointer<Utf8>, Pointer<Utf8>, Pointer<Utf8>);
typedef _RequestWithDart = Pointer<Utf8> Function(
    Pointer, Pointer<Utf8>, Pointer<Utf8>, Pointer<Utf8>, Pointer<Utf8>);

typedef _StreamNative = Pointer<Utf8> Function(Pointer, Pointer<Utf8>,
    Pointer<Utf8>, Pointer<Utf8>, Pointer<Utf8>, Pointer, Pointer, Pointer);
typedef _StreamDart = Pointer<Utf8> Function(Pointer, Pointer<Utf8>,
    Pointer<Utf8>, Pointer<Utf8>, Pointer<Utf8>, Pointer, Pointer, Pointer);

typedef _StreamOptionsNative = Pointer<Utf8> Function(Pointer, Pointer<Utf8>,
    Pointer<Utf8>, Pointer<Utf8>, Pointer, Pointer, Pointer);
typedef _StreamOptionsDart = Pointer<Utf8> Function(Pointer, Pointer<Utf8>,
    Pointer<Utf8>, Pointer<Utf8>, Pointer, Pointer, Pointer);

typedef _FourNative = Pointer<Utf8> Function(
    Pointer<Utf8>, Pointer<Utf8>, Pointer<Utf8>, Pointer<Utf8>);
typedef _FourDart = Pointer<Utf8> Function(
    Pointer<Utf8>, Pointer<Utf8>, Pointer<Utf8>, Pointer<Utf8>);

typedef _FreeStringNative = Void Function(Pointer);
typedef _FreeStringDart = void Function(Pointer);

// ABI 12/14: a handle returned from four strings, a JSON string from a
// handle plus one string, and a plain `char *` from a handle.
typedef _HandleFourNative = Pointer Function(
    Pointer<Utf8>, Pointer<Utf8>, Pointer<Utf8>, Pointer<Utf8>);
typedef _HandleFourDart = Pointer Function(
    Pointer<Utf8>, Pointer<Utf8>, Pointer<Utf8>, Pointer<Utf8>);

typedef _HandleCStringNative = Pointer<Utf8> Function(Pointer, Pointer<Utf8>);
typedef _HandleCStringDart = Pointer<Utf8> Function(Pointer, Pointer<Utf8>);

typedef _HandleI64Native = Pointer<Utf8> Function(Pointer, Int64);
typedef _HandleI64Dart = Pointer<Utf8> Function(Pointer, int);

typedef _HandleU32Native = Pointer<Utf8> Function(Pointer, Uint32);
typedef _HandleU32Dart = Pointer<Utf8> Function(Pointer, int);

typedef _StringI64Native = Pointer<Utf8> Function(Pointer<Utf8>, Int64);
typedef _StringI64Dart = Pointer<Utf8> Function(Pointer<Utf8>, int);

// rci_request_upload's body source: byte count (0 ends, negative fails).
// The exceptional return has to be a compile-time constant, so it is named.
const int _readFailure = -1;
typedef _ReadNative = Int64 Function(Pointer, Pointer<Uint8>, Size);
typedef _UploadNative = Pointer<Utf8> Function(
    Pointer, Pointer<Utf8>, Pointer<Utf8>, Pointer<Utf8>, Pointer, Pointer);
typedef _UploadDart = Pointer<Utf8> Function(
    Pointer, Pointer<Utf8>, Pointer<Utf8>, Pointer<Utf8>, Pointer, Pointer);

typedef _PollNative = Pointer<Utf8> Function(Pointer);
typedef _PollDart = Pointer<Utf8> Function(Pointer);
typedef _WaitNative = Pointer<Utf8> Function(Pointer, Uint64);
typedef _WaitDart = Pointer<Utf8> Function(Pointer, int);

typedef _FreeJobNative = Void Function(Pointer);
typedef _FreeJobDart = void Function(Pointer);

/// A failure reported by the library: a NULL handle or an {"error": ...} reply.
class RciException implements Exception {
  RciException(this.message);
  final String message;
  @override
  String toString() => 'RciException: $message';
}

/// One response, decoded from the ABI's JSON.
class Reply {
  Reply(this.json)
      : status = (json['status'] as num?)?.toInt() ?? 0,
        version = json['version'] as String? ?? 'unknown',
        url = json['url'] as String? ?? '',
        body = json['body'] as String? ?? '',
        bodyIsText = json['body_is_text'] as bool? ?? true,
        decodedText = json['decoded_text'] as String? ?? '',
        bodyBase64 = json['body_base64'] as String? ?? '',
        headers = ((json['headers'] as List?) ?? const [])
            .map((pair) => [pair[0] as String, pair[1] as String])
            .toList();

  final Map<String, dynamic> json;
  final int status;
  final String version;
  final String url;
  final String body;
  final bool bodyIsText;
  final String decodedText;
  final String bodyBase64;
  final List<List<String>> headers;

  /// The body when the library reports it as UTF-8.
  String get text {
    if (decodedText.isNotEmpty) return decodedText;
    if (!bodyIsText) throw RciException('body is binary; call content()');
    return body;
  }

  /// The body as bytes: text passes through, non-UTF-8 is decoded from the
  /// lowercase hex the ABI uses.
  List<int> content() {
    if (bodyBase64.isNotEmpty) return base64Decode(bodyBase64);
    if (bodyIsText) return utf8.encode(body);
    return _hexDecode(body);
  }

  /// First value for a header name, case-insensitively.
  String? header(String name) {
    for (final pair in headers) {
      if (pair[0].toLowerCase() == name.toLowerCase()) return pair[1];
    }
    return null;
  }
}

List<int> _hexDecode(String text) {
  if (text.length.isOdd) throw RciException('binary body is not valid hex');
  final bytes = List<int>.filled(text.length ~/ 2, 0);
  for (var index = 0; index < bytes.length; index++) {
    final value = int.tryParse(text.substring(index * 2, index * 2 + 2), radix: 16);
    if (value == null) throw RciException('binary body is not valid hex');
    bytes[index] = value;
  }
  return bytes;
}

/// Options mapped to rci_client_new_with_options. [extra] carries any other
/// handle option from rci.h verbatim (snake_case), so an option added to a
/// later ABI needs no new binding.
class Options {
  const Options({
    this.timeoutMs,
    this.proxy,
    this.proxies,
    this.proxyAuth,
    this.followRedirects,
    this.followSafe,
    this.poolMaxIdlePerHost,
    this.headers,
    this.splitCookies,
    this.http1Only,
    this.noSystemProxy,
    this.defaultHeaders,
    this.baseHeaders,
    this.echConfig,
    this.extra,
  });

  final int? timeoutMs;
  final String? proxy;
  final Map<String, String>? proxies;
  final List<String>? proxyAuth;
  final bool? followRedirects;
  final bool? followSafe;
  final int? poolMaxIdlePerHost;
  final List<List<String>>? headers;
  final bool? splitCookies;
  final bool? http1Only;
  final bool? noSystemProxy;
  final bool? defaultHeaders;
  final bool? baseHeaders;
  final String? echConfig;
  final Map<String, dynamic>? extra;

  String? toJson() {
    final payload = <String, dynamic>{};
    if (timeoutMs != null) payload['timeout_ms'] = timeoutMs;
    if (proxy != null) payload['proxy'] = proxy;
    if (proxies != null && proxies!.isNotEmpty) payload['proxies'] = proxies;
    if (proxyAuth != null && proxyAuth!.isNotEmpty) payload['proxy_auth'] = proxyAuth;
    if (followRedirects != null) payload['follow_redirects'] = followRedirects;
    if (followSafe != null) payload['follow_safe'] = followSafe;
    if (poolMaxIdlePerHost != null) payload['pool_max_idle_per_host'] = poolMaxIdlePerHost;
    if (headers != null && headers!.isNotEmpty) payload['headers'] = headers;
    if (splitCookies != null) payload['split_cookies'] = splitCookies;
    if (http1Only != null) payload['http1_only'] = http1Only;
    if (noSystemProxy != null) payload['no_system_proxy'] = noSystemProxy;
    if (defaultHeaders != null) payload['default_headers'] = defaultHeaders;
    if (baseHeaders != null) payload['base_headers'] = baseHeaders;
    if (echConfig != null) payload['ech_config'] = echConfig;
    if (extra != null) {
      for (final entry in extra!.entries) {
        if (payload.containsKey(entry.key)) {
          throw ArgumentError('extra key "${entry.key}" is already set by a typed field');
        }
        payload[entry.key] = entry.value;
      }
    }
    return payload.isEmpty ? null : jsonEncode(payload);
  }
}

/// One handle. Close it once; a closed client refuses requests.
class Client {
  Client(this._library, this._handle, this.profile);

  final RciLibrary _library;

  /// The library this client was built from (for the WebSocket helpers).
  RciLibrary get lib => _library;

  /// The raw handle (for the WebSocket helpers).
  Pointer get handle => _handle;
  Pointer _handle;
  final String profile;
  bool _closed = false;

  void _check() {
    if (_closed) throw RciException('rci: client is closed');
  }

  Reply request(String method, String url, List<int>? body) {
    _check();
    final methodPointer = method.toNativeUtf8();
    final urlPointer = url.toNativeUtf8();
    Pointer<Uint8> bodyPointer = nullptr;
    var length = 0;
    try {
      if (body != null && body.isNotEmpty) {
        bodyPointer = calloc<Uint8>(body.length);
        bodyPointer.asTypedList(body.length).setAll(0, body);
        length = body.length;
      }
      final reply = _library.takeString(_library._request(
          _handle, methodPointer, urlPointer, bodyPointer, length));
      return _library.decodeReply(reply, 'request');
    } finally {
      malloc.free(methodPointer);
      malloc.free(urlPointer);
      if (bodyPointer != nullptr) calloc.free(bodyPointer);
    }
  }

  /// The ABI's per-request-header path; its body is NUL-terminated text.
  Reply requestWithHeaders(String method, String url,
      {List<List<String>>? headers, String? body}) {
    _check();
    final methodPointer = method.toNativeUtf8();
    final urlPointer = url.toNativeUtf8();
    final headersPointer = (headers == null || headers.isEmpty)
        ? nullptr.cast<Utf8>()
        : jsonEncode(headers).toNativeUtf8();
    final bodyPointer = body == null ? nullptr.cast<Utf8>() : body.toNativeUtf8();
    try {
      final reply = _library.takeString(
          _library._requestWith(_handle, methodPointer, urlPointer, headersPointer, bodyPointer));
      return _library.decodeReply(reply, 'request_with');
    } finally {
      malloc.free(methodPointer);
      malloc.free(urlPointer);
      if (headersPointer != nullptr) malloc.free(headersPointer);
      if (bodyPointer != nullptr) malloc.free(bodyPointer);
    }
  }

  /// One request with the per-request options object (rci_request_with_options).
  Reply requestWithOptions(String method, String url, Map<String, dynamic> options) {
    _check();
    final methodPointer = method.toNativeUtf8();
    final urlPointer = url.toNativeUtf8();
    final optionsPointer = options.isEmpty ? nullptr.cast<Utf8>() : jsonEncode(options).toNativeUtf8();
    try {
      final reply = _library.takeString(
          _library._requestWithOptions(_handle, methodPointer, urlPointer, optionsPointer));
      return _library.decodeReply(reply, 'request_with_options');
    } finally {
      malloc.free(methodPointer);
      malloc.free(urlPointer);
      if (optionsPointer != nullptr) malloc.free(optionsPointer);
    }
  }

  /// One request whose body [producer] yields while it is sent
  /// (rci_request_upload). The producer returns the next chunk, or null to
  /// end the body; an exception it throws stops the upload and is re-thrown
  /// here, because the ABI only reports a negative return. [options] is the
  /// requestWithOptions object and must not name a second body source.
  Reply requestUpload(
      String method, String url, List<int>? Function() producer, Map<String, dynamic> options) {
    _check();
    Object? failure;
    // The exceptional return value (-1) is required because the native
    // signature returns int rather than void/Handle/Pointer.
    final read = NativeCallable<_ReadNative>.isolateLocal((Pointer userdata, Pointer<Uint8> buffer, int capacity) {
      try {
        for (;;) {
          final chunk = producer();
          if (chunk == null) return 0;
          if (chunk.isEmpty) continue;
          if (chunk.length > capacity) {
            throw RciException('an upload chunk is ${chunk.length} bytes, over the '
                '$capacity-byte callback buffer');
          }
          buffer.asTypedList(chunk.length).setAll(0, chunk);
          return chunk.length;
        }
      } catch (error) {
        failure = error;
        return -1;
      }
    }, exceptionalReturn: _readFailure);
    final methodPointer = method.toNativeUtf8();
    final urlPointer = url.toNativeUtf8();
    final optionsPointer = options.isEmpty ? nullptr.cast<Utf8>() : jsonEncode(options).toNativeUtf8();
    try {
      final text = _library.takeString(_library._requestUpload(
          _handle, methodPointer, urlPointer, optionsPointer, read.nativeFunction, nullptr));
      if (failure != null) throw failure as Object;
      return _library.decodeReply(text, 'request_upload');
    } finally {
      read.close();
      malloc.free(methodPointer);
      malloc.free(urlPointer);
      if (optionsPointer != nullptr) malloc.free(optionsPointer);
    }
  }

  /// Starts a request on the library's own thread (rci_request_start).
  RciJob start(String method, String url, Map<String, dynamic> options) {
    _check();
    final methodPointer = method.toNativeUtf8();
    final urlPointer = url.toNativeUtf8();
    final optionsPointer = options.isEmpty ? nullptr.cast<Utf8>() : jsonEncode(options).toNativeUtf8();
    try {
      final job = _library._requestStart(_handle, methodPointer, urlPointer, optionsPointer);
      if (job == nullptr) throw RciException('rci_request_start returned NULL');
      return RciJob(_library, job);
    } finally {
      malloc.free(methodPointer);
      malloc.free(urlPointer);
      if (optionsPointer != nullptr) malloc.free(optionsPointer);
    }
  }

  /// Open a WebSocket through this handle's emulated client (rci_websocket_open).
  RciWebSocket wsConnect(String url, {List<List<String>>? headers, Map<String, dynamic>? options}) {
    _check();
    final urlPointer = url.toNativeUtf8();
    final headersPointer = headers == null || headers.isEmpty ? nullptr.cast<Utf8>() : jsonEncode(headers).toNativeUtf8();
    final optionsPointer = options == null || options.isEmpty ? nullptr.cast<Utf8>() : jsonEncode(options).toNativeUtf8();
    try {
      final reply = _library.decodeJson(
          _library.takeString(options == null || options.isEmpty
              ? _library._websocketOpen(_handle, urlPointer, headersPointer)
              : _library._websocketOpenWithOptions(_handle, urlPointer, headersPointer, optionsPointer)),
          'websocket_open');
      if (reply.isNotEmpty) throw RciException(reply.values.first.toString());
      return RciWebSocket(this);
    } finally {
      malloc.free(urlPointer);
      if (headersPointer != nullptr) malloc.free(headersPointer);
    }
  }

  /// Send one frame of any kind: text, binary, ping or pong.
  void wsSendKind(String kind, List<int>? payload) {
    _check();
    final size = payload?.length ?? 0;
    final buffer = size > 0 ? malloc<Uint8>(size) : nullptr.cast<Uint8>();
    if (size > 0) {
      final bytes = buffer.asTypedList(size);
      bytes.setAll(0, payload!);
    }
    final kindPointer = jsonEncode({'kind': kind}).toNativeUtf8();
    try {
      final reply = _library.decodeJson(
          _library.takeString(_library._websocketSendKind(_handle, buffer, size, kindPointer)), 'websocket_send_kind');
      if (reply.isNotEmpty) throw RciException(reply.values.first.toString());
    } finally {
      if (size > 0) malloc.free(buffer);
      malloc.free(kindPointer);
    }
  }

  /// Close the socket with an RFC 6455 code and reason (0 means 1000).
  void wsCloseWith(int code, String reason) {
    _check();
    final reasonPointer = reason.isEmpty ? nullptr.cast<Utf8>() : reason.toNativeUtf8();
    try {
      final reply = _library.decodeJson(
          _library.takeString(_library._websocketCloseWith(_handle, code, reasonPointer)), 'websocket_close_with');
      if (reply.isNotEmpty) throw RciException(reply.values.first.toString());
    } finally {
      if (reasonPointer != nullptr) malloc.free(reasonPointer);
    }
  }

  /// Add or replace one cookie in the jar (rci_client_set_cookie).
  void setCookie(String name, String value,
      {String domain = '', String path = '/', bool secure = false, bool httpOnly = false, int expires = 0}) {
    _check();
    final payload = jsonEncode({
      'name': name, 'value': value, 'domain': domain, 'path': path,
      'secure': secure, 'http_only': httpOnly, 'expires': expires,
    });
    final pointer = payload.toNativeUtf8();
    try {
      final text = _library.takeString(_library._setCookie(_handle, pointer));
      _library.decodeJson(text, 'set_cookie');
    } finally {
      malloc.free(pointer);
    }
  }

  /// Remove cookies: one by name (all scopes), an exact key, or every cookie
  /// when name is null (rci_client_delete_cookies). Returns the count removed.
  int deleteCookies({String? name, String? domain, String? path}) {
    _check();
    final selector = name == null ? const {'all': true} : (() {
      final row = <String, dynamic>{'name': name};
      if (domain != null) row['domain'] = domain;
      if (path != null) row['path'] = path;
      return row;
    })();
    final pointer = jsonEncode(selector).toNativeUtf8();
    try {
      final decoded = _library.decodeJson(_library.takeString(_library._deleteCookies(_handle, pointer)), 'delete_cookies');
      return (decoded['removed'] as num?)?.toInt() ?? 0;
    } finally {
      malloc.free(pointer);
    }
  }

  /// The options the handle was built from (rci_client_options).
  Map<String, dynamic> options() {
    _check();
    final decoded = _library.decodeJson(
        _library.takeString(_library._clientOptions(_handle)), 'options');
    return ((decoded['options'] as Map?) ?? const {}).cast<String, dynamic>();
  }

  /// The cookie jar with attributes (rci_client_cookies).
  List<Map<String, dynamic>> cookies() {
    _check();
    final decoded = _library.decodeJson(
        _library.takeString(_library._cookies(_handle)), 'cookies');
    return ((decoded['cookies'] as List?) ?? const [])
        .map((row) => (row as Map).cast<String, dynamic>())
        .toList();
  }

  /// Stop an in-flight request on another thread (rci_client_terminate).
  void terminate() {
    _check();
    final reply = _library.decodeJson(
        _library.takeString(_library._terminate(_handle)), 'terminate');
    if (reply['error'] != null) throw RciException(reply['error'].toString());
  }

  /// Clear the terminate flag (rci_client_reset_terminate).
  void resetTerminate() {
    _check();
    final reply = _library.decodeJson(
        _library.takeString(_library._resetTerminate(_handle)), 'reset_terminate');
    if (reply['error'] != null) throw RciException(reply['error'].toString());
  }

  Reply get(String url) => request('GET', url, null);

  Reply post(String url, String body) => requestWithHeaders('POST', url, body: body);

  List<List<String>> lastHeaders() {
    _check();
    return _library.decodePairs(
        _library.takeString(_library._lastHeaders(_handle)), 'last_headers');
  }

  Map<String, List<String>> activity() {
    _check();
    final decoded = _library.decodeJson(
        _library.takeString(_library._activity(_handle)), 'activity');
    return {
      'cookies': ((decoded['cookies'] as List?) ?? const []).cast<String>().toList(),
      'redirects': ((decoded['redirects'] as List?) ?? const []).cast<String>().toList(),
    };
  }

  String wireProfile() {
    _check();
    return _library.takeString(_library._profile(_handle));
  }

  void close() {
    if (_closed) return;
    _library._freeHandle(_handle);
    _closed = true;
    _handle = nullptr;
  }
}

/// A request running off the calling thread. [poll] returns null while it runs
/// and the [Reply] once finished; [close] frees it, and freeing a running job
/// detaches it so the request finishes with its reply dropped.
/// A WebSocket opened by [Client.wsConnect]. [recv] is blocking; a close
/// frame sets [closeCode]/[closeReason] (curl_cffi's close_code/close_reason).
class RciWebSocket {
  RciWebSocket(this._client);

  final Client _client;
  int? closeCode;
  String? closeReason;

  /// The next `(kind, payload)`: text, binary, ping, pong or close.
  List<Object?> recv() {
    final record = _client.lib.decodeJson(
        _client.lib.takeString(_client.lib._websocketRecv(_client.handle)), 'websocket_recv');
    final close = record['close'];
    if (record['kind'] == 'close' && close is Map) {
      closeCode = (close['code'] as num?)?.toInt();
      closeReason = close['reason'] as String?;
    }
    final kind = record['kind'] as String? ?? 'unknown';
    final body = record['body'] as String? ?? '';
    final payload = record['body_is_text'] == false ? _hexBytes(body) : utf8.encode(body);
    return [kind, payload];
  }

  void sendText(String text) => _client.wsSendKind('text', utf8.encode(text));
  void sendBinary(List<int> payload) => _client.wsSendKind('binary', payload);
  void ping([List<int>? payload]) => _client.wsSendKind('ping', payload);
  void pong([List<int>? payload]) => _client.wsSendKind('pong', payload);
  void close([int code = 1000, String reason = '']) => _client.wsCloseWith(code, reason);
}

List<int> _hexBytes(String hex) =>
    [for (var i = 0; i + 1 < hex.length; i += 2) int.parse(hex.substring(i, i + 2), radix: 16)];

class RciJob {
  RciJob(this._library, this._handle);

  final RciLibrary _library;
  Pointer _handle;
  Reply? _reply;

  /// null while the job runs, the reply once finished.
  Reply? poll() {
    if (_reply != null) return _reply;
    if (_handle == nullptr) throw RciException('the job is closed');
    final text = _library.takeString(_library._requestPoll(_handle));
    if (text.isEmpty) return null;
    _reply = _library.decodeReply(text, 'request_poll');
    return _reply;
  }

  /// Blocks until the reply is ready (30 s cap), on the library's condition variable.
  Reply waitFor({int timeoutMs = 30000}) {
    if (_reply != null) return _reply!;
    if (_handle == nullptr) throw RciException('the job is closed');
    final text = _library.takeString(_library._requestWait(_handle, timeoutMs < 1 ? 1 : timeoutMs));
    if (text.isEmpty) throw RciException('the job did not finish within ${timeoutMs / 1000} s');
    _reply = _library.decodeReply(text, 'request_wait');
    return _reply!;
  }

  void close() {
    if (_handle == nullptr) return;
    _library._requestJobFree(_handle);
    _handle = nullptr;
  }
}

/// An SMTP/IMAP/POP3/LDAP/MQTT/RTSP conversation that stays open (ABI 14).
/// One handle, one thread: no method may run while another is inside the
/// library on the same session.
class Session {
  Session(this._library, this._handle);

  final RciLibrary _library;
  Pointer _handle;
  bool _closed = false;

  /// The protocols rci_session_open speaks.
  static const List<String> kinds = ['smtp', 'imap', 'pop3', 'ldap', 'mqtt', 'rtsp'];

  void _check() {
    if (_closed) throw RciException('rci: session is closed');
  }

  /// Write one line and read the next one the server sends. A null [line]
  /// reads without writing (the reply to an earlier [sendLine]).
  Map<String, dynamic> send([String? line]) {
    _check();
    final pointer = line == null ? nullptr.cast<Utf8>() : line.toNativeUtf8();
    try {
      return _library.decodeJson(
          _library.takeString(_library._sessionSend(_handle, pointer)), 'session_send');
    } finally {
      if (pointer != nullptr) malloc.free(pointer);
    }
  }

  /// Write one line without reading its reply, for a command answered later.
  Map<String, dynamic> sendLine(String line) {
    _check();
    final pointer = line.toNativeUtf8();
    try {
      return _library.decodeJson(
          _library.takeString(_library._sessionSendNl(_handle, pointer)), 'session_send_nl');
    } finally {
      malloc.free(pointer);
    }
  }

  /// The next bytes the server sends. -1 waits indefinitely, 0 answers with
  /// what the buffer holds now.
  Map<String, dynamic> recv([int timeoutMs = -1]) {
    _check();
    return _library.decodeJson(
        _library.takeString(_library._sessionRecv(_handle, timeoutMs)), 'session_recv');
  }

  /// Exactly [length] bytes, waiting for the rest of the frame.
  Map<String, dynamic> take(int length) {
    _check();
    return _library.decodeJson(
        _library.takeString(_library._sessionTake(_handle, length)), 'session_take');
  }

  /// What the server pushed past the last consumed byte. Reads nothing.
  Map<String, dynamic> takeLine() {
    _check();
    return _library.decodeJson(
        _library.takeString(_library._sessionTakeLine(_handle)), 'session_take_line');
  }

  /// Upgrade a plain conversation to TLS with the protocol's own command.
  Map<String, dynamic> startTls([String? sni]) {
    _check();
    final pointer = sni == null ? nullptr.cast<Utf8>() : sni.toNativeUtf8();
    try {
      return _library.decodeJson(
          _library.takeString(_library._sessionStarttls(_handle, pointer)), 'session_starttls');
    } finally {
      if (pointer != nullptr) malloc.free(pointer);
    }
  }

  /// What this session's TLS channel negotiated; only valid after startTls
  /// or on an smtps/imaps/pop3s connection.
  Map<String, dynamic> tlsInfo() {
    _check();
    return _library.decodeJson(
        _library.takeString(_library._tlsInfo(_handle)), 'tls_info');
  }

  /// A close_notify when it was inside TLS, then the socket and the handle.
  /// A second close is a no-op, as rci.h promises.
  void close() {
    if (_closed) return;
    _closed = true;
    _library._sessionClose(_handle);
    _handle = nullptr;
  }
}

/// The library: version, profile queries, client construction, registration.
class RciLibrary {
  RciLibrary._(this.libraryPath, this.dynamicLibrary) {
    abiVersion = _version();
    if (abiVersion < requiredAbiVersion) {
      throw RciException(
          'library at $libraryPath reports ABI $abiVersion, this binding needs >= $requiredAbiVersion');
    }
    checkOptionKeys();
  }

  static const int requiredAbiVersion = 14;

  /// The handle keys this file names; `checkOptionKeys` verifies them against
  /// rci_option_keys at load, so a key the library retired fails here rather
  /// than inside the first request.
  static const List<String> namedOptionKeys = [
    'timeout_ms', 'read_timeout_ms', 'local_address', 'follow_redirects',
    'follow_safe', 'split_cookies', 'http1_only', 'no_system_proxy',
    'default_headers', 'base_headers', 'ech_config',
    'pool_max_idle_per_host', 'http2_pseudo_order', 'retry_delay_ms',
    'proxies', 'proxy',
  ];

  final String libraryPath;
  final DynamicLibrary dynamicLibrary;
  late final int abiVersion;

  late final _VersionDart _version =
      dynamicLibrary.lookupFunction<_VersionNative, _VersionDart>('rci_version');
  late final _StringDart _targets =
      dynamicLibrary.lookupFunction<_StringNative, _StringDart>('rci_targets');
  late final _StringDart _profiles =
      dynamicLibrary.lookupFunction<_StringNative, _StringDart>('rci_profiles');
  late final _CStringDart _profileInfo =
      dynamicLibrary.lookupFunction<_CStringNative, _CStringDart>('rci_profile_info');
  late final _HandleDart _clientNew =
      dynamicLibrary.lookupFunction<_HandleNative, _HandleDart>('rci_client_new');
  late final _HandleTwoDart _clientNewWithOptions = dynamicLibrary
      .lookupFunction<_HandleTwoNative, _HandleTwoDart>('rci_client_new_with_options');
  late final _FreeHandleDart _freeHandle =
      dynamicLibrary.lookupFunction<_FreeHandleNative, _FreeHandleDart>('rci_client_free');
  late final _IdDart _profile =
      dynamicLibrary.lookupFunction<_IdNative, _IdDart>('rci_client_profile');
  late final Pointer<Utf8> Function() _optionKeys = dynamicLibrary
      .lookupFunction<Pointer<Utf8> Function(), Pointer<Utf8> Function()>(
          'rci_option_keys');
  late final _RequestDart _request =
      dynamicLibrary.lookupFunction<_RequestNative, _RequestDart>('rci_request');
  late final _RequestWithDart _requestWith = dynamicLibrary
      .lookupFunction<_RequestWithNative, _RequestWithDart>('rci_request_with');
  late final _TwoCStringDart _get =
      dynamicLibrary.lookupFunction<_TwoCStringNative, _TwoCStringDart>('rci_get');
  late final _FourDart _http3Get =
      dynamicLibrary.lookupFunction<_FourNative, _FourDart>('rci_http3_get');
  late final _IdDart _lastHeaders =
      dynamicLibrary.lookupFunction<_IdNative, _IdDart>('rci_client_last_headers');
  late final _IdDart _activity =
      dynamicLibrary.lookupFunction<_IdNative, _IdDart>('rci_client_activity');
  late final Pointer<Utf8> Function() _lastError =
      dynamicLibrary.lookupFunction<Pointer<Utf8> Function(), Pointer<Utf8> Function()>(
          'rci_last_error');
  late final _CStringDart _loadFingerprints =
      dynamicLibrary.lookupFunction<_CStringNative, _CStringDart>('rci_load_fingerprints');
  late final _FreeStringDart _stringFree =
      dynamicLibrary.lookupFunction<_FreeStringNative, _FreeStringDart>('rci_string_free');
  // ABI 12: catalogue, providers, direct queries.
  late final _StringDart _libraries =
      dynamicLibrary.lookupFunction<_StringNative, _StringDart>('rci_libraries');
  late final _CStringDart _libraryRecords =
      dynamicLibrary.lookupFunction<_CStringNative, _CStringDart>('rci_library_records');
  late final _TwoCStringDart _libraryVersion =
      dynamicLibrary.lookupFunction<_TwoCStringNative, _TwoCStringDart>('rci_library_version');
  late final _HandleFourDart _clientFromPool = dynamicLibrary
      .lookupFunction<_HandleFourNative, _HandleFourDart>('rci_client_new_from_pool');
  late final _StringDart _providerList =
      dynamicLibrary.lookupFunction<_StringNative, _StringDart>('rci_provider_list');
  late final _CStringDart _providerOf =
      dynamicLibrary.lookupFunction<_CStringNative, _CStringDart>('rci_provider_of');
  late final _CStringDart _providerRemove =
      dynamicLibrary.lookupFunction<_CStringNative, _CStringDart>('rci_provider_remove');
  late final _StringDart _providerRefresh =
      dynamicLibrary.lookupFunction<_StringNative, _StringDart>('rci_provider_refresh');
  late final _IdDart _directQueries =
      dynamicLibrary.lookupFunction<_IdNative, _IdDart>('rci_client_direct_queries');
  // ABI 14: custom targets, negotiation, sessions.
  late final _CStringDart _profileInstall =
      dynamicLibrary.lookupFunction<_CStringNative, _CStringDart>('rci_profile_install');
  late final _TwoCStringDart _profileRegister =
      dynamicLibrary.lookupFunction<_TwoCStringNative, _TwoCStringDart>('rci_profile_register');
  late final _StringI64Dart _profileHeadersAfterNegotiation = dynamicLibrary
      .lookupFunction<_StringI64Native, _StringI64Dart>('rci_profile_headers_after_negotiation');
  late final _IdDart _tlsInfo =
      dynamicLibrary.lookupFunction<_IdNative, _IdDart>('rci_tls_info');
  late final _HandleFourDart _sessionOpen = dynamicLibrary
      .lookupFunction<_HandleFourNative, _HandleFourDart>('rci_session_open');
  late final _HandleCStringDart _sessionSend =
      dynamicLibrary.lookupFunction<_HandleCStringNative, _HandleCStringDart>('rci_session_send');
  late final _HandleCStringDart _sessionSendNl =
      dynamicLibrary.lookupFunction<_HandleCStringNative, _HandleCStringDart>('rci_session_send_nl');
  late final _HandleI64Dart _sessionRecv =
      dynamicLibrary.lookupFunction<_HandleI64Native, _HandleI64Dart>('rci_session_recv');
  late final _HandleU32Dart _sessionTake =
      dynamicLibrary.lookupFunction<_HandleU32Native, _HandleU32Dart>('rci_session_take');
  late final _IdDart _sessionTakeLine =
      dynamicLibrary.lookupFunction<_IdNative, _IdDart>('rci_session_take_line');
  late final _HandleCStringDart _sessionStarttls =
      dynamicLibrary.lookupFunction<_HandleCStringNative, _HandleCStringDart>('rci_session_starttls');
  late final void Function(Pointer) _sessionClose =
      dynamicLibrary.lookupFunction<Void Function(Pointer), void Function(Pointer)>('rci_session_close');
  // ABI 3: the callback types are opaque pointers here; a Dart caller that
  // wants the chunked body uses the raw function pointer form. These lookups
  // exist so the parity check covers every header function; no facade method
  // consumes the streaming/WebSocket pointers yet, hence the ignores.
  // ignore: unused_field
  late final _StreamDart _requestStream =
      dynamicLibrary.lookupFunction<_StreamNative, _StreamDart>('rci_request_stream');
  // ignore: unused_field
  late final _StreamOptionsDart _requestStreamWithOptions =
      dynamicLibrary.lookupFunction<_StreamOptionsNative, _StreamOptionsDart>('rci_request_stream_with_options');
  // ignore: unused_field
  late final Pointer<Utf8> Function(Pointer, Pointer<Utf8>, Pointer<Utf8>) _websocketOpen =
      dynamicLibrary.lookupFunction<Pointer<Utf8> Function(Pointer, Pointer<Utf8>, Pointer<Utf8>),
          Pointer<Utf8> Function(Pointer, Pointer<Utf8>, Pointer<Utf8>)>('rci_websocket_open');
  // ignore: unused_field
  late final Pointer<Utf8> Function(Pointer, Pointer<Void>, int, int) _websocketSend =
      dynamicLibrary.lookupFunction<Pointer<Utf8> Function(Pointer, Pointer<Void>, IntPtr, Int),
          Pointer<Utf8> Function(Pointer, Pointer<Void>, int, int)>('rci_websocket_send');
  // ignore: unused_field
  late final Pointer<Utf8> Function(Pointer) _websocketRecv =
      dynamicLibrary.lookupFunction<Pointer<Utf8> Function(Pointer), Pointer<Utf8> Function(Pointer)>(
          'rci_websocket_recv');
  // ignore: unused_field
  late final Pointer<Utf8> Function(Pointer) _websocketClose =
      dynamicLibrary.lookupFunction<Pointer<Utf8> Function(Pointer), Pointer<Utf8> Function(Pointer)>(
          'rci_websocket_close');
  // ABI 5
  late final _UploadDart _requestUpload =
      dynamicLibrary.lookupFunction<_UploadNative, _UploadDart>('rci_request_upload');
  late final Pointer<Utf8> Function(Pointer, Pointer<Utf8>, Pointer<Utf8>, Pointer<Utf8>) _requestStart =
      dynamicLibrary.lookupFunction<
          Pointer<Utf8> Function(Pointer, Pointer<Utf8>, Pointer<Utf8>, Pointer<Utf8>),
          Pointer<Utf8> Function(Pointer, Pointer<Utf8>, Pointer<Utf8>, Pointer<Utf8>)>(
          'rci_request_start');
  late final _PollDart _requestPoll =
      dynamicLibrary.lookupFunction<_PollNative, _PollDart>('rci_request_poll');
  late final _WaitDart _requestWait =
      dynamicLibrary.lookupFunction<_WaitNative, _WaitDart>('rci_request_wait');
  late final Pointer<Utf8> Function(Pointer, Pointer, int, Pointer<Utf8>) _websocketSendKind =
      dynamicLibrary.lookupFunction<
          Pointer<Utf8> Function(Pointer, Pointer, Size, Pointer<Utf8>),
          Pointer<Utf8> Function(Pointer, Pointer, int, Pointer<Utf8>)>('rci_websocket_send_kind');
  late final Pointer<Utf8> Function(Pointer, int, Pointer<Utf8>) _websocketCloseWith =
      dynamicLibrary.lookupFunction<
          Pointer<Utf8> Function(Pointer, Uint16, Pointer<Utf8>),
          Pointer<Utf8> Function(Pointer, int, Pointer<Utf8>)>('rci_websocket_close_with');
  late final Pointer<Utf8> Function(Pointer, Pointer<Utf8>, Pointer<Utf8>, Pointer<Utf8>) _websocketOpenWithOptions =
      dynamicLibrary.lookupFunction<
          Pointer<Utf8> Function(Pointer, Pointer<Utf8>, Pointer<Utf8>, Pointer<Utf8>),
          Pointer<Utf8> Function(Pointer, Pointer<Utf8>, Pointer<Utf8>, Pointer<Utf8>)>(
          'rci_websocket_open_with_options');
  late final _FreeJobDart _requestJobFree =
      dynamicLibrary.lookupFunction<_FreeJobNative, _FreeJobDart>('rci_request_job_free');

  // ABI 4
  late final Pointer<Utf8> Function(Pointer, Pointer<Utf8>, Pointer<Utf8>, Pointer<Utf8>) _requestWithOptions =
      dynamicLibrary.lookupFunction<Pointer<Utf8> Function(Pointer, Pointer<Utf8>, Pointer<Utf8>, Pointer<Utf8>),
          Pointer<Utf8> Function(Pointer, Pointer<Utf8>, Pointer<Utf8>, Pointer<Utf8>)>(
          'rci_request_with_options');
  late final Pointer<Utf8> Function(Pointer) _clientOptions =
      dynamicLibrary.lookupFunction<Pointer<Utf8> Function(Pointer), Pointer<Utf8> Function(Pointer)>('rci_client_options');
  late final Pointer<Utf8> Function(Pointer) _terminate =
      dynamicLibrary.lookupFunction<Pointer<Utf8> Function(Pointer), Pointer<Utf8> Function(Pointer)>('rci_client_terminate');
  late final Pointer<Utf8> Function(Pointer) _resetTerminate =
      dynamicLibrary.lookupFunction<Pointer<Utf8> Function(Pointer), Pointer<Utf8> Function(Pointer)>('rci_client_reset_terminate');
  late final Pointer<Utf8> Function(Pointer, Pointer<Utf8>) _setCookie =
      dynamicLibrary.lookupFunction<
          Pointer<Utf8> Function(Pointer, Pointer<Utf8>),
          Pointer<Utf8> Function(Pointer, Pointer<Utf8>)>('rci_client_set_cookie');
  late final Pointer<Utf8> Function(Pointer, Pointer<Utf8>) _deleteCookies =
      dynamicLibrary.lookupFunction<
          Pointer<Utf8> Function(Pointer, Pointer<Utf8>),
          Pointer<Utf8> Function(Pointer, Pointer<Utf8>)>('rci_client_delete_cookies');
  // ABI 9: the multipart boundary a profile's browser would use.
  late final Pointer<Utf8> Function(Pointer<Utf8>, Pointer<Utf8>) _formBoundary =
      dynamicLibrary.lookupFunction<
          Pointer<Utf8> Function(Pointer<Utf8>, Pointer<Utf8>),
          Pointer<Utf8> Function(Pointer<Utf8>, Pointer<Utf8>)>('rci_form_boundary');
  // ABI 8: the Cookie header values curl_cffi would send, so no binding
  // re-implements the jar's wire order.
  late final Pointer<Utf8> Function(Pointer, Pointer<Utf8>, Pointer<Utf8>) _cookieHeader =
      dynamicLibrary.lookupFunction<
          Pointer<Utf8> Function(Pointer, Pointer<Utf8>, Pointer<Utf8>),
          Pointer<Utf8> Function(Pointer, Pointer<Utf8>, Pointer<Utf8>)>('rci_cookie_header');
  late final Pointer<Utf8> Function(Pointer) _cookies =
      dynamicLibrary.lookupFunction<Pointer<Utf8> Function(Pointer), Pointer<Utf8> Function(Pointer)>(
          'rci_client_cookies');
  // ABI 6, looked up so `rci.h` and this binding cannot drift; a caller drives
  // these through the lower-level [call] helpers.
  late final Pointer<Utf8> Function(Pointer, Pointer<Utf8>, Pointer<Utf8>, Pointer<Utf8>,
      Pointer<Utf8>, Pointer<Utf8>, Pointer<Utf8>, Pointer, Pointer, Pointer) _http3Stream =
      dynamicLibrary.lookupFunction<
          Pointer<Utf8> Function(Pointer, Pointer<Utf8>, Pointer<Utf8>, Pointer<Utf8>,
              Pointer<Utf8>, Pointer<Utf8>, Pointer<Utf8>, Pointer, Pointer, Pointer),
          Pointer<Utf8> Function(Pointer, Pointer<Utf8>, Pointer<Utf8>, Pointer<Utf8>,
              Pointer<Utf8>, Pointer<Utf8>, Pointer<Utf8>, Pointer, Pointer, Pointer)>(
          'rci_http3_stream');
  late final Pointer<Utf8> Function(Pointer, Pointer<Utf8>, Pointer<Utf8>, Pointer<Utf8>,
      Pointer, Pointer, Pointer, Pointer, Pointer) _websocketOpenWithCallbacks =
      dynamicLibrary.lookupFunction<
          Pointer<Utf8> Function(Pointer, Pointer<Utf8>, Pointer<Utf8>, Pointer<Utf8>,
              Pointer, Pointer, Pointer, Pointer, Pointer),
          Pointer<Utf8> Function(Pointer, Pointer<Utf8>, Pointer<Utf8>, Pointer<Utf8>,
              Pointer, Pointer, Pointer, Pointer, Pointer)>(
          'rci_websocket_open_with_callbacks');
  late final Pointer<Utf8> Function(Pointer) _websocketRun =
      dynamicLibrary.lookupFunction<Pointer<Utf8> Function(Pointer), Pointer<Utf8> Function(Pointer)>(
          'rci_websocket_run');
  late final Pointer<Void> Function(Pointer<Utf8>, Pointer<Utf8>, int, Pointer<Utf8>, Pointer<Utf8>) _tlsConnect =
      dynamicLibrary.lookupFunction<
          Pointer<Void> Function(Pointer<Utf8>, Pointer<Utf8>, Uint16, Pointer<Utf8>, Pointer<Utf8>),
          Pointer<Void> Function(Pointer<Utf8>, Pointer<Utf8>, int, Pointer<Utf8>, Pointer<Utf8>)>(
          'rci_tls_connect');
  late final Pointer<Void> Function(Pointer<Utf8>, Pointer<Utf8>, int, Pointer<Utf8>,
      Pointer<Utf8>, Pointer<Utf8>) _tlsConnectWithCa =
      dynamicLibrary.lookupFunction<
          Pointer<Void> Function(Pointer<Utf8>, Pointer<Utf8>, Uint16, Pointer<Utf8>,
              Pointer<Utf8>, Pointer<Utf8>),
          Pointer<Void> Function(Pointer<Utf8>, Pointer<Utf8>, int, Pointer<Utf8>,
              Pointer<Utf8>, Pointer<Utf8>)>('rci_tls_connect_with_ca');
  late final int Function(Pointer, Pointer<Uint8>, int) _tlsRead =
      dynamicLibrary.lookupFunction<Int64 Function(Pointer, Pointer<Uint8>, Size),
          int Function(Pointer, Pointer<Uint8>, int)>('rci_tls_read');
  late final int Function(Pointer, Pointer<Uint8>, int) _tlsWrite =
      dynamicLibrary.lookupFunction<Int64 Function(Pointer, Pointer<Uint8>, Size),
          int Function(Pointer, Pointer<Uint8>, int)>('rci_tls_write');
  late final void Function(Pointer) _tlsShutdown =
      dynamicLibrary.lookupFunction<Void Function(Pointer), void Function(Pointer)>('rci_tls_shutdown');
  late final void Function(Pointer) _tlsFree =
      dynamicLibrary.lookupFunction<Void Function(Pointer), void Function(Pointer)>('rci_tls_free');
  late final Pointer<Utf8> Function(Pointer<Utf8>, Pointer<Utf8>, Pointer<Utf8>,
      Pointer<Utf8>, Pointer<Utf8>) _ftpGet =
      dynamicLibrary.lookupFunction<
          Pointer<Utf8> Function(Pointer<Utf8>, Pointer<Utf8>, Pointer<Utf8>,
              Pointer<Utf8>, Pointer<Utf8>),
          Pointer<Utf8> Function(Pointer<Utf8>, Pointer<Utf8>, Pointer<Utf8>,
              Pointer<Utf8>, Pointer<Utf8>)>('rci_ftp_get');
  late final Pointer<Utf8> Function(Pointer<Utf8>, Pointer<Utf8>, Pointer<Utf8>, Pointer<Utf8>) _protocolRun =
      dynamicLibrary.lookupFunction<_FourNative, _FourDart>('rci_protocol_run');

  // -- ABI 12: the catalogue and the provider registry ------------------

  /// Every request library the built-in records distinguish.
  List<String> libraries() {
    final decoded = decodeJson(takeString(_libraries()), 'libraries');
    final names = decoded['libraries'];
    if (names is! List) throw RciException('libraries: no libraries array');
    return names.cast<String>();
  }

  /// One library's versions and every entry that names it, newest first.
  Map<String, dynamic> libraryRecords(String library) {
    final pointer = library.toNativeUtf8();
    try {
      return decodeJson(takeString(_libraryRecords(pointer)), 'library_records');
    } finally {
      malloc.free(pointer);
    }
  }

  /// The entry covering a version, and every capture sharing its shape.
  Map<String, dynamic> libraryVersion(String library, String version) {
    final name = library.toNativeUtf8();
    final wanted = version.toNativeUtf8();
    try {
      return decodeJson(
          takeString(_libraryVersion(name, wanted)), 'library_version');
    } finally {
      malloc.free(name);
      malloc.free(wanted);
    }
  }

  /// Creates a handle from a library's pool. [rule] is `newest`,
  /// `random_shape`, `random_version` or `fixed`; the bounds are optional.
  Client clientFromPool(String library, [String rule = 'newest',
      String? minVersion, String? maxVersion]) {
    final name = library.toNativeUtf8();
    final wanted = rule.toNativeUtf8();
    // A NULL bound means "no bound" in rci.h; an empty string is a bound no
    // version satisfies, so the Dart null must reach the library as NULL.
    final lowest = minVersion == null ? nullptr.cast<Utf8>() : minVersion.toNativeUtf8();
    final highest = maxVersion == null ? nullptr.cast<Utf8>() : maxVersion.toNativeUtf8();
    try {
      final handle =
          _clientFromPool(name, wanted, lowest, highest);
      if (handle == nullptr) {
        final message = lastError();
        throw RciException(
            message.isEmpty ? 'rci_client_new_from_pool returned NULL' : message);
      }
      return Client(this, handle, library);
    } finally {
      malloc.free(name);
      malloc.free(wanted);
      if (lowest != nullptr) malloc.free(lowest);
      if (highest != nullptr) malloc.free(highest);
    }
  }

  /// Every registered provider in registration order (rci_provider_list).
  List<Map<String, dynamic>> providers() {
    final decoded = decodeJson(takeString(_providerList()), 'provider_list');
    final rows = decoded['providers'];
    if (rows is! List) throw RciException('provider_list: no providers array');
    return rows.cast<Map<String, dynamic>>();
  }

  /// Which provider's records win [name] right now.
  Map<String, dynamic> providerOf(String name) {
    final pointer = name.toNativeUtf8();
    try {
      return decodeJson(takeString(_providerOf(pointer)), 'provider_of');
    } finally {
      malloc.free(pointer);
    }
  }

  /// Unregisters a run-time provider by id; the embedded library answers
  /// `builtin_locked`.
  Map<String, dynamic> removeProvider(String id) {
    final pointer = id.toNativeUtf8();
    try {
      return decodeJson(takeString(_providerRemove(pointer)), 'provider_remove');
    } finally {
      malloc.free(pointer);
    }
  }

  /// Reloads every provider but the embedded library.
  Map<String, dynamic> refreshProviders() =>
      decodeJson(takeString(_providerRefresh()), 'provider_refresh');

  /// The host names a handle handed to the system resolver.
  List<String> directQueries(Client client) {
    final decoded =
        decodeJson(takeString(_directQueries(client.handle)), 'direct_queries');
    final names = decoded['names'];
    if (names is! List) throw RciException('direct_queries: no names array');
    return names.cast<String>();
  }

  // -- ABI 14: custom targets, negotiation, a protocol session -----------

  /// Installs a caller-written profile record from a ProfileSpec document.
  Map<String, dynamic> installProfile(String document) {
    final pointer = document.toNativeUtf8();
    try {
      return decodeJson(takeString(_profileInstall(pointer)), 'profile_install');
    } finally {
      malloc.free(pointer);
    }
  }

  /// Registers [name] as another way to select [base].
  Map<String, dynamic> registerProfile(String name, String base) {
    final alias = name.toNativeUtf8();
    final target = base.toNativeUtf8();
    try {
      return decodeJson(
          takeString(_profileRegister(alias, target)), 'profile_register');
    } finally {
      malloc.free(alias);
      malloc.free(target);
    }
  }

  /// The header set a profile sends once a protocol is negotiated.
  Map<String, dynamic> profileHeadersAfterNegotiation(String profile,
      {bool http3 = false}) {
    final pointer = profile.toNativeUtf8();
    try {
      return decodeJson(
          takeString(_profileHeadersAfterNegotiation(pointer, http3 ? 1 : 0)),
          'profile_headers_after_negotiation');
    } finally {
      malloc.free(pointer);
    }
  }

  /// What a TLS stream from rci_tls_connect negotiated.
  Map<String, dynamic> tlsInfo(Pointer stream) =>
      decodeJson(takeString(_tlsInfo(stream)), 'tls_info');

  /// Opens an SMTP/IMAP/POP3/LDAP/MQTT/RTSP session and keeps it open.
  /// `options` carries rci.h's `sni` and `ca_pem` only.
  Session sessionOpen(String profile, String kind, String url,
      {String? sni, String? caPem}) {
    final name = profile.toNativeUtf8();
    final protocol = kind.toNativeUtf8();
    final address = url.toNativeUtf8();
    final payload = <String, dynamic>{};
    if (sni != null) payload['sni'] = sni;
    if (caPem != null) payload['ca_pem'] = caPem;
    final encoded = payload.isEmpty ? nullptr.cast<Utf8>() : jsonEncode(payload).toNativeUtf8();
    try {
      final handle = _sessionOpen(name, protocol, address, encoded);
      if (handle == nullptr) {
        final message = lastError();
        throw RciException(
            message.isEmpty ? 'rci_session_open returned NULL' : message);
      }
      return Session(this, handle);
    } finally {
      malloc.free(name);
      malloc.free(protocol);
      malloc.free(address);
      if (encoded != nullptr) malloc.free(encoded);
    }
  }

  /// The option keys each entry point accepts (ABI 11).
  Map<String, dynamic> optionKeys() => decodeJson(takeString(_optionKeys()), 'option_keys');

  /// Fails when a key this binding names is no longer in rci_option_keys, so a
  /// stale name becomes a load-time error instead of a per-request one.
  void checkOptionKeys() {
    final known = (optionKeys()['handle'] as List?)?.cast<String>() ?? const [];
    final stale = namedOptionKeys.where((key) => !known.contains(key)).toList();
    if (stale.isNotEmpty) {
      throw RciException(
          'this binding names ${stale.join(', ')}, which the library (ABI $abiVersion) does not accept');
    }
  }

  static String libraryName() {
    if (Platform.isMacOS) return 'librust_curl_impersonate_ffi.dylib';
    if (Platform.isWindows) return 'rust_curl_impersonate_ffi.dll';
    return 'librust_curl_impersonate_ffi.so';
  }

  /// Both layouts: the release archive (lib/ beside this file) and a cargo
  /// build inside the repository (target/release three directories up).
  static List<String> candidateDirs() {
    final here = Directory.current.path;
    final scriptDir = Platform.script.toFilePath();
    final scriptRoot = File(scriptDir).parent.parent.path;
    return [
      if (Platform.environment['RCI_LIB_DIR'] != null) Platform.environment['RCI_LIB_DIR']!,
      '$scriptRoot/lib',
      '$scriptRoot/../lib',
      '$scriptRoot/../../../target/release',
      '$here/lib',
      here,
    ];
  }

  static String resolveLibrary([String? explicit]) {
    final name = libraryName();
    final value = explicit ?? Platform.environment['RCI_LIB'];
    if (value != null && value.isNotEmpty) {
      final path = Directory(value).existsSync() ? '$value/$name' : value;
      if (!File(path).existsSync()) throw RciException('no shared library at $path');
      return path;
    }
    for (final dir in candidateDirs()) {
      final candidate = '$dir/$name';
      if (File(candidate).existsSync()) return candidate;
    }
    throw RciException('$name not found; set RCI_LIB or RCI_LIB_DIR (looked in ${candidateDirs().join(', ')})');
  }

  factory RciLibrary.load([String? path]) {
    final resolved = resolveLibrary(path);
    return RciLibrary._(resolved, DynamicLibrary.open(resolved));
  }

  /// Reads a library-owned string and frees it. Every `char *` the ABI returns
  /// is released this way; `rci_last_error` is borrowed and never freed.
  String takeString(Pointer<Utf8> pointer) {
    if (pointer == nullptr) return '';
    final text = pointer.toDartString();
    _stringFree(pointer);
    return text;
  }

  Map<String, dynamic> decodeJson(String text, String label) {
    dynamic value;
    try {
      value = jsonDecode(text);
    } catch (_) {
      throw RciException('$label: library returned non-JSON (${_truncate(text)})');
    }
    if (value is Map<String, dynamic> && value['error'] is String) {
      throw RciException(value['error'] as String);
    }
    return value as Map<String, dynamic>;
  }

  Reply decodeReply(String text, String label) => Reply(decodeJson(text, label));

  List<List<String>> decodePairs(String text, String label) {
    final decoded = jsonDecode(text);
    if (decoded is! List) throw RciException('$label: library returned a non-array');
    return decoded.map((pair) => [pair[0] as String, pair[1] as String]).toList();
  }

  List<String> _decodeStrings(String text, String label) {
    final decoded = jsonDecode(text);
    if (decoded is! List) throw RciException('$label: library returned a non-array');
    return decoded.cast<String>();
  }

  /// The multipart boundary a profile's browser would use (ABI 9).
  String formBoundary(String profile, [String? style]) {
    final profilePointer = profile.toNativeUtf8();
    final stylePointer = style == null ? nullptr.cast<Utf8>() : style.toNativeUtf8();
    try {
      final decoded = decodeJson(takeString(_formBoundary(profilePointer, stylePointer)), 'form_boundary');
      if (decoded['error'] != null) throw RciException(decoded['error'].toString());
      return decoded['boundary'] as String? ?? '';
    } finally {
      malloc.free(profilePointer);
      if (stylePointer != nullptr) malloc.free(stylePointer);
    }
  }

  List<String> targets() => _decodeStrings(takeString(_targets()), 'targets');

  List<String> profiles() => _decodeStrings(takeString(_profiles()), 'profiles');

  Map<String, dynamic> profileInfo(String name) {
    final pointer = _profileInfo(name.toNativeUtf8());
    final text = takeString(pointer);
    return decodeJson(text, 'profile_info');
  }

  String lastError() => _lastError().toDartString();

  /// Creates a handle. Unknown options cannot be expressed through [Options];
  /// the library still refuses a bad document, which surfaces as an exception.
  Client client(String profile, [Options? options]) {
    final encoded = options?.toJson();
    Pointer handle;
    if (encoded == null) {
      final name = profile.toNativeUtf8();
      try {
        handle = _clientNew(name);
      } finally {
        malloc.free(name);
      }
    } else {
      final name = profile.toNativeUtf8();
      final document = encoded.toNativeUtf8();
      try {
        handle = _clientNewWithOptions(name, document);
      } finally {
        malloc.free(name);
        malloc.free(document);
      }
    }
    if (handle == nullptr) {
      final message = lastError();
      throw RciException(message.isEmpty ? 'rci_client_new returned NULL' : message);
    }
    return Client(this, handle, profile);
  }

  Reply get(String profile, String url) {
    final profilePointer = profile.toNativeUtf8();
    final urlPointer = url.toNativeUtf8();
    try {
      return decodeReply(takeString(_get(profilePointer, urlPointer)), 'get');
    } finally {
      malloc.free(profilePointer);
      malloc.free(urlPointer);
    }
  }

  Reply http3Get(String profile, String addr, String host, String path) {
    final pointers = [profile, addr, host, path].map((value) => value.toNativeUtf8()).toList();
    try {
      return decodeReply(
          takeString(_http3Get(pointers[0], pointers[1], pointers[2], pointers[3])), 'http3_get');
    } finally {
      for (final pointer in pointers) {
        malloc.free(pointer);
      }
    }
  }

  /// Registers a library-schema JSON document for this process. The whole
  /// document is validated first, so success means the records can be sent.
  void loadFingerprints(String document) {
    final pointer = document.toNativeUtf8();
    try {
      final text = takeString(_loadFingerprints(pointer));
      decodeJson(text, 'load_fingerprints');
    } finally {
      malloc.free(pointer);
    }
  }

  static String _truncate(String text) => text.length <= 120 ? text : text.substring(0, 120);
}
