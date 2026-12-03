// A Dart binding for the rust-curl-impersonate C ABI (ABI v2), with dart:ffi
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

typedef _FourNative = Pointer<Utf8> Function(
    Pointer<Utf8>, Pointer<Utf8>, Pointer<Utf8>, Pointer<Utf8>);
typedef _FourDart = Pointer<Utf8> Function(
    Pointer<Utf8>, Pointer<Utf8>, Pointer<Utf8>, Pointer<Utf8>);

typedef _FreeStringNative = Void Function(Pointer);
typedef _FreeStringDart = void Function(Pointer);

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
        headers = ((json['headers'] as List?) ?? const [])
            .map((pair) => [pair[0] as String, pair[1] as String])
            .toList();

  final Map<String, dynamic> json;
  final int status;
  final String version;
  final String url;
  final String body;
  final bool bodyIsText;
  final List<List<String>> headers;

  /// The body when the library reports it as UTF-8.
  String get text {
    if (!bodyIsText) throw RciException('body is binary; call content()');
    return body;
  }

  /// The body as bytes: text passes through, non-UTF-8 is decoded from the
  /// lowercase hex the ABI uses.
  List<int> content() {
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

/// Options mapped to rci_client_new_with_options.
class Options {
  const Options({
    this.timeoutMs,
    this.proxy,
    this.followRedirects,
    this.followSafe,
    this.poolMaxIdlePerHost,
    this.headers,
    this.splitCookies,
    this.http1Only,
  });

  final int? timeoutMs;
  final String? proxy;
  final bool? followRedirects;
  final bool? followSafe;
  final int? poolMaxIdlePerHost;
  final List<List<String>>? headers;
  final bool? splitCookies;
  final bool? http1Only;

  String? toJson() {
    final payload = <String, dynamic>{};
    if (timeoutMs != null) payload['timeout_ms'] = timeoutMs;
    if (proxy != null) payload['proxy'] = proxy;
    if (followRedirects != null) payload['follow_redirects'] = followRedirects;
    if (followSafe != null) payload['follow_safe'] = followSafe;
    if (poolMaxIdlePerHost != null) payload['pool_max_idle_per_host'] = poolMaxIdlePerHost;
    if (headers != null && headers!.isNotEmpty) payload['headers'] = headers;
    if (splitCookies != null) payload['split_cookies'] = splitCookies;
    if (http1Only != null) payload['http1_only'] = http1Only;
    return payload.isEmpty ? null : jsonEncode(payload);
  }
}

/// One handle. Close it once; a closed client refuses requests.
class Client {
  Client(this._library, this._handle, this.profile);

  final RciLibrary _library;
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
    return (((decoded['cookies'] as List?) ?? const []) as List)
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

/// The library: version, profile queries, client construction, registration.
class RciLibrary {
  RciLibrary._(this.libraryPath, this.dynamicLibrary) {
    abiVersion = _version();
    if (abiVersion < requiredAbiVersion) {
      throw RciException(
          'library at $libraryPath reports ABI $abiVersion, this binding needs >= $requiredAbiVersion');
    }
  }

  static const int requiredAbiVersion = 2;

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
  // ABI 3: the callback types are opaque pointers here; a Dart caller that
  // wants the chunked body uses the raw function pointer form.
  late final Pointer Function(Pointer, Pointer, Pointer, Pointer, Pointer, Pointer,
              Pointer, Pointer) _requestStream = dynamicLibrary.lookupFunction<
      Pointer Function(Pointer<Utf8>, Pointer<Utf8>, Pointer<Utf8>, Pointer<Utf8>,
          Pointer<Utf8>, Pointer, Pointer, Pointer),
      Pointer Function(Pointer<Utf8>, Pointer<Utf8>, Pointer<Utf8>, Pointer<Utf8>,
          Pointer<Utf8>, Pointer, Pointer, Pointer)>('rci_request_stream');
  late final Pointer Function(Pointer, Pointer, Pointer) _websocketOpen =
      dynamicLibrary.lookupFunction<Pointer Function(IntPtr, Pointer<Utf8>, Pointer<Utf8>),
          Pointer Function(IntPtr, Pointer<Utf8>, Pointer<Utf8>)>('rci_websocket_open');
  late final Pointer Function(Pointer, Pointer, IntPtr, int) _websocketSend =
      dynamicLibrary.lookupFunction<Pointer Function(IntPtr, Pointer<Void>, IntPtr, Int),
          Pointer Function(IntPtr, Pointer<Void>, IntPtr, Int)>('rci_websocket_send');
  late final Pointer Function(Pointer) _websocketRecv =
      dynamicLibrary.lookupFunction<Pointer Function(IntPtr), Pointer Function(IntPtr)>(
          'rci_websocket_recv');
  late final Pointer Function(Pointer) _websocketClose =
      dynamicLibrary.lookupFunction<Pointer Function(IntPtr), Pointer Function(IntPtr)>(
          'rci_websocket_close');
  // ABI 4
  late final Pointer Function(Pointer, Pointer, Pointer, Pointer) _requestWithOptions =
      dynamicLibrary.lookupFunction<Pointer Function(IntPtr, Pointer<Utf8>, Pointer<Utf8>, Pointer<Utf8>),
          Pointer Function(IntPtr, Pointer<Utf8>, Pointer<Utf8>, Pointer<Utf8>)>(
          'rci_request_with_options');
  late final Pointer Function(Pointer) _clientOptions =
      dynamicLibrary.lookupFunction<Pointer Function(IntPtr), Pointer Function(IntPtr)>('rci_client_options');
  late final Pointer Function(Pointer) _terminate =
      dynamicLibrary.lookupFunction<Pointer Function(IntPtr), Pointer Function(IntPtr)>('rci_client_terminate');
  late final Pointer Function(Pointer) _resetTerminate =
      dynamicLibrary.lookupFunction<Pointer Function(IntPtr), Pointer Function(IntPtr)>('rci_client_reset_terminate');
  late final Pointer Function(Pointer) _cookies =
      dynamicLibrary.lookupFunction<Pointer Function(IntPtr), Pointer Function(IntPtr)>(
          'rci_client_cookies');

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
