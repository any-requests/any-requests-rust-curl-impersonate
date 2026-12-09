# Dart binding

A Dart binding for the rust-curl-impersonate C ABI (ABI v6), on `dart:ffi` plus
`package:ffi` for the UTF-8 helpers.

```dart
import 'package:rust_curl_impersonate_dart/rci.dart';

final library = RciLibrary.load();             // RCI_LIB, then lib/
final client = library.client('chrome150', const Options(timeoutMs: 10000));
final reply = client.get('https://tls.peet.ws/api/all');
print('${reply.status} ${reply.version}');
client.close();
```

## What it adds over the raw ABI

- **Ownership**: `takeString` reads a `Pointer<Utf8>` and frees it; a Dart
  `String` return would copy the bytes and leave the allocation unreferenced.
- **Errors**: `{"error": ...}` becomes `RciException`.
- **Binary bodies**: `Reply.content()` hex-decodes when `bodyIsText` is false.
- **Typed options**: `Options` types the common keys; its `extra` map carries
  any other handle option from `rci.h` verbatim, and the library refuses a bad
  document.
- **Library discovery**: `RCI_LIB`, `RCI_LIB_DIR`, the archive layout and the
  repository layout.
- **Streaming and background jobs**: `Client.requestUpload` pulls the body from
  a producer through a `NativeCallable`, and `Client.start` returns an `RciJob`
  whose `poll` is `null` until the request finishes.
- **WebSockets**: `Client.wsConnect` returns an `RciWebSocket` whose `recv`
  is blocking, with `closeCode`/`closeReason` after a close frame.

## Tests

```sh
python3 python/testserver.py 8765 &
RCI_LIB=./lib/librust_curl_impersonate_ffi.so dart run test/rci_test.dart
```

The suite runs 40 checks (39 offline). The first block compares the
`lookupFunction` names against `rci.h` — the header is Dart's only source of
truth, because `dart:ffi` has no reflection. Paths are resolved from the test
script, so it runs from the repository root or an unpacked archive as well as
from `dart/`. Set `DART_NETWORK=1` to include the `http1_only` negotiation
check.

`package:ffi` must be imported without `show`: `Utf8` and the
`toNativeUtf8`/`toDartString` extension methods live on extension declarations,
and `show` hides extensions.
