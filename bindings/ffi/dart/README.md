# Dart binding

A Dart binding for the rust-curl-impersonate C ABI (ABI v2), on `dart:ffi` plus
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
- **Typed options**: `Options` is a class, so an unknown key cannot be
  composed; the library still refuses a bad document.
- **Library discovery**: `RCI_LIB`, `RCI_LIB_DIR`, the archive layout and the
  repository layout.

## Tests

```sh
python3 python/testserver.py 8765 &
RCI_LIB=./lib/librust_curl_impersonate_ffi.so dart run test/rci_test.dart
```

The first block compares the `lookupFunction` names against `rci.h` — the
header is Dart's only source of truth, because `dart:ffi` has no reflection.
Set `DART_NETWORK=1` to include the `http1_only` negotiation check.

`package:ffi` must be imported without `show`: `Utf8` and the
`toNativeUtf8`/`toDartString` extension methods live on extension declarations,
and `show` hides extensions.
