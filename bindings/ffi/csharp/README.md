# C# / .NET binding

A C# binding for the rust-curl-impersonate C ABI (ABI v6) with `P/Invoke` from
the BCL — no NuGet package, no native wrapper project.

```csharp
using Rci;

var library = new Library();                  // RCI_LIB, then lib/
using var client = library.Client("chrome150", new Options { TimeoutMs = 10_000 });
var reply = client.Get("https://tls.peet.ws/api/all");
Console.WriteLine($"{reply.Status} {reply.Version}");
```

## What it adds over the raw ABI

- **Ownership**: `char *` results are `IntPtr` and freed with
  `rci_string_free`; declaring them `string` would let the marshaller copy and
  drop the pointer. `rci_last_error` is the borrowed one, so
  `[MarshalAs(UnmanagedType.LPUTF8Str)]` is correct there.
- **Handle lifetime**: the handle is a `SafeHandle`, so a double dispose and a
  GC finalizer cannot free it twice; `Client` is `IDisposable`.
- **Errors**: `{"error": ...}` becomes `RciException`.
- **Binary bodies**: `Reply.Content()` hex-decodes when `BodyIsText` is false.
- **Binding without P/Invoke**: the 27 entry points are taken with
  `dlopen(RTLD_NOW | RTLD_NODELETE)` + `dlsym` and called through
  `Marshal.GetDelegateForFunctionPointer`. CoreCLR's own P/Invoke loader unloads
  the library at process exit, which runs glibc's thread-local destructors
  (`__call_tls_dtors`) over records BoringSSL and libstdc++ registered on
  threads that are gone; that aborted with `double free or corruption` after
  about one run in four — always after the tests had passed. With the image
  pinned and the CLR loader out of the loop: 30 consecutive runs, zero aborts.
- **Library discovery**: `Library.ResolveLibrary`, `RCI_LIB`, `RCI_LIB_DIR`,
  the archive layout and the repository layout.

## Build and test

```sh
dotnet build -c Release                         # the binding
python3 python/testserver.py 8765 &
RCI_LIB=./lib/librust_curl_impersonate_ffi.so RCI_HEADER=./include/rci.h \
  dotnet run -c Release --project tests
```

`tests/` is a small console program with its own check harness, so the test
project has no package dependency either. Set `CSHARP_NETWORK=1` to include the
`http1_only` negotiation check.

Target framework is `net8.0`; the binding has no other requirement.
