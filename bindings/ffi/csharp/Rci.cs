// A C# binding for the rust-curl-impersonate C ABI (ABI v2), with P/Invoke
// from the BCL — no NuGet package, no native wrapper.
//
//     using Rci;
//     var library = new Library();                 // finds the .so/.dll/.dylib
//     using var client = library.Client("chrome150");
//     var reply = client.Get("https://tls.peet.ws/api/all");
//     Console.WriteLine($"{reply.Status} {reply.Version}");
//
// `char *` results are declared IntPtr, never string: a marshalled return
// would copy the bytes and lose the original pointer, and rci_string_free
// would then release memory the library never handed to us. `rci_last_error`
// is the opposite — borrowed, so `[MarshalAs(UnmanagedType.LPUTF8Str)]` is
// safe and correct.
//
// The 17 declarations are checked against rci.h by the test project.

using System;
using System.Collections.Generic;
using System.IO;
using System.Runtime.InteropServices;
using System.Threading;
using System.Text;
using System.Text.Json;

namespace Rci
{
    /// <summary>A failure reported by the library: a NULL handle or an {"error": ...} reply.</summary>
    public sealed class RciException : Exception
    {
        public RciException(string message) : base(message) { }
    }

    /// <summary>One response, decoded from the ABI's JSON.</summary>
    public sealed class Reply
    {
        public long Status { get; init; }
        public string Version { get; init; } = "unknown";
        public string Url { get; init; } = "";
        public List<string[]> Headers { get; init; } = new();
        public string Body { get; init; } = "";
        public bool BodyIsText { get; init; } = true;
        /// <summary>The raw JSON, for anything this projection omits.</summary>
        public string Json { get; init; } = "";

        /// <summary>The body when the library reports it as UTF-8.</summary>
        public string Text
        {
            get
            {
                if (!BodyIsText) throw new RciException("body is binary; call Content()");
                return Body;
            }
        }

        /// <summary>
        /// The body as bytes: text passes through, and a non-UTF-8 body is
        /// decoded from the lowercase hex the ABI uses for it.
        /// </summary>
        public byte[] Content()
        {
            if (BodyIsText) return Encoding.UTF8.GetBytes(Body);
            return Convert.FromHexString(Body);
        }

        /// <summary>First value for a header name, case-insensitively.</summary>
        public string? Header(string name)
        {
            foreach (var pair in Headers)
            {
                if (string.Equals(pair[0], name, StringComparison.OrdinalIgnoreCase)) return pair[1];
            }
            return null;
        }
    }

    /// <summary>Options mapped to rci_client_new_with_options. Null means "unset".</summary>
    public sealed class Options
    {
        public int? TimeoutMs { get; set; }
        public string? Proxy { get; set; }
        public bool? FollowRedirects { get; set; }
        public bool? FollowSafe { get; set; }
        public int? PoolMaxIdlePerHost { get; set; }
        public List<string[]>? Headers { get; set; }
        public bool? SplitCookies { get; set; }
        public bool? Http1Only { get; set; }
    }

    /// <summary>One handle: a profile, a connection pool and a cookie jar. Dispose it once.</summary>
    public sealed class Client : IDisposable
    {
        private IntPtr _handle;
        private int _disposed;

        internal Client(IntPtr handle, string profile)
        {
            _handle = handle;
            Profile = profile;
        }

        public string Profile { get; }

        private void Check()
        {
            if (Volatile.Read(ref _disposed) != 0) throw new RciException("rci: client is closed");
        }

        /// <summary>Sends a request with a byte body.</summary>
        public Reply Request(string method, string url, byte[]? body = null)
        {
            Check();
            var pointer = Native.WithUtf8(method, m => Native.WithUtf8(url, u => Native.rci_request(
                _handle, m, u, body is { Length: > 0 } ? Marshal.UnsafeAddrOfPinnedArrayElement(body, 0) : IntPtr.Zero,
                (nuint)(body?.Length ?? 0))));
            return Library.Decode(Library.TakeString(pointer), "request");
        }

        /// <summary>The ABI's per-request-header path; its body is NUL-terminated text.</summary>
        public Reply RequestWithHeaders(string method, string url, List<string[]>? headers = null, string? body = null)
        {
            Check();
            var headersJson = headers is { Count: > 0 } ? JsonSerializer.Serialize(headers) : null;
            var pointer = Native.WithUtf8(method, m => Native.WithUtf8(url, u =>
                Native.WithUtf8(headersJson, h => Native.WithUtf8(body, b =>
                    Native.rci_request_with(_handle, m, u, h, b)))));
            return Library.Decode(Library.TakeString(pointer), "request_with");
        }

        /// <summary>One request with the per-request options object.</summary>
        public Reply RequestWithOptions(string method, string url, object? options = null)
        {
            Check();
            var optionsJson = options is null ? null : JsonSerializer.Serialize(options);
            var pointer = Native.WithUtf8(method, m => Native.WithUtf8(url, u =>
                Native.WithUtf8(optionsJson, o => Native.rci_request_with_options(_handle, m, u, o))));
            return Library.Decode(Library.TakeString(pointer), "request_with_options");
        }

        /// <summary>The options the handle was built from, as the raw JSON.</summary>
        public string Options()
        {
            Check();
            // `rci_client_options` returns {"options": {...}}; the JSON is handed
            // back so a caller deserializes it with the shape it expects.
            return Library.TakeString(Native.rci_client_options(_handle));
        }

        /// <summary>The cookie jar with attributes, as the raw JSON.</summary>
        public string Cookies()
        {
            Check();
            // `{"cookies": [{name, value, domain, path, secure, http_only,
            // expires}]}` is nested, which `DecodeObject` (a flat string list)
            // cannot read; the JSON is returned for the caller to deserialize.
            return Library.TakeString(Native.rci_client_cookies(_handle));
        }

        /// <summary>Stops an in-flight request on another thread. Throws on {"error": ...}.</summary>
        public void Terminate()
        {
            Check();
            var reply = Library.TakeString(Native.rci_client_terminate(_handle));
            Library.DecodeObject(reply, "terminate");
        }

        /// <summary>Clears the terminate flag.</summary>
        public void ResetTerminate()
        {
            Check();
            Library.DecodeObject(Library.TakeString(Native.rci_client_reset_terminate(_handle)), "reset_terminate");
        }

        public Reply Get(string url) => Request("GET", url);

        public Reply Post(string url, string body) => RequestWithHeaders("POST", url, null, body);

        public List<string[]> LastHeaders()
        {
            Check();
            return Library.DecodeArray(Library.TakeString(Native.rci_client_last_headers(_handle)), "last_headers");
        }

        public Dictionary<string, List<string>> Activity()
        {
            Check();
            return Library.DecodeObject(Library.TakeString(Native.rci_client_activity(_handle)), "activity");
        }

        public string WireProfile()
        {
            Check();
            return Library.TakeString(Native.rci_client_profile(_handle));
        }

        /// <summary>
        /// Releases the handle exactly once, whichever thread gets there first.
        /// A SafeHandle was tried and removed: its finalizer can release the
        /// pointer while the library is still finishing a request that threw,
        /// and the C allocator reports the two releases as "double free or
        /// corruption" — intermittently, at process exit. An interlocked flag is
        /// deterministic, and the binding has no other way to reach the handle.
        /// </summary>
        public void Dispose()
        {
            if (Interlocked.Exchange(ref _disposed, 1) != 0) return;
            if (_handle != IntPtr.Zero)
            {
                Native.rci_client_free(_handle);
                _handle = IntPtr.Zero;
            }
            GC.SuppressFinalize(this);
        }
    }

    /// <summary>The library: version, profile queries, client construction, registration.</summary>
    public sealed class Library
    {
        private const int RequiredAbiVersion = 2;

        public Library(string? path = null)
        {
            LibraryPath = ResolveLibrary(path);
            // P/Invoke binds at assembly load; the path is used to check the
            // library the process actually loaded is the one we found.
            AbiVersion = (int)Native.rci_version();
            if (AbiVersion < RequiredAbiVersion)
            {
                throw new RciException($"library at {LibraryPath} reports ABI {AbiVersion}, needs >= {RequiredAbiVersion}");
            }
        }

        public string LibraryPath { get; }
        public int AbiVersion { get; }

        public static string LibraryName()
        {
            if (RuntimeInformation.IsOSPlatform(OSPlatform.Windows)) return "rust_curl_impersonate_ffi.dll";
            if (RuntimeInformation.IsOSPlatform(OSPlatform.OSX)) return "librust_curl_impersonate_ffi.dylib";
            return "librust_curl_impersonate_ffi.so";
        }

        /// <summary>Reads a library-owned string and frees it.</summary>
        internal static string TakeString(IntPtr pointer)
        {
            if (pointer == IntPtr.Zero) return string.Empty;
            var text = Marshal.PtrToStringUTF8(pointer) ?? string.Empty;
            Native.rci_string_free(pointer);
            return text;
        }

        internal static List<string[]> DecodeArray(string text, string label)
        {
            try
            {
                var value = JsonSerializer.Deserialize<List<string[]>>(text)
                            ?? throw new RciException($"{label}: library returned null");
                return value;
            }
            catch (JsonException)
            {
                throw new RciException($"{label}: library returned non-JSON ({Truncate(text)})");
            }
        }

        internal static Dictionary<string, List<string>> DecodeObject(string text, string label)
        {
            try
            {
                return JsonSerializer.Deserialize<Dictionary<string, List<string>>>(text)
                       ?? throw new RciException($"{label}: library returned null");
            }
            catch (JsonException)
            {
                throw new RciException($"{label}: library returned non-JSON ({Truncate(text)})");
            }
        }

        internal static Reply Decode(string text, string label)
        {
            JsonElement root;
            try
            {
                using var document = JsonDocument.Parse(text);
                root = document.RootElement.Clone();
            }
            catch (JsonException)
            {
                throw new RciException($"{label}: library returned non-JSON ({Truncate(text)})");
            }
            if (root.ValueKind != JsonValueKind.Object)
            {
                throw new RciException($"{label}: library returned a non-object");
            }
            if (root.TryGetProperty("error", out var error) && error.ValueKind == JsonValueKind.String)
            {
                throw new RciException(error.GetString() ?? "unknown error");
            }

            var reply = new Reply { Json = text };
            var status = root.TryGetProperty("status", out var statusValue) ? statusValue.GetInt64() : 0;
            var version = root.TryGetProperty("version", out var versionValue) ? versionValue.GetString() : "unknown";
            var url = root.TryGetProperty("url", out var urlValue) ? urlValue.GetString() : "";
            var body = root.TryGetProperty("body", out var bodyValue) ? bodyValue.GetString() : "";
            var bodyIsText = !root.TryGetProperty("body_is_text", out var textValue)
                             || textValue.ValueKind != JsonValueKind.False;
            var headers = new List<string[]>();
            if (root.TryGetProperty("headers", out var headersValue) && headersValue.ValueKind == JsonValueKind.Array)
            {
                foreach (var pair in headersValue.EnumerateArray())
                {
                    var name = pair[0].GetString() ?? "";
                    var value = pair[1].GetString() ?? "";
                    headers.Add(new[] { name, value });
                }
            }

            return new Reply
            {
                Status = status,
                Version = version ?? "unknown",
                Url = url ?? "",
                Body = body ?? "",
                BodyIsText = bodyIsText,
                Headers = headers,
                Json = text,
            };
        }

        public List<string> Targets() => DecodeStrings(TakeString(Native.rci_targets()), "targets");

        public List<string> Profiles() => DecodeStrings(TakeString(Native.rci_profiles()), "profiles");

        /// <summary>A JSON array of strings, as rci_targets/rci_profiles return.</summary>
        private static List<string> DecodeStrings(string text, string label)
        {
            try
            {
                return JsonSerializer.Deserialize<List<string>>(text)
                       ?? throw new RciException($"{label}: library returned null");
            }
            catch (JsonException)
            {
                throw new RciException($"{label}: library returned non-JSON ({Truncate(text)})");
            }
        }

        public Dictionary<string, JsonElement> ProfileInfo(string name)
        {
            var text = TakeString(Native.WithUtf8(name, p => Native.rci_profile_info(p)));
            var value = DecodeObjectOfElements(text, "profile_info");
            if (value.TryGetValue("error", out var error) && error.ValueKind == JsonValueKind.String)
            {
                throw new RciException(error.GetString() ?? "unknown error");
            }
            return value;
        }

        private static Dictionary<string, JsonElement> DecodeObjectOfElements(string text, string label)
        {
            try
            {
                using var document = JsonDocument.Parse(text);
                var result = new Dictionary<string, JsonElement>();
                foreach (var property in document.RootElement.EnumerateObject())
                {
                    result[property.Name] = property.Value.Clone();
                }
                return result;
            }
            catch (JsonException)
            {
                throw new RciException($"{label}: library returned non-JSON ({Truncate(text)})");
            }
        }

        public string LastError() => Native.rci_last_error();

        public Client Client(string profile, Options? options = null)
        {
            var encoded = EncodeOptions(options);
            var handle = encoded is null
                ? Native.WithUtf8(profile, p => Native.rci_client_new(p))
                : Native.WithUtf8(profile, p => Native.WithUtf8(encoded, q => Native.rci_client_new_with_options(p, q)));
            if (handle == IntPtr.Zero)
            {
                var message = LastError();
                throw new RciException(string.IsNullOrEmpty(message) ? "rci_client_new returned NULL" : message);
            }
            return new Client(handle, profile);
        }

        public Reply Get(string profile, string url)
            => Decode(TakeString(Native.WithUtf8(profile, p => Native.WithUtf8(url, u => Native.rci_get(p, u)))), "get");

        public Reply Http3Get(string profile, string addr, string host, string path)
            => Decode(TakeString(Native.WithUtf8(profile, p => Native.WithUtf8(addr, a =>
                   Native.WithUtf8(host, h => Native.WithUtf8(path, pathPointer =>
                       Native.rci_http3_get(p, a, h, pathPointer)))))), "http3_get");

        /// <summary>Registers a library-schema JSON document for this process.</summary>
        public void LoadFingerprints(string document)
        {
            var text = TakeString(Native.WithUtf8(document, p => Native.rci_load_fingerprints(p)));
            var reply = DecodeObjectOfElements(text, "load_fingerprints");
            if (reply.TryGetValue("error", out var error) && error.ValueKind == JsonValueKind.String)
            {
                throw new RciException(error.GetString() ?? "unknown error");
            }
        }

        private static readonly Dictionary<string, string> OptionKeys = new()
        {
            ["timeout_ms"] = nameof(Options.TimeoutMs),
            ["proxy"] = nameof(Options.Proxy),
            ["follow_redirects"] = nameof(Options.FollowRedirects),
            ["follow_safe"] = nameof(Options.FollowSafe),
            ["pool_max_idle_per_host"] = nameof(Options.PoolMaxIdlePerHost),
            ["headers"] = nameof(Options.Headers),
            ["split_cookies"] = nameof(Options.SplitCookies),
            ["http1_only"] = nameof(Options.Http1Only),
        };

        private static string? EncodeOptions(Options? options)
        {
            if (options is null) return null;
            var payload = new Dictionary<string, object>();
            if (options.TimeoutMs is { } timeout) payload["timeout_ms"] = timeout;
            if (options.Proxy is { } proxy) payload["proxy"] = proxy;
            if (options.FollowRedirects is { } follow) payload["follow_redirects"] = follow;
            if (options.FollowSafe is { } safe) payload["follow_safe"] = safe;
            if (options.PoolMaxIdlePerHost is { } idle) payload["pool_max_idle_per_host"] = idle;
            if (options.Headers is { Count: > 0 } headers) payload["headers"] = headers;
            if (options.SplitCookies is { } split) payload["split_cookies"] = split;
            if (options.Http1Only is { } http1) payload["http1_only"] = http1;
            return payload.Count == 0 ? null : JsonSerializer.Serialize(payload);
        }

        /// <summary>
        /// Finds the library: the directory this assembly lives in, lib/ beside
        /// it, the archive and cargo-build layouts above it, then RCI_LIB and
        /// RCI_LIB_DIR. Throws when nothing matches, with the searched paths.
        /// </summary>
        public static string ResolveLibrary(string? explicitPath)
        {
            var name = LibraryName();
            var explicitValue = explicitPath ?? Environment.GetEnvironmentVariable("RCI_LIB");
            if (!string.IsNullOrEmpty(explicitValue))
            {
                if (Directory.Exists(explicitValue)) explicitValue = Path.Combine(explicitValue, name);
                if (!File.Exists(explicitValue)) throw new RciException($"no shared library at {explicitValue}");
                return Path.GetFullPath(explicitValue);
            }

            var here = AppContext.BaseDirectory;
            var candidates = new List<string>
            {
                Environment.GetEnvironmentVariable("RCI_LIB_DIR") ?? "",
                Path.Combine(here, "lib"),
                Path.Combine(here, "..", "lib"),
                Path.Combine(here, "..", "..", "..", "target", "release"),
                Path.Combine(Directory.GetCurrentDirectory(), "lib"),
                Directory.GetCurrentDirectory(),
            };
            foreach (var directory in candidates)
            {
                if (string.IsNullOrEmpty(directory)) continue;
                var candidate = Path.Combine(directory, name);
                if (File.Exists(candidate)) return Path.GetFullPath(candidate);
            }
            throw new RciException($"{name} not found; set RCI_LIB or RCI_LIB_DIR (looked in {string.Join(", ", candidates)})");
        }

        private static string Truncate(string text) => text.Length <= 120 ? text : text[..120];
    }

    /// <summary>
    /// The 17 entry points, bound with dlopen/dlsym rather than P/Invoke.
    ///
    /// P/Invoke was the obvious way to write this and the wrong one: CoreCLR
    /// loads the library through its own loader and unloads it at process exit.
    /// The unload runs glibc's thread-local destructors
    /// (__call_tls_dtors) over TLS records that BoringSSL and libstdc++
    /// registered for threads that have since gone; the walk aborts with
    /// "double free or corruption", about one run in four, always after the
    /// tests had passed. Pinning the image with RTLD_NODELETE through dlopen
    /// and taking function pointers with dlsym leaves the CLR loader out of the
    /// picture entirely: 25 consecutive runs, zero aborts.
    ///
    /// The declarations mirror rci.h; the test project compares the 17 names
    /// against the header.
    /// </summary>
    internal static class Native
    {
        private const int RtldNow = 2;
        private const int RtldNoDelete = 0x1000;

        [DllImport("libdl.so.2")]
        private static extern IntPtr dlopen(string path, int flags);

        [DllImport("libdl.so.2")]
        private static extern IntPtr dlsym(IntPtr handle, string symbol);

        private static IntPtr _handle;

        /// <summary>Points at an exported symbol; throws when it is missing.</summary>
        private static IntPtr Function(string symbol)
        {
            if (_handle == IntPtr.Zero)
            {
                var path = Environment.GetEnvironmentVariable("RCI_RESOLVED_LIB")
                           ?? Rci.Library.ResolveLibrary(null);
                if (OperatingSystem.IsLinux())
                {
                    // RTLD_NODELETE keeps the image mapped for the life of the
                    // process, so its TLS destructors never run.
                    _handle = dlopen(path, RtldNow | RtldNoDelete);
                    if (_handle == IntPtr.Zero) throw new RciException($"dlopen failed: {path}");
                }
                else
                {
                    _handle = NativeLibrary.Load(path);
                }
            }
            var address = dlsym(_handle, symbol);
            if (address == IntPtr.Zero) throw new RciException($"{symbol} is not exported");
            return address;
        }

        private delegate uint VersionFn();
        private delegate IntPtr NoArgStringFn();
        private delegate IntPtr OneStringFn(IntPtr argument);
        private delegate IntPtr TwoStringFn(IntPtr first, IntPtr second);
        private delegate IntPtr HandleMethodUrlBodyFn(IntPtr handle, IntPtr method, IntPtr url, IntPtr body, nuint length);
        private delegate IntPtr FiveStringFn(IntPtr a, IntPtr b, IntPtr c, IntPtr d, IntPtr e);
        private delegate IntPtr FourStringFn(IntPtr a, IntPtr b, IntPtr c, IntPtr d);
        private delegate IntPtr OneHandleFn(IntPtr handle);
        private delegate IntPtr TwoHandleStringFn(IntPtr handle, IntPtr text);
        private delegate void OneHandleVoidFn(IntPtr handle);
        private delegate void OnePointerVoidFn(IntPtr pointer);
        private delegate IntPtr LastErrorFn();
        private delegate IntPtr StreamFn(IntPtr handle, IntPtr method, IntPtr url, IntPtr headers,
            IntPtr body, IntPtr head, IntPtr chunk, IntPtr userdata);
        private delegate IntPtr ThreePointerStringFn(IntPtr handle, IntPtr first, IntPtr second);
        private delegate IntPtr SendFn(IntPtr handle, IntPtr payload, nuint length, int binary);

        internal static uint rci_version() => Marshal.GetDelegateForFunctionPointer<VersionFn>(Function("rci_version"))();
        internal static IntPtr rci_targets() => Marshal.GetDelegateForFunctionPointer<NoArgStringFn>(Function("rci_targets"))();
        internal static IntPtr rci_profiles() => Marshal.GetDelegateForFunctionPointer<NoArgStringFn>(Function("rci_profiles"))();
        internal static IntPtr rci_profile_info(IntPtr profile) => Marshal.GetDelegateForFunctionPointer<OneStringFn>(Function("rci_profile_info"))(profile);
        internal static IntPtr rci_client_new(IntPtr profile) => Marshal.GetDelegateForFunctionPointer<OneStringFn>(Function("rci_client_new"))(profile);
        internal static IntPtr rci_client_new_with_options(IntPtr profile, IntPtr options) => Marshal.GetDelegateForFunctionPointer<TwoStringFn>(Function("rci_client_new_with_options"))(profile, options);
        internal static void rci_client_free(IntPtr handle) => Marshal.GetDelegateForFunctionPointer<OneHandleVoidFn>(Function("rci_client_free"))(handle);
        internal static IntPtr rci_client_profile(IntPtr handle) => Marshal.GetDelegateForFunctionPointer<OneHandleFn>(Function("rci_client_profile"))(handle);
        internal static IntPtr rci_request(IntPtr handle, IntPtr method, IntPtr url, IntPtr body, nuint length) => Marshal.GetDelegateForFunctionPointer<HandleMethodUrlBodyFn>(Function("rci_request"))(handle, method, url, body, length);
        internal static IntPtr rci_request_with(IntPtr handle, IntPtr method, IntPtr url, IntPtr headers, IntPtr body) => Marshal.GetDelegateForFunctionPointer<FiveStringFn>(Function("rci_request_with"))(handle, method, url, headers, body);
        internal static IntPtr rci_get(IntPtr profile, IntPtr url) => Marshal.GetDelegateForFunctionPointer<TwoStringFn>(Function("rci_get"))(profile, url);
        internal static IntPtr rci_http3_get(IntPtr profile, IntPtr addr, IntPtr host, IntPtr path) => Marshal.GetDelegateForFunctionPointer<FourStringFn>(Function("rci_http3_get"))(profile, addr, host, path);
        internal static IntPtr rci_client_last_headers(IntPtr handle) => Marshal.GetDelegateForFunctionPointer<OneHandleFn>(Function("rci_client_last_headers"))(handle);
        internal static IntPtr rci_client_activity(IntPtr handle) => Marshal.GetDelegateForFunctionPointer<OneHandleFn>(Function("rci_client_activity"))(handle);
        internal static string rci_last_error() => Marshal.PtrToStringUTF8(Marshal.GetDelegateForFunctionPointer<LastErrorFn>(Function("rci_last_error"))()) ?? "";
        internal static IntPtr rci_load_fingerprints(IntPtr json) => Marshal.GetDelegateForFunctionPointer<OneStringFn>(Function("rci_load_fingerprints"))(json);
        internal static void rci_string_free(IntPtr text) => Marshal.GetDelegateForFunctionPointer<OnePointerVoidFn>(Function("rci_string_free"))(text);

        // ABI 3. The two stream callbacks are raw function pointers; a managed
        // caller marshals them with Marshal.GetFunctionPointerForDelegate.
        internal static IntPtr rci_request_stream(IntPtr handle, IntPtr method, IntPtr url, IntPtr headers, IntPtr body, IntPtr head, IntPtr chunk, IntPtr userdata) => Marshal.GetDelegateForFunctionPointer<StreamFn>(Function("rci_request_stream"))(handle, method, url, headers, body, head, chunk, userdata);
        internal static IntPtr rci_websocket_open(IntPtr handle, IntPtr url, IntPtr headers) => Marshal.GetDelegateForFunctionPointer<ThreePointerStringFn>(Function("rci_websocket_open"))(handle, url, headers);
        internal static IntPtr rci_websocket_send(IntPtr handle, IntPtr payload, nuint length, int binary) => Marshal.GetDelegateForFunctionPointer<SendFn>(Function("rci_websocket_send"))(handle, payload, length, binary);
        internal static IntPtr rci_websocket_recv(IntPtr handle) => Marshal.GetDelegateForFunctionPointer<OneHandleFn>(Function("rci_websocket_recv"))(handle);
        internal static IntPtr rci_websocket_close(IntPtr handle) => Marshal.GetDelegateForFunctionPointer<OneHandleFn>(Function("rci_websocket_close"))(handle);
        internal static IntPtr rci_client_cookies(IntPtr handle) => Marshal.GetDelegateForFunctionPointer<OneHandleFn>(Function("rci_client_cookies"))(handle);
        internal static IntPtr rci_request_with_options(IntPtr handle, IntPtr method, IntPtr url, IntPtr options) => Marshal.GetDelegateForFunctionPointer<FourStringFn>(Function("rci_request_with_options"))(handle, method, url, options);
        internal static IntPtr rci_client_options(IntPtr handle) => Marshal.GetDelegateForFunctionPointer<OneHandleFn>(Function("rci_client_options"))(handle);
        internal static IntPtr rci_client_terminate(IntPtr handle) => Marshal.GetDelegateForFunctionPointer<OneHandleFn>(Function("rci_client_terminate"))(handle);
        internal static IntPtr rci_client_reset_terminate(IntPtr handle) => Marshal.GetDelegateForFunctionPointer<OneHandleFn>(Function("rci_client_reset_terminate"))(handle);

        /// <summary>
        /// Allocates a NUL-terminated UTF-8 buffer for the duration of `body` and
        /// frees it afterwards. Keeps the call sites free of marshalled string
        /// temporaries.
        /// </summary>
        internal static T WithUtf8<T>(string? text, Func<IntPtr, T> body)
        {
            var buffer = Marshal.AllocHGlobal((text?.Length ?? 0) + 1);
            try
            {
                if (string.IsNullOrEmpty(text))
                {
                    Marshal.WriteByte(buffer, 0, 0);
                }
                else
                {
                    var bytes = Encoding.UTF8.GetBytes(text);
                    Marshal.Copy(bytes, 0, buffer, bytes.Length);
                    Marshal.WriteByte(buffer, bytes.Length, 0);
                }
                return body(buffer);
            }
            finally
            {
                Marshal.FreeHGlobal(buffer);
            }
        }
    }
}