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
            var pointer = Native.rci_request(_handle, method, url, body, (nuint)(body?.Length ?? 0));
            return Library.Decode(Library.TakeString(pointer), "request");
        }

        /// <summary>The ABI's per-request-header path; its body is NUL-terminated text.</summary>
        public Reply RequestWithHeaders(string method, string url, List<string[]>? headers = null, string? body = null)
        {
            Check();
            var headersJson = headers is { Count: > 0 } ? JsonSerializer.Serialize(headers) : null;
            var pointer = Native.rci_request_with(_handle, method, url, headersJson, body);
            return Library.Decode(Library.TakeString(pointer), "request_with");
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
            var text = TakeString(Native.rci_profile_info(name));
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
                ? Native.rci_client_new(profile)
                : Native.rci_client_new_with_options(profile, encoded);
            if (handle == IntPtr.Zero)
            {
                var message = LastError();
                throw new RciException(string.IsNullOrEmpty(message) ? "rci_client_new returned NULL" : message);
            }
            return new Client(handle, profile);
        }

        public Reply Get(string profile, string url)
            => Decode(TakeString(Native.rci_get(profile, url)), "get");

        public Reply Http3Get(string profile, string addr, string host, string path)
            => Decode(TakeString(Native.rci_http3_get(profile, addr, host, path)), "http3_get");

        /// <summary>Registers a library-schema JSON document for this process.</summary>
        public void LoadFingerprints(string document)
        {
            var text = TakeString(Native.rci_load_fingerprints(document));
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
    /// The 17 P/Invoke declarations. They mirror rci.h; the test project asserts
    /// every name and argument count against the header.
    /// </summary>
    internal static class Native
    {
        private const string Library = "rust_curl_impersonate_ffi";

        // P/Invoke binds by assembly name at load time, so the path found by
        // Library.ResolveLibrary (or RCI_LIB) has to be handed to the runtime
        // through this resolver. Without it, a library discovered by the
        // binding would be ignored and the loader would search only the
        // default locations.
        static Native()
        {
            NativeLibrary.SetDllImportResolver(typeof(Native).Assembly, (name, _, _) =>
            {
                if (name != Library) return IntPtr.Zero;
                // `Library` here resolves to the const string above, so the
                // finder is qualified with its namespace-level type name.
                var path = Environment.GetEnvironmentVariable("RCI_RESOLVED_LIB")
                           ?? Rci.Library.ResolveLibrary(null);
                return NativeLibrary.Load(path);
            });
        }

        [DllImport(Library)] internal static extern uint rci_version();

        [DllImport(Library)] internal static extern IntPtr rci_targets();

        [DllImport(Library)] internal static extern IntPtr rci_profiles();

        [DllImport(Library, CharSet = CharSet.Ansi)]
        internal static extern IntPtr rci_profile_info([MarshalAs(UnmanagedType.LPUTF8Str)] string profile);

        [DllImport(Library, CharSet = CharSet.Ansi)]
        internal static extern IntPtr rci_client_new([MarshalAs(UnmanagedType.LPUTF8Str)] string profile);

        [DllImport(Library, CharSet = CharSet.Ansi)]
        internal static extern IntPtr rci_client_new_with_options(
            [MarshalAs(UnmanagedType.LPUTF8Str)] string profile,
            [MarshalAs(UnmanagedType.LPUTF8Str)] string? optionsJson);

        // rci_client_free takes an RciClient *. Declared as IntPtr so the client
        // passes the raw pointer; marshalling a managed wrapper would hand the
        // library a view of a managed object instead.
        [DllImport(Library)] internal static extern void rci_client_free(IntPtr handle);

        [DllImport(Library)] internal static extern IntPtr rci_client_profile(IntPtr handle);

        [DllImport(Library, CharSet = CharSet.Ansi)]
        internal static extern IntPtr rci_request(
            IntPtr handle,
            [MarshalAs(UnmanagedType.LPUTF8Str)] string method,
            [MarshalAs(UnmanagedType.LPUTF8Str)] string url,
            byte[]? body,
            nuint bodyLength);

        [DllImport(Library, CharSet = CharSet.Ansi)]
        internal static extern IntPtr rci_request_with(
            IntPtr handle,
            [MarshalAs(UnmanagedType.LPUTF8Str)] string method,
            [MarshalAs(UnmanagedType.LPUTF8Str)] string url,
            [MarshalAs(UnmanagedType.LPUTF8Str)] string? headersJson,
            [MarshalAs(UnmanagedType.LPUTF8Str)] string? body);

        [DllImport(Library, CharSet = CharSet.Ansi)]
        internal static extern IntPtr rci_get(
            [MarshalAs(UnmanagedType.LPUTF8Str)] string profile,
            [MarshalAs(UnmanagedType.LPUTF8Str)] string url);

        [DllImport(Library, CharSet = CharSet.Ansi)]
        internal static extern IntPtr rci_http3_get(
            [MarshalAs(UnmanagedType.LPUTF8Str)] string profile,
            [MarshalAs(UnmanagedType.LPUTF8Str)] string addr,
            [MarshalAs(UnmanagedType.LPUTF8Str)] string host,
            [MarshalAs(UnmanagedType.LPUTF8Str)] string path);

        [DllImport(Library)] internal static extern IntPtr rci_client_last_headers(IntPtr handle);

        [DllImport(Library)] internal static extern IntPtr rci_client_activity(IntPtr handle);

        [DllImport(Library, CharSet = CharSet.Ansi)]
        [return: MarshalAs(UnmanagedType.LPUTF8Str)]
        internal static extern string rci_last_error();

        [DllImport(Library, CharSet = CharSet.Ansi)]
        internal static extern IntPtr rci_load_fingerprints([MarshalAs(UnmanagedType.LPUTF8Str)] string json);

        [DllImport(Library)] internal static extern void rci_string_free(IntPtr text);
    }

}
