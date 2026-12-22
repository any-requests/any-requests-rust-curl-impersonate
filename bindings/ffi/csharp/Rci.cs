// A C# binding for the rust-curl-impersonate C ABI (ABI v11), with P/Invoke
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
// The declarations are checked against rci.h by the test project.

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
        /// <summary>The final text (ABI 9); body when UTF-8, else the charset decode.</summary>
        public string DecodedText { get; init; } = "";
        /// <summary>The raw body bytes, standard base64 (ABI 9).</summary>
        public string BodyBase64 { get; init; } = "";
        /// <summary>The raw JSON, for anything this projection omits.</summary>
        public string Json { get; init; } = "";

        /// <summary>The body when the library reports it as UTF-8.</summary>
        public string Text
        {
            get
            {
                if (DecodedText.Length > 0) return DecodedText;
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
            if (BodyBase64.Length > 0) return Convert.FromBase64String(BodyBase64);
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

    /// <summary>
    /// Options mapped to rci_client_new_with_options. Null means "unset".
    /// <see cref="Extra"/> carries any other handle option from rci.h verbatim
    /// (snake_case), so an option added to a later ABI needs no new binding.
    /// </summary>
    public sealed class Options
    {
        public int? TimeoutMs { get; set; }
        public string? Proxy { get; set; }
        public Dictionary<string, string>? Proxies { get; set; }
        public List<string>? ProxyAuth { get; set; }
        public bool? FollowRedirects { get; set; }
        public bool? FollowSafe { get; set; }
        public int? PoolMaxIdlePerHost { get; set; }
        public List<string[]>? Headers { get; set; }
        public bool? SplitCookies { get; set; }
        public bool? Http1Only { get; set; }
        public bool? NoSystemProxy { get; set; }
        public bool? DefaultHeaders { get; set; }
        public bool? BaseHeaders { get; set; }
        public string? EchConfig { get; set; }
        public Dictionary<string, object?>? Extra { get; set; }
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

        /// <summary>
        /// One request whose body the producer yields while it is sent
        /// (rci_request_upload). The producer returns the next chunk as a
        /// byte array, or null to end the body; an exception it throws stops
        /// the upload and is re-thrown here. `options` is the RequestWithOptions
        /// object and must not name a second body source.
        /// </summary>
        public Reply RequestUpload(string method, string url, Func<byte[]?> producer, object? options = null)
        {
            Check();
            var optionsJson = options is null ? null : JsonSerializer.Serialize(options);
            Exception? stopped = null;
            Native.ReadFn read = (userdata, buffer, capacity) =>
            {
                try
                {
                    for (;;)
                    {
                        var chunk = producer();
                        if (chunk is null) return 0;
                        if (chunk.Length == 0) continue;
                        if ((nuint)chunk.Length > capacity)
                        {
                            throw new RciException(
                                $"an upload chunk is {chunk.Length} bytes, over the {capacity}-byte callback buffer");
                        }
                        Marshal.Copy(chunk, 0, buffer, chunk.Length);
                        return chunk.Length;
                    }
                }
                catch (Exception error)
                {
                    // The ABI only reports the negative return; the exception
                    // itself is the cause and is re-thrown below.
                    stopped = error;
                    return -1;
                }
            };
            var address = Marshal.GetFunctionPointerForDelegate(read);
            var pointer = Native.WithUtf8(method, m => Native.WithUtf8(url, u =>
                Native.WithUtf8(optionsJson, o => Native.rci_request_upload(_handle, m, u, o, address, IntPtr.Zero))));
            var text = Library.TakeString(pointer);
            // The unmanaged pointer stays valid only while the delegate is
            // reachable; the producer may also own state the GC must not collect.
            GC.KeepAlive(read);
            if (stopped is not null) throw stopped;
            return Library.Decode(text, "request_upload");
        }

        /// <summary>
        /// Starts a request on the library's own thread (rci_request_start).
        /// Caller polls the returned job and disposes it.
        /// </summary>
        public Job Start(string method, string url, object? options = null)
        {
            Check();
            var optionsJson = options is null ? null : JsonSerializer.Serialize(options);
            var pointer = Native.WithUtf8(method, m => Native.WithUtf8(url, u =>
                Native.WithUtf8(optionsJson, o => Native.rci_request_start(_handle, m, u, o))));
            if (pointer == IntPtr.Zero) throw new RciException("rci_request_start returned NULL");
            return new Job(pointer);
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

        /// <summary>Add or replace one cookie in the jar.</summary>
        public void SetCookie(string name, string value, string domain = "", string path = "/",
            bool secure = false, bool httpOnly = false, long expires = 0)
        {
            Check();
            var payload = JsonSerializer.Serialize(new
            {
                name, value, domain, path, secure, http_only = httpOnly, expires,
            });
            var text = Native.WithUtf8(payload, json =>
                Library.TakeString(Native.rci_client_set_cookie(_handle, json)));
            Library.DecodeObject(text, "set_cookie");
        }

        /// <summary>Remove cookies by name (all scopes), an exact key, or all when name is null.</summary>
        public int DeleteCookies(string? name = null, string? domain = null, string? path = null)
        {
            Check();
            var selector = name is null
                ? JsonSerializer.Serialize(new { all = true })
                : JsonSerializer.Serialize(new { name, domain, path });
            var text = Native.WithUtf8(selector, json =>
                Library.TakeString(Native.rci_client_delete_cookies(_handle, json)));
            using var reply = JsonDocument.Parse(text);
            if (reply.RootElement.TryGetProperty("error", out var error))
            {
                throw new RciException(error.GetString() ?? "delete_cookies failed");
            }
            return reply.RootElement.GetProperty("removed").GetInt32();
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
            var decodedText = root.TryGetProperty("decoded_text", out var decodedValue) && decodedValue.ValueKind == JsonValueKind.String
                              ? decodedValue.GetString() ?? "" : "";
            var bodyBase64 = root.TryGetProperty("body_base64", out var base64Value) && base64Value.ValueKind == JsonValueKind.String
                             ? base64Value.GetString() ?? "" : "";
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
                DecodedText = decodedText,
                BodyBase64 = bodyBase64,
                Headers = headers,
                Json = text,
            };
        }

        public List<string> Targets() => DecodeStrings(TakeString(Native.rci_targets()), "targets");

        /// <summary>The multipart boundary a profile's browser would use (ABI 9).</summary>
        public string FormBoundary(string profile, string? style = null)
        {
            var pointer = Native.WithUtf8(profile, p =>
                style is null
                    ? Native.rci_form_boundary(p, IntPtr.Zero)
                    : Native.WithUtf8(style, s => Native.rci_form_boundary(p, s)));
            var reply = DecodeObjectOfElements(TakeString(pointer), "form_boundary");
            if (reply.TryGetValue("error", out var error))
            {
                throw new RciException(error.GetString() ?? "unknown error");
            }
            return reply["boundary"].GetString() ?? "";
        }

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

        private static string? EncodeOptions(Options? options)
        {
            if (options is null) return null;
            var payload = new Dictionary<string, object?>();
            if (options.TimeoutMs is { } timeout) payload["timeout_ms"] = timeout;
            if (options.Proxy is { } proxy) payload["proxy"] = proxy;
            if (options.Proxies is { Count: > 0 } proxies) payload["proxies"] = proxies;
            if (options.ProxyAuth is { Count: > 0 } auth) payload["proxy_auth"] = auth;
            if (options.FollowRedirects is { } follow) payload["follow_redirects"] = follow;
            if (options.FollowSafe is { } safe) payload["follow_safe"] = safe;
            if (options.PoolMaxIdlePerHost is { } idle) payload["pool_max_idle_per_host"] = idle;
            if (options.Headers is { Count: > 0 } headers) payload["headers"] = headers;
            if (options.SplitCookies is { } split) payload["split_cookies"] = split;
            if (options.Http1Only is { } http1) payload["http1_only"] = http1;
            if (options.NoSystemProxy is { } noProxy) payload["no_system_proxy"] = noProxy;
            if (options.DefaultHeaders is { } defaultHeaders) payload["default_headers"] = defaultHeaders;
            if (options.BaseHeaders is { } baseHeaders) payload["base_headers"] = baseHeaders;
            if (options.EchConfig is { } ech) payload["ech_config"] = ech;
            if (options.Extra is { } extra)
            {
                foreach (var (key, value) in extra)
                {
                    if (payload.ContainsKey(key))
                        throw new RciException($"Extra key '{key}' is already set by a typed field");
                    payload[key] = value;
                }
            }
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
    /// The 27 entry points, bound with dlopen/dlsym rather than P/Invoke.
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
    /// <summary>
    /// A request running off the calling thread. Poll returns null while it
    /// runs and the reply once finished; disposing a running job detaches it,
    /// so the request finishes in the background and its reply is dropped.
    /// </summary>
    public sealed class Job : IDisposable
    {
        private IntPtr _handle;
        private int _disposed;
        private Reply? _reply;

        internal Job(IntPtr handle) => _handle = handle;

        /// <summary>null while the job runs, the reply once finished.</summary>
        public Reply? Poll()
        {
            if (_reply is not null) return _reply;
            if (Volatile.Read(ref _disposed) != 0) throw new RciException("the job is disposed");
            var pointer = Native.rci_request_poll(_handle);
            if (pointer == IntPtr.Zero) return null;
            _reply = Library.Decode(Library.TakeString(pointer), "request_poll");
            return _reply;
        }

        /// <summary>Blocks until the reply is ready (30 s cap), on the library's condition variable.</summary>
        public Reply Wait(int timeoutMs = 30_000)
        {
            if (_reply is not null) return _reply;
            if (Volatile.Read(ref _disposed) != 0) throw new RciException("the job is disposed");
            var pointer = Native.rci_request_wait(_handle, (ulong)Math.Max(1, timeoutMs));
            if (pointer == IntPtr.Zero) throw new RciException($"the job did not finish within {timeoutMs / 1000} s");
            _reply = Library.Decode(Library.TakeString(pointer), "request_wait");
            return _reply;
        }

        public void Dispose()
        {
            if (Interlocked.Exchange(ref _disposed, 1) != 0) return;
            Native.rci_request_job_free(_handle);
            _handle = IntPtr.Zero;
        }
    }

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
        private delegate IntPtr HandleU64Fn(IntPtr handle, ulong value);
        private delegate IntPtr TwoHandleStringFn(IntPtr handle, IntPtr text);
        private delegate void OneHandleVoidFn(IntPtr handle);
        private delegate void OnePointerVoidFn(IntPtr pointer);
        private delegate IntPtr LastErrorFn();
        private delegate IntPtr StreamFn(IntPtr handle, IntPtr method, IntPtr url, IntPtr headers,
            IntPtr body, IntPtr head, IntPtr chunk, IntPtr userdata);
        private delegate IntPtr StreamOptionsFn(IntPtr handle, IntPtr method, IntPtr url, IntPtr options,
            IntPtr head, IntPtr chunk, IntPtr userdata);
        private delegate IntPtr ThreePointerStringFn(IntPtr handle, IntPtr first, IntPtr second);
        private delegate IntPtr SendFn(IntPtr handle, IntPtr payload, nuint length, int binary);
        private delegate IntPtr UploadFn(IntPtr handle, IntPtr method, IntPtr url, IntPtr options,
            IntPtr read, IntPtr userdata);
        private delegate void JobFreeFn(IntPtr job);
        private delegate IntPtr SendKindFn(IntPtr handle, IntPtr payload, nuint length, IntPtr kind);
        private delegate IntPtr CloseWithFn(IntPtr handle, ushort code, IntPtr reason);
        private delegate IntPtr OpenWithOptionsFn(IntPtr handle, IntPtr url, IntPtr headers, IntPtr options);
        private delegate IntPtr Http3StreamFn(IntPtr handle, IntPtr addr, IntPtr method, IntPtr host, IntPtr path,
            IntPtr headers, IntPtr body, IntPtr head, IntPtr chunk, IntPtr userdata);
        private delegate IntPtr OpenWithCallbacksFn(IntPtr handle, IntPtr url, IntPtr headers, IntPtr options,
            IntPtr onOpen, IntPtr onMessage, IntPtr onError, IntPtr onClose, IntPtr userdata);
        private delegate IntPtr TlsConnectFn(IntPtr profile, IntPtr host, ushort port, IntPtr sni, IntPtr alpn);
        private delegate IntPtr TlsConnectWithCaFn(IntPtr profile, IntPtr host, ushort port, IntPtr sni, IntPtr alpn, IntPtr caPem);
        private delegate long TlsIoFn(IntPtr stream, IntPtr buffer, nuint length);

        internal static uint rci_version() => Marshal.GetDelegateForFunctionPointer<VersionFn>(Function("rci_version"))();
        internal static IntPtr rci_targets() => Marshal.GetDelegateForFunctionPointer<NoArgStringFn>(Function("rci_targets"))();
        internal static IntPtr rci_profiles() => Marshal.GetDelegateForFunctionPointer<NoArgStringFn>(Function("rci_profiles"))();
        internal static IntPtr rci_profile_info(IntPtr profile) => Marshal.GetDelegateForFunctionPointer<OneStringFn>(Function("rci_profile_info"))(profile);
        internal static IntPtr rci_client_new(IntPtr profile) => Marshal.GetDelegateForFunctionPointer<OneStringFn>(Function("rci_client_new"))(profile);
        internal static IntPtr rci_client_new_with_options(IntPtr profile, IntPtr options) => Marshal.GetDelegateForFunctionPointer<TwoStringFn>(Function("rci_client_new_with_options"))(profile, options);
        internal static void rci_client_free(IntPtr handle) => Marshal.GetDelegateForFunctionPointer<OneHandleVoidFn>(Function("rci_client_free"))(handle);
        internal static IntPtr rci_client_profile(IntPtr handle) => Marshal.GetDelegateForFunctionPointer<OneHandleFn>(Function("rci_client_profile"))(handle);
        internal static IntPtr rci_option_keys() => Marshal.GetDelegateForFunctionPointer<NoArgStringFn>(Function("rci_option_keys"))();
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
        internal static IntPtr rci_request_stream_with_options(IntPtr handle, IntPtr method, IntPtr url, IntPtr options, IntPtr head, IntPtr chunk, IntPtr userdata) => Marshal.GetDelegateForFunctionPointer<StreamOptionsFn>(Function("rci_request_stream_with_options"))(handle, method, url, options, head, chunk, userdata);
        internal static IntPtr rci_websocket_open(IntPtr handle, IntPtr url, IntPtr headers) => Marshal.GetDelegateForFunctionPointer<ThreePointerStringFn>(Function("rci_websocket_open"))(handle, url, headers);
        internal static IntPtr rci_websocket_send(IntPtr handle, IntPtr payload, nuint length, int binary) => Marshal.GetDelegateForFunctionPointer<SendFn>(Function("rci_websocket_send"))(handle, payload, length, binary);
        internal static IntPtr rci_websocket_recv(IntPtr handle) => Marshal.GetDelegateForFunctionPointer<OneHandleFn>(Function("rci_websocket_recv"))(handle);
        internal static IntPtr rci_websocket_close(IntPtr handle) => Marshal.GetDelegateForFunctionPointer<OneHandleFn>(Function("rci_websocket_close"))(handle);
        internal static IntPtr rci_client_cookies(IntPtr handle) => Marshal.GetDelegateForFunctionPointer<OneHandleFn>(Function("rci_client_cookies"))(handle);
        internal static IntPtr rci_client_set_cookie(IntPtr handle, IntPtr cookie) => Marshal.GetDelegateForFunctionPointer<TwoHandleStringFn>(Function("rci_client_set_cookie"))(handle, cookie);
        internal static IntPtr rci_client_delete_cookies(IntPtr handle, IntPtr selector) => Marshal.GetDelegateForFunctionPointer<TwoHandleStringFn>(Function("rci_client_delete_cookies"))(handle, selector);
        internal static IntPtr rci_cookie_header(IntPtr handle, IntPtr url, IntPtr options) => Marshal.GetDelegateForFunctionPointer<ThreePointerStringFn>(Function("rci_cookie_header"))(handle, url, options);
        internal static IntPtr rci_form_boundary(IntPtr profile, IntPtr style) => Marshal.GetDelegateForFunctionPointer<TwoStringFn>(Function("rci_form_boundary"))(profile, style);
        internal static IntPtr rci_request_with_options(IntPtr handle, IntPtr method, IntPtr url, IntPtr options) => Marshal.GetDelegateForFunctionPointer<FourStringFn>(Function("rci_request_with_options"))(handle, method, url, options);
        internal static IntPtr rci_client_options(IntPtr handle) => Marshal.GetDelegateForFunctionPointer<OneHandleFn>(Function("rci_client_options"))(handle);
        internal static IntPtr rci_client_terminate(IntPtr handle) => Marshal.GetDelegateForFunctionPointer<OneHandleFn>(Function("rci_client_terminate"))(handle);
        internal static IntPtr rci_client_reset_terminate(IntPtr handle) => Marshal.GetDelegateForFunctionPointer<OneHandleFn>(Function("rci_client_reset_terminate"))(handle);

        // ABI 5. The body source is a managed delegate marshalled with
        // Marshal.GetFunctionPointerForDelegate; the reply of a running job is
        // NULL, so the poll delegate returns the raw pointer.
        internal static IntPtr rci_request_upload(IntPtr handle, IntPtr method, IntPtr url, IntPtr options, IntPtr read, IntPtr userdata) => Marshal.GetDelegateForFunctionPointer<UploadFn>(Function("rci_request_upload"))(handle, method, url, options, read, userdata);
        internal static IntPtr rci_request_start(IntPtr handle, IntPtr method, IntPtr url, IntPtr options) => Marshal.GetDelegateForFunctionPointer<FourStringFn>(Function("rci_request_start"))(handle, method, url, options);
        internal static IntPtr rci_request_poll(IntPtr job) => Marshal.GetDelegateForFunctionPointer<OneHandleFn>(Function("rci_request_poll"))(job);
        internal static IntPtr rci_request_wait(IntPtr job, ulong timeoutMs) => Marshal.GetDelegateForFunctionPointer<HandleU64Fn>(Function("rci_request_wait"))(job, timeoutMs);
        internal static void rci_request_job_free(IntPtr job) => Marshal.GetDelegateForFunctionPointer<JobFreeFn>(Function("rci_request_job_free"))(job);
        internal static IntPtr rci_websocket_send_kind(IntPtr handle, IntPtr payload, nuint length, IntPtr kind) => Marshal.GetDelegateForFunctionPointer<SendKindFn>(Function("rci_websocket_send_kind"))(handle, payload, length, kind);
        internal static IntPtr rci_websocket_close_with(IntPtr handle, ushort code, IntPtr reason) => Marshal.GetDelegateForFunctionPointer<CloseWithFn>(Function("rci_websocket_close_with"))(handle, code, reason);
        internal static IntPtr rci_websocket_open_with_options(IntPtr handle, IntPtr url, IntPtr headers, IntPtr options) => Marshal.GetDelegateForFunctionPointer<OpenWithOptionsFn>(Function("rci_websocket_open_with_options"))(handle, url, headers, options);
        internal static IntPtr rci_http3_stream(IntPtr handle, IntPtr addr, IntPtr method, IntPtr host, IntPtr path,
            IntPtr headers, IntPtr body, IntPtr head, IntPtr chunk, IntPtr userdata) =>
            Marshal.GetDelegateForFunctionPointer<Http3StreamFn>(Function("rci_http3_stream"))(handle, addr, method, host, path, headers, body, head, chunk, userdata);
        internal static IntPtr rci_websocket_open_with_callbacks(IntPtr handle, IntPtr url, IntPtr headers, IntPtr options,
            IntPtr onOpen, IntPtr onMessage, IntPtr onError, IntPtr onClose, IntPtr userdata) =>
            Marshal.GetDelegateForFunctionPointer<OpenWithCallbacksFn>(Function("rci_websocket_open_with_callbacks"))(handle, url, headers, options, onOpen, onMessage, onError, onClose, userdata);
        internal static IntPtr rci_websocket_run(IntPtr handle) => Marshal.GetDelegateForFunctionPointer<OneHandleFn>(Function("rci_websocket_run"))(handle);
        internal static IntPtr rci_tls_connect(IntPtr profile, IntPtr host, ushort port, IntPtr sni, IntPtr alpn) =>
            Marshal.GetDelegateForFunctionPointer<TlsConnectFn>(Function("rci_tls_connect"))(profile, host, port, sni, alpn);
        internal static IntPtr rci_tls_connect_with_ca(IntPtr profile, IntPtr host, ushort port, IntPtr sni, IntPtr alpn, IntPtr caPem) =>
            Marshal.GetDelegateForFunctionPointer<TlsConnectWithCaFn>(Function("rci_tls_connect_with_ca"))(profile, host, port, sni, alpn, caPem);
        internal static long rci_tls_read(IntPtr stream, IntPtr buffer, nuint length) =>
            Marshal.GetDelegateForFunctionPointer<TlsIoFn>(Function("rci_tls_read"))(stream, buffer, length);
        internal static long rci_tls_write(IntPtr stream, IntPtr buffer, nuint length) =>
            Marshal.GetDelegateForFunctionPointer<TlsIoFn>(Function("rci_tls_write"))(stream, buffer, length);
        internal static void rci_tls_shutdown(IntPtr stream) => Marshal.GetDelegateForFunctionPointer<OnePointerVoidFn>(Function("rci_tls_shutdown"))(stream);
        internal static void rci_tls_free(IntPtr stream) => Marshal.GetDelegateForFunctionPointer<OnePointerVoidFn>(Function("rci_tls_free"))(stream);
        internal static IntPtr rci_ftp_get(IntPtr profile, IntPtr url, IntPtr user, IntPtr password, IntPtr caPem) =>
            Marshal.GetDelegateForFunctionPointer<FiveStringFn>(Function("rci_ftp_get"))(profile, url, user, password, caPem);
        internal static IntPtr rci_protocol_run(IntPtr profile, IntPtr url, IntPtr action, IntPtr caPem) =>
            Marshal.GetDelegateForFunctionPointer<FourStringFn>(Function("rci_protocol_run"))(profile, url, action, caPem);

        /// <summary>
        /// rci_request_upload's body source, as an unmanaged function pointer:
        /// the reply is a byte count (0 ends the body, a negative value fails).
        /// `buffer` is a byte array the callback fills, read back by the
        /// runtime; returning a count smaller than the array's length is the
        /// usual case.
        /// </summary>
        [UnmanagedFunctionPointer(CallingConvention.Cdecl)]
        internal delegate long ReadFn(IntPtr userdata, IntPtr buffer, nuint capacity);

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