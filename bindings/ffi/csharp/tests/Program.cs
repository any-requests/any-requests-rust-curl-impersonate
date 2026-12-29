// Tests for the C# binding: a plain console program with a tiny check harness,
// so the test project has no package dependency either.
//
//   python3 python/testserver.py 8765 &
//   RCI_LIB=./lib/librust_curl_impersonate_ffi.so dotnet run -c Release
//
// Exit code 0 means every check held. The first block compares the P/Invoke
// declarations against rci.h, which is what keeps the hand-written externs in
// step with the header.

using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Text.Json;
using System.Text.RegularExpressions;
using Rci;

namespace RciTests
{
    internal static class Program
    {
        private static int _checks;
        private static readonly List<string> Failures = new();

        private static string Base => Environment.GetEnvironmentVariable("RCI_BASE") ?? "http://127.0.0.1:8765";

        private static void Check(string label, bool held, string? detail = null)
        {
            _checks++;
            if (held)
            {
                Console.WriteLine($"ok   {label}");
            }
            else
            {
                Failures.Add(label);
                Console.WriteLine($"FAIL {label}{(detail is null ? "" : " — " + detail)}");
            }
        }

        private static void Expect<T>(string label, string pattern, Action body) where T : Exception
        {
            try
            {
                body();
            }
            catch (T error)
            {
                Check(label, Regex.IsMatch(error.Message, pattern), error.Message);
                return;
            }
            Check(label, false, "no exception was raised");
        }

        private static int Main()
        {
            // -- 1. declarations against rci.h ---------------------------------
            // The test project runs from bindings/ffi/csharp/tests, so the header
            // that ships with the library is two levels up.
            var headerPath = Environment.GetEnvironmentVariable("RCI_HEADER")
                             ?? (File.Exists(Path.Combine("..", "..", "rci.h"))
                                 ? Path.Combine("..", "..", "rci.h")
                                 : Path.Combine("..", "rci.h"));
            if (File.Exists(headerPath))
            {
                var header = File.ReadAllText(headerPath);
                var declared = Regex.Matches(header, @"rci_[a-z0-9_]+(?=\()")
                    .Select(match => match.Value).Distinct().ToList();
                // The binding sits next to the header in the repository
                // (`bindings/ffi/rci.h` + `bindings/ffi/csharp/Rci.cs`), so the
                // binding is found from the header's own directory; the
                // process starts in the repository root, not the project.
                var binding = File.ReadAllText(
                    Path.Combine(Path.GetDirectoryName(headerPath)!, "csharp", "Rci.cs"));
                // The binding binds with dlsym, so names are string literals
                // passed to Function("..."); collect them straight from the
                // source instead of trying to match both declaration shapes.
                var bound = Regex.Matches(binding, @"rci_[a-z0-9_]+")
                    .Select(match => match.Value)
                    .Where(name => binding.Contains($"Function(\"{name}\")"))
                    .Distinct().ToList();
                Check("the header's functions are all imported",
                      declared.Except(bound).Any() == false,
                      string.Join(", ", declared.Except(bound)));
                Check("73 functions are imported", declared.Except(bound).Any() == false && declared.Count == 73, declared.Count.ToString());
                Check("rci.h exposes 73 functions", declared.Count == 73, declared.Count.ToString());
            }
            else
            {
                Check("rci.h is available to compare against", false, headerPath);
            }

            try
            {
                var library = new Library();
                Check("the ABI reports version 2 or newer", library.AbiVersion >= 2, library.AbiVersion.ToString());

                var targets = library.Targets();
                Check("48 presets", targets.Count == 48, targets.Count.ToString());
                var profiles = library.Profiles();
                Check("more profiles than presets", profiles.Count > targets.Count, profiles.Count.ToString());
                Check("every preset is selectable", targets.Except(profiles).Any() == false);

                var info = library.ProfileInfo("chrome150");
                Check("profile family", info["family"].GetString() == "chrome", info["family"].ToString());
                Check("chrome150 has http3", info["has_http3"].GetBoolean());
                Check("form_boundary names the webkit shape", library.FormBoundary("chrome150").StartsWith("------WebKitFormBoundary"));
                Check("form_boundary names the firefox shape", library.FormBoundary("firefox147").StartsWith("------geckoformboundary"));
                try { library.FormBoundary("okhttp4_android"); Check("a profile with no boundary raises", false); }
                catch (RciException error) { Check("a profile with no boundary raises", Regex.IsMatch(error.Message, "no form_boundary"), error.Message); }
                Expect<RciException>("an unknown profile throws", "unknown profile",
                    () => library.ProfileInfo("definitely-not-a-profile"));

                // -- requests -----------------------------------------------
                using var client = library.Client("chrome150");
                var reply = client.Get(Base + "/index.html");
                Check("GET status 200", reply.Status == 200, reply.Status.ToString());
                Check("GET body", reply.Text == "hello from rust-curl-impersonate", reply.Text);
                Check("GET reports a version", reply.Version is "HTTP/1.1" or "HTTP/2.0", reply.Version);
                Check("header lookup ignores case", reply.Header("CONTENT-TYPE")?.Contains("text/plain") == true,
                      reply.Header("content-type") ?? "");

                var binary = library.Get("chrome150", Base + "/rci-smoke.bin");
                Check("a binary body is flagged", !binary.BodyIsText);
                Check("hex decodes back",
                      binary.Content().SequenceEqual(new byte[] { 0, 1, 2, 0xff, 0xfe, 0x20, 0x62, 0x69, 0x6e, 0x61, 0x72, 0x79 }),
                      string.Join(" ", binary.Content()));

                // Keep the marshalled arguments in named locals: a throw while
                // P/Invoke is marshalling a fresh List<string[]> has been
                // suspected in the intermittent double free at exit.
                var markerHeaders = new List<string[]> { new[] { "x-marker", "csharp" } };
                var echoed = client.RequestWithHeaders("POST", Base + "/echo", markerHeaders, "{\"a\":1}");
                var reflected = JsonDocument.Parse(echoed.Text).RootElement;
                Check("per-request header arrived",
                      reflected.GetProperty("headers").GetProperty("x-marker").GetString() == "csharp");
                Check("POST body arrived", reflected.GetProperty("body").GetString() == "{\"a\":1}");

                Expect<RciException>("an invalid option throws", "invalid options",
                    () => library.Client("chrome150", new Options { Proxy = "http://127.0.0.1:1", TimeoutMs = -1 }));
                using var typed = library.Client("chrome150", new Options
                {
                    TimeoutMs = 5000,
                    Headers = new List<string[]> { new[] { "accept-language", "zh-CN" } },
                });
                Check("a known option is accepted", true);

                using var modernOptions = library.Client("chrome150", new Options
                {
                    Proxies = new Dictionary<string, string> { ["all"] = "http://127.0.0.1:1" },
                    ProxyAuth = new List<string> { "user", "pass" },
                    NoSystemProxy = true,
                    EchConfig = "AAAA",
                });
                var recorded = JsonDocument.Parse(modernOptions.Options()).RootElement.GetProperty("options");
                Check("proxies reach the handle",
                      recorded.GetProperty("proxies").GetProperty("all").GetString() == "http://127.0.0.1:1");
                Check("proxy_auth reaches the handle",
                      recorded.GetProperty("proxy_auth")[1].GetString() == "pass");
                Check("no_system_proxy reaches the handle", recorded.GetProperty("no_system_proxy").GetBoolean());
                Check("ech_config reaches the handle", recorded.GetProperty("ech_config").GetString() == "AAAA");
                Expect<RciException>("Extra is verbatim and the library refuses a typo", "unknown field",
                    () => library.Client("chrome150", new Options { Extra = new Dictionary<string, object?> { ["timeoutms"] = 1000 } }));

                // -- redirect policy ---------------------------------------
                var redirect = library.Get("chrome150", Base + "/redirect");
                Check("a redirect is followed by default", redirect.Status == 200, redirect.Status.ToString());
                Check("the final URL is index.html", redirect.Url.EndsWith("/index.html"), redirect.Url);
                using (var stopping = library.Client("chrome150", new Options { FollowRedirects = false }))
                {
                    var stopped = stopping.Get(Base + "/redirect");
                    Check("FollowRedirects=false returns the 3xx", stopped.Status == 302, stopped.Status.ToString());
                    Check("Location is present", stopped.Header("Location") is not null);
                }
                // The client is disposed before the exception propagates. `using var`
                // inside the Expect lambda holds it until the lambda's scope unwinds,
                // which is after the assertion helper has re-thrown; the handle then
                // outlives the code that assumes it is gone, and the next SafeHandle
                // release hits freed memory (reported as "double free" at exit).
                var safeClient = library.Client("chrome150", new Options { FollowSafe = true });
                string? refusal = null;
                try
                {
                    safeClient.Get(Base + "/redirect");
                }
                catch (RciException error)
                {
                    refusal = error.Message;
                }
                finally
                {
                    safeClient.Dispose();
                }
                Check("follow_safe refuses a loopback hop", Regex.IsMatch(refusal ?? "", "blocked"), refusal ?? "no error");

                // -- state on the handle -----------------------------------
                using (var persistent = library.Client("chrome150"))
                {
                    persistent.Get(Base + "/cookie");
                    var cookieEcho = JsonDocument.Parse(persistent.Get(Base + "/echo").Text).RootElement;
                    Check("the cookie jar carried to the next request",
                          cookieEcho.GetProperty("headers").GetProperty("cookie").GetString()?.Contains("sid=abc123") == true,
                          cookieEcho.GetProperty("headers").GetProperty("cookie").GetString() ?? "");
                    Check("the cookie change is recorded", persistent.Activity()["cookies"].Count > 0);
                }

                // -- ABI 4: options, cookies, terminate ----------------------
                using (var modern = library.Client("chrome150"))
                {
                    var optionsReply = modern.RequestWithOptions("POST", Base + "/echo",
                        new Dictionary<string, object> { ["json"] = new Dictionary<string, object> { ["a"] = 1 } });
                    Check("request_with_options reaches the server", optionsReply.Status == 200, optionsReply.Text);
                    Check("the handle reports its options", modern.Options().Contains("\"options\""));
                    modern.Get(Base + "/cookie");
                    Check("the cookie jar carries attributes", modern.Cookies().Contains("\"domain\""));
                    modern.Terminate();
                    Expect<RciException>("a terminated handle refuses the next call", "terminated",
                        () => modern.Get(Base + "/index.html"));
                    modern.ResetTerminate();
                    Check("reset lets the handle send again", modern.Get(Base + "/index.html").Status == 200);
                }

                Check("wire profile", client.WireProfile() == "chrome150", client.WireProfile());
                client.Get(Base + "/index.html");
                Check("last headers are introspectable", client.LastHeaders().Count > 0);
                client.Dispose();
                Expect<RciException>("a disposed client throws", "closed", () => client.Get(Base + "/index.html"));

                // -- ABI 5: streaming upload and background jobs -------------
                using (var uploader = library.Client("chrome150"))
                {
                    var pieces = new Queue<byte[]?>(new byte[]?[]
                    {
                        System.Text.Encoding.UTF8.GetBytes("hello "),
                        Array.Empty<byte>(),
                        System.Text.Encoding.UTF8.GetBytes("streamed "),
                        System.Text.Encoding.UTF8.GetBytes("body"),
                        null,
                    });
                    var uploaded = uploader.RequestUpload("POST", Base + "/echo", () => pieces.Dequeue());
                    using var uploadEcho = JsonDocument.Parse(uploaded.Text);
                    Check("a streamed upload arrives whole",
                          uploadEcho.RootElement.GetProperty("body").GetString() == "hello streamed body",
                          uploadEcho.RootElement.GetProperty("body").GetString());
                    Check("the server saw chunked framing",
                          uploadEcho.RootElement.GetProperty("headers").GetProperty("transfer-encoding").GetString() == "chunked");
                    Expect<RciException>("a failing producer raises its own exception", "the producer broke", () =>
                    {
                        var broken = new Queue<byte[]>(new[] { System.Text.Encoding.UTF8.GetBytes("first") });
                        uploader.RequestUpload("POST", Base + "/echo", () =>
                        {
                            if (broken.Count > 0) return broken.Dequeue();
                            throw new RciException("the producer broke");
                        });
                    });
                    Expect<RciException>("a second body source is refused", "cannot be combined", () =>
                        uploader.RequestUpload("POST", Base + "/echo", () => System.Text.Encoding.UTF8.GetBytes("x"),
                            new { json = new { a = 1 } }));
                }

                using (var jobbed = library.Client("chrome150"))
                {
                    using var job = jobbed.Start("GET", Base + "/index.html");
                    var jobReply = job.Wait();
                    Check("a background job returns the reply", jobReply.Status == 200, jobReply.Status.ToString());
                }

                // -- cookie jar writes (ABI 5) -------------------------------
                using (var cookied = library.Client("chrome150"))
                {
                    cookied.SetCookie("sid", "manual");
                    Check("a manually set cookie is in the jar", cookied.Cookies().Contains("\"name\":\"sid\""),
                          cookied.Cookies());
                    Check("a manually set cookie is sent",
                          JsonDocument.Parse(cookied.Get(Base + "/echo").Text).RootElement.GetProperty("headers")
                              .GetProperty("cookie").GetString()!.Contains("sid=manual"));
                    Check("deleting by name removes one", cookied.DeleteCookies("sid") == 1);
                    cookied.SetCookie("a", "1");
                    cookied.SetCookie("b", "2");
                    Check("deleting all removes the rest", cookied.DeleteCookies() == 2);
                }

                // -- runtime registration -----------------------------------
                library.LoadFingerprints(
                    "[{\"name\":\"csharp_test_client\",\"extends\":\"chrome150\",\"family\":\"chrome\",\"platform\":\"linux\"}]");
                Check("a registered record resolves",
                      library.ProfileInfo("csharp_test_client")["wire"].GetString() == "chrome150");
                Expect<RciException>("an unbuildable record is rejected", "NO_CIPHER_MATCH", () =>
                    library.LoadFingerprints("[{\"name\":\"csharp_bad\",\"tls\":{\"ciphers\":\"NOT_A_CIPHER\"}}]"));

                // -- the named keys survive the ABI (rci_option_keys) ---------
                var keys = library.OptionKeys();
                Check("the handle option keys are readable",
                      keys.ContainsKey("handle") && keys["handle"].ValueKind == JsonValueKind.Array,
                      string.Join(", ", keys.Keys));
                var known = keys["handle"].EnumerateArray().Select(k => k.GetString()).ToHashSet();
                var stale = NamedOptionKeys.All.Where(k => !known.Contains(k)).ToList();
                Check("every named option key is one the library accepts", stale.Count == 0, string.Join(", ", stale));
                Check("the handle table names over 90 keys", known.Count >= 90, known.Count.ToString());

                // -- ABI 12: the catalogue and the provider registry ----------
                Check("libraries are enumerated", library.Libraries().Contains("webkit"));
                var records = library.LibraryRecords("webkit");
                Check("a library catalogues its versions", records["versions"].GetArrayLength() > 0);
                var cover = library.LibraryVersion("webkit", "26.0");
                Check("a version resolves to its entry", cover["name"].GetString() == "ios_safari26",
                      cover["name"].ToString());
                Expect<RciException>("an unknown library is refused", "unknown_library",
                    () => library.LibraryRecords("no-such-library"));
                using (var pooled = library.ClientFromPool("webkit", "newest"))
                {
                    Check("a pooled client names a profile", pooled.WireProfile().Length > 0, pooled.WireProfile());
                }
                var providers = library.Providers();
                Check("the embedded provider is first", providers[0]["id"].GetString() == "builtin");
                Check("provider_of names the builtin library for a family",
                      library.ProviderOf("chrome")["id"].GetString() == "builtin");
                Check("refresh reports a list",
                      library.RefreshProviders()["refreshed"].ValueKind == JsonValueKind.Array);
                // The earlier `client` was disposed on purpose; this one is live.
                using (var queried = library.Client("chrome150"))
                {
                    Check("a direct DNS lookup is reportable", queried.DirectQueries().Count >= 0);
                }

                // -- ABI 14: custom targets, negotiation ----------------------
                var installed = library.InstallProfile(
                    JsonSerializer.Serialize(new Dictionary<string, object>
                    {
                        ["name"] = "csharp_installed",
                        ["cipher_list"] = "ECDHE-RSA-AES128-GCM-SHA256",
                    }));
                Check("installProfile answers the record", installed["name"].GetString() == "csharp_installed",
                      installed["name"].ToString());
                Check("an installed record is selectable", library.ProfileInfo("csharp_installed")["wire"].GetString() == "csharp_installed");
                Expect<RciException>("a built-in name is refused", "built-in",
                    () => library.InstallProfile("{\"name\":\"chrome150\"}"));
                var alias = library.RegisterProfile("csharp_alias", "csharp_installed");
                Check("registerProfile answers the alias", alias["name"].GetString() == "csharp_alias");
                var negotiated = library.ProfileHeadersAfterNegotiation("chrome150", http3: true);
                Check("the negotiated header set names http3", negotiated["http3"].GetBoolean());
                Check("the negotiated header set has headers", negotiated["headers"].GetArrayLength() > 0);
                Expect<RciException>("an unknown profile has no header set", "unknown profile",
                    () => library.ProfileHeadersAfterNegotiation("no-such-profile"));

                // -- Options: the newly named fields reach the library --------
                using (var named = library.Client("chrome150", new Options
                       {
                           ReadTimeoutMs = 7000,
                           LocalAddress = "127.0.0.1",
                           RetryDelayMs = 250,
                           Extra = new Dictionary<string, object?> { ["http2_pseudo_order"] = "m,a,s,p" },
                       }))
                {
                    var options = JsonDocument.Parse(named.Options()).RootElement;
                    var namedOptions = options.GetProperty("options");
                    Check("a named read timeout reaches the library", namedOptions.GetProperty("read_timeout_ms").GetInt64() == 7000,
                          namedOptions.ToString());
                    Check("a named local address reaches the library", namedOptions.GetProperty("local_address").GetString() == "127.0.0.1",
                          namedOptions.ToString());
                    Check("a named retry delay reaches the library", namedOptions.GetProperty("retry_delay_ms").GetInt64() == 250,
                          namedOptions.ToString());
                    Check("Extra passes http2_pseudo_order through", namedOptions.TryGetProperty("http2_pseudo_order", out _),
                          namedOptions.ToString());
                }

                // -- ABI 14: a protocol session ------------------------------
                var port = SmtpFixture.Start();
                using (var session = library.SessionOpen("chrome150", "smtp", $"smtp://127.0.0.1:{port}", sni: "localhost"))
                {
                    var greeting = session.Recv(-1);
                    Check("the session greeting is the first recv", greeting["text"].GetString() == "220 lab ESMTP\r\n",
                          greeting["text"].ToString());
                    var ehloReply = session.Send("EHLO localhost");
                    Check("send reads the first line of a multi-line reply",
                          ehloReply["line"].GetString()!.StartsWith("250-"), ehloReply["line"].ToString());
                    var pushed = session.TakeLine();
                    Check("takeLine reports the pushed second line", pushed["text"].GetString() == "250 OK\r\n",
                          pushed["text"].ToString());
                    var noop = session.Send("NOOP");
                    Check("send reads the single-line reply", noop["line"].GetString() == "250 ok", noop["line"].ToString());
                    Check("recv(0) does not block on an idle peer", session.Recv(0)["length"].GetInt64() == 0);
                    Check("take(0) answers what is buffered", session.Take(0)["length"].GetInt64() == 0);
                    session.Send("QUIT");
                }
                Expect<RciException>("a kind the scheme does not speak is refused", "does not speak",
                    () => library.SessionOpen("chrome150", "imap", "smtp://127.0.0.1:1"));
                Expect<RciException>("an unknown session kind is refused", "unknown session kind",
                    () => library.SessionOpen("chrome150", "smtp2", "smtp://127.0.0.1:1"));

                if (Environment.GetEnvironmentVariable("CSHARP_NETWORK") is not null)
                {
                    using var http1 = library.Client("chrome150", new Options { Http1Only = true });
                    var publicReply = http1.Get("https://example.com/");
                    Check("http1_only forces HTTP/1.1", publicReply.Version == "HTTP/1.1", publicReply.Version);
                }
                else
                {
                    Console.WriteLine("skip http1_only over the public internet (set CSHARP_NETWORK=1)");
                }
            }
            catch (Exception error)
            {
                Console.WriteLine($"aborted: {error}");
                return 1;
            }

            Console.WriteLine($"\n{_checks - Failures.Count}/{_checks} checks passed");
            return Failures.Count == 0 ? 0 : 1;
        }

    }

    /// <summary>
    /// A one-connection SMTP server in its own thread. rci_session_open connects
    /// synchronously, so the accepting socket cannot live on the calling thread
    /// without deadlocking.
    /// </summary>
    internal static class SmtpFixture
    {
        public static int Start()
        {
            var listener = new System.Net.Sockets.TcpListener(System.Net.IPAddress.Loopback, 0);
            listener.Start();
            var port = ((System.Net.IPEndPoint)listener.LocalEndpoint).Port;
            var thread = new System.Threading.Thread(() =>
            {
                try
                {
                    using var socket = listener.AcceptTcpClient();
                    using var stream = socket.GetStream();
                    void WriteRaw(string text)
                    {
                        var bytes = System.Text.Encoding.ASCII.GetBytes(text);
                        stream.Write(bytes, 0, bytes.Length);
                        stream.Flush();
                    }
                    void Write(string line) => WriteRaw(line + "\r\n");
                    Write("220 lab ESMTP");
                    using var reader = new System.IO.StreamReader(stream, System.Text.Encoding.ASCII, false, 1024, leaveOpen: true);
                    string? line;
                    while ((line = reader.ReadLine()) is not null)
                    {
                        // One write, like the Ruby and Go fixtures: `takeLine`
                        // reports only what is buffered, so a reply split over
                        // two segments would race the second line's arrival.
                        if (line == "EHLO localhost") { WriteRaw("250-lab\r\n250 OK\r\n"); }
                        else if (line == "QUIT") { Write("221 bye"); break; }
                        else Write("250 ok");
                    }
                }
                catch (Exception)
                {
                    // The listener is closed when the test finishes; the thread ends there.
                }
            }) { IsBackground = true };
            thread.Start();
            return port;
        }
    }
}
