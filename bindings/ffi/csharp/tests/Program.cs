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
            var headerPath = Environment.GetEnvironmentVariable("RCI_HEADER")
                             ?? Path.Combine("..", "rci.h");
            if (File.Exists(headerPath))
            {
                var header = File.ReadAllText(headerPath);
                var declared = Regex.Matches(header, @"rci_[a-z0-9_]+(?=\()")
                    .Select(match => match.Value).Distinct().ToList();
                var binding = File.ReadAllText("Rci.cs");
                // The binding binds with dlsym, so names are string literals
                // passed to Function("..."); collect them straight from the
                // source instead of trying to match both declaration shapes.
                var bound = Regex.Matches(binding, @"rci_[a-z0-9_]+")
                    .Select(match => match.Value)
                    .Where(name => binding.Contains($"Function(\"{name}\")"))
                    .Distinct().ToList();
                Check("51 functions are imported",
                      declared.Except(bound).Any() == false,
                      string.Join(", ", declared.Except(bound)));
                Check("rci.h exposes 51 functions", declared.Count == 51, declared.Count.ToString());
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

                // -- optional network check ----------------------------------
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
}
