<?php
/**
 * Tests for the PHP binding. Plain PHP, no PHPUnit: the binding has no
 * dependencies and neither do its checks.
 *
 *     python3 local_echo_server.py 8765 &
 *     RCI_LIB=/path/to/librust_curl_impersonate_ffi.so php tests.php
 *
 * Exit code 0 means every check held. The first block compares the inline FFI
 * declarations against rci.h, which is the one place PHP's cdef has to keep a
 * hand-maintained copy in step.
 */

require __DIR__ . '/rci.php';

$base = getenv('RCI_BASE') ?: 'http://127.0.0.1:8765';
$failures = [];
$checks = 0;

function check(string $label, bool $held, string $detail = ''): void
{
    global $failures, $checks;
    $checks++;
    if (!$held) {
        $failures[] = "$label" . ($detail !== '' ? ": $detail" : '');
        echo "FAIL $label" . ($detail !== '' ? ": $detail" : '') . "\n";
    } else {
        echo "ok   $label\n";
    }
}

function expectException(string $label, string $pattern, callable $body): void
{
    try {
        $body();
    } catch (Throwable $error) {
        check($label, (bool) preg_match($pattern, $error->getMessage()), $error->getMessage());
        return;
    }
    check($label, false, 'no exception was raised');
}

// -- 1. the inline declarations match rci.h ---------------------------------

$header = getenv('RCI_HEADER') ?: __DIR__ . '/../rci.h';
if (is_file($header)) {
    preg_match_all('/(rci_[a-z0-9_]+)\(/', file_get_contents($header), $names);
    $headerFunctions = array_values(array_unique($names[1]));
    preg_match_all('/(rci_[a-z0-9_]+)\(/', file_get_contents(__DIR__ . '/rci.php'), $inline);
    $inlineFunctions = array_values(array_unique($inline[1]));
    $missing = array_diff($headerFunctions, $inlineFunctions);
    check('rci.php declares every function rci.h declares', $missing === [], implode(', ', $missing));
    $extra = array_diff($inlineFunctions, $headerFunctions);
    check('rci.php declares nothing rci.h does not', $extra === [], implode(', ', $extra));
    check('rci.h exposes 73 functions', count($headerFunctions) === 73, (string) count($headerFunctions));
} else {
    check('rci.h is available to compare against', false, $header);
}

// -- 2. the surface ---------------------------------------------------------

$rci = new Rci();
check('the ABI reports version 2 or newer', $rci->abiVersion >= 2, (string) $rci->abiVersion);

$targets = $rci->targets();
check('48 presets', count($targets) === 48, (string) count($targets));
$profiles = $rci->profiles();
check('more profiles than presets', count($profiles) > count($targets), (string) count($profiles));
check('every preset is selectable', array_diff($targets, $profiles) === []);

check('form_boundary names the webkit shape', str_starts_with($rci->formBoundary('chrome150'), '------WebKitFormBoundary'));
check('form_boundary names the firefox shape', str_starts_with($rci->formBoundary('firefox147'), '------geckoformboundary'));
try { $rci->formBoundary('okhttp4_android'); check('a profile with no boundary raises', false); }
catch (RciError $error) { check('a profile with no boundary raises', (bool) preg_match('/no form_boundary/', $error->getMessage()), $error->getMessage()); }
$info = $rci->profileInfo('chrome150');
check('profile family', ($info['family'] ?? '') === 'chrome', (string) ($info['family'] ?? ''));
check('chrome150 has http3', ($info['has_http3'] ?? false) === true);
expectException('unknown profile is an error', '/unknown profile/', function () use ($rci) {
    $rci->profileInfo('definitely-not-a-profile');
});

// -- 3. requests ------------------------------------------------------------

$client = $rci->client('chrome150');
$reply = $client->get("$base/index.html");
check('GET status 200', $reply->status === 200, (string) $reply->status);
check('GET body is text', $reply->bodyIsText === true);
check('GET body content', $reply->text() === 'hello from rust-curl-impersonate', $reply->text());
check('GET reports a version', in_array($reply->version, ['HTTP/1.1', 'HTTP/2.0'], true), $reply->version);
check('header lookup is case-insensitive', str_contains((string) $reply->header('CONTENT-TYPE'), 'text/plain'));

$binary = $rci->get('chrome150', "$base/rci-smoke.bin");
check('non-utf8 body is not text', $binary->bodyIsText === false);
check('hex decodes back', $binary->content() === "\x00\x01\x02\xff\xfe binary", bin2hex($binary->content()));

$echo = $client->requestWithHeaders('POST', "$base/echo", [['x-marker', 'php']], '{"a":1}');
$reflected = json_decode($echo->text(), true);
check('per-request header arrived', ($reflected['headers']['x-marker'] ?? '') === 'php');
check('POST body arrived', ($reflected['body'] ?? '') === '{"a":1}');

expectException('an unknown option is refused', '/unknown field/', function () use ($rci) {
    $rci->client('chrome150', ['timeoutms' => 1000]);
});
$modern = $rci->client('chrome150', [
    'proxies' => ['all' => 'http://127.0.0.1:1'],
    'proxy_auth' => ['user', 'pass'],
    'no_system_proxy' => true,
]);
$recorded = $modern->options();
check('new ABI options pass through', ($recorded['proxies'] ?? null) === ['all' => 'http://127.0.0.1:1'], json_encode($recorded));
$modern->close();
$typed = $rci->client('chrome150', [
    'timeout_ms' => 5000,
    'headers' => [['accept-language', 'zh-CN']],
]);
$typed->close();
check('a known option is accepted', true);

// -- 4. redirect policy -----------------------------------------------------

$redirect = $rci->get('chrome150', "$base/redirect");
check('a redirect is followed by default', $redirect->status === 200, (string) $redirect->status);
check('the final URL is index.html', str_ends_with($redirect->url, '/index.html'), (string) $redirect->url);
$stopping = $rci->client('chrome150', ['follow_redirects' => false]);
$stopped = $stopping->get("$base/redirect");
$stopping->close();
check('follow_redirects=false returns the 3xx', $stopped->status === 302, (string) $stopped->status);
check('Location is present', $stopped->header('Location') !== null, (string) $stopped->header('Location'));

expectException('follow_safe refuses a loopback hop', '/blocked/', function () use ($rci, $base) {
    $client = $rci->client('chrome150', ['follow_safe' => true]);
    try {
        $client->get("$base/redirect");
    } finally {
        $client->close();
    }
});

// -- 5. state on the handle -------------------------------------------------

$persistent = $rci->client('chrome150');
$persistent->get("$base/cookie");
$cookieEcho = json_decode($persistent->get("$base/echo")->text(), true);
check('the cookie jar carried to the next request', str_contains((string) ($cookieEcho['headers']['cookie'] ?? ''), 'sid=abc123'), (string) ($cookieEcho['headers']['cookie'] ?? ''));
$activity = $persistent->activity();
check('the cookie change is recorded', count($activity['cookies'] ?? []) >= 1, json_encode($activity));
$persistent->close();

check('wire profile', $client->wireProfile() === 'chrome150', $client->wireProfile());
$client->get("$base/index.html");
check('last headers are introspectable', count($client->lastHeaders()) > 0);
$client->close();
expectException('a closed client refuses requests', '/closed/', function () use ($client, $base) {
    $client->get("$base/index.html");
});

// -- ABI 5: streaming upload and background jobs -----------------------------

$uploader = $rci->client('chrome150');
$pieces = ['hello ', '', 'streamed ', 'body'];
$streamed = $uploader->requestUpload('POST', "$base/echo", function ($capacity) use (&$pieces) {
    return $pieces === [] ? null : array_shift($pieces);
});
$echoed = json_decode($streamed->text(), true);
check('a streamed upload arrives whole', ($echoed['body'] ?? '') === 'hello streamed body', (string) ($echoed['body'] ?? ''));
check('the server saw chunked framing',
    ($echoed['headers']['transfer-encoding'] ?? '') === 'chunked', (string) ($echoed['headers']['transfer-encoding'] ?? ''));

expectException('a failing producer raises its own error', '/the producer broke/', function () use ($uploader, $base) {
    $uploader->requestUpload('POST', "$base/echo", function () {
        throw new RuntimeException('the producer broke');
    });
});
expectException('a second body source is refused', '/cannot be combined/', function () use ($uploader, $base) {
    $uploader->requestUpload('POST', "$base/echo", function () {
        return 'x';
    }, ['json' => ['a' => 1]]);
});
$uploader->close();

$jobbed = $rci->client('chrome150');
$job = $jobbed->start('GET', "$base/index.html");
$reply = $job->wait();
check('a background job returns the response', $reply->status === 200, (string) $reply->status);
$job->free();
$jobbed->close();

// -- cookie jar writes (ABI 5) ----------------------------------------------

$cookied = $rci->client('chrome150');
$cookied->setCookie('sid', 'manual');
$jar = $cookied->cookies();
$found = false;
foreach ($jar as $row) {
    if ($row['name'] === 'sid' && $row['value'] === 'manual') {
        $found = true;
    }
}
check('a manually set cookie is in the jar', $found, json_encode($jar));
$echoedCookies = json_decode($cookied->get("$base/echo")->text(), true);
check('a manually set cookie is sent',
    str_contains((string) ($echoedCookies['headers']['cookie'] ?? ''), 'sid=manual'));
check('deleting by name removes one', $cookied->deleteCookies('sid') === 1);
$cookied->setCookie('a', '1');
$cookied->setCookie('b', '2');
check('deleting all removes the rest', $cookied->deleteCookies() === 2);
$cookied->close();

// -- 6. runtime registration ------------------------------------------------

$rci->loadFingerprints('[{"name":"php_test_client","extends":"chrome150","family":"chrome","platform":"linux"}]');
check('a registered record resolves', ($rci->profileInfo('php_test_client')['wire'] ?? '') === 'chrome150');
expectException('an unbuildable record is rejected', '/NO_CIPHER_MATCH/', function () use ($rci) {
    $rci->loadFingerprints('[{"name":"php_bad","tls":{"ciphers":"NOT_A_CIPHER"}}]');
});

// -- 6b. the named keys survive the ABI (rci_option_keys) -------------------

$keys = $rci->optionKeys();
check('the handle option keys are readable', isset($keys['handle']) && is_array($keys['handle']), json_encode(array_keys($keys)));
$known = array_flip($keys['handle'] ?? []);
check('every named option key is one the library accepts', array_diff(RCI_NAMED_OPTION_KEYS, array_keys($known)) === [],
    implode(', ', array_diff(RCI_NAMED_OPTION_KEYS, array_keys($known))));
check('the handle table names over 90 keys', count($keys['handle'] ?? []) >= 90, (string) count($keys['handle'] ?? []));

// -- 6c. ABI 12: the library catalogue and provider registry ---------------

$libraries = $rci->libraries();
check('libraries are enumerated', in_array('webkit', $libraries, true), implode(', ', $libraries));
$records = $rci->libraryRecords('webkit');
check('a library catalogues its versions', isset($records['versions']) && count($records['versions']) > 0, json_encode(array_keys($records)));
$cover = $rci->libraryVersion('webkit', '26.0');
check('a version resolves to its entry', ($cover['name'] ?? '') === 'ios_safari26', json_encode($cover));
expectException('an unknown library is refused', '/unknown_library/', function () use ($rci) {
    $rci->libraryRecords('no-such-library');
});
$pooled = $rci->clientFromPool('webkit', 'newest');
check('a pooled client names the library', $pooled->wireProfile() !== '', $pooled->wireProfile());
$pooled->close();
$providers = $rci->providers();
check('the embedded provider is first', ($providers[0]['id'] ?? '') === 'builtin', json_encode($providers));
check('provider_of names the builtin library for a family', ($rci->providerOf('chrome')['id'] ?? '') === 'builtin',
    json_encode($rci->providerOf('chrome')));
$live = $rci->client('chrome150');
$live->get("$base/index.html");
check('a direct DNS lookup is reportable', is_array($live->directQueries()), json_encode($live->directQueries()));
$live->close();
$refreshed = $rci->refreshProviders();
check('refresh reports a list', isset($refreshed['refreshed']) && is_array($refreshed['refreshed']), json_encode($refreshed));

// -- 6d. ABI 14: custom targets, negotiation -------------------------------

$installed = $rci->installProfile(json_encode(['name' => 'php_installed', 'cipher_list' => 'ECDHE-RSA-AES128-GCM-SHA256']));
check('installProfile answers the record', ($installed['name'] ?? '') === 'php_installed', json_encode($installed));
check('an installed record is selectable', $rci->profileInfo('php_installed')['wire'] === 'php_installed');
expectException('a built-in name is refused', '/built-in/', function () use ($rci) {
    $rci->installProfile('{"name":"chrome150"}');
});
$alias = $rci->registerProfile('php_alias', 'php_installed');
check('registerProfile answers the alias', ($alias['name'] ?? '') === 'php_alias', json_encode($alias));
$headers = $rci->profileHeadersAfterNegotiation('chrome150', true);
check('the negotiated header set names http3', ($headers['http3'] ?? false) === true, json_encode(array_keys($headers)));
check('the negotiated header set has headers', count($headers['headers'] ?? []) > 0);
expectException('an unknown profile has no header set', '/unknown profile/', function () use ($rci) {
    $rci->profileHeadersAfterNegotiation('no-such-profile', false);
});

// -- 6e. ABI 14: a protocol session ----------------------------------------

// The fixture SMTP server runs in a child process: rci_session_open connects
// synchronously, so this process's own accept cannot fire during the open.
$port = 0;
$fixture = __DIR__ . '/../tmp_smtp_fixture_' . getmypid() . '.php';
file_put_contents($fixture, '<?php
$server = stream_socket_server("tcp://127.0.0.1:0", $errno, $errstr);
if (!$server) { fwrite(STDERR, "$errstr\n"); exit(1); }
$name = stream_socket_get_name($server, false);
$port = (int) substr($name, strrpos($name, ":") + 1);
echo $port, "\n";
flush();
$conn = stream_socket_accept($server, 10);
if (!$conn) exit(1);
fwrite($conn, "220 lab ESMTP\r\n");
while (!feof($conn)) {
    $line = rtrim((string) fgets($conn), "\r\n");
    if ($line === "") break;
    if ($line === "EHLO localhost") fwrite($conn, "250-lab\r\n250 OK\r\n");
    elseif ($line === "QUIT") { fwrite($conn, "221 bye\r\n"); break; }
    else fwrite($conn, "250 ok\r\n");
}
fclose($conn);
');
$descriptors = [0 => ['pipe', 'w'], 1 => ['pipe', 'w'], 2 => ['pipe', 'w']];
$child = proc_open([PHP_BINARY, $fixture], $descriptors, $pipes);
if (is_resource($child)) {
    $port = (int) trim((string) fgets($pipes[1]));
    $session = $rci->sessionOpen('chrome150', 'smtp', "smtp://127.0.0.1:$port", ['sni' => 'localhost']);
    $greeting = $session->recv(-1);
    check('the session greeting is the first recv', ($greeting['text'] ?? '') === "220 lab ESMTP\r\n", json_encode($greeting));
    $echoed = $session->send('EHLO localhost');
    check('send reads the first line of a multi-line reply', str_starts_with($echoed['line'] ?? '', '250-'), json_encode($echoed));
    $pushed = $session->takeLine();
    check('takeLine reports the pushed second line', ($pushed['text'] ?? '') === "250 OK\r\n", json_encode($pushed));
    $noop = $session->send('NOOP');
    check('send reads the single-line reply', ($noop['line'] ?? '') === '250 ok', json_encode($noop));
    $empty = $session->recv(0);
    check('recv(0) does not block on an idle peer', ($empty['length'] ?? -1) === 0, json_encode($empty));
    check('take(0) answers what is buffered', ($session->take(0)['length'] ?? -1) === 0);
    $session->send('QUIT');
    $session->close();
    $session->close();
    expectException('a closed session refuses further reads', '/closed/', function () use ($session) {
        $session->recv(-1);
    });
    proc_close($child);
    @unlink($fixture);
} else {
    check('the SMTP fixture starts', false);
}
expectException('a kind the scheme does not speak is refused', '/does not speak/', function () use ($rci) {
    $rci->sessionOpen('chrome150', 'imap', 'smtp://127.0.0.1:1');
});
expectException('an unknown session option is refused', '/unknown options key/', function () use ($rci) {
    $rci->sessionOpen('chrome150', 'smtp', 'smtp://127.0.0.1:1', ['bogus' => 'x']);
});
expectException('an unknown session kind is refused', '/unknown session kind/', function () use ($rci) {
    $rci->sessionOpen('chrome150', 'smtp2', 'smtp://127.0.0.1:1');
});

// -- 7. optional network check ---------------------------------------------

if (getenv('PHP_NETWORK')) {
    $http1 = $rci->client('chrome150', ['http1_only' => true]);
    $public = $http1->get('https://example.com/');
    check('http1_only forces HTTP/1.1', $public->version === 'HTTP/1.1', $public->version);
    $http1->close();
} else {
    echo "skip http1_only over the public internet (set PHP_NETWORK=1 to include it)\n";
}

// -- summary ----------------------------------------------------------------

echo "\n", $checks - count($failures), '/', $checks, " checks passed\n";
exit($failures === [] ? 0 : 1);
