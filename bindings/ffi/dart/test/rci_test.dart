// Tests for the Dart binding: a plain `dart run` program with a small check
// harness, so it needs no test package.
//
//   python3 python/testserver.py 8765 &
//   RCI_LIB=./lib/librust_curl_impersonate_ffi.so dart run test/rci_test.dart
//
// Exit code 0 means every check held. The first block compares the ffi
// lookups against rci.h.

import 'dart:convert';
import 'dart:io';

import '../lib/rci.dart';

var checks = 0;
final failures = <String>[];

final base = Platform.environment['RCI_BASE'] ?? 'http://127.0.0.1:8765';

void check(String label, bool held, [String? detail]) {
  checks++;
  if (held) {
    print('ok   $label');
  } else {
    failures.add(label);
    print('FAIL $label${detail == null ? '' : ' — $detail'}');
  }
}

void expectError(String label, String pattern, void Function() body) {
  try {
    body();
  } on RciException catch (error) {
    check(label, error.message.contains(pattern) || RegExp(pattern).hasMatch(error.message), error.message);
    return;
  }
  check(label, false, 'no exception was raised');
}

void main() {
  // -- 1. the lookups match rci.h -------------------------------------------
  // Resolve relative to this script so the suite runs from any directory.
  // Repository: test/../../rci.h. Archive: test/../../include/rci.h.
  final scriptDir = File.fromUri(Platform.script).parent;
  String fromScript(String relative) => scriptDir.uri.resolve(relative).toFilePath();
  String firstExisting(List<String> paths) =>
      paths.firstWhere((path) => File(path).existsSync(), orElse: () => paths.first);

  final headerPath = Platform.environment['RCI_HEADER'] ??
      firstExisting([
        fromScript('../../include/rci.h'),
        fromScript('../../rci.h'),
        '../include/rci.h',
        '../rci.h',
      ]);
  final header = File(headerPath);
  if (header.existsSync()) {
    final declared = RegExp(r'rci_[a-z0-9_]+(?=\()')
        .allMatches(header.readAsStringSync())
        .map((match) => match[0]!)
        .toSet();
    final binding = File(firstExisting(
            [fromScript('../lib/rci.dart'), 'lib/rci.dart']))
        .readAsStringSync();
    // rci_last_error is a borrowed const char *, so it is not a lookupFunction
    // generic but a plain Function() signature; match names inside quotes.
    final bound = RegExp(r"'[a-z0-9_]+'")
        .allMatches(binding)
        .map((match) => match[0]!.replaceAll("'", ''))
        .where((name) => name.startsWith('rci_'))
        .toSet();
    check('every function rci.h declares is looked up', declared.difference(bound).isEmpty,
        declared.difference(bound).join(', '));
    check('rci.h exposes 73 functions', declared.length == 73, declared.length.toString());
  } else {
    check('rci.h is available to compare against', false, headerPath);
  }

  try {
    final library = RciLibrary.load();
    check('the ABI reports version 14', library.abiVersion >= 14, library.abiVersion.toString());

    final targets = library.targets();
    check('48 presets', targets.length == 48, targets.length.toString());
    final profiles = library.profiles();
    check('more profiles than presets', profiles.length > targets.length, profiles.length.toString());
    check('every preset is selectable', targets.every(profiles.contains));

    check('form_boundary names the webkit shape',
        library.formBoundary('chrome150').startsWith('------WebKitFormBoundary'));
    check('form_boundary names the firefox shape',
        library.formBoundary('firefox147').startsWith('------geckoformboundary'));
    expectError('a profile with no boundary throws', 'no form_boundary',
        () => library.formBoundary('okhttp4_android'));
    final info = library.profileInfo('chrome150');
    check('profile family', info['family'] == 'chrome', info['family'].toString());
    check('chrome150 has http3', info['has_http3'] == true);
    expectError('an unknown profile throws', 'unknown profile',
        () => library.profileInfo('definitely-not-a-profile'));

    // -- requests -------------------------------------------------------------
    final client = library.client('chrome150');
    final reply = client.get('$base/index.html');
    check('GET status 200', reply.status == 200, reply.status.toString());
    check('GET body', reply.text == 'hello from rust-curl-impersonate', reply.text);
    check('GET reports a version', const ['HTTP/1.1', 'HTTP/2.0'].contains(reply.version), reply.version);
    check('header lookup ignores case', reply.header('CONTENT-TYPE')?.contains('text/plain') == true);

    final binary = library.get('chrome150', '$base/rci-smoke.bin');
    check('a binary body is flagged', !binary.bodyIsText);
    check('hex decodes back',
        binary.content().toString() == [0, 1, 2, 255, 254, 32, 98, 105, 110, 97, 114, 121].toString(),
        binary.content().toString());

    final echoed = client.requestWithHeaders('POST', '$base/echo',
        headers: [
          ['x-marker', 'dart']
        ],
        body: '{"a":1}');
    final reflected = jsonDecode(echoed.text) as Map<String, dynamic>;
    check('per-request header arrived', (reflected['headers'] as Map)['x-marker'] == 'dart');
    check('POST body arrived', reflected['body'] == '{"a":1}');

    final modern = library.client('chrome150', const Options(
      proxies: {'all': 'http://127.0.0.1:1'},
      proxyAuth: ['user', 'pass'],
      noSystemProxy: true,
      echConfig: 'AAAA',
    ));
    final recorded = modern.options();
    check('new ABI options pass through',
        (recorded['proxies'] as Map?)?['all'] == 'http://127.0.0.1:1', recorded.toString());
    check('proxy_auth reaches the handle', recorded['proxy_auth']?[1] == 'pass', recorded.toString());
    modern.close();
    final typed = library.client('chrome150',
        const Options(timeoutMs: 5000, headers: [
          ['accept-language', 'zh-CN']
        ]));
    typed.close();
    check('a known option is accepted', true);

    // -- redirect policy ------------------------------------------------------
    final redirect = library.get('chrome150', '$base/redirect');
    check('a redirect is followed by default', redirect.status == 200, redirect.status.toString());
    check('the followed body is index.html', redirect.text.contains('hello'), redirect.text);
    final stopping = library.client('chrome150', const Options(followRedirects: false));
    final stopped = stopping.get('$base/redirect');
    stopping.close();
    check('followRedirects: false returns the 3xx', stopped.status == 302, stopped.status.toString());
    check('Location is present', stopped.header('Location') != null);
    expectError('follow_safe refuses a loopback hop', 'blocked', () {
      final safe = library.client('chrome150', const Options(followSafe: true));
      try {
        safe.get('$base/redirect');
      } finally {
        safe.close();
      }
    });

    // -- state on the handle ---------------------------------------------------
    final persistent = library.client('chrome150');
    persistent.get('$base/cookie');
    final cookieEcho = jsonDecode(persistent.get('$base/echo').text) as Map<String, dynamic>;
    check('the cookie jar carried to the next request',
        ((cookieEcho['headers'] as Map)['cookie'] as String? ?? '').contains('sid=abc123'),
        (cookieEcho['headers'] as Map)['cookie'].toString());
    check('the cookie change is recorded', persistent.activity()['cookies']!.isNotEmpty);
    persistent.close();

    check('wire profile', client.wireProfile() == 'chrome150', client.wireProfile());
    client.get('$base/index.html');
    check('last headers are introspectable', client.lastHeaders().isNotEmpty);
    client.close();
    expectError('a closed client throws', 'closed', () => client.get('$base/index.html'));

    // -- ABI 5: streaming upload and background jobs ----------------------------

    final uploader = library.client('chrome150');
    final pieces = <List<int>>[
      'hello '.codeUnits,
      <int>[],
      'streamed '.codeUnits,
      'body'.codeUnits,
    ];
    final uploaded = uploader.requestUpload('POST', '$base/echo', () {
      if (pieces.isEmpty) return null;
      return pieces.removeAt(0);
    }, const {});
    final uploadEcho = jsonDecode(uploaded.text) as Map<String, dynamic>;
    check('a streamed upload arrives whole', uploadEcho['body'] == 'hello streamed body', uploadEcho['body'].toString());
    check('the server saw chunked framing',
        (uploadEcho['headers'] as Map)['transfer-encoding'] == 'chunked');
    var broke = false;
    try {
      uploader.requestUpload('POST', '$base/echo', () {
        throw RciException('the producer broke');
      }, const {});
    } on RciException catch (error) {
      broke = error.message.contains('the producer broke');
    }
    check('a failing producer raises its own error', broke);
    uploader.close();

    final jobbed = library.client('chrome150');
    final job = jobbed.start('GET', '$base/index.html', const {});
    final jobReply = job.waitFor();
    check('a background job returns the reply', jobReply.status == 200, jobReply.status.toString());
    job.close();
    jobbed.close();

    // -- cookie jar writes (ABI 5) -----------------------------------------------

    final cookied = library.client('chrome150');
    cookied.setCookie('sid', 'manual');
    check('a manually set cookie is in the jar',
        cookied.cookies().any((row) => row['name'] == 'sid' && row['value'] == 'manual'));
    final cookedEcho = jsonDecode(cookied.get('$base/echo').text) as Map<String, dynamic>;
    check('a manually set cookie is sent',
        ((cookedEcho['headers'] as Map)['cookie'] ?? '').toString().contains('sid=manual'));
    check('deleting by name removes one', cookied.deleteCookies(name: 'sid') == 1);
    cookied.setCookie('a', '1');
    cookied.setCookie('b', '2');
    check('deleting all removes the rest', cookied.deleteCookies() == 2);
    cookied.close();

    // -- runtime registration --------------------------------------------------
    library.loadFingerprints(
        '[{"name":"dart_test_client","extends":"chrome150","family":"chrome","platform":"linux"}]');
    check('a registered record resolves', library.profileInfo('dart_test_client')['wire'] == 'chrome150');
    expectError('an unbuildable record is rejected', 'NO_CIPHER_MATCH',
        () => library.loadFingerprints('[{"name":"dart_bad","tls":{"ciphers":"NOT_A_CIPHER"}}]'));

    // -- ABI 12: the catalogue, the provider registry, direct queries ---------
    final libraries = library.libraries();
    check('libraries are enumerated', libraries.contains('webkit'), libraries.join(','));
    final catalogue = library.libraryRecords('webkit');
    check('a library catalogues its versions', (catalogue['versions'] as List).isNotEmpty);
    final cover = library.libraryVersion('webkit', '26.0');
    check('a version resolves to its entry', cover['name'] == 'ios_safari26', cover.toString());
    expectError('an unknown library is refused', 'unknown_library',
        () => library.libraryRecords('no-such-library'));
    final pooled = library.clientFromPool('webkit');
    try {
      check('a pooled client names a profile', pooled.profile.isNotEmpty, pooled.profile);
      final homepage = pooled.get('$base/index.html');
      check('a pooled client sends requests', homepage.status == 200, homepage.status.toString());
    } finally {
      pooled.close();
    }
    expectError('an empty pool range is a construction failure', 'no candidates',
        () => library.clientFromPool('webkit', 'newest', '90.0'));
    final providers = library.providers();
    check('the embedded provider is first', providers[0]['id'] == 'builtin', providers[0].toString());
    check('provider_of names the builtin library for a family',
        library.providerOf('chrome')['id'] == 'builtin');
    check('refresh reports a list', library.refreshProviders()['refreshed'] is List);
    final before = library.providers().map((row) => row['id']).toSet();
    library.loadFingerprints(
        '[{"name":"dart_pool_record","extends":"chrome150","family":"chrome","platform":"linux"}]');
    final added =
        library.providers().map((row) => row['id']).toSet().difference(before);
    check('a run-time provider is listed', added.length == 1, added.join(','));
    check('provider_of names the run-time provider',
        library.providerOf('dart_pool_record')['id'] == added.single);
    final refreshed = library.refreshProviders();
    check('refresh reports the run-time provider',
        ((refreshed['refreshed'] as List?) ?? const []).contains(added.single), refreshed.toString());
    library.removeProvider(added.single);
    expectError('a removed provider stops resolving a name', 'unknown',
        () => library.providerOf('dart_pool_record'));
    final queried = library.client('chrome150');
    try {
      final queries = library.directQueries(queried);
      check('direct queries are reportable', queries.length >= 0, queries.join(','));
    } finally {
      queried.close();
    }

    // -- ABI 14: custom targets, negotiation, a session ------------------------
    final installed = library.installProfile(
        '{"name":"dart_installed","cipher_list":"ECDHE-RSA-AES128-GCM-SHA256"}');
    check('installProfile answers the record', installed['name'] == 'dart_installed', installed.toString());
    final installedClient = library.client('dart_installed');
    try {
      check('an installed record is selectable', installedClient.profile == 'dart_installed');
      check('profileInfo finds the installed record',
          library.profileInfo('dart_installed')['wire'] == 'dart_installed');
    } finally {
      installedClient.close();
    }
    expectError('a built-in name is refused', 'built-in',
        () => library.installProfile('{"name":"chrome150"}'));
    final alias = library.registerProfile('dart_alias', 'dart_installed');
    check('registerProfile answers the alias', alias['name'] == 'dart_alias', alias.toString());
    final negotiated = library.profileHeadersAfterNegotiation('chrome150');
    check('the negotiated header set names http3', negotiated['http3'] == false);
    check('the negotiated header set has headers', (negotiated['headers'] as List).isNotEmpty);
    final h3 = library.profileHeadersAfterNegotiation('chrome150', http3: true);
    check('http3 asks for the QUIC list', h3['http3'] == true);
    expectError('an unknown profile has no header set', 'unknown profile',
        () => library.profileHeadersAfterNegotiation('no-such-profile'));
    expectError('a kind the scheme does not speak is refused', 'does not speak',
        () => library.sessionOpen('chrome150', 'imap', 'smtp://127.0.0.1:1'));
    expectError('an unknown session kind is refused', 'unknown session kind',
        () => library.sessionOpen('chrome150', 'smtp2', 'smtp://127.0.0.1:1'));

    // -- optional network check ------------------------------------------------
    if (Platform.environment['DART_NETWORK'] != null) {
      final http1 = library.client('chrome150', const Options(http1Only: true));
      final public = http1.get('https://example.com/');
      check('http1_only forces HTTP/1.1', public.version == 'HTTP/1.1', public.version);
      http1.close();
    } else {
      print('skip http1_only over the public internet (set DART_NETWORK=1)');
    }
  } catch (error) {
    print('aborted: $error');
    exit(1);
  }

  print('\n${checks - failures.length}/$checks checks passed');
  exit(failures.isEmpty ? 0 : 1);
}
