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
  // Two layouts: ../rci.h in the repository, ../include/rci.h in an archive.
  final defaultHeader = File('../include/rci.h').existsSync() ? '../include/rci.h' : '../rci.h';
  final headerPath = Platform.environment['RCI_HEADER'] ?? defaultHeader;
  final header = File(headerPath);
  if (header.existsSync()) {
    final declared = RegExp(r'rci_[a-z0-9_]+(?=\()')
        .allMatches(header.readAsStringSync())
        .map((match) => match[0]!)
        .toSet();
    final binding = File('lib/rci.dart').readAsStringSync();
    // rci_last_error is a borrowed const char *, so it is not a lookupFunction
    // generic but a plain Function() signature; match names inside quotes.
    final bound = RegExp(r"'[a-z0-9_]+'")
        .allMatches(binding)
        .map((match) => match[0]!.replaceAll("'", ''))
        .where((name) => name.startsWith('rci_'))
        .toSet();
    check('every function rci.h declares is looked up', declared.difference(bound).isEmpty,
        declared.difference(bound).join(', '));
    check('rci.h exposes 27 functions', declared.length == 27, declared.length.toString());
  } else {
    check('rci.h is available to compare against', false, headerPath);
  }

  try {
    final library = RciLibrary.load();
    check('the ABI reports version 2 or newer', library.abiVersion >= 2, library.abiVersion.toString());

    final targets = library.targets();
    check('48 presets', targets.length == 48, targets.length.toString());
    final profiles = library.profiles();
    check('more profiles than presets', profiles.length > targets.length, profiles.length.toString());
    check('every preset is selectable', targets.every(profiles.contains));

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

    final typed = library.client('chrome150',
        const Options(timeoutMs: 5000, headers: [
          ['accept-language', 'zh-CN']
        ]));
    typed.close();
    check('a known option is accepted', true);

    // -- redirect policy ------------------------------------------------------
    final redirect = library.get('chrome150', '$base/redirect');
    check('a redirect comes back as 302', redirect.status == 302, redirect.status.toString());
    check('Location is present', redirect.header('Location') != null);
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

    // -- runtime registration --------------------------------------------------
    library.loadFingerprints(
        '[{"name":"dart_test_client","extends":"chrome150","family":"chrome","platform":"linux"}]');
    check('a registered record resolves', library.profileInfo('dart_test_client')['wire'] == 'chrome150');
    expectError('an unbuildable record is rejected', 'NO_CIPHER_MATCH',
        () => library.loadFingerprints('[{"name":"dart_bad","tls":{"ciphers":"NOT_A_CIPHER"}}]'));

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
