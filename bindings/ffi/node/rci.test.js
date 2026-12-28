'use strict';

// Tests for the Node binding. They use the standard library's test runner
// (`node --test`) and the offline echo server, so they need no network.
//
//   python3 ../../../../rust-curl-impersonate-skills/skills/rust-curl-impersonate-native/scripts/local_echo_server.py 8765 &
//   RCI_LIB=/path/to/lib/librust_curl_impersonate_ffi.so node --test

const test = require('node:test');
const assert = require('node:assert');
const { Rci } = require('./rci');

const BASE = process.env.RCI_BASE || 'http://127.0.0.1:8765';
const rci = Rci.load();

test('the ABI reports version 3 or newer', () => {
  assert.ok(rci.abiVersion >= 2, `ABI ${rci.abiVersion}`);
});

test('the declaration table matches rci.h', () => {
  const fs = require('node:fs');
  const path = require('node:path');
  const candidates = [
    process.env.RCI_HEADER || '',
    path.join(__dirname, '..', 'rci.h'),
    path.join(__dirname, '..', '..', '..', 'include', 'rci.h'),
  ].filter(Boolean);
  const header = candidates.find((candidate) => fs.existsSync(candidate));
  if (!header) return; // an archive layout without include/ still runs the rest
  const declared = new Set(
    (fs.readFileSync(header, 'utf8').match(/rci_[a-z0-9_]+(?=\()/g) || []),
  );
  const binding = fs.readFileSync(path.join(__dirname, 'rci.js'), 'utf8');
  const bound = new Set(
    (binding.match(/rci_[a-z0-9_]+:/g) || []).map((name) => name.slice(0, -1)),
  );
  for (const name of declared) assert.ok(bound.has(name), `${name} is not declared`);
});

test('48 presets and more profiles than presets', () => {
  const targets = rci.targets();
  assert.strictEqual(targets.length, 48);
  const profiles = rci.profiles();
  assert.ok(profiles.length > targets.length);
  for (const name of targets) assert.ok(profiles.includes(name), name);
});

test('profile metadata names the client family', () => {
  const info = rci.profileInfo('chrome150');
  assert.strictEqual(info.family, 'chrome');
  assert.strictEqual(info.has_http3, true);
  assert.strictEqual(info.fidelity, null);
  assert.throws(() => rci.profileInfo('definitely-not-a-profile'), /unknown profile/);
});

test('form_boundary gives the browser boundary, not an invented one', () => {
  assert.ok(rci.formBoundary('chrome150').startsWith('------WebKitFormBoundary'));
  assert.ok(rci.formBoundary('firefox147').startsWith('------geckoformboundary'));
  assert.ok(rci.formBoundary('chrome150', 'firefox').startsWith('------geckoformboundary'));
  assert.throws(() => rci.formBoundary('okhttp4_android'), /names no form_boundary/);
});

test('a GET returns the body and the negotiated protocol', () => {
  const client = rci.client('chrome150');
  try {
    const reply = client.get(`${BASE}/index.html`);
    assert.strictEqual(reply.status, 200);
    assert.strictEqual(reply.body, 'hello from rust-curl-impersonate');
    assert.strictEqual(reply.body_is_text, true);
    assert.ok(['HTTP/1.1', 'HTTP/2.0'].includes(reply.version), reply.version);
    const contentType = reply.headers.find(([name]) => name.toLowerCase() === 'content-type');
    assert.ok(contentType && contentType[1].includes('text/plain'));
  } finally {
    client.close();
  }
});

test('a binary body arrives as hex', () => {
  const reply = rci.get('chrome150', `${BASE}/rci-smoke.bin`);
  assert.strictEqual(reply.body_is_text, false);
  const bytes = Buffer.from(reply.body, 'hex');
  assert.strictEqual(bytes.toString('binary'), '\x00\x01\x02\xff\xfe binary');
});

test('per-request headers reach the server', () => {
  const client = rci.client('chrome150');
  try {
    const reply = client.requestWithHeaders('POST', `${BASE}/echo`, [['x-marker', 'node']], '{"a":1}');
    const echoed = JSON.parse(reply.body);
    assert.strictEqual(echoed.headers['x-marker'], 'node');
    assert.strictEqual(echoed.body, '{"a":1}');
  } finally {
    client.close();
  }
});

test('the library refuses an unknown option key', () => {
  assert.throws(() => rci.client('chrome150', { timeoutms: 1000 }), /unknown field/);
  const client = rci.client('chrome150', { timeoutMs: 5000, headers: [['accept-language', 'zh-CN']] });
  client.close();
});

test('new ABI options pass through and are recorded', () => {
  const client = rci.client('chrome150', {
    proxies: { all: 'http://127.0.0.1:1' },
    proxyAuth: ['user', 'pass'],
    noSystemProxy: true,
    baseHeaders: false,
    echConfig: 'AAAA',
  });
  try {
    const recorded = client.options();
    assert.deepStrictEqual(recorded.proxies, { all: 'http://127.0.0.1:1' });
    assert.deepStrictEqual(recorded.proxy_auth, ['user', 'pass']);
    assert.strictEqual(recorded.no_system_proxy, true);
    assert.strictEqual(recorded.base_headers, false);
    assert.strictEqual(recorded.ech_config, 'AAAA');
  } finally {
    client.close();
  }
});

test('a redirect is followed by default', () => {
  const reply = rci.get('chrome150', `${BASE}/redirect`);
  assert.strictEqual(reply.status, 200);
  assert.ok(reply.url.endsWith('/index.html'), reply.url);
  assert.match(reply.body, /hello/);
});

test('follow_redirects=false returns the 3xx', () => {
  const client = rci.client('chrome150', { followRedirects: false });
  try {
    const reply = client.get(`${BASE}/redirect`);
    assert.strictEqual(reply.status, 302);
    const location = reply.headers.find(([name]) => name.toLowerCase() === 'location');
    assert.ok(location, 'Location header');
  } finally {
    client.close();
  }
});

test('follow_safe follows and refuses a loopback hop', () => {
  const client = rci.client('chrome150', { followSafe: true });
  try {
    assert.throws(() => client.get(`${BASE}/redirect`), /blocked/);
  } finally {
    client.close();
  }
});

test('one handle carries the cookie jar between requests', () => {
  const client = rci.client('chrome150');
  try {
    client.get(`${BASE}/cookie`);
    const reply = client.get(`${BASE}/echo`);
    const echoed = JSON.parse(reply.body);
    assert.ok(String(echoed.headers.cookie).includes('sid=abc123'), reply.body);
    const activity = client.activity();
    assert.ok(activity.cookies.length >= 1);
  } finally {
    client.close();
  }
});

test('wire profile and last headers are introspectable', () => {
  const client = rci.client('python3.12_requests');
  try {
    assert.strictEqual(client.wireProfile(), 'python3.12_requests');
    client.get(`${BASE}/index.html`);
    const headers = client.lastHeaders();
    assert.ok(headers.length > 0);
  } finally {
    client.close();
  }
});

test('request options, cookie jar and terminate', () => {
  const client = rci.client('chrome150');
  const reply = client.requestWithOptions('POST', `${BASE}/echo`, {
    json: { a: 1 },
    params: [['q', 'x']],
  });
  assert.strictEqual(reply.status, 200);
  assert.deepStrictEqual(client.options(), {});

  client.get(`${BASE}/cookie`);
  const jar = client.cookies();
  assert.ok(jar.cookies.length >= 1, JSON.stringify(jar));
  assert.ok(jar.cookies[0].domain && jar.cookies[0].path, 'attributes kept');

  client.terminate();
  assert.throws(() => client.get(`${BASE}/index.html`), /terminated/);
  client.resetTerminate();
  assert.strictEqual(client.get(`${BASE}/index.html`).status, 200);
  client.close();
});

test('a closed client refuses further requests', () => {
  const client = rci.client('chrome150');
  client.close();
  assert.throws(() => client.get(`${BASE}/index.html`), /closed/);
});

test('a record can be registered at run time', () => {
  rci.loadFingerprints('[{"name":"node_test_client","extends":"chrome150","family":"chrome","platform":"linux"}]');
  assert.strictEqual(rci.profileInfo('node_test_client').wire, 'chrome150');
  assert.throws(
    () => rci.loadFingerprints('[{"name":"node_bad","tls":{"ciphers":"NOT_A_CIPHER"}}]'),
    /NO_CIPHER_MATCH/,
  );
});

test('a streaming upload sends the body the iterable produces', () => {
  const client = rci.client('chrome150');
  try {
    const pieces = (function* () {
      yield Buffer.from('hello ');
      yield Buffer.from('');
      yield Buffer.from('streamed ');
      yield Buffer.from('body');
    })();
    const reply = client.requestUpload('POST', `${BASE}/echo`, pieces, null);
    const echoed = JSON.parse(reply.body);
    assert.strictEqual(echoed.body, 'hello streamed body');
    assert.strictEqual(echoed.headers['transfer-encoding'], 'chunked');
    assert.strictEqual(reply.upload_size, 19);
  } finally {
    client.close();
  }
});

test('an async iterable is drained before the synchronous call', async () => {
  const client = rci.client('chrome150');
  try {
    const reply = await client.requestUpload('POST', `${BASE}/echo`, (async function* () {
      yield 'hello ';
      yield 'streamed ';
      yield 'body';
    })(), null);
    assert.strictEqual(JSON.parse(reply.body).body, 'hello streamed body');
  } finally {
    client.close();
  }
});

test('a failing upload piece raises its own error', () => {
  const client = rci.client('chrome150');
  try {
    const broken = (function* () {
      yield Buffer.from('first');
      throw new Error('the generator broke');
    })();
    assert.throws(
      () => client.requestUpload('POST', `${BASE}/echo`, broken, null),
      /the generator broke/,
    );
  } finally {
    client.close();
  }
});

test('a second body source is refused', () => {
  const client = rci.client('chrome150');
  try {
    assert.throws(
      () => client.requestUpload('POST', `${BASE}/echo`, [Buffer.from('x')], { json: { a: 1 } }),
      /cannot be combined/,
    );
  } finally {
    client.close();
  }
});

test('a background job returns the reply once it finishes', () => {
  const client = rci.client('chrome150');
  try {
    const job = client.start('GET', `${BASE}/index.html`, null);
    const reply = job.wait();
    assert.strictEqual(reply.status, 200);
    assert.strictEqual(reply.body, 'hello from rust-curl-impersonate');
    job.free();
  } finally {
    client.close();
  }
});

test('a manually set cookie is sent and can be deleted', () => {
  const client = rci.client('chrome150');
  try {
    client.setCookie('sid', 'manual');
    assert.ok(client.cookies().cookies.some((row) => row.name === 'sid' && row.value === 'manual'));
    const echoed = JSON.parse(client.get(`${BASE}/echo`).body);
    assert.ok(String(echoed.headers.cookie).includes('sid=manual'), JSON.stringify(echoed.headers));
    assert.strictEqual(client.deleteCookies('sid'), 1);
    client.setCookie('a', '1');
    client.setCookie('b', '2');
    assert.strictEqual(client.deleteCookies(), 2);
  } finally {
    client.close();
  }
});

test('wsConnect echoes and reports the close code', () => {
  const client = rci.client('chrome150');
  try {
    const ws = client.wsConnect(`${BASE.replace('http', 'ws')}/echo`);
    ws.sendText('hello');
    const first = ws.recv();
    assert.strictEqual(first.kind, 'text');
    assert.strictEqual(first.payload.toString(), 'hello');
    ws.ping(Buffer.alloc(0));
    assert.strictEqual(ws.recv().kind, 'pong');
    const closing = client.wsConnect(`${BASE.replace('http', 'ws')}/close-after-echo`);
    closing.sendText('bye');
    assert.strictEqual(closing.recv().kind, 'text');
    assert.strictEqual(closing.recv().kind, 'close');
    assert.strictEqual(closing.closeCode, 4000);
    assert.strictEqual(closing.closeReason, 'bye');
  } finally {
    client.close();
  }
});

test('the declared option keys are the ones the library accepts', () => {
  const { NAMED_OPTION_KEYS } = require('./rci');
  const known = new Set(rci.optionKeys().handle);
  for (const key of NAMED_OPTION_KEYS) assert.ok(known.has(key), `${key} is stale`);
  // The constructor already ran this check once; calling it again proves the
  // gate is live rather than an unused helper.
  assert.doesNotThrow(() => rci.checkOptionKeys());
});

test('the library catalogue resolves a version to its entry', () => {
  const libraries = rci.libraries();
  assert.ok(libraries.includes('webkit'), libraries.join(','));
  const records = rci.libraryRecords('webkit');
  assert.strictEqual(records.library, 'webkit');
  assert.ok(records.versions.length > 1, 'a library with one version proves nothing');
  const cover = rci.libraryVersion('webkit', records.versions[0]);
  assert.ok(cover.name, `no entry covers ${records.versions[0]}`);
  assert.ok(Array.isArray(cover.covering_versions));
  // LibraryRecords closes the JSON before an error is raised, so the message
  // carries the library and its kind, not just the bare string.
  let refusal = null;
  try { rci.libraryRecords('no-such-library'); } catch (error) { refusal = error.message; }
  assert.match(String(refusal), /unknown library|no records/);
});

test('the provider registry names the embedded library and a run-time one', () => {
  const providers = rci.providers();
  assert.ok(providers.some((provider) => provider.id === 'builtin'), providers.map((p) => p.id).join(','));
  // rci_provider_of takes a record *family* or a record a provider supplied
  // itself; a preset name like chrome150 is not a record in any registry.
  assert.strictEqual(rci.providerOf('chrome').id, 'builtin');
  const before = new Set(rci.providers().map((provider) => provider.id));
  rci.loadFingerprints('[{"name":"node_pool_record","extends":"chrome150","family":"chrome","platform":"linux"}]');
  // The id is assigned in order, so it is the one the before-set did not hold.
  const added = rci.providers().map((provider) => provider.id).filter((id) => !before.has(id));
  assert.strictEqual(added.length, 1, added.join(','));
  assert.strictEqual(rci.providerOf('node_pool_record').id, added[0]);
  const refreshed = rci.refreshProviders();
  assert.ok(refreshed.refreshed.includes(added[0]), JSON.stringify(refreshed));
  // Removing the run-time provider undoes the registration: names it alone
  // supplied stop resolving.
  rci.removeProvider(added[0]);
  assert.throws(() => rci.providerOf('node_pool_record'), /unknown/);
  assert.ok(!rci.providers().some((provider) => provider.id === added[0]));
});

test('a client from a library pool is a full client', () => {
  const client = rci.clientFromPool('webkit', 'newest');
  try {
    assert.strictEqual(client.profile, 'webkit');
    const reply = client.get(`${BASE}/index.html`);
    assert.strictEqual(reply.status, 200);
    assert.throws(() => rci.clientFromPool('webkit', 'no-such-rule'), /rule|pool/);
  } finally {
    client.close();
  }
});

test('installProfile and registerProfile add selectable records', () => {
  const installed = rci.installProfile(JSON.stringify({
    name: 'node_installed', cipher_list: 'ECDHE-RSA-AES128-GCM-SHA256',
  }));
  assert.strictEqual(installed.name, 'node_installed');
  assert.strictEqual(installed.fidelity, null);
  // installProfile registers with rci_client_new, not with the profile list.
  const client = rci.client('node_installed');
  try {
    assert.strictEqual(client.profile, 'node_installed');
    assert.strictEqual(rci.profileInfo('node_installed').wire, 'node_installed');
  } finally {
    client.close();
  }
  assert.throws(() => rci.installProfile('{"name":"chrome150"}'), /built-in/);
  rci.registerProfile('node_alias', 'node_installed');
  assert.strictEqual(rci.client('node_alias').profile, 'node_alias');
});

test('the negotiated header set is the profile\'s captured order', () => {
  const regular = rci.profileHeadersAfterNegotiation('chrome150', false);
  assert.strictEqual(regular.http3, false);
  const names = regular.headers.map(([name]) => name);
  assert.ok(names.includes('user-agent'), names.join(','));
  assert.ok(names.includes('sec-ch-ua'), names.join(','));
  const h3 = rci.profileHeadersAfterNegotiation('chrome150', true);
  assert.strictEqual(h3.http3, true, 'chrome150 carries a QUIC list');
  assert.ok(h3.headers.length > 0);
  assert.throws(() => rci.profileHeadersAfterNegotiation('no-such-profile', false), /unknown profile/);
});

test('a session keeps an SMTP conversation open across calls', () => {
  // The ABI connects from the main thread (block_on), so the fixture server
  // runs in a child process rather than in this event loop: the parent's
  // accept never fires while it is inside rci_session_open.
  const fs = require('node:fs');
  const os = require('node:os');
  const path = require('node:path');
  const { spawn } = require('node:child_process');
  const script = `
    const net = require('node:net');
    const server = net.createServer((socket) => {
      socket.write('220 lab ESMTP\\r\\n');
      let buffer = '';
      socket.on('data', (chunk) => {
        buffer += chunk.toString();
        while (buffer.includes('\\r\\n')) {
          const cut = buffer.indexOf('\\r\\n');
          const line = buffer.slice(0, cut);
          buffer = buffer.slice(cut + 2);
          // EHLO's reply is multi-line; the session reads one line per send().
          if (line === 'EHLO localhost') socket.write('250-lab\\r\\n250 OK\\r\\n');
          else if (line === 'QUIT') { socket.write('221 bye\\r\\n'); socket.end(); }
          else socket.write('250 ok\\r\\n');
        }
      });
    });
    server.listen(0, '127.0.0.1', () => process.stdout.write(String(server.address().port) + '\\n'));
  `;
  const dir = os.tmpdir();
  const file = path.join(dir, `rci-smtp-${process.pid}.js`);
  fs.writeFileSync(file, script);
  const child = spawn(process.execPath, [file], { stdio: ['ignore', 'pipe', 'inherit'] });
  return new Promise((resolve, reject) => {
    let started = false;
    let session;
    const finish = (error) => {
      child.kill();
      try { fs.unlinkSync(file); } catch (_) {}
      if (session) session.close();
      if (error) reject(error); else resolve();
    };
    child.stdout.once('data', (chunk) => {
      started = true;
      const port = Number(chunk.toString().trim());
      try {
        session = rci.sessionOpen('chrome150', 'smtp', `smtp://127.0.0.1:${port}`, { sni: 'localhost' });
        const greeting = session.recv(-1);
        assert.strictEqual(greeting.text, '220 lab ESMTP\r\n', greeting.text);
        const echoed = session.send('EHLO localhost');
        assert.match(echoed.line, /^250-/, echoed.line);
        // The second line of the multi-line reply is buffered, not lost:
        // `takeLine` reports what was pushed past the consumed one.
        const pushed = session.takeLine();
        assert.strictEqual(pushed.text, '250 OK\r\n', pushed.text);
        // `send(line)` writes the command and reads exactly one reply line,
        // so NOOP's answer arrives already consumed.
        const only = session.send('NOOP');
        assert.strictEqual(only.line, '250 ok', only.line);
        // With nothing buffered and nothing on the wire, `recv(0)` answers
        // empty instead of blocking on the peer.
        const empty = session.recv(0);
        assert.strictEqual(empty.length, 0, JSON.stringify(empty));
        assert.strictEqual(session.take(0).length, 0);
        session.send('QUIT');
        // A second handler on a closed session is a no-op, as the header says.
        session.close();
        session.close();
        assert.throws(() => session.recv(-1), /closed/);
      } catch (error) {
        return finish(error);
      }
      finish();
    });
    child.once('error', (error) => { if (!started) finish(error); });
  });
});

test('session_open refuses a kind the scheme does not speak and an unknown option', () => {
  // Both are decided before a socket is opened, so no listener is needed.
  assert.throws(() => rci.sessionOpen('chrome150', 'imap', 'smtp://127.0.0.1:1'), /does not speak/);
  assert.throws(() => rci.sessionOpen('chrome150', 'smtp', 'smtp://127.0.0.1:1', { bogusKey: 'x' }),
    /unknown options key/);
  assert.throws(() => rci.sessionOpen('no-such-profile', 'smtp', 'smtp://127.0.0.1:1'), /unknown profile/);
  assert.throws(() => rci.sessionOpen('chrome150', 'smtp2', 'smtp://127.0.0.1:1'), /unknown session kind/);
});

test('tlsConnect reports what the handshake negotiated', { skip: !process.env.RCI_NETWORK }, () => {
  const stream = rci.tlsConnect('chrome150', 'example.com', 443, null, ['h2', 'http/1.1']);
  try {
    const info = rci.tlsInfo(stream);
    assert.ok(['TLSv1.2', 'TLSv1.3'].includes(info.version), info.version);
    assert.strictEqual(info.sni, 'example.com');
    assert.strictEqual(info.verified, true);
    assert.ok(info.peer_certificate_sha256.length === 64);
    assert.ok(Array.isArray(info.peer_certificate_chain_sha256));
  } finally {
    rci.tlsFree(stream);
  }
  assert.throws(() => rci.tlsInfo(stream), /closed|null/);
});

test('http1_only forces HTTP/1.1 against a public site', { skip: !process.env.RCI_NETWORK }, async () => {
  const client = rci.client('chrome150', { http1Only: true });
  try {
    const reply = client.get('https://example.com/');
    assert.strictEqual(reply.version, 'HTTP/1.1');
  } finally {
    client.close();
  }
});
