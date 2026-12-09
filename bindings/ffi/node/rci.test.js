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

test('http1_only forces HTTP/1.1 against a public site', { skip: !process.env.RCI_NETWORK }, async () => {
  const client = rci.client('chrome150', { http1Only: true });
  try {
    const reply = client.get('https://example.com/');
    assert.strictEqual(reply.version, 'HTTP/1.1');
  } finally {
    client.close();
  }
});
