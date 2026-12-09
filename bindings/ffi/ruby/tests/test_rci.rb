# frozen_string_literal: true

# Tests for the Ruby binding: plain Ruby, no gem. The first block compares the
# binding's function table against rci.h, which is the drift gate Fiddle's
# lack of typed declarations makes necessary.
#
#   python3 python/testserver.py 8765 &
#   RCI_LIB=./lib/librust_curl_impersonate_ffi.so RCI_HEADER=./include/rci.h \
#     ruby tests/test_rci.rb
#
# Exit code 0 means every check held.

require 'json'

dir = File.expand_path('..', __dir__)
require File.join(dir, 'rci')

BASE = ENV['RCI_BASE'] || 'http://127.0.0.1:8765'
HEADER = ENV['RCI_HEADER'] || File.join(dir, '..', 'rci.h')

$checks = 0
$failures = []

def check(label, held, detail = nil)
  $checks += 1
  if held
    puts "ok   #{label}"
  else
    $failures << label
    puts "FAIL #{label}#{detail.nil? ? '' : " — #{detail}"}"
  end
end

def expect_error(label, pattern, _rci = nil)
  yield
rescue RciSupport::Error => error
  check(label, error.message.match?(pattern), error.message)
else
  check(label, false, 'no error was raised')
end

# -- 1. the function table matches rci.h ------------------------------------

if File.exist?(HEADER)
  declared = File.read(HEADER).scan(/rci_[a-z0-9_]+\(/).map { |name| name.chomp('(') }.uniq
  bound = Rci::DECLARATIONS.keys.map(&:to_s).uniq
  check('the binding declares every function rci.h declares', (declared - bound).empty?,
        (declared - bound).join(', '))
  check('rci.h exposes 51 functions', declared.size == 51, declared.size.to_s)
else
  check('rci.h is available to compare against', false, HEADER)
end

# -- 2. the surface ---------------------------------------------------------

rci = Rci.new
check('the ABI reports version 2 or newer', rci.abi_version >= 2, rci.abi_version.to_s)

targets = rci.targets
check('48 presets', targets.size == 48, targets.size.to_s)
profiles = rci.profiles
check('more profiles than presets', profiles.size > targets.size, profiles.size.to_s)
check('every preset is selectable', (targets - profiles).empty?, (targets - profiles).join(','))

check('form_boundary names the webkit shape', rci.form_boundary('chrome150').start_with?('------WebKitFormBoundary'))
check('form_boundary names the firefox shape', rci.form_boundary('firefox147').start_with?('------geckoformboundary'))
expect_error('a profile with no boundary raises', /no form_boundary/) { rci.form_boundary('okhttp4_android') }
info = rci.profile_info('chrome150')
check('profile family', info['family'] == 'chrome', info['family'].to_s)
check('chrome150 has http3', info['has_http3'] == true)
expect_error('an unknown profile raises', /unknown profile/) { rci.profile_info('definitely-not-a-profile') }

# -- 3. requests ------------------------------------------------------------

client = rci.client('chrome150')
reply = client.get("#{BASE}/index.html")
check('GET status 200', reply.status == 200, reply.status.to_s)
check('GET body', reply.text == 'hello from rust-curl-impersonate', reply.text)
check('GET reports a version', ['HTTP/1.1', 'HTTP/2.0'].include?(reply.version), reply.version)
check('header lookup ignores case', reply.header('CONTENT-TYPE').to_s.include?('text/plain'))

binary = rci.get('chrome150', "#{BASE}/rci-smoke.bin")
check('a binary body is flagged', binary.binary?)
check('hex decodes back', binary.bytes == "\x00\x01\x02\xff\xfe binary".b, binary.bytes.unpack1('H*'))
check('text is refused for a binary body',
      begin
        binary.text
        false
      rescue RciSupport::Error
        true
      end)

echo = client.request_with_headers('POST', "#{BASE}/echo", [['x-marker', 'ruby']], '{"a":1}')
reflected = JSON.parse(echo.text)
check('per-request header arrived', reflected['headers']['x-marker'] == 'ruby', reflected['headers']['x-marker'].to_s)
check('POST body arrived', reflected['body'] == '{"a":1}', reflected['body'].to_s)

expect_error('an unknown option raises', /unknown field/) { rci.client('chrome150', timeoutms: 1000) }
modern_opts = rci.client('chrome150', proxies: { 'all' => 'http://127.0.0.1:1' }, proxy_auth: ['user', 'pass'], no_system_proxy: true)
check('new ABI options pass through', modern_opts.options['proxies'] == { 'all' => 'http://127.0.0.1:1' }, modern_opts.options.to_s)
modern_opts.close
typed = rci.client('chrome150', timeout_ms: 5000, headers: [['accept-language', 'zh-CN']])
typed.close
check('a known option is accepted', true)

# -- 4. redirect policy -----------------------------------------------------

redirect = rci.get('chrome150', "#{BASE}/redirect")
check('a redirect is followed by default', redirect.status == 200, redirect.status.to_s)
check('the final URL is index.html', redirect.url.end_with?('/index.html'), redirect.url)
stopping = rci.client('chrome150', follow_redirects: false)
stopped = stopping.get("#{BASE}/redirect")
stopping.close
check('follow_redirects: false returns the 3xx', stopped.status == 302, stopped.status.to_s)
check('Location is present', !stopped.header('Location').nil?)

expect_error('follow_safe refuses a loopback hop', /blocked/) do
  safe = rci.client('chrome150', follow_safe: true)
  begin
    safe.get("#{BASE}/redirect")
  ensure
    safe.close
  end
end

# -- 5. state on the handle -------------------------------------------------

persistent = rci.client('chrome150')
persistent.get("#{BASE}/cookie")
cookie_echo = JSON.parse(persistent.get("#{BASE}/echo").text)
check('the cookie jar carried to the next request',
      cookie_echo['headers']['cookie'].to_s.include?('sid=abc123'), cookie_echo['headers']['cookie'].to_s)
check('the cookie change is recorded', !persistent.activity['cookies'].to_a.empty?)

# -- ABI 4: options, cookies, terminate ---------------------------------------
modern = rci.client('chrome150')
reply = modern.request_with_options('POST', "#{BASE}/echo", { 'json' => { 'a' => 1 }, 'params' => [['q', 'x']] })
check('request_with_options reaches the server', reply.status == 200, reply.text.to_s)
check('the handle reports its options', modern.options.empty?, modern.options.to_s)
modern.get("#{BASE}/cookie")
check('the cookie jar carries attributes', !modern.cookies.empty? && !modern.cookies.first['domain'].to_s.empty?)
modern.terminate
begin
  modern.get("#{BASE}/index.html")
  check('a terminated handle refuses the next call', false, 'no error was raised')
rescue RciSupport::Error => error
  check('a terminated handle refuses the next call', error.message.match?(/terminated/), error.message)
end
modern.reset_terminate
check('reset lets the handle send again', modern.get("#{BASE}/index.html").status == 200)
modern.close
persistent.close

check('wire profile', client.wire_profile == 'chrome150', client.wire_profile)
client.get("#{BASE}/index.html")
check('last headers are introspectable', !client.last_headers.empty?)
client.close
expect_error('a closed client raises', /closed/) { client.get("#{BASE}/index.html") }

# -- ABI 5: streaming upload and background jobs -----------------------------

uploaded = rci.client('chrome150')
chunks = ['hello ', '', 'streamed ', 'body']
loop_upload = uploaded.request_upload('POST', "#{BASE}/echo") do |_capacity|
  chunks.shift
end
reflected = JSON.parse(loop_upload.text)
check('a streamed upload arrives whole', reflected['body'] == 'hello streamed body', reflected['body'].to_s)
check('the server saw chunked framing',
      reflected['headers']['transfer-encoding'] == 'chunked', reflected['headers']['transfer-encoding'].to_s)

begin
  uploaded.request_upload('POST', "#{BASE}/echo") do
    raise 'the upload broke'
  end
  check('a failing upload block raises the original exception', false, 'no error was raised')
rescue RuntimeError => error
  check('a failing upload block raises the original exception', error.message == 'the upload broke', error.message)
end
expect_error('a second body source is refused', /cannot be combined/) do
  uploaded.request_upload('POST', "#{BASE}/echo", { 'json' => { 'a' => 1 } }) { 'x' }
end
uploaded.close

jobbed = rci.client('chrome150')
job = jobbed.start('GET', "#{BASE}/index.html")
reply = job.wait
check('a background job returns the response', reply.status == 200, reply.status.to_s)
check('the job is finished', job.finished?)
job.free
jobbed.close

# -- cookie jar writes (ABI 5) ----------------------------------------------

cookied = rci.client('chrome150')
cookied.set_cookie('sid', 'manual')
check('a manually set cookie is in the jar',
      cookied.cookies.any? { |row| row['name'] == 'sid' && row['value'] == 'manual' })
check('a manually set cookie is sent',
      JSON.parse(cookied.get("#{BASE}/echo").text)['headers']['cookie'].to_s.include?('sid=manual'))
check('deleting by name removes one', cookied.delete_cookies('sid') == 1)
cookied.set_cookie('a', '1')
cookied.set_cookie('b', '2')
check('deleting all removes the rest', cookied.delete_cookies == 2)
cookied.close

# -- WebSocket (ABI 3 open/send/recv, ABI 5 kind and close code) -------------

ws_client = rci.client('chrome150')
ws = ws_client.ws_connect("#{BASE.sub('http', 'ws')}/echo")
ws.send_text('hello')
check('a WebSocket frame echoes', ws.recv == ['text', 'hello'])
ws.ping('p')
check('a ping gets a pong', ws.recv[0] == 'pong')
ws.close(4000, 'bye')
closing = ws_client.ws_connect("#{BASE.sub('http', 'ws')}/close-after-echo")
closing.send_text('bye')
check('the echo arrives before the server close', closing.recv[0] == 'text')
check('a server close carries its code and reason',
      closing.recv[0] == 'close' && closing.close_code == 4000 && closing.close_reason == 'bye',
      "#{closing.close_code} #{closing.close_reason}")
ws_client.close

# -- 6. runtime registration ------------------------------------------------

rci.load_fingerprints('[{"name":"ruby_test_client","extends":"chrome150","family":"chrome","platform":"linux"}]')
check('a registered record resolves', rci.profile_info('ruby_test_client')['wire'] == 'chrome150')
expect_error('an unbuildable record is rejected', /NO_CIPHER_MATCH/) do
  rci.load_fingerprints('[{"name":"ruby_bad","tls":{"ciphers":"NOT_A_CIPHER"}}]')
end

# -- 7. optional network check ---------------------------------------------

if ENV['RUBY_NETWORK']
  http1 = rci.client('chrome150', http1_only: true)
  public = http1.get('https://example.com/')
  check('http1_only forces HTTP/1.1', public.version == 'HTTP/1.1', public.version)
  http1.close
else
  puts 'skip http1_only over the public internet (set RUBY_NETWORK=1)'
end

# -- summary ----------------------------------------------------------------

passed = $checks - $failures.size
puts "\n#{passed}/#{$checks} checks passed"
exit($failures.empty? ? 0 : 1)
