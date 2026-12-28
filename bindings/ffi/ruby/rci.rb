# frozen_string_literal: true

# A Ruby binding for the rust-curl-impersonate C ABI (ABI v14), on Fiddle from
# the standard library — no gem, no native extension, nothing to compile.
#
#   require_relative 'rci'
#   rci = Rci.new                        # RCI_LIB, then lib/
#   client = rci.client('chrome150')
#   reply = client.get('https://tls.peet.ws/api/all')
#   puts "#{reply.status} #{reply.version}"
#   client.close
#
# Worse than Python's ctypes in exactly one respect: Fiddle has no way to
# declare an argument type, so every pointer travels as an Integer. The
# declarations below are therefore a table of [return, params] that is checked
# against rci.h by tests/test_rci.rb, which is this binding's drift gate.

require 'fiddle'
require 'fiddle/import'
require 'json'

module RciSupport
  ABI_VERSION = 14

  # A failure reported by the library: a NULL handle or an {"error": ...} reply.
  class Error < StandardError; end

  LIB_NAMES = {
    /darwin/ => 'librust_curl_impersonate_ffi.dylib',
    /mingw|mswin/ => 'rust_curl_impersonate_ffi.dll',
    /linux|bsd/ => 'librust_curl_impersonate_ffi.so',
  }.freeze

  module_function

  def library_name
    LIB_NAMES.each { |pattern, name| return name if RUBY_PLATFORM.match?(pattern) }
    'librust_curl_impersonate_ffi.so'
  end

  # Both layouts: the release archive (lib/ beside this file) and a cargo build
  # inside the repository (target/release three directories up).
  def candidate_dirs
    here = File.expand_path(__dir__)
    [
      ENV['RCI_LIB_DIR'],
      File.join(here, 'lib'),
      File.join(here, '..', 'lib'),
      File.join(here, '..', '..', '..', 'target', 'release'),
      File.join(Dir.pwd, 'lib'),
      Dir.pwd,
    ].compact
  end

  def resolve_library(explicit = nil)
    name = library_name
    explicit ||= ENV['RCI_LIB']
    if explicit && !explicit.empty?
      explicit = File.join(explicit, name) if File.directory?(explicit)
      raise RciSupport::Error, "no shared library at #{explicit}" unless File.exist?(explicit)
      return explicit
    end
    candidate_dirs.each do |dir|
      candidate = File.join(dir, name)
      return candidate if File.exist?(candidate)
    end
    raise RciSupport::Error, "#{name} not found; set RCI_LIB or RCI_LIB_DIR (looked in #{candidate_dirs.join(', ')})"
  end
end

# One response, decoded from the ABI's JSON.
class RciResponse
  attr_reader :status, :version, :url, :headers

  def initialize(reply)
    @status = reply['status'].to_i
    @version = reply['version'] || 'unknown'
    @url = reply['url'] || ''
    @headers = reply['headers'] || []
    @body = reply['body'] || ''
    @body_is_text = reply.fetch('body_is_text', true)
    @encoding = (reply['encoding'] || 'utf-8').to_s
    @reply = reply
  end

  # First value for a header name, case-insensitively.
  def header(name)
    pair = @headers.find { |candidate| candidate[0].casecmp?(name) }
    pair && pair[1]
  end

  # The ABI sends anything that is not valid UTF-8 as lowercase hex; this
  # decodes it. Text passes through.
  def content
    raise RciSupport::Error, 'body is binary; call content' unless @body_is_text

    @body
  end

  def binary?
    !@body_is_text
  end

  # ABI 9's `decoded_text` is the final text (body when UTF-8, else the
  # charset decode), so this works for a GBK page without branching here.
  def text
    decoded = @reply['decoded_text']
    return decoded.to_s if decoded.is_a?(String) && (!binary? || @encoding.to_s !~ /utf-8/i)
    raise RciSupport::Error, 'body is binary; call content' if binary?

    @body
  end

  # The bytes: `body_base64` (ABI 9), else hex-decode when the library says
  # binary, else the text's own bytes.
  def bytes
    encoded = @reply['body_base64']
    return encoded.unpack1('m0') if encoded.is_a?(String)
    return @body.b unless binary?

    [@body].pack('H*')
  end

  def to_s
    "#{@version} #{@status}"
  end
end

# One handle: a profile, a connection pool and a cookie jar. Close it once.
class RciClient
  attr_reader :profile, :handle

  def initialize(rci, handle, profile)
    @rci = rci
    @handle = handle
    @profile = profile
    @closed = false
  end

  def closed?
    @closed
  end

  def check
    raise RciSupport::Error, 'rci: client is closed' if @closed
  end

  # Sends a request with a byte body. The method is sent verbatim; the ABI does
  # not validate it, so a typo reaches the server.
  def request(method, url, body = nil)
    check
    payload = body.nil? ? 0 : body.to_s
    length = body.nil? ? 0 : payload.bytesize
    # A length-delimited body travels as an Integer pointer; Fiddle accepts a
    # String for a pointer parameter and pins it for the call, which is why the
    # string stays in scope until the call returns.
    text = @rci.take_string(
      @rci.functions[:rci_request].call(@handle, method, url, payload, length)
    )
    @rci.response(text, 'request')
  end

  # The ABI's per-request-header path; its body is NUL-terminated, so it cannot
  # carry binary data.
  def request_with_headers(method, url, headers = [], body = nil)
    check
    encoded = headers.nil? || headers.empty? ? nil : JSON.generate(headers)
    text = @rci.take_string(
      @rci.functions[:rci_request_with].call(@handle, method, url, encoded, body)
    )
    @rci.response(text, 'request_with')
  end

  # One request with the per-request options object (rci_request_with_options).
  def request_with_options(method, url, options = {})
    check
    encoded = options.nil? || options.empty? ? nil : JSON.generate(options)
    text = @rci.take_string(
      @rci.functions[:rci_request_with_options].call(@handle, method, url, encoded)
    )
    @rci.response(text, 'request_with_options')
  end

  # One request whose body the read block produces, 64 KiB at a time
  # (rci_request_upload). The block returns the next chunk as a String, an
  # empty String (or nil) to end the body, or raises; a raised exception stops
  # the upload and is re-raised to the caller.
  #
  #   client.request_upload('POST', url) do
  #     file.read(64 * 1024)
  #   end
  def request_upload(method, url, options = {})
    check
    encoded = options.nil? || options.empty? ? nil : JSON.generate(options)
    failure = []
    read = @rci.read_callback(proc do |_userdata, buffer, capacity|
      begin
        capacity = capacity.to_i
        loop do
          chunk = yield(capacity)
          # nil ends the body. An empty string is skipped by pulling again:
          # the ABI reads a 0 return as end-of-body, so an empty chunk must
          # not stop the stream early.
          break 0 if chunk.nil?

          raise TypeError, 'the upload block must return a String or nil' unless chunk.is_a?(String)

          data = chunk.b
          next if data.empty?
          if data.bytesize > capacity
            raise RciSupport::Error, "the upload block returned #{data.bytesize} bytes, more than #{capacity}"
          end
          # `buffer` is already a Fiddle::Pointer onto the library's 64 KiB chunk.
          buffer[0, data.bytesize] = data
          break data.bytesize
        end
      rescue StandardError => error
        failure << error
        -1
      end
    end)
    text = @rci.take_string(
      @rci.functions[:rci_request_upload].call(@handle, method, url, encoded, read.to_i, 0)
    )
    raise failure.first unless failure.empty?

    @rci.response(text, 'request_upload')
  end

  # Starts a request on the library's own thread (rci_request_start) and
  # returns an RciJob; poll it, then free it.
  def start(method, url, options = {})
    check
    encoded = options.nil? || options.empty? ? nil : JSON.generate(options)
    RciJob.new(@rci, @rci.functions[:rci_request_start].call(@handle, method, url, encoded))
  end

  # Open a WebSocket through the handle's emulated client (curl_cffi's
  # ws_connect). Returns a RciWebSocket.
  def ws_connect(url, headers = nil, options = {})
    check
    encoded = headers.nil? || headers.empty? ? nil : JSON.generate(headers)
    options_json = options.empty? ? nil : JSON.generate(options)
    reply = if options_json.nil?
              @rci.functions[:rci_websocket_open].call(@handle, url, encoded)
            else
              @rci.functions[:rci_websocket_open_with_options].call(@handle, url, encoded, options_json)
            end
    @rci.json(@rci.take_string(reply), 'websocket_open')
    RciWebSocket.new(self, @rci, @handle)
  end

  # Add or replace one cookie (rci_client_set_cookie).
  def set_cookie(name, value, domain: '', path: '/', secure: false, http_only: false, expires: 0)
    check
    payload = JSON.generate(
      name: name, value: value, domain: domain, path: path,
      secure: secure, http_only: http_only, expires: expires
    )
    @rci.json(@rci.take_string(@rci.functions[:rci_client_set_cookie].call(@handle, payload)), 'set_cookie')
  end

  # Remove cookies: one by name (all scopes), one exact key, or the whole jar
  # when name is nil (rci_client_delete_cookies). Returns the count removed.
  def delete_cookies(name = nil, domain: nil, path: nil)
    check
    payload = if name.nil?
                { all: true }
              else
                row = { name: name }
                row[:domain] = domain unless domain.nil?
                row[:path] = path unless path.nil?
                row
              end
    @rci.json(@rci.take_string(@rci.functions[:rci_client_delete_cookies].call(@handle,
                                                                         JSON.generate(payload))),
              'delete_cookies')['removed'].to_i
  end

  # The options the handle was built from (rci_client_options).
  def options
    check
    @rci.json(@rci.take_string(@rci.functions[:rci_client_options].call(@handle)), 'options')['options']
  end

  # The cookie jar with attributes (rci_client_cookies).
  def cookies
    check
    @rci.json(@rci.take_string(@rci.functions[:rci_client_cookies].call(@handle)), 'cookies')['cookies']
  end

  # Stop an in-flight request on another thread (rci_client_terminate).
  def terminate
    check
    reply = @rci.json(@rci.take_string(@rci.functions[:rci_client_terminate].call(@handle)), 'terminate')
    raise RciSupport::Error, reply['error'] if reply['error']
  end

  # Clear the terminate flag (rci_client_reset_terminate).
  def reset_terminate
    check
    reply = @rci.json(@rci.take_string(@rci.functions[:rci_client_reset_terminate].call(@handle)), 'reset_terminate')
    raise RciSupport::Error, reply['error'] if reply['error']
  end

  def get(url)
    request('GET', url)
  end

  def post(url, body)
    request_with_headers('POST', url, [], body)
  end

  def last_headers
    check
    @rci.json(@rci.take_string(@rci.functions[:rci_client_last_headers].call(@handle)), 'last_headers')
  end

  def activity
    check
    @rci.json(@rci.take_string(@rci.functions[:rci_client_activity].call(@handle)), 'activity')
  end

  def wire_profile
    check
    @rci.take_string(@rci.functions[:rci_client_profile].call(@handle))
  end

  # The `Cookie` header values curl_cffi would send for `url` (ABI 8): the jar
  # scoped the RFC 6265 way, `cookies` laid over it, and the set in libcurl's
  # last-in-first-out order. `protocol` is "1.1", "2" or "3".
  def cookie_header(url, cookies: nil, protocol: nil)
    check
    options = {}
    options[:cookies] = cookies.map { |name, value| [name.to_s, value.to_s] } if cookies
    options[:protocol] = protocol.to_s if protocol
    reply = @rci.response(@rci.functions[:rci_cookie_header].call(@handle, url.to_s, options.empty? ? nil : JSON.generate(options)),
                          'cookie_header')
    Array(reply['headers'])
  end

  def close
    return if @closed

    @rci.functions[:rci_client_free].call(@handle)
    @closed = true
    @handle = 0
  end
end

# A request running off the calling thread (rci_request_start). Poll with
# #poll until it returns a response, then free it; freeing a running job only
# detaches it, so the request finishes in the background and its result is
# dropped.
# A WebSocket opened by Client#ws_connect. recv is blocking and returns
# [kind, payload]; a close frame fills close_code/close_reason.
class RciWebSocket
  attr_reader :close_code, :close_reason

  def initialize(client, rci, handle)
    @client = client
    @rci = rci
    @handle = handle
    @close_code = nil
    @close_reason = nil
  end

  def send_kind(kind, payload = '')
    data = payload.to_s.b
    reply = @rci.json(@rci.take_string(@rci.functions[:rci_websocket_send_kind].call(
      @handle, data, data.bytesize, JSON.generate(kind: kind)
    )), 'websocket_send_kind')
    raise RciSupport::Error, reply['error'].to_s if reply['error']
  end

  def send_text(text)
    send_kind('text', text)
  end

  def send_binary(payload)
    send_kind('binary', payload)
  end

  def ping(payload = '')
    send_kind('ping', payload)
  end

  def pong(payload = '')
    send_kind('pong', payload)
  end

  def recv
    record = @rci.json(@rci.take_string(@rci.functions[:rci_websocket_recv].call(@handle)), 'websocket_recv')
    raise RciSupport::Error, record['error'].to_s if record['error']
    if record['kind'] == 'close' && record['close'].is_a?(Hash)
      @close_code = record['close']['code']
      @close_reason = record['close']['reason']
    end
    payload = record['body_is_text'] == false ? [record['body'].to_s].pack('H*') : record['body'].to_s.b
    [record['kind'], payload]
  end

  def close(code = 1000, reason = '')
    reply = @rci.json(@rci.take_string(@rci.functions[:rci_websocket_close_with].call(
      @handle, code, reason.empty? ? nil : reason
    )), 'websocket_close_with')
    raise RciSupport::Error, reply['error'].to_s if reply['error']
  end
end

class RciJob
  def initialize(rci, handle)
    raise RciSupport::Error, 'rci_request_start returned NULL' if handle.nil? || handle.zero?

    @rci = rci
    @handle = handle
    @response = nil
  end

  # nil while the job runs, the RciResponse once it finished.
  def poll
    return @response unless @response.nil?

    @response = @rci.job_poll(@handle)
  end

  # Blocks until the response is ready, on the library's condition variable (ABI 10).
  def wait(timeout_ms = 30_000)
    return @response unless @response.nil?

    @response = @rci.job_wait(@handle, timeout_ms)
    raise RciSupport::Error, "the job did not finish within #{timeout_ms / 1000.0} s" if @response.nil?
    @response
  end

  # The response once it is ready; nil rather than a block.
  def response
    poll
  end

  def finished?
    !poll.nil?
  end

  # Polls, frees the job and returns the response. Raises while still running
  # only if the caller asked for #wait.
  def free
    return if @handle.nil?

    @rci.free_job(@handle)
    @handle = 0
  end
end

class RciSession
  def initialize(rci, handle)
    @rci = rci
    @handle = handle
  end

  # Write one line and read the next one back; nil `line` only reads.
  def send(line = nil)
    @rci.json(@rci.take_string(@rci.functions[:rci_session_send].call(@handle, line)), 'session_send')
  end

  # Write one line without reading its reply.
  def send_line(line)
    @rci.json(@rci.take_string(@rci.functions[:rci_session_send_nl].call(@handle, line)), 'session_send_nl')
  end

  # The next bytes the server sends; `timeout_ms` -1 waits indefinitely and 0
  # returns only what is buffered.
  def recv(timeout_ms = -1)
    @rci.json(@rci.take_string(@rci.functions[:rci_session_recv].call(@handle, timeout_ms)), 'session_recv')
  end

  # Exactly `length` bytes, waiting for the rest of the frame.
  def take(length)
    @rci.json(@rci.take_string(@rci.functions[:rci_session_take].call(@handle, length)), 'session_take')
  end

  # What the server pushed past the last consumed byte, terminators intact.
  def take_line
    @rci.json(@rci.take_string(@rci.functions[:rci_session_take_line].call(@handle)), 'session_take_line')
  end

  # Upgrade a plain session to TLS in place with the protocol's own ask.
  def starttls(sni = nil)
    @rci.json(@rci.take_string(@rci.functions[:rci_session_starttls].call(@handle, sni)), 'session_starttls')
  end

  # What the handshake negotiated on this session's TLS channel (ABI 14).
  def tls_info
    @rci.json(@rci.take_string(@rci.functions[:rci_tls_info].call(@handle)), 'tls_info')
  end

  # A close_notify when it was inside TLS, then the socket and the handle.
  def close
    return if @handle.nil?

    @rci.functions[:rci_session_close].call(@handle)
    @handle = nil
  end
end

# The library: version, profile queries, client construction, registration.
class Rci
  # The 73 functions, with the argument count each declaration in rci.h has.
  # Fiddle has no typed declarations: every argument travels as a pointer-sized
  # Integer and a String argument is converted to its address for the call, so
  # the count is all a caller supplies. tests/test_rci.rb asserts both names and
  # counts against rci.h, which is this binding's drift gate.
  DECLARATIONS = {
    rci_version: 0, rci_targets: 0, rci_profiles: 0, rci_profile_info: 1,
    rci_client_new: 1, rci_client_new_with_options: 2, rci_client_free: 1,
    rci_client_profile: 1, rci_option_keys: 0, rci_request: 5, rci_request_with: 5, rci_get: 2,
    rci_http3_get: 4, rci_client_last_headers: 1, rci_client_activity: 1,
    rci_last_error: 0, rci_load_fingerprints: 1, rci_string_free: 1,
    # ABI 3
    rci_request_stream: 8, rci_request_stream_with_options: 7,
    rci_websocket_open: 3, rci_websocket_send: 4,
    rci_websocket_recv: 1, rci_websocket_close: 1,
    rci_websocket_send_kind: 4, rci_websocket_close_with: 3, rci_websocket_open_with_options: 4,
    # ABI 4
    rci_request_with_options: 4, rci_client_cookies: 1, rci_client_options: 1, rci_client_terminate: 1, rci_client_reset_terminate: 1,
    # ABI 5
    rci_request_upload: 6, rci_request_start: 4, rci_request_poll: 1, rci_request_wait: 2, rci_request_job_free: 1,
    rci_client_set_cookie: 2, rci_client_delete_cookies: 2, rci_cookie_header: 3,
    rci_http3_stream: 10, rci_websocket_open_with_callbacks: 9, rci_websocket_run: 1,
    # ABI 6
    rci_tls_connect: 5, rci_tls_connect_with_ca: 6, rci_tls_read: 3, rci_tls_write: 3,
    rci_tls_shutdown: 1, rci_tls_free: 1, rci_ftp_get: 5, rci_protocol_run: 4,
    # ABI 9
    rci_form_boundary: 2,
    # ABI 12
    rci_libraries: 0, rci_library_records: 1, rci_library_version: 2,
    rci_client_new_from_pool: 4, rci_client_direct_queries: 1,
    rci_provider_list: 0, rci_provider_remove: 1, rci_provider_refresh: 0, rci_provider_of: 1,
    # ABI 14
    rci_profile_install: 1, rci_profile_register: 2,
    rci_session_open: 4, rci_session_send: 2, rci_session_send_nl: 2,
    rci_session_recv: 2, rci_session_take: 2, rci_session_take_line: 1,
    rci_session_starttls: 2, rci_session_close: 1,
    rci_tls_info: 1, rci_profile_headers_after_negotiation: 2
  }.freeze

  # Handle options are passed through as written (snake_case, as rci.h spells
  # them); the library rejects a key it does not know, so a key added to a later
  # ABI needs no binding release.
  #
  # These are the keys this file names in helpers/builders below; `check_option_keys`
  # confirms at load that the library still accepts them.
  NAMED_OPTION_KEYS = %w[
    timeout_ms read_timeout_ms local_address follow_redirects follow_safe
    split_cookies http1_only no_system_proxy default_headers base_headers
    ech_config pool_max_idle_per_host http2_pseudo_order retry_delay_ms
    proxies proxy
  ].freeze

  attr_reader :library_path, :abi_version, :functions

  def initialize(path = nil)
    @library_path = RciSupport.resolve_library(path)
    # Fiddle::Handle is dlopen. Fiddle::Library is the module DSL (an extension
    # of Module) and has no constructor, which is why it is not used here.
    library = Fiddle::Handle.new(@library_path)
    @functions = DECLARATIONS.to_h do |name, arity|
      # TYPE_VOIDP for every argument and TYPE_LONG for the result: a `char *`
      # and a handle are both a machine word, and the two functions that return
      # `void` ignore the result. A String argument is converted to its address
      # for the duration of the call, so the buffer stays pinned.
      [name, Fiddle::Function.new(library[name.to_s], Array.new(arity, Fiddle::TYPE_VOIDP),
                                  Fiddle::TYPE_LONG)]
    end
    @abi_version = @functions[:rci_version].call
    if @abi_version < RciSupport::ABI_VERSION
      raise RciSupport::Error, "library at #{@library_path} reports ABI #{@abi_version}, this binding needs >= #{RciSupport::ABI_VERSION}"
    end
    check_option_keys
  end

  # The 14 keys Ruby callers reach for are spelled here; if the library renames
  # one, `encode_options` would still pass it through and the library would
  # reject the whole request. Running once at load turns a stale key into a
  # load-time failure naming the key, not a per-request error later.
  # The option keys each entry point accepts (ABI 11): `"handle"` for
  # rci_client_new_with_options, `"request"` for the options-carrying entries.
  def option_keys
    json(take_string(@functions[:rci_option_keys].call), 'option_keys')
  end

  def check_option_keys
    known = option_keys.values.flatten
    stale = NAMED_OPTION_KEYS - known
    unless stale.empty?
      raise RciSupport::Error,
            "this binding names #{stale.join(', ')}, which this library (ABI #{@abi_version}) does not accept; known keys: #{known.join(', ')}"
    end
  end

  # Reads a library-owned string and frees it. Every `char *` the ABI returns
  # is released this way; rci_last_error is borrowed and never freed.
  def take_string(pointer)
    # Fiddle returns a Fiddle::Pointer for a `char *` result and a plain Integer
    # for one built from a closure, so both shapes are accepted.
    if pointer.is_a?(Fiddle::Pointer)
      return '' if pointer.null?

      address = pointer.to_i
    else
      return '' if pointer.nil? || pointer.zero?

      address = pointer
    end
    pointer = address

    text = Fiddle::Pointer.new(pointer).to_s
    @functions[:rci_string_free].call(pointer)
    text
  end

  def json(text, label)
    value = JSON.parse(text)
    raise RciSupport::Error, "#{label}: library returned a non-object" unless value.is_a?(Hash) || value.is_a?(Array)
    raise RciSupport::Error, value['error'].to_s if value.is_a?(Hash) && value['error'].is_a?(String)

    value
  rescue JSON::ParserError
    raise RciSupport::Error, "#{label}: library returned non-JSON (#{text[0, 120]})"
  end

  def response(text, label)
    RciResponse.new(json(text, label))
  end

  # The multipart boundary a profile's browser would use (ABI 9), so a
  # caller building a multipart/form-data body itself does not invent one.
  def form_boundary(profile, style = nil)
    text = take_string(@functions[:rci_form_boundary].call(profile, style))
    reply = json(text, 'form_boundary')
    raise RciSupport::Error, reply['error'] if reply['error']

    reply['boundary'].to_s
  end

  def targets
    json(take_string(@functions[:rci_targets].call), 'targets')
  end

  def profiles
    json(take_string(@functions[:rci_profiles].call), 'profiles')
  end

  def profile_info(name)
    json(take_string(@functions[:rci_profile_info].call(name)), 'profile_info')
  end

  # Every request-library name the built-in records distinguish (ABI 12).
  # The reply is {"libraries":[...]}; return the array like the other bindings.
  def libraries
    json(take_string(@functions[:rci_libraries].call), 'libraries')['libraries']
  end

  # One library's catalogue: every captured version and every entry naming it.
  def library_records(library)
    json(take_string(@functions[:rci_library_records].call(library)), 'library_records')
  end

  # The entry that covers one version, and every capture sharing its shape.
  def library_version(library, version)
    json(take_string(@functions[:rci_library_version].call(library, version)), 'library_version')
  end

  # Every registered provider in registration order, with the names it wins.
  # The reply is {"providers":[...]}; return the array like the other bindings.
  def providers
    json(take_string(@functions[:rci_provider_list].call), 'providers')['providers']
  end

  # Which provider's record wins `name` right now.
  def provider_of(name)
    json(take_string(@functions[:rci_provider_of].call(name)), 'provider_of')
  end

  # Reload every provider but the embedded library; returns refreshed ids.
  def provider_refresh
    json(take_string(@functions[:rci_provider_refresh].call), 'provider_refresh')
  end

  # Remove a provider by the id rci_load_fingerprints reported.
  def provider_remove(id)
    json(take_string(@functions[:rci_provider_remove].call(id)), 'provider_remove')
  end

  # Install a caller-written profile record (ABI 14); returns the new record.
  def install_profile(document)
    text = document.is_a?(String) ? document : JSON.generate(document)
    json(take_string(@functions[:rci_profile_install].call(text)), 'install_profile')
  end

  # Register `name` as another way to select `base` (ABI 14).
  def register_profile(name, base)
    json(take_string(@functions[:rci_profile_register].call(name, base)), 'register_profile')
  end

  # The header set a profile sends once a protocol is negotiated (ABI 14).
  # `http3` true asks for the HTTP/3 list.
  def profile_headers_after_negotiation(profile, http3: false)
    json(
      take_string(@functions[:rci_profile_headers_after_negotiation].call(profile, http3 ? 1 : 0)),
      'profile_headers_after_negotiation'
    )
  end

  # The host names a client passed to the system resolver (ABI 12). `client` is
  # an RciClient (a raw handle is accepted too). The reply is {"names":[...]}.
  def direct_queries(client)
    handle = client.is_a?(RciClient) ? client.handle : client
    json(take_string(@functions[:rci_client_direct_queries].call(handle)), 'client_direct_queries')
  end

  # A client picked out of a library's version pool (ABI 12). `rule` is
  # "newest", "random_shape", "random_version" or "fixed"; `min_version`/`max_version`
  # nil mean no bound, where "" is a bound no version satisfies.
  def client_from_pool(library, rule = 'newest', min_version = nil, max_version = nil)
    handle = @functions[:rci_client_new_from_pool].call(library, rule, min_version, max_version)
    if handle.nil? || handle.zero?
      message = last_error
      raise RciSupport::Error, message.empty? ? 'rci_client_new_from_pool returned NULL' : message
    end
    RciClient.new(self, handle, library)
  end

  # What a TLS stream from tls_connect() negotiated (ABI 14): `version`, `alpn`, `cipher`,
  # `sni`, `verified` and the SHA-256 of the peer certificate and its chain. Ruby
  # has no typed TLS-stream wrapper, so `stream` is the handle rci_tls_connect
  # returned; a Session that already upgraded is accepted too.
  def tls_info(stream)
    handle = stream.is_a?(RciSession) ? stream.handle : stream
    json(take_string(@functions[:rci_tls_info].call(handle)), 'tls_info')
  end

  # Opens an SMTP/IMAP/POP3/LDAP/MQTT/RTSP session that stays open (ABI 14).
  # `options` is {"sni" => ..., "ca_pem" => ...} or nil.
  def session_open(profile, kind, url, options = nil)
    encoded = options.nil? || options.empty? ? nil : JSON.generate(options)
    handle = @functions[:rci_session_open].call(profile, kind, url, encoded)
    if handle.nil? || handle.zero?
      message = last_error
      raise RciSupport::Error, message.empty? ? 'rci_session_open returned NULL' : message
    end
    RciSession.new(self, handle)
  end

  def last_error
    pointer = @functions[:rci_last_error].call
    return '' if pointer.nil? || pointer.zero?

    Fiddle::Pointer.new(pointer).to_s
  end

  # Creates a handle. Unknown option keys are refused here, with the list the
  # ABI accepts, so a typo cannot become a silently ignored setting.
  def client(profile, options = {})
    encoded = encode_options(options)
    handle = if encoded.nil?
               @functions[:rci_client_new].call(profile)
             else
               @functions[:rci_client_new_with_options].call(profile, encoded)
             end
    if handle.nil? || handle.zero?
      message = last_error
      raise RciSupport::Error, message.empty? ? 'rci_client_new returned NULL' : message
    end
    RciClient.new(self, handle, profile)
  end

  def get(profile, url)
    response(take_string(@functions[:rci_get].call(profile, url)), 'get')
  end

  def http3_get(profile, addr, host, path)
    response(take_string(@functions[:rci_http3_get].call(profile, addr, host, path)), 'http3_get')
  end

  # Registers a library-schema JSON document for this process. The whole
  # document is validated first, so success means the records can be sent.
  def load_fingerprints(document)
    json(take_string(@functions[:rci_load_fingerprints].call(document)), 'load_fingerprints')
    true
  end

  # A FFI closure for rci_request_upload's long long (*)(void *, char *, size_t).
  # Fiddle::Closure is only kept alive by its owner, so the caller holds it
  # until the call returns.
  # Fiddle hands a size_t argument to a closure as a Pointer on some builds,
  # so the capacity is declared a long: it is a machine word either way, and the
  # block converts it with #to_i.
  def read_callback(block)
    Fiddle::Closure::BlockCaller.new(Fiddle::TYPE_LONG_LONG,
                                     [Fiddle::TYPE_VOIDP, Fiddle::TYPE_VOIDP, Fiddle::TYPE_LONG],
                                     &block)
  end

  # Polls an rci_request_job once: nil while it runs, a RciResponse once done.
  def job_poll(job)
    pointer = @functions[:rci_request_poll].call(job)
    return nil if pointer.nil? || pointer.zero?

    response(take_string(pointer), 'request_poll')
  end

  # Blocks on rci_request_wait: the finished RciResponse, or nil on timeout.
  def job_wait(job, timeout_ms)
    pointer = @functions[:rci_request_wait].call(job, [timeout_ms, 1].max)
    return nil if pointer.nil? || pointer.zero?

    response(take_string(pointer), 'request_wait')
  end

  def free_job(job)
    @functions[:rci_request_job_free].call(job)
  end

  def encode_options(options)
    return nil if options.nil? || options.empty?

    JSON.generate(options.to_h { |key, value| [key.to_s, value] })
  end
end
