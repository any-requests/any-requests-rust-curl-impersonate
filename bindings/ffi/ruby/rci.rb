# frozen_string_literal: true

# A Ruby binding for the rust-curl-impersonate C ABI (ABI v2), on Fiddle from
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
  ABI_VERSION = 2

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

  def text
    raise RciSupport::Error, 'body is binary; call content' if binary?

    @body
  end

  # The bytes, whatever the encoding: hex-decode when the library says binary.
  def bytes
    return @body.b unless binary?

    [@body].pack('H*')
  end

  def to_s
    "#{@version} #{@status}"
  end
end

# One handle: a profile, a connection pool and a cookie jar. Close it once.
class RciClient
  attr_reader :profile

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

  def close
    return if @closed

    @rci.functions[:rci_client_free].call(@handle)
    @closed = true
    @handle = 0
  end
end

# The library: version, profile queries, client construction, registration.
class Rci
  # The 24 functions, with the argument count each declaration in rci.h has.
  # Fiddle has no typed declarations: every argument travels as a pointer-sized
  # Integer and a String argument is converted to its address for the call, so
  # the count is all a caller supplies. tests/test_rci.rb asserts both names and
  # counts against rci.h, which is this binding's drift gate.
  DECLARATIONS = {
    rci_version: 0, rci_targets: 0, rci_profiles: 0, rci_profile_info: 1,
    rci_client_new: 1, rci_client_new_with_options: 2, rci_client_free: 1,
    rci_client_profile: 1, rci_request: 5, rci_request_with: 5, rci_get: 2,
    rci_http3_get: 4, rci_client_last_headers: 1, rci_client_activity: 1,
    rci_last_error: 0, rci_load_fingerprints: 1, rci_string_free: 1,
    # ABI 3
    rci_request_stream: 8, rci_websocket_open: 3, rci_websocket_send: 4,
    rci_websocket_recv: 1, rci_websocket_close: 1,
    # ABI 4
    rci_request_with_options: 4, rci_client_cookies: 1, rci_client_options: 1, rci_client_terminate: 1, rci_client_reset_terminate: 1
  }.freeze

  OPTION_KEYS = %w[
    timeout_ms proxy follow_redirects follow_safe pool_max_idle_per_host
    headers split_cookies http1_only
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
    return if @abi_version >= RciSupport::ABI_VERSION

    raise RciSupport::Error, "library at #{@library_path} reports ABI #{@abi_version}, this binding needs >= 2"
  end

  # Reads a library-owned string and frees it. Every `char *` the ABI returns
  # is released this way; rci_last_error is borrowed and never freed.
  def take_string(pointer)
    return '' if pointer.nil? || pointer.zero?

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

  def targets
    json(take_string(@functions[:rci_targets].call), 'targets')
  end

  def profiles
    json(take_string(@functions[:rci_profiles].call), 'profiles')
  end

  def profile_info(name)
    json(take_string(@functions[:rci_profile_info].call(name)), 'profile_info')
  end

  def last_error
    @functions[:rci_last_error].call.to_s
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

  def encode_options(options)
    return nil if options.nil? || options.empty?

    unknown = options.keys.map(&:to_s) - OPTION_KEYS
    unless unknown.empty?
      raise RciSupport::Error, "unknown option #{unknown.join(', ')}; the ABI accepts #{OPTION_KEYS.join(', ')}"
    end

    JSON.generate(options.to_h { |key, value| [key.to_s, value] })
  end
end
