# Ruby binding

A Ruby binding for the rust-curl-impersonate C ABI (ABI v6), on `Fiddle` from
the standard library — no gem, no native extension, nothing to compile.

```ruby
require_relative 'rci'

rci = Rci.new                                  # RCI_LIB, then lib/
client = rci.client('chrome150', timeout_ms: 10_000)
reply = client.get('https://tls.peet.ws/api/all')
puts "#{reply.status} #{reply.version}"
client.close
```

## What it adds over the raw ABI

- **Ownership**: `take_string` frees every `char *`; `rci_last_error` is the
  borrowed one and is only read.
- **Errors**: `{"error": ...}` becomes `RciSupport::Error`, and a closed client
  raises rather than passing a dangling pointer.
- **Binary bodies**: `RciResponse#bytes` decodes the lowercase hex when the
  library reports a non-UTF-8 body; `#text` refuses it instead of returning
  mojibake.
- **Declarations**: Fiddle has no typed declarations and no reflection, so the
  39 functions and their argument counts are a table in `rci.rb`.
  `tests/test_rci.rb` compares that table against `rci.h` — that comparison is
  this binding's drift gate, the one thing Fiddle cannot check by itself.

## Tests

Plain Ruby, no gem (`minitest` is not required):

```sh
python3 python/testserver.py 8765 &
RCI_LIB=./lib/librust_curl_impersonate_ffi.so RCI_HEADER=./include/rci.h ruby tests/test_rci.rb
```

Set `RUBY_NETWORK=1` to include the `http1_only` negotiation check, which needs
the public internet.
