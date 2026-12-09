# curl_cffi 能力对比审查（2026-12-03）

## 0. 审查对象与方法

- **curl_cffi**：0.17.1b1，commit `46da6d0`（本地 clone `/tmp/curl_cffi_src`；比 PyPI 上的
  0.17.0 新）。逐个读它的公开 API：`Session` / `AsyncSession` / `Response` /
  `Cookies` / `Headers` / `WebSocket` / `AsyncWebSocket` / `ExtraFingerprints` /
  `Fingerprint` / `FingerprintManager` / `RetryStrategy` / `CacheBackend` /
  `Curl` / `AsyncCurl` / `CurlMime` / `CurlShare` / `CurlOpt` / `CurlInfo` / CLI。
- **本仓库**：`main` 的 `d1085e2` + 当前工作区；C ABI v5（39 个 `rci_*` 导出）、
  48 个 profile target、312 条指纹记录、9 个语言绑定。
- **方法**：不只读 `goal-evidence/cffi-api-gap-analysis.md` 的结论，而是用它当线索，
  逐项到代码和运行时行为里核对；对可疑项用本地 HTTP 服务 + Python 绑定做行为探针；
  同时跑完整 workspace 测试确认基线健康。

## 1. 结论（先说结果）

**指纹与传输层：本仓库明显领先；HTTP 高层请求面：约八九成覆盖；但还不是
curl_cffi 的 drop-in 替代。**

- 如果目标是“**用浏览器指纹稳定发 HTTP 请求 / 爬虫**”：现有能力已经够用，
  而且指纹库比 curl_cffi 新、比它深。
- 如果目标是“**让现有 curl_cffi 代码/用户无感迁移**”：还差一层绑定适配，
  并且有几个 native 缺口必须先补。~~最严重的是 **Cookie jar 不按
  Domain/Path/Secure/HostOnly/过期时间过滤**~~（已于 2026-12-03 修复，见 4.1）。

一句话版本：**curl_cffi 有、我们没有的东西，集中在“库的周边能力”而不是“指纹”**：
流式上传（含后台任务）、WebSocket 深度、异步封装层、低层 libcurl 面、CLI/非 HTTP 协议。
（审查当天及次日已补齐：cookie 作用域、逐响应 `history`、流式上传、HTTP/3 非 GET、
逐请求 `extra_fp`、HTTP 版本控制、重试延迟/退避、缓存文件后端、后台 job。）

## 2. 总览

| 领域 | curl_cffi | 本仓库 | 判定 |
|---|---|---|---|
| TLS / HTTP2 / HTTP3 指纹字段 | libcurl-impersonate 的全部补丁选项 | 覆盖并多出扩展 4832/51764、ML-DSA GREASE 等 | **领先** |
| 指纹数据 | 47 个 target（0.17.1b1 的 63 个字面量含别名） | 48 个 target + 312 条记录（243 条真实抓包） | **领先** |
| 高层请求参数 | `Session.request` 约 40 个参数 | `Options`/`RequestOptions` 绝大部分有对应，`http_version` 已补 | **基本覆盖** |
| 响应对象 | 完整 `Response` | 核心字段齐全，`history` 已逐响应；仍缺 request.body 等 | **基本覆盖** |
| Cookie | `http.cookiejar` 语义 + 可变 jar | RFC 6265 作用域过滤已补；jar 仍只读 | **基本覆盖** |
| 重定向 | 跟随策略枚举 + 逐响应 history | 跟随 + count + 逐响应 history（数组） | **基本覆盖** |
| 重试 | count/delay/jitter/backoff | count + 状态码分类 + delay/jitter/linear|exponential | **基本覆盖** |
| 缓存 | 可插拔 `CacheBackend` + 文件后端 | 句柄内内存 + `cache.dir` 文件后端 | **基本覆盖** |
| WebSocket | 完整同步/异步 API | open/send/recv/close + send_kind(ping/pong) + close code/reason；Python 有 `WebSocket`/`AsyncWebSocket` | **基本覆盖**（§4.5） |
| 异步 | `AsyncSession` / `AsyncWebSocket` | ABI 5 三态后台 job + Python `AsyncClient`/`AsyncWebSocket` | **Python 已覆盖**（§4.10）；其他语言封装层仍未 async |
| 低层 libcurl | `Curl`/`CurlM`/`CurlMime`/`CurlShare` + 全量枚举 | 39 个 ABI 函数 + 子集 `curl_options`/`curl_infos` | **缺** |
| CLI / 非 HTTP 协议 | 有 CLI；继承 curl 全协议 | 无 CLI；只做 HTTP | **明确不在范围** |
| 语言绑定 | 官方 Python | 9 个绑定，Python 带同步/异步/WebSocket 封装 | **领先（广度）** |

## 3. 已经覆盖、甚至超出 curl_cffi 的部分

1. **指纹数据深度**：312 条记录 / 243 条真实抓包 / 48 个可请求 target，包含
   Chromium 157、Chrome 158–160、Firefox 159–162 等 curl_cffi 未收录的版本；
   `chrome` / `firefox` / `safari` / `edge` 等别名解析到更新的记录
   （`chrome`→`chromium156`，curl_cffi 是 `chrome152`）。
2. **指纹线上细节**：扩展 4832（server padding request）、51764
   （draft-ietf-tls-trust-anchors）、空负载 ChannelID、精确 padding、
   ML-DSA/签名算法 GREASE，以及真实 ECHConfigList（非只发 grease），
   都有实现和 wire 测试。
3. **HTTP/3 指纹**：QUIC transport parameters、CID 长度、初始包号、HTTP/3
   SETTINGS/伪头顺序、HTTP/3 曲线/签名算法，均为可配置项。
4. **运行时指纹注册**：`rci_load_fingerprints` 可以在进程内追加/覆盖记录，
   curl_cffi 只有远端 `FingerprintManager`。
5. **交付广度**：C ABI + Python/Java/Go/Node/PHP/C++/Ruby/C#/Dart 九个绑定；
   curl_cffi 主要是 Python。
6. **测试基线**：`cargo test --workspace --no-fail-fast` 退出码 0；ABI 86 项、
   shapes 12 项、doc-tests 3 项全绿（见 §8）。

## 4. curl_cffi 支持、本仓库不支持或不足的功能

按影响排序。每条都给出代码位置或实测输出，避免“文档说支持”与“实际行为”混淆。

### 4.1 P0：Cookie jar 不按作用域过滤（实测）— ✅ 已修复（2026-12-03）

> 2026-12-04 追加：jar 原本只读，现在 ABI 5 补了两个写入口
> `rci_client_set_cookie`（加/改一个 cookie，同 name+domain+path 覆盖）与
> `rci_client_delete_cookies`（按名删全部同名、按精确键删一个、或 `{"all":true}`
> 清空，返回 `{"removed":n}`）。九个绑定都包了 `set_cookie`/`delete_cookies`。
> 一个语义决定：绑定设置的「无作用域」cookie（`domain:""`）与服务端后来带 Domain
> 的同名 cookie 视为同一个，前者被后者替换而不是两条都发（curl 的 COOKIELIST 也没有
> 无域条目）。

> 修复：`ChangeLog::cookies_with` 现在按 RFC 6265 过滤：domain-match（含
> host-only 与 IP 不匹配子域）、path-match（§5.1.4）、Secure 只走 https/wss、
> 发送前清理过期项；`Set-Cookie` 的默认 Path 取请求目录，Domain 必须
> domain-match 源站否则拒收。回归测试见 `src/cookies.rs` 的 `scope_tests`
> （6 个）。修复后同一探测输出：
>
> ```
> /notsub    -> {"cookie": "plain=1; hostcookie=5"}
> /sub/x     -> {"cookie": "subonly=2; plain=1; hostcookie=5"}
> localhost  -> {"cookie": ""}
> ```
>
> 其中 `secureonly` 仍保留在 jar 中但不会走明文 HTTP；过期项在发送前被丢弃。

原始记录（修复前）：

curl_cffi 用 `http.cookiejar.CookieJar`（`CurlMorsel`）实现 RFC 6265：发送时按
domain / path / secure / host-only / 过期时间过滤。本仓库的 `ChangeLog` 只做了
“解析 + 存 + 读”，发送端完全忽略请求 URI：

```rust
// src/cookies.rs:123
fn cookies(&self, _uri: &Uri, version: Version) -> Cookies {
    self.cookies_with(version, &[])
}

// src/cookies.rs:135
pub(crate) fn cookies_with(&self, version: Version, extra: &[(String, String)]) -> Cookies {
    let jar = self.jar.lock().expect("cookie jar");
    let mut pairs: Vec<(String, String)> = jar.iter().map(|cookie| (cookie.name.clone(), cookie.value.clone())).collect();
    ...
}
```

实测（本地服务 `127.0.0.1:18131`，先 `GET /set` 种下 5 条 cookie，再请求
`/notsub` 并回显 `Cookie` 请求头）：

```
set      http://127.0.0.1:18131/set
samehost http://127.0.0.1:18131/notsub
         -> {"cookie": "plain=1; subonly=2; secureonly=4; hostcookie=5"}
otherhost http://localhost:18131/notsub
         -> {"cookie": "plain=1; subonly=2; secureonly=4; hostcookie=5"}
```

服务端种下的：

- `plain=1; Path=/`
- `subonly=2; Path=/sub`：请求 `/notsub` 不应发送；
- `expired=3; Max-Age=0; Path=/`：已在设置时丢弃（这条是对的）；
- `secureonly=4; Secure; Path=/`：明文 HTTP 不应发送；
- `hostcookie=5; Domain=127.0.0.1; Path=/`：`localhost` 不应发送。

结果四条全部发给了两个主机。**影响**：跨站/跨子域 cookie 泄漏、Secure 标志失效、
Path 隔离失效；对爬虫/多账号场景是实打实的正确性与安全性问题。

补充：`seed()`（`src/cookies.rs:85`）明确设计成“发给所有主机”，这与 curl_cffi 的
`Session(cookies={"k": "v"})` 语义接近，可以保留；问题在**服务器通过 Set-Cookie
种下的、带 Domain/Path/Secure 的 cookie 也没有过滤**。

修复建议：在 `cookies_with` 里接收 `uri`，按 RFC 6265 做 domain-match、path-match、
secure 判定、过期清理、host-only 判定；`secure` 还要考虑请求 scheme（以及
`http3`/代理后的原始 scheme）。同时补一组跨域/路径/Secure 的回归测试。

### 4.2 P1：`Response.history` 不是逐响应的（实测）— ✅ 已修复（2026-12-03）

> 修复：两条请求路径在发送前记录 `redirect_history().len()`，响应后只把新增
> 的 hop 放进响应的 `history` 数组（`[{"status":302,"url":"..."}]`），与
> `redirect_count` 同源；`rci_request` / `rci_request_with_options` 都带该键，
> Python 绑定的 `Response.history` 直接读它。ABI 回归断言：同一 handle 先跟随
> 一次重定向、再发一个 `allow_redirects=false` 请求，后者 `history == []`。
> `abi-shapes.json` / `rci.h` / `docs/native-api.md` 已同步（新增键，符合
> append-only 约束）。

原始记录（修复前）：

curl_cffi 的 `Response.history` 是“本次请求跟随的重定向列表”。本仓库的重定向
日志是句柄生命周期内累计的：

```rust
// src/redirects.rs:24
pub(crate) redirects: Arc<Mutex<Vec<String>>>,
// src/client.rs:317
pub fn redirect_history(&self) -> Vec<String> { self.redirects.lock()...clone() }
```

FFI 只在响应里给 `redirect_count`（`bindings/ffi/src/lib.rs:3282` 记录 before，
`:2205` 算差值），没有 history 数组；Python 绑定的 `Response.history`
（`bindings/ffi/python/rci_bindings.py:720`）直接把**整个累计日志**塞进去：

```
after redirect request: history = [{'status': '302', 'url': 'http://127.0.0.1:18131/redir'}]
after plain request:    history = [{'status': '302', 'url': 'http://127.0.0.1:18131/redir'}]   # 应为 []
```

**影响**：第二个普通请求会“继承”前一个请求的重定向历史；依赖 history 做
登录跳转/重试判断的代码会误判。

修复成本很低：绑定在发请求前 snapshot `activity().redirects` 的长度，响应后只取
新增部分；更稳的做法是在 ABI 响应 JSON 里直接输出本次请求的 `history` 数组。

### 4.3 P1：没有流式请求体（上传） — ✅ 已修复（2026-12-03）

curl_cffi 的 `content=` 支持 `str` / `bytes` / `bytearray` / `IO[bytes]` /
`Iterable[bytes]` / `AsyncIterable[bytes]`（`curl_cffi/requests/streams.py:35-36`），
可以边读文件/生成器边上传。本仓库的逐请求体只有：

- `body`: UTF-8 字符串
- `body_hex`: 小写十六进制字节

没有流式上传；`rci_request_stream` 是**下载**流（head + 64 KiB chunk 回调），
不是上传。**影响**：大文件上传必须整体读进内存；无法实现 `data=open(...)`、
生成器上传、异步 iterable 上传。curl_cffi 的 `CurlMime` 也支持从文件流式读，
本仓库的 `files` 只接受 base64 内容。

> 修复：ABI 5 新增 `rci_request_upload(handle, method, url, options_json, read,
> userdata)`，`read` 回调按 64 KiB 拉取（正数 = 字节数，0 = 结束，负数 = 失败），
> Rust 侧经 `wreq::Body::wrap_stream` 接入，HTTP/1.1 下自动 chunked。回调失败会
> 把返回码带进错误（`the read callback failed with N: ...`），且与 `body`/
> `body_hex`/`json`/`form`/`files`/`http3` 互斥；响应回填 `upload_size` 与
> `request_size`。Python 绑定 `Client.request(..., content=...)`、
> `request_options(content=...)` 与 `request_upload` 支持 `str`/`bytes`/
> `bytearray`/`memoryview`/带 `read()` 的文件对象/`Iterable[bytes]`，生成器异常
> 原样抛回。同步 API 拒绝 `AsyncIterable`（其迭代需要事件循环，同步 C 回调无法
> 驱动）；异步封装应让自己的事件循环消费 async iterable，再把块交给该回调。
> 测试：Rust 的 `an_upload_streams_the_body_the_callback_produces`、
> `an_upload_reports_a_callback_error`、`an_upload_rejects_a_second_body_source`、
> `an_upload_requires_a_read_callback`；Python 4 项上传用例。
>
> multipart `files` 现在两种形态：base64 内容，或 curl 的 `@path` 写法——文件在发送时
> 从磁盘流式读出（`MultipartPart::stream_with_length`），大文件不进内存；长度来自
> 文件元数据，`upload_size` 仍是真实值。测试
> `request_files_read_a_path_from_disk_as_the_body_sends` 用一个 200 KB 文件逐字节核对了线上 body。

### 4.4 P1：HTTP/3 只有 GET，不能带 headers/body/cookies — ✅ 已修复（2026-12-03）

> 修复：核心新增 `Client::http3_request` / `http3_request_via` 与
> `H3Endpoint::request_with(addr, method, host, path, headers, cookies, body)`；
> `http3_get` 仍委托给它。调用方字段覆盖预设字段（同名替换、`None` 删除、
> 伪头不可覆盖），body 作为 DATA 帧写在 HEADERS 之后；`Client::http3_cookie_headers`
> 按 RFC 6265 作用域从 jar 取值并按预设 `split_cookies` 拆分。
> FFI 逐请求 `http3` 现在接受 method、`headers`（含 `null` 删除）、
> `body`/`body_hex`、`json`、`form`、`cookies`、`auth`、`accept_encoding`、
> `referer`，并回填完整响应（`version:"HTTP/3.0"`、`url`、`headers`、
> `upload_size`、`header_size`，`Set-Cookie` 进 handle jar）；只拒绝 multipart
> `files`（wreq 编码器不出字节）和逐请求 `ech_config`（TLS 设置走句柄）。
> 端到端测试 `a_post_with_headers_cookies_and_a_body_reaches_the_server`
> 在真实 QUIC 握手上验证 POST、自定义头、头删除、cookie 与 body 全部到达
> 服务端。2026-12-04 已补：`rci_http3_stream(handle, addr, method, host, path,
> headers, body, head, chunk, userdata)`——响应 HEADERS 帧到达时回调一次 `head`，
> 每个 DATA 帧到达时回调 `chunk`，大 body 不整包进内存；Rust 侧
> `Client::http3_stream_via` 与进程内 QUIC 服务端测试
> `a_streamed_http3_response_reports_the_head_and_chunks` 覆盖，Python 绑定
> `Client.http3_stream` 返回 `StreamResponse`。
>
> 2026-12-04 追加：逐请求 `http3` 支持重定向——`"follow_redirects":true` 跟随 3xx
> 的 `Location`（每一跳是一次新的 QUIC 交换，受句柄的重定向上限约束；303 改 GET
> 并丢 body），`"redirect_on_3xx":true` 额外跟随任意状态上的 `Location`
> （curl_cffi 的包裹式重定向）。响应回填 `history`、`redirect_count` 与
> `redirect_url`（首个 Location）。H3 流式下载仍是一次整包返回。

curl_cffi 的 `http_version="v3"` 对整个 `Session.request` 生效：任意 method、
自定义 headers、cookies、auth、body、redirect、stream 都可以走 QUIC。

### 4.5 P1：WebSocket API 太浅 — ✅ 收发面已补齐（2026-12-04）

curl_cffi 的 `ws_connect` 支持（节选）：

- 连接级参数：`params` / `headers` / `cookies` / `auth` / `timeout` /
  `allow_redirects` / `proxies` / `proxy_auth` / `verify` / `referer` /
  `accept_encoding` / `impersonate` / `extra_fp` / `http_version` /
  `interface` / `dns` / `doh_url` / `cert` / `curl_options`；
- 行为：`autoclose`、`skip_utf8_validation`、`ws_retry`、`max_message_size`、
  回调 `on_message` / `on_error` / `on_open` / `on_close` / `on_data`；
- 对象方法：`send` / `send_binary` / `send_str` / `send_json` / `ping` / `pong` /
  `recv` / `recv_str` / `recv_json` / `recv_fragment` / `run_forever` /
  `close(code, reason)` / `terminate` / `close_code` / `close_reason`；
- 完整 `AsyncWebSocket`（队列、背压、`recv_time_slice` 等）。

本仓库 ABI 只有四个函数（`bindings/ffi/src/lib.rs:2323-2468`）：

- `open(url, headers_json)`：只有 URL + headers；
- `send(payload, binary)`：只能发 text/binary；
- `recv()`：一次一帧，close 帧只返回 `kind:"close"`，**丢掉 close code/reason**；
- `close()`：永远 `1000, ""`。

缺：连接级 cookies/auth/proxy/verify/timeout/impersonate/extra_fp、ping/pong
发送、close code/reason、超时、分片控制、最大消息大小、重试、回调、
`run_forever`、异步。另外第二次 `open` 会直接覆盖旧 socket 而不关闭
（`rci_websocket_open` 的注释自己写了这一点），有泄漏风险。

Python 绑定甚至没有 `Client.ws_connect()` 包装，只能直接摸
`client._lib.dll.rci_websocket_*`。

`rci_websocket_send_kind(handle, payload, len, {"kind":"text|binary|ping|pong"})`
补上 ping/pong 发送；`rci_websocket_recv` 的 close 帧现在带回
`{"close":{"code":4000,"reason":"bye"}}`（curl_cffi 的 `close_code`/`close_reason`）；
`rci_websocket_close_with(code, reason)` 用任意 RFC 6455 code 关闭。测试
`a_websocket_close_frame_carries_its_code_and_reason` 与
`a_websocket_frame_kind_sends_ping_and_pong` 在本地 WebSocket 服务端上验证。
2026-12-04 追加：`rci_websocket_open_with_options` 补上了连接级参数——
`cookies`、`auth`、`bearer`、`params`、`timeout_ms`、`interface`、`proxy`/
`proxy_auth`、`protocols`、`max_message_size`、`max_frame_size`、三个缓冲尺寸与
`accept_unmasked_frames`；`rci_websocket_open` 变成它的 `{}` 退化（签名不变）。
Python 的 `Client.ws_connect(..., **options)` 全部透传。
仍未覆盖：`recv_fragment`（curl_cffi 自身也已改为抛 `NotImplementedError`，见其
`websockets.py:2782`，所以不算缺口）、逐连接 `impersonate`/`extra_fp`（`open`
用句柄的预设与逐请求 TLS 覆盖走不到握手）。`on_*` 回调与 `run_forever` 已由
`rci_websocket_open_with_callbacks` + `rci_websocket_run` 实现（测试
`websocket_callbacks_receive_messages_and_the_close_frame`），Python 绑定
`Client.ws_connect(..., on_message=...)` + `WebSocket.run_forever()` 覆盖。

### 4.6 P1：逐请求 `extra_fp` 只覆盖约三分之一 — ✅ 已补齐（2026-12-03）

> 修复：`RequestOptions` 新增 `permute_extensions`、`sigalgs`、`pre_shared_key`、
> `trust_anchors`、`delegated_credentials`、`key_shares_limit`、
> `key_usage_no_check`、`form_boundary`、`split_cookies`，以及 HTTP/3 的
> `http3_settings` / `http3_curves` / `http3_sigalgs` /
> `http3_extension_order` / `http3_pseudo_order` / `http3_header_order` /
> `quic_cid` / `initial_packet_number` / `quic_transport_parameters`；
> 全部映射到 `Overrides` 并纳入 `overrides_is_empty`。单元测试逐项断言映射，
> ABI 测试用真实请求确认这些键不再被 `deny_unknown_fields` 拒绝。
> `websocket_*` 属于 WebSocket 握手，普通的 `rci_request_with_options`
> 不消费它们，仍只走句柄级。

原始记录（修复前）：
curl_cffi 每次请求可传 `extra_fp`（`ExtraFingerprints` 16 个字段）。本仓库的
`RequestOptions`（`bindings/ffi/src/lib.rs:2482-2673`）逐请求支持其中：

| curl_cffi `extra_fp` 字段 | 本仓库逐请求 | 句柄级 |
|---|---|---|
| `tls_min_version` | ✅ | ✅ |
| `tls_grease` | ✅ | ✅ |
| `tls_permute_extensions` | ❌ | ✅ |
| `tls_cert_compression` | ✅ | ✅ |
| `tls_signature_algorithms` | ❌（只有 `ciphers`/`curves`） | ✅ `sigalgs` |
| `tls_delegated_credential` | ❌ | ✅ |
| `tls_record_size_limit` | ✅ | ✅ |
| `http2_stream_weight` | ✅ | ✅ |
| `http2_stream_exclusive` | ✅ | ✅ |
| `http2_no_priority` | ✅ | ✅ |
| `header_order` | ✅ | ✅ |
| `split_cookies` | ❌ | ✅ |
| `form_boundary` | ❌ | ⚠️ 只接受 `webkit`/`firefox` |
| `http3_sig_hash_algs` | ❌ | ✅ `http3_sigalgs` |
| `http3_tls_extension_order` | ❌ | ✅ |
| `quic_initial_packet_number` | ❌ | ✅ `initial_packet_number` |

另外逐请求还缺 `trust_anchors`、`pre_shared_key`、`key_shares_limit`、`quic_cid`、
`http3_settings`、`http3_curves`、`http3_pseudo_order`、`http3_header_order`、
`quic_transport_parameters`、`ws_header_order`、`ws_disable_ticket`、
`ws_cert_compression`、`proxy_credential_no_reuse`、`target_name`。
实测拒绝（`rci_request_with_options` 的 `deny_unknown_fields`）：

```
split_cookies            REJECTED: unknown field `split_cookies`, expected one of ...
form_boundary            REJECTED: unknown field `form_boundary`, ...
trust_anchors            REJECTED: unknown field `trust_anchors`, ...
delegated_credentials    REJECTED: unknown field `delegated_credentials`, ...
pre_shared_key           REJECTED: unknown field `pre_shared_key`, ...
key_shares_limit         REJECTED: unknown field `key_shares_limit`, ...
quic_cid                 REJECTED: unknown field `quic_cid`, ...
http3_settings           REJECTED: unknown field `http3_settings`, ...
ws_header_order          REJECTED: unknown field `ws_header_order`, ...
```

**影响**：同一个句柄上想“这次请求换一套 TLS/HTTP3 指纹”时，只支持一部分；
curl_cffi 的 `session.request(..., extra_fp=...)` 可以全量换。

补充：`form_boundary` 在句柄级只接受 `webkit`/`firefox` 两种风格
（`src/client.rs:663`）；curl_cffi 侧该字段是字符串，具体取值由
curl-impersonate 解释。若抓包用的 boundary 文本不属于这两种风格，
本仓库无法逐字节复现。

### 4.7 P1：没有完整的 HTTP 版本控制 — ✅ 已修复（2026-12-03；1.0 于 2026-12-04）

> 修复：句柄级与逐请求都新增 `http_version`：`"1.1"`、`"2.0"`（TLS 走 ALPN
> h2，明文走 h2c prior knowledge）、`"2tls"`（强制 https）、
> `"2_prior_knowledge"`。`"2.0"` 已验证：对明文监听器实际发出的首字节是
> `PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n`（句柄级与逐请求均测试）。
> `"2tls"` 对 `http://` 在连接前拒绝。`"1.0"` 明确报错（hyper 的 h1 编码器
> 只写 1.1 请求行）；`"3"` 指向 `rci_http3_get`/逐请求 `http3`。


curl_cffi 的 `CurlHttpVersion` 有 8 个值：`V1_0`、`V1_1`、`V2_0`、`V2TLS`、
`V2_PRIOR_KNOWLEDGE`、`V3`、`V3ONLY`（以及默认）。

本仓库只有：

- 句柄/逐请求 `http1_only: bool`（`src/client.rs:724`，只强制 HTTP/1.1）；
- 专用 `rci_http3_get`（GET）/ 逐请求 `http3`（现在携带 method、headers、
  cookies 与 body，见 4.4）。

缺：强制 HTTP/2（h2-only）、h2c（`V2_PRIOR_KNOWLEDGE`）、HTTP/1.0、
`V2TLS`（ALPN 只 h2）、逐请求 `http_version` 枚举、`V3ONLY`（强制不回落）。
**影响**：需要“只准 h2”“h2c 明文”“HTTP/1.0”做协议行为测试/绕过的场景做不了。

`http_version` 的 `1.0` 在 2026-12-04 补上：逐请求 `http_version:"1.0"` 现在真的把
请求行写成 `HTTP/1.0`。这暴露了 vendored wreq 的一个真 bug——`RequestBuilder::set_version`
只改了 config，没有改底层 `http::Request` 的 version，HTTP/1 编码器因此一直写
`HTTP/1.1`，`try_send_request` 的 HTTP/2-vs-HTTP/1 检查也从来没触发过。已在
`From<Request> for http::Request` 与 `set_version` 两处修掉，并加端到端测试
`http_version_1_0_reaches_the_wire`（服务端读请求行断言末尾是 `HTTP/1.0`）。
句柄级 `http_version:"1.0"` 仍拒绝：句柄是围绕自己的 client 重建的，只有逐请求的
版本能被 transport 读到。

### 4.8 P1：重试没有延迟/抖动/退避 — ✅ 已修复（2026-12-03）

> 修复：`vendor/wreq` 的 `retry::Policy` 增加 `delay`/`jitter`/`backoff`
> （`Backoff::Linear | Exponential`），重试层返回可 `sleep` 的 future；
> 语义与 curl_cffi 一致：线性 `delay*attempt`、指数 `delay*2^(attempt-1)`，
> 再叠加 `uniform(0, jitter)`。ABI 新增 `retry_delay_ms` / `retry_jitter_ms` /
> `retry_backoff` 三个客户端选项；Python 绑定新增 `RetryStrategy` dataclass，
> 自动展开成这三个键。ABI 测试用“两次 503 后 200”的本地服务验证线性
> 60+120 ms 与指数 40+80 ms 的等待确实发生；非法 backoff 在构造期报错。


curl_cffi：

```python
@dataclass
class RetryStrategy:
    count: int
    delay: float = 0.0
    jitter: float = 0.0
    backoff: RetryBackoff = "linear"   # linear | exponential
```

本仓库 `Options.retry` / `retry_statuses`（`bindings/ffi/src/lib.rs:887-899`）只把
次数和可重试状态码交给 wreq 的 `RetryPolicy::max_retries_per_request`；wreq 的
重试策略没有 delay/jitter/backoff（`vendor/wreq/src/retry.rs:158` 只有次数）。
**影响**：无法做指数退避/随机抖动，容易被目标站的风控识别为重试风暴；也无法
利用 `Retry-After`。

### 4.9 P1：缓存只有句柄内内存，没有可插拔后端 — ✅ 文件后端已补（2026-12-03）

> 修复：`cache` 对象新增 `"dir"`（curl_cffi 的 `FileCacheBackend(dir)`）。
> 命中内存后仍落盘为 `<dir>/<fnv64>.json`（`{key, expires_at, value}`，写临时文件
> 再 rename），未命中内存时从磁盘读回并检查 key 与过期时间；跨句柄/跨进程共享。
> ABI 测试：handle A 请求后目录出现 1 个文件，换 handle B 同目录请求得到
> `"cached": true`。没有实现“用户自定义后端接口”（C ABI 无法安全回调任意
> 语言的对象），但文件后端覆盖了持久化与共享这两个实际需求。
> 流式响应仍不缓存。

原始记录（修复前）：
curl_cffi 定义 `CacheBackend` 抽象类，自带 `FileCacheBackend`（落盘 JSON），
用户可以自己实现后端，缓存可以跨进程/跨会话持久化。

本仓库 `CacheStore`（`bindings/ffi/src/lib.rs:85-160`）是句柄内的
`HashMap`：TTL、methods、ignored params、max_entries 都有，但**没有后端接口、
不落盘、不能跨句柄共享**；流式响应不缓存。**影响**：重启即失效，多进程爬虫
无法共享缓存。

### 4.10 P1：没有异步 API（绑定层）— ✅ ABI 5 已补后台任务（2026-12-03）

本仓库核心是 async（Tokio），但 C ABI 每条调用内部 `block_on`，Python/Java/Go
等绑定都是同步阻塞；没有 `AsyncSession` 对应物，也没有 `AsyncWebSocket`。
curl_cffi 的异步是真正的 asyncio：`await session.get(...)`、`await ws.recv()`、
`max_clients` 连接池、异步 iterable 上传。

**影响**：高并发场景只能靠线程池 + 多个句柄，无法在单线程事件循环里跑几千个
并发请求；异步流式上传/下载也没有。

> 修复：ABI 5 新增 `rci_request_start` / `rci_request_poll` / `rci_request_job_free`
> 三态后台任务（`NULL` = 仍在跑），事件循环可以继续调度其他任务；job 持有句柄
> 的 `Arc`，`rci_client_free` 发生在请求途中不会把 runtime 抽走（有回归测试）。
> Python/Node/C#/Go/PHP/Ruby/C++/Java/Dart 九个绑定都包了 `start` + `poll`/`wait`。
> 流式上传见 §4.3。
>
> 仍未对齐的部分：curl_cffi 的 `AsyncSession` 是 **async 函数/异步 iterable**，
> 本 ABI 的三态 poll 需要封装层自己驱动；`AsyncWebSocket` 也没有对应物。这是封装层
> 工作量，不是 ABI 缺口。
>
> 2026-12-04：Python 绑定已补 `AsyncClient`（`await client.get/post/request`，
> 用 `asyncio.get_running_loop().run_in_executor` 驱动 `rci_request_poll`，循环
> 不阻塞；`test_async_client_awaits_the_job` 实测；同步侧也补了 `Client.start()`
> 返回 `Job`）与 `AsyncWebSocket`（`await client.ws_connect(...)`，send/recv 都在
> executor 里跑；`test_async_websocket_echoes` 实测）。

### 4.11 P1：低层 libcurl API 不可用

curl_cffi 公开了 libcurl 的多层 API：

- `Curl` / `AsyncCurl`：`setopt` / `getinfo` / `perform` / `duphandle` /
  `reset` / `impersonate` / `pause` / `mime`；
- `CurlM`：multi 接口（事件循环、并发句柄）；
- `CurlMime`：multipart 构建器（文件流、part headers）；
- `CurlShare`：跨句柄共享 cookie/DNS/SSL session；
- `CurlOpt` 354 个枚举、`CurlInfo` 73 个枚举。

本仓库 C ABI 是 39 个固定函数；`curl_options` 只映射约 27 个有效 code
（其余报 “CURLOPT xxx is not supported by this ABI”），`curl_infos` 只支持 23 个
code（`bindings/ffi/src/lib.rs:1859-1887`）。**影响**：任何直接操作 libcurl
句柄、multi 事件循环、share、pause/resume、细粒度 info 的代码无法迁移。

这一条可以认为“不在产品范围”，但如果目标是 drop-in，它就是硬缺口。

### 4.12 P2：响应/绑定便利能力

| curl_cffi | 本仓库 | 说明 |
|---|---|---|
| `Session(raise_for_status=True)` / 请求参数 | ✅ | Python `Client(..., raise_for_status=True)` 对 `request`/`request_options`/`request_upload` 的响应自动抛 |
| `default_encoding` 可传 callable | ✅ | 字符串走 ABI；callable 在绑定侧对非文本 body 应用（Python） |
| `Response.json(path="$.x")` | ✅ | `Response.json(path=...)` 支持 `$.a.b`/`a[0]` 子集 |
| `Response.markdown()` | ✅ | `text/plain`/`text/markdown` 原样返回，HTML 用小的去标签（无 Markdown 依赖） |
| `Response.is_redirect` | ✅ | `3xx` 且带 `Location` |
| `response_class=` | ❌ | 无 |
| `Response.request.body` | ⚠️ | 原生只有 `request` 头/版本与 `request_size`，没有请求体字节 |
| `Response.cookies` 带属性 | ✅ | Python 的 `ResponseCookie` 带 name/value/domain/path/secure/http_only/expires |
| `Cookies` 类（set/delete/clear） | ✅ | ABI 5 的 `rci_client_set_cookie`/`rci_client_delete_cookies`；九绑定都有包装 |
| `Headers` 类（大小写不敏感、可变） | ❌ | 绑定层没有等价类；句柄构建后 headers 不可改 |
| `Session.headers/cookies` 可变 | ⚠️ | cookies 已可变（ABI 5 set/delete）；headers 仍在建句柄时固定 |
| `Response.close()` / `stream()` 上下文 | ⚠️ | Python `Client.stream()` 返回 `StreamResponse`，chunk 是网络读到的；没有 `close()`（内容已读完） |
| `iter_content` 真流式 | ✅ | `StreamResponse.iter_content(0)` 直接产出网络 chunk（`Client.stream`） |
| `head/put/delete/patch/options` 便捷方法 | ✅ | Python `Client` 有 `head`/`put`/`delete`/`patch`/`options_http` |
| `quote=` | ✅ | `quote:false` 让 `params` 原样拼接 |
| `allow_redirects` 枚举 `OBEYCODE`/`FIRSTONLY` | ✅ | `ALL`/`OBEYCODE` 与 true 同义、`SAFE` 原样支持；`FIRSTONLY` 按 curl 的 `http_ignorecustom` 实现：自定义方法只用于首跳，跟随的 301/302 丢掉它改用 GET（测试 `first_only_uses_the_caller_method_on_the_first_request_only` 用本地服务端逐跳回显方法核对） |
| `max_redirects=-1`（无限） | ✅ | `-1` 解析为 `usize::MAX` |
| `stream_buffer_chunks` | ⚠️ | 接受但无效果（回调固定 64 KiB） |

### 4.13 P2：profile 别名与环境集成

- ~~`tor` 别名缺失~~：2026-12-04 补了 `tor`→`tor145`（`profile_info("tor")` 的
  `wire` 是 `tor145`、`name` 是 `tor`），与 curl_cffi 同名。
- 别名目标与 curl_cffi 不完全一致：`chrome`→`chromium156`（curl_cffi
  `chrome152`）、`firefox`→`firefox158`（curl_cffi `firefox155`）。更新通常更好，
  但“同一个名字在两边不是同一份字节”会破坏可复现性。
- 别名的 `has_http3` 为 false（例如 `chrome` 解析到 `chromium156`，不在 10 个
  HTTP/3 profile 里）；curl_cffi 的 `chrome`→`chrome152` 是 H3 target。
- ~~**不读 `REQUESTS_CA_BUNDLE` / `CURL_CA_BUNDLE`**~~：2026-12-04 起 Python
  `Client` 在两个变量之一指向可读文件、且调用方没显式给 `ca_pem` 时，读入其内容
  作为 `ca_pem`（curl_cffi `Session(verify=True)` 的行为）。
- 代理：文档只承诺 HTTP 与 SOCKS5/5h；SOCKS4/4a、proxy-over-TLS
  （`https://`、`HTTPS2`、`HTTPS3`）没有对应说明/验证。
- `FingerprintManager` 的远端拉取/缓存没有对应实现（有运行时
  `rci_load_fingerprints`，但需要调用方自己拿数据）。
- 没有 `CurlShare` 的公共等价物：`ClientShares` 是内部结构，用于派生客户端
  共享 cookie/redirect 日志；用户不能把多个独立句柄的 cookie/DNS/SSL session
  显式 share 起来。
- 没有 CLI；不支持 FTP/SMTP/TELNET 等非 HTTP 协议（这条仓库文档已明确声明，
  错误信息也是 `unsupported scheme`，属于范围外而非缺陷）。

## 5. 与既有 `cffi-api-gap-analysis.md` 的差异

既有文档把下面几项标成 “closed”，本次审查认为表述过强：

| 既有文档的说法 | 实际情况 |
|---|---|
| “Cookie jar fidelity **closed** — store parses Secure/HttpOnly/Domain/Path/Max-Age/Expires” | 只做到“解析并回读”；**发送时不做作用域过滤**（§4.1），属性存在不等于语义生效 |
| “`response.history` — `rci_client_activity().redirects`” | 这是句柄累计日志，不是逐响应 history；绑定直接用会跨请求泄漏（§4.2） |
| “`http_version=` — `http1_only` + `rci_http3_get`” | 审查时只有 h1-only 和 GET-only H3；h2-only/h2c/逐请求 `http_version` 已补（§4.7，含 1.0），H3 已支持完整请求面（§4.4） |
| “`stream=True` — `rci_request_stream`” | 下载与上传现在都有流：上传走 ABI 5 的 `rci_request_upload`（§4.3 已修复），Python 绑定已包装 `content=` |
| “`extra_fp=` per-request — `options_json` knobs” | 16 个字段全部有逐请求对应（§4.6 已修复） |

已在原文档顶部加了一条指向本审查的更正说明。

## 6. 如果要做到 drop-in：建议顺序

| 优先级 | 工作 | 规模 | 理由 |
|---|---|---|---|
| P0 | Cookie jar 作用域过滤 + jar 可变 API（set/delete/clear） | M | ✅ 已修复（§4.1）：作用域 2026-12-03、写入口 2026-12-04 |
| P1 | 逐响应 history（ABI 输出数组） | S | ✅ 已修复（§4.2） |
| P1 | 流式请求体（`content=` 文件/生成器/异步迭代） | M | ✅ 已修复（§4.3）；同步 API 之外由封装自己的事件循环驱动 async iterable |
| P1 | HTTP/3 任意 method + headers/cookies/auth/body + 响应头 | L | ✅ 已修复（§4.4）；H3 重定向与 `rci_http3_stream` 流式下载 2026-12-04 也补了 |
| P1 | WebSocket 完整 API（close code/reason、ping/pong、超时、回调、重试） | L | ✅ close code/reason、ping/pong、连接级参数、`on_*` 回调（`rci_websocket_open_with_callbacks`+`rci_websocket_run`）与 Python `AsyncWebSocket` 已补（§4.5） |
| P1 | 逐请求补齐 10 个 `extra_fp` 字段 + 缺失的 TLS/QUIC 键 | M | ✅ 已补齐（§4.6） |
| P1 | `http_version` 枚举（h2-only/h2c/1.0/V3ONLY） | M | ✅ 已修复（§4.7）：1.0 与 h2-only/h2c 都有；`3only` 走 `http3` 对象 / `rci_http3_get` |
| P1 | RetryStrategy（delay/jitter/backoff/Retry-After） | S | ✅ 已修复（§4.8） |
| P1 | `CacheBackend` 抽象 + 文件后端 | M | ✅ 文件后端已补（§4.9）；用户自定义后端接口未做 |
| P1 | Python 异步绑定（`AsyncClient`/`AsyncWebSocket`） | L | ✅ 已落地（§4.10）：`await client.get(...)`、`await ws.recv()`，由 executor 驱动三态 job |
| P2 | 绑定便利（json(path)、markdown、is_redirect、response_class、Cookies/Headers 类） | M | 逐项小，但数量多 |
| P2 | 低层 `Curl`/`CurlM`/`CurlShare` | XL | 与当前 36 函数 ABI 设计冲突，建议明确“不承诺” |

## 7. 验证证据

### 7.1 测试基线

```
cargo test --workspace --no-fail-fast   # exit 0
tests/abi.rs:    104 passed（2026-12-04）
tests/shapes.rs:  13 passed
tests/http3_fallback.rs: 2 passed
doc-tests:       3 passed
（其余 workspace 测试同样全绿）
```

2026-12-04 的绑定验收（同一台机器，`target/release` 库 + 本地测试服务端）：

```
Python 38 passed / 1 skipped     Ruby 52/52      Node 23/23
PHP 42/42      C# 50/50      Go all green      C++ 46/46
Java 22/1 skipped                Dart 40/40
```

### 7.2 Cookie 行为探针

服务端（临时，`/tmp/cookieprobe/server.py`）在 `/set` 种下 5 条 cookie，
`/notsub` 回显请求头；客户端用本仓库 Python 绑定 + `target/debug` 的 cdylib：

```
samehost  http://127.0.0.1:18131/notsub
          -> {"cookie": "plain=1; subonly=2; secureonly=4; hostcookie=5"}
otherhost http://localhost:18131/notsub
          -> {"cookie": "plain=1; subonly=2; secureonly=4; hostcookie=5"}
```

结论：Path=/sub、Secure、Domain=127.0.0.1 全部没有生效。

### 7.3 History 行为探针

```
GET /redir (302 -> /notsub)  -> history = [{'status':'302','url':'.../redir'}]
GET /notsub                  -> history = [{'status':'302','url':'.../redir'}]  # 应为 []
```

### 7.4 逐请求选项探针

对 `rci_request_with_options` 逐个传 curl_cffi 的参数名，错误里的
`expected one of ...` 给出了当前完整白名单（见 §4.6 的节选）；`split_cookies`、
`form_boundary`、`trust_anchors`、`delegated_credentials`、`pre_shared_key`、
`key_shares_limit`、`quic_cid`、`http3_settings`、`ws_header_order`、`stream`、
`raise_for_status`、`http_version`、`content` 全部被拒（`quote` 后来补了，见 §4.12）；
`max_redirects: -1` 被 `usize` 类型拒绝。

### 7.5 Profile 探针

`chrome` / `firefox` / `safari` / `safari_ios` / `safari_beta` /
`safari_ios_beta` / `chrome_android` / `edge` 以及 8 个 deprecated alias 均可解析；
`tor` 不可解析（2026-12-04 已补 `tor`→`tor145`）；`okhttp4_android` 额外存在。

## 8. 残余风险与边界

1. 对照的是 curl_cffi **0.17.1b1**（commit `46da6d0`），不是 PyPI 稳定版 0.17.0；
   0.17.0 可能少一些字段（例如新的 WebSocket 队列参数），但不影响上述缺口的性质。
2. 行为探针集中在 Linux x86_64 的 Python 绑定；Java/Go/Node 等绑定未逐一做
   同样的运行时探针，但它们都走同一套 C ABI，native 缺口一致；绑定层便利方法
   的差异可能个别不同。
3. 本次没有重新做线上 JA3/JA4 对比（仓库已有 wire 测试与历史证据）；指纹能力
   的“领先”结论基于记录数量、字段覆盖、扩展实现和既有测试，不是本轮新抓包。
4. 部分缺口可以只在绑定层补（history、重试延迟、便利方法、异步线程池），
   不必改 ABI；但 cookie 作用域、流式上传、H3 任意方法、WebSocket 深度是
   native 层工作。
5. 如果把“低层 libcurl API / CLI / 非 HTTP 协议”视为产品范围外，那么本仓库
   与 curl_cffi 的真实差距可以收敛到 §4.1–§4.10 十项左右；反之则永远不是
   drop-in。
6. **2026-12-04 状态更新**：§4.1（cookie 作用域与写入口）、§4.2（逐响应 history）、
   §4.3（流式上传 + `@path`）、§4.4（H3 完整请求面 + H3 重定向 + H3 流式下载）、
   §4.7（含 1.0）、§4.8、§4.9、§4.10（含 Python `AsyncClient`/`AsyncWebSocket`）
   已关闭；§4.5 WebSocket 的 close code/reason、ping/pong、连接级参数与 `on_*`
   回调已补齐；§4.6/§4.11/§4.12/§4.13 未动。
7. **ClientHello 体积与自动 padding（2026-12-04 实测，非缺陷）**：老版本 Chrome
   预置（chrome100/110/edge99 等）在 curl_cffi 下线上 ClientHello record 只有
   517 字节，正好落在 BoringSSL「256–511 字节补到 508」的窗口里，因此带
   padding 扩展（21），JA4 的 c 段是 `t13d1516h2`。本仓库同一预置的 ClientHello
   是 1524+ 字节，超出窗口，BoringSSL 不补 padding，JA4 因此是 15 扩展
   `t13d1515h2`。差异来自两个传输层（libcurl vs wreq+BoringSSL）对 cipher/
   扩展/session ticket/记录分片的布局不同，不是 profile 定义缺失：记录里的
   cipher 与扩展集合与上游一致。强行用 `force_padding_len` 补扩展 21 只能让 JA4
   的扩展计数对上，而 hello 体积仍差约 1000 字节，不改变体积不等式，因此不做；
   记入本节作为已知边界。chrome124 起（及 Chrome 113+ 的 Chrome for Testing
   真实构建）ClientHello 本就超出窗口，两侧都不带 padding。
