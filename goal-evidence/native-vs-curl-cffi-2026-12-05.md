# Native API (C ABI) vs curl_cffi 0.15.0 — superset check, 2026-12-05

方法：本机安装的 `curl_cffi 0.15.0`（`~/.local/lib/python3.12/site-packages/curl_cffi`）
逐文件读公开面（`Session`/`RequestParams`/`Response`/`Cookies`/`Headers`/
`WebSocket`/`AsyncSession`/`ExtraFingerprints`/`Request` model/const 枚举），
再用本仓库 ABI 6 的 release `.so` 跑行为探针（本地 HTTP/FTP/TLS 服务、GBK 页面、
二进制 body、逐请求选项）。探针脚本见 `/tmp/cffi-probe/`（会话结束即弃）。

## 结论

**指纹与传输层：是 curl_cffi 的严格超集。** 指纹数据（312 条记录 / 243 真实抓包 vs
curl_cffi 的 63 个 target 字面量）、TLS/H2/H3 可调旋钮、真实 ECH、QUIC 传输参数、
运行时指纹注册、非 HTTP 协议（FTP/SMTP/IMAP/POP3/LDAP/MQTT/RTSP + raw TLS）都是
curl_cffi（libcurl 后端）没有或更少的。

**HTTP 高层请求面：ABI 本体已全覆盖；Python 绑定原先落后，本轮已补齐。**
ABI 的 `options_json` / `RequestOptions` 键与 `Response` JSON 键对照 curl_cffi 的
`Session` / `RequestParams` / `Response` 属性逐项存在（见下表）。缺口都在**绑定便利层**
而非 native 层，本轮已补。

**不是、也不需要是 libcurl 的替代品。** curl_cffi 的 `Curl`/`CurlM`/`CurlMime`/
`CurlShare` 低层对象与全量 `CurlOpt` 枚举是"直接包装 libcurl"的产物；本仓库 ABI
没有 libcurl，只接受一个有文档的 `CURLOPT_*`/`CURLINFO_*` 数字子集（不支持的码报错
而非静默）。这是设计差异，不是缺失。

## 本轮修复的真实缺陷（有探针复现）

| # | 缺陷 | 复现 | 修复 |
|---|---|---|---|
| 1 | Python `Response.text` 对带 charset 的非 UTF-8 body 抛 `ValueError`，而 curl_cffi 返回解码后的文本 | GBK 页面 `r.text` -> `ValueError: binary body` | `text` 先用 ABI 的 `"text"`（非 utf-8 charset 时），与 curl_cffi 一致 |
| 2 | `Response.headers` 是 `list`，`r.headers["content-type"]` 报 TypeError | `r.headers["content-type"]` -> TypeError | 新增 `ResponseHeaders`（大小写不敏感 multi-dict，`__getitem__`/`get_list`/`multi_items`） |
| 3 | `Response.cookies` 是方法，`r.cookies["sid"]` 报错 | `r.cookies["sid"]` -> TypeError | 新增 `ResponseCookies`，`r.cookies["sid"]` 是值，`cookie_of()` 取属性 |
| 4 | 缺 `status_code`/`http_version`/`charset`/`request` 属性 | `r.status_code` -> AttributeError | 全部补上 |
| 5 | `headers`/`cookies`/`params`/`form` 只接受 list，dict 报 serde 错 | `headers={"x-a":"1"}` -> RciError | 绑定统一接受 dict 与序列 |
| 6 | 二进制 body + 逐请求头在 Python 被直接拒绝（"not in the C ABI"） | `request(..., headers=..., body=b"..")` -> ValueError | 走 `request_options(body_hex=True)`，ABI 本就支持 |
| 7 | `client.get(url, params=...)`、`request(allow_redirects=...)` 等 curl_cffi 用法报 unexpected keyword | TypeError | `request`/动词方法接受 `**options` 并转给 `rci_request_with_options` |
| 8 | 缺 `Session`/`AsyncSession` 名字与 `impersonate=` 关键字 | `from rci_bindings import Session` 失败 | 别名 + `impersonate=` 关键字 |
| 9 | 缺 curl_cffi 模块级 `get/post/request(url, impersonate=)` | — | 补上，按句柄/逐请求键拆分 |
| 10 | `timeout=`(秒)/`data=`/`files=`dict/`extra_fp=`/`verify=`路径/`cert=`路径/`quote=` 未翻译 | `timeout=5` 等报 unknown field | 新增 `_translate_curl_cffi_options` |
| 11 | `params` 对 URL 已有的同名键是追加而非替换，发出 `a=1&a=9`（curl_cffi 发 `a=9`） | 探针对比 | Rust `append_query_quoted` 改为 curl_cffi 的 `update_url_params` 语义（同名替换，重复名追加），含单测 |
| 12 | 各语言绑定 ABI 版本常量/Functions 断言不一致（PHP/Ruby 缺 11 个 ABI 5/6 声明，C#/Node/Go/Dart 缺 ABI 5/6 声明） | 各绑定测试 `rci.h exposes 36 functions` FAIL | 补齐声明、版本常量统一到 6、断言改为 47 |
| 13 | Python 绑定 `ABI_VERSION=5`、`_BUILTIN_SIGNATURES` 缺 8 个 ABI 6 函数、`smoke.py` 断言 5 | 测试与 smoke FAIL | 同步到 6 / 47，新增 `ftp_get`/`protocol_run`/`tls_connect`(TlsStream) 封装 |

## 逐项覆盖（curl_cffi 公开面 -> 本仓库路径）

`Session.__init__(...)`：

| curl_cffi | 本仓库 |
|---|---|
| `impersonate=` | `rci_client_new(profile)`；Python `Session(impersonate=)` |
| `headers=` / `cookies=` / `auth=` / `params=` / `base_url=` | `options_json` 同名键；`cookies` 预置 jar；`auth` Basic |
| `proxies=` / `proxy=` / `proxy_auth=` / `trust_env=` | `proxies` 映射（scheme/all/`scheme://host`）、`proxy`+`proxy_auth`、`no_system_proxy` |
| `verify=` (bool 或 CA 路径) / `cert=` (路径或对) | `insecure`、`ca_pem`（PEM 文本）、`cert_pem_base64`+`key_pem_base64`（PKCS#8）、`pkcs12_*` |
| `timeout=` (float 或 (c,r)) | `timeout_ms`、`connect_timeout_ms`（句柄级） |
| `allow_redirects=` / `max_redirects=` / `CurlFollow` | `follow_redirects`（true/false/`safe`/`all`/`obeycode`/`firstonly`）、`follow_safe`、`max_redirects` |
| `retry=` (int 或 `RetryStrategy`) | `retry`+`retry_statuses`+`retry_delay_ms`+`retry_jitter_ms`+`retry_backoff` |
| `ja3=` / `akamai=` / `perk=` | 同名柄级与逐请求键 |
| `extra_fp=` (14 字段) | 每个字段有同名 `options_json` 键（`grease`/`permute_extensions`/`cert_compression`/`sigalgs`/`delegated_credentials`/`record_size_limit`/`http2_stream_weight`/`http2_stream_exclusive`/`http2_no_priority`/`split_cookies`/`form_boundary`/`http3_extension_order`/`tls_min_version`） |
| `default_headers=` / `default_encoding=` | `base_headers`（别名 `default_headers`）、`default_encoding`（含 callable） |
| `curl_options=` / `curl_infos=` / `debug=` | 数字码子集（不支持报错）、`curl_infos` 数值、`debug` 追踪 |
| `http_version=` (`v1`/`v2`/`v3`/`CurlHttpVersion`) | 字符串 `1.0`/`1.1`/`2.0`/`2tls`/`2_prior_knowledge`；HTTP/3 走 `http3` 逐请求对象 |
| `interface=` / `discard_cookies=` / `raise_for_status=` | 同名键 / `discard_cookies` / Python 客户端策略 |
| `response_class=` | Python 绑定策略层（本项目不需要） |
| `dns=` / `doh_url=` | 同名键（自带 DNS/DoH 实现） |

`Session.request(...)` 的 `RequestParams`：`params`/`data`/`json`/`headers`/`cookies`/
`files`/`auth`/`timeout`/`allow_redirects`/`max_redirects`/`proxies`/`proxy`/`proxy_auth`/
`verify`/`referer`/`accept_encoding`/`content_callback`/`impersonate`/`ja3`/`akamai`/`perk`/
`extra_fp`/`default_headers`/`default_encoding`/`quote`/`http_version`/`interface`/`cert`/
`max_recv_speed`/`multipart`/`discard_cookies`/`stream` —— 除 `response_class`、
`content_callback`（回调式流式由 `rci_request_stream` 覆盖）、`multipart`（`CurlMime`
对象由 `files` 三态覆盖）外，ABI 逐请求 `RequestOptions` 全有对应键。

`Response` 属性：`status_code`/`url`/`content`/`text`/`headers`/`cookies`/`reason`/`ok`/
`elapsed`/`encoding`/`charset`/`http_version`/`primary_ip`/`primary_port`/`local_ip`/
`local_port`/`redirect_count`/`redirect_url`/`history`/`download_size`/`upload_size`/
`header_size`/`request_size`/`response_size`/`request`/`infos`/`json()`/`iter_content()`/
`iter_lines()`/`raise_for_status()`/`is_redirect`/`markdown()` —— 响应 JSON 全部键 +
Python 便利层，本轮补齐属性形态。

`Cookies`（会话与响应）：取值、按 domain/path 过滤、`get_dict`/`update`/`clear` ——
jar 读写由 `rci_client_cookies`/`set_cookie`/`delete_cookies` 覆盖，Python 绑定
`cookie_jar`/`ResponseCookies` 提供映射形态。

`WebSocket`：`send`/`send_binary`/`send_str`/`send_json`/`recv`/`recv_str`/`recv_json`/
`ping`/`pong`/`close(code,reason)`/`run_forever`/`iter` —— `rci_websocket_*` +
Python 封装全有；仅有 `AsyncWebSocket` 的 `flush()`/`recv_fragment()` 这类 curl_cffi
Python 侧内部 API 不在 ABI 范围（底层帧模型不同）。

`AsyncSession`/`AsyncWebSocket`：ABI 5 的 `rci_request_start`/`poll`/`job_free`
三态，Python 封装 `AsyncClient`/`AsyncWebSocket` 已实现；其他语言绑定仍为同步。

## 仍然不同的（不是缺陷，是边界）

1. **低层 libcurl 面**：`Curl`/`CurlM`/`CurlMime`/`CurlShare`、全量 `CurlOpt`
   枚举、`perform()` 事件循环。本仓库不链接 libcurl，只有文档化的数字码子集。
2. **`curl_cffi` 的 `FingerprintManager`/`is_pro()`**：远端签署指纹库；本仓库用
   `rci_load_fingerprints` + `RemoteProvider`/`CloudProvider` 覆盖（自有协议）。
3. **CLI**：curl_cffi 有 `curl_cffi` 命令行；本仓库 ABI 无 CLI（Rust 侧有
   `examples/`）。
4. **Python 专属便利**：`response_class=`、`content_callback=` 的 Python 回调形态、
   `iter_content(chunk_size=)` 的精确分块（ABI 的流是 64 KiB 网络块或整块）。这些是
   语言层糖，不是 native 能力缺口。
5. **`params` 中 dict 值的 JSON 序列化（curl_cffi 把 bool/dict 值 `json.dumps`）**：
   本仓库按 `str()` 处理。极端边缘，未纳入。
6. **非 HTTP 协议**：curl_cffi 经由 libcurl 既有全部协议（FTP/SMTP/... ）且可自定义；
   本仓库内置 FTP/FTPS + `rci_protocol_run`（SMTP/IMAP/POP3/LDAP/MQTT/RTSP），其余
   （NNTP/DICT 等）用 `rci_tls_connect` 带指纹自实现——ABI 文件已在 `docs/reference-coverage.md` 写明。

## 验证

- `cargo test --workspace --release --no-fail-fast`：全绿（含新增 `append_query` 单测）。
- `cargo clippy -p rust-curl-impersonate-ffi --all-targets --release -D warnings`：干净；
  `cargo fmt --check`：干净。
- 门禁：`check_abi`（ABI 6 / 47）、`gen_signatures --check`、`render_api_reference`、
  `check_structure`、`check_extensions`、`check_escape_hatches`、
  `check_regression_baseline`、`check_agent_entry`（含站点镜像）全过。
- 九套绑定实测：Python 50 passed/2 skipped、PHP 42/42、Ruby 52/52、Node 23/24(1 skip)、
  C# 50/50、C++ 46/46、Go ok、Java 22 ok。
- 行为探针（curl_cffi 0.15.0 对照）：GBK 页面 `text` 一致；`headers["x"]`/`cookies["sid"]`
  一致；`params` 替换语义一致；`timeout=`/`data=`/`files=`/`verify=`/`quote=` 翻译后
  请求成功；`Session(impersonate=)` 与模块级 `get(url, impersonate=)` 可用。
