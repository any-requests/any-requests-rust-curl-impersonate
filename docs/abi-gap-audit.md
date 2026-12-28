# C ABI 能力缺口审查（ABI 11 → 14，已收口）

本文回答一个问题：**Rust 侧已经能做的事情里，还有哪些没有对应的 `rci_*` 入口？**
这份审查最初写于 ABI 11（52 个函数），登记了 A–J 十项缺口。截至 ABI 14，A–D、G、H、I
已全部落地，E、F 在 ABI 13 落地；现在审查对象是冻结的 73 个函数，剩余项只剩下面「仍然
开着的记录项」三条（都不是"底层库缺能力"，而是明确写下的下一轮范围）。

文中每个数字都可以复现：

```bash
python3 -I tools/check_abi.py                       # 73 个函数、ABI 14
python3 -I tools/render_api_reference.py --check    # 101 handle / 96 request 键
python3 -I -c "import json;d=json.load(open('bindings/ffi/abi-lock.json'));print(len(d['functions']), d['abi'])"
```

## 判定口径

一条能力算「已封装」需要同时满足三件事，缺一条就记为缺口：

1. `rci.h` 有原型且有 `@since ABI n (日期)` 标记，`abi-lock.json` 里冻结了签名；
2. Rust 侧真的调用到了对应符号（不是"头文件写了但实现是空壳"）；
3. 返回的 JSON 在 `bindings/ffi/abi-shapes.json` 里有冻结形状（结构化返回时）。

第 3 条是最容易漏的：`abi-shapes.json` 现在覆盖 37 个非数组型函数的 249 个返回键
（`python3 -I -c "import json;s=json.load(open('bindings/ffi/abi-shapes.json'))['responses'];print(len(s), sum(len(v) for v in s.values()))"`），
其余函数返回的是 `{}`、字符串或数组，绑定侧没有可依赖的键型契约。

## 总览

| # | 缺口 | Rust 侧位置 | C ABI 现状 | 状态 |
|---|---|---|---|---|
| A | library/record 目录与版本池 | `src/fingerprint/catalog.rs` | `rci_libraries`/`rci_library_records`/`rci_library_version`/`rci_client_new_from_pool` | ✅ ABI 12 |
| B | provider 生命周期只进不出 | `src/fingerprint/registry.rs:268` | `rci_provider_list`/`rci_provider_remove`/`rci_provider_refresh`/`rci_provider_of` | ✅ ABI 12 |
| C | 会话证据（`direct_queries`） | `src/client.rs:208` | `rci_client_direct_queries` | ✅ ABI 12 |
| D | 自定义 target 注册（`ProfileSpec`/`Profile::register`） | `src/profile/spec.rs:354`、`src/profile/mod.rs:145` | `rci_profile_install`（全字段 `ProfileSpec`）/`rci_profile_register`（别名） | ✅ ABI 14 |
| E | 非流式请求三个入口响应形状不一致 | `bindings/ffi/src/lib.rs:3262`、`:7289`、`:6654` | 全部统一到 31 键（上传 31 = 含 `trailers`） | ✅ ABI 13 |
| F | 流式路径没有统计 | `bindings/ffi/src/lib.rs:2182`、`:7144` | 返回体带 7 键统计（`elapsed_ms`/`download_size`/…） | ✅ ABI 13 |
| G | TLS/QUIC 协商结果不可观测 | `src/prepare.rs` 的 `Prepared` getter | `rci_tls_info`（7 键）与 `rci_profile_headers_after_negotiation` | ✅ ABI 14（HTTP/3 协商证据仍是记录项） |
| H | 协议客户端连着就丢 | `src/protocol/{smtp,mail,ldap,mqtt,rtsp}.rs`、`src/ftp.rs` | `rci_session_open`/`send`/`send_nl`/`recv`/`take`/`take_line`/`starttls`/`close` | ✅ ABI 14 |
| I | 各语言绑定具名 API 面不一致 | `bindings/ffi/{csharp,node,php,ruby,dart,go}` | 全部补齐具名面 + 启动读 `rci_option_keys` 校验；README 绑定矩阵 | ✅ ABI 14（仅 C++ 便捷层停在 ABI 11） |
| J | 发布面（版本号、文档数字） | `Cargo.toml:13`、`README.md` | 0.6.0 已发布；0.7.0 是本轮 | 发布 |

下面逐条给出证据、现状和已落地的签名；每条末尾注明落地版本。ABI 12 是 A–D（纯增量），
ABI 13 是 E–F（追加返回键，`abi-shapes.json` 同步），ABI 14 是 D 的 `ProfileSpec`
全字段、G 的 `rci_tls_info`、H 的会话句柄与 I 的绑定面。

---

## A. library / record 目录与版本池没有入口

Rust 侧已经有一整套按"请求库 → 版本 → 记录"枚举的能力，C ABI 一个都没导出。

| Rust 符号 | 位置 | 作用 |
|---|---|---|
| `catalog::libraries()` | `src/fingerprint/catalog.rs:93` | 每个请求库名（go、python、node、chrome…） |
| `catalog::entries(library)` | `:148` | 一个库的全部条目：抓取记录 + Safari 内置预设，按版本新→旧 |
| `catalog::by_library(library)` | `:161` | 一个库的抓取记录迭代器 |
| `catalog::versions(library)` | `:175` | 一个库抓到的版本号，新→旧 |
| `catalog::for_version(library, v)` | `:190` | 覆盖该版本的记录（两侧同形才算覆盖） |
| `catalog::entry_for_version(library, v)` | `:234` | 同上，但含 Safari 26.0/27.0 预设 |
| `catalog::covering_versions(library, v)` | `:263` | 与该版本共享同一 ClientHello 的全部抓取版本 |
| `catalog::newest(library)` | `:279` | 一个库最新记录 |
| `catalog::distinct_shapes(library)` | `:291` | 每个不同 wire 指纹一条代表记录 |
| `VersionPool` / `PoolRule` | `:377` / `:351` | 按规则（最新 / 随机形 / 随机版本 / 固定）挑版本，支持版本区间 |
| `Client::from_pool(&pool)` | `src/client.rs:76` | 按池的规则直接建客户端 |

C ABI 现状：`rci_profiles()` 只返回一个扁平名字数组（`bindings/ffi/src/lib.rs:1905`），
调用方无法知道某个名字属于哪个库、是哪个版本、是否只是 Safari 预设；也无法表达
"给我 webkit 15.0 以上最新那个"这种诉求。

`grep` 证据：`catalog::libraries`、`catalog::entries`、`VersionPool`、`from_pool` 在
`bindings/ffi/src/lib.rs` 里出现次数均为 **0**。

建议（ABI 12）：

```c
/* 请求库名，JSON 数组：["chrome","firefox","webkit",...] */
char *rci_libraries(void);

/* 一个库的全部条目，JSON 对象：
   {"library":"webkit",
    "versions":["27.0","26.0.1",...],
    "entries":[{"name":"safari270","version":"27.0","library":"webkit","preset":true},
               {"name":"webkit-macos-18.4","version":"18.4","library":"webkit","preset":false}]}
   未知库返回 {"error":...,"kind":"unknown_library"} */
char *rci_library_records(const char *library);

/* 一个库的一个版本：覆盖它的记录 + 共享同一 ClientHello 的全部版本
   {"library":"webkit","version":"16.2",
    "name":"webkit-macos-15.5","covering_versions":["15.5","18.0"]}
   不覆盖时 {"covering_versions":[]} 且 name 为 null */
char *rci_library_version(const char *library, const char *version);

/* 按池的规则建客户端：rule = "newest"|"random_shape"|"random_version"|"fixed"，
   min_version/max_version 可空。挑不到候选返回 NULL + rci_last_error() */
RciClient *rci_client_new_from_pool(const char *library, const char *rule,
                                    const char *min_version, const char *max_version);
```

涉及门禁：`rci.h` 原型 + `@since ABI 12`、`abi-shapes.json`（4 个返回形状）、
`tools/render_api_reference.py --render`、`tools/gen_signatures.py --check`（Java 声明）、
`bindings/ffi/README.md` 函数表。

**状态（2026-12-29）：已落地，ABI 12。** `bindings/ffi/rci.h` 有四个原型，
`abi-lock.json` 的 `since` 为 12（2026-12-28），`rci_libraries`/`rci_provider_list` 的返回
是对象包裹（`{"libraries":[...]}` / `{"providers":[...]}`），`rci_library_records` 对未知库
报 `unknown_library`。

注意 `rci_client_new_from_pool` 返回 NULL 时才用 `rci_last_error()`；这与现有
`rci_client_new*` 的失败约定一致（见 `docs/native-api.md` 的「Contract」一节）。

---

## B. provider 生命周期"只进不出"

`rci_load_fingerprints` 每次调用内部造一个 `JsonProvider`（id 形如 `user-1`），
登记后**既不能列出、也不能撤销、更不能刷新**：

| Rust 符号 | 位置 | C ABI |
|---|---|---|
| `registry::register_provider` | `src/fingerprint/registry.rs:164` | `rci_load_fingerprints` 用到 |
| `registry::unregister_provider(id)` | `:268` | 无 |
| `registry::refresh_providers()` | `:289` | 无 |
| `registry::providers()` | `:348` | 无 |
| `registry::provider_of(name)` | `:380` | 无 |
| `ProviderInfo`{id,description,priority,records,overrides} | `:28` | 无 |

现状的三个后果：

1. 一个进程反复调用 `rci_load_fingerprints`（例如按租户加载不同的记录集），登记只会累积，
   `user-N` 的 provider 永不释放，`providers()` 里也看不到自己加了什么。
2. 成功时返回 `"{}"`（`bindings/ffi/src/lib.rs:8239-8247`），调用方拿不到本次登记的
   provider id，也拿不到这次文档里的名字——`rci.h` 的注释也没有承诺任何键。
3. `refresh_providers` 是 `RemoteProvider` 场景的核心（重新拉远端记录），C 侧完全不可用。

建议（ABI 12）：

```c
/* 已登记 provider 列表，JSON 对象：
   {"providers":[{"id":"builtin","priority":0,"records":N,"overrides":[...]},
                 {"id":"user-1","priority":100,"records":3,"overrides":["chrome150"]}]}
   overrides 是该 provider 从低优先级 provider 手里拿走的名字 */
char *rci_provider_list(void);

/* 撤销一个 provider；成功回 "{}"，未知名回 {"error":...,"kind":"unknown_provider"}。
   "builtin" 不可撤销（与 Rust 侧一致，报 kind=builtin_locked） */
char *rci_provider_remove(const char *id);

/* 重新加载除内嵌库以外的全部 provider（远端/目录型 provider 的刷新入口）；
   {"refreshed":[id...],"errors":[{"id":...,"error":...}]} */
char *rci_provider_refresh(void);

/* 某个名字当前由哪个 provider 供给；未知名返回 {"error":...} */
char *rci_provider_of(const char *name);
```

并把 `rci_load_fingerprints` 的成功返回从 `"{}"` 扩成
`{"provider":"user-1","records":3,"names":["chrome150","..."]}`——
**这是纯增量**（老绑定读 `{}` 也不受影响），但必须同步改 `abi-shapes.json` 的
`rci_load_fingerprints` 条目（加 `provider`/`records`/`names` 三键）以及 `rci.h` 的
注释承诺。

**状态（2026-12-29）：已落地，ABI 12。** `rci_provider_list` 回 `{"providers":[...]}`，
`rci_provider_remove('builtin')` 报 `builtin_locked`，`rci_provider_refresh` 回
`{"refreshed":[...],"errors":[...]}`；Ruby/Go/Python 的测试都断言了这三条
（`bindings/ffi/ruby/tests/test_rci.rb` 的 ABI 12 段）。

---

## C. 会话证据 `direct_queries` 没有导出

`Client::direct_queries()`（`src/client.rs:208`）记录**本客户端交给系统解析器的名字**。
它存在的意义是证明"代理委托 / 自定义 resolver 生效了"：当 origin DNS 交给 HTTP 代理或
SOCKS5h 时，这个列表里不该出现目标域名。`src/lib.rs` 的「Proxy and DNS」一节把它当作
可观察证据来讲。

C ABI 现状：`grep -c direct_queries bindings/ffi/src/lib.rs` = **0**。调用方无法自证
"我没有泄露直连 DNS"——这正是指纹伪装场景里最常被质疑的一点。

建议（ABI 12）：

```c
/* 本句柄交给系统解析器的名字，JSON 数组；代理委托/自定义 resolver 生效时为空 */
char *rci_client_direct_queries(RciClient *handle);
```

形状进 `abi-shapes.json` 时记成 `{"names":["..."]}`而不是裸数组？——**不**。裸数组和
`rci_targets`/`rci_profiles` 一致；`assert_shape` 只对对象生效，数组型返回不参与冻结比对
（见 `bindings/ffi/tests/shapes.rs` 的 `assert_shape`：`sample.as_object()` 失败会 panic，
所以数组型返回**不要**写进 `abi-shapes.json`）。这一点在实现时要注意，别把数组塞进
`responses` 里导致测试红。

**状态（2026-12-29）：已落地，ABI 12。** `rci_client_direct_queries` 返回
`{"names":[...]}`（`abi-shapes.json` 有该条目，7 键以下的数组型条目只冻结键集），
Python/Go/C#/Dart/Ruby/Node/PHP 都有具名包装；Go 测试在 `bindings/ffi/go/rci_test.go`
的 ABI 12 段断言 `names` 是数组。

---

## D. 自定义 target 注册没有入口

Rust 侧有两条"不靠 JSON 文档也能造一个新 profile"的路：

| Rust 符号 | 位置 | 作用 |
|---|---|---|
| `Profile::register(name, base)` | `src/profile/mod.rs:145` | 用另一个 preset 的 wire 设置注册新名字 |
| `ProfileSpec::install()` | `src/profile/spec.rs:354` | 从 ClientHello/HTTP2/headers 逐字段造 target |

C ABI 现状：`grep -c ProfileSpec bindings/ffi/src/lib.rs` = **0**，
`Profile::register` 也为 0。C 侧唯一能装自定义指纹的路是 `rci_load_fingerprints` 喂一份
`Fingerprint` JSON——这对"我只想给 chrome150 起个别名，或者把 capture 里没抓到的
字段补齐"的场景过重（要求调用方拼整份 TLS/HTTP2 记录）。

建议（ABI 12 之后记入表，**本次不做**，因为 `Fingerprint` 的字段面比 `Options` 还宽，
需要单独的 schema 文档）：

```c
/* 用 base 的 wire 设置注册别名；成功 {"name":...}，失败 {"error":...} */
char *rci_profile_register(const char *name, const char *base);
```

`ProfileSpec` 的完整字段面见 `src/profile/spec.rs:30-70`（约 40 个 setter），
做成 C 入口需要一份和 `abi-shapes.json` 同级的 schema 冻结，成本高于本次范围。

**状态（2026-12-29）：已落地，ABI 14。** 两条入口都进了 `rci.h`：
`rci_profile_register(name, base)` 与 `rci_profile_install(document)`，后者按
`ProfileSpec` 的真实字段（43 个）解析 JSON，返回 `{"name","wire","family","platform",
"fidelity","has_http3"}`；未知字段报
`unknown profile field extends; the ones this ABI reads are [...]`，所以 `extends`/
`family`/`platform` 不是有效输入——它们是返回值里的键。别名登记后
`rci_profile_info(alias)['wire']` 仍是 base。

---

## E. 非流式请求三个入口，三种响应形状

同一个"发一次请求"的语义，三个入口返回的键集不同：

| 入口 | 实现位置 | 键数 | 缺什么 |
|---|---|---|---|
| `rci_request` | `bindings/ffi/src/lib.rs:3262` `request_core`（`detailed: false`） | 20 | 11 个统计键 |
| `rci_request_with` | 同上（走 `request_core`） | 20 | 同上 |
| `rci_request_with_options` | `:7289`（`detailed: true`） | 31 | — |
| `rci_request_upload` | `:6654`（`detailed: true`） | 30 | `trailers` |
| `rci_request_poll` | 复用 `request_with_options_inner` | 31 | — |

精确差集（由 `abi-shapes.json` 比对得出）：

```
request vs with_options 缺:
  download_size, elapsed_ms, header_size, local_ip, local_port,
  primary_ip, primary_port, redirect_count, response_size, trailers, upload_size
request_upload vs with_options 缺: trailers
```

**这正是 curl_cffi 兼容层最容易踩的坑**：`Session.get(...)` 走 `rci_request`，
`Session.get(..., impersonate=...)` 也走 `rci_request`，但一旦带了任何
`**kwargs` 就走 `rci_request_with_options`；于是 `response.elapsed`、
`response.response_size` 在"用什么都没带的 get"时凭空消失。绑定侧只能靠
`infos`（24 个 CURLINFO 码）绕过去，而 `request_core` 里 `curl_infos: &[]`
（`:3379`），所以连 `infos` 都是空对象。

建议（ABI 13，**改已有返回形状的键集**）：

让 `request_core` 用 `detailed: true`（统计字段本来就已经采齐，只是没写进 JSON：
`FetchedResponse` 里 `elapsed_ms`/`remote`/`local`/`header_size`/`upload_size` 都有），
并把 `curl_infos` 从 handle 的 `options` 透传下来。`rci_request_upload` 补 `trailers`。
同步动作：

- `abi-shapes.json`：`rci_request` 加 11 键、`rci_request_upload` 加 `trailers`；
- `bindings/ffi/tests/shapes.rs`：`response_json` 是 `rci_request` 的冻结样本，
  但它是用 `detailed: false` 构造的（`bindings/ffi/src/lib.rs:2833` 的
  `response_json` 传 `detailed: false`），改入口后这个辅助函数也要改成 `true`，
  否则测试和实现脱节；
- `docs/native-api.md` 的 `KEY_MEANING` 表：11 个键的描述文案要说明"所有非流式入口都返回"。

风险点：`rci_request` 是 ABI 1 的函数（`@since ABI 1 (2026-11-12)`）。**加键是允许的**
（契约是 append-only：可以加，不可以改名/删/改型），`abi-shapes.json` 的 `_comment`
也写明了这一点。已有绑定按名取键，多出来的键不影响它们。

**状态（2026-12-29）：已落地，ABI 13。** `abi-shapes.json` 里 `rci_request`、
`rci_request_with_options`、`rci_request_poll`、`rci_request_upload` 四个条目都是 31 键，
两个差集为空（`sorted(set(with_options)-set(upload)) == []`）；README 的「ABI 13 统一响应
形状」一节记录了改动。

---

## F. 流式路径没有统计，头回调只给四样东西

流式入口的返回体是 `{"cookies":[...]}`（干净结束）或 `{"aborted":true}`
（`bindings/ffi/src/lib.rs:2301` / `:7144`），头回调签名固定为：

```c
typedef ... RciHeadCallback(userdata, uint16_t status, const char *version,
                            const char *url, const char *headers_json);
```

`bindings/ffi/src/lib.rs:2182`。回调只在响应头到达时触发一次，**拿不到**
`elapsed_ms`、`download_size`、`headers_bytes`、`redirect_count`、`primary_ip`。
后果：

- curl_cffi 的 `Response.elapsed` / `Response.response_size` 在 `stream=True` 下无解；
- 想在流结束后报告"实际收了多少字节"只能靠调用方自己数 chunk；
- HTTP/3 流（`rci_http3_stream`）有 18 个键，反而比 TCP 流更全，两条流的能力不对称。

建议（ABI 13，**不改回调签名**，把信息放到返回体）：

```c
char *rci_request_stream(...);
/* 干净结束: {"cookies":[...], "elapsed_ms":12, "download_size":3456,
             "upload_size":0, "header_size":210, "response_size":3666,
             "redirect_count":1, "status":200, "version":"HTTP/2.0",
             "url":"https://..."}
   被中止:   {"aborted":true, <上面同套统计键>} */
```

`abi-shapes.json` 的 `rci_request_stream` / `rci_request_stream_with_options` 两个条目
从 2 键扩到 11 键。注意 `assert_shape` 会拒绝"实现返回了但形状表没记"的多余键，
所以实现与形状表必须同一次提交改。

**状态（2026-12-29）：已落地，ABI 13（8 键，不是 11）。** 两个流式条目现在都是
`aborted, cookies, elapsed_ms, download_size, upload_size, header_size, response_size,
redirect_count` 8 键——实际给的是"流式调用方需要的六项统计 + cookies + aborted"，
`local_ip`/`primary_ip` 那类连接信息留给非流式入口（它们已经全有）。

`rci_http3_stream` 已经有的 18 键里缺 `cached`/`debug`/`infos`/`request`/`redirect_url`
/`text` 等，与 `rci_request_with_options` 的差集是 13 键——但 HTTP/3 流没有可缓存、
没有 request 快照的结构（QUIC 握手自行组装请求），补 `request` 需要额外记录发送行，
**不列入本次**，写进 ABI 14 候选。

---

## G. TLS/QUIC 协商结果不可观测

`curl_infos_json`（`bindings/ffi/src/lib.rs:2951`）支持 24 个码，覆盖 URL、状态、耗时、
上下行字节、header/request size、content-type、重定向、主/本地地址、HTTP 版本、scheme、
method、retry-after、used-proxy。**没有**：

- 协商到的 TLS 版本、ALPN 结果（`h2` 还是 `http/1.1`）、证书链指纹；
- TLS session 是否复用（对 0-RTT / pre-shared-key 场景是核心证据）；
- HTTP/3 是否真的协商成功、QUIC 连接 ID 与 transport parameter 实际值。

Rust 侧这些信息是有的：`Prepared` 的 `quic_tls`（`src/prepare.rs:180`）、
`cid_profile_override`（`:255`）、`initial_packet_number`（`:260`）、
`transport_parameters`（`:250`）；`Client::headers_after_negotiation`
（`src/client.rs:196`）直接回答"协商后该发哪套头"。

C ABI 现状：`headers_after_negotiation`、`alpn`、`negotiated`、`session_reuse` 在
`bindings/ffi/src/lib.rs` 里出现次数均为 0（`alpn` 的 17 次命中全是 `rci_tls_connect`
的参数名，不是"读取协商结果"）。

建议（ABI 13）：

```c
/* 该 profile 在 HTTP/3 协商前/后的请求头，{"headers":[[name,value]],"http3":true}
   无 HTTP/3 指纹时 http3=false 且给的是常规头（与 Rust 侧一致） */
char *rci_profile_headers_after_negotiation(const char *profile, int http3);
```

TLS 版本/ALPN/证书摘要需要改 `rci_tls_connect` 族（它们返回不透明指针），
**不改签名**的做法是加一个旁路：

```c
/* 对 rci_tls_connect 拿到的流报告握手结果，{"version":"TLSv1.3","alpn":"h2",
   "cipher":"...","sni":"..."}；未握手/不支持时 {"error":...} */
char *rci_tls_info(RciTlsStream *stream);
```

`RawTlsStream` 是 wreq 的 re-export（`src/raw_tls.rs:30`），要读这些值必须先确认
wreq 暴露了对应访问器——**这是 G 条落地前的调研项**，若 wreq 没暴露，就得在
vendor 里加访问器（与 D 条的 `retry::Policy` 是同一类问题：`vendor/wreq/src/retry.rs:64-66`
的 `delay`/`jitter`/`backoff` 也是 `pub(crate)` 无访问器）。

**状态（2026-12-29）：两个函数已落地，ABI 14。** `rci_profile_headers_after_negotiation`
在 `rci.h` 有原型，返回 `{"headers":[[名,值],...],"http3":bool}`；
`rci_tls_info(RciTlsStream*)` 返回 7 键（`version`、`alpn`、`cipher`、`sni`、`verified`、
`peer_certificate_sha256`、`peer_certificate_chain_sha256`），NULL 指针报
`{"error":"null TLS stream"}`、已关闭流报 `{"error":"the TLS stream is closed"}`。
读取面在 `src/raw_tls.rs:147` 的 `raw_tls::negotiated(stream, sni)`（返回
`TlsNegotiated`，`src/raw_tls.rs:130-137` 定义 7 个字段），ABI 层只是把结构体平铺成 JSON，
不需要改 vendor——wreq 侧的访问器问题在实现时由这一个 helper 收敛掉了。
`abi-shapes.json` 冻结了这 7 键。**仍未落地**：HTTP/3 的 `cid_profile_override`/`initial_packet_number`/
`transport_parameters` 实际值，以及 TLS session 是否复用——这两项属于「HTTP/3 协商证据」
记录项，见文末。

---

## H. 协议客户端"连一下就丢"

| C ABI 函数 | Rust 侧 | 能做的事 | 不能做的事 |
|---|---|---|---|
| `rci_protocol_run(action="smtp")` | `src/protocol/smtp.rs:160` | 发一封消息 | 一个会话发多封 |
| `action="mail"` | `src/protocol/mail.rs:130` | 跑一条 IMAP 命令 | 保持连接读后续响应 |
| `action="ldap"` | `src/protocol/ldap.rs:100` | bind 一次 | search/搜索结果分页 |
| `action="mqtt"` | `src/protocol/mqtt.rs:108` | CONNECT | 订阅/PUBLISH/QoS 流程 |
| `action="rtsp"` | `src/protocol/rtsp.rs:82` | DESCRIBE | SETUP/PLAY/RTP 接收 |
| `rci_ftp_get` | `src/ftp.rs` | 整包下载一个文件 | 列目录/续传/断点 |

`src/protocol/mod.rs` 其实已经有 `starttls`（`:52`/`:160`）、`read_line`、`command`
（`:201`）这些"连接对象"级的方法，只是没被 C ABI 包成句柄。

C ABI 现状：`rci_tls_*`（ABI 6，8 个函数）覆盖"TLS 之上自己说协议"，但**只能在握手后
一路说下去**，无法在 STARTTLS 中途升级（`rci_tls_connect` 是从零开始的 TCP+TLS）。

建议（ABI 14 候选，**本次不做**）：

```c
/* 一个显式的协议会话句柄：连接 → 可选的 STARTTLS 升级 → 任意读/写 */
void       *rci_session_open(const char *profile, const char *kind,
                             const char *host, int port, const char *options_json);
char       *rci_session_send(void *session, const char *line);
char       *rci_session_recv(void *session, int timeout_ms);
char       *rci_session_starttls(void *session, const char *sni);
void        rci_session_close(void *session);
```

这会引入一类新的不透明句柄（继 `RciClient`/`RciRequestJob`/`RciTlsStream` 之后的第四个），
生命周期与线程约定要和现有三个保持一致（一个句柄一个线程）。成本明显高于 A–D，
所以只登记不落地。

**状态（2026-12-29）：已落地，ABI 14，签名比草案更宽。** 草案的
`(profile, kind, host, port, options_json)` 实际定成
`(profile, kind, url, options_json)`——URL 自带 scheme，`smtps://` 首字节即 TLS，明文
`smtp://` 留给 `rci_session_starttls` 中途升级；`options_json` 只收 `sni`/`ca_pem`。
`kind` 与 scheme 必须一致（`imap` + `smtp://` 报
`kind imap does not speak the smtp scheme`）。`rci_session_close` 是幂等 `void`。
Python/Node/PHP/Ruby/Go/C#/Dart 都有具名会话对象与真实 SMTP 往返测试
（`bindings/ffi/python/tests/test_rci_bindings.py` 的 `smtp_server` fixture、
`bindings/ffi/go/rci_test.go` 的 `TestSessionKeepsAClearTextConversation`）。

---

## I. 各语言绑定的具名 API 面不一致

`rci_option_keys`（ABI 11）给了绑定一条"反射"路：函数返回
`{"handle":[key...],"request":[key...]}`，绑定可以按名字转发任意键而不用手抄字段表。
目前**只有 Python 走这条路**（`bindings/ffi/python/rci_bindings.py` 里
`local_address`/`read_timeout_ms`/`pseudo_order`/`retry_delay_ms` 都有），
其余语言仍是手写的具名字段：

| 绑定 | 具名 Options 字段数 | `local_address`/`read_timeout_ms`/`pseudo_order` 命中 |
|---|---|---|
| C#（`bindings/ffi/csharp/Rci.cs:88`） | 14 + `Extra` 字典 | 0 |
| Node / PHP / Ruby / Dart / Go | 各自手写 | 0（`grep -rIl` 只命中 Python） |

C# 的 `Options`（`Rci.cs:88-105`）只有 `TimeoutMs`/`Proxy`/`Proxies`/`ProxyAuth`/
`FollowRedirects`/`FollowSafe`/`PoolMaxIdlePerHost`/`Headers`/`SplitCookies`/
`Http1Only`/`NoSystemProxy`/`DefaultHeaders`/`BaseHeaders`/`EchConfig` 14 个具名字段，
其余全靠 `Dictionary<string, object?> Extra` 逃生口。101 个 handle 键里，C# 具名的只有
14 个。

这不是"底层库缺能力"，而是"绑定没跟上"，所以不占 ABI 版本号。建议动作（ABI 13 之后）：

1. 每个绑定在启动时调用一次 `rci_option_keys`，用它校验自己写死的键名没有过期；
2. C# 补 `LocalAddress`/`ReadTimeoutMs`/`PseudoOrder`/`RetryDelayMs` 等高频键的具名属性；
3. 在 `bindings/ffi/README.md` 的绑定矩阵里注明"具名 X 个 / 反射 Y 个"。

**状态（2026-12-29）：三条都已完成。** 七个绑定的启动校验落在
Python `Library.check_named_option_keys`（`bindings/ffi/python/rci_bindings.py:550`）、
C# `Rci.CheckOptionKeys`（`bindings/ffi/csharp/Rci.cs:396`）、
Dart `checkOptionKeys`（`bindings/ffi/dart/lib/rci.dart:1137`）、
Node `checkOptionKeys`（`bindings/ffi/node/rci.js:186`）、
PHP `checkOptionKeys`（`bindings/ffi/php/rci.php:627`）、
Ruby `check_option_keys`（`bindings/ffi/ruby/rci.rb:592`）、
Go `checkNativeOptionKeys`（`bindings/ffi/go/rci.go:1150`，`Load` 内调用）。
C# 的 `Options` 从 14 个具名属性扩到 13 个新键（`LocalAddress`、`ReadTimeoutMs`、
`PseudoOrder`、`RetryDelayMs`、`Proxy`/`Proxies`/`PoolMaxIdlePerHost` 等，`Extra` 仍透传）。
矩阵数字由 `python3 -I tools/binding_surface.py` 生成：
python 121/73、node 64/73、php 59/73、ruby 77/73、go 24/73、csharp 46/73、dart 57/73、
java 9/73（左为具名、右为反射）；C++ 便捷层仍停在 ABI 11（`bindings/ffi/c/rci.hpp` 引用
31 个 `rci_*`），`rci.h` 本身可达全部 73 个。

---

## J. 发布面

| 项 | 现状（2026-12-29） | 位置 |
|---|---|---|
| crate 版本 | `0.6.0`（本轮发布 0.7.0） | `Cargo.toml:13`、`bindings/ffi/Cargo.toml:3` |
| README "latest is" | `v0.6.0`（随本轮改 `v0.7.0`） | `README.md:719` |
| README 打包示例 | `--version 0.6.0`（随本轮改 `0.7.0`） | `README.md:727` |
| 技能仓库 marketplace 版本 | `0.4.0` | `../any-requests-rust-curl-impersonate-skills/.claude-plugin/marketplace.json:14` |
| 最高 tag | `v0.6.0` | `git tag` |

**状态：** 0.6.0（ABI 12 + 13，61 个函数）已于本轮之前发布；0.7.0 把 ABI 14 的 12 个函数
一起带上（73 个函数），是 T6 的范围。旧记录的教训仍然有效——`v0.5.0` tag 上的
`ABI_VERSION` 是 **10**，ABI 11 的内容都在 tag 之后才进 main，所以 0.6.0 的 changelog
把"tag 之后才进 main 的 ABI 11 内容"算进了该 release。

发布门禁链（`scripts/package_artifact.py` 会拒绝 `Cargo.toml` 没声明的版本）：

```bash
cargo test --workspace --all-targets
cargo clippy -p rust-curl-impersonate-ffi --all-targets -- -D warnings
cargo fmt --check
python3 -I scripts/check_structure.py
python3 -I tools/check_abi.py
python3 -I tools/render_api_reference.py --check
python3 -I scripts/check_extensions.py
python3 -I scripts/check_regression_baseline.py
python3 -I scripts/check_escape_hatches.py
python3 -I scripts/test_check_extensions.py
python3 -I scripts/package_artifact.py --target x86_64-unknown-linux-gnu --version 0.7.0 --out dist
```

---

## 与 73 个函数的逐条对照

已封装的（按 ABI 分组，`abi-lock.json`）：

- **ABI 1（7）**：`rci_client_new`、`rci_client_free`、`rci_string_free`、`rci_get`、
  `rci_request`、`rci_last_error`、`rci_version`
- **ABI 2（10）**：`rci_client_new_with_options`、`rci_client_profile`、
  `rci_client_activity`、`rci_client_last_headers`、`rci_request_with`、
  `rci_http3_get`、`rci_targets`、`rci_profiles`、`rci_profile_info`、
  `rci_load_fingerprints`
- **ABI 3（5）**：`rci_request_stream`、`rci_websocket_open`、`rci_websocket_send`、
  `rci_websocket_recv`、`rci_websocket_close`
- **ABI 4（5）**：`rci_client_cookies`、`rci_client_options`、`rci_client_terminate`、
  `rci_client_reset_terminate`、`rci_request_with_options`
- **ABI 5（12）**：`rci_request_start`、`rci_request_poll`、`rci_request_job_free`、
  `rci_request_upload`、`rci_http3_stream`、`rci_client_set_cookie`、
  `rci_client_delete_cookies`、`rci_websocket_open_with_options`、
  `rci_websocket_open_with_callbacks`、`rci_websocket_run`、`rci_websocket_send_kind`、
  `rci_websocket_close_with`
- **ABI 6（8）**：`rci_tls_connect`、`rci_tls_connect_with_ca`、`rci_tls_read`、
  `rci_tls_write`、`rci_tls_shutdown`、`rci_tls_free`、`rci_ftp_get`、`rci_protocol_run`
- **ABI 7–11（5+1）**：`rci_request_stream_with_options`、`rci_cookie_header`、
  `rci_form_boundary`、`rci_request_wait`、`rci_option_keys`
- **ABI 12（9）**：`rci_libraries`、`rci_library_records`、`rci_library_version`、
  `rci_client_new_from_pool`、`rci_client_direct_queries`、`rci_provider_list`、
  `rci_provider_remove`、`rci_provider_refresh`、`rci_provider_of`
- **ABI 14（12）**：`rci_profile_install`、`rci_profile_register`、
  `rci_profile_headers_after_negotiation`、`rci_tls_info`、`rci_session_open`、
  `rci_session_send`、`rci_session_send_nl`、`rci_session_recv`、`rci_session_take`、
  `rci_session_take_line`、`rci_session_starttls`、`rci_session_close`

**ABI 13 不新增函数**，只把 `rci_request`/`rci_request_with`/`rci_request_upload` 的返回
键集补齐并给两个流式入口加统计（E、F）。

缺口在**这些函数的"旁边"**，不在它们内部的 bug：A（catalog 枚举）、B（provider 撤销/刷新、
`rci_load_fingerprints` 的返回内容）、C（`direct_queries`）、D（自定义 target）、
E（`rci_request`/`rci_request_with` 缺 11 键）、F（流式无统计）、G（协商结果）、
H（协议会话）、I（绑定面）。截至 ABI 14，A–D、G、H、I 已落地，E/F 在 ABI 13 落地。

## 落地顺序与验收

| 阶段 | 内容 | 验收 | 结果 |
|---|---|---|---|
| ABI 12 | A + B + C + `rci_load_fingerprints` 返回扩键 | `check_abi.py`、`gen_signatures.py --check`、`shapes.rs`、`cargo test -p rust-curl-impersonate-ffi` | ✅ 61 函数（0.6.0） |
| ABI 13 | E + F + `headers_after_negotiation` | 同上，`abi-shapes.json` 键集同步 | ✅ 统一 31 键、流式 8 键 |
| ABI 14 | D（`ProfileSpec` 全字段）+ G（`rci_tls_info`）+ H（会话句柄） | 同上 + `abi-shapes.json` 冻结 7 键、`cargo test -p rust-curl-impersonate-ffi` | ✅ 73 函数 |
| 绑定面 | I | `tools/gen_signatures.py --check`、`scripts/check_agent_entry.py`、各语言测试 | ✅ 七绑定具名面 + 启动校验 |
| 发布 | J | 全量门禁 + `package_artifact.py` + tag | ▶ 0.7.0（T6） |

ABI 12 选的这四条有共同点：**都是纯增量**，没有一条要改 ABI 1–11 已冻结的函数签名或
返回键集，因此风险最低、可以和保护性门禁（`abi-shapes.json` 的"不许删键"）同时推进。
ABI 13 的 E/F 则要改 ABI 1 的 `rci_request` 返回键集——追加键是契约允许的，但必须和
形状表、测试样本一起改，这也是把它单独放在一个版本里的原因。

## 仍然开着的记录项

以下三条明确留到下一轮，都是"再往前一步的观测/覆盖"，不是缺入口：

1. **HTTP/3 协商证据**：`rci_http3_stream` 的 18 键里缺 `cached`/`debug`/`encoding`/
   `infos`/`local_ip`/`local_port`/`primary_ip`/`primary_port`/`redirect_url`/`request`/
   `request_size`/`text`/`trailers` 13 键；差集可用
   `python3 -I -c "import json;s=json.load(open('bindings/ffi/abi-shapes.json'))['responses'];print(sorted(set(s['rci_request_with_options'])-set(s['rci_http3_stream'])))"`
   复现。QUIC 侧没有 `request` 快照的结构，补它要先记录发送行。`cid_profile_override`/
   `initial_packet_number`/`transport_parameters` 的实际值也还没有出口。
2. **TLS session 是否复用**：`rci_tls_info` 只报协商结果，`session_reuse` 对
   0-RTT / PSK 场景是核心证据，但 wreq 侧的握手对象没暴露这个标志。
3. **C++ 便捷层**：`bindings/ffi/c/rci.hpp` 停在 ABI 11（引用 31 个 `rci_*`）；
   `rci.h` 可达全部 73 个，所以这是"便利封装"缺口，不阻塞任何语言。

这三项都不建议在 0.7.0 里做：前两项是观测面的增量，第三项需要给 C++ 层补 12 个包装，
和发布解耦更安全。
