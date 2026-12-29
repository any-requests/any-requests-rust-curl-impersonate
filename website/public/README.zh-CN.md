# any-requests-rust-curl-impersonate

[English](README.md) · [Documentation site](https://any-requests.github.io/any-requests-rust-curl-impersonate/)

用 Rust 重写 [lexiforest/curl-impersonate](https://github.com/lexiforest/curl-impersonate)：
发出的是**真实客户端的握手**——TLS ClientHello、HTTP/2 设置、QUIC 传输参数，
而不是你的 HTTP 库默认的那一套。

```rust
use rust_curl_impersonate::{Client, Profile};

let client = Client::new(Profile::find("chrome150")?)?;
let response = client.get("https://example.com").send().await?;
```

指纹不是 User-Agent 字符串。服务端从 TLS 握手里读 cipher 顺序、扩展顺序、
GREASE 位置、ECH、ALPS、证书压缩与签名算法顺序，从 HTTP/2 里读 SETTINGS 值、
伪头顺序与窗口更新，从 QUIC 里读传输参数与初始包号。rustls 刻意不暴露这些，
所以浏览器的握手只能建在 BoringSSL 上。本 crate 保留 curl-impersonate 的
BoringSSL 部分，把传输层放在 [`wreq`](https://crates.io/crates/wreq)（它链接
BoringSSL），并在上面重写 curl 那一层：选一个预设或一条抓包记录，套用它
的 TLS、HTTP/2 与 HTTP/3 参数，发出请求。**不需要 `[patch.crates-io]`**——改过
的 `wreq`/`quinn`/`quinn-proto` 源码就在本仓库的 `vendor/` 里，path 或 git
依赖会一起带过去。

| 数字 | 含义 |
|---|---|
| **48** | curl-impersonate 的浏览器预设，全部可用——包括 Chrome 150–152、Firefox 153–155、Safari 260/270、OkHttp 与 Tor |
| **243** | 条抓包记录 + 69 个别名，覆盖 28 个客户端家族（Chrome 58–161、Firefox 55–162，以及 Safari、iOS、Android 与各语言运行时） |
| **186** | 条记录与抓包逐字节一致（`exact`）；其余每条都写明它发不出哪个字段 |
| **52** | 个 C ABI 函数，预编译归档覆盖 18 个平台 |
| **9** | 套现成语言封装，随每个 release 归档发布：Python、Java、Go、Node、PHP、C++、Ruby、C#/.NET、Dart |

## 目录

- [引入](#引入)
- [用法](#用法)
- [指纹库](#指纹库)
  - [Provider：加记录](#provider加记录)
  - [云端 Provider](#云端-provider)
  - [记录与保真度](#记录与保真度)
  - [记录从哪来](#记录从哪来)
  - [复现一次抓包](#复现一次抓包)
- [BoringSSL 补丁：与浏览器完全一致的握手](#boringssl-补丁与浏览器完全一致的握手)
- [传输层表达不了的字段](#传输层表达不了的字段)
- [已验证](#已验证)
- [其他语言](#其他语言)
- [给 AI agent](#给-ai-agent)
- [与参考项目的覆盖对比](#与参考项目的覆盖对比)
- [构建、测试、发布](#构建测试发布)
- [关于文档](#关于文档)
- [许可证](#许可证)

## 引入

Rust：

```toml
[dependencies]
rust-curl-impersonate = { git = "https://github.com/any-requests/any-requests-rust-curl-impersonate" }
```

其它语言从 [Releases](https://github.com/any-requests/any-requests-rust-curl-impersonate/releases)
下载归档——18 个平台，每个都同时含动态库与静态库、`include/rci.h`、
`python/demo.py` 和 `USING_THIS_ARCHIVE.md`：

```bash
cargo build -p rust-curl-impersonate-ffi --release   # 或下载归档
python3 bindings/ffi/python/demo.py chrome150 https://tls.peet.ws/api/all
```

Python `ctypes` demo 返回 HTTP 200、`h2`、`Chrome/150.0.0.0` 的 UA 与 JA4。
`rci.h` 是契约；C ABI 版本为 13，所有 v1 调用方保持可用。

## 用法

```rust
use rust_curl_impersonate::{Client, Profile};

let profile = Profile::find("chrome150").expect("known target");
let client = Client::new(profile)?;
let response = client.get("https://example.com").send().await?;
println!("{}", response.status());
```

`Profile::find` 接受 `profile::TARGETS`（48 个预设）里的任何名字，也接受指纹库里
的记录名。`Client::get` 走 HTTP/2。带 QUIC 配置的预设用 `Client::http3_get`
（或任意 method 的 `Client::http3_request`，可带 headers、cookies 与 body）
发 HTTP/3，`Client::http3_endpoint` 是那条路径绑定的端点：HTTP/3 SETTINGS、
传输参数、HTTP/3 请求头、连接 ID 长度，以及初始包号策略（Chrome 145/146/150
为 1；Firefox 147 为 Neqo 的 1..=1024 分布）。协商到 HTTP/3 之后，
`Client::headers_after_negotiation` 使用该预设单独的 HTTP/3 默认头；回退时
仍用普通默认头。Firefox 153–155 没有单独的 HTTP/3 指纹，调用方要求只走
HTTP/3 时会直接报错，而不是悄悄退回。

**代理。** `ClientBuilder::proxy_url` 接受 `http://`、`https://`、`socks5://`
和 `socks5h://`。HTTP/3 走 `socks5://` 或 `socks5h://` 时改用 UDP ASSOCIATE
（命令字节 `0x03`）。源站 DNS 交给 HTTP 代理或 SOCKS4a/SOCKS5h 时，客户端不会
再对源站做一次直连的 HTTPS DNS 记录查询。`ClientBuilder::proxy_credential_no_reuse`
让后一次不同代理凭据的请求不能复用前一次的代理连接或 TLS 会话。

**WebSocket。** `Client::websocket_deflate` 在握手里提出
`permessage-deflate; client_max_window_bits`。对端接受后，
`WebSocketUpgrade::accepted_codec` 压缩文本与二进制负载、再解压回原始字节；
控制帧不压缩。deflate 与 raw 模式组合是参数错误。
`Client::try_websocket_deflate` 在未链接 zlib 时返回 `WsError::NotBuilt`，
也不会提出该扩展。`ClientBuilder::ws_header`、`ws_header_order`、
`ws_disable_ticket` 和 `ws_cert_compression` 只改 WebSocket 路径的头与 TLS。

**请求头、Cookie、表单。** 每个预设按 `lib/impersonate.c` 的顺序发默认请求头。
调用方同名头替换默认头，空值抑制该头，其余默认头保留。`Client::multipart`
使用预设的 `form_boundary`：WebKit 是 `------WebKitFormBoundary` 加 16 位
字母数字，Firefox 是 `------geckoformboundary` 加 32 位十六进制；
`okhttp4_android` 没设，所以 `multipart` 返回 `None`。
`ClientBuilder::form_boundary` 可以切到 `webkit` 或 `firefox`。
`Client::request_cookies` 与 `Client::request_cookies_for` 在 HTTP/1.1 上发一条
`Cookie` 头，在 HTTP/2 与 HTTP/3 上按 cookie 拆开；48 个预设今天都启用了
`split_cookies`。HTTP/2 伪头顺序只在预设设置了 `http2_pseudo_headers_order`
时生效——Chrome 150 没有，也不会被补上一个。

**活动记录。** `Client::cookie_changes` 记录 `SET` 或 `DELETE`、一个制表符、
再一行 Netscape cookie。`Client::redirect_history` 记录状态码、制表符、
再是返回该状态码的请求 URL，不含最终响应。`ClientBuilder::follow_safe`
跟随重定向，但拒绝解析出的地址是回环、私有或链路本地的连接；初始 URL 不过滤。

## 指纹库

`fingerprint` 模块把真实客户端的抓包做成数据记录。内置库有 **243 条基础记录
与 69 个别名**，覆盖 28 个家族：Go、Python
（`requests`/`urllib`/`aiohttp`/`httpx`/`http.client`）、libcurl + OpenSSL、
JDK `HttpClient`/`HttpsURLConnection`、Node.js（`https`/`http2`/`fetch`）、
Bun、Deno、PHP（curl/streams）、Ruby `Net::HTTP`、GNU Wget（GnuTLS）、
Perl LWP、OpenSSL `s_client`、Erlang/OTP `ssl`、Dart `dart:io`、.NET
`HttpClient`、Rust reqwest + rustls；本机真实浏览器进程实测的 Chromium 156/157、
Chrome 158–161（含 Canary）与 Firefox 158–162；来自 `bogdanfinn/tls-client`
ClientHello 定义并真实抓包的 Chrome 103–152、Firefox 102–148、Safari 15–26
（macOS/iOS/iPad）、Cloudflare 自定义 profile、Brave、Opera、Android
应用/OkHttp（Android 7–13、Mesh、ConfirmedAndroid、Nike、Zalando）和 iOS
应用（Confirmed、MMS、Mesh、Nike、Zalando）；来自
`refraction-networking/utls` 的旧版 Chrome 58–133、Firefox 55–120、
Safari 16/iOS 11–14、Edge 85/106、360 浏览器 7.5/11.0、QQ 浏览器 11.1 和
Android 11 OkHttp；以及用官方 Docker 镜像抓到的运行时（Go 1.20–1.26、
Node 24、PHP 7.4/8.1/8.2、Python 3.8/3.9/3.11、Java 8/11/17、.NET 8、
curl 7.88.1/8.10.1、Ruby 3.3、Deno 2.9、Dart 3.13、Erlang OTP 27、
OpenSSL s_client 1.1.1/3.1/3.3、Debian wget 1.21.3）。

```rust
let client = Client::new(Profile::find("go1.26")?)?;      // 也接受 "golang"
let client = Client::new(Profile::find("python")?)?;      // python3.12_requests
let client = Client::new(Profile::find("chrome")?)?;      // chromium156
let client = Client::new(Profile::find("firefox")?)?;     // firefox158
let client = Client::new(Profile::find("ios")?)?;         // ios_safari26
let client = Client::new(Profile::find("android")?)?;     // android_okhttp13
```

`Profile::family()`、`Profile::platform()`、`Profile::fidelity()`、
`Profile::deviation_note()` 返回记录描述的信息；`fingerprint::find`、`names`、
`families`、`by_family` 用于枚举库。一条记录就能表达**完整**的浏览器 profile：
TLS + HTTP/2 + headers + HTTP/3 + multipart 边界 + cookie 拆分都是记录字段
（`http3` / `form_boundary` / `split_cookies`），不需要 `extends` 指向预设。

### Provider：加记录

记录不是一团写死的 `include_str!`，`src/fingerprint/provider.rs` 把它们做成
可插拔的 provider：

```rust
use rust_curl_impersonate::fingerprint::{register_provider, JsonProvider};

// 一份 JSON（或 from_path() 指向文件，每次 refresh 重读）就是一套新记录
let json = r#"[{"name":"acme_client","tls":{"ciphers":"TLS_AES_128_GCM_SHA256"}}]"#;
register_provider(JsonProvider::new("acme", json)).unwrap();
let profile = Profile::find("acme_client").expect("no install step needed");
```

- `FingerprintProvider`：`id` / `description` / `priority` /
  `load() -> Vec<Fingerprint>`，对象安全，外部 crate 也能实现。
- 内置实现：`BuiltinProvider`（id `builtin`，不可卸载）、`JsonProvider`（内存
  JSON 或文件）、`DirProvider`（目录下全部 `*.json`）、`FnProvider`（闭包，
  每次 load 都调用）、`RemoteProvider`（从 URL 拉取云端指纹库）。
- `register_provider` / `register_provider_with_priority` /
  `unregister_provider` / `refresh_providers` / `providers()` /
  `provider_of(name)`。
- 优先级 `PRIORITY_BUILTIN` (0) < `PRIORITY_CLOUD` (50) < `PRIORITY_USER`
  (100)：名字冲突时高优先级胜出，同优先级后注册者胜出。于是应用可以在运行时
  覆盖内置记录（打补丁、接付费记录集），而不必等 crate 发版；被覆盖的名字仍
  保持原位置，内置记录顺序不变。
- 注册前整体校验：provider 内重名、空名、保留/重复 id、`extends` 指向自身或
  无法解析的目标都会让整个 provider 回滚，不会留下半套记录。非别名记录的
  TLS/HTTP/3 输入在注册时就构建，而且会真的建一次 client，所以 BoringSSL 不
  认识的 cipher/曲线/签名算法名也在注册时被拒——例如
  `{"error":"record: tls error: [NO_CIPHER_MATCH]"}`——而不是等到第一次请求。
  BoringSSL 的 cipher 列表至少要有一条 TLS 1.2 套件：只写 `TLS_AES_*` 三件套
  会被判为 `NO_CIPHER_MATCH`。`Profile::find` 对 `extends` 链有深度上限，别名
  环只会解析失败、不会死循环。
- `load()` 在注册表锁之外运行（`register_provider` 与 `refresh_providers` 都
  如此）：一个阻塞的 provider（比如网络拉取）不会卡住其它线程上的
  `find`/`providers()`。provider 的实现因此不得调用注册表函数。
- `builtin()` 仍是嵌入库本身；`records()` 是合并视图；`find`/`names`/
  `families`/`by_family` 都读合并视图。`load_json`/`load_json_file`/`to_json`
  语义不变。

48 个 curl-impersonate 预置本身也在这个机制的可覆盖范围内：一条同名
`chrome150` 的 provider 记录会整体替换预置的 wire/HTTP/3/behavior
（`tests/providers.rs` 的 `a_provider_record_can_override_a_builtin_preset`
验证），卸载后恢复 `generated.rs` 原定义——所以 `generated.rs` 是"默认值"，
不再是唯一权威。

整份扩展契约写在 [docs/design/provider-protocol.md](docs/design/provider-protocol.md)：trait 的四个
方法、优先级与遮蔽规则、`load()` 的生命周期保证、一条记录能表达的完整字段表，
以及三种数据源接入方式（内嵌文件、远端加载（ETag/304）、或者完全自定义，见
`examples/custom_provider.rs`）。

### 云端 Provider

`RemoteProvider` 是付费/扩展指纹库的接缝：给它一个按库 schema 返回 JSON 的
URL，注册后云端记录和内置记录一样直接走 `Profile::find`，不需要 install、
不需要等发版：

```rust
use rust_curl_impersonate::fingerprint::provider::{PRIORITY_CLOUD, RemoteProvider};
use rust_curl_impersonate::fingerprint::{register_provider, refresh_providers};

let provider = RemoteProvider::new("cloud-acme", "https://fingerprints.acme.example/v2/library")
    .with_description("premium records from acme")   // providers() 里展示
    .with_priority(PRIORITY_CLOUD)                   // 默认就是 50，覆盖内置、让位于用户本地
    .with_bearer_token(secret)                       // Authorization: Bearer <token>
    .with_header("X-Subscription", sub_id)           // 自定义订阅头
    .with_profile("chrome150")                       // 下载本身也伪装成浏览器
    .with_timeout(Duration::from_secs(10));
register_provider(provider).unwrap();                // 注册时完成首次拉取；失败即回滚

let premium = Profile::find("cloud_premium").unwrap(); // 云端专有记录立即可解析
refresh_providers().unwrap();                        // 带 If-None-Match 重验证
```

首次 `load` 缓存响应的 `ETag`，`refresh_providers` 重拉时带上 `If-None-Match`：
服务端回 `304 Not Modified` 就返回缓存记录，库不会被一次刷新清空。拉取走本
crate 自己的 `Client`（同步上下文里的私有 tokio runtime），Bearer token、
自定义头、伪装 profile 都挂在同一个请求上。

仓库里带一套可端到端跑的通路：`tools/cloud_api.py` 是模拟云端服务的 mock
（ETag + 304 + 可选 Bearer），`goal-evidence/cloud-library.json` 是一份示例云端
库，`examples/cloud_provider.rs` 演示完整对接——mock 日志里能看到第一次
`-> 200`、刷新 `-> 304` 两个往返。示例库里的 `cloud_chrome_full` 是一条不依赖
任何预置的完整 profile 记录，演示「云端提供整份 profile」而不只是补丁。真实
后端只需按同一 schema 提供文档并正确回 ETag。

### 记录与保真度

保真度描述记录与抓包有多接近：**exact** 表示每个 cipher、扩展、签名算法、
HTTP/2 或 QUIC 参数都一致；**close** 表示这个构建发不出某项、记录里已写明；
**partial** 表示缺得较多，形状已明显不同。全库 186 条基础记录为 exact，
17 条 close，40 条 partial。

| 记录 | 客户端 | fidelity |
|---|---|---|
| `go1.26` / `go1.26_http1` | Go net/http | close |
| `python3.12_requests` / `_urllib` / `_aiohttp` / `_httpx` / `_httpclient` | Python 3.12 | partial |
| `curl8.5_h2` / `curl8.5_http1` | libcurl + OpenSSL 8.5 | partial |
| `java21_httpclient` / `java21_urlconn` | JDK 21 | partial |
| `node22_https` / `node22_http2` / `node22_fetch` | Node.js 22 | partial |
| `bun1.3.14` | Bun fetch（BoringSSL） | exact |
| `php8.3_curl` / `php8.3_streams` | PHP 8.3（libcurl / GnuTLS） | partial |
| `wget1.21.4` | GNU Wget + GnuTLS | partial |
| `perl5_lwp` | Perl LWP::UserAgent | partial |
| `openssl3_sclient` | OpenSSL 3.0 s_client | partial |
| `rust_reqwest_rustls` | reqwest + rustls | close |
| `chromium156` / `chromium157` | Chromium（headless，真实构建） | close |
| `chrome158` / `chrome159` / `chrome160` / `chrome161` | Chrome for Testing（Beta/Canary） | exact |
| `firefox158` … `firefox162` | Firefox stable/candidate/beta/nightly | exact |
| `android_confirmed` / `android_confirmed2` | Android 应用（TLS 1.2，tls-client） | exact |
| `android_mesh` / `android_mesh1` | Mesh Android（HTTP/2 与 HTTP/1.1） | exact |
| `android_okhttp7` | OkHttp 4 / Android 7（NIST 曲线） | close |
| `android_okhttp8` … `android_okhttp13` | OkHttp 4 / Android 8–13 | exact |
| `android_nike` | Nike Android 应用（只 GREASE key share） | close |
| `android_zalando` | Zalando Android 应用（带 SCT 扩展） | exact |
| `ios_confirmed` / `ios_safari18_5` / `ios_safari26` | iOS 应用与 Safari on iOS | exact |
| `swiftnio_ssl` | SwiftNIO / NIOSSL 2.36（AsyncHTTPClient 走的 BoringSSL 栈） | exact |
| `cronet_android100` | Cronet 100（Chromium 网络栈，Android 13） | close |
| `tlsclient_safari27_2` | Safari 27.2（tls-client master，真实抓包） | exact |
| `tlsclient_chrome103` … `_chrome152` | Chrome 103–152（tls-client） | exact 为主 |
| `tlsclient_firefox102` … `_firefox148` | Firefox 102–148（tls-client） | exact 为主 |
| `tlsclient_safari15_6_1` / `_safari16` / iOS 15.5–18 | Safari on macOS 与 iOS | exact |
| `tlsclient_ios_mms/mesh/nike/zalando`、`tlsclient_opera89/90`、`_brave146`、`_cloudflare` | iOS 应用、Opera、Brave、Cloudflare | exact / partial |
| `utls_chrome58` … `_chrome133`（15 条）、`utls_firefox55` … `_firefox120`（8 条） | 旧版浏览器（uTLS，HTTP/1.1） | exact 为主 |
| `utls_safari16`、`utls_ios11` … `_ios14`、`utls_edge85/106`、`utls_360_7_5/11_0`、`utls_qq11_1`、`utls_android11okhttp` | Safari、Edge、360、QQ、OkHttp（uTLS） | exact / close |
| `go1.20` … `go1.24`、`node24_*`、`python3.8/3.9/3.11_*`、`java8/11/17_*`、`curl7.88.1/8.10.1_*`、`openssl1.1/3.3_sclient`、`ruby3.3_nethttp`、`deno_fetch`、`dart_httpclient`、`erlang_ssl`、`dotnet8_http1/http2`、`wget1.21_bookworm`、`php8.1_streams` | 官方镜像抓到的运行时 | exact / partial |

别名包括 `golang`、`python`、`httpx`、`curl`、`java`、`node`、`bun`、`php`、
`wget`、`perl`、`rust`、`openssl`、`ruby`、`deno`、`dart`、`erlang`、`dotnet`、
`chrome`、`firefox`、`android`、`android7` … `android12`、`nike`、`zalando`、
`ios`、`opera`、`chrome_android`、`safari_ios`、`okhttp_android`。

外部记录用同一套 JSON schema，可读文件或字符串，支持一条记录、数组或
`{"fingerprints":[...]}`，`extends` 表示复用另一个名字的线路设置：

```rust
let profiles = rust_curl_impersonate::fingerprint::load_json_file("my-clients.json")?;
// 或 fingerprint::load_json(text)?;  fingerprint::to_json(&records)?;
```

```json
{
  "name": "my-client",
  "family": "custom",
  "client": "My HTTP client",
  "platform": "linux",
  "fidelity": "close",
  "tls": {
    "ciphers": "TLS_AES_128_GCM_SHA256:TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256",
    "curves": "X25519:P-256",
    "extension_order": "0-10-16-43-51",
    "alpn": ["h2", "http/1.1"],
    "cert_compression": "brotli",
    "record_size_limit": 16385,
    "delegated_credentials": "ecdsa_secp256r1_sha256:ecdsa_secp384r1_sha384"
  },
  "http2": { "settings": "2:0;4:4194304", "pseudo_order": "a,m,p,s", "window_update": 1048576 },
  "headers": [["user-agent", "my-client/1.0"]]
}
```

`validate()` 会在不联网的情况下检查字段，非法 ALPN、TLS 版本、扩展 id、
key share 都会报错。别名只改元数据，线路设置始终来自被指向的记录。

### 记录从哪来

每条记录的 `source` 都指向产生它的那份原始回显（如
`tls.peet.ws capture, tools/capture/raw/chromium157.json`）。
`tools/gen_fingerprints.py` 只读 `tools/capture/raw/` 下的抓包，重跑即可得到
同一份库。`python3 -I tools/audit_provenance.py` 报告 **243 条基础记录、
0 个问题**，243 条全部与各自抓包核对，所有别名都解析到抓包记录或预置。
31 条记录来自本地 socket 而非服务端，记录里已注明。逐条审计见
`goal-evidence/real-provenance.txt`。

同一语言的不同版本会发出不同的 ClientHello，光靠本机装的版本覆盖不到。
`tools/capture/docker_capture.sh` 用官方镜像补齐：Go 1.19–1.26、Node 18/20/24
（OpenSSL 3.5 的 X25519MLKEM768 + ML-DSA）、Python 3.8–3.13、Java 8
`HttpsURLConnection` 与 Java 11/17 两种栈、curl 7.88.1（OpenSSL 1.1.1）与
8.10.1、OpenSSL `s_client` 1.1.1w/3.1/3.3、PHP 7.4/8.1/8.2 的 stream 流、
Ruby 3.3 `Net::HTTP`、Deno（rustls）、Dart `dart:io`、Erlang/OTP 27 `ssl`、
.NET 8 `HttpClient`（HTTP/1.1 与 HTTP/2 各一条）、Debian bookworm 的 GnuTLS
wget。镜像里跑的是上游运行时本身，抓到的就是生产服务端会看到的 ClientHello；
`Capture8.java` 是 Java 8 专用抓包程序，状态行写 stderr 以免混进 JSON，
`dotnet_capture.cs` 用显式 `VersionPolicy` 请求 h2 或 h1。

抓包来自 `tools/capture/capture.sh`，逐客户端重新抓：浏览器分别由
`chromium_capture.py`（headless `--dump-dom`，可传第二个参数指定任意官方构建
如 Chrome for Testing）和 `firefox_capture.py`（geckodriver + JSON 查看器的
Raw Data 标签）产生，全部 tls-client 记录由 `tlsclient_capture/` 里的小 Go
程序按 `tls-client` 的 ClientHello 定义发出，uTLS 记录由 `utls_capture/` 用
`UTLSIdToSpec` 拆出 spec 后经 `HelloCustom` 发出，本机没有的运行时版本由
`docker_capture.sh` 在官方镜像里跑（与 `capture.sh` 分开，避免每次全量抓包都
拉镜像）。`tools/compare_echo.py` 对比回显与抓包，`tools/check_subset.py`
校验可发送子集。httpx 的 h2 抓包需要 `h2`，用 `CAPTURE_PYTHON` 指向带该模块
的解释器。

Chrome 157 及以上的记录来自真实浏览器进程，不是手写或改版本号：Chrome 157
取自 Chrome for Testing 的 Stable 通道（157.0.8103.78），Chrome 158/159 取自
Google 官方的 **Chrome for Testing**（Beta/Dev 通道构建），Chrome 160 取自
其 **Canary** 通道（160.0.8167.0），Firefox 159–162 取自 Mozilla 官方 Snap 的
stable/candidate/beta/edge 通道（159.0.1 / 160.0 / 161.0b1 / 162.0a1）。每个
版本都跑一次真实请求，从回显服务取回浏览器实际发出的 ClientHello。
`tools/compare_echo.py` 对每条新记录做线上对比：Firefox 159–162 的 TLS 结构
与 JA4 与抓包完全一致；Chrome 的扩展 4832（server padding request）、ML-DSA
签名算法和 signature_algorithms 的 GREASE 现在都能发出去——vendored `btls-sys`
自带的 BoringSSL 补丁让默认构建就具备这些能力（见下文）。
`pre_shared_key` 仍只在有缓存 ticket 时发送。Chrome 160 还带一份 HTTP/3
指纹：用同一份二进制开 `--enable-quic` 连 `quic.nginx.org`，从 NetLog 取出
真实发出的 QUIC 传输参数与 H3 SETTINGS 写入记录的 `http3` 块，
`cargo run --example h3probe -- chrome160 quic.nginx.org /` 实测返回
`x-quic: h3`（证据 `goal-evidence/chrome160-http3.txt`）。

Chromium 与 Firefox 记录比 48 个 curl-impersonate 预置（止于 Chrome 152 /
Firefox 155）更新。Chromium 每次连接都会重排扩展列表，记录里的
`extension_order` 只是抓包得到的集合，`permute_extensions` 打开后由 BoringSSL
逐次随机排列；Firefox 的顺序固定，按原样发送。

### 复现一次抓包

`cargo run --example echo <记录名>` 对 `tls.peet.ws` 实测每条记录：HTTP/2
SETTINGS、WINDOW_UPDATE、伪头顺序、普通头顺序、HTTP/1.1 请求头、ALPN、
cipher/曲线/签名算法的相对顺序、扩展集合、key share 全部与抓包一致
（Chromium 的扩展顺序每次连接随机重排，其余记录按抓包顺序）；剩余差异只有
BoringSSL 发不出的字段，并逐条写进记录的 `deviations`。已存档的全库报告
（`goal-evidence/full-library.txt` 生成于最近一次扩展之前，当时库里有 195 条
记录）汇总是 identical 94/195、JA4 相同 98/195、可发送子集 162/195。
`tools/library_report.py` 重新生成整张表。最新记录的线上验证见
`goal-evidence/real-versions-echo.txt` 与 `goal-evidence/latest-chrome.txt`；
Chrome 160 的线上 JA4 为 `t13d1517h2_8daaf6152771_dcad5a053991`，抓包是
`t13d1518h2_8daaf6152771_4980c97edce0`。

34 条 `utls_` 记录中 23 条的扩展集合/顺序、cipher、曲线、签名算法和 JA4 与
抓包逐项相同。其余差异都在 `deviations` 里：Chrome 58/62/70 与 360 11.0 的
BoringSSL ChannelID 扩展 30032 发不出；360 7.5 还带旧 ChannelID 30031、
RC4/DHE-DSS cipher 和 DSA 签名算法，且抓包没有 BoringSSL 必发的 EMS 扩展，
记录为 `partial`；Chrome 115/120 PQ 的 X25519Kyber768 key share 发不出，
记录为 `close`。

53 条 `tlsclient_` 记录中 48 条的实测 JA4 与抓包完全相同。4 条不同：
`tlsclient_chrome146/150/152` 发出的扩展 51764 与 ML-DSA 签名算法 BoringSSL
不支持；`tlsclient_cloudflare` 的 TLS 1.2 cipher 与 `encrypt_then_mac` 发不出，
记录是 `partial`。若干 `tlsclient_firefox*` 记录的 JA4 相同，但抓包带 6 个
PRIORITY 帧，实测没有，fidelity 因此是 `close`。

十七个移动端/Opera 记录中有十五个的实测 JA4 与抓包完全相同，包括
`android_okhttp10/11/12/13` `t13d1513h2_8daaf6152771_eca864cca44a`、
`android_zalando` `t13d1514h2_8daaf6152771_43ade6aba3df`、`ios_safari18_5`
`t13d2014h2_a09f3c656075_e42f34c56612` 与 `ios_safari26`
`t13d2013h2_a09f3c656075_7f0f34a4126d`。其余仍是能力边界：
`android_confirmed2` 的 padding 扩展只在 hello 为 256–511 字节时出现；
`android_okhttp7` 的两个 SHA-224 签名算法发不出；`android_nike` 只 GREASE
key share，而 BoringSSL 的 GREASE 开关会同时搅动 cipher、曲线、版本、key share
与扩展。

传输层只在记录本身带 `accept-encoding` 时才发它。抓包里没有该头的客户端
（curl、JDK `HttpClient`、Node `http2`、`HttpsURLConnection`、Node `https`）
会关掉自动解压。ALPN 也原样发送：没有 ALPN 的客户端不会因为 HTTP/1.1 偏好
而补上 `http/1.1`，`h2` 客户端保留 `h2,http/1.1` 两个。

## BoringSSL 补丁：与浏览器完全一致的握手

Chrome 153 起（以及部分更早的构建）的 ClientHello 含三项标准 BoringSSL 发不出的东西：

| 项 | 说明 |
|---|---|
| 扩展 4832 | Chromium 私有的 server padding request，上游没有 |
| `mldsa44/65/87` | ML-DSA 签名算法，BoringSSL 里没有对应的名字 |
| signature_algorithms GREASE | BoringSSL 默认拒绝未知 code point |

此外，Chrome 58–70 会发出已废弃的 ChannelID 扩展（30032，空负载）；Chromium
只在 ClientHello 落在 256–511 字节窗口时才带 padding（扩展 21），落在窗口外的
抓包没有 padding，标准 BoringSSL 同样表达不了。

把上述能力全加上的补丁（约 120 行）收在 vendored 的 `btls-sys` 里：
`vendor/btls-sys/patches/boringssl-chrome-extensions.patch`，**每次 `cargo build`
都会自动应用**——CI、发布压缩包与下游 `path`/`git` 依赖链接的都是这份能发
Chrome 全部扩展的 BoringSSL。不需要先跑脚本、也不需要设环境变量：

```bash
cargo build --release --example echo
target/release/examples/echo chrome160 https://tls.peet.ws/api/all
```

`echo chrome160` 报出的就是抓包的 JA4 与签名算法：

```
ours: t13d1518h2_8daaf6152771_4980c97edce0
cap : t13d1518h2_8daaf6152771_4980c97edce0
18 个非 GREASE 扩展，签名算法相同
(GREASE 0x2a2a + 三个 ML-DSA + 八个 ECDSA/RSA)，Akamai h2 相同
```

`scripts/boringssl/chrome4832.patch` 是同一份 diff 的独立文件，
`scripts/boringssl/build.sh` 复现它要应用的源码树（用来证明它仍能干净地应用）。
这两样是给出**用原版 crates.io btls-sys** 的项目准备的：
`eval "$(scripts/boringssl/build.sh --env)"` 导出的 `BORING_BSSL_*` 变量
btls-sys 会读取，本 crate 的 `build.rs` 再从生成的 bindings 里探测那个符号。
拿不到时按 `cfg(chrome_extensions)` 关闭编译，扩展 4832 只是不发，且记录的
`deviations` 会写明这一项，而不是继续标 `exact`。证据见
`goal-evidence/4832-gap-closed.txt`、`goal-evidence/echo-patched/`。

## 传输层表达不了的字段

`profile::deviation` 按预置列出仍然发不出的字段：

- **只丢掉三个 ML-DSA 签名算法**（Chrome 150 起的预设把它们放在签名算法列表
  开头，BoringSSL 拒绝这三个名字）。其余签名算法全部保留。
- **X448、ffdhe4096+ 与 brainpool** 组不在 BoringSSL 的组表里，所以部分 Python、
  Go 与 OpenSSL 系记录是 `close` 或 `partial`。
- **真实 ECH 需要调用方提供 ECHConfig**：`ech_config()` 与 `ech_config` 选项接收
  序列化的 `ECHConfigList`（HTTPS DNS 记录里 `ech=` 的值，base64 解码后），发出
  真正加密的 ClientHello；不给时仍发随机长度的 GREASE 占位。本库不替调用方去查
  这条 `ech=`，由调用方（或它的 DoH 层）查到后传入。HTTP/3 路径同样发真实 ECH：
  句柄的 `ech_config` 与逐请求的 `ech_config` 都会到达 QUIC 握手（BoringSSL 把
  列表装到 QUIC 的 `SSL` 上），outer SNI 同样是配置里的 public name；不是
  `ECHConfigList` 的列表在绑定端点时就会报错。
- **`pre_shared_key`** 只在续连、有缓存 ticket 时发送。
- **`signature_algorithms_cert`、`status_request_v2`、`encrypt_then_mac`** 以及
  OpenSSL 系的 RC4/DHE-DSS/CCM 套件都不发送。
- **Node 的 `:authority` 端口**：抓包带默认 `:443`，传输层省略默认端口。Node
  HTTP/2 的空 SETTINGS 帧发不出，用 `INITIAL_WINDOW_SIZE=65535` 近似。
  Firefox 102–123 的抓包在 HEADERS 前有 6 个 RFC 7540 PRIORITY 帧，传输层不发。
- **padding (21)**：vendored 补丁按抓包的实测长度固定它（含 `omit`），记录保持
  抓包形状。只有换成原版 BoringSSL 的构建才退回 256–511 字节法则，记录的
  `deviations` 会写明这一项。
- **HTTP/3** 由 `Client::http3_get` / `Client::http3_request` 发送。第一个 Initial 的包号由预设策略决定：
  Chrome 145/146/150 为 1，Firefox 147 的 `-1` 落在 1..=1024。`15:AUTO` 的源
  连接 ID 与头部 Source Connection ID 是同一串字节。`active_connection_id_limit`
  （0x0e）按预设值通告，quinn 的连接 ID 队列同步扩容（Firefox 147 通告 8，
  Safari 270 通告 64）。句柄的 `timeout`、`insecure`/`ca_pem`、`interface`
  和 `max_filesize` 与响应 `trailers` 都作用于 QUIC 路径：一个只收 UDP 不回应的
  对端会在时限内报超时，而不是挂死。

## 已验证

`cargo run --example echo <目标>` 向 `https://tls.peet.ws/api/all` 发一次请求，
回显的握手与预设一致：

| 预设 | 回显检查 |
|---|---|
| `chrome150` | JA4 `t13d1516h2`，首个 cipher 为 GREASE，曲线 `X25519MLKEM768:X25519:P-256:P-384`，扩展 65037（ECH）、17613（ALPS 新 codepoint）与 Chrome 的 `m,a,s,p` 伪头顺序，HTTP/2 SETTINGS `1:65536;2:0;4:6291456;6:262144`。UA `Chrome/150.0.0.0` |
| `firefox133` | 扩展顺序 `0-23-65281-10-11-35-16-5-34-51-43-13-45-28-27-65037` 逐项一致，包括 delegated credentials (34)、record_size_limit (28) 与 compress_certificate (27)；曲线含 `X25519MLKEM768`、`P-521`、`ffdhe2048`、`ffdhe3072`；HTTP/2 SETTINGS `1:65536;2:0;4:131072;5:16384`，伪头 `m,p,a,s` |
| `safari180` | HTTP/2 SETTINGS `2:0;3:100;4:2097152;8:1;9:1`，含 `ENABLE_CONNECT_PROTOCOL` 与 `NO_RFC7540_PRIORITIES`，伪头 `m,s,a,p`，曲线 `X25519:P-256:P-384:P-521` |

下游项目不需要任何 `[patch.crates-io]`：已用独立的 path 消费者与 git 消费者
实测，两者都发真实请求并回显预置的 JA4 与 Akamai 指纹
（`goal-evidence/external-consumers.txt`）。

### 每条记录、每个扩展、每次构建

点测找不到只藏在某一条记录扩展列表里的缺口。发布出去的那个回归（Chrome 153 的
4832）表现就是一条 JA4 里少一个 id、别的什么都看不出来，所以现在门禁**全量扫**：

| 门禁 | 何时跑 | 抓什么 |
|---|---|---|
| `tests/extensions.rs::every_record_reproduces_its_captures_extension_set` | `cargo test` | 为**每条**记录开本地 socket，读真实 ClientHello，逐扩展与抓包比对；构建丢了某个扩展时按记录名 + 扩展 id 失败 |
| `REQUIRED_EXTENSIONS`（同文件） | `cargo test` | 4832 / 30032 / 51764 即使 `deviations` 说发不了也必须上线；该清单被断言等于"声明了这些 id 的记录集合"，不会漏加 |
| `python3 -I tools/check_extensions.py` | CI + 发布 | 抓包里有、记录既没声明也没解释的扩展——"新 Chrome 版本加了东西"的信号 |
| `python3 -I tools/check_regression_baseline.py` | CI + 发布 | 记录声明形状的任何静默漂移，逐字段对照 `tools/regression-baseline.json` |
| `python3 -I tools/capture/check_new_versions.py` | 定时 | 官方 Chrome for Testing / Firefox 列表里比库更新的版本，并给出抓包命令 |
| `python3 -I tools/check_escape_hatches.py` | CI + 发布 | 豁免清单（必须发的 id、抓包差异白名单、生成器的可发集合）不显式 `--update` 就不能增长 |
| `python3 -I tools/test_check_extensions.py` | CI + 发布 | 用改坏的数据证明上面每道门禁确实会失败 |

## 其他语言

仓库内的 `bindings/ffi` 把本 crate 暴露成 C ABI 共享库（`cdylib` + `rci.h`），
Python/Node/Go/Java/C++ 等都可以直接链接。ABI 版本为 **14**，共 **73 个函数**——
封装作者按图索骥的逐函数完整参考是 [docs/guides/native-api.md](docs/guides/native-api.md)，
它由 `rci.h`、`abi-lock.json`、`abi-shapes.json` 与 Rust 文档注释生成，CI 保证不落后。

| 分组 | 函数 |
|---|---|
| 库信息 | `rci_version()`、`rci_targets()`、`rci_profiles()`、`rci_profile_info(profile)`、`rci_option_keys()` |
| 库目录（ABI 12） | `rci_libraries()`、`rci_library_records(library)`、`rci_library_version(library, version)`、`rci_client_new_from_pool(library, rule, min_version, max_version)` |
| provider（ABI 12） | `rci_provider_list()`、`rci_provider_remove(id)`、`rci_provider_refresh()`、`rci_provider_of(name)` |
| 句柄 | `rci_client_new(profile)`、`rci_client_new_with_options(profile, json)`、`rci_client_free(handle)`、`rci_client_profile(handle)`、`rci_last_error()` |
| 请求 | `rci_request(handle, method, url, body, len)`、`rci_request_with(...)`、`rci_request_with_options(...)`、`rci_request_stream(...)`、`rci_get(profile, url)`、`rci_http3_get(profile, addr, host, path)` |
| 流式上传、后台任务 | `rci_request_upload(handle, method, url, options_json, read, userdata)`、`rci_request_start(...)`、`rci_request_poll(job)`、`rci_request_job_free(job)` |
| 写 cookie jar | `rci_client_set_cookie(handle, cookie_json)`、`rci_client_delete_cookies(handle, selector_json)`、`rci_cookie_header(handle, url, options_json)` |
| WebSocket 帧 | `rci_websocket_send_kind(handle, payload, len, kind_json)`、`rci_websocket_close_with(handle, code, reason)`；`rci_websocket_recv` 现在带回 close code/reason |
| WebSocket | `rci_websocket_open(handle, url, headers_json)`、`rci_websocket_send(handle, payload, len, binary)`、`rci_websocket_recv(handle)`、`rci_websocket_close(handle)` |
| 内省 | `rci_client_last_headers(handle)`、`rci_client_activity(handle)`、`rci_client_cookies(handle)`、`rci_client_options(handle)`、`rci_client_direct_queries(handle)` |
| FTP / FTPS | `rci_ftp_get(profile, url, user, password, ca_pem)`——用该预置的 ClientHello 在控制通道与数据通道上下载文件（`ftp://` 明文、`ftps://` 隐式 TLS、`ftpes://` 显式 TLS） |
| 非 HTTP 协议 | `rci_protocol_run(profile, url, action_json, ca_pem)`——`smtp(s)://`、`imap(s)://`、`pop3(s)://`、`ldap(s)://`、`mqtt(s)://`、`rtsp(s)://`（STARTTLS 或隐式 TLS）；以及 `rci_tls_connect`/`_read`/`_write`/`_shutdown`/`_free` 供自定义协议 |
| 自定义 target（ABI 14） | `rci_profile_install(document)`、`rci_profile_register(name, base)`、`rci_profile_headers_after_negotiation(profile, http3)` |
| 协议会话（ABI 14） | `rci_session_open(profile, kind, url, options_json)`、`rci_session_send`、`rci_session_send_nl`、`rci_session_recv`、`rci_session_take`、`rci_session_take_line`、`rci_session_starttls(session, sni)`、`rci_session_close(session)`——SMTP/IMAP/POP3/LDAP/MQTT/RTSP 跨调用保持连接，支持中途 STARTTLS |
| 握手结果（ABI 14） | `rci_tls_info(stream)`——版本、ALPN、cipher、SNI、证书校验结果与对端证书/证书链 SHA-256 |
| 注册与内存 | `rci_load_fingerprints(json)`、`rci_string_free(text)` |

响应是 JSON 对象（`status`、`version`、`url`、`headers`、`body`、`body_is_text`）。ABI 13 让
`rci_request`、`rci_request_with`、`rci_request_upload` 也带回
`rci_request_with_options` 早已有的统计键（`ok`、`reason`、`elapsed_ms`、
`download_size`、`upload_size`、`header_size`、`response_size`、
`redirect_count`、对端/本机地址、`trailers`），流式入口也带
`elapsed_ms`/尺寸/`redirect_count` 六个键，所有入口共用一个响应形状。
非 UTF-8 的 body 以**小写十六进制**返回、`body_is_text: false`，保证二进制字节不丢。
错误是 `{"error":"..."}`。所有调用阻塞；一个线程复用一个句柄，别在热循环里用
`rci_get`。返回的字符串归库所有，必须 `rci_string_free`；句柄用 `rci_client_free`。

每个 release 归档都带 9 套现成封装，各自带测试：`python/rci_bindings.py`
（ctypes，加载时读 `rci.h` 套用头文件里的全部签名；另带 `Job`、`AsyncClient`、`WebSocket` 与 `stream()`）、`java/`（独立 Maven 工程，JNA，
23 个 JUnit 测试）、`go/`（cgo，23 个测试）、`node/rci.js`（koffi，26 项检查）、
`php/rci.php`（PHP 7.4+ FFI，45 项检查）、`include/rci.hpp`（header-only
C++17，47 项检查）、`ruby/rci.rb`（Fiddle，55 项检查）、`csharp/Rci.cs`
（P/Invoke，53 项检查）、`dart/lib/rci.dart`（`dart:ffi` + `package:ffi`，
43 项检查）。全部在 CI 里对离线测试服务器跑通。函数级细节见
[bindings/ffi/README.md](bindings/ffi/README.md)；逐语言接法见
[docs/guides/embedding.md](docs/guides/embedding.md)；在本库之上写封装见
[docs/guides/wrapper-guide.md](docs/guides/wrapper-guide.md)。

## 给 AI agent

入口是一个 URL：
**<https://any-requests.github.io/any-requests-rust-curl-impersonate/agent.md>**
（机器可读版：<https://any-requests.github.io/any-requests-rust-curl-impersonate/agent.openapi.yaml>）。
它把 C ABI 契约、每种语言的操作步骤、可下载的封装文件和验证方法收在一处，
所有链接都不需要登录。同一份 skill 也发布成站点上的插件市场，一条命令就能装：

```sh
claude plugin marketplace add https://any-requests.github.io/any-requests-rust-curl-impersonate/.claude-plugin/marketplace.json
claude plugin install rust-curl-impersonate-native@any-requests-rust-curl-impersonate
```

装好后 agent 会自己按目标平台下载归档、校验 ABI、从头文件生成声明、复用现成
封装，并用真实指纹证明接入成功。也可以改用 skill 仓库的 git 源：

```sh
claude plugin marketplace add any-requests/any-requests-rust-curl-impersonate-skills
claude plugin install rust-curl-impersonate-native@any-requests-rust-curl-impersonate-skills
```

## 与参考项目的覆盖对比

参考项目 [lexiforest/curl-impersonate](https://github.com/lexiforest/curl-impersonate)
2.3.0 的 47 个浏览器 target 全部覆盖（本仓库的 `TARGETS` 有 48 个，多一个
`okhttp4_android`），10 个 HTTP/3 专用指纹一一对应，TLS/HTTP2/HTTP3 的可控字段
均有对应方法。实质缺口只剩 curl 的非 HTTP 协议族（真实 ECH 已可通过
`ech_config()` 配置，`ech=` 的查询交给调用方）。参考项目的 curl 命令行、
libcurl C ABI、预编译二进制与官方
Python/Node 绑定属于交付形态，不在本仓库内置——这里的 C ABI 共享库承担了
对应的角色。逐项矩阵见 [docs/audits/reference-coverage.md](docs/audits/reference-coverage.md)。

## 构建、测试、发布

```bash
cargo test --workspace
cargo run --example echo chrome150                          # TLS + HTTP/2 实测
cargo run --example h3probe -- chrome160 quic.nginx.org /   # HTTP/3 实测
```

`h3probe` 的第一个参数可以是 `TARGETS` 里任意预设，或带 `http3` 块的记录
（如 `chrome160`）；都走 `Profile::find`。成功时打印 `x-quic: h3` 与 body 长度。
`quic.nginx.org` 按源 IP 限流，连续请求可能看到 `260 H3_REQUEST_REJECTED` 或
八秒静默；隔几十秒重试即可。`wreq` 在编译期构建 BoringSSL，第一次构建需要
C 编译器与 cmake，耗时几分钟。

仓库自带两条 GitHub Actions 流程：

- **CI**（`.github/workflows/ci.yml`）：在 Linux 上跑 `cargo test --workspace`，
  外加 rustfmt、`scripts/check_structure.py`（模块图与每文件预算）、
  `clippy -D warnings`、`tools/audit_provenance.py`（每条记录对照抓包）与
  agent 入口检查；另一个 job 跑行覆盖门禁（`scripts/coverage.sh`）；再一个
  构建只写 path 依赖、不写 `[patch.crates-io]` 的外部消费者并运行；再一个跑
  Ruby、C# 与 Dart 封装；最后一个校验声明的每个 `rci_*` 函数都从 cdylib 导出，
  并把 cdylib 加载进 Python 对本地 HTTP 服务跑冒烟。
- **Release**（`.github/workflows/release.yml`）：推送 `v*` tag（或手动触发）
  后按矩阵构建 C ABI 动态库与静态库、以及 `echo` 冒烟程序，覆盖 18 个目标——
  Linux glibc（x86_64/aarch64/armv7/i686）、Linux musl（x86_64/aarch64）、
  macOS（x86_64/arm64）、Windows（x86_64/arm64/i686）、Android（arm64-v8a、
  armeabi-v7a、x86_64、x86）与 iOS（arm64、模拟器 arm64/x86_64）——打成
  `rust-curl-impersonate-ffi-<version>-<target>.tar.gz`（Windows 为 `.zip`，
  内含 `lib/`、`include/rci.h`、`bin/echo`、LICENSE 与绑定 README），汇总
  `SHA256SUMS` 后发布；所有目标都构建成功才发布。最新为 `v0.7.0`：
  <https://github.com/any-requests/any-requests-rust-curl-impersonate/releases>。

本地复现某个平台的产物：

```bash
cargo build --release -p any-requests-rust-curl-impersonate --example echo --target <triple>
cargo build --release -p rust-curl-impersonate-ffi --target <triple>
python3 -I scripts/package_artifact.py --target <triple> --version 0.7.0 --out dist
```

BoringSSL 由 `btls-sys` 在编译期用 CMake 构建，因此每个目标都需要对应的
C/C++ 工具链：Linux aarch64 用 `gcc/g++-aarch64-linux-gnu`，Linux musl 用 Zig
（`zig cc`/`zig c++`，关闭 `crt-static`），Android 用 NDK，macOS/Windows 用
各自的原生工具链。

**下游怎么用**：Rust 项目直接 `rust-curl-impersonate = { path = "..." }` 或
`{ git = "https://github.com/any-requests/any-requests-rust-curl-impersonate" }`，不需要
任何 patch 或额外 vendor 配置；其他语言直接下载对应平台的 release 压缩包，链接
`lib/` 里的库并 `#include "rci.h"`。crates.io 发布是另一回事：registry 不接受
path 依赖，届时需要把 `vendor/` 下的修改上游化；GitHub Releases 的二进制分发
不受影响。

## 关于文档

本 README 的英文版是 [README.md](README.md)。更深的文档目前以中文写成：
[docs/design/architecture.md](docs/design/architecture.md)（模块划分、每文件 900 行产品代码预算、
唯一允许的模块环）、[docs/guides/testing.md](docs/guides/testing.md)（覆盖率门禁与分母口径）、
[docs/guides/embedding.md](docs/guides/embedding.md)（各语言如何调用 C ABI）、
[docs/guides/wrapper-guide.md](docs/guides/wrapper-guide.md)（如何在本库之上写封装）、
[docs/design/provider-protocol.md](docs/design/provider-protocol.md)（扩展契约）与
[docs/audits/reference-coverage.md](docs/audits/reference-coverage.md)（与 curl-impersonate 的矩阵）。全部文档的索引在 [docs/README.md](docs/README.md)，
版本号与发版流程见 [docs/ops/versioning-and-releases.md](docs/ops/versioning-and-releases.md)。

## 许可证

MIT。`btls-sys` 构建的 BoringSSL 源码树保留其自身许可证；
`scripts/boringssl/` 里的补丁与本仓库其余部分一样是 MIT。
