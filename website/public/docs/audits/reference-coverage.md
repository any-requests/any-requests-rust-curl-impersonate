# 与参考项目 curl-impersonate 的功能覆盖对比

参考对象：[lexiforest/curl-impersonate](https://github.com/lexiforest/curl-impersonate) 2.3.0
（基于 curl 8.23.0），README 列出的 47 个浏览器 target、TLS/HTTP2/HTTP3 指纹与
配套工具链。

结论先说：**指纹能力已经完整覆盖并超出；HTTP 客户端能力覆盖爬虫需要的部分；
参考项目的交付形态（curl CLI、libcurl C ABI、预编译二进制、官方 Python/Node
绑定）不是本仓库内置的，本轮补了 C ABI 共享库骨架，其余需要按第 4 节自己封装。**

## 1. 浏览器 target

| 项目 | 参考项目 | 本仓库 |
|---|---|---|
| target 数量 | README 表 47 个 | `TARGETS` 48 个 |
| 缺失 | — | 无（参考项目的 47 个全部存在） |
| 额外 | — | `okhttp4_android` |
| HTTP/3 专用指纹 | 10 个：chrome145/146/150/151/151_macos/152/152_macos、firefox147、safari270/270_ios | 同名 10 个函数 `http3_profile_*`，完全对应 |
| 指纹数据来源 | 浏览器实测签名库 | 48 个预置 + 243 条独立真实抓包（含 Chromium 157、Chrome 158/159/160、Firefox 159–162 等参考项目尚未收录的版本）；Chrome 160 另有 NetLog 实测的 HTTP/3 传输参数与 SETTINGS |

## 2. 指纹字段

参考项目为了仿真浏览器，需要控制的每一类线上字节在本仓库都有对应的
`ClientBuilder` 方法或记录字段：

| 类别 | 参考项目能力 | 本仓库 |
|---|---|---|
| TLS cipher 顺序 | ✅ | `cipher_list()`、记录 `tls.ciphers` |
| 曲线 / key share | ✅ | `key_shares()`、`key_shares_limit()`、记录 `tls.curves` |
| 签名算法 | ✅ | `sigalgs()`、记录 `tls.sigalgs` |
| 扩展顺序 | ✅ | `extension_order()`、`permute_extensions()` |
| TLS GREASE 开关 | ✅ | `grease()` |
| ALPS（17513/17613） | ✅ | `enable_alps()`、`new_alps_codepoint()` |
| ECH | 支持配置真实 ECHConfig | ✅ `ech_config()`（Rust）、`options_json.ech_config`（base64 ECHConfigList，句柄与逐请求）：经 `vendor/wreq` 的 `TlsOptions::ech_config_list` 调 BoringSSL `SSL_set1_ech_config_list`，发真实 outer/inner ClientHello；未提供时仍按预设发 ECH grease |
| 证书压缩 | ✅ | `cert_compression()` |
| session ticket / OCSP / SCT | ✅ | `session_ticket()`、`status_request()`、`signed_cert_timestamps()` |
| delegated credentials | ✅ | `delegated_credentials()` |
| record_size_limit | ✅ | `record_size_limit()` |
| 信任锚 / 证书校验 | ✅ | `trust_anchors()`、`key_usage_no_check()` |
| TLS 版本范围 | ✅ | 记录 `min_version`/`max_version` |
| HTTP/2 SETTINGS | ✅ | `http2_settings()`、`http2_initial_window_size()` |
| HTTP/2 WINDOW_UPDATE | ✅ | `http2_window_update()` |
| HTTP/2 伪头顺序 | ✅ | `http2_pseudo_order()` |
| HTTP/2 请求头顺序 | ✅ | `header_order()` |
| Akamai h2 指纹（优先级帧） | ✅ | `http2_no_priority()`、`stream_exclusive()`、记录 `priority_frames` |
| HTTP/3 SETTINGS | ✅ | `http3_settings()` |
| HTTP/3 伪头/头顺序 | ✅ | `http3_pseudo_order()`、`http3_header_order()` |
| QUIC 传输参数 / CID 长度 / 初始包号 | ✅ | `quic_transport_parameters()`、`quic_cid()`、`initial_packet_number()`；`active_connection_id_limit` 按预设值通告，quinn 的 CID 队列同步扩容（Firefox 8 / Safari 64） |
| HTTP/3 曲线与签名算法 | ✅ | `http3_curves()`、`http3_sigalgs()` |

Chrome 156+ 抓包里的扩展 51764（draft-ietf-tls-trust-anchors）现在按原始标识符列表发送：
`gen_fingerprints.py` 从扩展数据里取出列表，记录写入 `tls.trust_anchors`，emulation
通过 BoringSSL 的 `SSL_set1_requested_trust_anchors` 发出。扩展 4832（server padding
request）、空负载 ChannelID（30032）、精确长度的 padding（21）与 ML-DSA/签名算法
GREASE 由 `vendor/btls-sys` 自带的一份 BoringSSL 补丁实现，**每次 `cargo build`
都会应用**；它们已经在 chrome153–160、chromium157、tlsclient_chrome152 与
utls_chrome58/62/70 的记录上实测发出，JA4 与抓包一致。

**真实 ECH** 现在可配置：`ech_config(<ECHConfigList>)` / `options_json.ech_config`
（base64）把 DNS HTTPS 记录里的 `ech=` 列表交给 BoringSSL 的
`SSL_set1_ech_config_list`，ClientHello 的 outer SNI 变成配置里的 public name，
inner ClientHello 加密发送；服务端接受与否可以用 BoringSSL 的 `ech_accepted()`
观察。未提供配置时行为不变，仍按预设发 ECH grease。本仓库不自动查询 HTTPS
记录里的 ECHConfig，调用方（或绑定的 DoH 层）拿到 `ech=` 后传入即可。HTTP/3
路径同样发真实 ECH：句柄与逐请求的 `ech_config` 都装到 QUIC 的 `SSL` 上，
outer SNI 是配置里的 public name，服务端接受与否可用 `ech_accepted()` 观察；
不是 `ECHConfigList` 的列表在绑定端点时报错，而不是静默退回 grease。

## 3. HTTP 客户端能力

参考项目是 curl 的补丁版，天然继承 curl 的全部协议（FTP、SMTP、TELNET 等）。
本仓库只做 HTTP 栈，覆盖爬虫需要的部分：

| 能力 | 状态 |
|---|---|
| HTTP/1.1 | ✅ |
| HTTP/2 | ✅ |
| HTTP/3（QUIC 指纹：传输参数、CID 长度、初始包号） | ✅ 指纹；❌ 0-RTT：QUIC 的早期密钥/会话恢复未实现，每次连接都是完整握手。`timeout_ms`/`max_filesize`/`insecure`/`ca_pem`/`interface` 与响应 `trailers` 都作用于 QUIC 路径；QPACK **动态表解码**已支持（预置通告的 `1:` 容量对应的 INSERT 会喂进每连接的 `QpackState`），编码仍只用静态表 |
| WebSocket（permessage-deflate） | ✅ 握手头可逐条覆盖：`ClientBuilder::ws_header`/`ws_header_order` 与 `options_json.ws_header` 在预设握手头之上合并（同名替换、空值删除、其余追加），`rci_websocket_open_with_options` 连接级 `headers`/`header_order` 再叠一层；`ws_disable_ticket`/`ws_cert_compression` 同理 |
| gzip / deflate / brotli / zstd | ✅ |
| cookie 存储、逐条 `Cookie` 头拆分 | ✅ |
| 重定向与重定向历史 | ✅ |
| 代理、SOCKS5（含 HTTP/3 over UDP ASSOCIATE） | ✅ |
| 代理认证 | ✅ `proxy_auth`（句柄与逐请求）、代理 URL userinfo、`CURLOPT_PROXYUSERPWD`/`PROXYUSERNAME`/`PROXYPASSWORD` |
| 按 scheme/主机选择代理（curl_cffi `proxies=`） | ✅ `proxies` 映射：URL scheme 条目 → `all` → `scheme://host`/`all://host` 覆盖；逐请求映射替换句柄映射 |
| HTTP/3 代理 | ✅ SOCKS5 UDP ASSOCIATE（句柄/逐请求的 `proxy` 与 `proxies` 都应用）；HTTP 代理与 `proxy_auth` 明确报错 |
| 超时、连接池空闲数 | ✅ |
| multipart（WebKit/Firefox 边界） | ✅ |
| JSON、流式响应 | ✅（wreq 特性） |
| 自定义 DNS（`dns=`、`doh_url=`）/ 直连查询 | ✅（自定义服务器与 DoH 走内置解析器；`lookup_origin`、`direct_queries` 查看查询） |
| 非 HTTP 协议 | curl 的全部协议未内置，但爬虫需要的这些实现了：**FTP/FTPS**（`rci_ftp_get`，含显式 FTPS）与 **SMTP/IMAP/POP3/LDAP/MQTT/RTSP**（`rci_protocol_run`，STARTTLS 或隐式 TLS）都跑预置的 ClientHello；其余协议（TELNET/DICT 等）用 **ABI 6 的 `rci_tls_*`** 在裸 socket 上跑指纹后自行实现。`rci_request` 对非 `http(s)` scheme 仍返回 `unsupported scheme`，不静默降级 |
| curl 配置文件、`--impersonate` 命令行 | ❌ 未提供 CLI |

## 4. 交付形态

| 形态 | 参考项目 | 本仓库 |
|---|---|---|
| 库 | libcurl-impersonate（C ABI） | Rust crate（rlib） |
| 命令行 | `curl-impersonate` + 各浏览器 wrapper 脚本 | 无 bin target；`examples/` 有 8 个演示程序 |
| C ABI 共享库 | ✅ | ✅ `bindings/ffi`（cdylib + `rci.h`，ABI 14：73 个导出函数，覆盖 profile 查询、带选项建客户端、请求头、二进制响应、HTTP/3、活动记录、运行时指纹注册、上传、后台任务、WebSocket、FTP 与 SMTP/IMAP/POP3/LDAP/MQTT/RTSP 等非 HTTP 协议，以及 ABI 14 的自定义 target 注册、协商后头顺序、握手结果和协议长连接会话；CI 校验头文件与导出表一致） |
| 预编译二进制 / CI | ✅ 多平台 release | ✅ `.github/workflows/release.yml`，`v*` tag 产出 18 个平台的 cdylib 与静态库（桌面/服务器目标另附 `echo`）与 `SHA256SUMS` |
| 官方 Python/Node 绑定 | curl_cffi、impers | ✅ `bindings/ffi/python` 含 ctypes 绑定与 **curl_cffi 兼容层**（`from curl_cffi import requests` 一行切换，另一套 Node 绑定在 `bindings/ffi/node`）；ABI 14 是可直接封装的完整接口 |

## 5. 编译与封装状态（实测）

- `cargo build --release`：通过，产出 `librust_curl_impersonate.rlib`（约 7.5 MB）。
- `cargo build --release --examples`：通过，`echo` 等示例是可执行二进制（约 9.9 MB，
  BoringSSL 静态链接）。
- `cargo build -p rust-curl-impersonate-ffi --release`：通过，产出
  `librust_curl_impersonate_ffi.so`（约 9.9 MB），动态导出 52 个 `rci_*` 函数，
  与 `rci.h` 声明逐一对应（CI 与 release 都用 `nm -D`/`dumpbin` 校验）。
- Python `ctypes` 调用 `rci_get("chrome150", "https://tls.peet.ws/api/all")`：
  HTTP 200、`h2`、UA `Chrome/150.0.0.0`、JA4 `t13d1516h2_8daaf6152771_d8a2da3f94cd`、
  Akamai h2 `1:65536;2:0;4:6291456;6:262144|15663105|0|m,a,s,p`。
- `bindings/ffi/python/smoke.py` 对本地服务跑完 ABI v11 的全部函数：
  profile 查询、48 预置 + 库记录枚举、默认与带选项建客户端、GET/POST、
  请求头、非 UTF-8 body 的十六进制回传、`follow_redirects=false` 停在 302、
  错误路径、运行时注册记录（并验证覆盖同名的内置记录生效）。
- Release 归档（18 个平台）内附 `python/demo.py` 与 `USING_THIS_ARCHIVE.md`（源文件是 `bindings/ffi/python/LIBRARY_PATH.md`），解压后设
  `RCI_LIB` 即可直接调用，无需克隆仓库。
- HTTP/3：`rci_http3_get` 对 `quic.nginx.org` 用 chrome152/firefox147/safari270
  实测过 `status 200`、9 个响应头、2523 字节 body。该服务器按源 IP 限流并会间歇
  关流，因此 CI 只把它当 informational；HTTP/3 的响应格式由离线测试
  `tests/abi.rs::http3_response_maps_status_and_pseudo_headers` 守住，握手字段由
  `tests/wire.rs` 解密真实 QUIC Initial 断言。
- 证据：`goal-evidence/binary-and-ffi.txt`。

## 6. 其他语言封装

**可以开始。** 推荐路径：

1. **Python / Node / Go / Java**：通过 `bindings/ffi` 的 C ABI（v11）。Python 用
   `ctypes` 或 `cffi`，Node 用 `ffi-napi`/`koffi`，Go 用 cgo，Java 用 JNA/Panama。
   v11 已覆盖封装所需的全部面：profile 枚举与元数据（family/platform/fidelity/
   deviation/has_http3）、带选项建客户端（超时/代理/默认头/重定向默认跟随/
   cookie 拆分/DNS/DoH/缓存/客户端证书）、逐请求选项（头/参数/JSON/form/
   multipart/auth/重定向/超时/proxy/`proxies`/`proxy_auth`/interface/dns/证书/
   ECH/`curl_options`/`curl_infos`）、二进制安全响应（非 UTF-8 走十六进制）、响应元数据
   （`request`/`request_size`/`redirect_url`/`text`/`encoding`/`cached`/`infos`/
   `debug` 等）、HTTP/3 GET、活动记录（cookie 变更与重定向历史）、运行时注册
   指纹记录。
2. **Rust 绑定框架**：Python 用 PyO3、Node 用 napi-rs、Swift/Kotlin 用 UniFFI，
   直接依赖本 crate，不需要走 C ABI。
3. **C++**：直接 `#include "rci.h"` 链接 `.so`。

封装时必须注意：

- **异步**：本库是 async（Tokio）。C ABI 版本内部自建 runtime 并阻塞调用；
  高性能场景应复用 `RciClient` 句柄（一次建 runtime），不要把 `rci_get` 放进热路径。
- **内存**：所有返回字符串由库分配，必须调用 `rci_string_free`；句柄用
  `rci_client_free`。
- **错误**：统一返回 `{"error": "..."}` JSON；句柄创建失败用 `rci_last_error()`。
- **无需 vendor patch**：本 crate 的 `Cargo.toml` 直接依赖仓库内的
  `vendor/wreq`、`vendor/quinn`、`vendor/quinn-proto`（`vendor/quinn` 也改为
  path 依赖 `vendor/quinn-proto`），不再使用 `[patch.crates-io]`。独立项目用
  path 或 git 依赖指向本仓库即可直接编译，不需要了解或复制任何 patch
  （已用独立 path 消费者与 git 消费者零配置实测：两者都发真实请求，回显的 JA4 与 Akamai 指纹分别是预置的 `t13d1516h2_8daaf6152771_d8a2da3f94cd` 与 `1:65536;2:0;4:6291456;6:262144|15663105|0|m,a,s,p`，证据 `goal-evidence/external-consumers.txt`）。
- **发布到 crates.io 前**：crates.io 不接受 path 依赖，届时需要把 `vendor/`
  下的修改上游化，或改为发布 fork 后引用。GitHub Releases 的二进制分发不受
  此限。
- **交叉编译**：BoringSSL 需要目标平台的 C 工具链；产物约 10 MB/平台（静态链接
  BoringSSL），移动端需按 ABI 分别构建。
