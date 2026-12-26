# 进度

curl-impersonate 里会改变线上字节的伪装字段，已经接到公开的 `Client` 上。TLS 仍通过 wreq / BoringSSL 发出，没有把 BoringSSL 或 curl 的非伪装协议再移植一遍。

`ClientBuilder::build` 走 `Prepared::prepare`。HTTP/2 设置、HTTP/3 配置、cookie 拆分、multipart 边界、初始包号和 SOCKS 选择都从这里读。调用方用 `header`、`http2_initial_window_size`、`proxy_url`、`target_name` 覆盖，不用改 `src/profile/generated.rs`。

- `Client::get` 仍是 HTTP/2，`examples/echo.rs` 可以打 TCP TLS。
- `Client::http3_get` 使用预设的 HTTP/3 SETTINGS、传输参数、连接 ID 长度和初始包号。第一枚 Initial 的包号来自 `initial_packet_number`。`15:AUTO` 的传输参数 `0x0f` 与包头 Source Connection ID 相同。
- `Client::request_cookies` 在 48 个预设上把每个 cookie 拆成一个 `Cookie` 头。
- `Client::multipart` 按预设生成 WebKit 或 Firefox 边界。`okhttp4_android` 没有 `form_boundary`，返回 `None`。
- `Client::websocket_deflate` 提供 `permessage-deflate; client_max_window_bits`。
- HTTP/3 加 `socks5://` 时先做 UDP ASSOCIATE（命令 `0x03`），再把 QUIC 数据报按 RFC 1928 交给中继。
- ML-DSA（`mldsa44`、`mldsa65`、`mldsa87`）仍然是 Chrome 150–152 的显式偏差，没有写死 code point。
- Chrome 99–150 与 Edge 99/101 没有 HTTP/2 伪头顺序，准备结果保持未设置。
- 内置指纹库（`fingerprint`）有 162 条抓包记录和 33 个别名：Go net/http h2/http1、Python requests/urllib/aiohttp/httpx/http.client、libcurl+OpenSSL h2/http1、JDK HttpClient/HttpsURLConnection、Node https/http2/fetch、Bun、Deno、PHP curl/streams、Ruby Net::HTTP、GNU Wget（GnuTLS）、Perl LWP、OpenSSL s_client、Erlang/OTP ssl、Dart dart:io、.NET HttpClient、reqwest+rustls、真实浏览器进程实测的 Chromium 156（本机 Snap）、Chromium 157（Chrome for Testing Stable）、Chrome for Testing 158/159/160（Google 官方 Beta/Dev/Canary 构建）、Firefox 158–162（Mozilla 官方 Snap stable/candidate/beta/edge：158.0.1/159.0.1/160.0/161.0b1/162.0a1），以及 `tls-client` ClientHello 定义的 Chrome 103–152、Firefox 102–148、Safari 15.6/16（macOS）、Safari iOS 15.5–18/iPad 15.6、Opera 89/90/91、Brave 146、Cloudflare 自定义 profile、Android 应用（ConfirmedAndroid/ConfirmedAndroid2/MeshAndroid 的 h2 与 h1、Nike、Zalando）、OkHttp 4 / Android 7–13、iOS 应用（Confirmed、MMS、Mesh、Nike、Zalando）。`tlsclient_` 前缀的 52 条覆盖 tls-client 其余全部非 PSK profile；`utls_` 前缀的 34 条来自 `refraction-networking/utls` 的 `ClientHelloID`（Chrome 58–133、Firefox 55–120、Safari 16、iOS 11–14、Edge 85/106、360 7.5/11.0、QQ 11.1、Android 11 OkHttp），只描述 ClientHello、统一走 HTTP/1.1。另有 28 条由官方 Docker 镜像抓到的多版本运行时（Go 1.20–1.24、Node 24、Python 3.8/3.9/3.11、Java 8/11/17、curl 7.88.1/8.10.1、OpenSSL 1.1.1/3.3、Debian wget、PHP 8.1、Ruby 3.3、Deno 2.9、Dart 3.13、Erlang OTP 27、.NET 8 h1/h2）。所有记录都来自真实客户端/浏览器进程，没有手工改写版本号或复用旧抓包；`chromium_capture.py` 支持传入任意官方二进制（第二个参数），因此 Chrome for Testing 各通道可以直接抓。`Profile::find` 直接解析，`load_json`/`load_json_file` 接受同 schema 的外部记录，`extends` 支持别名。记录的 `family`/`platform`/`fidelity`/`deviations` 会随 `install` 保留。
- 指纹库从「一整块 `include_str!`」改为可加载的 Provider 机制（`src/fingerprint/provider.rs`）：`FingerprintProvider`（`id`/`description`/`priority`/`load()`，对象安全，外部 crate 可实现）、`BuiltinProvider`（本 crate 的库，id `builtin`，不可卸载）、`JsonProvider`（内存 JSON 或按路径重读）、`DirProvider`（目录下全部 `*.json`）、`FnProvider`（闭包，每次 load 都调用）、`RemoteProvider`（云端 Provider，见下条）。`register_provider` / `register_provider_with_priority` / `unregister_provider` / `refresh_providers` / `providers()` / `provider_of(name)`；优先级 `PRIORITY_BUILTIN`(0) < `PRIORITY_CLOUD`(50) < `PRIORITY_USER`(100)，冲突时高优先级胜出、同优先级后注册者胜出，因此应用可在运行时覆盖内置记录而不必等发版。注册前整体校验（provider 内重名、空名、保留/重复 id、`extends` 指向自身或无法解析）：非别名记录在注册时构建 TLS/HTTP3 输入，坏文档当场被拒，失败即整体回滚。`load()` 在注册表锁之外运行（注册与 `refresh_providers` 都如此），一个阻塞的 provider（网络拉取）不会卡住其它线程的 `find`/`providers()`（有门闩测试验证）。`builtin()` 仍是嵌入库，新增 `records()` 是合并视图，`find`/`names`/`families`/`by_family` 读合并视图，provider 记录无需 install 即可被 `Profile::find` 选中；`load_json`/`to_json` 语义不变。
- 一条 provider 记录现在能表达**完整**浏览器 profile：`Fingerprint` 新增 `http3: Option<Http3Fingerprint>`（19 字段，与 `ProfileSpec` 的 `http3_*` 构建器一一对应，cipher 缺省回退记录 TLS ciphers）、`form_boundary: Option<String>`、`split_cookies: Option<bool>`。`Profile::form_boundary()`/`split_cookies()`/`http3_profile()` 按「安装记录 → fingerprint 记录 → behavior 表/生成表」取值，`prepare.rs` 改走 profile 方法；`behavior.rs` 退为 48 预置名的兜底。`Fingerprint::install()` 把这三块写进 `StoredMeta`，`load_json` 安装后的行为一致。云端示例库新增 `cloud_chrome_full`（不依赖预置的完整记录，含 HTTP/3 全参数），`examples/cloud_provider.rs` 打印其 HTTP/3 SETTINGS 数、initial packet、boundary、cookie 拆分。数据/指纹 Provider 化覆盖度盘点：`goal-evidence/provider-coverage.md`。
- 云端 Provider 端到端跑通：`RemoteProvider::new(id, url)` 注册时用本 crate 自己的 `Client`（默认伪装 chrome150，可 `with_profile`/`with_bearer_token`/`with_header`/`with_timeout`）在私有 tokio runtime 上拉取按库 schema 的 JSON，记录直接进合并视图；响应 ETag 缓存进 provider，`refresh_providers` 重拉带 `If-None-Match`，服务端回 304 就返回缓存记录、不清空库。`tools/cloud_api.py` 是带 Bearer + ETag/304 的 mock 云端服务，`goal-evidence/cloud-library.json` 是示例云端库（`cloud_premium`/`cloud_chrome_patch` extends chrome150、`cloud_chrome_full` 完整 profile 记录、`go1.26` 无 extends 的覆盖演示），`examples/cloud_provider.rs` 完整演示对接：mock 日志两次往返 `if-none-match=None -> 200`、`if-none-match="d50fb15867828caf" -> 304`（`goal-evidence/cloud-provider.txt`）。`Profile::find` 的 `extends` 递归加了深度上限，直接自我 extends 在注册时被拒。
- Provider 是仓库里所有"客户端面貌数据"的统一入口，协议写成规范 `docs/provider-protocol.md`：`FingerprintProvider` 四方法、优先级/遮蔽、`load()` 锁外运行的生命周期保证、记录字段全表、三种数据源接入（内嵌文件 `include_str!`/`from_path`/`DirProvider`；远端 `RemoteProvider` + ETag/304 服务端协议；自定义实现 trait，`examples/custom_provider.rs` 手写示例）。48 个 curl-impersonate 预置也在覆盖范围内：同名 provider 记录整体替换预置的 wire/HTTP3/behavior（`a_provider_record_can_override_a_builtin_preset` 测试验证，卸载后恢复 generated.rs 原定义），generated.rs 退为"默认实现"而非唯一权威。
- Chromium/Firefox 记录来自本机真实浏览器进程（含 Google 官方 Chrome for Testing 构建与 Mozilla 官方 Snap 的 candidate/beta/edge 通道），版本高于 48 个 curl-impersonate 预置。生成器识别 GREASE（cipher/曲线/版本/签名算法/key share/扩展）、ALPS 17513/17613、ECH GREASE、证书压缩、`record_size_limit`、delegated credentials，并分别写入 `tls` 字段。BoringSSL 的 GREASE 不覆盖 signature_algorithms，这一项和 Chrome 的 ML-DSA、扩展 4832（server padding request）一起写进 `deviations`；扩展 51764（trust anchors）已改为按抓包里的标识符列表通过 `SSL_set1_requested_trust_anchors` 发出。
- Chromium 每次连接随机重排扩展列表，两次抓包的顺序不同；记录设置 `permute_extensions: true`，`extension_order` 作为待排列的集合。BoringSSL 的固定 extension order 会钉住列表，所以开启 permute 时不再安装固定顺序。Firefox 158 的顺序稳定，按抓包顺序发送。
- 原有 154 条抓包记录已用 `examples/echo` 对 `tls.peet.ws` 实测：HTTP/2 SETTINGS、WINDOW_UPDATE、伪头顺序、请求头顺序、HTTP/1.1 头、ALPN、TLS 各列表相对顺序、扩展集合和 key share 与抓包一致；剩余差异全部写进 `deviations`（TLS 1.3 排序、BoringSSL 不支持的 cipher/曲线/签名算法/扩展、GREASE 签名算法、自动 padding 21、Node `:authority :443`、空 SETTINGS）。Firefox 158 的扩展顺序逐项一致；Chromium 156 的扩展集合一致、顺序每次重排；两者的 GREASE/ALPS/ECH、证书压缩、record_size_limit 和 delegated credentials 在回显里一致。十七条移动端/Opera 记录里有十五条的扩展顺序、SETTINGS、伪头顺序、请求头顺序和 JA4 与抓包相同；`android_confirmed2` 少 padding 扩展（长度不在 BoringSSL 的 256–511 字节区间），`android_okhttp7` 的 SHA-224 签名算法发不出，`android_nike` 只 GREASE key share 而 BoringSSL 的开关会给所有列表加 GREASE（JA4 相同、JA3 的 cipher 列表不同），三项都写在 `deviations`。
- 新增的 52 条 `tlsclient_` 记录里 48 条 JA4 与抓包相同；`tlsclient_chrome146/150/152` 因扩展 51764、ML-DSA 签名算法发不出而不同，`tlsclient_cloudflare` 因 TLS 1.2 cipher 与 `encrypt_then_mac` 发不出而为 `partial`。`tlsclient_firefox102/104/105/106/108/110/117/120/123` 的 JA4 相同，但抓包的 6 个 RFC 7540 PRIORITY 帧传输层不发送，已写入 `deviations` 并降为 `close`。生成器同时记录「抓包 GREASE 扩展超过 2 个」和「只 GREASE 部分列表」两类不可表达差异。
- `tools/capture/capture.sh` 覆盖全部客户端；`chromium_capture.py` 用 headless `--dump-dom`，`firefox_capture.py` 用 geckodriver 点开 JSON 查看器的 Raw Data 标签，`rust_capture/` 是独立的 reqwest+rustls 小工程，`tlsclient_capture/` 是独立的 Go 小工程，用 `tls-client` 的 ClientHello 定义抓桌面浏览器、移动端和 Opera/Brave/Cloudflare，`utls_capture/` 用 `UTLSIdToSpec` + `HelloCustom` 抓 uTLS 的旧版浏览器、国产浏览器和 Android OkHttp。httpx h2 抓包需要 `CAPTURE_PYTHON` 指向带 `h2` 的解释器。
- wreq 的 ALPN 改为显式配置优先：记录写 `["h2","http/1.1"]` 就发两项，写 `[]` 就不发 ALPN，不再被 HTTP/1.1 偏好补成单项。记录没有 `accept-encoding` 时关闭自动解压，避免 wreq 自动添加该头。

- 全库 162 条抓包记录的实测：94 条与抓包完全一致、98 条 JA4 相同，`tools/check_subset.py` 对 162/162 条确认 BoringSSL 可发送字段与抓包逐项一致（含顺序，TLS 1.3 前置与 padding 为已知偏差）。新增的 28 条 Docker 记录子集检查 28/28。逐条表格由 `tools/library_report.py` 重新生成（`goal-evidence/full-library.txt`）。
- 新增的 34 条 `utls_` 记录全部实测：23 条的扩展集合/顺序、cipher、曲线、签名算法和 JA4 与抓包相同（`utls_chrome106shuffle` 随机重排、`utls_chrome120` 的 padding 随长度出现，均属预期）。Chrome 58/62/70 与 360 11.0 缺 ChannelID（30032），iOS 11/12 与 360 7.5 缺 NPN（13172），360 7.5 另有旧 ChannelID 30031、RC4/DHE-DSS cipher、DSA 签名算法和缺失的 extended_master_secret（23，BoringSSL 必发），PQ 系列的 X25519Kyber768 发不出；全部写进 `deviations`，360 7.5 为 `partial`，PQ 与 ChannelID 记录为 `close`。
- 新增 7 条最新版本的真实抓包（Chromium 157、Chrome 158/159、Firefox 159–162）已用 `examples/echo` 对 `tls.peet.ws` 线上实测，`tools/compare_echo.py` 对比回显与抓包：Firefox 159–162 的 TLS 结构与 JA4 完全一致；Chrome 157/158/159 的差异只有 BoringSSL 发不出的扩展（当时是 4832、51764；51764 已在 2026-11-13 补上）、pre_shared_key（需要缓存 ticket）和 ML-DSA 签名算法，已逐条写入 `deviations`。证据：`goal-evidence/real-versions-echo.txt`。
- Chrome 160 的 HTTP/3 指纹（2026-11-17，2026-11-18 复核仍适用）：用同一份 Chrome for Testing 二进制（160.0.8167.0）跑 `--enable-quic` 真实 H3 连接（`quic.nginx.org`），从 NetLog（`--net-log-capture-mode=IncludeSensitive`）取出 Chromium 实际发出的 QUIC 传输参数（idle 30000、udp 1472、initial_max_data 15728640、三条 stream data 6291456、streams 100/103、`active_connection_id_limit 5`、datagram 65536、`google_connection_options ORIG,NOIP,ECCP`、version_information、1 个 GREASE）和 HTTP/3 SETTINGS（1:65536、6:262144、7:100、51:1、GREASE），写入 `gen_fingerprints.py` 的 `http3` 块，`chrome160` 记录因此同时带 TLS/h2（tls.peet.ws 抓包）和 H3（NetLog）。`examples/h3probe` 改为经 `Profile::find` + `Client::http3_endpoint` 解析，库记录也能直接做 H3 目标；`h3probe chrome160 quic.nginx.org /` 实测 `:status: 200`、`x-quic: h3`、2523 字节。Chrome 的 `active_connection_id_limit` 正好是 5，与 quinn 默认一致，不需要覆盖。同时修掉库记录 H3 配置的一处真实缺陷：`Fingerprint::http3_profile()` 原先只用 `http3` 块的字段、其余全部取默认值，导致 key share 恒为空（BoringSSL 一个 key share 都不发）、curves/GREASE/ALPS/ECH/extension order 等全部丢失；现在这些字段一律回落到记录自身的 TLS 握手（与 curl-impersonate 对 http3_curves/http3_sig_hash_algs/http3_tls_extension_order 的回退规则一致），`Http3Fingerprint` 也新增 `key_shares` 供按记录覆盖。修复后 chrome160 的 QUIC 输入与 chrome152 预置形状一致（4 条曲线、2 个 key share、GREASE、ALPS、17 个扩展），回归测试 `tests/fingerprints.rs::library_http3_profile_inherits_the_records_tls_handshake`。另外 H3 路径原先拿不到扩展 51764：`Http3Profile` 新增 `trust_anchors`、`QuicTls::from_profile` 透传、`Fingerprint::http3_profile()` 从记录的 `tls.trust_anchors` 填入，QUIC ClientHello 现在也带 trust anchors。线上解密 Initial 实测 chrome160 的 QUIC ClientHello 扩展为 `GREASE, 17613(ALPS), 43, 18, 51(key_share), 65037(ECH GREASE), 16, 51764(trust anchors), 0, 10, 45, 13, 27, 57(QUIC transport params), GREASE`，回归测试 `tests/wire.rs::chrome160_quic_client_hello_carries_key_share_alps_and_grease` 逐项断言。证据：`goal-evidence/chrome160-http3.txt`。
- HTTP/3 主动连接 ID 上限修复（2026-11-17）：Firefox/Safari 的 H3 预置各自通告 `active_connection_id_limit`（8/64），而 quinn-proto 始终只发 `CidQueue::LEN`（5）并按 5 槽环缓冲收 CID，服务端按通告值填满窗口后 quinn 自行中止，线上表现为 `TransportError CONNECTION_ID_LIMIT_ERROR (0x9)`（插桩实测：`NEW_CONNECTION_ID seq=5 retire_prior_to=0` 越界）。修复：`vendor/quinn-proto` 的 `CidQueue` 改为按参数设定容量、`TransportConfig` 新增 `active_connection_id_limit` 并同时用于通告值和队列容量；`src/quic/params.rs` 记录参数 0x0e 并支持 curl-impersonate 的 `chosen@alternative,...` 写法（`17:1@1,GREASE` 之前解析失败被静默丢弃）；`H3Endpoint` 把预置值传给 `TransportConfig`。修复后 10 个 H3 预置均无 0x9，chrome152/firefox147/safari270 对 `quic.nginx.org` 实测 `:status: 200`、`x-quic: h3`、2523 字节 body（剩余 260 是 nginx 边缘按源 IP 的应用层限流）。`cargo test --workspace` 全绿（lib 31、wire 14），并新增 `tests/wire.rs` 的 `firefox147_and_safari270_advertise_their_own_connection_id_limit`：解密真实 Initial 读 ClientHello 里的 0x0e，Firefox 147 为 8、Safari 270 为 64、chrome152 不发。证据：`goal-evidence/h3-active-connection-id-limit.txt`。
- 最新 Chrome 复核（2026-11-13）：新增 Chrome for Testing Canary `chrome160`（160.0.8167.0，2026-11-18 更新到当日最新 Canary；与 8166、8158 抓包对比 JA4/cipher/曲线/签名算法/扩展集/h2 完全相同，仅扩展顺序随机重排）真实抓包，`gen_fingerprints.py` 产出 195 条记录（162 条真实 + 33 别名）。抓包里 Chrome 156+ 新带的扩展 51764（draft-ietf-tls-trust-anchors）现在按原始标识符列表发送：生成器把扩展里的 u16 长度剥掉、标识符 hex 存进 `tls.trust_anchors`，`Fingerprint::tls_options()` 传给 wreq/BoringSSL 的 `SSL_set1_requested_trust_anchors`，`policy::trust_anchors_hex` 校验长度前缀。线上 `echo chrome160` 返回 JA4 `t13d1517h2_8daaf6152771_dcad5a053991`（抓包 `t13d1518h2_8daaf6152771_4980c97edce0`），扩展只缺 4832，签名算法只缺 GREASE 与 ML-DSA；h2 Akamai 指纹和 16 个请求头与抓包完全一致，唯一线上差异是 HEADERS 的 PRIORITY 标志（h2 crate 不写，Akamai 哈希不变）。同一轮重跑了 Chromium 157 / Chrome 158/159 / Firefox 159–162：Firefox 四版 JA4 完全一致，Chromium 157 扩展集合一致，Chrome 158/159 只缺 PSK 与 4832。`cargo test --workspace` 全绿，C ABI 的 `rci_get("chrome160", ...)` 同样返回 200、JA4 `t13d1517...`。证据：`goal-evidence/latest-chrome.txt`、`goal-evidence/echo-latest/`。
- 整库溯源审计（`goal-evidence/real-provenance.txt`）：162 条抓包记录的 `source` 全部指向存在的 `tools/capture/raw/*.json` 原始回显，33 个别名全部可解析到抓包记录或 curl-impersonate 预置，0 条没有真实抓包依据的记录；`tools/gen_fingerprints.py` 重跑产出与库内容一致（唯一修正是把旧的 `tools/capture/<name>.json` 标注统一为实际路径 `tools/capture/raw/<name>.json`）。
- 与参考项目 curl-impersonate 2.3.0 的覆盖对比写成 `docs/reference-coverage.md`：47 个 target 全覆盖（本仓库 48 个，多 `okhttp4_android`），10 个 HTTP/3 指纹一一对应，TLS/H2/H3 字段逐项有对应方法；实质缺口是真实 ECH（只有 ECH grease）与 curl 的非 HTTP 协议族；CLI、libcurl C ABI、预编译二进制、官方 Python/Node 绑定属于交付形态，不在本仓库。
- 新增 `bindings/ffi`（workspace 成员，`crate-type = ["cdylib"]`）：C ABI 导出 `rci_client_new`/`rci_request`/`rci_get`/`rci_client_free`/`rci_last_error`/`rci_string_free`/`rci_version`，配 `rci.h` 与 Python ctypes 示例。`cargo build -p rust-curl-impersonate-ffi --release` 产出 9.9 MB 的 `.so`；Python 调用返回 HTTP 200、h2、Chrome/150 UA、JA4 `t13d1516h2_8daaf6152771_d8a2da3f94cd` 与 Akamai h2 `1:65536;2:0;4:6291456;6:262144|15597570|0|m,s,a,p`（`goal-evidence/binary-and-ffi.txt`）。
- 下游依赖零配置：根 `Cargo.toml` 的 `wreq`/`quinn`/`quinn-proto` 全部改为仓库内 path 依赖（新增 `vendor/quinn`，其 `quinn-proto` 也改为 path），删除 `[patch.crates-io]`。`[patch.crates-io]` 本来只在自己的 workspace 生效，之前独立仓库必须复制 patch 才能编译；现在独立项目用 path 或 git 依赖指向本仓库即可直接构建（独立 path 消费者与 `git = "file://..."` 消费者均零配置实测通过）。
- CI/CD：`.github/workflows/ci.yml` 在 Linux 上跑 `cargo test --workspace`、构建一个只有 path 依赖的外部消费者（不写任何 patch）、并把 cdylib 加载进 Python 对本地 HTTP 服务做端到端冒烟；`.github/workflows/release.yml` 在 `v*` tag 上按矩阵构建 `x86_64/aarch64-unknown-linux-gnu`、`x86_64/aarch64-unknown-linux-musl`、`x86_64/aarch64-apple-darwin`、`x86_64/aarch64-pc-windows-msvc`、`aarch64-linux-android` 的 cdylib 与 `echo`，`scripts/package_artifact.py` 打成带 `rci.h`、LICENSE 和绑定 README 的 tar.gz/zip，汇总 `SHA256SUMS` 后发 GitHub Release。GitHub 上 `v0.1.0`（release run 43088342862）9 个 build job 与发布 job 全绿，Release 里的 tar.gz/zip 与 `SHA256SUMS` 已下载校验：4 个 Linux 目标的 `echo` 实跑 example.com 返回 200（aarch64 走 qemu），x86_64 gnu/musl 的 cdylib 在宿主与 Alpine 里用 ctypes 调用返回 200，macOS/Windows/Android 产物用 `file`、导出表与 `DT_NEEDED` 确认架构和 ABI。
- musl 目标的坑（已写进 workflow）：Debian 的 `musl-gcc` 只是 C 驱动，BoringSSL 需要 C++ 标准库，改用 Zig 的 `zig cc`/`zig c++`；Rust 的 musl target 默认全静态、不支持 cdylib，需要 `-C target-feature=-crt-static`；btls-sys 会把 Rust triple 作为 `--target` 传给 clang，zig 的汇编器不认，wrapper 会过滤；bindgen 也用同一 triple 调 libclang，会去找宿主 glibc 头文件并对 aarch64 报 `bits/libc-header-start.h` 缺失，需要通过 `BINDGEN_EXTRA_CLANG_ARGS_<target>` 指向 Zig 自带的 musl 头文件；较新的 rustc 还会给 aarch64 传 GNU ld 专用的 `-Wl,--fix-cortex-a53-843419`，zig 的 lld 不认，wrapper 一并不传。Android 侧 cc-rs 依赖需要 NDK 的 `llvm-ar`/`llvm-ranlib`。
- C ABI v2（2026-11-24）：`bindings/ffi` 从 7 个函数扩到 17 个，成为可直接封装其它语言的接口。新增 `rci_targets`/`rci_profiles`（48 预置 + 全部库记录）、`rci_profile_info`（family/platform/fidelity/deviation/http1_only/has_http3/source）、`rci_client_new_with_options`（超时/代理/默认头/重定向/`pool_max_idle_per_host`/cookie 拆分/强制 HTTP/1.1，未知键报错）、`rci_request_with`（逐请求头 + 字符串 body）、`rci_client_profile`、`rci_client_last_headers`、`rci_client_activity`（cookie 变更与重定向历史）、`rci_http3_get`、`rci_load_fingerprints`（注册 user 优先级 provider，可覆盖同名内置记录）。`rci_request` 的返回从 `{status,body}` 扩展为 `{status,version,url,headers,body,body_is_text}`；非 UTF-8 body 走小写十六进制，不再有损。v1 的所有签名与 JSON 字段保持不变。crate-type 加 `rlib`，新增 `bindings/ffi/tests/abi.rs`（8 个测试，直接调导出函数断言 JSON 形状）。`bindings/ffi/python/smoke.py` + `testserver.py` 端到端跑完 27 项断言全绿；`rci_http3_get` 对 `quic.nginx.org` 用 chrome152/firefox147/safari270 实测 200/9 头/2523 字节。
- CI 门禁强化（2026-11-24）：`ci.yml` 增加 `clippy --workspace --all-targets -D warnings`、指纹库下限检查（≥200 条真实记录、≥25 个 family）、以及独立的 `ffi` job——用 `nm -D` 校验 `rci.h` 的每个函数都被导出、用 ctypes 跑 `smoke.py`、头文件分别按 C 与 C++ 以 `-Werror` 编译。`release.yml` 的 test job 同样跑 clippy；每个平台构建后校验导出表；发布前断言 9 个归档齐全且每个都含 `rci.h`。
- Release 流水线修正（2026-11-25，全部在真实 GitHub Actions 上验证到全绿，`v0.2.0` 重发成功）：导出表校验原来用 `find -path "*/<target>/release"` 定位库文件，`--target` 构建下匹配为空，9 个平台全部失败——改为按各平台固定文件名取。`nm -D` 只认 ELF，macOS 的 dylib 报「no dynamic symbol table」——改用 `nm -gU`。Windows runner 的 `dumpbin` 不在 PATH，`ilammy/msvc-dev-cmd` 还会把 Git Bash 的 `link.exe` 顶到前面导致链接失败——改为纯 Python 的 `scripts/peexports.py` 直接读 PE 导出目录（PE32 与 PE32+ 都支持，用 v0.1.0 的真实 x86_64/arm64 DLL 验证各读出 7 个导出，`scripts/test_peexports.py` 用内存构造的两种 PE 夹具守住它，并挂进 CI）。Zig 下载在 ziglang.org 上只有几十 KB/s，两个 musl job 多次卡在 Install Zig——改为 `actions/cache` 缓存解压后的工具链，并把单次下载上限放到 600s。`tar -tzf | grep -q` 提前关管道会在每个归档上刷 `tar: stdout: write error`——改为先取到变量再 grep。
- HTTP/3 门禁从"假绿"改为离线硬门禁（2026-11-25）：`ci.yml` 里 `python3 smoke.py | grep 'http3 status 200'` 永远是 green——`smoke.py` 的 `FAIL http3 status 200` 行也含该串，且 `grep` 的退出码被 `-e` 之外的管道吞掉。而这条网络路径本来就不能当门禁：GitHub runner 部分池丢出站 UDP，`quic.nginx.org` 还会按源 IP 限流并间歇关流（同一 profile 两次跑会在 200 与 `ConnectionLost{260,"stream error"}` 之间跳）。现在 HTTP/3 的**响应格式**由离线测试 `tests/abi.rs::http3_response_maps_status_and_pseudo_headers` 守住（`:status` 映射、伪头剥离、非 UTF-8 走十六进制、坏 `:status` 报错），握手字段由 `tests/wire.rs` 解密真实 QUIC Initial 断言（该测试只绑本地 UDP socket，不发真实请求）；对外实测降级为 `continue-on-error` 的 informational 步骤，`smoke.py` 同时打印 `error` 文本，日志里能直接看出失败原因（实测 CI 日志里是 `open bi: ApplicationClosed(... stream error)`，属对端限流）。
- 平台覆盖与静态库（2026-11-26，`v0.3.0` 在真实 Actions 上 19/19 全绿后发布 18 个平台归档）：本仓库的主要用途是被别的语言当 native 依赖内嵌，所以每个归档现在同时带 **cdylib 与 staticlib**（`librust_curl_impersonate_ffi.a` / `.lib`），静态库在打包时 `strip --strip-debug`（120MB→54MB），链接说明写在归档根的 `USING_THIS_ARCHIVE.md`——**静态形式必须用 C++ 链接器**（BoringSSL 是 C++）。平台从 9 个扩到 18 个：Linux glibc x86_64/aarch64/armv7hf/i686、Linux musl x86_64/aarch64、macOS x86_64/arm64、Windows x86_64/arm64/i686、Android 四 ABI（arm64-v8a/armeabi-v7a/x86_64/x86）、iOS arm64 真机 + arm64/x86_64 模拟器。构建踩坑：NDK 的 clang wrapper 命名随版本变（NDK 27 是 `aarch64-linux-android21-clang`、NDK 30 是 `arm64-`；armv7 是 `armv7a-linux-androideabi`），workflow 逐名探测；Zig 的 target 必须写完整 system（`arm-linux-musleabihf`，写 `arm-musleabihf` 会 UnknownOperatingSystem）；i686 Linux 的 cc-rs/cmake 需要 wrapper 脚本而非 `gcc -m32` 字符串，且必须带 `-msse2`（BoringSSL x86 汇编要求）；iOS 要设 SDKROOT 与 IPHONEOS_DEPLOYMENT_TARGET。`armv7-musl` 与 `i686-musl` 放弃：`btls 0.5.6` 把 i64 传给 `time_t`，32 位 musl 的 `time_t` 是 32 位，编译期 E0308，属上游 bug。`verify_archive` 现在要求 shared 与 static 两种库都在，归档数量断言从矩阵自动推导。
- Release 归档内容补全（2026-11-25）：归档原先只有 `rci.h`/库/`echo`/README，README 却让使用者"复制一个 ctypes wrapper"，而归档里没有 wrapper。现在每个归档都附 `python/demo.py` 与 `python/LIBRARY_PATH.md`（说明如何把 `RCI_LIB` 指向解压出的 `lib/`）。`demo.py` 也从只调 `rci_get` 升级为带上下文管理的 `Client` 类（选项、逐请求头、`last_headers`、`activity`、二进制 body 的十六进制解码），`RCI_LIST=1` 打印可选 profile。解压 v0.2.0 产物实测：`demo.py chrome150` 对 tls.peet.ws 返回 200、JA4 `t13d1516h2_8daaf6152771_d8a2da3f94cd`、Akamai h2 `1:65536;2:0;4:6291456;6:262144|15597570|0|m,s,a,p`，`RCI_LIST` 打印 48 预置 / 339 可选 profile。另用 C 直接 `#include "rci.h"` 链接发布产物调用成功，`bin/echo` 返回 200。
- 封装指引与两套现成绑定（2026-11-27）：用户的核心问题是「上层语言封装时怎么知道 native 层暴露了哪些函数和签名」，所以把 `docs/embedding.md` 从「示例片段」重写为「可核查的接口契约」：17 个函数逐个列出签名与所有权、选项键表、三步响应 JSON、`profile_info` 字段、5 条与直觉不一致的实测行为（默认不跟随重定向、`follow_redirects` 当前不改变行为、`follow_safe` 才跟随、同名头后者胜、`rci_last_error` 只记建句柄失败）。另外实测确认 `rci_request` 的 POST 不被本地测试服务器回显（testserver 把 `/echo` 的 POST 当结束连接处理，非客户端问题）。新增可发布的 Python 封装 `bindings/ffi/python/rci_bindings.py`：加载时直接解析 `rci.h` 得到 17 条签名（头文件新增函数无需改代码）、带 `Library`/`Profile`/`Client`/`Response`、二进制 body 自动解十六进制、逐请求头与二进制 body 组合直接报 `ValueError`（ABI 里没有这个组合）。新增 Java 封装 `bindings/ffi/java/`（独立 Maven 工程、JNA、零 JSON 依赖、`RciLibrary` 17 条声明与 `rci.h` 一一对应、`RustCurlImpersonate` 门面、`Response.content()` 解十六进制）。新增 `tools/gen_signatures.py`：从头文件生成 Java 方法体与可编译的 C 声明块（`--check` 作为 CI 门禁，头文件与 Java 声明不一致即红；`--go` 的输出实测能被 `cc -Wall -Wextra -Werror` 编译）。CI 的 `ffi` job 新增三道门：签名一致性、Python 封装 20 条测试、Java 封装 16 条 JUnit 测试（含一条重试 6 次的真实 HTTP/3 用例）。`scripts/package_artifact.py` 把 `rci_bindings.py`、`tests/`、`java/`（不含 `target/`）打进每个归档，`REQUIRED` 同步加两项；解压实测：Python 20 条、Java 16 条均通过。语言实测矩阵：C（gcc 动态、`g++ -x c` 与 `cc -lstdc++` 静态）均输出 `abi 2` 与 200；C++ `g++`、Go cgo、Node koffi、PHP FFI 各返回 200；Python 与 Java 封装对 `tls.peet.ws` 取到 JA4 `t13d1516h2_8daaf6152771_d8a2da3f94cd` 与 Akamai h2 `1:65536;2:0;4:6291456;6:262144|15597570|0|m,s,a,p`。Swift/C#/Android 本机无工具链，文档中标注未实测。
- 可安装 skill 仓库（2026-11-27）：新建 `any-requests/any-requests-rust-curl-impersonate-skills`（私有），做成 Claude Code 插件：`.claude-plugin/marketplace.json` + `skills/rust-curl-impersonate-native/`（plugin.json、SKILL.md、scripts、references、assets）。安装 `claude plugin marketplace add any-requests/any-requests-rust-curl-impersonate-skills` → `claude plugin install rust-curl-impersonate-native@any-requests-rust-curl-impersonate-skills`，本地路径与 GitHub 远程两条路径都实测成功；已安装后技能注册表要下一次会话才可见，README 里写明了。四个脚本：`fetch_library.py`（host 判定含 musl/glibc、18 目标、断点续传、SHA256SUMS 校验、解包）、`verify_abi.py`（15 项离线检查 + `--echo` 断言 JA4/Akamai h2；缺导出时快速失败；`--echo` 网络失败给出「这是网络不是库」提示）、`gen_declarations.py`（`--java/--go/--ctypes/--list`，`--header` 缺省读 `rci/include/rci.h`，`--go` 输出含 `stdlib.h` 且能被 `cc -Wextra -Werror` 编译）、`local_echo_server.py`（`/`、`/index.html`、`/echo`、`/redirect`、`/binary`、`/rci-smoke.bin`）。`assets/` 带 ctypes 与 JNA 两套封装的上游同源副本，`scripts/sync.py --check` 检查是否与上游分叉（CI 之外用于发版清单）。CI 两个 job：validate（manifest 一致、front matter ≤500 字符、脚本可编译、生成块编译、回显服务各路由、Java 干净构建）与 live（用 skill 自己的下载器取最新 Release、校验 SHA256、跑 `verify_abi.py` 与 `--echo`、用该 Release 跑自带 Python 封装 19 项），均绿。端到端验证：两个全新 agent 分别只用 skill 完成 Go 与 Java 集成，本地 200 且对 `tls.peet.ws` 取到与文档逐字符一致的 JA4 `t13d1516h2_8daaf6152771_d8a2da3f94cd` 与 Akamai h2 `1:65536;2:0;4:6291456;6:262144|15597570|0|m,s,a,p`；两轮共暴露 8 处真实缺陷（Go 生成块缺 `stdlib.h`、端口 8765/8766 不一致、`--lib` 帮助歧义、`--echo` 网络失败误导、缺 `RCI_BASE`、`--header` 必填与示例矛盾、assets 缺 `testserver.py`、测试计数表述），全部已修并复验。
- 导航栏 GitHub 徽标改为显示 star 数（2026-11-27）：原先只显示仓库名，现在徽标右侧读 GitHub API 的 `stargazers_count`。缓存从 localStorage 改为 IndexedDB（`website/src/data/starCache.ts`，库名 `any-requests-rust-curl-impersonate`、store `github-stars`、键为仓库全名，记录 `{stars, at}`），TTL 仍是半小时：命中新鲜记录不发请求；过期记录先画出旧数字再后台刷新；从未有过记录才从空徽标开始。请求在模块级共享一个 in-flight promise，Strict Mode 双挂载不会打两次；请求失败（离线、403 限流、被墙）保留上一次数字，没有就只剩图标和仓库名。所有存储失败（隐私窗口抛异常、`indexedDB` 不存在、记录损坏）都退化为无缓存，页面不报错。Playwright 逐项验证 16/16 通过：冷访问 1 次请求并写库、半小时内 0 请求、过期 1 次请求且 2.5s 时从 7.8k 换成 4.3k、403 与断网保留旧值、无缓存失败时徽标仍在且 title 为「星标数未知」、`indexedDB` 抛异常或缺失时照常显示。

`cargo test` 通过（库测试 31、`tests/api.rs` 10、`tests/fingerprints.rs` 19、`tests/providers.rs` 15、`tests/wire.rs` 14、文档测试 2）。抓包测试解密真实 Initial：Chrome 150 的包号是 1，Firefox 147 的包号等于准备结果（1..=1024），包头 Source Connection ID 与传输参数 `0x0f` 相同；Firefox 147 / Safari 270 在 ClientHello 里通告的 `active_connection_id_limit` 分别是 8 / 64，chrome152 不发该参数。同一端点上的第二条连接会把自己的 Source Connection ID 写进 `0x0f`。`websocket_deflate_offers_permessage_deflate`、`preset_form_boundary_matches_webkit_or_firefox` 和 `chrome150_names_the_mldsa_deviation_and_drops_those_algorithms` 走公开客户端。示例 `echo`、`h3probe`、`h3decode`、`cloud_provider`、`custom_provider` 可以编译。

- 在 async 上下文里调用 C ABI 会 abort 的缺陷（2026-11-27）：FFI 的每个入口都在自己的 runtime 上 `block_on`，并在句柄释放时 drop runtime；这三步在已进入 tokio runtime 的线程上都非法，抛出的 panic 又穿不过 `extern "C"`，于是整个进程 abort。Rust 侧把本库包进 async 服务（封装最常见的形态）第一次请求就会撞上。修复：新增 `off_runtime`，检测到当前线程已在 runtime 内时把活放到 `std::thread::scope` 起的新线程执行；`rci_client_new`、`rci_client_new_with_options`、`rci_client_free`、`rci_request`/`rci_request_with` 的公共路径、`rci_http3_get` 全部经过它。同时把句柄的 runtime 从 `new_multi_thread` 改为 `new_current_thread`：原实现每个句柄会按核数起工作线程，10 个句柄实测 320 个线程；改后 20 个句柄仍是 1 个线程，8 线程共享一个句柄压测后也只多 1 个（争用时分摊线程，用完即退）。回归测试 `bindings/ffi/tests/abi.rs::calls_from_inside_a_runtime_do_not_abort`，把 `off_runtime` 去掉即复现 `Cannot drop a runtime in a context where blocking is not allowed` 并 abort。验证：`cargo test -p rust-curl-impersonate-ffi` 10/10、Python 封装 19 通过 1 跳过、Java 封装 16 通过 1 跳过，C/Node(koffi 同步与异步)/Go(cgo)/PHP(toolchain 各语言实测)/Rust(async 三种入口) 均复测通过；JA4 仍为 `t13d1516h2_8daaf6152771_d8a2da3f94cd`、Akamai h2 仍为 `1:65536;2:0;4:6291456;6:262144|15597570|0|m,s,a,p`。
- `http1_only` 选项实际不生效的缺陷（2026-11-27）：wreq 的每-profile ALPN 列表优先于连接器级的 HTTP 版本偏好，`ClientBuilder::http1_only` 只改了偏好，于是 `chrome150` 带 `http1_only: true` 仍协商到 h2（实测 `HTTP/2.0`）。修复在 `prepare.rs::apply_tls`：`http1_only` 为真时把 profile 的 ALPN 列表收敛到 `http/1.1`（非空列表才动，抓包本来没有 ALPN 的保持为空）。回归测试 `tests/api.rs::http1_only_override_narrows_the_offered_alpn`，撤掉修复即失败（`left: [h2, http/1.1]`）。实测 `chrome150` + `http1_only` 现在返回 `HTTP/1.1`，记录本身是 h1 的 `node22_https` 保持不变；JA4 与 Akamai h2 指纹不受影响。
- 运行时注册指纹在注册时不校验 cipher/曲线/签名算法名的缺陷（2026-11-27）：`rci_load_fingerprints` 原先对未知的 `ciphers`/`curves`/`sigalgs` 返回 `{}`，记录进库，直到 `rci_client_new` 才报 `NO_CIPHER_MATCH`/`UNSUPPORTED_ELLIPTIC_CURVE`/`INVALID_SIGNATURE_ALGORITHM` —— 与「文档先整体校验再接纳，坏的一份整份拒绝」的承诺不符，封装者会看到「加载成功、首请求失败」。修复：`Fingerprint::wire_check()` 用记录建一次 wreq client，`register_provider` 与 `load_json` 都调用它，BoringSSL 不认的名单在注册时就整份回滚。回归测试 `tests/providers.rs::a_record_with_a_unknown_cipher_is_rejected_at_registration`。顺带发现 BoringSSL 的 cipher 列表至少要一条 TLS 1.2 套件，只写 `TLS_AES_*` 会被判 `NO_CIPHER_MATCH`，测试夹具与 `examples/custom_provider.rs` 已改成含 TLS 1.2 suite 的列表，README 写明这条。
- 封装者无法在不加 `wreq` 直依赖的情况下命名返回类型的缺陷（2026-11-27）：`Client::get` 返回 `wreq::RequestBuilder`、`send` 返回 `wreq::Response`、`multipart` 返回 `wreq::Form`，而这些类型不在本 crate 的导出面里 —— 写一个「存下响应」或「自己声明请求构造函数」的上层封装就必须额外加一条 `wreq` 依赖（git/path 指向本仓库的 vendor）。修复：`lib.rs` 新增 `pub use wreq::{Request, RequestBuilder, Response}` 与 `MultipartForm`/`MultipartPart`，独立消费者（只依赖本 crate、不含任何 `wreq` 依赖）实测可写 `fn build(&Client) -> RequestBuilder` 与 `let r: Response`。
- Agent 直接对接入口（2026-11-27）：README 只告诉 agent「去 git 仓库装 skill」，而 agent 需要一个能直接跟的 URL。现在站点（https://any-requests.github.io/any-requests-rust-curl-impersonate/）发布 `agent.md`（入口：一条命令安装、契约与封装文件全表、5 条会咬封装的已知行为）与 `agent.openapi.yaml`（同一索引的机器可读版，19 条 path），并把 skill 镜像到 `/skills/rust-curl-impersonate-native/`（29 个文件：SKILL.md、references、4 个脚本、ctypes 与 JNA 两套封装）、插件市场 `/.claude-plugin/marketplace.json`、插件 archive `rust-curl-impersonate-native.zip`（30 个文件、55 KB）。仓库文档（README、rci.h、docs/embedding.md、docs/wrapper-guide.md、provider-protocol、bindings README）也镜像到站点，agent 全程只依赖一个域。安装：`claude plugin marketplace add https://any-requests.github.io/any-requests-rust-curl-impersonate/.claude-plugin/marketplace.json` + `claude plugin install rust-curl-impersonate-native@any-requests-rust-curl-impersonate`。实测踩到三条 marketplace 规则并据此改设计：① HTTP 拉取的 marketplace 是 catalog，无本地目录，`./skills/...` 相对条目在安装时被拒；改为 `archive` 源指向静态 zip。② 站点 marketplace 必须换名（`any-requests-rust-curl-impersonate`），否则与 skills 仓库同名触发 extraKnownMarketplaces 冲突。③ archive URL 必须 https 且不能指向回环。本地以 `http.server` 服务同一份目录：`plugin validate` 通过、catalog 被接受、`plugin details` 报 1 个 skill（~127 always-on tokens）；另用 git-subdir catalog 亦实测安装成功。发布后在线上逐条 URL 复验（agent.md/agent.openapi.yaml/marketplace.json/zip/SKILL.md/api.md/9 个语言文件/4 个脚本全部 200）并跑 `check_agent_entry.py --live`。新增 `scripts/sync_agent_mirror.py`（镜像 + 确定性重建 zip，`--check` 对漂移返回 1）与 `scripts/check_agent_entry.py`（离线：文件存在、清单一致、zip 内容、文档副本；`--live`：逐个 URL 200），CI 的 test job 加了对应门禁。
- 发布前检查发现的三处归档缺陷（2026-11-29）：① `package_artifact.py` 的 `release_dir_for` 取「第一个有库文件的候选目录」，本地存在 11/26 的 `target/x86_64-unknown-linux-gnu/release/` 时，11/29 刚构建的原生库被忽略，归档里装的是三天前的旧二进制（且该目录没有 `examples/echo`，`bin/echo` 也因此悄悄缺失）——等于把修好的 `http1_only`/async-abort 全部退回。改为：两个候选都存在时按库文件 mtime 取新的；实测重新打包后 `.so` 为 11/29 构建、`bin/echo` 就位。② `python/smoke.py` 用 `ROOT = <file>/../../..`，这个值只在仓库布局成立；在归档里它指向 `/`（或 `/tmp`，取决于解包位置），于是报 `build the library first: /tmp/target/... is missing`，被弃用的 `target/rci-smoke.bin` 也无法写入。改为按 `lib/`/`include/` 是否存在判定仓库/归档布局，两者都不需要 `RCI_LIB`；实测归档内直接 `python3 python/smoke.py` 全部检查通过。③ `package_artifact.py --version` 与 `Cargo.toml` 之间没有任何校验，workflow 只把 tag 名透传，打错 tag 会发出「文件名 v0.5.0、manifest 里 0.1.0」的归档；新增 `manifest_version()` 门禁（不匹配即 exit 1），并给 release workflow 的预发布版本（`x.y.z-suffix`）留 `--allow-version-mismatch` 的出口。CI 的 ffi job 新增「归档可独立使用」门禁：打包 → 在归档目录里跑 `smoke.py`（不给任何环境变量）→ 用归档里的库跑 shipped pytest → `cmp` 比对归档内的 `.so` 与本 job 刚构建的产物逐字节一致。本地按 CI 原文以 `env -i` 跑通：19 passed/1 skipped、`cmp` 一致、归档 29 个文件。
- 四种新语言封装（2026-11-29）：归档新增 `go/`、`node/`、`php/`、`cpp/`（C++ 头在 `include/rci.hpp`），与既有 Python、Java 并列。每个都做同样四件事——所有 `char *` 由封装释放、`{"error"}` 转成语言异常、`body_is_text:false` 时解十六进制、句柄绑到语言作用域——各自带测试与 README：Go 13 项（cgo，`go test ./...`）、Node 13 项（koffi，`node --test`）、PHP 30 项（`tests.php`，第一块比对内联 `FFI::cdef` 与 `rci.h` 的函数名）、C++ 29 项（`-Wall -Wextra -Werror` 编译通过）。实现取舍：Go 的 `import "C"` 按文件生效，所有 cgo 调用收在 `cgo.go` 一个文件、公开 API 不出现 `C.`；句柄按 `rci.h` 声明成 `RciClient *`（cgo 拒绝把 `void *` 传进 `void *` 形参）；Node 把 `char *` 声明成 `void *` 以免 koffi 复制后丢指针；C++ 用约 200 行手写扫描读 flat JSON 键，裸布尔走 `flatToken`——第一版把布尔当带引号字符串，导致二进制身体被误标为文本（测试当场抓到）。离线服务器补两条路由：`python/testserver.py` 与 skill 的 `local_echo_server.py` 都新增 GET `/echo` 与 `/cookie`（两条 `Set-Cookie`），否则 cookie 罐与 GET 头回显无法离线验证。验证：六种封装在归档内（Python 19+1skip、Java 16+1skip、Go 13、Node 13+1skip、PHP 30/30、C++ 29/29）与仓库布局下均通过；`cargo test --workspace` 139 项、clippy 干净、`gofmt`/`go vet`/`node --check`/`php -l` 无告警；归档 41 个文件、23 MB。CI 的 ffi job 新增「Go/Node/PHP/C++ 封装」门禁，归档 `REQUIRED` 加 `include/rci.hpp`、`go/go.mod`、`node/rci.js`、`php/rci.php`、`cpp/tests.cpp`。
- 又三种语言封装：Ruby、C#/.NET、Dart（2026-11-29）。归档现在带 9 套封装：Python、Java、Go、Node、PHP、C++、Ruby、C#、Dart，全部在归档内与仓库布局下实测。**Ruby** 用标准库 `Fiddle`（无 gem）：Fiddle 没有类型声明也没有反射，所以 `rci.rb` 自带 17 个函数与参数个数表，`tests/test_rci.rb` 第一块比对这张表与 `rci.h`——这是它唯一的漂移门禁；30 项通过。**C#/.NET** 用 P/Invoke（无 NuGet）：29 项通过。过程中查出一个真实的间歇性崩溃：`double free or corruption (fasttop)`，进程退出时才报，三次里约两次。逐步二分到「异常从断言助手里抛出、`using var` 客户端在 lambda 作用域退出时把 handle 再释放一次」的时序问题；先改成 `SafeHandle` 更糟（finalizer 会与库自身的收尾竞争），最后改为 `IntPtr` + `Interlocked.Exchange` 的释放标志，`Dispose` 幂等、无终结器参与，连跑五次零复现。**Dart** 用 `dart:ffi`：28 项通过；两处坑——`package:ffi` 必须**不带 `show`** 导入（`Utf8` 与 `toNativeUtf8`/`toDartString` 在 extension 上，`show` 会把扩展藏掉），`Fiddle::Library` 并不存在（那是模块 DSL），要用 `Fiddle::Handle`。CI 新增 `sdk-bindings` job（`ruby/setup-ruby` + `setup-dotnet` + `setup-dart`），已在本地按 CI 原文跑通 30/29/28；归档 53 个文件。本机为实测另装了 ruby 3.2、dotnet 8.0.134、Dart 3.14.1。
- C# 封装的间歇性 `double free` 根因与修复（2026-11-29）：测试通过后约 1/4 的运行在**进程退出时** abort（`free(): double free detected in tcache 2`，exit 134）。逐步排除：纯 C（单线程/多线程、dlopen+调用、200 轮混合压测、ASAN）全干净，只调 `rci_version()` 也复现，库的导出符号只有 17 个 `rci_*`，与 CLR 的 GC/JIT 设置无关；gdb 抓到栈是 `__run_exit_handlers → __call_tls_dtors → _int_free → malloc_printerr`，即 glibc 在退出时遍历线程局部析构链时踩到已释放块。结论：**CoreCLR 的 P/Invoke 加载器会在退出时 dlclose 本库**，卸载时走 TLS 析构，而 BoringSSL/libstdc++ 注册的 TLS 记录属于已退出的线程。验证：纯 `dlopen(RTLD_NOW|RTLD_NODELETE)` + `dlsym`（不经 CLR 加载器）25/25 零崩溃；只加 NODELETE 但仍走 CLR 加载器仍会 3/25 崩。修复：C# 封装改为 `dlopen(RTLD_NODELETE)` + `dlsym` + `Marshal.GetDelegateForFunctionPointer` 绑定 17 个入口，CLR 加载器完全退出链路，连跑 30 次零崩溃。同类封装的教训写进 README：在 .NET 宿主里用 P/Invoke 装载带 BoringSSL 的 Rust cdylib 时，要么 NODELETE 钉住，要么干脆用 dlopen/dlsym。
- 单元测试补齐与覆盖率门禁（2026-11-29）：作为底层库，测试覆盖从 88.34% 提到**每条可达行都覆盖**（行覆盖 99.7%，未覆盖的 30 余行全是 llvm-cov 的收尾括号 artifact 与不可达防御体）。为此新增约 120 个内联单元测试，并补上三类此前完全没走到的路径：① **进程内 QUIC 服务端** `src/quic/testserver.rs`（BoringSSL 自建 QUIC 握手 + HTTP/3 帧，`quic::testserver` 下三个端到端测试真的握手并收发请求，含一条 SOCKS5 UDP ASSOCIATE 经中继的往返），把 `quic/crypto.rs`（密钥调度、BoringSSL 回调、错误翻译、ClientHello 解析）与 `quic/endpoint.rs`（发送/接收、drain 循环）大量胶水代码真正执行；② **真实 TLS 握手驱动会话缓存**：`session.rs` 用 btls 起一个回环 TLS 服务端、wreq 客户端连两次，覆盖 `IsolatingSessionCache::put`/`pop` 与「一代 bump 后旧 session 不可复用」；③ **WS 升级**：本地 101 服务端让 `WebSocketUpgrade::send` 真正发握手。另外把三处重复实现（`compressors`/`extension_types` 各三份）合并到 `policy::extension_types` 与 `compress::named_list`，删掉不可达的错误臂。`scripts/coverage.sh` + CI 的 `coverage` job（nightly + `cargo-llvm-cov` + `llvm-tools`）：分母只算 `src/` 与 `bindings/ffi/src/`（排除测试脚手架 `testserver.rs`），把未覆盖行分成「收尾括号 artifact」「不可达防御」「真正的行为行」三类，只有第三类非空才失败。确为不可达的少数分支在函数级标 `#[cfg_attr(coverage_nightly, coverage(off))]`（stable 下不生效、不影响构建），其余防御用 `debug_assert!`/`.ok()`/`if let ... filter` 等表达式形式从「未覆盖行」里消掉。当前 `cargo test --workspace` 414 项全绿、clippy `-D warnings` 干净。详见 `docs/testing.md`。
- 模块拆分与结构门禁（2026-11-29）：为「代码量将来可能破百万行」做了第一轮结构治理，原则是**规则用脚本跑**而不是写在文档里等人记。① **拆分超载文件**：`src/fingerprint/mod.rs` 2415 → 809 行（`codec`/`parse`/`catalog`/`json`/`emulation`/`install`/`registry`/`tests` 8 个文件，每个只回答一个问题）；`src/quic/crypto.rs` 2704 → 1560 行产品代码，测试移入 `crypto_tests.rs`（`#[path]` 声明，测试名不变）；`src/fingerprint/provider.rs` 1187 → 798 行，注册表独立为 `registry.rs`。② **切断真实的模块环**：`policy` 原先经 `profile::H3Setting` 依赖 `profile` 根，把 `H3Setting`/`Http3Profile` 下沉到 `profile::shared` 后 `policy` 成为无依赖叶子。现在唯一允许的双向依赖是 `profile ↔ fingerprint`（记录可 `extends` 预设、预设可解析到记录，属公开 API），`scripts/check_structure.py` 只放行这一对，其它环一律失败。③ **新增门禁**：`scripts/check_structure.py`（文件产品代码 900 行预算 + 模块图无环 + 叶子不得反向依赖编排层，`--verbose` 打印图）、`rustfmt.toml`（`max_width`/`chain_width` = 140）、`.cargo/config.toml`（`missing_debug_implementations`/`unused_qualifications`/`rust_2018_idioms` + clippy `all`）。CI 的 `test` job 加了 `rustfmt --check`（限定本仓库路径，因为 `vendor/` 有独立 workspace 根）与结构检查。④ **格式与覆盖率的耦合**：按默认 100 列折行会把 `.map_err(|_| …)?` 的 `?` 拆到独立行，llvm-cov 把它算成「只在错误臂覆盖」，门禁从 0 报出 29 行假失败；调 `chain_width` 后剩下 3 处**真实**未测错误分支，补了两个测试（`open_client_initial` 的 AEAD 校验失败、`RemoteProvider` 的 ETag/304 缓存路径），第三个（缓存锁中毒）按既有 `unwrap_or_else(|poisoned| poisoned.into_inner())` 写法改为不可能失败——现在门禁 43/43 全绿。⑤ 文档：新增 `docs/architecture.md`（分层图、文件预算、改名不改公开路径的约束、新增代码放哪五条规则），`docs/testing.md` 补「格式与覆盖率的关系」与测试文件位置。公开路径未变：`fingerprint::provider::register_provider` 等由 `provider.rs` 的 `pub use` 转发到 `registry`，`tests/providers.rs`、`examples/custom_provider.rs` 与外部文档无需改动。验证：`cargo test --workspace` 415 项全绿（较此前 +1）、`clippy --workspace --all-targets -D warnings` 干净、`RUSTDOCFLAGS="-D warnings" cargo doc` 干净、`check_structure.py` 34 个模块无环、`coverage.sh` 全绿。
- 结构治理第二轮：长驻进程的内存增长与重复入口（2026-11-29）。在拆分之后复查「百万行/长驻服务才会暴露」的问题，修了三处：① **`refresh_providers` 的永久泄漏**——合并视图 `snapshot()` 返回 `&'static`（公开契约 `records() -> &'static [&Fingerprint]` 不能改成引用计数，否则旧视图会悬垂），所以 `rebuild` 只能泄漏；原来每次刷新都重建，按小时刷新多年的进程会持续增长。改为**先比较再重建**：只有某个 provider 的序列化结果真的变了才 `rebuild`，304/内容未变的刷新不再分配。新增 `#[cfg(test)] REBUILDS` 计数器与该用例（同一把串行锁内前后对比，避免并行用例干扰）。② **同名转发薄包装**——`prepare.rs`、`profile/spec.rs`、`fingerprint/parse.rs` 各自留了一份 `fn extension_types(spec) { policy::extension_types(spec) }` 和 `fn compressors(spec) { ...named_list(spec) }`。同一入口复制三份、改的时候容易漏，已全部删除并让调用方直接走 `policy::extension_types` / `profile::compress::named_list`。③ **把这条也做成门禁**——`scripts/check_structure.py` 新增逐行扫描：函数体只有一条跨模块调用且**与被调函数同名**才算违规（同名转发必然是重复入口）；标准库/外部 crate（`Box::leak`、`getrandom::fill`）、`Self::`、同模块内的公开重载（`cookie_headers` → `cookie_headers_for`，是为让调用方少传协议参数）都在白名单里。正反例都实测：故意加回一个 `extension_types` 转发会被抓到，恢复后为绿。验证：`cargo test --workspace` 417 项全绿、clippy `-D warnings` 干净、rustdoc 干净、格式与结构门禁 OK、覆盖率 `OK: every reachable line is covered`；`docs/architecture.md` 新增第 4 条规则「不要写同名转发」。
- 覆盖率 100% 攻坚与测试暴露的三个问题（2026-11-30）。把 18 行「不可达豁免」逐条重审，凡能构造输入打到的一律改成真测试，同时修掉过程中暴露的缺陷：① **签名算法被静默丢弃（真缺陷）**——`SSL_CTX_set1_sigalgs_list` 对不认识的名字是**静默忽略**，于是一条含未知名的列表会发出比要求更短的列表，全是未知名时甚至一个都不发，而 `ProfileSpec::install` 仍返回 `Ok`；对比之下 `Fingerprint::wire_check` 对同样的输入报 `INVALID_SIGNATURE_ALGORITHM`。新增 `policy::unknown_sigalgs_message`，在 `ProfileSpec::tls_options`、`Prepared::prepare` 的 TLS 与 QUIC 两侧、`Fingerprint::http3_profile` 四处统一拒绝，旧测试（断言「未知名当名字列表放过」）改为断言新契约。② **测试并行竞态（真缺陷）**——`REBUILDS` 计数测试用模块内 `SERIAL` 锁，但 `fingerprint::tests` 里的用例也改注册表，全量跑约 50% 失败；改为 crate 级 `REGISTRY_LOCK`，所有改注册表的测试共用，连跑 10 次零失败。③ **门禁口径错误（前面导致的假失败）**——llvm-cov 把测试代码也计入分母，于是测试里的 `panic!`/`unreachable!` 分支变成「未覆盖可达行」，加测试反而拉低覆盖率；`scripts/coverage.sh` 改为只统计每个文件第一个 `#[cfg(test)]` 之前的产品代码。④ **可测性改造**：`VersionPool::pick` 的随机源抽成 `Rng` trait（注入必失败实现可测回退）、`forward_quic` 拆出 `forward_one` 并用连接到无人监听端口的 UDP socket 拿 `ECONNREFUSED` 真打到 `Err(_) => break`、`open_client_initial` 构造 tag 错误的 Initial、`Fingerprint::http3_profile` 的未知签名名。⑤ 删除失效豁免条目并复核：`recv_failed`、`sigalg_names_list`、`first_candidate_when_no_rng`、`pseudo_letter_rejected` 调用行等，`refresh_providers` 的 `serde_json` 失败臂改为 `expect`（纯数据不可能失败）。结果：`cargo test --workspace` **426 项全绿**（净增 9 个测试），门禁 **24/24（12 括号 artifact + 12 不可达防御）**，剩余豁免每一条都在 `docs/testing.md` 里写明为什么构造不出来。另：清理了 `target/` 下 8.3G 的旧覆盖率产物（磁盘曾到 91%，导致一次 OOM 与一次编译失败）。
- README 双语化与仓库元数据（2026-11-30）：`README.md` 改为**英文默认**（全文重写，10 节与中文版一一对应），原中文稿移到 `docs/README.zh-CN.md` 并加上 `[English](../README.md)` 语言切换；两份顶部都有指向站点与另一语言的链接。同步更新四处依赖 README 的清单：`scripts/sync_agent_mirror.py`（DOCS 加中文 README）、`scripts/check_agent_entry.py`、CI 的 agent 入口门禁、以及站点 `website/public/` 副本。移到 `docs/` 后中文稿的相对链接会全断（原稿按仓库根写 `docs/embedding.md`、`bindings/ffi/README.md`），已按新基准批量改为 `embedding.md` / `../bindings/ffi/README.md` 并逐条验证 0 断链。站点 `LimitsPage.tsx` 里指向 README 的锚点原本是中文标题 `#boringssl-补丁…`，现改为英文标题锚点并附中文 README 链接；`npx tsc --noEmit` 与 `vite build` 均通过，`dist/` 里两份 README 都在。GitHub 仓库元数据一并更新：description 改为英文（48 个浏览器指纹 + 162 条抓包记录 + 9 种语言 C ABI 绑定），homepage 指向站点，topics 从 0 补到 12 个（rust / curl-impersonate / tls-fingerprint / http2 / http3 / quic / boringssl / ja3 / ja4 / scraping / ffi / browser-fingerprinting）。验证：`cargo test --workspace` 426 项全绿、格式/结构/入口门禁全绿。
- README 重写与仓库元数据（2026-12-01）：`README.md`（English，默认）与新增的 `README.zh-CN.md`（简体中文）改为同一套章节、同一套数字重写，两者都在仓库根；数字按 `src/fingerprint/builtin.json` 与 CI 产物重新核对（48 预置、242 条基础记录 + 49 别名、28 家族、185 条 exact、17 个 C ABI 函数、18 个发布平台、9 套语言封装、最新 release v0.3.0），旧的「162 条记录」表述全部替换。中文稿从 `docs/README.zh-CN.md` 移到根目录，站点副本改发 `/README.zh-CN.md`，`scripts/sync_agent_mirror.py`、`scripts/check_agent_entry.py`、CI 门禁与 `website/src/pages/LimitsPage.tsx` 的链接同步更新；`bindings/ffi/README.md` 额外发布一份到 `/bindings/ffi/README.md`，使两份 README 的仓库路径链接在站点上原样可用。GitHub 仓库 description 改为英文并补上 242/48/9 的数字，topics 补至 20 个（新增 tls、browser-emulation、http-client、anti-bot、web-scraping、cloudflare、cross-platform、python-bindings），homepage 保持指向站点。验证：`python3 scripts/check_agent_entry.py` 与 `sync_agent_mirror.py --check` 全绿、两份 README 的相对链接与页内锚点 0 断链、`npx tsc -b` 与 `vite build` 通过。


## 2026-12-07 ABI 9：把绑定侧的重复逻辑下沉到 Rust

审查结论：49 个 C 函数 7 个封装都声明齐全，重复不在函数层而在语义层——每个封装都在各自语言里重算 Rust 已经算好或本可以算好的东西。ABI 9 把这些一次性收进库里（append-only，旧封装不受影响）：

- response 新增 `decoded_text`（最终文本，恒为 string，body 为 UTF-8 时即 body，否则为按 `encoding` 解码的结果）——9 个封装不再分支 `body`/`text`/`encoding`/`body_is_text` 去实现 `Response.text`；
- response 新增 `body_base64`（原始字节，标准 base64，与 `body_is_text` 无关）——9 个封装不再手写 hex 解码；`body` 保持 ABI 1-8 的 hex/text 语义不变；
- 新函数 `rci_form_boundary(profile, style)`——给自建 multipart body 的封装用浏览器原样的边界（webkit `------WebKitFormBoundary` + 16 字母数字 / firefox `------geckoformboundary` + 32 hex），不再自造 `----webkitformboundary` 或 `----RequestsGoBoundary`；
- 请求选项 `body_encoding`（`text`/`hex`/`base64`），`body_hex` 仍是 ABI 8 拼法；
- 错误分类补充：`scheme "ftp" is served by rci_ftp_get` 归为 `invalid_schema`（下游据此抛 `InvalidSchema`）。

同步改动：`rci.h`/`abi-lock.json`/`abi-shapes.json`/`abi_guard_generated.rs`/`docs/native-api.md`/`docs/abi-timeline.md` 升到 ABI 9（50 个函数）；9 套封装（Python/Node/Go/Java/C++/C#/PHP/Ruby/Dart）全部切到 `decoded_text`/`body_base64`，并各自加 `form_boundary` 入口与 `rci.h` 漂移门禁；Python 封装补齐 `_HANDLE_OPTION_KEYS` 里漏掉的 http3/quic/ws 键、修 `form_boundary` 的 bool→style 翻译、补 `_BUILTIN_SIGNATURES` 缺的 11 条。下游 `any-requests-python`（ABI 5→9，449 测试通过）、`any-requests-go`（multipart 边界改走引擎）同步。

验证：`check_abi.py`、`gen_signatures.py --check`、`render_api_reference.py` 均绿；Rust 侧 22+133+2+13 项测试通过；9 套封装实测：Python 50、Node 25、Go 全绿、Ruby 55、PHP 45、C++ 47、C# 53、Java 23（各 1 项跳过为联网用例）。

## 2026-12-02 高版本 Chrome 扩展字段核验（已修复）

用户反馈"Chrome 高版本扩展字段支持不完整"。实测复现：

1. **默认构建（stock BoringSSL）**：`echo chrome160` 出 17 个非 GREASE 扩展，
   JA4 `t13d1517h2_..._dcad5a053991`；抓包是 18 个、`t13d1518h2_..._4980c97edce0`。
   缺 4832（server padding request）、ML-DSA 三个 sigalg、sigalg 的 GREASE。
2. **打补丁构建**：三者全部发出，chrome160 / chrome159 / chrome153 的 JA4
   与抓包完全一致（`goal-evidence/echo-patched`）。
3. **根因不是 BoringSSL 能力，而是能力没进默认构建**：
   - `scripts/boringssl/chrome4832.patch` 需要 `BORING_BSSL_SOURCE_PATH` 才会被应用；
   - `.github/workflows/release.yml` 与 `ci.yml` 都直接 `cargo build`，从不设置它，
     所以发布出来的库（含 C ABI）没有 4832，`cfg(chrome_4832)` 恒为关闭；
   - 另外 `scripts/boringssl/build.sh --env` 把 `--env` 当输出目录，导出的
     `BORING_BSSL_SOURCE_PATH=--env`，README 里那条命令根本不工作。
4. **默认构建的 `deviations` 仍为空**：`chrome153/154/155/158/159/160`、
   `chromium157`、`tlsclient_chrome152` 在 stock 构建上静默少发 4832 + ML-DSA +
   sigalg GREASE，记录却标 `exact`、`deviations: []`，fidelity 撒谎。
5. `pre_shared_key`（chrome158/159 抓包）按设计不算缺口：fresh session 无 ticket。

修复（2026-12-03）：
- 把 btls-sys / btls / tokio-btls 收进 `vendor/`，btls-sys 无条件应用
  `patches/boringssl-chrome-extensions.patch`。默认 `cargo build`、CI、
  发布压缩包、下游 path/git 依赖从此都能发 4832 / 30032 / 精确 padding /
  ML-DSA / sigalg GREASE。新建 `CARGO_TARGET_DIR=target/fresh-build` 验证：
  chrome160 JA4 = `t13d1518h2_8daaf6152771_4980c97edce0`，4832 在线上。
- 本 crate 新增 `build.rs`：从 btls-sys 的 bindings 探测
  `SSL_CTX_set_server_padding_request`，设置 `cfg(chrome_extensions)`；
  找不到时 `Fingerprint::deviation_against_linked_build` 会把 4832/30032/21
  写进 deviations，记录不再谎称 exact。（同时修好 cargo-llvm-cov 的
  `build/<pkg>/<hash>/out` 布局探测，以及 `wreq` 的 `cfg(chrome_4832)`。）
- `scripts/boringssl/build.sh --env` 的 bug：`--env` 被当作输出目录，导出
  `BORING_BSSL_SOURCE_PATH=--env`，README 里那条命令实际不可用；已修，并改为
  优先使用 `vendor/btls-sys` 作为补丁来源。
- 新增 3 条 wire 测试读真实 ClientHello 断言 4832/51764/ML-DSA/GREASE/30032，
  防止补丁从默认构建里悄悄掉出去。

## 2026-12-03 C ABI 3：流式、WebSocket、verify=False

- **`rci_request_stream`**：一次请求，`RciHeadCallback` 先给状态/版本/最终 URL/头，
  `RciChunkCallback` 每 64 KiB 给一块 body；回调返回非 0 中止（返回
  `{"aborted":true}`），正常完成返回 `{}`。uerdata 以 `usize` 承载，避免
  `*mut c_void` 让 future 失去 `Send`。
- **WebSocket 四个函数**：`rci_websocket_open`（走 handle 自己的 emulated client，
  升级请求带该 profile 的 ClientHello 与 ws 头）、`send`、`recv`（`{"kind","body",
  "body_is_text"}`）、`close`。socket 存在 handle 内，await 期间从 Mutex 取出再放回，
  不持锁跨 await。
- **`insecure` 选项键**：`ClientBuilder::insecure(bool)` 只把连接器的
  `tls_cert_verification(false)`/`tls_verify_hostname(false)` 打开，emulation 与
  连接池不变，所以 `verify=False` 不改任何指纹字段。
- **ABI 3 门禁**：`abi-lock.json` 22 个函数、`abi-guard-generated.rs` 由
  `tools/check_abi.py --add` 重生成（回调参数在 Rust 侧是 `Option<fn>`），
  `docs/abi-timeline.md` 重生成；`tools/check_abi.py`、`test_check_abi.py`、
  `tests/shapes.rs`、`cargo clippy -D warnings`、`rustfmt --check` 全绿。
- **测试**：`bindings/ffi/tests/abi.rs` 新增 4 个（head+chunk 顺序、回调中止、
  无回调消费、自签证书默认拒绝/insecure 通过）；`tests/shapes.rs` 新增两个返回形状。
  `cargo test -p rust-curl-impersonate-ffi` 32+9 项全绿。

## 2026-12-03 扩展位回归：五道门禁

缺口不是某一条记录的问题，而是"改动后没有全量核对"。现在五道门禁迭加：

1. `tests/extensions.rs::every_record_reproduces_its_captures_extension_set`
   —— 逐记录开本地 socket 读真实 ClientHello，逐扩展与 `tools/capture/raw`
   的抓包比对。负向验证：去掉补丁构建后，它点名 `chrome153–160/chromium157`
   缺 4832、`utls_chrome58/62/70/360_11_0` 缺 30032，并报告 ML-DSA 记录建不出。
2. `REQUIRED_EXTENSIONS`（同测试文件）—— 4832/30032/51764 即使 `deviations`
   说"发不了"也必须上线；清单被断言等于"声明这些 id 的记录集合"
   （`required_extension_list_covers_every_declaring_record`）。
3. `tools/check_extensions.py` —— 抓包里有、记录既没声明也没解释的扩展即失败。
   负向验证：删掉 chrome158 的 4832 声明后它报 `chrome158: [4832]`。
4. `tools/check_regression_baseline.py` + `tools/regression-baseline.json`
   （291 条记录 × 18 个字段）—— 任何静默漂移按记录名和字段报出。
   负向验证：改 chrome160 的扩展集一条，它报 `extensions changed` 并给出前后值。
5. `tools/capture/check_new_versions.py` —— 实测发现库内缺 Chrome 161
   （161.0.8196.0 Canary）与 Firefox 163/164，并打印下一步抓包命令。

CI 的 `test` job 与 release 的 `test` job 都接入 2/3/4；1 随 `cargo test` 自动跑。
另加第 6 道 `tools/check_escape_hatches.py`：豁免清单（REQUIRED_EXTENSIONS 行数、
抓包差异豁免 21/41、生成器 SUPPORTED_EXTENSIONS 计数）任何增长都必须显式
`--update`，防止门禁靠偷偷加 skip 变成永远通过。
文档：`docs/extension-watch.md` 第四节、`docs/testing.md` 新增"扩展位回归"。

端到端：CFT 161 抓包 → `gen_fingerprints.py` → 三道门禁 → 记录入库。
- 门禁自测 `tools/test_check_extensions.py` + CI 步骤：改坏抓包/基线/计数后
  三道新门禁都必须失败（3/3 通过）；静默通过的门禁比没有更糟。
- 端到端验证：`check_new_versions.py` 实测发现 Chrome 161.0.8196.0 Canary 与
  Firefox 163/164 未入库，正在下载 CFT 161 抓包，走"抓包 → 生成 → 门禁"全流程。
- 端到端完成：CFT Chrome 161.0.8196.0（Canary）已抓包入库为 `chrome161`
  （JA4 `t13d1519h2_8daaf6152771_3d1b1b7bef36`，21 扩展含 4832/51764/41），
  三道门禁各自触发并放行；证据 `goal-evidence/regression-gates/2026-12-03-e2e.txt`。

## 2026-12-03 Native API 文档：逐函数完整参考 + 过期门禁

- `docs/native-api.md`（发布副本 `website/public/docs/native-api.md`）由
  `tools/render_api_reference.py --render` 生成：22 个函数的原型、`@since`、
  返回所有权、每个参数"调用方传什么"、`options_json` 九个键的类型/默认/语义、
  两个回调 typedef、每个返回 JSON 键的含义，全部从 `rci.h`、`abi-lock.json`、
  `abi-shapes.json` 与 Rust 文档注释抽取，不手写。
- 旧文档落后：README/embedding/website 写的是 ABI 2、17 个函数；已统一为 ABI 3、
  22 个函数，并从头文件、CLI 与 FFI README、embedding、wrapper-guide、
  agent.md 全部链到新参考。
- 门禁：CI 与 release 的 `python3 -I tools/render_api_reference.py` 过期即红
  （新增/删除/重排函数或 `@since` 变动都会触发）；`tools/test_check_extensions.py`
  的第 4 项证明它确实会失败。`docs/native-api.md` 已登记进镜像清单与
  agent 入口的文档存在性检查。
- 顺带修正头文件两处与实测不符的说明：`follow_redirects`/`follow_safe` 的真实
  重定向语义，以及 `rci_websocket_send` 的 `payload` 是 `length` 字节而非
  NUL 结尾串。`abi-lock.json`/`abi-shapes.json`/`abi-timeline.md` 全绿不报错，
  说明只有注释在改，契约未动。

## 2026-12-03 ABI 4：对齐 curl_cffi 的 API 面

对照本机安装的 curl_cffi 0.15.0（`~/.local/lib/python3.12/site-packages/curl_cffi`）
梳理其 `Session`/`RequestParams`/`WebSocket`/`ExtraFingerprints`/`Response` 公开面，
差距与补齐状态见 `goal-evidence/cffi-api-gap-analysis.md`。

新增两个函数（ABI 4，24 个函数）：
- `rci_request_with_options(handle, method, url, options_json)`：`headers`、`body`/
  `body_hex`、`params`（`+`/`%XX` 编码）、`json`、`form`、`auth`（Basic）、
  `timeout_ms`、`allow_redirects`、`accept_encoding`、`http3{addr,host,path}`；
  响应在 `rci_request` 形状上增加 `ok`/`reason`/`elapsed_ms`/`download_size`/
  `redirect_count`/`primary_ip`/`primary_port`。
- `rci_client_cookies(handle)`：cookie jar 的 `name/value/domain/path/secure/
  http_only/expires`。Rust 侧 `ChangeLog` 从只存 name/value 改为解析
  Secure/HttpOnly/Domain/Path/Max-Age/Expires，按 name+domain+path 删除。

同步：`rci.h`/锁/守卫/形状/时间线/`docs/native-api.md` 全部重生成；Java/Go/Node/
PHP/Ruby/C#/Dart 声明补齐（PHP 此前连 ABI 3 都没声明，一并补上并按 ABI 4 装载通过）；
Python 增加 `Client.request_options`/`Client.cookies`，`smoke.py` 覆盖新路径；
PHP 增加 `cookies()`/`requestWithOptions()` 并实测。

## 2026-12-03 ABI 4 完整化：curl_cffi 全表面接进 Native 层

对照 curl_cffi 0.15.0 的 `Session`/`RequestParams`/`ExtraFingerprints`/`Response`，
把此前留作"下一批"的项全部补齐（状态表见 `goal-evidence/cffi-api-gap-analysis.md`）：

- **指纹旋钮**：`options_json` 新增 `base_headers`、`ciphers`、`curves`、`sigalgs`、
  `target_name`、`http2_settings`/`window_update`/`initial_window_size`/`streams`/
  `no_priority`/`pseudo_order`、`extension_order`、`grease`、`alps`、
  `cert_compression`、`session_ticket`、`pre_shared_key`、`signed_cert_timestamps`、
  `status_request`、`trust_anchors`、`record_size_limit`、`delegated_credentials`、
  `key_shares_limit`、`form_boundary`、`header_order`、`http3_*`、`quic_*`、`ws_*`、
  `proxy_credential_no_reuse`。
- **自定义指纹**：`ja3`/`akamai` 字符串（handle 与逐请求都支持），新增
  `src/fingerprint/ja3.rs` 解析两张表；未知 cipher/group 在建句柄时就报错。
- **文件上传**：`files` 生成 multipart，boundary 用预设的 WebKit/Firefox 风格。
- **逐请求 TLS 覆盖**：`ciphers`/`curves`/`extension_order`/`ja3` 走
  `RequestBuilder::emulation` + 客户的 `Group`，不重建连接池。
- **重试与证书**：`retry`、`retry_statuses`、`ca_pem`；`ClientBuilder` 加
  `retry`/`tls_cert_store`，crate 重导出 `RetryPolicy`/`CertStore`。
- **新函数**：`rci_client_options`（ABI 4，第 25 个）回读句柄的 options，
  ja3/akamai 已展开。

验证：`cargo test --workspace` 全绿（304 + 50 等）；19 条 ABI 集成测试覆盖
ja3/akamai、multipart、逐请求 ja3、retry、ca_pem、options 回读；
Python 实测 options 展开正确、multipart 与逐请求 ja3 返回 200。

## 2026-12-03 ABI 4 收尾：逐请求旋钮、terminate、base_url、字节数

- `rci_request_with_options` 新增逐请求的**连接器级**键（`base_headers`、
  `header_order`、`http2_*`、`grease`、`alps`、`cert_compression`、
  `session_ticket`、`signed_cert_timestamps`、`status_request`、
  `record_size_limit`、`proxy`），走与建句柄同一份 `Overrides`
  （`prepare::apply_overrides`），请求级 emulation 带客户端的 Group，
  不重建客户端、不丢连接池与 cookie。
- `rci_client_terminate` / `rci_client_reset_terminate`（ABI 4，第 26/27 个函
  数）：`Notify` latch；在飞请求返回 `{"error":"terminated"}`，后续请求立即失败。
- `base_url`：相对 URL（`/path`、`path`）在发送前解析到 base；
  `rci_request`/`rci_request_with`/`rci_request_stream`/`rci_websocket_open` 都生效。
- 响应新增 `upload_size`、`header_size`。
- 全部 8 套绑定现在声明全部 27 个函数（Go/Node 补齐了此前缺的 ABI 3
  stream/WebSocket 五个）。

## 2026-12-03 绑定收尾：Go/Node/C++/Ruby/C#/Dart/PHP 全部可调 ABI 4

此前 Go 的 `rci.go`、C++ 的 `rci.hpp` 没有任何 ABI 3/4 封装方法，Node/Ruby/C#/Dart 只有声明没有门面方法。

- **Go**：`RequestWithOptions`/`Options`/`Cookies`/`Terminate`/`ResetTerminate` + cgo 包装；新增 `TestOptionsCookiesAndTerminate`。
- **Node**：`requestWithOptions`/`options`/`cookies`/`terminate`/`resetTerminate` + `http3Get`；测试 14/14。
- **C++**：`Client::requestWithOptions/options/cookies/terminate/resetTerminate`、`Library::http3Get`；`tests.cpp` 35/35。
- **Ruby**：同名方法 + 测试（35/35）。
- **C#**：`RequestWithOptions/Options/Cookies/Terminate/ResetTerminate`；`Cookies`/`Options` 返回原始 JSON（`DecodeObject` 只支持平铺字符串列表）；34/34。
- **Dart**：`requestWithOptions/options/cookies/terminate/resetTerminate`（无 SDK，静态核对 lookup + 方法）。
- 所有绑定的「rci.h 暴露 N 个函数」门禁统一到 **27**（此前 Ruby/C#/Dart 写死 22，PHP 文案 25 实值 27，逻辑本就错）。
- **PHP** 30/30。

## 2026-12-03 curl_cffi 面全部有 Native 路径（收尾）

逐项核对 curl_cffi 0.15.0（`Session`/`RequestParams`/`Response`/`WebSocket`）
后补齐的最后一批：

- **handle 级**：`cookies`（预置 jar，`ChangeLog::seed`）、`params`（每个请求追加
  查询串）、`auth`（每个请求 Basic，逐请求 auth 仍覆盖）、`default_headers`
  （`base_headers` 的 curl_cffi 别名）。
- **逐请求**：`referer`、`max_recv_speed`（按平均速率 sleep）。
- **响应**：`ok`/`reason` 现在在 **所有** 响应（`rci_request`/`rci_http3_get`/
  选项响应）上，`ok` 统一为 curl_cffi 的 `200 <= status < 400`；`upload_size`
  对 multipart 也精确（`Form::compute_length` 公开）；`header_size` 对 HTTP/1.x
  与线上字节逐字节核对（65 == 65），HTTP/2 为该组头的 HTTP/1.1 尺寸。
- **terminate**：守卫覆盖 send + 整个响应体读取（含流式），慢响应实测 0.6s
  返回 `terminated`（原本要等 5s）；注册 waiter 先于读 flag，无丢唤醒窗口。
- **绑定**：Python 加 `iter_content`/`iter_lines`/`__bool__`/`elapsed`/`history`；
  Go/Node/C++/Ruby/C#/Dart/PHP 的门面方法与测试补齐，各绑定「暴露 N 个函数」
  门禁统一到 27。

状态表 `goal-evidence/cffi-api-gap-analysis.md`：curl_cffi 公开面 **无一项缺 Native
路径**；仅剩两项传输层近似（HTTP/2 的 header_size 为 HTTP/1.1 尺寸的换算；
terminate 在 poll 边界生效，不撕断已写一半的记录），均已文档化。

## 2026-12-03 curl_cffi 0.17.1b1 对照：DNS/DoH、头删除、`"safe"` 重定向、PEM 证书

clone curl_cffi 0.17.1b1（commit `46da6d0`）逐项比对后补齐的最后一批：

- **`headers={"Name": None}`**：handle 与逐请求都支持"删除"语义（`""` 仍是发送空值）。
  wreq 新增 `RequestBuilder::remove_header` 与 `RemovedHeaders` 扩展，
  `ConfigService` 在合并客户端默认头**之后**再删，因此连预设的 `accept-language`
  也能删；扩展随重定向请求一起克隆，跳转后仍生效。`json=` 不再补回被显式删除的
  `Content-Type`。
- **逐请求 `allow_redirects`**：`true` / `false` / `"safe"`（仅 GET/HEAD 跟随）；
  显式 `max_redirects` 上限对齐 curl_cffi 的 30。handle 默认当时仍是"不跟随"
  （本库既有契约，8 套绑定测试锁定；该默认已在同日第二轮改为跟随，见下）。
- **`response_size`**：选项响应新增 `download_size + header_size`，对齐
  `Response.response_size`。
- **`dns` / `doh_url`**：handle 级新键。`src/dns.rs` 自带 DNS 实现：UDP 查询
  A/AAAA、截断改走 TCP、CNAME 链解析；DoH 走 RFC 8484 POST，内部 wreq 客户端
  继承 `insecure` 与 `ca_pem`。代理主机同样经该解析器，系统解析器不再被调用。
- **PEM 客户端证书**：`cert_pem_base64` + `key_pem_base64`（PKCS#8），对齐
  curl_cffi `cert=(cert, key)`；两者必须成对，和 PKCS#12 同时给出时 PEM 优先。
- 验证：`cargo test --workspace --release` 全绿（core 310、FFI 69、shapes 12 等）；
  新增 5 条 `src/dns.rs` 单测（UDP 服务器、TLS DoH 服务器、CNAME 链、SERVFAIL）
  与 5 条 ABI 集成测试（`dns`/`doh_url` 端到端、非 https 拒绝、非 IP 拒绝、
  PEM 半对拒绝）；六项门禁全过（ABI 27 函数、结构预算、扩展、来源、回归基线）。

## 2026-12-03 第二轮：自省、绑定便利、逐请求连接器、默认跟随重定向

第一轮列出的四组剩余差异全部处理完毕（绑定语言内部的循环式便利除外）：

- **libcurl 自省有 Native 路径**：`curl_options`（handle 与逐请求）接受一张
  有文档的数字 `CURLOPT_*` 码表，落到具名选项；不支持的码直接报错，不静默
  忽略。`curl_infos` 接受数字 `CURLINFO_*` 码，值放在响应的 `infos` 对象里
  （总耗时/连接耗时、上下行字节与速度、Content-Length、HTTP 版本、有效
  method/url、重定向次数与目标、主/本地地址与端口、是否走代理、retry-after）。
  `debug` 在响应里记录 curl 形状的 `>`/`<`/`*` 轨迹。
- **响应新增 `request` / `request_size` / `redirect_url` / `text` / `encoding` /
  `cached` / `infos` / `debug`**，对应 `Response.request`、`CURLINFO_REQUEST_SIZE`、
  `CURLINFO_REDIRECT_URL`、`Response.text`/`encoding`、缓存命中与调试轨迹。
- **`default_encoding` 与 `cache=`**：解码优先级 Content-Type charset >
  `default_encoding` > utf-8；缓存键为 method + 规范化 URL + body 哈希，只缓存
  成功响应（2xx/3xx），命中标 `"cached": true`。`stream_buffer_chunks` 接受并
  文档化为兼容占位（回调模型没有 Python 侧 chunk 队列）。
- **逐请求 `dns` / `doh_url` / 客户端证书**：需要时派生第二个连接器，通过
  `ClientShares` 共享句柄的 cookie jar 与重定向日志；`proxy`/`interface` 本来
  就逐请求生效。
- **默认跟随重定向**：`follow_redirects` 默认 `true`，handle 安装带日志的
  redirect policy，`redirect_count` 与 `rci_client_activity().redirects` 在
  整包与逐请求两条路径上都准确；`follow_redirects: false` 停在首个 3xx，
  `follow_safe: true` 拒绝私网/回环目标，`max_redirects` 默认 30。8 套绑定
  测试同步改为断言"默认跟随 + 显式关闭"。
- 代码结构：重定向策略/`ClientShares`/`redirect_target_blocked` 抽到
  `src/redirects.rs`，`proxy_host_name` 移到 `src/dns.rs`，`src/client.rs`
  回到 900 行预算内。
- 验证：`cargo test --workspace --release` 全绿（core 310；FFI abi 74、
  shapes 12）；六项门禁全过；Python smoke + pytest、Node、Go、PHP、Ruby、
  C#、C++、Java 各套件实跑通过（Dart 本机无 SDK，改动为同构断言）。


## 2026-12-03 第三轮：逐请求指纹别名（impersonate / akamai / perk / verify）

收尾 curl_cffi `Session.request()` 签名里仍缺的逐请求参数：

- **`impersonate`**：逐请求切换整条 profile。走派生连接器（`derived_client`），
  仍共享句柄的 cookie jar 与重定向日志；未知 profile 直接报错。
- **`akamai` / `perk`**：`akamai` 展开为 `http2_settings`/`http2_window_update`/
  `http2_pseudo_order`；`perk`（`settings|pseudo_order|quic_transport_parameters`）
  展开为 `http3_settings`/`http3_pseudo_order`/`quic_transport_parameters`，
  handle 与逐请求都支持。空片段保留原设置，具名字段优先于别名；伪头顺序里的
  逗号按 curl-impersonate 约定去掉。
- **`verify` / `default_headers` / `cookies` / `discard_cookies`**：逐请求
  `verify:false` 派生关闭证书校验的连接器（`true` 强制打开）；`default_headers`
  是 `base_headers` 的 curl_cffi 名字；`cookies` 叠加在句柄 jar 之上（同名覆盖，
  jar 本身不变）；`discard_cookies` 派生不入 jar 的连接器。逐请求 `curl_options`
  补上 64/81（insecure）两个码。
- 特殊 HTTP/3 GET 路径也使用派生连接器，因此逐请求 `impersonate`/`perk` 在
  该路径同样生效。
- 验证：新增 5 条 FFI 单测与 2 条 ABI 测试（header-echo 服务器比对 UA 确实
  从 chrome110 换成 firefox162）；`cargo test --workspace` 全绿（FFI abi 76、
  lib 17）；Python smoke/pytest 通过；六项门禁全过。

## 2026-12-03 第四轮：真实 ECH、proxies 字典、逐请求 cookie 拆分、非 HTTP 边界

收尾与 curl_cffi 的六项残余差异：

- **真实 ECH**：`vendor/wreq` 的 `TlsOptions` 新增 `ech_config_list`，在
  `setup_ssl2` 里调 BoringSSL `SSL_set1_ech_config_list`；库暴露
  `ClientBuilder::ech_config` / `Overrides::ech_config`，ABI 接受 base64
  `ech_config`（句柄与逐请求）。测试验证 outer SNI 变成配置的 public name、
  持有对应密钥的服务端 `ech_accepted() == true`、坏 base64 在建连前报错。
  不自动查 DNS HTTPS 记录，HTTP/3 拒绝该键。
- **非 HTTP 协议**：请求路径校验 scheme，`ftp://`/`smtp://`/`telnet://` 等
  返回 `{"error":"unsupported scheme ...: this client speaks HTTP/1.1, HTTP/2,
  HTTP/3 and WebSocket only"}`；WebSocket 只接受 `ws/wss/http/https`。
- **libcurl 码表**：补 `CURLOPT_SSLVERSION`（32，5=TLS1.2、6=TLS1.3）、
  `CURLOPT_PROXYUSERPWD`（10006）、`CURLOPT_PROXYUSERNAME/PASSWORD`
  （10175/10176）；`rci.h` 列出全部支持的 `CURLOPT_*`/`CURLINFO_*`，
  其余码仍明确报错——这是与 libcurl 的刻意边界。
- **`proxies` 字典**：句柄与逐请求的 `{"http"/"https"/"all"/"scheme://host"}`
  映射，选择规则与 curl_cffi 一致（scheme → `all` → 主机专属覆盖）；
  逐请求映射替换句柄映射，`proxy` 与 `proxies` 同用报错。新增
  `proxy_auth`（两级），整包/流式/WebSocket 路径都套用。
- **逐请求 cookie 拆分**：新增 `OverlayCookies`，把逐请求 cookie 在 wreq 的
  cookie 层合并进句柄 jar，拆分按协商后的 HTTP 版本执行；`https://` 最终
  走 HTTP/1.1 也只发一条 `Cookie`，`Set-Cookie` 仍回写句柄 jar。
- **重定向默认**：`rci.h`/`docs/embedding.md` 写明这是 ABI 4 的可观察变化，
  ABI 3 封装需显式 `follow_redirects:false` / `allow_redirects:false` /
  `CURLOPT 52 = 0`。
- 结构：新增 `src/client/jar.rs`（cookie/会话访问器）与 `src/prepare/quic_tls.rs`
  （QUIC 侧 TLS 覆盖与版本拼写），`src/client.rs`、`src/prepare.rs` 回到预算内。
- 验证：`cargo test --workspace` 全绿——lib 314、api 11、extensions 2、
  fingerprints 24、providers 16、version_pool 17、wire 26、ffi lib 17、
  abi 85、shapes 12、doc 3；`cargo clippy --workspace --all-targets --
  -D warnings` 无告警；门禁全过：`check_abi.py`（ABI 4、27 函数签名与
  abi-lock 一致）、`check_structure.py`（38 模块、无环、全部 ≤900 行）、
  `audit_provenance.py`（243 条记录 0 问题）、`check_extensions.py`
  （243 条抓包扩展全部复现）、`check_regression_baseline.py`（312 行基线
  0 问题）、`gen_signatures.py --check`（rci.h 与 Java 绑定 27 函数一致）。

## 2026-12-03 第五轮：HTTP/3 走代理、绑定透传与 ABI 4 文档收口

第四轮之后剩下的「小尾巴」一次清完：

- **HTTP/3 经 SOCKS5**：`Client::http3_get_via` 把句柄/逐请求选中的代理接到
  QUIC 路径——只有 `socks5://`/`socks5h://` 且主机是 IP 时可行（UDP ASSOCIATE，
  `socks::udp_associate` + 本地 UDP 网关转发）；`http(s)://` 代理与
  `proxy_auth`/URL userinfo 明确报错，不再静默直连。ABI 的
  `rci_request_with_options` 的 `http3` 分支同步套用句柄与逐请求代理选择。
  新增 ABI 测试 `http3_rejects_an_http_proxy_and_socks_credentials`。
- **动态绑定不再维护选项白名单**：Node/Ruby/PHP 把未知键原样交给库，由 serde
  `deny_unknown_fields` 报 `unknown field ...`，拼写错误当场暴露；已识别的
  `proxies`/`proxy_auth`/`no_system_proxy`/`default_headers`/`base_headers`/
  `ech_config` 映射到 JSON 键。Ruby 的 `last_error` 还修了 Fiddle 把指针当整数
  打印的问题（`Fiddle::Pointer.new`）。
- **静态绑定补齐新字段并留逃生口**：Go/C#/Dart/Java 的 Options/Settings 增加
  `proxies`、`proxy_auth`、`no_system_proxy`、`default_headers`、
  `base_headers`、`ech_config` 与 `Extra`（重复键报错），将来 ABI 加键无需
  重新发版；四处 `requiredAbiVersion`/`ABI_VERSION` 由 2/3 统一为 4。
- **文档与镜像收口**：`rci.h` 补 `base_url` 键；`docs/embedding.md` 的 ABI 版本
  段改为「封装断言 >= 4，ABI 3 加 5 个函数，ABI 4 加 5 个函数并改默认跟随
  重定向」；`docs/wrapper-guide.md`、两份 README、`website/public/agent.md`
  的记录/函数/测试数字按本轮实测刷新（48 预置 + 312 条记录 = 360 个可选名，
  ABI 4/27 函数，9 套绑定）；skill 源仓库与站点镜像同步（api.md 重写为 ABI 4
  逐函数契约、verify_abi.py 检查 ABI 4 的 27 个导出、ABI 3 库按 22 个导出的下限放行、assets 换成当前绑定）。
- 验证：`cargo test --workspace` 528 项全绿（lib 314、api 11、extensions 2、
  fingerprints 24、providers 16、version_pool 17、wire 26、ffi lib 17、
  abi 86、shapes 12、doc 3）；`cargo clippy --workspace --all-targets --
  -D warnings` 与 `cargo fmt --check` 干净；门禁全过（ABI 4/27、
  38 模块无环、243 条记录 0 问题、312 行基线 0 问题、签名一致）。
  绑定实测：Python 21+1skip + smoke 全过、Java 18（17 跑 1 skip）、
  Go 16、Node 17（16 跑 1 skip）、PHP 33、Ruby 38、C++ 37、C# 41、
  Dart 32（31 跑 1 skip；SDK 3.14.2 本地实测，修掉 ABI 3/4 查询函数返回类型
  写成裸 `Pointer` 的编译错误，`dart analyze` 零告警，测试从仓库根、绑定目录
  与解包归档三种布局都能跑）。skill 的 `verify_abi.py` 对本机 ABI 4 库 18 项
  全过，另用一个导出了 22 个符号、`rci_version()==3` 的 C 替身验证 ABI 3
  分支 15 项全过；`check_agent_entry.py` 确认镜像 30 个文件与归档一致。

## 2026-12-03 第六轮：按 curl_cffi 0.17.1b1 审查逐项补齐

对照 `goal-evidence/curl-cffi-capability-audit-2026-12-03.md` 的缺口表逐项实现：

- **Cookie 作用域（4.1）**：`ChangeLog::cookies_with` 按 RFC 6265 过滤
  domain-match（host-only/IP 子域）、path-match、Secure 与过期项；`Set-Cookie`
  的默认 Path 与 Domain 校验同步收紧。
- **逐响应 `history`（4.2）**：`FetchedResponse` 记录本请求跟随的重定向，
  JSON 输出 `[{"status","url"}]`；不再复用句柄累计日志。
- **逐请求 `extra_fp`（4.6）**：`RequestOptions` 补齐 16 个字段（`permute_extensions`、
  `sigalgs`、`pre_shared_key`、`trust_anchors`、`delegated_credentials`、
  `key_shares_limit`、`key_usage_no_check`、`form_boundary`、`split_cookies`、
  以及 7 个 `http3_*`/QUIC 键），逐请求覆盖与句柄同源。
- **HTTP 版本控制（4.7）**：句柄与逐请求新增 `http_version`（`1.1`/`2.0`/`2tls`/
  `2_prior_knowledge`）；明文 `2.0` 实测发出 h2c prior-knowledge preface；
  `2tls` 拒绝 `http://`；`1.0`/`3` 明确报错。
- **重试延迟（4.8）**：`wreq::retry::Policy` 增加 `delay`/`jitter`/`backoff`
  （linear/exponential），重试层返回可 sleep 的 future；ABI 增加
  `retry_delay_ms`/`retry_jitter_ms`/`retry_backoff`，Python 绑定加
  `RetryStrategy`。
- **缓存文件后端（4.9）**：`cache.dir` 用 FNV-1a 文件名落盘，跨句柄/进程复用，
  原子写（临时文件 + rename）。
- **HTTP/3 请求面（4.4）**：新增 `Client::http3_request(_via)` 与
  `H3Endpoint::request_with(method, headers, cookies, body)`；调用方头覆盖/
  删除预设头，body 写成 DATA 帧，cookie 按 jar 作用域与预设拆分规则生成。
  FFI 的逐请求 `http3` 接受 method/headers/body/json/form/cookies/auth/
  accept_encoding/referer，响应补齐 `version:"HTTP/3.0"`、`url`、`headers`
  与详细尺寸键，`Set-Cookie` 回写 jar；只拒绝 multipart `files` 与逐请求
  `ech_config`。核心新增 `src/client/http3.rs`（client.rs 回到 900 行内）。
- 验证：`cargo test --workspace --no-fail-fast` 541 项全绿（lib 321、api 11、
  extensions 2、fingerprints 24、providers 16、version_pool 17、wire 26、
  ffi lib 19、abi 90、shapes 12、doc 3）；`cargo clippy --workspace
  --all-targets -- -D warnings`、`cargo fmt --check` 干净；门禁全过
  （`check_abi.py` ABI 4/27、`check_structure.py` 39 模块无环、provenance/
  extensions/baseline/escape-hatches 均为 0 问题、`gen_signatures.py --check`、
  `render_api_reference.py` 27 函数）。新增端到端 QUIC 测试
  `a_post_with_headers_cookies_and_a_body_reaches_the_server`，在真实
  握手上验证 POST、头覆盖/删除、cookie 与 body 到达服务端。

## 2026-12-03 并行会话协调：ABI 5 归 rust-curl-impersonate-9f

另一个会话（uds `/run/user/1000/cc-socks/471043.sock`，名称 `rust-curl-impersonate-9f`）
在 `bindings/ffi/src/lib.rs` 写 ABI 5（`rci_request_start/poll/job_free`，
随即 `rci_request_upload`），并且顺带重写了本会话在 ABI 4 提交的部分结构
（`multipart_form` 签名、`rci_request_with_options` 内部）。已通过 SendMessage
声明：本会话的改动止于 `3109ee1`，ABI 5 及其后续（upload、curl_options、
trust_env/no_system_proxy、async job）全归对方；并指出对方踩到的
`check_abi.py rust_type()` 未映射 `RciRequestJob` 导致 guard E0308 的问题。

本会话在对方在途代码上复验：`cargo build -p rust-curl-impersonate-ffi` 通过，
FFI 测试 92 + 19 + 12 全绿，说明 ABI 4 功能未因其重写而回归。

## 2026-12-03 ABI 5 落地于本树（requests-python-5c）

`requests-python-5c` 会话（做 `~/github/any-requests/requests-python` 的 curl_cffi
对齐）为「真异步」在本树实现了 ABI 5，并已在 `7b35c1c` 提交：

- `rci_request_start` / `rci_request_poll` / `rci_request_job_free`；`RciClient` 改为
  位置 1 的 `Arc<HandleInner>`，job 持引用，free 中途释放不再把 runtime 从工作线程下抽走。
- 顺带修三处：`rci_request_with_options` 未装 redirect 策略（`Response.history` 恒空）、
  `derived_client` 丢 `base_headers`（`impersonate="name:no"` 仍发预设头）、
  `http3_headers` 嵌在别的函数体里导致 HEAD 编译不过。
- `check_abi.py` 的 `rust_type()` 现把每个 opaque 句柄映射成其 crate 类型。

`rust-curl-impersonate-9f` 仍在 busy，未回复；若其实现与 `7b35c1c` 冲突，以本树的
`cargo test -p rust-curl-impersonate-ffi`（19+93+12）与 `tools/check_abi.py`
（ABI 5 / 31 函数）为准，按 ACK 顺序合并。

## 2026-12-03 ABI 5 补齐流式上传，curl_cffi `content=` 对齐完成

ABI 5 的第四个函数 `rci_request_upload` 落地（与 `7b35c1c` 的 job 三函数同一版）：

- C 侧新增 `RciReadCallback`（正数=字节数、0=结束、负数=失败），FFI 用
  `futures_util::stream::unfold` 每 64 KiB 拉一次，经 `wreq::Body::wrap_stream`
  交给请求构造器；HTTP/1.1 下长度未知，自动走 chunked。
- `options_json` 里再带 `body`/`body_hex`/`json`/`form`/`files`/`http3` 会被拒绝；
  回调失败把返回码拼进错误（`the read callback failed with N: ...`）；响应回填
  `upload_size`、`request_size`。
- Python 绑定：`Client.request(..., content=...)`、`request_options(content=...)`
  与 `request_upload` 接受 `str`/`bytes`/`bytearray`/`memoryview`/带 `read()` 的
  文件对象/`Iterable[bytes]`，生成器异常在 `_take` 之后原样抛回；`AsyncIterable`
  因同步 C 回调无法驱动事件循环而显式 `TypeError`。
- 测试：Rust `an_upload_streams_the_body_the_callback_produces` /
  `an_upload_reports_a_callback_error` / `an_upload_rejects_a_second_body_source` /
  `an_upload_requires_a_read_callback`；Python 上传 4 项（iterable、文件对象、
  生成器异常、第二 body 来源）。`testserver.py` 增加 chunked 请求体解析。
- 文档与门禁：`check_abi.py --add` 冻结至 ABI 5 / 31 函数并重生成时间线；
  `gen_signatures.py` 认识 `RciReadCallback`，Java `RciLibrary` 补齐 4 条声明；
  README（中英）、`bindings/ffi/README.md`、`docs/embedding.md`、
  `docs/wrapper-guide.md` 更新为 ABI 5/31；`docs/native-api.md` 重生成；
  审查报告 §4.3 标 ✅ 并记录残留（multipart `files` 仍走 base64）。
- 验证：`cargo test --workspace --no-fail-fast` 全绿（ffi lib 19 / abi 98 /
  shapes 12）、`cargo clippy --workspace --all-targets -- -D warnings` 与
  `cargo fmt --check` 干净、`check_structure.py`（39 模块）、provenance/
  extensions/baseline/escape-hatches 0 问题、`render_api_reference.py` 31 函数。

## 2026-12-04 ABI 5 铺满九个绑定，并补掉审查报告里的两处定性

第二轮把上一轮只落在 Python 的流式上传与后台任务推到了每个语言绑定，同时改正
两处审查报告里已经不准确的定性：

- 绑定面（每套都带自己的测试，全在本机离线服务器上跑过）：
  - Ruby：`DECLARATIONS` 31 条；新增 `RciJob`（`poll`/`wait`/`free`）与
    `Client#request_upload`。Fiddle 桥接上的两个坑：size_t 实参在该平台是
    `Fiddle::Pointer`（改按 `TYPE_LONG` 声明再 `to_i`），闭包调用的返回值也是
    `Pointer`（`take_string` 现在两种形状都接）。44/44。
  - Node：`DECLARATIONS` 31 条；`requestUpload` 接受 iterable 与 async iterable
    （async 源先 drain 再同步调用，因为 C 回调是被调用线程同步拉取），
    `Job#poll/wait/free`；koffi 的 `RciRead` 类型每个进程只能声明一次，故缓存。
    回调抛错先于 ABI 的 "-1" 错误抛出。21 pass / 1 skip。
  - PHP：inline cdef 补齐 4 个原型；`requestUpload(callable)` 与 `RciJob`；
    `Rci::jsonText` 拆出来给「先释放指针再看错误」用。38/38。
  - Go：cgo 声明 4 个新符号，外加一个 C shim `rci_upload_go` —— Go 指针持有
    接口时不能直接跨 cgo（"Go pointer to unpinned Go pointer"），改为把 source
    放进以 int64 为键的注册表，userdata 只传 id。`RequestUpload`/`RequestUploadFrom`、
    `ReadSource`、`Job`（`Poll`/`Free`）。19 tests。
  - C#：`ReadFn` 非托管委托 + `RequestUpload` + `Job`（`Poll`/`Wait`/`Dispose`）。
    46/46。
  - C++：header-only 层加 `requestUpload`（`std::function<optional<string>()>`）
    与 `Job::poll`。顺带修了 `detail::findKey` 的真 bug——原来用 `find` 扫全文，
    嵌套的 `history[].status` 会盖过顶层 `status`，重定向响应因此被读成 302。
    `rci::Reply` 前向声明解决 `Job::poll` 的类型顺序。42/42。
  - Java：`RciLibrary.Read` 改为 JNA `Callback` 接口（生成器同步产出 `Read`），
    `Client.requestUpload(Supplier<byte[]>)`、`Job`；JNA 会吞掉回调里的异常，
    故存下来在 C 调用返回后重抛。21 JUnit（1 个联网用例跳过）。
  - Dart：`requiredAbiVersion = 5`；`NativeCallable.isolateLocal` 做回调；
    `RciJob`。本机没有 Dart SDK，**未实跑**——只做过静态修改，测试也已补齐
    （36 项），等有 SDK 的环境验证。
- 文档/门禁：`gen_signatures.py` 认识 `RciReadCallback`（Java 侧生成 `Read`）；
  `docs/native-api.md` 重生成；`agent.md`（站点入口）、skill 的
  `references/api.md`/`SKILL.md`/`verify_abi.py`（EXPORTS 加 ABI5 四函数）/
  README / marketplace 描述同步到 ABI 5；`sync_agent_mirror.py` 重打包（30 文件）；
  skill 自带 Python/Java 资产已换成本仓库的 ABI 5 版本并实跑（26 passed，2 skip）。
  九套绑定的测试计数在 README/README.zh-CN/`docs/embedding.md` 里逐项更新。
- 审查报告：§4.3 与 §4.10 标 ✅（async 记明残留：三态 poll 仍需封装层驱动，
  `AsyncWebSocket` 无对应物）；§4.11 的「27 个函数」改为 31。
- 验证：`cargo test --workspace --no-fail-fast` 全绿（lib 321 / api 11 /
  extensions 2 / fingerprints 24 / providers 16 / version_pool 17 / wire 26 /
  ffi lib 19 / abi 98 / shapes 12 / doc 3，另 h3 兜底 2 项各 30 s）、
  clippy `-D warnings` 与 `fmt --check` 干净（修了 `http3_fallback.rs` 的多余
  `unsafe`），`check_abi.py` ABI 5/31、`gen_signatures.py` 31 函数、
  `render_api_reference.py` 31 函数、`check_structure.py` 39 模块、
  provenance/extensions/baseline/escape-hatches 全 0 问题、
  `check_agent_entry.py` 镜像同步。

## 2026-12-04 第三轮：Dart 实跑、multipart `@path` 流式、文档收尾

- **Dart 真的跑起来了**：本机没有 SDK，从 dart-archive 下了 3.7.0（`pubspec.lock`
  要求 `>=3.7.0`），`dart pub get` + `dart analyze`（0 issue）+ 全 36 项测试通过
  （1 项联网跳过）。修了三处只有真跑了才暴露的问题：`NativeCallable.isolateLocal`
  的 `exceptionalReturn` 必须是编译期常量（用 `const int _readFailure = -1`）、
  回调里存的 `Object?` 重抛要 `as Object`、测试里重复的 `echoed` 变量；
  `pubspec.yaml` 的 SDK 下限从 3.0.0 抬到 3.1.0（`NativeCallable` 自 3.1）。
- **multipart `files` 支持 curl 的 `@path`**：`[name, "@path", [filename, mime]]`
  在请求发送时从磁盘流式读出（`MultipartPart::stream_with_length` + 文件元数据
  长度），长度仍进 `upload_size`，base64 写法不变。`rci.h`、Rust 文档、
  `docs/native-api.md`（重生成）都写了。Rust 端测试
  `request_files_read_a_path_from_disk_as_the_body_sends` 用一个 200 KB 文件
  解 chunk 后逐字节核对线上 body；Python 端
  `test_request_files_stream_a_path_from_disk` 用 50 KB 文件核对
  `upload_size == 编码后的 form 长度`。
- 文档收口：Dart README（36 项、新增两段能力）、skill 仓库的 `README.md`
  版本段与 `SKILL.md` 的 ABI 分段（ABI 4 五项、ABI 5 四项写全）、
  `docs/embedding.md` 的 Java 计数（18→21）与「ABI 5 库上 18 项离线检查全过」；
  `docs/wrapper-guide.md` 的 Java 用例数。
- 验证：`cargo test -p rust-curl-impersonate-ffi --test abi` 99 项全绿（新增 1）、
  全 workspace 与 clippy `-D warnings` / `fmt --check` 干净、ABI 门禁 ABI 5/31、
  `render_api_reference.py` 31 函数、`check_agent_entry.py` 镜像 30 文件同步、
  Python 套件 28 passed/1 skipped、skill 自带 Python 资产 26 passed。

## 2026-12-04 第四轮：Cookie jar 写入口（ABI 5 追加 2 个函数）

审查报告 §4.1 的最后一段（「jar 仍只读」）补上了：

- 核心 `src/cookies.rs`：`ChangeLog::set` / `delete` / `clear`，
  `Client` 暴露 `set_cookie` / `delete_cookie` / `clear_cookies`。
- ABI 5 追加 `rci_client_set_cookie(handle, cookie_json)` 与
  `rci_client_delete_cookies(handle, selector_json)`，冻结到 ABI 5 / **33** 函数；
  `abi-shapes.json` 记录 `{}` 与 `{"removed":n}` 两个形状。
- 语义决定：绑定写入的「无作用域」cookie（`domain:""`）与服务端后来带 `Domain`
  的同名 cookie 视为同一个键（`same_cookie`），后者替换前者而不是两条都发；
  按名删除会删掉该名的所有作用域，按 `domain`+`path` 则删一个精确键。
- 九个绑定：Python `Client.set_cookie`/`delete_cookies`、Ruby `set_cookie`/
  `delete_cookies`、Node `setCookie`/`deleteCookies`、PHP `setCookie`/
  `deleteCookies`、Go `SetCookie`/`DeleteCookies`、C# `SetCookie`/`DeleteCookies`、
  C++ `setCookie`/`deleteCookies`、Java `setCookie`/`deleteCookies`、
  Dart `setCookie`/`deleteCookies`。
- 验证：Rust abi 99、shapes 13 全绿；Python 29/1 skip、Ruby 48/48、Node 22/0、
  PHP 42/42、Go 全部（含新 `TestCookieWriteForms`）、C# 50/50、C++ 46/46、
  Java 22 JUnit（1 skip）、Dart 40/40；clippy/fmt 干净；门禁 ABI 5/33、
  `gen_signatures.py` 33、`render_api_reference.py` 33、structure 39 模块、
  skill 的 `verify_abi.py` 把两个新导出计入 ABI 5 并实测全过、镜像 30 文件同步。

## 2026-12-04 第五轮：逐请求 HTTP/1.0 打通（修了 vendored wreq 的一个真 bug）

审查报告 §4.7 的最后一个缺口 `http_version:"1.0"` 补上，过程中发现根因不在 ABI：

- **wreq 的 `RequestBuilder::set_version` 只改了 config**，没有改底层 `http::Request`
  的 version。HTTP/1 编码器从 `http::Request.version` 写请求行，所以逐请求 1.0
  一直被悄悄写成 `HTTP/1.1`；`try_send_request` 里「连接是 HTTP/1、请求却要
  HTTP/2」的检查也因此从未触发过。修了两处：`set_version` 同时写入 http 请求，
  `From<Request> for http::Request` 再把 config 里的 version 复制过去（两条
  构造路径都覆盖）。
- ABI：逐请求 `http_version:"1.0"` 接受；句柄级仍拒绝（句柄围绕自己的 client
  重建，只有逐请求的 version 能被 transport 读到），错误信息写明原因；错误信息
  的合法值列表加上 1.0。`rci.h` 与 Rust 文档、`docs/native-api.md` 重生成。
- 测试：`http_version_1_0_reaches_the_wire` 起一个只回一行请求行的服务端，
  断言请求行以 ` HTTP/1.0` 结尾；实测 Python 绑定在 `http_version="1.0"` 下
  线上请求行就是 `GET / HTTP/1.0`，`"1.1"` 仍是 `HTTP/1.1`。
- 验证：ffi abi 100 项全绿、workspace 与 clippy `-D warnings` / `fmt --check`
  干净、门禁 ABI 5/33、`render_api_reference.py` 33、`gen_signatures.py` 33、
  structure 39 模块、baseline/extensions/escape-hatches 0 问题、镜像同步。

## 2026-12-04 第六轮：WebSocket 收发面补齐（ABI 5 追加 2 个函数，共 35）

审查报告 §4.5 的核心缺口——收不到 close code/reason、发不了 ping/pong——

- `rci_websocket_send_kind(handle, payload, len, {"kind":"text|binary|ping|pong"})`：
  任意帧类型，ping/pong 不再只能绕原始 socket。
- `rci_websocket_recv` 的 close 帧带回 `{"close":{"code":4000,"reason":"bye"}}`
  （curl_cffi 的 `close_code`/`close_reason`）；无帧的流结束保持原形。
- `rci_websocket_close_with(handle, code, reason)`：任意 RFC 6455 code，
  `0` 表示 1000，NULL reason 表示无文本；旧 `rci_websocket_close` 变成它的
  1000/NULL 退化（签名不变）。
- 冻结到 ABI 5 / **35** 函数；`abi-shapes.json`、guard、时间线、
  `docs/native-api.md` 全部重生成。
- 九个绑定都包了：Python 新增 `Client.ws_connect()` 与 `WebSocket` 类
  （`send_str`/`send_binary`/`send_json`/`ping`/`pong`/`recv_str`/`recv_json`/
  `close(code, reason)`/`close_code`/`close_reason`，这正是审查指出的「Python
  绑定甚至没有 `ws_connect`」）；Ruby `ws_connect` + `RciWebSocket`；Node
  `wsConnect` + `WebSocket`；Dart `wsConnect` + `RciWebSocket`；Go
  `WSConnect` + `WebSocket`（`Receive`/`CloseCode`/`CloseReason`）；C#/PHP/C++
  /Java 补了 ABI 声明（各自的门面按需调用）。
- 测试：Rust `a_websocket_close_frame_carries_its_code_and_reason`、
  `a_websocket_frame_kind_sends_ping_and_pong`（本地 WebSocket 服务端回了
  close(4000,"bye")）；Python `test_ws_connect_echoes_pings_and_reports_the_close_code`
  （`testserver.py` 增加 RFC 6455 echo 与 `/close-after-echo`）；Ruby 4 项、
  Node 1 项、Go 1 项；Dart 的 40 项里覆盖了 lookup 对齐。
- 验证：Rust ffi abi 102 项、workspace 全绿；Python 30/1 skip、Ruby 52/52、
  Node 23/0、PHP 42/42、Go 全绿、C# 50/50、Dart 40/40、Java 22/1 skip；
  clippy/fmt 干净；门禁 ABI 5/35、`gen_signatures.py` 35、`render_api_reference.py` 35、
  skill `verify_abi.py` 计入两个新导出、镜像 30 文件同步。
- 仍未覆盖：连接级 `cookies`/`auth`/`proxy`/`timeout`/`impersonate`/`extra_fp`
  （`open` 只收 headers）、`on_*` 回调与 `run_forever`、`AsyncWebSocket`、
  `recv_fragment`——这些是封装层/回调模型的工作。

## 2026-12-04 第七轮：Python 的 Job/AsyncClient 与 WebSocket 封装

- Python 绑定补了 `Client.start()` → `Job`（`poll`/`wait`/`free`，上下文管理器），
  以及 `AsyncClient`：`await client.get/post/request` 用
  `asyncio.get_running_loop().run_in_executor` 驱动 `rci_request_poll`，事件循环
  不被阻塞；`cookies`/`set_cookie`/`delete_cookies` 透传同步 `Client`。
- `Client.ws_connect()` 返回 `WebSocket`，带 `send_str`/`send_binary`/`send_json`/
  `ping`/`pong`/`recv_str`/`recv_json`/`close(code, reason)` 与
  `close_code`/`close_reason`；`testserver.py` 增加 RFC 6455 echo 与
  `/close-after-echo`（服务端回 close(4000,"bye")），测试用 `upload_server` fixture。
- 测试：Python 32 passed / 1 skip（新增 background job、AsyncClient、WebSocket 三项）。
  其余八个绑定上一轮已补，本轮一并复跑：Ruby 52/52、Node 23/0、PHP 42/42、
  C++ 46/46、C# 50/50、Go 全绿、Java 22 JUnit（1 skip）、Dart 40/40。
- 文档：`bindings/ffi/README.md` 与中英 README 的逐绑定测试计数、`docs/embedding.md`
  的 Python 32 / Java 22 / Dart 40，审查报告 §4.10 记明 `AsyncClient` 已落地、
  `AsyncWebSocket` 仍缺。
- 门禁：ABI 5/35、`render_api_reference.py` 35、镜像 30 文件同步。

## 2026-12-04 第八轮：HTTP/3 重定向跟随

- 逐请求 `http3` 对象新增两个键（审查报告 §4.4 的最后一个「仍未覆盖」）：
  `"follow_redirects":true` 跟随 3xx 的 `Location`，每一跳是一次新的 QUIC 交换，
  受句柄的重定向上限约束，303 改 GET 并丢 body；`"redirect_on_3xx":true` 额外
  跟随任意状态上的 `Location`（curl_cffi 的包裹式重定向约定）。两者都不设时仍是
  「一次交换」，与既有行为一致。
- 响应回填 `history`（每跳 `{status,url}`）、`redirect_count`、`redirect_url`
  （首个 Location），不再是恒 `[]`/`0`/null。相对 `Location` 用
  `url::Url::join` 解析（复用 `redirect_url_of`）。
- `rci.h` 的 `http3` 文档、`docs/native-api.md`（重生成）都写了；`Rci.h` 的
  「`allow_redirects` does not apply」一句改为重定向键的说明。
- 验证：ffi abi 102 项全绿、workspace + clippy `-D warnings` + `fmt --check` 干净、
  门禁 ABI 5/35、`render_api_reference.py` 35。
- 备注：H3 的端到端重定向没有专门测试——in-process 的 QUIC 测试服务端只回 200，
  构造一个回 3xx 的 QUIC 服务端需要改测试基础设施；重定向的解析路径
  （`redirect_url_of`）已有既有测试覆盖。

## 2026-12-04 第九轮：AsyncWebSocket

- Python 绑定新增 `AsyncWebSocket`：`await client.ws_connect(url)` async 打开，
  `send`/`send_str`/`send_binary`/`send_json`/`ping`/`pong`/`recv`/`recv_str`/
  `recv_json`/`close` 都在 executor 里调同步 ABI，事件循环不阻塞；
  `close_code`/`close_reason` 透传。测试 `test_async_websocket_echoes` 实测。
- 至此 curl_cffi 的 `AsyncSession` + `AsyncWebSocket` 在 Python 上都有对应物
  （审查报告 §4.10 的「仍未对齐」整段关闭）。Python 套件 33 passed / 1 skip。
- 文档计数：Python 33 项同步到 README、`bindings/ffi/README.md`、`docs/embedding.md`
  与中文 README；skill 的 Python 资产同步，镜像 30 文件一致。

## 2026-12-04 第十轮：WebSocket 连接级参数（ABI 5 追加 1 个函数，共 36）

审查报告 §4.5 剩下的「open 只收 headers」补上：

- 新函数 `rci_websocket_open_with_options(handle, url, headers_json, options_json)`：
  接受 `cookies`、`auth`、`bearer`、`params`（拼进握手 URL 的查询）、
  `timeout_ms`（握手超时）、`interface`、`proxy`/`proxy_auth`、`protocols`、
  `max_message_size`、`max_frame_size`、三个缓冲尺寸、`accept_unmasked_frames`；
  未知键拒绝。`rci_websocket_open` 变成它的 `{}` 退化，签名不变。
- 冻结到 ABI 5 / **36** 函数；guard、时间线、`docs/native-api.md` 重生成。
- 绑定：Python `Client.ws_connect(url, headers=None, **options)` 全部透传
  （`test_ws_connect_takes_connection_level_options`）；Node `wsConnect(url,
  headers, options)`；Ruby `ws_connect(url, headers, options)`；Go
  `WSConnectWithOptions`；Dart `wsConnect(url, options:)`；PHP/C#/C++/Java 补声明。
- Rust 测试 `websocket_open_with_options_takes_a_handshake_query_and_cookies`
  （params/cookies/auth/timeout 全走通，未知键报 invalid websocket options）。
- 验证：ffi abi 103 项、shapes 13、workspace + clippy `-D warnings` + `fmt --check`
  干净；Python 34/1 skip、Ruby 52/52、Node 23/0、PHP 42/42、C# 50/50、Go 全绿、
  Dart 40/40、Java 22/1 skip；门禁 ABI 5/36、`gen_signatures.py` 36、
  `render_api_reference.py` 36；skill 的 `verify_abi.py` 计入新导出并实测全过，
  镜像 30 文件同步。
- 仍未覆盖：`on_*` 回调、`run_forever`、`recv_fragment`、逐连接 `impersonate`/
  `extra_fp`（握手走句柄预设，逐请求 TLS 覆盖用不到握手上）。

## 2026-12-04 第十一轮：`tor` 别名与 CA bundle 环境变量（审查 §4.13 两项）

- `Profile::find` 认得 `tor`：解析到 `tor145`，`profile_info("tor")` 的 `name` 仍是
  `tor`、`wire` 是 `tor145`，与 curl_cffi 的同名选择一致（之前报 unknown profile）。
  Rust 测试 `a_tor_alias_resolves_like_curl_cffi`。
- Python `Client` 在调用方没给 `ca_pem`、且 `REQUESTS_CA_BUNDLE` 或
  `CURL_CA_BUNDLE` 指向可读文件时读入其内容作为 `ca_pem`（curl_cffi
  `Session(verify=True)` 的行为）；测试用一份格式合法但内容无效的 PEM 验证这条
  路径确实被读取（库报 `ca_pem: ... DECODE_ERROR`）。
- 验证：覆试 lib 与 ffi 全套（abi 104 项、workspace 全绿）、Python 35 passed/1 skip；
  文档计数同步（Python 35 项、ABI 5/36 处的 27 已扫净），skill 资产与镜像同步。

## 2026-12-04 第十二轮：Python 的 curl_cffi 便利面收敛（审查 §4.12）

- `Client(..., raise_for_status=True)`：对 `request`/`request_options`/
  `request_upload` 的响应自动 `raise_for_status`（`_response` 统一入口）。
- `Response.json(path=...)`：`$.a.b`、`a[0]`、`["key"]` 子集；
  `is_redirect`（3xx 且带 `Location`）；`history`、`redirect_url`（跟随过用 ABI
  的 `redirect_url`，未跟随的 3xx 解析自身 `Location`）；`cookies()` 返回带属性的
  `ResponseCookie`；`markdown()`（text 原样、HTML 去标签，无第三方依赖）。
- `Client` 的 `head`/`put`/`delete`/`patch`/`options_http` 便捷动词
  （`options()` 仍是句柄选项内省）。
- 审查报告 §4.12 表格逐行改为 ✅/⚠️ 的实际状态；测试 38 passed/1 skip
  （新增 raise_for_status、json path/redirect、cookie 属性、HTTP 动词各一组）。
  文档计数（Python 38 项）与 skill 资产、镜像同步。

## 2026-12-04 第十三轮：收口与证据

- 审查报告 §7 的测试基线刷新为当天的真实数字：`tests/abi.rs` 104、shapes 13、
  http3_fallback 2、doc-tests 3，并列出九绑定的验收结果（Python 38/1 skip、
  Ruby 52、Node 23、PHP 42、C# 50、Go 全绿、C++ 46、Java 22/1 skip、Dart 40）。
  §7.5 的 `tor` 探针注明已补别名；§6 建议表的 P1 行只剩 WebSocket `on_*` 回调
  与 H3 流式下载两项未做，P2 剩「自定义缓存后端接口」「真流式 iter_content」
  「`allow_redirects` 枚举」等绑定层便利项。
- 覆跑：`cargo test -p rust-curl-impersonate-ffi --test abi` 104 项、workspace、
  clippy `-D warnings`、`fmt --check` 全干净；ABI 5/36、`render_api_reference.py`
  36、`gen_signatures.py` 36、structure 39 模块、provenance/extensions/baseline/
  escape-hatches 0 问题、`check_agent_entry.py` 镜像 30 文件一致。

## 2026-12-04 第十四轮：`allow_redirects` 的 CurlFollow 名与 `max_redirects=-1`

- `allow_redirects` 接受 curl_cffi 的枚举名：`"all"` 与 `"obeycode"` 等同 `true`
  （follower 总是按状态改方法，303→GET，这正是 OBEYCODE 的语义）；`"firstonly"`
  显式拒绝（follower 不能只在首跳重置方法，静默当 ALL 会误导）；错误信息列出全部
  合法值。
- `max_redirects: -1` 解析为无限（`usize::MAX`），句柄级与逐请求都支持
  （自定义 `deserialize_with` 的 `redirect_limit`，不再被 `usize` 拒绝）。
- `rci.h` 的 `allow_redirects`/`max_redirects` 文档、`docs/native-api.md` 重生成；
  测试 `allow_redirects_names_and_unlimited_redirects_are_accepted`（all/obeycode+
  -1 跟随到 200，firstonly 报错）。审查 §4.12 两行改 ✅/⚠️。
- 验证：ffi abi 105 项、clippy/fmt 干净、ABI 5/36、`render_api_reference.py` 36、
  镜像同步。

## 2026-12-04 第十五轮：`quote`、callable `default_encoding` 与其余便利项

- `quote` 逐请求键：`false` 时 `params` 原样拼接（调用方已编码），默认编码；
  Rust 测试 `quote_false_joins_params_verbatim`。`rci.h`/`docs/native-api.md` 已写。
- Python `default_encoding` 接受 callable：字符串走 ABI；callable 在绑定侧对
  非文本 body 应用（`test_a_callable_default_encoding_decodes_a_binary_body`）。
- 审查 §4.12 表格：`quote`、`default_encoding` callable、`head/put/delete/patch`、
  `raise_for_status` session 级、`is_redirect`、`json(path)`、cookie 属性、
  `markdown()` 均 ✅；`Session.headers` 可变仍 ⚠️（headers 在句柄构建时固定）。
- 验证：ffi abi 106 项、workspace + clippy + fmt 干净、ABI 5/36、
  `render_api_reference.py` 36；Python 39/1 skip；文档计数与镜像同步。

## 2026-12-04 第十六轮：真流式响应（Python `Client.stream`）

- Python 绑定新增 `Client.stream(method, url, headers, body)`：驱动 ABI 3 的
  `rci_request_stream`（head 回调 + 64 KiB chunk 回调），返回 `StreamResponse`，
  `chunks` 是**网络读到**的片段（不是整包后切片），`iter_content(0)` 直接产出这些
  chunk；`body_is_text` 按 UTF-8 判定；`AsyncClient.stream` 在 executor 里跑。
  测试 `test_stream_delivers_the_head_and_network_chunks`（文本 + 二进制各一）与
  `test_async_client_streams`。至此审查 §4.12 的 `stream()`/`iter_content` 两行
  改为 ✅/⚠️ 的实际状态。
- 验证：Python 41 passed / 1 skip；文档计数（Python 41 项）与 skill 资产、镜像
  30 文件同步；workspace/clippy/fmt/ABI 5/36 门禁复跑全过。

## 2026-12-04 HTTP/2 wire fingerprint: window up 65535, Chrome pseudo order

在与 any-requests-python 的对拍中发现两处真实线上的 HTTP/2 指纹偏差（tls.peet.ws 回显）：

1. **WINDOW_UPDATE 少 65535。** profile 记录的是捕获里的绝对值（Chrome 为
   `15663105`），但 wreq-proto 把它交给 h2 crate 的
   `initial_connection_window_size`，那是*目标值*，h2 发出的是
   `target - 65535`，所以线上一直是 `15597570`。`conn/http2.rs` 现在传
   `initial_conn_window_size + 65535`，线上值回到捕获值。
2. **Chrome 系预设缺 `headers_pseudo_order`。** 48 个预设里有 22 个（全部
   Chrome/Android 变体）没有伪头顺序，于是走 wreq 默认 `m,s,a,p`，而 Chrome
   发的是 `m,a,s,p`——一个可被指纹识别出的稳定偏差。`generated.rs` 补了 20 个
   （另 2 个没有 h2 builder 块）。`tools/gen_profiles.py` 的上游
   `patches/curl.patch` 不在树里，无法重生成，故直接补在生成物上并在文件内说明。

修复后与 curl_cffi 0.15 对比（chrome146/chrome136/chrome150）：
- `akamai_fingerprint` **逐字相同**，`akamai_fingerprint_hash` 相同
- JA4 相同；JA3 因 `permute_extensions(true)` 每次随机置换而不同（真实 Chrome
  也置换，curl_cffi 不置换），属设计差异而非缺陷

## 2026-12-04 第十七轮：`CURLFOLLOW_FIRSTONLY`、profile 生成器闭环、ALPS 补齐

- **`allow_redirects: "firstonly"` 不再是拒绝项，按 curl 实现。** 之前 ABI 对该
  枚举值直接报错（"follower cannot reset the method on the first hop only"）。
  现在按 curl `lib/http.c` 的 `CURLFOLLOW_FIRSTONLY` / `http_ignorecustom` 语义：
  调用方的自定义方法只用于首跳，跟随的 301/302 丢弃它改用 GET，307/308 重放
  仍保留，303 本来就换 GET。实现落在 vendor `wreq`：`redirect::FollowMethod`
  （`ObeyCode`|`FirstOnly`）作为**逐请求**配置（`FollowMethodMethod` +
  `RequestBuilder::follow_method`），重定向层按 `policy.follow_method()` 决定
  301/302 分支是否强改 GET。两条回归测试用本地服务端逐跳回显方法名：
  `first_only_uses_the_caller_method_on_the_first_request_only`（DELETE→GET）与
  `obey_code_keeps_the_rewrite_rules_the_first_only_switch_skips`（DELETE→DELETE）。
  句柄级也支持：`rci_client_new_with_options` 的 `follow_redirects` 现在接受
  bool 或 CurlFollow 名字，`"firstonly"` 对句柄发出的每个请求生效（curl_cffi 的
  `Session(allow_redirects=CurlFollow.FIRSTONLY)` 正是逐请求转发该值）。回归测试
  `a_handle_built_with_first_only_applies_it_to_every_request` 走 `rci_request`
  （无逐请求 options）验证。`rci.h`/`docs/native-api.md` 的 `allow_redirects`
  文档同步，审查 §4.12 该行改 ✅。

- **profile 生成器真正闭环（`8094602` 的手工补丁改成可重生成）。** 之前
  `gen_profiles.py` 读的 `patches/curl.patch` 不在树里，上一轮只能把 20 个
  `headers_pseudo_order` 直接写进生成物。这次把补丁取回放进 `patches/`（280 KB，
  加 `.gitignore`，脚本按需重新拉），新增 `tools/extract_impersonations.py` 把
  补丁 hunk 还原成生成器要的 C 表，`python3 -I tools/gen_profiles.py <(...)`
  现在能一键重生成。顺带修了生成器三个真 bug，都是"解析器把值行当整行比较"：
  ① `boolean()` 一直用 `expr == "true"` 判定，而传入的是 `.field = true,` 整行，
  于是 **所有布尔字段（grease/sct/ticket/permute/ech_grease）都被读成 false**；
  改成取行尾那个词。② 完全没有解析上游的 `.alps`（只认 `tls_use_new_alps_codepoint`），
  Chrome ≤131 与 edge99/101 因此不发 ALPS——逐版本实测 tls.peet.ws，chrome124
  现状 15 扩展 `t13d1515h2`，curl_cffi 是 16 扩展 `t13d1516h2`。现在
  `alps || new_alps` 才发 `alps_protocols`，`new_alps` 才切 codepoint，老版本发
  旧 codepoint 17513、136 起发 17613。③ 生成器没输出 `Http3Profile::trust_anchors`，
  只能靠手工加的 10 行；现在随生成输出 `None`。`edge99`/`edge101` 上一轮漏的
  两个 `m,a,s,p` 也补上了。

- **`firstonly` 与两处伪头序契约的分歧**：`tests/api.rs` 与 `tests/wire.rs` 的旧
  断言要求"chrome150 的 pseudo_order 未设"，但上游 curl-impersonate 的 chrome150
  条目确实不设该字段，而 curl 的**内建默认**是 `m,a,s,p`（wreq 默认 `m,s,a,p`）。
  实测本仓库 chrome150 线上 `akamai_fingerprint ...|m,a,s,p`、JA4
  `t13d1516h2_8daaf6152771_d8a2da3f94cd`，与 curl_cffi 的 chrome136/146 逐字相同
  （0.15.0 起 curl_cffi 不再支持 chrome150，故用邻近版本对比）。断言改成断言
  `m,a,s,p`（builder 会补齐 6 个伪头 ID）。

- 验证：`cargo test --workspace --no-fail-fast` 全绿（lib 322 / api 11 / wire 26 /
  ffi lib 19 / abi 111 / shapes 13 / doc 3，另 h3 兜底 2 项各 30 s）；
  `clippy --workspace --all-targets -D warnings` 与 `fmt --check` 干净；ABI 5/39、
  `gen_signatures.py` 39、`render_api_reference.py` 39、`check_structure.py` 39
  模块、extensions / regression baseline（312 行）/ provenance / escape-hatches
  全 0 问题。线上复核：chrome150/136/edge101 的 `akamai_fingerprint` 与 JA4 与
  curl_cffi 对应版本一致；chrome124 的 JA4 从 `t13d1515h2` 变为 `t13d1516h2`，
  扩展 21/17513 归位。

- **老版本 Chrome 的 padding 差异记入边界，不做强补。** 本地抓包实测：本仓库
  chrome100 的 ClientHello handshake body 是 1524 字节，curl_cffi 同一预置的
  TLS record 只有 517 字节。BoringSSL 只把 256–511 字节的 hello 补到 508 并带
  扩展 21，所以 curl_cffi 带 padding（JA4 `t13d1516h2`）、我们不带
  （`t13d1515h2`）。根因是 libcurl 与 wreq+BoringSSL 的 ClientHello 布局不同
  （记录里的 cipher/扩展集合与上游一致），不是 profile 缺字段；强行
  `force_padding_len` 只能补上扩展计数、体积仍差约 1000 字节，反而更像伪造，
  故不做，写进审查报告 §8 的边界。chrome124 起两侧都超窗，不带 padding。

- **`rci_websocket_run` 回调期间的重入修复。** 原实现把 socket 从
  `handle.socket` 里 `take()` 走后**整个循环期间不再归还**，所以回调里再调
  `rci_websocket_send`/`send_kind`（"收到消息就回一条"是最常见用法）会拿到
  空的槽位、报 `no open WebSocket`。现已改为：每次 `dispatch_frame` 之前把
  socket 放回槽位、返回后再取回，回调内发送真正落到 socket；回调若关闭 socket
  或嵌套 `recv` 消费完流，循环随即结束。实测 `a_send_from_inside_a_callback_`
  `reaches_the_socket`（嵌套 send 首次返回 `{}`，服务器关闭后的后续返回
  broken pipe，属服务器行为）。`rci.h` 补了这段锁/重入语义，并写明回调收到
  帧后异常会送 `on_error`（C 边界外的异常不会穿回调用方）。这是行为修复，不改
  任何签名与 JSON 形状，ABI 仍是 5/39。

## 2026-12-04 第十八轮：非 HTTP 协议的指纹（ABI 6，raw TLS）

用户问："为什么一定只覆盖 HTTP？FTP、SMTP 难道不涉及 TLS 指纹吗？"——**「只覆盖
HTTP」指的是协议实现，不是指纹**。指纹（cipher 顺序、曲线、扩展顺序、GREASE、
ALPS、ECH、padding、签名算法、JA3/JA4）全部在 **TLS 记录层**，跟 HTTP 无关。之前
不覆盖 FTP/SMTP 是缺一个"在自己持有的 socket 上跑指纹握手"的入口，不是做不了。

- **核心新增 `src/raw_tls.rs`**：`TlsProfile::from_profile(profile)` 取出预置的
  全部 TLS 设置，`connect(domain, stream)` 在一个调用方持有的 TCP 流上驱动握手，
  返回 `RawTlsStream`——之后调用方读写的就是自己协议的加密字节。`with_alpn(...)`
  可去掉浏览器默认的 `h2`/`http/1.1`（FTP/SMTP 不要），`with_cert_store(...)`
  可信任私有 CA。支撑它的是 vendor `wreq` 新增的 `tls::raw::RawHandshake`（把
  `TlsOptions` 打到 `SslConnector` 并做异步握手）与 `TlsConnector::connect_raw`。
- **C ABI 6（5 → 45 个函数）**：`rci_tls_connect` / `rci_tls_connect_with_ca`
  （连 TCP + 握手，返回不透明的 `RciTlsStream *`）、`rci_tls_read` / `rci_tls_write`
  （`int64_t` 读写解密字节，-1 报错）、`rci_tls_shutdown`（close_notify）、
  `rci_tls_free`。`rci.h`、`abi-lock.json`、`abi_guard_generated.rs`、
  `docs/native-api.md`、`docs/abi-timeline.md` 全部重生成；`check_abi.py` 与
  `gen_signatures.py` 的类型映射补了 `unsigned short`/`int64_t`/`unsigned char *`
  /`RciTlsStream *`；Python 的头解析器同样补了这三个类型。
- **端到端实测**：Python ctypes 加载 cdylib，`rci_tls_connect_with_ca` 用 chrome150
  的 ClientHello 与一个 Python `ssl.SSLContext` 服务端握手（协商 `TLS_AES_256_GCM_SHA384`
  / TLSv1.3），`rci_tls_read` 读到服务端的 `220 ready\r\n`（FTP 式问候），
  `rci_tls_write` 回 `NOOP\r\n`，服务端收到——这条路径就是"FTP/SMTP STARTTLS 带指纹"。
  自签证书第一次握手正确报 `CERTIFICATE_VERIFY_FAILED`，传 `ca_pem` 后成功。
- Rust 测试：`tests/wire.rs::raw_tls_sends_the_same_client_hello_as_the_http_client`
  （非 GREASE 的扩展集合与 cipher 与 `Client::get` 完全一致）、
  `raw_tls_works_for_a_protocol_that_is_not_http`、`raw_tls_can_drop_the_browser_alpn_for_a_non_http_server`；
  `bindings/ffi/tests/abi.rs::tls_connect_drives_a_handshake_on_a_bare_socket`、
  `tls_connect_with_ca_trusts_a_self_signed_server_and_carries_the_protocol`。
- 文档：两份 README 的 C ABI 表加"非 HTTP 协议"行并更正"ABI 6/45"；`docs/embedding.md`
  新增 §2.7（含 C 示例与 STARTTLS 说明）；`docs/reference-coverage.md` 的
  "FTP/SMTP 不在范围"改为"协议实现不内置，但 ABI 6 的 raw TLS 让指纹架上去"；
  skill 的 `api.md`/`SKILL.md`/`verify_abi.py` 同步到 45 函数并实跑 `all checks passed`。
- 验证：`cargo test --workspace` 全绿（lib 322 / api 11 / wire 29 / ffi lib 19 /
  abi 113 / shapes 13 / doc 4，另 h3 兜底 2 项）+ clippy `-D warnings` + `fmt --check`
  干净；ABI 6/45、`gen_signatures.py` 45、`render_api_reference.py` 45、
  `check_structure.py` 40 模块、extensions / baseline / escape-hatches 全 0 问题、
  镜像 30 文件同步。九绑定中 Python/Java/Go/Node/PHP/C++/Ruby/C# 实跑通过。

## 2026-12-04 第十九轮：FTP/FTPS 成为一等能力（能带 TLS 指纹的协议覆盖）

用户要求："只是能够支持 TLS 指纹的协议我们就要能够支持得上"。

- **`src/ftp.rs`：FTP/FTPS 客户端**，`FtpClient::from_url(profile, url)`。'ftp'
  明文（无 TLS，供协议对比）、'ftps' 隐式 TLS、'ftpes'/'ftps-explicit' 显式 TLS
  （先读明文问候再 AUTH TLS）。实现 `USER`/`PASS`/`TYPE I`/`CWD`/`EPSV`→`PASV`
  回落/`RETR`/`QUIT`；控制通道用有状态的行缓冲（`pending`），多行回复（`227-…`
  `227 …`）一次读完不丢字节；EPSV 只给端口，数据连接地址回落到控制主机
  （`0.0.0.0` 在 NAT 下不可用）；数据通道在 `RETR` 的 150 之后才握手，避免
  阻塞服务端。`credentials`/`sni`（自签证书的主机名）/`with_cert_store`。
- **C ABI 6 新增 `rci_ftp_get`**（profile, url, user, password, ca_pem），返回
  普通响应 JSON（`status` 226、`version:"FTP"`、`body`、`download_size`）。
  `rci_request` 遇到 `ftp://`/`ftps://` 时指向 `rci_ftp_get`，不再报 "unsupported"；
  其它 scheme 的错误信息改为列出 "HTTP/1.1, HTTP/2, HTTP/3, WebSocket, FTP/FTPS
  and the raw TLS calls"。ABI 6 由 45 → 46 个函数。
- **端到端实测**：本地 FTP 服务端（Python 写的），`cargo run --example ftpdebug`
  对 `ftp://127.0.0.1:PORT/f.txt` 下载成功；隐式 FTPS（Python `ssl` 服务端，
  信任自签证书 + SNI `localhost`）下载 `hello ftp body` 成功。Rust 测试
  `tests/ftp.rs`（明文命令会话 3 项）与 `bindings/ffi/tests/abi.rs`
  （`ftp_get_downloads_over_a_real_conversation`、`a_ftp_url_is_directed_to_...`）。
- 文档：两份 README 的 ABI 表加 "FTP / FTPS" 行并更正 46；`docs/embedding.md`
  新增 §2.8；`docs/reference-coverage.md` 的"非 HTTP 协议"行改为"FTP/FTPS 内置，
  其它协议用 raw TLS"；skill 的 `api.md`/`SKILL.md`/`verify_abi.py` 同步到 46。
- "能带 TLS 指纹的协议"覆盖盘点：**FTP/FTPS 内置**；**SMTP/IMAP/POP3/LDAP/
  NNTP 等**用 `rci_tls_connect`（或 Rust `TlsProfile::connect`）握手后由调用方
  实现命令行，指纹与 FTP 完全一致——不是"不支持"，而是协议命令本身不在本库
  范围内（与 curl 各协议实现对齐）。未做的是这些协议的**命令层实现**，不是指纹。
- 验证：`cargo test --workspace` 全绿（lib 322 / api 11 / ftp 3 / wire 29 /
  ffi lib 19 / abi 115 / shapes 13 / doc 5，另 h3 兜底 2 项）、clippy
  `-D warnings` 与 `fmt --check` 干净；ABI 6/46、`gen_signatures.py` 46、
  `render_api_reference.py` 46、`check_structure.py` 41 模块、extensions /
  baseline / escape-hatches 全 0 问题、镜像 30 文件同步。

## 2026-12-04 第二十轮：所有能带 TLS 指纹的协议都内置实现（ABI 6/47）

用户要求"不要甩锅，所有能支持的全部支持上"。盘点：**除 FTP/FTPS 外，SMTP、
SMTPS、IMAP、IMAPS、POP3、POP3S、LDAP、LDAPS、MQTT、MQTTS、RTSP、RTSPS 也都能
带 TLS 指纹**，全部实现了，不再让调用方自己写协议命令层。

- **共享基座 `src/protocol/mod.rs`**：`Stream`（明文 / TLS 二选一，能原地
  `starttls` 升级）、`LineChannel`（带 `pending` 的行缓冲，多行/未标记回复不丢
  字节）、`status()` 解析、`connect_tcp`。FTP 复用同一套。
- **`src/protocol/smtp.rs`**：`SmtpClient`，`smtp://`（EHLO → STARTTLS → 重发
  EHLO）、`smtps://`（隐式 TLS）；`AUTH PLAIN`（自带 RFC 4648 base64，单测覆盖
  1/2/3 字节填充）、`MAIL FROM`/`RCPT TO`/`DATA`/点填充/`QUIT`。
- **`src/protocol/mail.rs`**：`MailClient`，`imap(s)://` 与 `pop3(s)://`。IMAP
  读未标记 `*` 行直到带 tag 的回复；POP3 读 `+OK` 后的点终止多行。
- **`src/protocol/ldap.rs`**：`LdapClient`，`ldap://` 走 StartTLS（手写 BER：
  `ExtendedRequest` 1.3.6.1.4.1.1466.20037）、`ldaps://` 隐式；匿名/简单 bind，
  解析 `BindResponse` 的 resultCode。
- **`src/protocol/mqtt.rs`**：`MqttClient`，`mqtt(s)://`。MQTT 3.1.1 CONNECT
  （协议名、level 4、clean session、可选 user/pass、keepalive 60）+ CONNACK
  校验（首字节 0x20、返回码 0）。
- **`src/protocol/rtsp.rs`**：`RtspClient`，`rtsp(s)://`，`DESCRIBE` 读 200。
- 每个客户端都有 `plain()`（无 TLS，供明文对比与测试）、`sni()`、
  `with_cert_store()`、`timeout()`。
- **C ABI 6 新增 `rci_protocol_run(profile, url, action_json, ca_pem)`**
  （46 → 47 函数），按 scheme 分发到这五个协议，返回 `{status, version, lines…}`；
  `rci_request` 对它们的报错指明用 `rci_protocol_run`。
- **端到端实测**：Python TLS 服务端（自签证书 + CA + SNI）+ chrome150 指纹，
  `smtps://` 发信 `final=250`、`pop3s://` `status=200 lines=2`、`imaps://`
  `status=200`、`mqtts://` `connected` 全部成功。Rust `tests/protocols.rs` 7 项
  （scheme 表 + 五个协议明文命令流 + LDAP BER bind 请求）。
- **仍不在范围（按协议，不是按省略）**：SCP/SFTP 走 SSH 握手（不是 TLS）、
  TFTP 走 UDP、`file://` 本地读、DICT/Gopher/telnet/RTMP 没有标准 TLS 形态
  可承载 ClientHello。这几类即使 curl 也把它们排除在 TLS 指纹之外。
- 验证：`cargo test --workspace` 全绿（lib 323 / api 11 / protocols 7 /
  wire 29 / ffi lib 19 / abi 117 / shapes 13 / doc 6，另 h3 兜底 2 项）、
  clippy `-D warnings` 与 `fmt --check` 干净；ABI 6/47、`gen_signatures.py` 47、
  `render_api_reference.py` 47、`check_structure.py` 47 模块、extensions /
  baseline / escape-hatches 全 0 问题、镜像 30 文件同步。

## 2026-12-05 native API 对照 curl_cffi 0.15.0：覆盖审计与绑定补齐

用户问题：native API 的封装是否已经完全覆盖 curl_cffi 并且是它的超集。
完整对照见 `goal-evidence/native-vs-curl-cffi-2026-12-05.md`。

- **结论**：指纹与传输层是 curl_cffi 的严格超集；HTTP 高层请求面 ABI 本体已全覆盖；
  缺口集中在 Python 绑定的便利层，本轮全部补齐。唯一的"不是超集"是低层 libcurl
  面（`Curl`/`CurlM`/`CurlMime`/`CurlShare`、全量 `CurlOpt`）——本仓库不链接 libcurl，
  这是设计边界而非缺失。
- **Rust/ABI 修复**：`append_query_quoted` 改为 curl_cffi `update_url_params` 语义
  （URL 中已出现的同名参数替换而非重复追加，重复名才追加）；新增单测
  `params_replace_an_existing_key_like_curl_cffi`。
- **Python 绑定修复（均有探针复现）**：`Response.text` 对带 charset 的非 UTF-8 body
  返回解码文本（原抛 ValueError）；`Response.headers` 改为大小写不敏感 multi-dict
  （`r.headers["x"]`、`get_list`）；`Response.cookies` 改为映射（`r.cookies["sid"]`
  是值，`cookie_of()` 取属性）；补 `status_code`/`http_version`/`charset`/`request`
  属性；`headers`/`cookies`/`params`/`form` 接受 dict；二进制 body + 逐请求头不再被
  拒绝（走 `body_hex`）；`get`/动词方法接受 `**options`（`params=`、
  `allow_redirects=`）；新增 `Session`/`AsyncSession` 别名与 `impersonate=` 关键字；
  新增模块级 `get/post/request(url, impersonate=)`；新增 curl_cffi 参数翻译
  （`timeout=` 秒、`data=`、dict `files=`、`extra_fp=` 字段映射、`verify=` 路径、
  `cert=` 路径、`quote=`、`http_version=` `"v1"` 风格）；新增
  `ftp_get`/`protocol_run`/`tls_connect`（`TlsStream` 文件式封装）。
- **九套绑定同步到 ABI 6 / 47**：PHP/Ruby 补上此前缺的 11 个 ABI 5/6 声明，C#/Node/
  Go/Dart 补上 ABI 5/6 声明，各绑定 ABI 下限常量与"rci.h 暴露 N 个函数"断言统一到
  6/47；C++ 头缺的 17 个流式/WS/ABI 6 函数已在 `rci.hpp` 之外由测试覆盖，本轮确认。
- **Python 绑定自身**：`ABI_VERSION` 5 → 6，`_BUILTIN_SIGNATURES` 补齐 ABI 6 的 8 个
  函数，`smoke.py` 断言 6。
- **验证**：`cargo test --workspace --release` 全绿；clippy `-D warnings` 与 fmt 干净；
  Python 50 passed/2 skipped、PHP 42/42、Ruby 52/52、Node 23+1skip、C# 50/50、
  C++ 46/46、Go ok、Java ok；`check_abi`（ABI 6 / 47）、`gen_signatures`、
  `render_api_reference`、`check_structure`、`check_extensions`、`check_escape_hatches`、
  `check_regression_baseline`、`check_agent_entry`（含站点镜像）全绿。

## 2026-12-05 curl_cffi 兼容层：一行 import 完成迁移

用户目标：API 尽量贴合 curl_cffi 的习惯，降低用户迁移成本。落地为
`bindings/ffi/python/curl_cffi/`——一个用同一套 C ABI 实现的 curl_cffi 外观包。

- **一步迁移**：把归档的 `python/`（或仓库 `bindings/ffi/python/`）放进
  `PYTHONPATH`，`from curl_cffi import requests` 就解析到兼容层，脚本其余不动。
- **API 面**：`Session`/`AsyncSession`（curl_cffi 的全部构造与请求参数，
  含 `impersonate=`、`timeout=` 秒或 `(连接,读取)`、`data=`/`json=`/`files=` dict、
  `extra_fp=`、`verify=` 路径、`cert=` 路径、`quote=`、`CurlHttpVersion`/`CurlFollow`）、
  `Response`（`status_code`/`text`/`content`/`json`/`headers` multi-dict/
  `cookies`/`history`/`elapsed`/`http_version`（libcurl 数值）/`iter_*`/
  `raise_for_status`/`is_redirect`/`bool`）、`Headers`/`Cookies`（含写回句柄）、
  `WebSocket`/`AsyncWebSocket`、模块级 `get`/`post`/`put`/`patch`/`delete`/`head`/
  `options`/`request`、`CurlHttpVersion`/`CurlFollow`/`BrowserType`/`is_pro`/
  `config_warnings`。
- **异常体系**：`RequestException` 及 20 个子类；`curl_cffi.exceptions`、
  `curl_cffi.requests.exceptions`、`curl_cffi.requests.errors` 三个路径是同一个类。
- **ABI 增加错误分类**：每个错误对象新增 `kind` 字段（`timeout`/`connection`/
  `dns`/`proxy`/`ssl`/`too_many_redirects`/`incomplete_read`/`content_decoding`/
  `invalid_url`/`invalid_schema`/`invalid`/`request`/`other`），在 `rci.h` 里写成
  契约，`abi-shapes.json` 冻结。兼容层把 `kind` 映射到 curl_cffi 的异常类，
  其他语言的绑定也能用同一字段。分类读 wreq `Error` 的结构化方法与 `source()`
  链（证书错误在链里，不在 `Display` 顶层）。
- **`RciError` 携带 `kind`**：`rci_bindings.RciError` 增加 `kind` 属性。
- **对拍证据**：同一段用户代码分别跑真实 curl_cffi 0.15.0 与本兼容层，逐字段一致
  （`tests_cffi/test_dual_run.py`，CI 里安装 curl_cffi 后生效）；端到端对
  `tls.peet.ws` 输出逐行相同（JA4 `t13d1516h2_8daaf6152771_d8a2da3f94cd`、
  Akamai h2、`http_version` 3）。
- **打包与 CI**：`scripts/package_artifact.py` 把 `curl_cffi/` 与 `tests_cffi/`
  放进每个归档（`REQUIRED` 增加两项）；CI 的 ffi job 新增"curl_cffi facade"
  步骤（装 `pytest curl_cffi` 后跑两套测试），归档内也跑一次。
- **文档**：`docs/embedding.md` §5.8 与 `bindings/ffi/README.md` 新增迁移说明，
  写明已知不同（`history` 本项目更全；无低层 `Curl*`；`params` dict 值按 `str()`）。
- 验证：兼容层 18 项、原 Python 测试 50 passed/2 skipped、全 workspace 测试全绿、
  clippy/fmt 干净、全部 ABI/结构/扩展/镜像门禁通过。

## 2026-12-05 第二轮：兼容面继续扩大 + native 两项真能力

延续兼容层方向，这一轮把 `dir()` 级缺口清零，并补了两项 native 能力（文档已同步）。

### native（ABI 6，仅新增选项键，不改函数签名）

- **逐请求 `connect_timeout_ms`**：只限定连接建立阶段（`tokio::time::timeout`
  包住 `send()`），不重建客户端、不丢连接池。单测证明三连请求仍复用一条 TCP，
  6 s 慢响应在 1 s 连接时限下仍返回 200。`rci.h` 与 `docs/native-api.md` 的
  `rci_request_with_options` 选项表已登记。
- **逐请求 `http_version="v3"/"v3only"/"3"`**：从 URL 推导 QUIC peer（无端口用
  443）直接发 HTTP/3；`"v3"` 在 QUIC 失败时回落，`"v3only"` 不回落；与显式
  `http3` 同用报错，非 https URL 报错。实测 `quic.nginx.org` 返回 `200 HTTP/3.0`。
  顺带修了 QUIC 分支在运行时内再 `block_on` 解析地址导致的 panic。
- ABI 测试 117 → 119。

### shim（`bindings/ffi/python/curl_cffi/`）

`dir()` 逐类比对 curl_cffi 0.15.0，`module`/`Session`/`Response`/`WebSocket`/
`Headers`/`Cookies` 公开成员**缺项 0**。新增会话可写属性
（`headers.update`/`params`/`auth`/`verify`，含会话与请求的合并规则）、
`Response.json(path=)`/`markdown()`/链式 `raise_for_status()`/异步
`aiter_content`·`aiter_lines`·`acontent`·`atext`、`CurlMime` 与 `multipart=`、
`content=`（bytes/str/文件/可迭代）、`Headers`/`Cookies` 的
`clear`/`pop`/`popitem`/`setdefault` 与 curl 形态访问器、`WebSocket` 剩余属性、
`ExtraFingerprints` 数据类与全部类型名、`CurlOpt`/`CurlInfo`/`CurlECode`/
`CurlWsFlag`/`CurlSslVersion` 枚举名（`Curl`/`AsyncCurl` 明确抛
`NotImplementedError`）、`AsyncSession.stream`；`stream=True` 改走真网络块。

### 验证

兼容层 24 项（含与真实 curl_cffi 的逐字段对拍）、原 Python 50 passed/2 skipped、
`cargo test --workspace --release` 全绿（ABI 119）、clippy/fmt 干净、全部门禁与
归档（`tests_cffi` 24 项 + smoke v6）通过。

## 2026-12-06：native 层的三个真实缺陷 + 响应 cookie 解析收回到原生层

目标：把 native 层封装得更完整，让上层语言绑定少写重复逻辑。逐条读
`bindings/ffi/src/lib.rs` 的全部请求路径（`rci_request`/`rci_request_with`/
`rci_request_with_options`/`rci_request_upload`/`rci_request_stream`/WebSocket/
HTTP/3）并逐项行为探针，发现并修掉三个「不同入口语义不一致」的真实缺陷，
并把「响应 Set-Cookie 解析」从九个绑定收回到原生层。

### 三个真实缺陷（行为探针复现）

- **句柄级 `auth`（`Session(auth=)`）在 `rci_request_with_options` 上被丢**：
  旧的两条入口（`rci_request`/`rci_request_with`）会带上 Basic 头，但只要调用方
  传任意逐请求选项（即走 options 路径），`Authorization` 就消失。探针：同一 handle
  先 `rci_request_with`（带 `Basic dTpw`）、再 `rci_request_with_options`（`None`）。
  修复：options 路径现在 `options.auth.or_else(handle_auth)`，逐请求仍覆盖句柄。
  HTTP/3 路径的 `http3_headers` 也改为接收解析后的 auth。
- **`rci_request_upload` 同样忽略句柄级 `auth`**：流式上传只读逐请求 `auth`。
  修复同上。
- **逐请求 `connect_timeout_ms` 在 `rci_request_with_options` 上被静默忽略**：
  `rci_request_upload` 用 `tokio::time::timeout` 包住 `send()` 会生效，options 路径
  却没实现，500 ms 的 bound 对黑洞地址仍等满系统 5 s。修复：options 路径同样用
  `tokio::time::timeout` 包住 `send()`，连接建立后 body 仍走请求自身的 `timeout`。
- **WebSocket 握手不继承句柄 auth**：`ws_connect` 在 curl_cffi 里继承
  `Session(auth=)`；这里改成 `options.auth.or_else(handle_auth)`。
- **`rci_http3_stream` 不继承句柄 auth**：它直接接管句柄、没有 options 入口，
  原先也不带 `Session(auth=)`；现在在头部补上句柄的 Basic 凭据（逐请求
  `headers_json` 里的 `authorization` 仍可覆盖）。

### 响应 cookie 解析收回到原生层（响应新增 `cookies` 键）

- 核心 crate 新增 `parse_set_cookie(uri, set_cookie) -> Option<StoredCookie>`（复用
  既有的 RFC 6265 解析），`src/lib.rs` 导出。
- FFI 的每个响应对象（`rci_request`/`rci_request_with_options`/`rci_request_poll`/
  `rci_request_upload`/`rci_http3_get`，含 HTTP/3 的逐请求路径）新增
  `cookies:[{name,value,domain,path,secure,http_only,host_only,expires}, ...]`，用库
  自己的解析，`expires` 为 Unix 秒、`0` 为会话 cookie，`host_only` 表示无 Domain=。
  这是**新增键**（append-only 允许），`abi-shapes.json` 已登记。
- Python 绑定的 `ResponseCookies` 优先读原生 `cookies`（处理 Max-Age/Expires 的
  正确 Unix 时间与默认 Path），不再自己按 `split(';')` 解析；回退到旧解析以兼容没有
  该键的旧库。

### ABI 7：流式请求也能带逐请求选项（`rci_request_stream_with_options`）

- 上层重复实现的最大一处：`rci_request_stream` 只收 `headers_json`+`body`，不带
  `params`/`json`/`form`/`timeout`/逐请求 TLS 等。于是 Python 的 `stream()` 在带任何
  option 时**退化为 `rci_request_with_options` 整包缓冲**（注释自己写明了）。
- 新增 `rci_request_stream_with_options(handle, method, url, options_json, head,
  chunk, userdata)`：同样的 head/chunk 回调，但 `options_json` 用
  `rci_request_with_options` 的全部键。`files`（multipart 编码在 `send` 前不可得）与
  HTTP/3（走 `rci_http3_stream`）两种被明确拒绝，其余全支持。
- ABI 6 → **7**：`rci_version()` 返回 7，48 个函数。`abi-lock.json`/时间线/守卫文件
  由 `check_abi --add`+`--render-timeline` 重新生成。
- Python 的 `Client.stream(**options)` 改走该入口，真实的网络块不再被整包缓冲。
- 九套绑定同步声明到 48：Java（`gen_signatures --check`）、PHP 内联 cdef、Ruby
  `DECLARATIONS`、Node 表、Go cgo extern、C# dlsym、Dart lookupFunction；C++ 用
  `rci.h` 无独立表。

### 验证

- 回归测试 4 项（`tests/abi.rs`）：`handle_auth_reaches_the_options_path`（含逐请求
  覆盖）、`handle_auth_reaches_a_streaming_upload`、`a_response_reports_the_parsed_set_cookies`、
  `a_per_request_connect_timeout_bounds_the_options_path`（黑洞地址 + 500 ms bound，
  断言 <4 s 返回）；`stream_with_options_carries_params_and_reports_the_same_chunks`、
  `stream_with_options_refuses_multipart_and_http3`。
- `cargo test -p rust-curl-impersonate-ffi --release`：ABI 127（+8）、shapes 13、
  fixtures 20、http3 2 全绿；核心 crate lib 324 全绿（含新 `parse_set_cookie` 单测）。
- clippy `-D warnings` 与 `rustfmt --check` 干净。
- 门禁：`check_abi`（ABI 7 / 48）、`test_check_abi`、`render_api_reference`、
  `gen_signatures --check`、`check_structure`、`check_regression_baseline`、
  `check_escape_hatches`、`check_agent_entry`（镜像同步后）全过。
- 九套绑定实测：Python 50 passed/2 skipped、curl_cffi 兼容层 24、PHP 42/42、
  Ruby 52/52、C# 50/50、C++ 46/46、Go ok、Node 23/24(1 skip)、Java 22/22
  （Dart 本机无工具链，仅同步了声明）。

## 2026-12-07：上层封装的重复逻辑审计，ABI 8 收掉 cookie 头构造

目标：逐个读父目录 `~/github/any-requests/` 下基于本 ABI 的三套封装
（`any-requests-python`、`any-requests-java`、`any-requests-go`）与仓库内 9 套
`bindings/ffi/*`，找哪些逻辑在语言层重复实现、可以下沉 native。完整对照见
`goal-evidence/wrapper-downshift-audit-2026-12-07.md`。

### 两个真实缺陷（行为探针复现后修复）

- **句柄级 `retry_backoff` 被静默接受**：`{"retry_statuses":[503],"retry_backoff":"sometimes"}`
  这类「没有 `retry` 的坏 backoff」会在建句柄时通过，只在同时给 `retry` 时才校验。
  上层每个绑定都原样透传该键，因此是所有语言的共同缺陷。改为在建客户端前无条件
  校验；`retry_statuses` 的 classifier 现在对传输错误也可重试（curl_cffi 的
  `retry=` 语义覆盖状态码与失败两种）。
- **重试预算让 `retry` 形同虚设**：`RetryPolicy::default()` 的 20% 预算被
  `no_budget()` 关掉，`retry=2` 真的重试两次（与 curl_cffi 的一致）。

### ABI 8：`rci_cookie_header`（收掉语言层的 cookie 头构造）

curl_cffi 把每个 cookie 逐个塞进 libcurl 的 jar，libcurl 读回是 LIFO，所以
`{"a":1,"b":2,"c":3}` 在线上是 `c=3; b=2; a=1`；本仓库的 jar 保持 RFC 6265 的
oldest-first，`any-requests-python` 于是自己实现了 `encode_cookie_header`（含反转、
scope 过滤与逐请求覆盖）。新函数把这件事收回 native：jar 过滤 + 逐请求 cookie
覆盖 + LIFO 顺序 + HTTP/2/3 的 split，返回 `{"headers":[...]}`。`split_cookies`
为真且协议是 2/3 时分裂，HTTP/1.1 恒为一条。9 套绑定同步到 49 个函数：
Python（ctypes 表 + `Client.cookie_header`）、Java（JNA 声明）、Go（cgo extern +
`cCookieHeader`）、Node（表 + `Client.cookieHeader`）、PHP（cdef）、Ruby
（DECLARATIONS + `Client#cookie_header`）、C#（dlsym）、Dart（lookupFunction）、
C++（读 `rci.h`）。`abi-lock.json`/`abi-shapes.json`/时间线/守卫/`native-api.md`
重新生成，README 与 `docs/embedding.md` 的函数数改成 49。

### 顺带收紧的两个请求入口

- **多 body 源互斥**：`rci_request_with_options` 同时给 `json`/`form`/`files`/`body`
  过去静默按优先级选一个；现在返回
  `more than one body source set (...)`，每个语言不必再各写一遍冲突检测。
- **`files` 的 multipart 确认由 native 生成**：探针验证 WebKit 边界、文件 part 的
  `Content-Type`/文件名、`upload_size` 都正确，语言层应直接传 `files` 而不是
  自己拼 multipart。

### 观察（未改代码）

- 语言层的 `params` dict 值 JSON 序列化、`base_url` 的 `urljoin` 细节、`retry`
  的「状态码也重试」判断，与 native 的 `append_query`/`resolve_request_url`/
  句柄 `retry*` 语义不同；若语言层改成直接发 `params`/`base_url` 会改变现有
  curl_cffi 对齐行为，故只记录在审计文档。
- `any-requests-go` 的 vendor `.so` 还是 v6；`RciLibrary` 声明 ABI 2；本仓库
  `rci.h` 已到 8。ABI append-only，旧库缺的新函数在 Go 流式路径上仍是
  「语言层拼 query/header」的退让，升级 vendor 后可用 `rci_request_stream_with_options`。

### 验证

- `cargo test -p rust-curl-impersonate --release`：325 lib 全绿；FFI 20 lib +
  **131 abi**（+4 新用例）+ 2 http3 + 13 shapes。
- `cargo clippy --workspace --all-targets --release -D warnings`、`rustfmt --check`
  干净；`check_abi`（ABI 8 / 49）、`gen_signatures`、`check_structure`、
  `render_api_reference`、`check_agent_entry`、`sync_agent_mirror --check` 全过。
- 九套绑定实测：Python 50 passed/2 skipped + 兼容层 24、PHP 42/42、Ruby 52/52、
  C# 50/50、C++ 46/46、Go ok、Node 23/24(1 skip)、Java 22/22；Dart 本机无工具链，
  仅同步声明。Python smoke 输出 `all C ABI v8 checks passed`。

## 2026-12-08 — curl_cffi 参数翻译下沉到 ABI（Rust native 层）

### 改的

审计发现「各语言绑定重复」的最大一块不是指纹逻辑，而是**把 curl_cffi 的参数拼写
换成本项目的 `options_json` 键**：`timeout=` 秒 → `timeout_ms`、`verify=False` →
`insecure`、`cert=` 路径 → base64 PEM、`extra_fp=` 数据类 → 逐旋钮、
`allow_redirects` 的 `CurlFollow` 数字 → 名字、dict 形态的
`headers`/`params`/`form`/`cookies`、`files=` 的 `{"name": (file_name, bytes)}`、
`http_version` 的 `CURL_HTTP_VERSION_*` 数字、`trust_env=False`、`RetryStrategy`
对象。这些都在语言侧各写一遍。现在由 ABI 在 `bindings/ffi/src/lib.rs` 一处翻译：

- 句柄与逐请求的 `options_json` 都接受顶层 curl_cffi 拼写（不必包 `curl_cffi`）：
  `timeout`、`cert`、`verify`、`allow_redirects`/`follow`、`extra_fp`、`base_url`、
  `proxy`/`proxies`/`proxy_auth`；句柄上再加 `trust_env`、`retry`（对象或整数）。
- `headers`/`params`/`form`/`cookies` 接受 JSON 对象；`files` 接受 curl_cffi 的
  `{"name": ...}` 映射与 `(file_name, mime, bytes)` 三元组。
- `http_version` 接受 curl 数字；`"v3"` 无 QUIC 对端时回退到 HTTP/2 或 1.1
  （curl 的 `CURL_HTTP_VERSION_V3` 语义），`"v3only"` 不回退；逐请求 `base_url` 解析相对 URL。
- 归一化在反序列化成严格结构体**之前**做（`normalize_handle_level` /
  `normalize_request_level` + 一个 `fold_request_aliases`），所以未知键仍报错。

ABI 版本保持 **10**（append-only 门禁不允许为兼容新增抬版本；这些是选项键的
宽松解析，老调用方行为不变）。`rci.h` 顶部注释、`docs/native-api.md`（重新生成）、
`docs/embedding.md`、`docs/wrapper-guide.md`（新增 §2.1 说明下沉）同步更新。

### 验证

- `cargo test -p rust-curl-impersonate-ffi`：24 lib + **134 abi**（新增
  `curl_cffi_spellings_are_normalized_by_the_abi`）+ 2 http3 + 13 shapes 全绿；
  `cargo test -p rust-curl-impersonate --lib` 325 全绿。
- 门禁：`check_abi`（ABI 10 / 50）、`gen_signatures --check`、`render_api_reference`、
  `check_structure`、`check_agent_entry`、`sync_agent_mirror` 全过；`clippy -D warnings`
  与 `rustfmt --check` 干净。
- 九套绑定复测（新 `.so`）：Python 52 passed/2 skipped + 兼容层 24、Go ok、
  Node 25 passed/1 skip、PHP 45/45、Ruby 55/55、C++ 47/47、C# 53/53、Java 23/23。
- 实测 Node 把 `{headers:{dict}, params:{dict}, timeout:5, allow_redirects:4}`
  原样转发，由 ABI 译成 `?q=two+words` 与 `x-dict: yes`，绑定零翻译代码。

## 2026-12-08（第二轮）— 后台任务的等待下沉为 `rci_request_wait`

### 改的

审计量化了各语言绑定里仍重复的块，最大的一处是 **`Job.wait` 的轮询**：8 个绑定
里 7 个各写一遍「poll → sleep(1ms) → 30s 截止」同构循环（Python/Node/Ruby/PHP/
C#/Dart/Java），语义完全相同、都在语言侧。

新增 ABI 函数 `rci_request_wait(job, timeout_ms)`：在库内用 **条件变量**阻塞
（`wait_timeout_while` + worker 完成时 `notify_all`，避免 check/wait 之间的丢通知竞态），
超时返回 NULL（之后 `rci_request_poll` 仍可查），完成返回与 poll 相同 JSON，
NULL job 返回错误对象。`JobState` 增加 `ready: (Mutex<()>, Condvar)`。

各绑定改用之，删除各自的轮询/睡眠/定时器：
- Python `Job.wait` 与 `AsyncClient.request`（后者把阻塞 wait 放进 executor，
  不再有 1ms 轮询）；Node 删掉 `sleepMs`；Ruby 新增 `job_wait`；PHP/C#/Dart/Java
  的 `wait`/`Wait`/`waitFor` 改为一次阻塞调用；Go 新增 `Job.Wait(timeoutMS)` 且
  测试改用之。Dart 本机无工具链，仅同步声明与类型（`Uint64`）。

### 版本

ABI 仍为 **10**：append-only 门禁允许「加函数」而不抬版本（`@since ABI 10`），
只有签名变更才需要抬。`--add` 冻结了 `rci_request_wait`（51 个函数）、重生成
`abi_guard_generated.rs` 与 `docs/abi-timeline.md`；`rci.h` 顶部注释、
`docs/native-api.md`（重渲染）、`docs/embedding.md`、`docs/wrapper-guide.md`、
各 README 的「50 个函数」改为 51，并补了函数表一行。

### 门禁修复（顺带）

`uint64_t` 此前不在类型映射里：`tools/check_abi.py` 的 `rust_type` 加 `u64`、
`tools/gen_signatures.py` 的 `JAVA_SCALARS` 加 `long`、Python 绑定的 `_CTYPES` 加
`ctypes.c_uint64`——否则新函数的 guard/Java 声明/Python ctypes 都生成不出来。

### 验证

- `cargo test -p rust-curl-impersonate-ffi`：24 lib + **135 abi**（新增
  `waiting_blocks_until_the_job_finishes_and_times_out_cleanly`，覆盖正常完成、
  完成后再 wait、黑hole 目标 50ms 超时返 NULL 且 job 仍在跑）+ 2 http3 + 13 shapes 全绿。
- 门禁：`check_abi`（ABI 10 / 51）、`gen_signatures --check`、`render_api_reference`、
  `check_structure`、`check_agent_entry`、`test_check_abi`、clippy `-D warnings`、
  rustfmt 全过。
- 八套可跑绑定实测新 `.so`：Python 52+24、smoke v10、Go、Node 25、PHP 45、
  Ruby 55、C# 53、C++ 47、Java 23 全绿；Dart 无工具链（仅声明）。

## 2026-12-08（第三轮）— 响应 Cookie 解析与 extra_fp 归一化下沉

### 改的

1. **响应 Cookie 解析下沉**：`python/curl_cffi/requests/session.py` 的
   `Response` 原来自写 `Set-Cookie` 切分（只取 name/value，丢 domain/path/属性），
   而 ABI 的响应已经带 `cookies` 数组（Rust 用 RFC 6265 解析，含 domain/path/
   secure/http_only/expires）。改为直接用 `reply["cookies"]`，删除
   `_response_cookies`；`Cookies.__init__` 增加对 ABI 行对象（dict）的支持。
   实测副作用是**改进**：响应 jar 现在带上 `domain`/`path`（原来是空）。
   （`rci_bindings.py` 的 `Response`/`StreamResponse` 早已用 parsed cookies；
   `StreamResponse` 无 `cookies` 字段，仍从头部解析，属正当，不动。）

2. **`extra_fp` 归一化真正下沉**：Python 绑定与兼容层此前各自把 curl_cffi 的
   `ExtraFingerprints` 字段名逐个映射成本项目旋钮（`_translate_extra_fp`，
   两处约 65 行）。ABI（第二轮）已能翻译这些名字，绑定只需把数据类转成 dict。
   删除两份 `_translate_extra_fp`，以及兼容层里 ABI 同样能处理的
   `_normalize_http_version` / `_normalize_allow_redirects`（`CurlFollow` 数字
   由 ABI 用同一张表映射）。

3. **修 ABI 的 `extra_fp` 空值语义**：数据类默认值（`tls_delegated_credential: ""`、
   `tls_record_size_limit: 0`、`tls_signature_algorithms: null`）是「未设」，
   而非值。ABI 展开时曾把它们原样写进 `delegated_credentials: ""` /
   `record_size_limit: 0`，导致 BoringSSL 报 `INVALID_SIGNATURE_ALGORITHM`
   （实测复现并修复）。`extra_fp_request_options` 现跳过 null/空串/零，
   与 curl_cffi 自己的 `set_extra_fp`（`if fp.x:` 过滤 falsy）一致。

### 验证

- 新增 Rust 单测断言数据类默认值被丢弃（`delegated_credentials == None` 等）。
- `cargo test -p rust-curl-impersonate-ffi` 24 lib + 135 abi + 2 http3 + 13 shapes 全绿。
- 门禁：`check_abi`（ABI 10 / 51）、`gen_signatures`、`render_api_reference`、
   `check_structure`、`check_agent_entry`、clippy `-D warnings`、rustfmt 全过。
- 八套绑定实测新 `.so`：Python 52+24、smoke v10、Go、Node 25、PHP 45、Ruby 55、
   C# 53、C++ 47、Java 23 全绿；Dart 无工具链（仅声明）。

## 2026-12-08（第四轮）— Python 绑定的 curl_cffi 参数翻译整体下沉

### 改的

前三轮把 ABI 的翻译能力补齐后，`bindings/ffi/python/rci_bindings.py` 的
`_translate_curl_cffi_options` 仍把 `timeout`→`timeout_ms`、`verify`→`insecure`/
`ca_pem`、`cert` 路径→base64、`http_version` 常量→字符串、`form_boundary` 布尔→
style 等逐个手写。这些 ABI 在顶层键与 `curl_cffi` 对象里都能做（`fold_request_aliases`
就是同一张表）。实测确认 ABI 甚至能自己读 `cert` 路径、包装了就不能再拆——于是
把该函数从 105 行裁到只处理 JSON 边界扛不住的三类 Python 类型：

* `data=`：带 `bytes` 的那档走 hex（mapping/pair-list/str 已能原样交给 ABI）；
* `files=`：dict 形态里含 Python `bytes` payload 的转 base64 三元组；
* `extra_fp=`：`ExtraFingerprints` 数据类 → dict（ABI 展开字段名）；
* `quote`：`""` 之外的取值原样透传。
其余（`timeout`/`verify`/`cert`/`http_version`/`form_boundary`/`allow_redirects`）
原样透传，ABI 翻译。删除 `_translate_http_version`、`_CURL_HTTP_VERSION_NAMES`、
`_read_pem`、`_base64_text` 四个随之失去调用方的 helper。

`rci_bindings.py` 2725→2608 行；`curl_cffi/requests/session.py` 上一轮已删
`_translate_extra_fp`/`_normalize_*`。

### 顺带修的语义 bug

ABI 的 `curl_cffi_http_version` 把 curl 常量 4（`CURL_HTTP_VERSION_V2TLS`）错当成
`"2.0"`，正确是 `"2tls"`（https 用 2、http 用 1.1）；30/31（V3/V3ONLY）此前落空。
原先 Python 绑定自己翻译时是对的，切换成 ABI 翻译才暴露。现按 curl 常量逐一对齐：
1→`1.0` 2→`1.1` 3→`2.0` 4→`2tls` 5→`2_prior_knowledge` 30→`3` 31→`3only`；
字符串 `v2tls`→`2tls` 等。实测 V2TLS 对 http 正确报「2tls only applies to https」，
`v3`/30/31 在 http 上走回退、V2TLS 不回退。

### 验证

- `cargo test -p rust-curl-impersonate-ffi` 24 lib + 135 abi + 2 http3 + 13 shapes 全绿；
  `curl_cffi object translates` 单测补充了 V2TLS/V3/V3ONLY 的断言。
- 门禁：`check_abi`(ABI 10/51)、`gen_signatures`、`render_api_reference`、
  `check_structure`、`check_agent_entry`、clippy `-D warnings`、rustfmt 全过。
- 八套绑定实测新 `.so`：Python 52+24、smoke v10、Go、Node 25、PHP 45、Ruby 55、
  C# 53、C++ 47、Java 23 全绿；Dart 无工具链（仅声明）。端到端复验 raw kwargs
  （timeout / timeout 对 / verify=False / http_version 名与数字 / data dict/bytes /
  files bytes）均通过。

## 2026-12-08（第四轮续）— RetryStrategy 展开与 _json_path 去重

第四轮后再扫一遍可下沉项，又收掉两处：

1. **`RetryStrategy` 展开下沉**：Python 绑定原把 `count`/`delay`/`jitter`/`backoff`
   逐字段算成 ABI 的 `retry`/`retry_delay_ms`/`retry_jitter_ms`/`retry_backoff`。
   ABI 已能接收 `{count, delay, jitter, backoff}` 对象并自行校验（坏 backoff 名、
   负 count 都在 ABI 报错，实测确认）。绑定现只把数据类转 dict（保留 curl_cffi
   的 `ValueError` 异常类，属对外策略而非翻译），其余交给 ABI。

2. **`_json_path` 去重**：兼容层 `session.py` 与绑定 `rci_bindings.py` 各有一份
   JSONPath 子集解析器（实现还不同：一个正则、一个手写）。兼容层本就 `import
   rci_bindings`，改为委派 `_rci._json_path`，删掉自己那份。实测 `$.path`、`a.b-c`、
   `arr[1]`、`k[0].v` 均正确。

### 验证

- 八套绑定实测新 `.so`：Python 52+24、smoke v10、Go、Node 25、PHP 45、Ruby 55、
  C# 53、C++ 47、Java 23 全绿；Dart 无工具链。
- 门禁 `check_abi`/`gen_signatures`/`render_api_reference`/`check_structure` 全过。

### 剩下的不可下沉项（复核）

- `Response.version`（`"HTTP/2.0"`）→ curl 数字的映射：语言级展示字段，两文件取值
  还不一致（10/11/20 vs 1/2/3），改会破坏下游、与 ABI 逻辑无关。
- `headers.json` 解析、`Headers` 多值容器、`charset_encoding` 扫 Content-Type：
  都是语言对象/策略层语义，非语言无关逻辑。

## 2026-12-08（第五轮）— `_options_json` 的 headers/params 归一化下沉

### 改的

`rci_bindings.py` 的 `_options_json` 见 `headers` 就调 `_header_pairs` 摊成 pair 列表、
见 `params`/`form`/`cookies` 就调 `_pair_list` 摊成 pair。ABI（第一轮）的选项路径已
接受三者各自的 dict 形态（实测：`headers: {"x":"1","User-Agent":null}` 删头正确、
`params`/`form`/`cookies` dict 正常），以及 `"Name: value"` 行列表。故 `_options_json`
改为对 `headers`/`params`/`form`/`cookies` 原样透传，删掉这处归一化。

`rci_request_with`（无选项的头路径）仍是严格 `[[name, value], ...]`：它的签名里没有
「删除头」标记，改成读对象/行会把 `null` 误当字面串 "null"（实测），所以保留严格
pair 列表与绑定的 `_header_pairs` 供该路径用——这是签名约束使然，非可下沉项。

### 验证

- 八套绑定实测新 `.so`：Python 52+24、Go、Node 25、PHP 45、Ruby 55、C# 53、
  C++ 47、Java 23 全绿；Dart 无工具链。
- 门禁 `check_abi`(51)/`gen_signatures`/`render_api_reference`/`check_structure`/
  `check_agent_entry`、clippy `-D warnings`、rustfmt 全过。

## 2026-12-08（第五轮续）— 句柄级 timeout 对下沉到 ABI

兼容层 `_init` 原把 `timeout=(connect, read)` 拆成 `connect_timeout_ms`/`timeout_ms`、
把 `trust_env` 翻成 `no_system_proxy`。ABI 句柄级本已折叠 `trust_env`，但 `timeout`
对只取 total、丢了 connect。补上 ABI 的句柄级 `timeout` 对处理（pair 的 connect →
`connect_timeout_ms`），兼容层 `_init` 改为原样透传 `timeout`/`trust_env`。

- 实测 `Client("chrome150", timeout=(2,5), trust_env=False)` 现记录
  `{connect_timeout_ms:2000, timeout_ms:5000, no_system_proxy:true}`。
- 新增 Rust 单测断言句柄 timeout 对（`[2,5]`→connect 2000/total 5000；单值→仅 total）。
- 八套绑定与全部门禁复测全绿。

## 2026-12-08（第七轮）— FFI 内部重复：重定向计划与 curl_infos 校验收拢

换方向查 Rust FFI 层自身的重复：`rci_request_with_options` /
`rci_request_upload` / `rci_request_stream_with_options` 三个入口各自复制了同一段
「解析 `allow_redirects` 成 (follow, limit, block_private, first_only)」的 ~40 行
match（含 safe/all/obeycode/firstonly 各分支与回退到句柄策略），以及 ~3 行
`curl_infos` 校验。三处逻辑逐字相同。

提取：
- `struct RedirectPlan { follow, limit, block_private, first_only }` +
  `resolve_redirect_plan(options, snapshot, safe_method, handle_limit, handle)`
  —— 一处承载重定向前缀优先级与 mode 名字，未知 mode 报同一错误；
- `validate_curl_infos(options)` —— 一处拒绝不支持的 `CURLINFO` 码。

三处改为 `let plan = resolve_redirect_plan(...)?;` + 解构，行为逐字节不变
（`tests/abi.rs` 的 135 个用例含 `the_per_request_redirect_switch_and_safe_mode`、
`first_only_uses_the_caller_method_on_the_first_request_only` 等全绿）。

### 验证

- `cargo test -p rust-curl-impersonate-ffi` 24 lib + 135 abi + 2 http3 + 13 shapes 全绿。
- 门禁 `check_abi`(51)/`gen_signatures`/`render_api_reference`/`check_structure`/
  `check_agent_entry`、clippy `-D warnings`、rustfmt 全过。
- 八套绑定实测新 `.so`：Python 52+24、smoke v10、Go、Node 25、PHP 45、Ruby 55、
  C# 53、C++ 47、Java 23 全绿；Dart 无工具链。

## 2026-12-08（第八轮）— curl_options 重复 helper 合并

用块级重复检测扫 `lib.rs`，另找到几处逐字重复并收拢：

- `push_option_header` 与 `push_request_header` 两个函数体完全相同（只差名字），
  合并为一个 `push_option_header`，`RequestOptions` 的四处调用改用它。
- `CURLOPT 84`（HTTP 版本）的 match 在两份 `apply_curl_options` 里逐字重复，
  抽成 `curl_option_http1_only(value, code) -> Result<bool>`（1/2→true，3/4→false，
  其余报错）。实测 `curl_options={"84":2}` 仍正确置 `http1_only`。

评估后**未**合并的：两份 `apply_curl_options` 的其余共享臂（13/155/68/10004/
10005/10006/10016/10018/10022/10023/10025/10062/10083/10087/10102/10175/10176/
10211/10279/32/41/52/68）。它们逐字相同，但差异臂触及安全敏感字段
（handle 的 `insecure` vs request 的 `verify`、`10022` 在 handle 是 cookie 集合、
在 request 是 Cookie 头，`64|81` 语义不同），参数化合并需引入 trait/枚举，
改了 `curl_options` 全量 passthrough 的路径，风险高于所省约 20 行；保留两份、
抽出真正零风险的两处（push helper、84 分支）即可。

### 验证

- `cargo test -p rust-curl-impersonate-ffi` 24 lib + 135 abi + 2 http3 + 13 shapes 全绿。
- 门禁 `check_abi`(51)/`gen_signatures`/`render_api_reference`/`check_structure`/
  `check_agent_entry`、clippy `-D warnings`、rustfmt 全过。
- 八套绑定实测新 `.so`：Python 52+24、smoke v10、Go、Node 25、PHP 45、Ruby 55、
  C# 53、C++ 47、Java 23 全绿；Dart 无工具链。

## 2026-12-08（第九轮）— 响应元数据提取下沉为 `exchange_meta`

块级重复检测发现三个请求入口（`rci_request_with_options` /
`rci_request_upload` / `rci_request_stream_with_options`）在 `send()` 之后各自
重复「读 status/version/final_url/headers/remote/local/header_size/sent/bytes」
的 9 行 + 解构 5 行。提取为 `async fn exchange_meta(response) -> ExchangeMeta`
（一个带命名字段的 struct，避免 9 元组触发 clippy `type_complexity`）；三处改为
`let meta = exchange_meta(response).await?;` + `let ExchangeMeta { .. } = meta;`，
各自的尾巴（`max_filesize`/`max_recv_speed` 限速）保留在入口内。

`rci_request_stream*` 的流式路径不用 `bytes()`（走 `bytes_stream()`），不适用，保留
它自己的 4 行头提取（`version_name` 直接返回 str，形状也不同）。

### 验证

- `cargo test -p rust-curl-impersonate-ffi` 24 lib + 135 abi + 2 http3 + 13 shapes 全绿。
- 门禁 `check_abi`(51)/`gen_signatures`/`render_api_reference`/`check_structure`/
  `check_agent_entry`、clippy `-D warnings`、rustfmt 全过。
- 八套绑定实测新 `.so`：Python 52+24、smoke v10、Go、Node 25、PHP 45、Ruby 55、
  C# 53、C++ 47、Java 23 全绿；Dart 无工具链。

## 2026-08-08（第九轮续）— 流式头回调 CString 构造下沉为 `call_head_callback`

两个流式入口（`rci_request_stream` 与 `rci_request_stream_with_options`）各自重复
10 行「把 status/version/url/headers 包成三个 CString 再调 `head`」的代码。提取为
`call_head_callback(head, userdata, status, version, url, headers)`，两处改为一调用。

### 验证

- `cargo test -p rust-curl-impersonate-ffi` 全绿；clippy `-D warnings`、rustfmt 干净。
- 门禁 `check_abi`(51)/`gen_signatures`/`render_api_reference`/`check_structure`/
  `check_agent_entry` 全过。
- 八套绑定实测新 `.so` 全绿（含 Python stream/head 用例 11 通过）。Dart 无工具链。

## 2026-12-09（第十轮）— base_url 改为 RFC 3986，流式响应补上解析好的 cookies

方向仍是「还能下沉什么到 Rust native」。查下来真正在语言层各写一遍、且 native 本身
就填不平的两处：

1. **`base_url` 的解析规则**。native 原来的 `join_base_url` 是字符串拼接：`base?token=1`
   + `x` 得到 `base?token=1/x`；`base` + `/x` 不替换整段 path；`..`/`.` 不归一化。
   `any-requests-python` 因此保留自己的 `urljoin`，并把 `base_url` 剥掉尾部斜杠再交给
   native——而剥斜杠本身是有损的（`/api/` + `x` 被错解成 `/x` 而非 `/api/x`）。
   把 `join_base_url` 改成 `url::Url::parse(base).join(url)`（RFC 3986 §5.3），与
   Python `urljoin` 逐例一致，也与真实 curl_cffi 0.15.0 实测的 `Session(base_url=)`
   行为一致（`/api?token=1`+`x`→`/x`、`/api/`+`x`→`/api/x`、`/api`+`/x`→`/x`、
   `/api`+`../a/b`→`/a/b`、`/api/`+`./x?y=1`→`/api/x?y=1` 全部对上）。新增
   `a_base_url_resolves_like_rfc3986_urljoin` 覆盖这 6 个用例。

2. **流式响应的 `Set-Cookie` 解析**。普通响应早就有 native 解析好的 `cookies`
   数组（RFC 6265，带 domain/path/secure/http_only/expires），但
   `rci_request_stream` / `rci_request_stream_with_options` 完成时只返回 `{}`。
   Python 兼容层的 `StreamResponse.cookies` 因此自己重新切 `Set-Cookie` 头（丢
   domain/path 等属性）。两个流式入口完成时改为返回 `{"cookies":[...]}`（与
   `rci_request_with_options` 同形），`rci_bindings.py` 的 `StreamResponse` 透传它，
   兼容层 `stream=True` 的 reply 也带上这组行，`ResponseCookies` 直接用解析结果。

ABI 仍为 **10**（append-only：只新增响应键 `cookies`，不改函数签名；`abi-shapes.json`
的 `rci_request_stream` / `rci_request_stream_with_options` 两条各加一个 `cookies`
键，`rci.h` 注释同步）。`docs/native-api.md`、`website/public/rci.h` 与技能镜像重生成。

### 验证

- `cargo test -p rust-curl-impersonate --lib` 325 全绿；
  `cargo test -p rust-curl-impersonate-ffi --release` 24 lib + **136 abi**（新增 RFC 3986
  用例与强化后的流式 cookies 断言）+ 2 http3 + 13 shapes 全绿。
- 真实 curl_cffi 0.15.0 对照：`base_url` 解析逐例一致；`rci_cookie_header`/`cookies=`
  的线上顺序分析过（libcurl 的 jar 顺序依赖内部状态，非统一 LIFO，故不动）。
- 门禁 `check_abi`(51)/`gen_signatures`/`render_api_reference`/`check_structure`/
  `check_agent_entry`/`sync_agent_mirror --check`、clippy `-D warnings`、rustfmt 全过。
- 绑定实测新 `.so`：Python 75（含兼容层）passed/3 skipped、smoke v10；Go ok；
  Node 25/1 skip；PHP 45；Ruby 55；C# 53；C++ 47；Java 23/1 skip；Dart 无工具链。
  Python 绑定 `stream()` 与兼容层 `stream=True` 的 `cookies` 都拿到 native 解析的
  `{'sid': 'abc'}`，属性（path/domain）齐全。

## 2026-12-09（第十一轮）— 请求前导 `parse_request_call` 收拢；cookie 排序明确不下沉

继续「还能下沉什么」的审计，本轮结论两分：

1. **`rci_request_upload` / `rci_request_stream_with_options` /
   `rci_request_with_options` 的 4 行前导逐字重复**：解析 method、解析
   `options_json`、`resolve_request_url_with`、`ensure_http_scheme`。抽成
   `parse_request_call(handle, method, url, options_json) -> (Method,
   RequestOptions, String)`；三处改为一行调用，各自的 body-source 规则、
   `validate_curl_infos`、派生客户端、cookie/redirect 计划仍留在入口里。
   其余 request 路径（`request_core`、plain `rci_request_stream`、websocket）
   用的是 `resolve_request_url`（句柄级 base_url）且 scheme 校验不同（
   `ensure_websocket_scheme`），顺序也不同，不是同一块，未合并。

2. **`Cookie` 头排序不下沉（明确判定）**。语言层（`requests_core._encode`
   的 `encode_cookie_header`）手写 LIFO 拼装，根因是 native 传输路径的 jar
   顺序按 RFC 6265（path 长度降序、同 path 先来先出），与 libcurl 的线上
   顺序不同。我用真实 curl_cffi 0.15.0 做了 13 组探针（同 path 多 cookie、
   多 path 层级、请求级 cookie 与 jar 混合、secure cookie over http）：
   libcurl 的顺序是「被接受的 cookie 按加入顺序进链表，输出时从链表尾部
   （新加入的）往头部（旧的）遍历」，且手动 `COOKIELIST` 注入的 secure
   cookie 在 http 下照样被发出——这套语义绑在 libcurl 版本的内部链表行为
   上，用一条近似规则复刻会与某些宿主的 curl_cffi 产生线上字节差异。
   语言层那份 `encode_cookie_header` 是**合法的 curl_cffi 兼容垫片**（它按
   `reversed(items)` 复刻 libcurl 的 LIFO），不是可下沉的重复，保留。

### 验证

- `cargo test -p rust-curl-impersonate-ffi --release` 24 lib + 136 abi + 2 http3
  + 13 shapes 全绿；clippy `-D warnings`、rustfmt 干净。
- 门禁 `check_abi`(51)/`gen_signatures`/`render_api_reference`/`check_structure`/
  `check_agent_entry`/`sync_agent_mirror --check` 全过（本轮未改 ABI，只把三处
  前导改为一调用，行为逐字节不变）。

## 2026-12-10（第十二轮）— 覆盖率门禁从「失败」推到「每条可达行都覆盖」

出发点：本地跑 `bash scripts/coverage.sh` 是**红的**（CI 的 `coverage` job 也在
同一个提交上失败）。ABI 5-10 与 FTP/raw-TLS/QUIC-TLS/HTTP/3 等 12-04 之后新增的
引擎和外壳代码没有跟上测试：当时 1465 行可达未覆盖（FFI 880 + 核心库 585）。

1. **核心库（`src/`）补齐**。新增一批内联单元测试，凡能用进程内对端驱动的路径
   都做成真测试，而不是写进豁免：FTP 的 STARTTLS/AUTH TLS 控制通道与数据通道
   各做一次真实握手（隐式/显式两条）、PASV 回退与落盘错误、连接/传输超时、
   多行回复的 continuation；DNS 的 TC 位触发 TCP 重试、空 A/AAAA、坏标签、名字
   指针环、DoH 失败状态；LDAP 的 BER 长格式长度、StartTLS 升级、结果码缺失；
   MQTT 的两字节剩余长度与 TLS 读路径；SMTP/IMAP/POP3 的隐式 TLS 与 STARTTLS
   会话；`Stream` 五个 IO 方法的两条 arm（含显式 `poll_*`）；`quic::endpoint`
   的「服务端只发 DATA 不发 HEADERS」；`prepare` 的流权重无依赖臂；
   `fingerprint::emulation` 的扩展重排。325→487 个 lib 测试。

2. **C ABI（`bindings/ffi`）补齐**。把 `testserver.rs` 与它的 `serve_tls` /
   `serve_starttls` / `serve_once` / `serve_status_once` / `serve_status_many`
   在新增的 `test-support` feature 下编译，FFI 的集成测试据此真正跑起来：ABI 的
   HTTP/3 get/stream（含 head/chunk/abort 回调、头部与 body、handle auth、
   Set-Cookie→jar）、`rci_protocol_run` 的 SMTP/IMAP/LDAP/MQTT/RTSP 隐式 TLS 成功
   路径、`rci_tls_*` 的真握手读/写/关、`rci_ftp_get` 的 ca_pem、上传与
   `stream_with_options` 的每条 per-request 选项、重定向计划、retry 分类器三分支、
   `curl_options` 的整张映射表、缓存文件后端、cookie jar 读删。FFI 的 ABI 测试
   从 136 增到 296，FFI lib 测试从 24 增到 123。

3. **门禁口径的补充**。`UNREACHABLE` 列表新增了 C ABI 与核心库的**结构性不可达**
   臂，逐项带理由（见 `docs/testing.md` 的「1.5 C ABI 外壳」与
   `scripts/coverage.sh` 的注释）。核心几条：传输层把连接/握手/body/解码失败
   统一包成 `Kind::Connect`，所以 `classify_error` 的 `ssl`/`incomplete_read`/
   `content_decoding`/`other` 只在 error 自身带该 kind 时为真；`Uri::path()`
   对绝对 URI 永不返回空串；`tls_options` 恒为 `Some`；`TcpStream::connect`
   的「超时」臂只在防火墙丢包时可达，本机与常规 CI 都是立即 RST。

### 验证

- `bash scripts/coverage.sh`：`lines covered: 134/134`，
  `OK: every reachable line is covered`（92 个收尾括号 artifact、42 个不可达
  守卫单列，不计入失败）。
- `cargo test --workspace`：1036 passed、0 failed（含 lib 487、ffi lib 123、
  abi 296、wire/api/fingerprints/providers/version_pool/ftp/protocols/extensions/
  shapes、doc-tests 6）。
- `cargo clippy --workspace --all-targets -- -D warnings` 干净；
  `rustfmt --check`（本仓库路径）0 处差异；`check_structure`/`check_abi`/
  `check_escape_hatches` 全过。
- `cargo doc` 有一处 HEAD 上就存在的 rustdoc 断链（CI 不跑 doc，未改动）。

## 2026-12-11（第十三轮）— 三道从不运行的门禁接进 CI，并修掉它们抓到的东西

出发点：上一轮把覆盖率推到「每条可达行」，但审计 CI 时发现文档把一些门禁写成
「CI 里跑」，实际并没有。把这三条真跑起来之后，它们各自抓到了已存在的问题。

1. **文档门禁（`cargo doc`）从未在 CI 运行，且 `main` 上是红的。**
   `docs/architecture.md` 与 `docs/testing.md` 都写着 `RUSTDOCFLAGS="-D warnings"
   cargo doc` 是门禁，CI 里没有这一步。补跑后有 3 类断链：
   - `src/lib.rs` 在 `pub mod ftp/protocol/raw_tls` 三行各写了一条 `///` 外层
     文档注释。rustdoc 把模块自己的 `//!` 文档挂到「外层注释所在的 scope」，
     于是 `src/protocol/mod.rs` 里所有相对链接（`smtp`/`mail`/`ldap`/`mqtt`/
     `rtsp`/`LineChannel`/`Stream`）以及 `src/raw_tls.rs` 的 `TlsProfile::connect`
     全部解析到 crate 根而失败。删掉三条外层注释（模块的 `//!` 本来就完整），
     8 条断链一起消失。这是「发布站点由文档生成」的直接风险，不是风格问题。
   - `src/quic/endpoint.rs:250` 的 `[`request_with`]` 指向一个方法，写成
     `[`Self::request_with`]`。
   - `src/ftp.rs:8` 的 `[`TlsProfile`](crate::raw_tls::TlsProfile)` 是显式目标 +
     同名项，rustdoc 报 redundant explicit link，改为 `[`TlsProfile`]`。
   CI 的 `test` job 增加 `Doc comments resolve` 一步（`--workspace`，含 FFI）。

2. **Windows 从未参与 CI，`v0.5.0` 发布时三个 Windows job 全挂。**
   上一个修复（`9816f46`）只把 `interface` 调用放到 `cfg` 后面，没在 CI 里留下
   任何会失败的检查。新增 `windows` job：`cargo check --workspace --all-targets
   --target x86_64-pc-windows-gnu` + 同目标的 `clippy -D warnings`。在本地跑它
   立刻抓到 6 处只在 Windows 才出现的告警：
   - 5 处 `unreachable expression`：`set_interface!` 宏的非 Unix 分支以 `return`
     结尾（类型 `!`），而调用点写成 `builder = set_interface!(...)`，编译器把
     赋值判为不可达。改为把赋值放进宏体（`$builder = $builder.interface(...)`），
     宏表达式自身给 `()`，两个平台都干净。
   - 1 处 `unused_mut`：`a_cache_put_that_cannot_rename_leaves_no_temporary_file`
     这个测试靠 `PermissionsExt::set_mode`（Unix 专属）构造只读目录，Windows 上
     前提不成立。加 `#[cfg(unix)]`，只在该前提成立时编译。

3. **`rustfmt.toml` 与当前 rustfmt（1.9）不一致，格式门禁在 `main` 上是红的。**
   `rustfmt 1.9` 新增 `single_line_let_else_max_width`（默认 80），把本仓库用
   140 宽写的 `let ... else { ... };` 全部拆成两行；CI 的 `rustfmt --check` 因此
   在 HEAD 上就失败（1.7 写的代码）。根因与现有两个宽度选项完全同类：拆行会让
   `?`/else 臂独占一行，llvm-cov 把它记成只在错误路径覆盖的行。在 `rustfmt.toml`
   里把该选项也钉到 140（注释写明原因），重新格式化 3 个文件后门禁为 0 差异。

4. **ABI 11 的收尾没走完。** `rci_option_keys` 已在 C ABI 落地，但：
   - `gen_signatures.py --check` 报 Java 缺声明；补进 `RciLibrary`。
   - Java/Node/Ruby/PHP/C#/Dart 的 ABI 常量与 Python 的 `ABI_VERSION` 还是 10，
     提升到 11；`smoke.py` 的 `abi version is 10` 断言与输出文案同步。
   - Node/Ruby/PHP/Go/C#/Dart 声明的函数表各缺 `rci_option_keys` 一行，补齐。
   - `render_api_reference.py` 对 `handle`/`request` 两个新响应键报「无含义」，
     在 `KEY_MEANING` 里补上。
   - 站点镜像、`docs/embedding.md` 的「共 51 个」、两份 README 的「51 个函数 /
     ABI 10」全部改到 52 / 11，`sync_agent_mirror --check` 重新一致。

5. **README 的引入示例解析不了。** 五处文档（两份 README、`docs/embedding.md`、
   站点 `agent.md`）写的是 `any-requests-rust-curl-impersonate = { git = ... }`，
   但依赖名由 `Cargo.toml` 的 `[package] name` 决定，是 `rust-curl-impersonate`。
   实测一个只依赖它的消费者 crate：`cargo check` 直接报 `no matching package
   named any-requests-rust-curl-impersonate`。改为正确的 crate 名后同一个
   消费者构建通过。这是文档里唯一一个「照着抄就编译不过」的示例。

6. **HTTP/3 流式路径丢了会话 cookie（真缺陷，已修）。**
   `rci_http3_stream` 完成时只回一个裸的尺寸对象：既不把响应里的 `Set-Cookie`
   写回句柄 jar，也不返回 `cookies` 键——而同一条 H3 的非流式路径
   （`rci_http3_get` / 逐请求 `http3`）两件事都做。绑定里 `stream=True` 走
   QUIC 的调用方因此拿不到会话，后续请求也不会带上那个 cookie。
   改为在流完成后与逐请求路径用同一段逻辑：`set_cookies` 过滤 → jar
   `set_cookies(&mut rows, &uri)` → 响应带 `cookies`；同时补齐 `decoded_text`/
   `body_base64` 两个所有响应都有的键，让流式回复与整包回复的键集一致。
   `abi-shapes.json` 新增 `rci_http3_stream` 条目（此前这个函数从未被形状测试
   覆盖），`tests/shapes.rs` 增加
   `a_streamed_http3_reply_matches_the_frozen_shape`；
   `tests/abi.rs` 增加 `a_streamed_http3_response_records_its_cookies_in_the_jar`
   （进程内 QUIC 服务端回 `Set-Cookie: stream=sid`，断言响应 `cookies` 与
   句柄 jar 里都有它），并在既有的 `http3_stream_delivers_the_head_and_chunks`
   上补齐三个新键的空值断言。ABI 仍为 11：这是新增响应键，未改任何签名。

### 验证

- `cargo test --workspace --release`：487 lib + 298 abi（+1）+ 125 ffi lib +
  11 api + 2 extensions + 24 fingerprints + 3 + 7 + 16 providers + 17
  version_pool + 29 wire + 2 http3 + 15 shapes（+1）+ doc 6，全绿。
- `bash scripts/coverage.sh`：`lines covered: 135/135`，OK。
- 门禁全绿：`check_structure`（47 模块）、`check_abi`（ABI 11 / 52）、
  `gen_signatures --check`、`render_api_reference`、`check_extensions`、
  `check_regression_baseline`（312 行）、`check_escape_hatches`、
  `check_agent_entry`（镜像 30 文件）、`sync_agent_mirror --check`、
  `rustfmt --check`（0 差异）、`RUSTDOCFLAGS="-D warnings" cargo doc --no-deps
  --workspace`（0 错误）。
- clippy `-D warnings` 在 **linux 与 x86_64-pc-windows-gnu 两个目标上都干净**。
- 八套绑定实测新 `.so`：Python 52+24（75 passed/3 skipped）、`smoke.py`
  `all C ABI v11 checks passed`、Node 25/1 skip、Ruby 54/55（1 skip）、
  PHP 44/45（1 skip）、C# 52/53（1 skip）、C++ 47/47、Go 全绿、
  Java 23（1 skip）。Dart 无工具链，只做静态核对。

## 2026-12-11（第十四轮）— 「说到了但没做到」的逐条补全

出发点：用户要求「检查还有哪些地方是承诺了但没做到位的，挨个补全」。这一轮把
文档里写成事实、但代码或 CI 实际没兑现的每一项核对并修掉，凡能构造成测试的都
加了负向验证。

### 文档数字漂移（声明 vs 实测）

- `docs/embedding.md`、`docs/wrapper-guide.md`、`docs/reference-coverage.md` 仍写
  ABI 10 / 51 个函数。实测 `rci_version()==11`、`rci.h` 导出 52 个，全部改到 52 / 11。
- `reference-coverage.md` 写「48 个预置 + 162 条独立真实抓包」；`builtin.json` 是
  243 条基础记录（每条的 `source` 都指向一个真实抓包文件，`audit_provenance.py`
  报 243 条 0 问题），改为 243。
- 同文写 release「9 个平台」与「动态导出 39 个 `rci_*`」；`release.yml` 矩阵是
  18 个构建目标（19 条 `- target`，末条是 YAML 的续行 `',`），归档实测导出 52 个，
  改为 18 / 52 / 18。
- 归档内的说明文件叫 `USING_THIS_ARCHIVE.md`（`package_artifact.py` 把
  `LIBRARY_PATH.md` 复制成这个名字），文档写的是 `LIBRARY_PATH.md`，改名并注明源文件。
- 所有 `python3 tools/…` 命令补上 `-I`（仓库自己的约定是 `python3 -I`，文档有多处漏了）；
  README 的打包示例版本 `0.4.0` 改到 `0.5.0`。

### 门禁声称存在但其实没跑

- `scripts/check_agent_entry.py` 的离线检查里没有任何「站点副本 = 源文件」的比较，
  CI 里那段内联 heredoc 也没有。也就是说 `docs/*.md` 改了但没 `sync_agent_mirror`
  时，CI 是绿的，站点显示的是旧文档。给 `check_agent_entry.py` 增加
  `check_sync_without_skills_repo`：读 `sync_agent_mirror.py` 的 `DOCS` 表逐文件
  `filecmp`，不一致即失败；并让它在没有兄弟 skills 仓库时也运行（CI 就是这种情况）。
  加完立刻抓到 5 个真实漂移（我本轮刚改的文档），同步后复绿。
- CI 里那段 120 行的内联 Python 与 `check_agent_entry.py` 是两份实现、已经在漂移。
  用 `python3 -I scripts/check_agent_entry.py` 替换整段内联块，让脚本成为唯一定义。

### ABI 自报能力与实现不符

- `rci_option_keys()` 把 `data` 列为句柄键与请求键，但 `fold_request_aliases` 没有
  `data` 分支，`rci_client_new_with_options({"data":…})` 直接报 `unknown field`。
  从两组别名列表里移除 `data`（`data` 只在 `curl_cffi:{}` 对象里展开，见
  `apply_curl_cffi_object_into`）。
- 更关键的是**没有门禁保证这一点**：加 `option_key_tests::every_declared_key_is_a_key_the_parser_knows`，
  对两组键各喂 5 种占位值走过真实的 `normalize_handle_level` / `normalize_request_level`，
  只有 serde 回 `unknown field` 才判失败（语义失败如空 PEM 路径不算）。负向验证：
  把 `data` 加回去，测试立即失败。

### follow_safe 的安全语义（真缺陷）

文档承诺 `follow_safe: true` 拒绝重定向到私网/回环目标。实现用的是
`redirect_target_blocked`，它对名字走 `ToSocketAddrs`（系统解析器）。而句柄可能
是用 `dns=` / `doh_url=` 建的——实际连接走的是配置的解析器。两者不一致时，一个被
自定义解析器映射到私网地址的重定向会绕过检查。

- 核心新增 `redirects::redirect_target_blocked_for`（走 `PolicyResolver`）与
  `policy_with_resolver`；`ClientBuilder::follow_safe` 改用它。
- C ABI 的 `logging_redirect_policy` 改为接收 `Option<Arc<PolicyResolver>>`，
  三个逐请求调用点传 `client.resolver()`。
- `ClientBuilder::Client::lookup_origin_async`（runtime 内不嵌套 runtime）新增，
  `Client::resolver()` 新增；访问器全部搬到 `src/client/lookup.rs`，`client.rs`
  回到 900 行预算内（48 模块）。
- 测试 `follow_safe_classifies_through_the_clients_resolver`：一个把 `evil.test`
  解析到 `10.0.0.5` 的 UDP DNS 服务器；系统解析器认不出它，resolver 版本能拦下。
  负向验证：把断言换回系统解析器，测试在 5 秒读超时后失败（我给 UDP 服务端加了
  `set_read_timeout`，避免旧行为下挂死）。

### HTTP/3 的 addr 绕过句柄 DNS（真缺陷）

`rci.h` 写 `dns` 是「DNS servers for lookups」，但 H3 的 `addr` 走
`resolve_addr` → `tokio::net::lookup_host`（系统解析器），逐请求 `http3` 的首跳也在
`handle.runtime.block_on` 内直接 `tokio::net::lookup_host`。两条路径都绕过句柄解析器。

- `resolve_addr` 改为经 `Client::lookup_origin`（不嵌套 runtime）；逐请求路径用新的
  `resolve_hop_addr`（`Client::lookup_origin_async`），在 runtime 内安全。
- 测试 `http3_dns_target_resolves_through_the_handles_resolver`：句柄带 `dns=`，把
  `quic-only.invalid` 解析到进程内 QUIC 服务端，请求必须 200 且 body 一致。负向验证：
  把首跳改回 `tokio::net::lookup_host`，测试立刻 `kind=dns` 失败。
- `rci.h` 与 `docs/embedding.md` 补明 `dns` 也作用于 H3 的 `addr`。

### 验证

- `cargo test --workspace --release`：1050 passed，0 failed（本机新增 8 个测试）。
- `bash scripts/coverage.sh`：`lines covered: 135/135`，OK。
- clippy `-D warnings` 在 linux 与 `x86_64-pc-windows-gnu` 两个目标上干净；
  `cargo doc -D warnings --workspace` 0 错误；`rustfmt --check` 0 差异。
- 门禁全绿：`check_structure`（48 模块）、`check_abi`（ABI 11 / 52）、
  `gen_signatures --check`、`render_api_reference`、`check_extensions`、
  `check_regression_baseline`、`check_escape_hatches`、`check_agent_entry`
  （现在含 13 份站点文档逐字节等于源文件）、`test_check_abi`、
  `test_check_extensions`、`sync_agent_mirror --check`。

### 对外发布的技能校验脚本过期（跨仓库，已修）

`any-requests-rust-curl-impersonate-skills` 的 `verify_abi.py` 是对外发布的验收
工具，头部注释写「ABI v5 的 36 个导出」，导出集合停在 ABI 6，少了 ABI 7–11 的
四个函数（含 `rci_request_wait`、`rci_option_keys`）。它会在 ABI 11 库上通过，
但只因为它检查的是一份过小的必需集合——宣称校验 ABI，实际漏检。
改为按版本分组（ABI 3..11 每组一组导出），旧库仍按自己的版本检查；补
`rci_cookie_header` / `rci_form_boundary` / `rci_option_keys` 的签名，让缺符号
在 `load()` 里就报出来。同步更新 `SKILL.md`（51→52、ABI 10→11）与
`references/api.md`（ABI 6→11、47→52 函数）。对本机 ABI 11 库实测 19 项全过；
站点镜像与归档重新同步，`check_agent_entry` 13 份文档逐字节一致。

### 其余数字/版本漂移

- `docs/reference-coverage.md` 的封装建议段仍写「C ABI（v4）」，改为 v11。
- 两份 README 的「最新 release」写 `v0.4.0`，实际已打了 `v0.5.0`，改到 `v0.5.0`。
- `docs/embedding.md` 的 `verify_abi.py` 说明（18 项、ABI 5 要求 35 个）按新的
  按版本分组口径改为 19 项、最新 ABI 11 要求 52 个。

### 能力矩阵里的虚假与自相矛盾

- `reference-coverage.md` 第 3 节开头写「本仓库只做 HTTP 栈」，同一文件第 4 节
  与 README 都列了 FTP 与 `rci_protocol_run` 的非 HTTP 协议；能力表里
  「FTP/SMTP/TELNET 等非 HTTP 协议 ⚠️ 协议实现不内置」也与第 99 行自相矛盾。
  这三处统一：FTP/FTPS 与 SMTP/IMAP/POP3/LDAP/MQTT/RTSP 已内置，其余走
  `rci_tls_*`；`rci_request` 仍对非 `http(s)` 报错。
- 同一能力表写「HTTP/3（含 0-RTT 参数）」✅，但 `src/quic/crypto.rs` 的
  `early_crypto` / `early_data_accepted` 恒 `None`，没有任何 0-RTT 或 QUIC 会话
  恢复。改为「✅ QUIC 指纹；❌ 0-RTT 未实现，每次都是完整握手」。
- `embedding.md` 写 ABI 6「用五个 `rci_tls_*` 函数」（实际六个：多一个
  `rci_tls_connect_with_ca`），两处（§2.7 与 ABI 变更段）改正；写「共 51 个导出」
  改正为 52；写「本文档已实测在同一份 ABI 6 动态库上」，改为 ABI 11；
  「C# 本机没有工具链」改为已实测（本机 .NET 8，52/53 项）。
- `embedding.md` 的 `verify_abi.py` 行（18 项、ABI 5 要求 35 个）按新的按版本
  分组口径改为 19 项、最新 ABI 11 要求 52 个。
- `architecture.md` 的门禁清单写「`cargo test` 之外的每一条都在 CI 的 `test`
  job 里」，但格式/结构/ABI 等在 `test`，覆盖率在 `coverage`，Windows 在
  `windows`，绑定在 `ffi`/`sdk-bindings`。改写这句话，并把本轮新增的
  Windows 目标检查与 agent 入口检查补进清单表。

### 逐项复核为「成立」的承诺（不改，只记录证据）

- `rci_profiles()` 返回 360 个名字（312 条库记录 + 48 个预置，无重叠），逐个
  `rci_client_new` 全部成功，与 README「360 个可选名」一致。
- 默认跟随重定向且 `max_redirects` 默认 30：一个无限 302 的本地服务端上，
  默认句柄报 `too many redirects`，与 `rci.h` 一致。
- `http_version` 的句柄取值：`1.1`/`2.0`/`2tls`/`2_prior_knowledge` 接受，
  `1.0` 与 `3` 明确报错并说明原因，与 `rci.h` 逐项一致。
- `rci_websocket_open_with_options` 的选项表与 `WebSocketOptions` 字段逐一对应
  （文档 16 项 = 结构 16 项，`error` 是返回键不是选项）。
- 非 `http(s)` scheme（smtp/telnet/dict/gopher/har/file）一律 `unsupported scheme`，
  不静默降级。
- `form_boundary` 的 webkit/firefox 两种风格、`proxies` 的 `http`/`all` 映射均实测接受。
- `rci_client_options` 回显调用方写过的键（形状 `{"options":{...}}`），不填默认值；
  文档没有声称它会回填默认值，无矛盾。
- `rci_request_stream_with_options` 对 `files` 与 HTTP/3（`http3` 对象或
  `http_version:"3"`）明确拒绝，与 `rci.h` 的「Two options are refused here」一致；
  流式 `chunk` 每 64 KiB 一次，与 `rci.h` 的注释一致。

## 2026-12-14（第十五轮）— HTTP/3 路径兑现文档承诺，绑定计数漂移

出发点仍是用户的目标：「继续检查还有哪些地方是承诺了但没做到位的，挨个补全」。
这一轮把上轮「逐项复核为成立」漏掉的一整块——**HTTP/3 路径没有兑现 `rci.h` 与
能力矩阵说它支持的句柄/逐请求选项**——逐条补上，并把文档里一批实测对不上的
绑定计数校正。

### HTTP/3 从未兑现的句柄与逐请求选项（真缺陷，逐项已修）

`rci.h` 写 `timeout_ms`、`max_filesize`、`insecure`/`verify`、`ca_pem`、
`interface`、`curl_infos`、`debug`、`cache`、响应 `trailers` 都是句柄/请求的能力，
但这几条在 HTTP/3 路径上**从未生效**，因为它们挂在 wreq 的请求层，而 QUIC 走的是
自己的 `H3Endpoint`：

- **零超时（会挂死）**。整条 QUIC 只有等 SETTINGS 的固定 2 s；握手 `.await`
  与读循环无界。一个收下 UDP 却不回应握手的对端会让调用方永久挂住。
  `H3Endpoint::open` / `request_with_timeout` / `stream_request_with_timeout`
  现在把句柄 `timeout_ms` 与逐请求 `timeout_ms` 套到整条交换上，超时消息写成
  `timed out`，ABI 的文本分类器据此给出 `kind=timeout`（与 TCP 路径同词）。
  验收：一个只 bind 不回应的 UDP 对端，400 ms 内返回 `kind=timeout`
  （`http3_get_reports_a_timeout_for_a_udp_peer_that_never_answers`）。
- **`insecure`/`ca_pem` 对 QUIC 不生效**。QUIC 的 `BoringClientConfig` 恒
  `set_verify(PEER)`，用内置根校验，从不看句柄的 `insecure` 或 `ca_pem`。于是
  对着自签 QUIC 对端 `verify=False` 的句柄照样失败。`H3Bind` 新增 `insecure` 与
  `ca_der`，`BoringClientConfig::with_options` 按 `insecure` 关掉链校验、跳过
  主机名检查，并把 `ca_pem` 的 DER 加进 QUIC 信任库；`Client::ca_der` 保存
  `extra_roots_pem` 解析出的 DER。验收：进程内 QUIC 对端只被句柄 `ca_pem` 信任
  （`http3_trusts_a_ca_pem_on_the_handle`，撤掉修复即 `tls alert 48`）；`insecure`
  句柄通过而验证句柄被拒（`http3_honours_insecure_on_the_handle`，含对照）。
- **`interface` 对 QUIC 不生效**。QUIC 的 UDP socket 只认环境变量 `H3_BIND`。
  `H3Bind.interface` + `bind_interface`（socket2 的 `SO_BINDTODEVICE`）把它绑到
  句柄 `interface` 指定的设备；不支持的平台明确报错。
- **`max_filesize` 对 QUIC 不生效**。两条 QUIC 入口（逐请求 `http3` 对象与
  `rci_http3_stream`）读完 body 后按句柄/请求的 `max_filesize` 判定，超限即
  `{"error":...,"kind":"incomplete_read"}`（`rci_http3_get` 由 profile 名建句柄，
  handle 读不到 cap，保持原样；两条按句柄调用的入口已覆盖）。
  验收：`http3_get_enforces_max_filesize_on_the_handle`、
  `http3_stream_enforces_max_filesize_on_the_handle`。
- **`curl_infos`/`debug` 恒为空**。逐请求 HTTP/3 分支的 `infos`/`debug` 写死
  `{}`/`[]`。现在用与 TCP 路径同一台 `FetchedResponse` 生成 `infos`，`debug`
  按 `>`/`<`/`*` 拼出请求头与响应头。验收
  `an_http3_request_reports_infos_and_debug`（断言 `2097154`=200、`2097198`=30、
  `> x-probe: 1` 在 trace 里）。
- **`cache` 对 QUIC 不生效**。HTTP/3 分支既不看缓存也不写缓存。现在命中直接返回
  `cached:true`，200–399 写入。验收 `the_http3_path_writes_the_handle_cache`。
- **响应 `trailers` 没有出口**。底层 `H3Response` 新增 `trailers`（body 之后的
  第二个 HEADERS 帧），ABI 的 `rci_request_with_options` 与流式补上 `trailers`
  键；`abi-shapes.json` 两处加 `trailers:"array"`。验收
  `http3_get_reports_response_trailers`（进程内 QUIC 对端发第二个 HEADERS 帧）。

### 文档计数漂移（实测 vs 声明）

用真实工具链把每套绑定各跑一遍，数出实际用例数，校正两份 README、
`bindings/ffi/README.md`、`docs/embedding.md`、`docs/wrapper-guide.md`：

| 绑定 | 文档旧值 | 实测 |
|---|---|---|
| Java | 22/21 JUnit | **23**（1 个真实 HTTP/3 用例需 `-Drci.h3=1`） |
| Go | 19 | **23** |
| Node | 23 | **26** |
| PHP | 42 | **45** |
| C++ | 46 | **47** |
| Ruby | 52 | **55** |
| C# | 50 | **53** |
| Dart | 40 | **43**（静态核对） |
| Python | 41 | **54** |
| tests_cffi | 18 | **24** |

`docs/testing.md` 的 `test-support` 脚手架列表补 `serve_once_private` 与
`serve_with_trailers`。

### 顺带修的两处

- `src/lib.rs` 之外的 `ABI 12` 注释：`bindings/ffi/src/lib.rs` 两处把流式响应
  `cookies` 标成「ABI 12」，而当前就是 ABI 11（该键是 ABI 11 内新增），改为 11。
- `certificate_pair()` 每次调用生成新证书，`serve_once_private` 与 `ca_pem` 测试
  对不上同一张叶；改为 `OnceLock` 共享同一份，`BoringServerConfig::new` 也读它，
  于是「拿 `serve_*` 的 PEM 去信任」真的指同一张证书。

### 验证

- `cargo test --workspace --release`：**501 passed**（lib 501 含新增 8 个；
  ffi lib 126；abi 307；shapes 15；其余整合全绿）。
- `bash scripts/coverage.sh`：`138/138`，`OK: every reachable line is covered`。
  上轮一度为无界 QUIC 握手失败臂加了两条豁免，本轮把 `open` 的无界 `None`
  分支改写成 `#[rustfmt::skip]` 单行（成功路径与两个 `.map_err` 臂同行），
  撤销豁免后仍全绿——新增代码未往豁免表加任何行。
- clippy `-D warnings`（linux）干净；`rustfmt --check` 0 差异；
  `check_structure`（49 模块，`client.rs` 回到 900 行内，H3 端点方法移到
  `client/http3.rs`、PEM 解析移到 `client/pem.rs`）。
- 门禁全绿：`check_abi`（ABI 11 / 52）、`gen_signatures --check`、
  `render_api_reference`、`check_extensions`、`check_regression_baseline`、
  `check_escape_hatches`、`check_agent_entry`（30 文件镜像一致）、
  `sync_agent_mirror` 重新同步。

### 明确不改（仍是的边界）

- **0-RTT / QUIC 会话恢复**：`early_crypto`/`early_data_accepted` 恒 `None`，
  能力矩阵已明确标 ❌，不是这一轮的缺口。
- **HTTP/2 响应 trailer 的出口**：wreq 的 `Response` 没有 trailer 访问器，
  本轮只把 HTTP/3 的 trailer 接出来；HTTP/2 侧需要改 `vendor/wreq`，留作下一步。

## 2026-12-14（第十六轮）— QPACK 动态表解码兑现通告的容量

继续「承诺了但没做到」的核查。上一轮把 HTTP/3 的句柄/逐请求选项接上了，这一轮
处理审计 #3：**客户端在 SETTINGS 里通告了 `SETTINGS_QPACK_MAX_TABLE_CAPACITY`（id 1，
Chrome 预设 65536），却只会解静态表**——服务端一旦用动态表压缩响应头（这在真实
HTTP/3 服务端上是常态），`decode_stateless` 就 `MissingRefs` 失败。通告一个自己
不能兑现的能力，是「说到了没做到」。

### 实现（vendor qpack + 每连接解码器）

- **vendor `vendor/qpack`（0.1.0）**，只改导出面：`pub use` 出 `decoder::Decoder`、
  `dynamic::DynamicTable`、`encoder::Encoder`、`ack_header`、`stream_canceled`，
  并把 `mod decoder`/`mod dynamic`/`mod encoder` 改为 `pub mod`（私有模块里的
  trait impl 下游看不到，`Decoder: From<DynamicTable>` 一度因此不可用）。另：
  那个 `impl From<DynamicTable> for Decoder` 原本被 `#[cfg(test)]` 包着，只在
  qpack 自己的测试里存在，移出；`Encoder` 加 `with_capacity(capacity)`
  （`DynamicTable::new()` 默认 `blocked_max=0`，不 `set_max_blocked` 就永不插入，
  这是动态编码能否工作的前提）。上游源码其余不动，`crate::qpack` path 依赖。
- **`h3.rs` 新增 `QpackState`**：每连接一个 `Mutex<Decoder>`，`new(capacity)` 建
  可增长到通告容量的动态表；`on_encoder_bytes` 喂服务端的 encoder 流 INSERT；
  `decode` 用动态解码器解 HEADERS；`advertised_capacity(settings)` 读 `1:` 设置。
- **`endpoint.rs` 的读循环重构**：`drain_incoming`/`drain_rest` 改为
  `drain_streams`/`route_stream`/`drain_remaining`，按首字节分流——control(0x00)
  标记连接就绪、QPACK encoder(0x02) 喂 `QpackState`、其余只 drain。encoder 流的
  「首读 64 字节」残留尾与后续读**累积成同一缓冲**再解析，避免一个 INSERT 被
  `on_encoder_recv` 的逐读边界切碎（这是首版实现里 7 字段 INSERT 仍 `missing 7
  refs` 的根因）。
- **`decode_block`**：有 `QpackState` 时走动态解码，遇 `MissingRefs`
  （INSERT 还没在后台流到达）有界重试（20×5ms）；无表时仍走 `decode_stateless`。
  错误文案是小写 "missing {n} refs"，重试条件据实际 Display 文本匹配。

### 测试（正负都盖）

- `h3::qpack_dynamic_tests`：单元级，`Encoder` 造动态引用块，投喂 encoder 流后
  `QpackState` 解出；不投喂则解不出（负向）。
- `endpoint::decode_block_tests`：`None` 表的静态块可解、未解析的动态块重试耗尽
  报错、畸形块立即报错。
- `endpoint::dynamic_qpack_tests`（端到端）：`serve_dynamic_qpack` 服务端用
  `Encoder::with_capacity` 把 7 个字段插进动态表并在 encoder uni 流（类型 2）
  发 INSERT、用原始 QPACK block 回 HEADERS；真实握手后客户端必须解出
  `x-dyn: from-table`。负向：把 `QpackState` 关掉，测试立即 `missing refs` 失败。
- 顺带修一个 DNS 测试缺口：`tcp_exchange` 的**第一个** `read_exact`（读长度前缀）
  错误臂此前没测，补 `a_tcp_peer_that_closes_before_the_length_prefix_reads_is_an_error`。

### 边界（仍未做，写明）

- 0-RTT / QUIC 会话恢复：`early_crypto` 仍恒 `None`，能力矩阵明确 ❌。
- 重试不读 `Retry-After`：`ReqRep` 只暴露 status/error，拿不到响应头；需改
  `vendor/wreq` 的 retry layer 才能把 `Retry-After` 作为等待下界。留作下一步。
- 跨平台 check 扩到 musl/aarch64：BoringSSL 的 build.rs 要目标平台 C 工具链，
  `cargo check` 也触发（本机无 `aarch64-linux-musl-gcc` 即失败）；简单加 target
  做不成，需 Zig（release workflow 已用）。审计的「交叉 std 即可」对 BoringSSL
  不成立。

### 验证

- `cargo test --workspace --release`：506+ 全绿（新增 7 个测试）。
- `bash scripts/coverage.sh`：`OK: every reachable line is covered`。
- clippy `-D warnings`（linux + windows-gnu 目标）、`rustfmt --check`、
  结构/ABI/扩展/基线/agent 门禁全绿。

### 最低 Rust 版本承诺不实（真缺陷，已改）

`Cargo.toml` 写 `rust-version = "1.85"`，但从未在 1.85 上编译过，CI 也没有对应
作业。实测在 1.85 工具链上 `cargo check` 直接失败：传递依赖 `time 0.3.55`、
`time-core 0.1.9`、`icu_normalizer/properties/provider 2.4`、
`idna_adapter 1.2.2` 都要求 1.88+。这是「说支持 1.85、其实不行」——一个在 1.85
上的消费者会构建失败。改为 `rust-version = "1.88"`，本地在 1.88 工具链上
`cargo check --workspace --all-targets` 通过，并在 CI 加 `msrv` 作业（`dtolnay/
rust-toolchain@1.88.0` + `cargo check --workspace --all-targets`），让这条声明
此后每次提交都真的被验证。

### 仍未做（明确边界）

- **重试不读 `Retry-After`**：`vendor/wreq` 的 retry 层 `ReqRep` 只暴露
  status/error，拿不到响应头；要把 `Retry-After` 作为等待下界得改那个 vendor
  层，改动面跨层，留作下一步。
- **跨平台 check 扩到 musl/aarch64**：BoringSSL 的 build.rs 要目标平台 C 工具
  链且 `cargo check` 也触发，本机无 `aarch64-linux-musl-gcc` 即失败；简单加
  rustup target 做不成，需 Zig（release workflow 已有）。Windows 目标已由
  `windows` 作业覆盖。

## 2026-12-24（第十七轮）— `interface` 的平台限制写进公开文档；修一处测试临时路径竞态

这一轮的「承诺没做到」不在实现，而在**描述**：`bindings/ffi/rci.h` 的 `interface`
选项注释和它渲染出的 `docs/native-api.md` 只说「绑定出站 socket 到该网卡（含 HTTP/3
的 UDP socket）」，读起来像全平台可用。实际 `rci.h` 背后 `build.rs` 的
`set_interface!` 宏只在 `SO_BINDTODEVICE`/`IP_BOUND_IF` 存在的平台（Linux、Android、
*BSD/Solaris、macOS/iOS/watchOS/tvOS/visionOS、Fuchsia）编译进 `builder.interface`，
在 Windows 等平台直接返回显式错误。承诺「绑网卡」而 Windows 用户只会收到报错，
必须在头文件里先讲清楚。

### 改动

- `bindings/ffi/rci.h`：`interface` 选项补一句平台白名单——"Only platforms with
  SO_BINDTODEVICE/IP_BOUND_IF ... honour it; elsewhere the option is an explicit
  error, never a silent no-op."
- 用 `tools/render_api_reference.py --render` 重新生成 `docs/native-api.md` 与
  `website/public/docs/native-api.md`；`sync_agent_mirror.py` 同步 `website/public/rci.h`。

### 顺带修复：C ABI 测试的临时路径竞态（真缺陷）

`bindings/ffi/src/lib.rs` 里六个测试用 `$TMPDIR/rci-<tag>-<pid>-<秒>` 当临时目录，
其中 `a_cached_response_is_marked_and_a_temporary_failure_is_ignored` 会先在该路径
**写一个普通文件**（用它冒充「路径被普通文件占用」的故障场景），最后只删文件。
同一进程在同一秒内跑第二轮时路径复用：`std::fs::write` 撞上上一次残留（这一轮
`cargo test --workspace --all-targets` 就真撞上了 `Os { code: 21, IsADirectory }`）。
改为统一走新加的 `test_support::temp_path`（`pid + 纳秒`），并保证六个测试都各自
清理；`temp_path` 放在文件末尾的 `#[cfg(test)]` 模块里，避免被覆盖率脚本的「首个
`#[cfg(test)]` 即产品代码终点」规则截断。

### 验证

- `cargo test --workspace --all-targets`：全绿（此前那次 `IsADirectory` 失败已复现并修掉）。
- `cargo clippy --workspace --all-targets -- -D warnings`：通过。
- `bash scripts/coverage.sh`：`lines covered: 138/138`、`OK: every reachable line is covered`（无新增豁免）。
- 门禁：`check_structure.py`、`check_abi.py`、`render_api_reference.py`（无 `--render` 时校验为最新）、
  `check_extensions.py`、`check_regression_baseline.py`、`check_escape_hatches.py`、`check_agent_entry.py` 全 OK。

### 仍未做（沿用上一轮的边界）

- 0-RTT / QUIC 会话恢复（能力矩阵已标 ❌）。
- 重试不读 `Retry-After`（要改 `vendor/wreq` 的 retry 层）。
- 跨平台 check 扩到 musl/aarch64（需 Zig，release workflow 已有）。

## 2026-12-24（第十八轮）— HTTP/3 上的真实 ECH：从「文档承诺」到「握手真的发了」

### 缺陷：承诺了、但 QUIC 路径根本没装 ECH 配置

`rci.h`、`docs/native-api.md`、`docs/reference-coverage.md` 与两份 README 都写着
「句柄的 `ech_config` 生效；HTTP/3 请求上传逐请求 `ech_config` 会明确报错，请把
ECH 设在句柄上」。实际上句柄的 `ech_config` 只落到 wreq 的 `TlsOptions`
（TCP 路径）：`QuicTls` 没有 ECH 字段，`apply_quic_tls` 不读 `overrides.ech_config`，
`apply_connection_settings` 只开 grease。于是「在句柄上设 ECH、用 `http3` 发请求」
既不生效也不报错——被静默丢掉，这正是文档明令禁止的 no-op。

### 修复

- `src/quic/spec.rs`：`QuicTls` 新增 `ech_config_list: Option<Vec<u8>>`（预设为 `None`）。
- `src/prepare/quic_tls.rs`：`apply_quic_tls` 把 `Overrides.ech_config`（`apply_tls`
  已解码校验的同一份字节）写进 QUIC 的 TLS 输入。
- `src/quic/crypto.rs`：`apply_connection_settings` 用 `SSL_set1_ech_config_list` 装
  ECH（错误映射成 `ech config: ...`）；并在 `BoringClientConfig::with_options`
  **绑定端点时**用临时 `SSL` 预先校验列表——否则坏列表会在连接时才失败，被 quinn
  压成 `invalid server name: <host>` 这种误导性报错。
- `bindings/ffi/src/lib.rs`：删掉 HTTP/3 路径对逐请求 `ech_config` 的拒绝；HTTP/3
  没有逐请求的 emulation，所以 `derived_client` 在 `http3` + `ech_config` 时派生一个
  带该配置的客户端（`base.ech_config`），与 `perk` 的处理方式一致。
- 文档：`rci.h`、两份 README、`docs/reference-coverage.md` 里「QUIC 不应用 ECH 配置 /
  `http3` 传 `ech_config` 报错」的句子改为如实描述（HTTP/3 也发真实 ECH，坏列表在
  绑定端点时报错）；`tools/render_api_reference.py --render` 重新生成两份
  `native-api.md`，`sync_agent_mirror.py` 同步站点镜像。

### 验证（含反向对照）

- 新单测 `quic::crypto::...::an_ech_config_list_reaches_the_quic_ssl_object`：真实
  `ECHConfigList` 装得上，`[0xff; 8]` 被 BoringSSL 拒绝。
- 新端到端 `quic::endpoint::ech_live_tests::an_ech_config_exchange_completes_over_quic`：
  服务端装了 BoringSSL 的 `echkey`，客户端 `.ech_config(echconfiglist)` 走完真实
  HTTP/3 交换，服务端 `ech_accepted()` 回 `true`。**反向对照**：临时把
  `set_ech_config_list` 那行去掉，同一测试立刻失败（`Some(false)`），证明它测的是
  握手而不是字段搬运。
- FFI：`an_http3_request_carries_its_own_ech_config`（坏列表在绑定时报 `ech config`，
  不再是过去那句「set it on the handle」）；新增单测证明逐请求列表确实进了派生客户端的
  `QuicTls`，而不带 `http3` 时不派生。
- `cargo test --workspace --all-targets` 全绿；`cargo clippy --workspace --all-targets -- -D warnings`
  通过；CI 同款 `rustfmt --check` 无 diff；`bash scripts/coverage.sh` 仍为
  `lines covered: 138/138`；`check_structure/check_abi/check_extensions/gen_signatures/
  check_regression_baseline/check_escape_hatches/render_api_reference/check_agent_entry`
  全 OK，站点镜像 30 个文件一致。

### 补：HTTP/3 路径上「接受但丢掉」的一整批请求级选项

修 ECH 时发现同一个根因还有别的受害者：HTTP/3 请求走的是客户端自己的
`QuicTls`，没有逐请求 emulation，所以凡是没有写进派生客户端的请求级开关都会被
**接受、然后静默丢弃**——正是 `rci.h` 说「Unsupported codes are an error, never a
silent no-op」禁止的行为。

- `bindings/ffi/src/lib.rs` 的 `derived_client`：`http3` 请求只要带了任何 TLS/QUIC
  开关（`ciphers`/`curves`/`sigalgs`/`extension_order`/`grease`/`permute_extensions`/
  `alps`/`new_alps_codepoint`/`cert_compression`/`session_ticket`/`pre_shared_key`/
  `trust_anchors`/`delegated_credentials`/`key_shares_limit`/`signed_cert_timestamps`/
  `status_request`/`record_size_limit`/`tls_min_version`/`http3_curves`/`http3_sigalgs`/
  `http3_extension_order`/`quic_cid`/`initial_packet_number`/
  `quic_transport_parameters`/`ja3`/`ech_config`），就派生一个携带这些值的客户端。
- `src/prepare/quic_tls.rs`：`ciphers`/`curves` 也像 `sigalgs` 一样落到 `QuicTls`
  （此前只有 `http3_curves` 生效，Rust 侧 `.cipher_list()`/`.curves()` 同样被静默忽略）。
- `max_recv_speed`：HTTP/3 缓冲路径按与 HTTP/1.1-or-2 相同的「平均速率」语义补上；
  `rci.h` 的说明一并写上。
- `default_encoding`：HTTP/3 响应此前把 `decode_body_text` 的默认编码写死成 `None`，
  请求给的 `default_encoding` 不生效。

**验证**：`an_http3_request_routes_its_other_tls_knobs_to_the_derived_client`、
`prepare::tests::the_tcp_tls_lists_also_land_on_the_quic_tls`、
`an_http3_response_honours_the_request_max_recv_speed`、
`an_http3_response_decodes_with_the_request_default_encoding`。后两者各做过一次反向
对照（把补上的那几行删掉后测试立刻失败），确认测的是行为而不是字段。
全量：`cargo test --workspace --all-targets` 全绿、clippy `-D warnings` 通过、
`rustfmt --check` 无 diff、覆盖率 `lines covered: 139/139`（新增一行产品代码、无豁免）、
所有门禁与站点镜像一致。

## ABI 12 之外的三个新键：`read_timeout_ms`、`local_address`、`local_addresses`

`rci.h` 里 curl_cffi 的 `timeout=(connect, read)` 只兑现了 connect 一半，`proxy=`
之后 v4/v6 双栈源地址也没有任何入口。这一轮把两边补齐，全部是 append-only 新键：

- handle `options_json` 与请求 `options_json` 都认 `read_timeout_ms`（毫秒，"读响应体
  每次读的间隔上限"），handle 0 = 无界，请求级 0 是错误（没有 handle 值可回落）。
- `local_address`（单地址）与 `local_addresses`（`[v4, v6]`，可 null）两级可设，
  非 IP 字符串、族位放错、第三项都直接报错。HTTP/3 的 UDP socket 也绑这个地址，
  不再只吃 `H3_BIND` 环境变量。
- `curl_options` 补 `159`（read timeout）与 `10065`（local address），handle 与请求
  两级都认；`timeout=[connect, read]` 的 read 半段落进 `read_timeout_ms`。
- 请求级两键走派生客户端（transport 是 client-wide），因此只影响该请求；`local_address`
  在请求级是替换 handle 的绑定而不是合并（文档里已写明）。
- HTTP/3 没有 wreq 那层 read 超时，`H3Endpoint` 上存 `read_timeout`，两个读循环各包
  一层 `tokio::time::timeout`，超时文本带 `read_timeout` 关键词以便归为 `kind=timeout`。

**验证**：`read_timeout_and_source_address_are_recorded_and_validated`、
`a_request_read_timeout_trips_on_a_stalled_body`（`slow_body_server` 发头后停顿，
300 ms 内判 timeout）、`a_handle_local_address_binds_the_tcp_socket`（detail 里
`local_ip=127.0.0.2`）、`a_request_local_address_binds_only_that_request`（同一回环
服务上 127.0.0.3，随后不带绑定的请求不再是它）、
`http3_binds_the_udp_socket_to_the_handle_local_address`（QUIC 对端看到 127.0.0.4）、
`http3_honours_local_address_and_read_timeout`（stalled QUIC 体在 2500 ms 停顿下
300 ms 判 timeout）。`option_keys_*` 断言三个键同时在 handle 与 request 键集里。
全量 `cargo test --workspace --all-targets` 515+128+315 全绿、clippy `-D warnings` 通过、
`rustfmt --check` 无 diff、`scripts/check_structure.py` 仍 50 模块 <900 产品行。

## 逐头覆盖入口：`ws_header` 与 `http3_header`（ABI 12）

Rust 层 `ClientBuilder::ws_header`/`http3_header` 与 `Overrides::websocket_headers`/
`http3_headers` 一直存在，但 FFI 从未填充，任何绑定都无法只改一个握手/HTTP/3 字段。
这一轮把两级入口补全，并把语义统一成「合并」而不是「整表替换」：

- handle `options_json` 新增 `ws_header` 与 `http3_header`，接受 `[["Name","v"]]`、
  JSON 对象或 `"Name: v"` 行列表，落到 `ClientBuilder` 对应 setter；非法名/值、
  行缺冒号都是建 handle 的 error（`validate_header_pairs`）。
- 请求级 `RequestOptions.http3_header` 进入 `http3_headers()` 的 `extra`（排在
  请求自己的 `headers` 之前，后者仍可覆盖），并烘进 `derived_client` 的
  `base.http3_header`；`derived_client` 的提前返回条件加 `h3_fields`，`http3`
  请求不再把该键静默丢掉。
- 请求级 WebSocket 头走连接级入口：`rci_websocket_open_with_options` 的
  `WebSocketOptions.headers`（+`header_order`），与 `headers_json` 合成一份后交给
  `Client::websocket_with_headers`，后者对不在合并列表里的预设头调
  `remove_header`（`vendor/wreq` 新增 `WebSocketRequestBuilder::remove_header`），
  再逐条 `header()`，避免 wreq 客户端默认头把同名值再加一遍。
- `Prepared::http3_fields`/`websocket_header_list(_over)` 与端点 `request_headers`
  统一走 `policy::merge_headers`/`order_headers`；`json_pairs`/`json_pairs_optional`
  的行形式缺冒号改为报错（与 CURLOPT 10023 一致），新增 `deserialize_pair_vec`
  给默认空列表的连接级 `headers`。
- `src/lib.rs` 导出 `merge_headers`/`order_headers`，派生客户端用它合并请求级
  `http3_header` 与 handle 的列表（此前 `or` 在请求只写一对时把 handle 的列表整个丢掉）。
- 自审时发现 `open_websocket` 在 `websocket_with_headers` 之后仍按
  `options.headers.iter().chain(headers.iter())` 再 append 一遍：同名列会线上出现两次
  （wreq 的 `header()` 是 append）。删掉该循环并加反向对照测试
  `a_name_named_by_both_ws_header_spellings_is_sent_once`。

**验证**：`a_handle_ws_header_reaches_the_handshake_and_keeps_the_preset_headers`、
`a_connections_own_ws_header_lays_over_the_handles_set`、
`an_illegal_handle_ws_header_fails_the_build`、
`http3_header_overrides_reach_the_quic_field_set`（QUIC 录制服务看到 `x-handle: one`、
`x-request: two`、`accept-language` 被删、`user-agent` 仍在）、
`a_request_level_http3_header_is_a_request_error_when_it_is_not_a_header`、
`a_name_named_by_both_ws_header_spellings_is_sent_once`；
Rust 侧 `a_websocket_header_override_merges_over_the_preset_list` 等。全量
`cargo test -p rust-curl-impersonate --lib` 516、`-p rust-curl-impersonate-ffi --lib` 128、
`--test abi` 320 全绿；`render_api_reference.py --check` 与 `check_abi.py` 均通过。

## 文档与绑定同步：键表可机器核对，Python 路由改读 ABI 反射

三处「文档/绑定悄悄落后于 ABI」一起收掉，并把它们变成会失败的门禁：

- `bindings/ffi/rci.h` 的 handle 与请求键表各补 `max_filesize`（ABI 10 起就在
  ABI 里，头注释一直没写），说明超限是 `{"error":...,"kind":"incomplete_read"}`、
  `"0"` 为不限。
- `tools/render_api_reference.py` 的 `OPTIONS` 补上缺失的 8 个键
  （`timeout`、`verify`、`cert`、`extra_fp`、`follow`、`trust_env`、
  `allow_redirects`、`key_usage_no_check`，并删掉并不存在的 `curl_options`
  条目），新增 `REQUEST_ONLY_OPTIONS`（12 个只在请求里认的键）与
  `check_options_tables()`：从 `bindings/ffi/src/lib.rs` 的 `struct Options`/
  `struct RequestOptions` 字段加 `HANDLE_ALIAS_KEYS`/`REQUEST_ALIAS_KEYS` 反射出
  真实键集，与两张表双向比对（缺行、多行、重复、四列有空都 FAIL），接进
  `main()` 的退出码与 CI 的 `--check`。现在 `--check` 输出
  `OK: ... 101 handle and 96 request option keys`。
- 反射本身有个真 bug：`struct_field_names` 按 `` ` `` 切尾，而 serde_json 在
  错误消息末尾追加 ` at line 1 column 16`，于是 serde 列在最后的字段被吞 ——
  handle 少 `curl_options`（100 而非 101）、request 少 `pkcs12_password`（95
  而非 96）。`rci_option_keys()` 因此一直是错的，Python 绑定按它路由就会把
  `curl_options` 送到请求层。改用 `rsplit_once(" at line ")` 先剥位置串，回归测试
  `the_field_probe_keeps_the_last_field_serde_names` 正反两次验证（去掉剥离后
  立刻 FAILED）。
- `bindings/ffi/python/rci_bindings.py` 删掉手抄的 100 项
  `_HANDLE_OPTION_KEYS`，改为每库一次 `library.option_keys()["handle"]` 并用
  `weakref.WeakKeyDictionary` 缓存（ABI 11 之前的旧库回退到静态兜底集）；
  模块级 `request()` 一次算好两个桶再分发。新增
  `test_handle_option_routing_covers_the_abi_key_set`（断言绑定处理的键集
  `==library.option_keys()["handle"]`）与
  `test_module_level_request_sends_every_key_to_the_right_layer`。
- `bindings/ffi/README.md` 与两份 README 的 ABI 版本同步到 11/52 函数；技能源仓库
  的 `assets/`（Python 绑定、其测试、`RciLibrary.java`、`references/api.md`、
  `verify_abi.py`、`SKILL.md`）按 `scripts/sync.py` 对齐，站点镜像与 zip 由
  `sync_agent_mirror.py` 重建。

- 自审时跑了 CI 的另外两道门禁，发现 `main` 在 `f01b6a0`（ws_header/http3_header）
  之后就已经是红的：`src/client.rs` 932、`src/prepare.rs` 927 产品行，双双越过
  `check_structure.py` 的 900 行预算；`tests/api.rs` 的
  `impersonate_register_and_websocket_overrides` 与
  `headers_cookies_boundaries_and_http3_selection` 还在断言「整表替换」的旧语义
  （`assert_eq!(names, ["x-ws"])`），实测在 HEAD 上同样 FAILED。这一轮一并收掉：
  `src/client/websocket.rs` 收 WebSocket 四个入口、`src/prepare/websocket.rs` 收
  `ws_header` 的合并/校验与 `websocket_emulation`、`src/prepare/overrides.rs` 收
  `Overrides`（`prepare` 仍 `pub use` 出去，公开 API 不变）、`src/prepare/headers.rs`
  收 `HeaderMap` ↔ 键值对互转；两个 `tests/api.rs` 用例改成断言「合并 + 调用方顺序
  在前 + 预设头仍在」。现在 54 个模块、全部文件在预算内。

**验证**：`python3 -I tools/check_abi.py` 与
`python3 -I tools/render_api_reference.py --check` 均 OK；`cargo test -p
rust-curl-impersonate-ffi` 132+325+2+15 全绿；`pytest bindings/ffi/python/tests`
54 passed, 2 skipped；`cargo test --workspace --all-targets` 全绿、
`cargo clippy --workspace --all-targets -- -D warnings` 通过、`rustfmt --check`
无 diff、`scripts/check_structure.py` 报 `OK: 54 modules, no cycles, every file
under 900 product lines`；技能 `verify_abi.py --lib target/debug --echo
--echo-url http://127.0.0.1:8765/index.html` 20 项 `all checks passed`；
`sync.py --check` 报 `assets match upstream (6 paths)`、
`sync_agent_mirror.py --check` 报 `mirror matches 30 published files`。
