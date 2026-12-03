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
- 可安装 skill 仓库（2026-11-27）：新建 `crawler-requests/rust-curl-impersonate-skills`（私有），做成 Claude Code 插件：`.claude-plugin/marketplace.json` + `skills/rust-curl-impersonate-native/`（plugin.json、SKILL.md、scripts、references、assets）。安装 `claude plugin marketplace add crawler-requests/rust-curl-impersonate-skills` → `claude plugin install rust-curl-impersonate-native@rust-curl-impersonate-skills`，本地路径与 GitHub 远程两条路径都实测成功；已安装后技能注册表要下一次会话才可见，README 里写明了。四个脚本：`fetch_library.py`（host 判定含 musl/glibc、18 目标、断点续传、SHA256SUMS 校验、解包）、`verify_abi.py`（15 项离线检查 + `--echo` 断言 JA4/Akamai h2；缺导出时快速失败；`--echo` 网络失败给出「这是网络不是库」提示）、`gen_declarations.py`（`--java/--go/--ctypes/--list`，`--header` 缺省读 `rci/include/rci.h`，`--go` 输出含 `stdlib.h` 且能被 `cc -Wextra -Werror` 编译）、`local_echo_server.py`（`/`、`/index.html`、`/echo`、`/redirect`、`/binary`、`/rci-smoke.bin`）。`assets/` 带 ctypes 与 JNA 两套封装的上游同源副本，`scripts/sync.py --check` 检查是否与上游分叉（CI 之外用于发版清单）。CI 两个 job：validate（manifest 一致、front matter ≤500 字符、脚本可编译、生成块编译、回显服务各路由、Java 干净构建）与 live（用 skill 自己的下载器取最新 Release、校验 SHA256、跑 `verify_abi.py` 与 `--echo`、用该 Release 跑自带 Python 封装 19 项），均绿。端到端验证：两个全新 agent 分别只用 skill 完成 Go 与 Java 集成，本地 200 且对 `tls.peet.ws` 取到与文档逐字符一致的 JA4 `t13d1516h2_8daaf6152771_d8a2da3f94cd` 与 Akamai h2 `1:65536;2:0;4:6291456;6:262144|15597570|0|m,s,a,p`；两轮共暴露 8 处真实缺陷（Go 生成块缺 `stdlib.h`、端口 8765/8766 不一致、`--lib` 帮助歧义、`--echo` 网络失败误导、缺 `RCI_BASE`、`--header` 必填与示例矛盾、assets 缺 `testserver.py`、测试计数表述），全部已修并复验。
- 导航栏 GitHub 徽标改为显示 star 数（2026-11-27）：原先只显示仓库名，现在徽标右侧读 GitHub API 的 `stargazers_count`。缓存从 localStorage 改为 IndexedDB（`website/src/data/starCache.ts`，库名 `rust-curl-impersonate`、store `github-stars`、键为仓库全名，记录 `{stars, at}`），TTL 仍是半小时：命中新鲜记录不发请求；过期记录先画出旧数字再后台刷新；从未有过记录才从空徽标开始。请求在模块级共享一个 in-flight promise，Strict Mode 双挂载不会打两次；请求失败（离线、403 限流、被墙）保留上一次数字，没有就只剩图标和仓库名。所有存储失败（隐私窗口抛异常、`indexedDB` 不存在、记录损坏）都退化为无缓存，页面不报错。Playwright 逐项验证 16/16 通过：冷访问 1 次请求并写库、半小时内 0 请求、过期 1 次请求且 2.5s 时从 7.8k 换成 4.3k、403 与断网保留旧值、无缓存失败时徽标仍在且 title 为「星标数未知」、`indexedDB` 抛异常或缺失时照常显示。

`cargo test` 通过（库测试 31、`tests/api.rs` 10、`tests/fingerprints.rs` 19、`tests/providers.rs` 15、`tests/wire.rs` 14、文档测试 2）。抓包测试解密真实 Initial：Chrome 150 的包号是 1，Firefox 147 的包号等于准备结果（1..=1024），包头 Source Connection ID 与传输参数 `0x0f` 相同；Firefox 147 / Safari 270 在 ClientHello 里通告的 `active_connection_id_limit` 分别是 8 / 64，chrome152 不发该参数。同一端点上的第二条连接会把自己的 Source Connection ID 写进 `0x0f`。`websocket_deflate_offers_permessage_deflate`、`preset_form_boundary_matches_webkit_or_firefox` 和 `chrome150_names_the_mldsa_deviation_and_drops_those_algorithms` 走公开客户端。示例 `echo`、`h3probe`、`h3decode`、`cloud_provider`、`custom_provider` 可以编译。

- 在 async 上下文里调用 C ABI 会 abort 的缺陷（2026-11-27）：FFI 的每个入口都在自己的 runtime 上 `block_on`，并在句柄释放时 drop runtime；这三步在已进入 tokio runtime 的线程上都非法，抛出的 panic 又穿不过 `extern "C"`，于是整个进程 abort。Rust 侧把本库包进 async 服务（封装最常见的形态）第一次请求就会撞上。修复：新增 `off_runtime`，检测到当前线程已在 runtime 内时把活放到 `std::thread::scope` 起的新线程执行；`rci_client_new`、`rci_client_new_with_options`、`rci_client_free`、`rci_request`/`rci_request_with` 的公共路径、`rci_http3_get` 全部经过它。同时把句柄的 runtime 从 `new_multi_thread` 改为 `new_current_thread`：原实现每个句柄会按核数起工作线程，10 个句柄实测 320 个线程；改后 20 个句柄仍是 1 个线程，8 线程共享一个句柄压测后也只多 1 个（争用时分摊线程，用完即退）。回归测试 `bindings/ffi/tests/abi.rs::calls_from_inside_a_runtime_do_not_abort`，把 `off_runtime` 去掉即复现 `Cannot drop a runtime in a context where blocking is not allowed` 并 abort。验证：`cargo test -p rust-curl-impersonate-ffi` 10/10、Python 封装 19 通过 1 跳过、Java 封装 16 通过 1 跳过，C/Node(koffi 同步与异步)/Go(cgo)/PHP(toolchain 各语言实测)/Rust(async 三种入口) 均复测通过；JA4 仍为 `t13d1516h2_8daaf6152771_d8a2da3f94cd`、Akamai h2 仍为 `1:65536;2:0;4:6291456;6:262144|15597570|0|m,s,a,p`。
- `http1_only` 选项实际不生效的缺陷（2026-11-27）：wreq 的每-profile ALPN 列表优先于连接器级的 HTTP 版本偏好，`ClientBuilder::http1_only` 只改了偏好，于是 `chrome150` 带 `http1_only: true` 仍协商到 h2（实测 `HTTP/2.0`）。修复在 `prepare.rs::apply_tls`：`http1_only` 为真时把 profile 的 ALPN 列表收敛到 `http/1.1`（非空列表才动，抓包本来没有 ALPN 的保持为空）。回归测试 `tests/api.rs::http1_only_override_narrows_the_offered_alpn`，撤掉修复即失败（`left: [h2, http/1.1]`）。实测 `chrome150` + `http1_only` 现在返回 `HTTP/1.1`，记录本身是 h1 的 `node22_https` 保持不变；JA4 与 Akamai h2 指纹不受影响。
- 运行时注册指纹在注册时不校验 cipher/曲线/签名算法名的缺陷（2026-11-27）：`rci_load_fingerprints` 原先对未知的 `ciphers`/`curves`/`sigalgs` 返回 `{}`，记录进库，直到 `rci_client_new` 才报 `NO_CIPHER_MATCH`/`UNSUPPORTED_ELLIPTIC_CURVE`/`INVALID_SIGNATURE_ALGORITHM` —— 与「文档先整体校验再接纳，坏的一份整份拒绝」的承诺不符，封装者会看到「加载成功、首请求失败」。修复：`Fingerprint::wire_check()` 用记录建一次 wreq client，`register_provider` 与 `load_json` 都调用它，BoringSSL 不认的名单在注册时就整份回滚。回归测试 `tests/providers.rs::a_record_with_a_unknown_cipher_is_rejected_at_registration`。顺带发现 BoringSSL 的 cipher 列表至少要一条 TLS 1.2 套件，只写 `TLS_AES_*` 会被判 `NO_CIPHER_MATCH`，测试夹具与 `examples/custom_provider.rs` 已改成含 TLS 1.2 suite 的列表，README 写明这条。
- 封装者无法在不加 `wreq` 直依赖的情况下命名返回类型的缺陷（2026-11-27）：`Client::get` 返回 `wreq::RequestBuilder`、`send` 返回 `wreq::Response`、`multipart` 返回 `wreq::Form`，而这些类型不在本 crate 的导出面里 —— 写一个「存下响应」或「自己声明请求构造函数」的上层封装就必须额外加一条 `wreq` 依赖（git/path 指向本仓库的 vendor）。修复：`lib.rs` 新增 `pub use wreq::{Request, RequestBuilder, Response}` 与 `MultipartForm`/`MultipartPart`，独立消费者（只依赖本 crate、不含任何 `wreq` 依赖）实测可写 `fn build(&Client) -> RequestBuilder` 与 `let r: Response`。
- Agent 直接对接入口（2026-11-27）：README 只告诉 agent「去 git 仓库装 skill」，而 agent 需要一个能直接跟的 URL。现在站点（https://crawler-requests.github.io/rust-curl-impersonate/）发布 `agent.md`（入口：一条命令安装、契约与封装文件全表、5 条会咬封装的已知行为）与 `agent.openapi.yaml`（同一索引的机器可读版，19 条 path），并把 skill 镜像到 `/skills/rust-curl-impersonate-native/`（29 个文件：SKILL.md、references、4 个脚本、ctypes 与 JNA 两套封装）、插件市场 `/.claude-plugin/marketplace.json`、插件 archive `rust-curl-impersonate-native.zip`（30 个文件、55 KB）。仓库文档（README、rci.h、docs/embedding.md、docs/wrapper-guide.md、provider-protocol、bindings README）也镜像到站点，agent 全程只依赖一个域。安装：`claude plugin marketplace add https://crawler-requests.github.io/rust-curl-impersonate/.claude-plugin/marketplace.json` + `claude plugin install rust-curl-impersonate-native@rust-curl-impersonate`。实测踩到三条 marketplace 规则并据此改设计：① HTTP 拉取的 marketplace 是 catalog，无本地目录，`./skills/...` 相对条目在安装时被拒；改为 `archive` 源指向静态 zip。② 站点 marketplace 必须换名（`rust-curl-impersonate`），否则与 skills 仓库同名触发 extraKnownMarketplaces 冲突。③ archive URL 必须 https 且不能指向回环。本地以 `http.server` 服务同一份目录：`plugin validate` 通过、catalog 被接受、`plugin details` 报 1 个 skill（~127 always-on tokens）；另用 git-subdir catalog 亦实测安装成功。发布后在线上逐条 URL 复验（agent.md/agent.openapi.yaml/marketplace.json/zip/SKILL.md/api.md/9 个语言文件/4 个脚本全部 200）并跑 `check_agent_entry.py --live`。新增 `scripts/sync_agent_mirror.py`（镜像 + 确定性重建 zip，`--check` 对漂移返回 1）与 `scripts/check_agent_entry.py`（离线：文件存在、清单一致、zip 内容、文档副本；`--live`：逐个 URL 200），CI 的 test job 加了对应门禁。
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

`requests-python-5c` 会话（做 `~/github/crawler-requests/requests-python` 的 curl_cffi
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
