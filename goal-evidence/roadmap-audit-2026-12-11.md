# 底层核迭代路线：第十三轮审查（2026-12-11）

审查对象：`any-requests-rust-curl-impersonate` —— 全平台封装的最底层 Rust native 依赖，
一个 C ABI（版本 11、52 个函数）加 243 条抓包记录。

一句话结论：**指纹能力已经没有缺口，真正拖后腿的是「文档说在跑、实际从没跑」的门禁。**
本轮把三部门禁接进 CI，它们当场抓到 6 个问题（4 个是 `main` 上就存在的），全部修掉并复测。

---

## 一、现状（全部本机实跑）

| 维度 | 数值 | 说明 |
|---|---|---|
| 测试 | **1042 passed** | 487 lib · 298 abi · 125 ffi lib · 15 shapes · 其余整合与 doc |
| 覆盖率 | **135 / 135** 可达行 | `scripts/coverage.sh`，括号 artifact 与不可达防御单列 |
| clippy `-D warnings` | **2 个目标 0 error** | linux 与 `x86_64-pc-windows-gnu` |
| 文档断链 | **0**（曾 10） | `cargo doc -D warnings`，本轮新接进 CI |
| ABI | **11 / 52** | 签名锁、形状、时间线、Java 声明一致 |
| 结构 | 47 模块无环、全部 ≤ 900 行 | `check_structure.py` |
| 扩展位 | 243 条记录逐扩展复现 | `check_extensions.py` + `tests/extensions.rs` |
| 回归基线 | 312 行 0 漂移 | `check_regression_baseline.py` |
| 九套绑定 | 8 实跑 · Dart 静态核对 | Python 75 · Node 25 · Ruby 54 · PHP 44 · C# 52 · C++ 47 · Go · Java 23 |

---

## 二、本轮修掉的问题

共性：三条「门禁」写在 `docs/architecture.md` 里却不在 CI 中 —— 门禁不运行等于没有。

### 1. 文档门禁从未运行，`main` 一直是红的（门禁）

根因值得记住：`src/lib.rs` 在 `pub mod ftp / protocol / raw_tls` 三行各写了一条 `///`
**外层**注释。rustdoc 据此把模块自己的 `//!` 文档挂到 crate 根作用域，模块内所有
**相对链接**（`smtp`、`mail`、`ldap`、`mqtt`、`rtsp`、`LineChannel`、`Stream`、
`TlsProfile::connect`）一起失效。删掉三条外层注释（模块 `//!` 本就完整），8 条断链一次消失；
另两处改为 `[Self::request_with]` 与去掉冗余显式目标（`src/ftp.rs:8`）。

CI `test` job 新增 `Doc comments resolve`（`--workspace`，含 FFI）。

### 2. Windows 从没进过 CI，`v0.5.0` 三个 Windows 作业全挂（门禁）

上一个修复（`9816f46`）只把 `interface` 调用包进 `cfg`，没留下会失败的检查。新增
`windows` job：`cargo check --workspace --all-targets --target x86_64-pc-windows-gnu`
加同目标 `clippy -D warnings`。本地一跑当场 6 处只在 Windows 才出现的告警：

- 5 处 `unreachable expression`：`set_interface!` 的非 Unix 分支以 `return` 结尾（类型 `!`），
  而调用点写成 `builder = set_interface!(...)`，赋值被判为不可达。改为在宏体内赋值。
- 1 处 `unused_mut`：`a_cache_put_that_cannot_rename_leaves_no_temporary_file` 靠
  `PermissionsExt::set_mode`（Unix 专属）构造只读目录，Windows 上前提不成立，加 `#[cfg(unix)]`。

### 3. rustfmt 1.9 抬高默认值，格式门禁在 HEAD 就失败（门禁）

`single_line_let_else_max_width` 默认 80，把本仓库按 140 宽写的 `let … else { … };` 全部拆行。
根因与已有的 `max_width` / `chain_width` 完全同类：拆行让错误臂独占一行，llvm-cov 记成「只在
错误路径覆盖」。在 `rustfmt.toml` 同样钉到 140，重格式化 3 个文件后 0 差异。

### 4. ABI 11 只落了 C 层，绑定与文档没跟上（收尾）

`rci_option_keys` 已导出，但：签名门禁报 Java 缺声明；Java/Node/Ruby/PHP/C#/Dart 的 ABI 常量
仍是 10；六套绑定函数表各缺这一行；API 参考对 `handle`/`request` 两个新响应键报「无含义」；
两份 README 与 `embedding.md` 还写「51 个函数 / ABI 10」。全部补齐到 52 / 11，站点镜像重新同步。

### 5. README 的引入示例照着抄编译不过（文档）

五处文档写 `any-requests-rust-curl-impersonate = { git = … }`，但依赖名由 `[package] name` 决定，
是 `rust-curl-impersonate`。用真实消费者 crate 实测 `no matching package named …`；改名后构建通过。

### 6. HTTP/3 流式路径丢掉了会话 cookie（真缺陷）

`rci_http3_stream` 完成时只回裸尺寸对象：不回写 jar、不返回 `cookies`；同一条 H3 的非流式入口和
逐请求 `http3` 两件事都做。`stream=True` 走 QUIC 的调用方因此拿不到会话。改为复用同一段逻辑，
补齐 `decoded_text` / `body_base64`，并给这个函数补上从未有过的形状冻结；新增进程内 QUIC 端到端
测试坐实（回 `Set-Cookie`，断言响应与 jar 都有它）。

---

## 三、下一步迭代（按收益排序，全部核实过代码位置）

指纹能力本身没有缺口；下面全在传输层与运行时。

| # | 优先级 | 项 | 收益 | 做法 / 验收 |
|---|---|---|---|---|
| 1 | P0 | **HTTP/3 每请求新建 socket + 完整握手** | 吞吐/延迟（数量级） | `Client::http3_endpoint()` 每次 `H3Endpoint::bind_with` 内 `UdpSocket::bind`；`open()` 再跑完整 QUIC 握手。像 HTTP/2 一样按 (profile, 目标) 缓存 Endpoint/Connection，惰性绑定、空闲淘汰。验收：连续 N 次请求握手计数为 1（`testserver` 可计数）。 |
| 2 | P0 | **HTTP/3 没有任何超时** | 可用性（挂死） | 整条 H3 只有 `open()` 里等服务端 SETTINGS 的 2 s；握手 `.await` 与 `recv.read` 循环无界，HTTP/1.1/2 路径有 `timeout(bound, …)`。把句柄/逐请求 `timeout_ms` 同样套在 H3 的 connect 与 stream 上。验收：接受 UDP 但不回应握手的 `testserver`，限定时间内返回 `kind=timeout`。 |
| 3 | P0 | **QPACK 动态表：解不了也编不了** | 互操作 | `decode_headers` 用 `decode_stateless`，任何动态引用 → `MissingRefs`；`qpack 0.1.0` 的动态解码器是私有模块、未重导出；所有预设 SETTINGS 也没通告 QPACK 容量。解码侧打通 `Decoder`（vendor 或升级），或只通告 `Max Table Capacity = 0` 并在文档写明。验收：`testserver` 用动态引用回一次，客户端能解出。 |
| 4 | P0 | **句柄的 dns / doh_url / interface 对 H3 不生效** | 语义一致 | H3 的 `resolve_addr` 直接 `tokio::net::lookup_host`，绕过句柄解析器；QUIC 的 UDP socket 只认环境变量 `H3_BIND`。改为走同源解析器；支持的平台用 `SO_BINDTODEVICE` 绑 UDP。验收：指向自定义 DNS 的 H3 请求里 `direct_queries` 出现该名字。 |
| 5 | P1 | **QUIC 无 0-RTT / 会话复用** | 延迟 | `BoringSession::early_crypto` / `early_data_accepted` 恒 `None`；TCP 侧已有 `tls_session_cache`。接 BoringSSL 的 QUIC 早期密钥与 ticket 缓存，兑现 `session_ticket` 预设。验收：第二次连接携带 `pre_shared_key`，ClientHello 与抓包一致。 |
| 6 | P1 | **响应 trailer 没有出口** | 能力 | 底层 `http2::Share::trailers` 存在，`Response` 与 C ABI 都不暴露；`TE: trailers` 已在若干预设默认头里发出。响应 JSON append-only 加 `trailers` 键，流式路径 END 段后回调。验收：本地服务端发 trailer 的用例断言到达。 |
| 7 | P1 | **重试策略不读 Retry-After** | 反爬友好度 | 429/503 的 `Retry-After`（秒数与 HTTP-date）被忽略。解析后作为该次重试等待下界，可开关。验收：回 429 + `Retry-After: 1`，断言等待 ≥ 1 s。 |
| 8 | P2 | **跨平台编译只覆盖 windows-gnu** | 发布稳定性 | release 矩阵 18 平台，PR 阶段只查宿主机；v0.5.0 就是这么坏的。把 `cargo check --target` 扩到 musl 与 aarch64（交叉 std 即可）。 |
| 9 | P2 | **供应链与 MSRV 没有门禁** | 维护 | `rust-version = "1.85"` 从不真的在 1.85 上编译；vendor 了 BoringSSL/quinn-proto 却无 `cargo-deny`/`cargo-audit`。加 1.85 `cargo check` 作业与 advisory 扫描（允许 vendor 例外清单）。 |

---

## 四、明确不做（有意边界，不是缺口）

- **低层 libcurl 面**（`Curl`/`CurlM`/`CurlMime`、全量 `CurlOpt`）：不链接 libcurl，只接受
  文档化的数字码子集，不认识的码直接报错。
- **命令行 curl 替身**：交付形态是库 + C ABI，不复制 `curl` CLI。
- **为凑语言层糖而改引擎**：`params` 值 JSON 化、`response_class`、`content_callback` 是
  curl_cffi 的 Python 契约，留绑定层。
- **cookie 头排序下沉**：libcurl 顺序绑定其内部链表行为，近似规则会与真实宿主产生线上字节差异，
  语言层那份垫片保留（第十一轮已判定）。

---

## 五、验证证据（本机实跑）

| 检查 | 结果 |
|---|---|
| `cargo test --workspace --release` | 1042 passed / 0 failed |
| `bash scripts/coverage.sh` | `lines covered: 135/135`，`OK: every reachable line is covered` |
| `cargo clippy -D warnings` | linux 与 windows-gnu 两个目标 0 error |
| `cargo doc -D warnings --workspace` | 0 error（曾 10 条断链） |
| `check_abi` / `gen_signatures --check` / `render_api_reference` | ABI 11、52 函数、Java 声明一致 |
| `check_structure` / `check_extensions` / `check_regression_baseline` / `check_escape_hatches` | 全 0 问题 |
| `check_agent_entry` / `sync_agent_mirror --check` | 镜像 30 文件一致 |
| `rustfmt --check` | 0 差异 |
| 九套绑定 | Python 75 / Node 25 / Ruby 54 / PHP 44 / C# 52 / C++ 47 / Go / Java 23；Dart 无工具链，仅静态核对 |
