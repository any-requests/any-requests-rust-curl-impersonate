# 单元测试与覆盖率

这个 crate 是底层库：所有**测试能到达**的代码行都必须被执行。门禁脚本是
`scripts/coverage.sh`，CI 的 `coverage` job 会跑它。它用 nightly 编译器跑
`cargo llvm-cov`，据此启用 `cfg(coverage_nightly)`，让代码里标注的「不可达
分支」不进入分母。

## 运行

```bash
bash scripts/coverage.sh
```

需要 nightly 工具链（含 `llvm-tools-preview`）和 `cargo-llvm-cov`：

```bash
rustup toolchain install nightly --component llvm-tools-preview
cargo install cargo-llvm-cov --locked
```

输出示例：

```
lines covered: 24/24 (12 brace artifact(s), 12 unreachable guard line(s))
OK: every reachable line is covered
```

有任意一条「带行为」的行未覆盖，脚本以非零退出码失败。

## 格式与覆盖率的关系

格式配置（`rustfmt.toml`）里的 `max_width = 140` 和 `chain_width = 140` 不是
审美选择。llvm-cov 把 `.map_err(|_| ...)?` 的错误闭包和成功路径记在不同区域；
链式表达式一旦被折行，`?` 会单独占一行，那一行就只在错误臂执行时才被判为
覆盖。链保持一行，成功路径与错误路径才落在同一行上，门禁的数字才有意义。
改这两个值之前先跑一次 `bash scripts/coverage.sh`。

## 测试文件的位置

产品文件的测试体量超过产品代码时，测试放到同一目录的 `*_tests.rs`，用
`#[cfg(test)] #[path = "xxx_tests.rs"] mod xxx_tests;` 声明。这样做是为了让
产品文件保持可读，又不需要移动测试或改变测试名（测试名仍是
`module::case`）。`src/quic/crypto.rs` 与 `src/fingerprint/mod.rs` 是例子。

## 分母口径

- **只统计产品代码**：`src/` 与 `bindings/ffi/src/`，且只到每个文件第一个
  `#[cfg(test)]` 为止。测试自身的 `panic!`/`unreachable!` 分支不计入分母——
  否则「多加一个测试」反而会拉低覆盖率，那是错的激励。
- **排除测试脚手架**：`src/quic/testserver.rs` 是传输测试用的进程内 QUIC
  对端，属测试设施，不随库发布，因此不计入分母。用
  `--ignore-filename-regex` 排除。
- **`test-support` feature 共用脚手架**：同一个 `testserver.rs`（以及它的
  `serve_tls` / `serve_starttls` / `serve_once` / `serve_once_private` /
  `serve_with_trailers` / `serve_dynamic_qpack` / `serve_bad_encoder` /
  `serve_status_*` 等）在
  `test-support` 特性下编译，`bindings/ffi` 的集成测试通过它复用进程内 QUIC 与
  TLS 对端，驱动 ABI 的 HTTP/3 与协议路径。

## 两类「已承认但不算失败」的行

脚本把未覆盖行分成三类，只有第三类会让门禁失败。

### 1. 括号 artifact（`brace artifact`）

llvm-cov 会把一个**已执行**的 `if` / `for` / `while let` 块的收尾 `}` 记为
未覆盖，因为那个 `}` 同时也代表「没走另一分支」的出口区域。这类行没有行为，
也无法在不改写所有条件语句的前提下让它被覆盖。脚本按去掉首尾空白后的文本
识别它们（`}`、`});`、`};`、`return;`、`break;`、`continue;`、`else {` 等），
单独计数。

### 2. 不可达防御（`unreachable guard`）

正常配置永远走不到的分支体，例如：

- BoringSSL 拒绝一段固定的 TLS 1.3 输入（`SSL_CTX_set_quic_method`、
  `SSL_set_ex_data`、`SSL_CTX_set1_requested_trust_anchors` 等对合法值恒成功）；
- 操作系统随机数失败（`getrandom::fill` 返回错误）；
- 分配失败。

这些代码仍然编译、仍然运行，只是在测试里要伪造 BoringSSL 的私有状态才能触发。
清单每年审一次：能通过构造输入触发的，改成真测试（本仓库已这样做过三次，
见下）；确认不可达的才留在豁免表里。
其中一部分在函数级用
`#[cfg_attr(coverage_nightly, coverage(off))]` 标注（见 `src/ws.rs`、`src/quic/crypto.rs`、
`src/profile/mod.rs` 里的 `too_deep`、`unreadable_params` 等）；剩下的是零散的
`return <helper>()` 或文档化的 match 臂，由脚本按文本识别为不可达。**新增代码
不应往这个清单里加行**，除非确实是同类防御。

在 stable 编译时 `cfg(coverage_nightly)` 不存在，那些标注函数会正常参与统计
（等于把防御分支计入分母，覆盖率会略低），这只是信息，不影响普通构建与测试。

### 1.5 C ABI 外壳

`bindings/ffi/src/lib.rs` 是 C ABI 的外壳，同样纳入分母。它的产品代码里有一批
**结构性不可达**的臂，2026-12-10 逐条审过，仍无法从测试构造：

- `classify_error` 的 `ssl` / `incomplete_read` / `content_decoding` / `other`：
  传输层把连接、握手、body、解码失败统一包成 `Kind::Connect`，因此请求路径上
  只有 `is_connect` / `is_dns` / `is_timeout` / `is_redirect` / `is_builder` /
  `is_request` 会命中。这些 kind 仍由文本分类器给出，绑定照样能分支。
- `rci_tls_connect` 的 `Ok` 臂：这个入口不接受 `ca_pem`，自签名字书在测试里恒被
  拒绝；`with_ca` 变体覆盖同一段 `Box::into_raw`。
- `rci_tls_connect_with_ca` 的 `ca_pem` 构建失败：garbage PEM 被 store builder
  当作「不添加根」接受，改为在握手处失败。
- TLS read/write 的 I/O 错误臂：对端正常关闭时 BoringSSL 报零长度读（EOF），
  不报错误。
- WebSocket `Message::Close(None)` 与若干 redirect/verify/job 的兜底臂：传输总是
  给出带 code 的 close 帧，alias 键本身已占据目标键，worker 总有结果，名字在
  反序列化阶段就已拒绝。

详见 `scripts/coverage.sh` 的 `UNREACHABLE` 列表，每一项都带注释。

### 3. 真正的行为行（会失败）

其余任何一行未覆盖都会让脚本失败，并在 stderr 打印 `uncovered code: file:line`。
这是门禁要守护的部分。

### 4. 时序相关的行：用冻结的时钟测，不把时间交给运气

有些行只在「快」的时候才走，例如 `max_recv_speed` 的限速等待
（`bindings/ffi/src/lib.rs` 的 `pace_received`）：只有 body 收得比限速
允许的更快，`if owed > took` 才成立。真实睡眠的测试（`abi.rs` 的
`max_recv_speed_paces_the_body` 等）只能保证「至少睡了 N 毫秒」——一次负载
抖动、一次慢启动就能让传输本身耗时超过限速额度，那一行就不再执行；本地一次
绿、下一次红，门禁变成随机数（2026-12-30 实际出现过：同一份代码两轮
`coverage.sh` 一轮 100%、一轮 `uncovered code: …:7022`）。

这类行用 `#[tokio::test(start_paused = true)]` 测：运行时时钟被冻结，
测试里活跃的 `thread::sleep`/网络不受影响（所以不能真发请求），但被测函数
自己的 `tokio::time::sleep` 会瞬间推进。`pace_received` 现在让四个入口共用
一个函数，`pacing_waits_out_what_the_cap_owes_and_nothing_more` 用冻结时钟直接
断言额度算术（100 B/1000 B/s = 100 ms、差额、无上限不等待），
`bindings/ffi/Cargo.toml` 的 dev-dependency 只加了 `tokio/test-util`。

判断标准：一条覆盖率行若依赖「快」或「慢」才能走到，就不该靠真实时钟去**碰
运气**，应把判定逻辑抽成纯函数（或传入已耗时长度的 `Duration`）再用冻结时钟
断言；纯 I/O 编排仍由集成测试覆盖。

## 交付二进制的运行时泄漏门禁

覆盖率管源码行，`tests/abi.rs` 管 Rust 里的 C ABI 调用，但两者都看不到一件事：
C 调用方拿到 `rci_*` 返回的堆字符串后**有没有还**。所有权在 `rci_string_free`
之后就交出去了，Rust 的 Drop 不再负责；一个连接泄漏 1.4 MB 的 TLS 全局、一条
错误分支泄漏一个 `CString`，都不会让任何一条测试变红。门禁是
`scripts/leak_smoke.py`：

```bash
# 对一个归档跑（与 release_smoke.py 同一个 C 驱动，只换成 valgrind 执行）
python3 -I scripts/leak_smoke.py /tmp/localdist/rust-curl-impersonate-ffi-0.7.0-x86_64-unknown-linux-gnu.tar.gz

# 证明门禁不是空壳：一个正确 free 的程序必须过，一个故意漏 free 的程序必须退出 7
python3 -I scripts/leak_smoke.py --self-test
```

判读规则：valgrind 参数固定为 `--leak-check=full --errors-for-leak-kinds=definite
--error-exitcode=7`，只有驱动打印 `all runtime checks passed`、`definitely lost:
0 bytes`、退出码 0 三者同时成立才算通过；`still reachable`（BoringSSL、TLS 全局）
不算失败。valgrind 在宿主 CPU 上插桩，所以只有宿主的 glibc 目标会被执行，
其余（qemu-only、Windows、Apple、Android）打印 `skip` 返回 0，文件级由
`verify_release.py` 覆盖；valgrind 不存在时同样 `skip`，**不会静默变绿**。

门禁的失败模式由 `scripts/test_leak_smoke.py` 钉住（10 项）：判读逻辑用真实
valgrind 报告文本测、参数与 `NATIVE` 表必须指向 `release_smoke.py` 的
`LINUX_TARGETS`、别的 target 与缺 valgrind 都是 `skip`、`Live` 类真跑干净/泄漏
两个程序。CI 的 `ffi` job 在 `Test and run the leak gate` 步骤先测试再实跑。
逐层评估与剩余缺口见 `docs/audits/2026-12-30-native-test-framework.md`（仓库内文档，
不进站点镜像）。

## 协议内部路径

HTTP/3 的完整往返（真实 QUIC 握手、SETTINGS、HEADERS/DATA、QPACK、SOCKS
UDP ASSOCIATE 中继）由 `src/quic/testserver.rs` 的进程内服务端驱动，
`quic::testserver` 下的三个端到端测试会真的握手并收发请求。这样避免了 CI
依赖外网 QUIC 对端（部分 runner 丢出站 UDP）。这些测试覆盖了 `endpoint.rs`
的发送/接收路径、`crypto.rs` 的密钥调度与帧解析。

少数只在握手**完成之后**才有值的单行（例如 `BoringSession::handshake_data`
在 ALPN 选定后取非空数据的分支）仍标记为不可达，因为测试无法从外部拿到那个
会话对象去单独调用。

## 从豁免表里搬走的行

豁免不是一次性的许可证。每一轮都重新审：能构造输入打到的地方，做成真测试。

| 原豁免 | 现在 | 做法 |
|---|---|---|
| `VersionPool::pick` 的随机数失败回退 | 真测试 | 把随机源抽成 `Rng` trait，测试注入一个始终失败的实现 |
| `forward_quic` 的 `Err(_) => break` | 真测试 | 拆出 `forward_one`，并用 `connect` 到无人监听端口的 UDP socket 拿到 `ECONNREFUSED` |
| `open_client_initial` 的 AEAD 校验失败 | 真测试 | 构造 header protection 合法、tag 错误的 Initial |
| `refresh_providers` 的序列化失败臂 | 删除 | `Fingerprint` 是纯数据，`to_string` 不可能失败，改成 `expect` |
| `pseudo_order` 的非伪头字母 | 仍在豁免 | `pseudo_letters` 是唯一生产者且已校验，无法从外部构造 |

## 扩展位回归：五道门禁一起跑

覆盖率管"每一行都跑过"，扩展位门禁管"每条记录发出的握手都等于它的抓包"。
它们互补：覆盖率抓不到"这行跑了但发错了一个扩展"。

| 门禁 | 位置 | 失败时说明什么 |
|---|---|---|
| 线上全量核对 | `tests/extensions.rs`（随 `cargo test`） | 每条记录开本地 socket 读 ClientHello，逐扩展与抓包比对；构建丢了补丁、记录少发扩展，按记录名 + 扩展 id 报出 |
| 必须能发的 id | `tests/extensions.rs` 的 `REQUIRED_EXTENSIONS` | 4832/30032/51764 即使 `deviations` 想说"发不了"也失败——补丁掉出构建时最容易被放过的一类 |
| 声明完整性 | `python3 -I tools/check_extensions.py` | 抓包里有、记录既没声明也没解释的扩展 |
| 形态冻结 | `python3 -I tools/check_regression_baseline.py` | 重新生成记录时任何静默漂移，按记录名和字段报出 |
| 新版本发现 | `python3 -I tools/capture/check_new_versions.py` | 官方版本列表里比库更新的 Chrome/Firefox 构建 |
| 豁免不膨胀 | `python3 -I tools/check_escape_hatches.py` | 上面几处"允许的例外"清单计数变化必须显式 `--update`，防止门禁靠加 skip 偷偷失效 |
| 门禁自测 | `python3 -I tools/test_check_extensions.py` | 用改坏的数据验证每个新门禁确实会失败（静默通过的门禁比没有更糟） |

`tests/extensions.rs` 用 `tokio` 多线程运行时串行建连接，243 条记录在普通
CI runner 上约几秒；它不联网（peer 只 accept 后读一帧就关），所以离线可跑。
