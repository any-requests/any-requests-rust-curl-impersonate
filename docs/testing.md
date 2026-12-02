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

### 3. 真正的行为行（会失败）

其余任何一行未覆盖都会让脚本失败，并在 stderr 打印 `uncovered code: file:line`。
这是门禁要守护的部分。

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

`tests/extensions.rs` 用 `tokio` 多线程运行时串行建连接，242 条记录在普通
CI runner 上约几秒；它不联网（peer 只 accept 后读一帧就关），所以离线可跑。
