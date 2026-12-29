# 模块划分与维护规则

这个库的目标规模是百万行级。那个体量下，能救命的不是文档写得多全，而是
**每条规则都有脚本在跑**。这份文档说明现在的模块边界、为什么这么切，以及
新增代码必须遵守的约束。

## 分层的形状

```
        client / prepare              ← 驱动一次请求：选预设、建客户端、发出去
         │        │        │
   profile    session    ws / form
         │        │        │
   fingerprint   ...    socks / dns / cookies / policy   ← 叶子：只回答问题
         │
   ┌─────┴──────┬──────────┬──────────┬──────────────┬──────────────┐
 codec       parse      catalog      json      emulation/install   registry
（记录字段）（预设→枚举）（解析枚举）（文档读写）（建选项/注册）  （provider 表）

quic 子树（被 profile / client / prepare 使用，不反向依赖它们）：
  crypto（RFC 9001 密钥调度 + BoringSSL 桥）/ params（传输参数编解码）/
  spec（这次握手装什么）/ h3（HTTP/3 帧）/ endpoint（拼成一次请求）
```

几处刻意的设计：

- **`policy` 是没有依赖的叶子。** 它是「纯判断」：头怎么合并、cookie 怎么拆、
  重定向地址算不算内网、包号是否合法。握手、HTTP/3、WebSocket 三条路径都调它，
  所以它不能反过来依赖任何一条路径。
- **`form` / `dns` / `socks` / `cookies` 同属叶子。** 它们各自只回答一类问题。
- **`profile` 与 `fingerprint` 是唯一被允许的双向依赖。** 记录可以 `extends`
  一个预设，预设也可以解析到一个记录——这是公开 API 的一部分
  （`Profile::find` 与 `Fingerprint::install`），无法单向化而不移动文档化的行为。
  `scripts/check_structure.py` 只放行这一对，任何**其它**环都失败。
- **共享数据类型下沉。** `profile::shared` 放 `H3Setting` 与 `Http3Profile`：
  生成表、`policy` 解析、`fingerprint` 读取都要用它们，放在 `profile` 根会让
  每个使用者都经过 `profile`，人为造出一个环。
- **`quic` 自成子树。** `crypto` 只做 RFC 9001 的密钥调度和 BoringSSL 桥接，
  `params` 只编码传输参数，`spec` 只描述「装什么」，`h3` 只做 HTTP/3 帧，`endpoint`
  负责把这几样拼成一次请求。

## 文件预算与拆分方式

每个手写源文件的产品代码（`#[cfg(test)]` 之前的部分）**上限 900 行**，由
`scripts/check_structure.py` 强制。超了不是「拆成随机两半」，而是按**它干了不止
一件事**来拆。已经这么拆过的例子：

| 文件 | 之前 | 现在 |
|---|---|---|
| `src/fingerprint/mod.rs` | 2415 行（含测试） | 类型定义 + 两个 impl，测试在 `tests.rs` |
| `src/quic/crypto.rs` | 2704 行（含测试） | 产品代码 + `crypto_tests.rs` |
| `src/fingerprint/provider.rs` | 1187 行 | 数据源（`provider.rs`）+ 注册表（`registry.rs`） |

拆分的判断标准是**职责**，不是行数：一个文件只该回答一个问题——「这条记录
长什么样」「怎么把预设字符串变成枚举」「记录从哪来」「注册表怎么合并名字」。
测试体量超过产品代码的文件，测试放 `*_tests.rs`，产品文件保持可读。

## 改名与移动的约束

拆分可以改文件，**不能改公开路径**。`fingerprint::provider::register_provider`
写在文档、示例、`tests/providers.rs` 和外部封装里，所以 `provider.rs` 保留了
指向 `registry` 的 `pub use`。这条规则的原因很直接：下游一个封装作者是按文档
里的路径写代码的，重构内部文件不该让他改代码。

公开项一旦导出就是契约。新增公开项要有文档、要能通过 `RUSTDOCFLAGS="-D warnings"
cargo doc`（intra-doc 链接断掉会让发布站点出现死链）。

## 门禁清单

`cargo test --workspace` 之外的每一条都在 CI 里：格式、结构、ABI、lint、
文档、扩展与来源在 `test` job；覆盖率在 `coverage` job；跨平台编译在
`windows` job（同一套 check/clippy 跑在 Windows 目标上）；几套语言绑定在
`ffi`、`sdk-bindings` 两个 job。

| 门禁 | 命令 | 防的是什么 |
|---|---|---|
| 格式 | `rustfmt --check`（限定本仓库路径） | 生成文件与手写文件用同一套格式；`vendor/` 有独立 workspace 根，所以用路径限定而不是 `cargo fmt --all` |
| 结构 | `python3 -I scripts/check_structure.py` | 文件超预算、新增模块环、叶子模块反向依赖、同名转发薄包装 |
| C ABI 契约（编译期） | `cargo build`（`src/lib.rs` include `abi_guard_generated.rs` 的类型断言） | 已发布 `rci_*` 的返回/参数类型变更 → E0308；删 `include!` → 编译失败 |
| C ABI 契约（CI） | `python3 -I tools/check_abi.py` | 改签名/删函数/改 `@since`、新函数未冻结、锁与 `v*` 标签不一致、守卫文件过期/缺失、`include!` 或重导出被删、时间线过期 |
| Lint | `cargo clippy --workspace --all-targets -- -D warnings` | 见 `.cargo/config.toml`：`missing_debug_implementations`、`unused_qualifications` 等 |
| 文档 | `RUSTDOCFLAGS="-D warnings" cargo doc --no-deps --workspace` | 发布站点是文档生成的，断链即死链 |
| 覆盖率 | `bash scripts/coverage.sh` | 每条可达行都被执行，见 [testing.md](../guides/testing.md) |
| 跨平台编译（Windows 目标） | `cargo check/clippy --workspace --all-targets --target x86_64-pc-windows-gnu` | 只在 Unix 成立的 `#[cfg]` 与平台专属调用：`v0.5.0` 的 Windows 作业曾因 `interface` 在没有 cfg 保护时全挂 |
| 最低 Rust 版本 | `cargo check --workspace --all-targets` 在 1.88 工具链上 | `Cargo.toml` 的 `rust-version` 此前写 `1.85` 却从不真的在 1.85 上编译；实测传递依赖（`time`/`icu`/`idna_adapter`）要 1.88+，已改为 1.88 并在 CI 编译 |
| agent 入口与站点副本 | `python3 -I scripts/check_agent_entry.py` | 镜像/归档/清单一致性，以及站点镜像的每份文档逐字节等于其源文件（旧的内联检查只验存在，不验内容） |

格式配置有两个值和覆盖率有关，别随手改：`max_width = 140` 与
`chain_width = 140`。llvm-cov 把 `.map_err(|_| ...)?` 的错误臂和成功路径记在
不同区域，链被折行后 `?` 独占一行，那一行就只在错误发生时被判为覆盖。保持
短链在一行，成功路径和错误路径才落在同一个已覆盖行上。

## 新增代码怎么放

1. **先问它属于哪一层。** 是「判断」（`policy`）、“数据形状”（`codec` /
   `profile::shared`）、“来源”（`provider`）、“编排”（`client` / `prepare`），
   还是「协议实现」（`quic::*`）？
2. **不要新建同名的大文件。** 新功能应当加到对应职责的文件里；一个文件开始
   干第二件事，就按第一件和第二件拆开，而不是继续往上堆。
3. **不要给叶子加反向依赖。** 如果 `policy` 需要 `client` 的某个东西，说明那
   个判断应该留在 `client`，或者把纯函数抽到 `policy`。
4. **不要写同名转发。** `fn parse(s) { other::parse(s) }` 这种一行转发会把同一个
   入口复制两份，两份迟早漂移，而且改的时候总是漏掉第二份。要就调用方直接调
   `other::parse`。脚本按行扫这种形状（同名、跨模块、函数体只有一条调用），
   标准库与外部依赖（`Box::leak`、`getrandom::fill`）不算。同模块内的公开重载
   （`cookie_headers` → `cookie_headers_for`）也不算——那是为了让调用方不必多传
   一个参数。
5. **类型放最低的使用者。** 两个模块都要用的数据类型，放到它们共同的下层
   （`profile::shared` 就是例子），不要靠 `pub use` 从一个模块转出去。
6. **新公开 API 走文档页。** `docs/embedding.md`、`docs/wrapper-guide.md`、
   `bindings/ffi/rci.h` 和 `tools/gen_signatures.py --check` 是一组契约，改名
   或加函数时一起改，CI 会核对头文件与各语言声明是否一致。
7. **C ABI 只增不改。** 已发布的 `rci_*` 函数签名与 JSON 形状冻结；新能力只能
   作为新函数加入，并在 `rci.h` 里标 `@since ABI n (date)`、在
   `bindings/ffi/abi-lock.json` 里冻结，JSON 键变化还要改
   `bindings/ffi/abi-shapes.json`。完整流程见 `docs/embedding.md` 第 9 节，
   规则由 `tools/check_abi.py` 强制。

## 为什么是脚本而不是评审

百万行规模下，评审看得到一个 PR 的 diff，看不到「这个文件三个月里悄悄长到
1200 行」「两个模块之间多了一条反向边」。这些是累积出现的问题，只有在每次
提交时自动检查才拦得住。所以规则写在 `scripts/check_structure.py`，阈值和
例外（当前只有 `profile ↔ fingerprint`）都在文件顶部，改例外需要改脚本，
这本身就是一次显式的决定。
