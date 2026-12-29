# native 层测试框架评估与补强

日期：2026-12-30 · 对应任务 T3（feat/medium）

问题不是「测试够不够多」——`cargo test --workspace --all-targets` 已经有上千个
用例、覆盖率门禁要求每一条可达行都执行过——而是**native 层出 bug 时，哪一个
门禁会先报、报得够不够细**。Rust 侧有 `cargo test`、llvm-cov、clippy、Miri
之外的借用检查；真正难查的是 **C ABI 边界**：`extern "C"` 函数、`Box::into_raw`
交出的所有权、跨编译器/跨 libc/跨架构的二进制。这些地方错误不会表现为 panic
或编译失败，而是泄漏、段错误、半个析构、只在某个 glibc 版本上错的符号。

本文逐层列出：现有覆盖 → 这一层抓不到什么 → 本轮补了什么 → 怎么复核。

## 1. 逐层现状与缺口

### L1 Rust 单元测试

- **覆盖**：`src/` 内 524 处 `#[test]`（含 `*_tests.rs` 拆出的模块）、
  `bindings/ffi/src/` 144 处（含 1 处 `#[tokio::test]` 的冻结时钟用例）；`cargo test --workspace --all-targets` 本机
  `366 + 26 + 2 + 6` 个用例全绿。`scripts/coverage.sh` 用 nightly `llvm-cov`
  三遍合并，要求每一条**可达**产品行都被执行，只放过按文本识别的括号 artifact
  与登记在案的不可达防御。
- **抓不到**：测试只看得到接缝以内。内存所有权交给 C 调用方之后的泄漏、
  `extern "C"` 里 panic 越过边界的 UB、真实二进制里的符号/架构/libc 问题，
  单元测试都碰不到。覆盖率 100% 与「不泄漏」是两件事：`rci_targets()` 返回的
  字符串忘了 free，覆盖率照样 100%。

### L2 C ABI 集成测试（`bindings/ffi/tests/`）

- **覆盖**：`abi.rs` 366 个用例（逐函数调用、句柄生命周期、错误路径、HTTP/3
  离线形状）、`shapes.rs` 26 个用例（`abi-shapes.json` 冻结的结构体布局）、
  `http3_fallback.rs` 2 个。它们把库当成 C 调用方来用。
- **抓不到**：这些是 Rust 集成测试，链接的是 crate 的 Rust 产物，不是**交付
  给下载者的那个 `.a` / `.so`**。它们也不检查「调用方拿到字符串后不释放」这类
  泄漏——测试代码自己会释放。

### L3 绑定与归档级测试

- **覆盖**：`ci.yml` 的 `ffi` job 跑 Python（`bindings/ffi/python/tests`、
  `tests_cffi` 与真实 curl_cffi 对跑）、Java（JNA + mvn test）、Go/Node/PHP/C++
  源码绑定、归档布局下的 `python/smoke.py`；`sdk-bindings` job 跑 Ruby/C#/Dart；
  `tools/gen_signatures.py --check` 保证每种绑定声明的函数集合与 `rci.h` 一致。
- **抓不到**：跑的是**仓库目录**里的绑定与一个 `package_artifact.py` 现场打的
  x86_64 归档；其他 17 个平台的绑定只被 `gen_signatures.py` 的**声明**核对过。

### L4 发布归档文件级校验（`scripts/verify_release.py`）

- **覆盖**：18 个归档逐个解包，断言每个导出的 `rci_` 符号与
  `abi-lock.json` 的 73 个函数相等、ELF/PE/Mach-O 架构与 target 三元组匹配、
  动态依赖里没有不该有的 libc、`rci.h` 声明 ABI 14、`ABI_TIMELINE.md` 与锁一致。
  `verify_release.py v0.7.0` 下载真实资产跑过（T1）。
- **抓不到**：只看**文件**，不执行。一个能导出的库可以一调用就崩。

### L5 归档运行时（`scripts/release_smoke.py`）

- **覆盖**：解包→写 C 驱动→链接归档里的 `.a`→跑 10 条断言（ABI 版本、
  target 列表、客户端构建、profile、GET、`rci_tls_info(NULL)`、后台 job 起/等、
  cookie_header、未知 profile 报错），再用 `dlopen` 跑 `.so` 的 3 条断言。
  本机可执行的 6 个 Linux target 真跑（x86_64/aarch64/armv7/i686 gnu + 两个 musl，
  交叉的走 qemu-user）。v0.7.0 的真实归档跑过（T1）。
- **抓不到**：只问「能不能用」，不问「用完有没有还」。驱动自己正确地 free
  每一个返回值，所以它**看不见**泄漏语义——返回值所有权本来就是 C 调用方的，
  库少还一块、或者把 `Box::into_raw` 的字符串在某条错误分支上丢了，驱动依旧
  全绿。

### L6 跨架构执行

- **覆盖**：L5 的 qemu-user 路径（`aarch64-unknown-linux-gnu`、
  `armv7-unknown-linux-gnueabihf`、`i686-unknown-linux-gnu` 在
  `scripts/release_smoke.py` 的 `QEMU` 表里声明；本机没有
  `/usr/i386-linux-gnu`，i686 驱动编译不过所以报 skip）。
- **抓不到**：qemu-user 下跑的是 C 驱动的行为，valgrind 无法插桩另一种架构；
  Windows/Apple/Android 需要各自的操作系统，本机（以及 CI 的 ubuntu-latest）
  都无法执行，只能做 L4 的文件级校验。

### L7 覆盖率门禁

- **覆盖**：`scripts/coverage.sh`，三遍 llvm-cov（lib 单元测试、ffi 单元测试、
  ffi 集成测试分别跑再合并取每行最大值），已登记两类豁免（括号 artifact、
  不可达防御），其余任何一条可达行未覆盖即失败。
- **抓不到**：覆盖率统计的是「这行跑没跑过」，不是「跑过之后有没有还内存」
  或「这段 C ABI 在别的架构上行为是否一致」。

### L8 CI 矩阵

- **覆盖**：`test`（clippy/abi/文档/扩展门禁/`cargo test`）、`coverage`、
  `windows`（mingw 交叉 `cargo check`+clippy）、`msrv`（1.88）、`consumer`（下游
  无补丁依赖）、`sdk-bindings`、`ffi`（上述全绑定 + 归档布局 + 脚本自测）。
- **抓不到**：没有任何 job 执行「交付库在真实调用下不泄漏」；
  `ffi` job 里没有 valgrind 步骤。

## 2. 本轮补强：valgrind 泄漏门禁（`scripts/leak_smoke.py`）

### 为什么选内存泄漏检测

三条验收标准允许「内存泄漏检测 / 跨架构真实执行 / 崩溃回溯」任选其一。跨架构
真实执行 L5 已经有了（qemu-user 跑 6 个 Linux target），崩溃回溯需要 gdb/lldb
（本机没有，且 CI runner 里配 gdb 的成本高于收益），而**内存泄漏**是 native
层 bug 里最典型、最安静、现有 8 层全部抓不到的一类：所有权交给 C 调用方后，
Rust 的 Drop 不再负责，少一次 `rci_string_free` 的后果是一个连接泄漏 1.4 MB
的 TLS 全局、一个错误分支泄漏一个 `CString`——没有崩溃、没有失败测试、没有
未覆盖行。valgrind 的 `--errors-for-leak-kinds=definite` 正好分离出「确定是
库自己的责任」的那部分，不把进程级的全局/缓存误报成泄漏。

### 设计

`scripts/leak_smoke.py`：

1. 复用 `release_smoke.py` 的 `DRIVER` 模板、`LINUX_TARGETS` 工具链表和
   `build_driver()`——**不写第二份驱动**，两个脚本对归档的要求天然一致。
2. 解包归档（`tar.gz`/`zip`）、起 `testserver.py`、链接归档里的 `.a`，用
   `valgrind --leak-check=full --errors-for-leak-kinds=definite --error-exitcode=7`
   跑驱动。
3. 通过条件**同时**要求：驱动打印 `all runtime checks passed`、valgrind
   `definitely lost: 0 bytes`、退出码 0。任何一条不满足就 `FAIL` 非零退出。
4. **不是本机原生架构的目标报 skip，不报 pass**：valgrind 只能在宿主机 CPU 上
   插桩，`NATIVE` 表按 `platform.machine()` 映射到唯一一个 target；其余目标
   （qemu-only、Windows、Apple、Android）打印 `skip <target>: …` 返回 0，
   文件级交给 `verify_release.py`。valgrind 本身不存在时同理 skip。

`scripts/test_leak_smoke.py`：

- 用真实 valgrind 报告文本钉住判读逻辑：`definitely lost: 0 bytes in 0 blocks`
  不是泄漏（尽管出现「definitely lost」字样）、`631 bytes in 1 blocks` 是泄漏、
  截断报告不算 clean；
- 钉住门禁参数（`--leak-check=full`、`--errors-for-leak-kinds=definite`、
  非零 `--error-exitcode`）与 `NATIVE` 表都指向 `LINUX_TARGETS` 里的目标；
- 钉住「别的 target 归档 = skip」与「PATH 里没有 valgrind = skip 而不是 ok」；
- `Live` 类：在存在 `target/release/librust_curl_impersonate_ffi.a` 且装有
  valgrind 时真跑 `--self-test`，即**两个 C 程序**——一个正确 free `rci_targets()`
  的返回值，一个故意不 free——要求前者 exit 0 / 无 definite loss、后者 exit 7
  / 报 definite loss。这是「门禁不是空壳」的证明。

### 门禁灵敏度基线（本机实测）

- 干净程序：`valgrind --leak-check=full --errors-for-leak-kinds=definite
  --error-exitcode=7 …/clean` → `clean driver: exit 0`，
  `LEAK SUMMARY: definitely lost: 0 bytes in 0 blocks`，
  `ERROR SUMMARY: 0 errors from 0 contexts`。
- 泄漏程序（只少一次 `rci_string_free(rci_targets())`）→ `leaking driver: exit 7`，
  `631 bytes in 1 blocks are definitely lost in loss record …`，
  栈帧落到 `rci_targets`。**同一份驱动只改一处 free，门禁立刻从 ok 变成 FAIL**，
  证明 `--error-exitcode` 与 `--errors-for-leak-kinds=definite` 的组合有效。
- 真实 v0.7.0 归档（x86_64-unknown-linux-gnu）：10 条运行时断言全 ok，
  `definitely lost: 0 bytes in 0 blocks`，`ERROR SUMMARY: 0 errors`，约 5 秒
  （BoringSSL 初始化 + TLS 全局仍在 `still reachable` 里，被正确排除）。

### 验证证据（2026-12-30 本机实跑）

```
$ python3 -I scripts/leak_smoke.py --self-test
clean driver: exit 0, no definite loss
leaking driver: exit 7, ==1089922==    definitely lost: 631 bytes in 1 blocks
ok   the gate passes a clean run and fails a leak

$ python3 -I scripts/leak_smoke.py /tmp/leakcheck/rust-curl-impersonate-ffi-0.7.0-x86_64-unknown-linux-gnu.tar.gz
ok   rci_version is 14
…（10 条运行时断言全 ok）…
all runtime checks passed
==1214205==    definitely lost: 0 bytes in 0 blocks
==1214205== ERROR SUMMARY: 0 errors from 0 contexts (suppressed: 0 from 0)
ok   x86_64-unknown-linux-gnu: no definite leak under valgrind

$ python3 -I scripts/leak_smoke.py …-aarch64-unknown-linux-gnu.tar.gz
skip aarch64-unknown-linux-gnu: this host runs only x86_64-unknown-linux-gnu under valgrind; verify_release.py covers its files
（退出 0，但输出里是 skip，不是 ok）

$ python3 -I scripts/test_leak_smoke.py
Ran 10 tests in 7.682s
OK
```

## 3. 接入位置

- `ci.yml` 的 `ffi` job 末尾新增步骤 `Test and run the leak gate`：
  先跑 `scripts/test_leak_smoke.py`（含 `Live` 类真跑自测），再
  `package_artifact.py` 打一个 x86_64 归档并跑 `leak_smoke.py`。ubuntu-latest
  预装 valgrind，不需要额外安装步骤；若将来 runner 镜像移除，`leak_smoke.py`
  会打印 `skip: valgrind is not installed on this host`——**门禁会变哑，不会
  假绿**，而 `test_leak_smoke.py` 的 `Live` 类在这种情况下 skip，所以两者
  CI 日志里都会出现 skip 字样，便于发现。
- 发版本地预演与打 tag 后验收：`docs/ops/versioning-and-releases.md` 的 §六
  与 §4.3 已加入 `scripts/leak_smoke.py` 命令。
- `docs/guides/testing.md` 新增「交付二进制的运行时泄漏门禁」一节（怎么跑、判读
  规则、skip 语义）。

## 4. 仍然存在的缺口（下一轮若要继续补强）

| 缺口 | 影响 | 建议 |
|---|---|---|
| Windows/Android/iOS/Apple 归档无法在本机或 ubuntu runner 上执行 | 文件级通过，行为级未验证 | 在对应 OS 的 runner 上加黑盒 smoke（YAML matrix 已有 18 target 构建，只差执行）；或提供官方 smoke 脚本给下游自检 |
| valgrind 不能插桩 qemu-user 的目标 | aarch64/armv7/i686/musl 的泄漏未测 | 跨架构泄漏可指望 CI matrix 里对应架构的原生 runner（如 ARM runner），成本高，暂不做 |
| 崩溃回溯（segfault 的核心现场） | C 侧段错误只能拿到 exit code | runner 配 `gdb`/`rust-gdb` 抓 backtrace，价值低于泄漏门禁，本轮不选 |
| Miri/UB 检测（`extern "C"` 边界 UB） | 所有权/对齐 UB 不在门禁内 | `cargo miri` 与 BoringSSL 的 FFI 编译不兼容，等上游支持 |
| 覆盖率只看行、不看分支 | 错误分支组合未统计 | llvm-cov 支持 region 粒度，可作为后续门禁升级 |
| 时序相关的行依赖真实时钟 | 一次负载抖动就让某行本轮不执行，覆盖率结果在两轮之间摇摆 | **本轮已修第一处**：`max_recv_speed` 的四处等待收拢成 `pace_received`（纯函数化，收已耗时长度的 `Duration`），用 `#[tokio::test(start_paused = true)]` 的冻结时钟直接断言额度算术；其余同类（`rci_request_start` 的 job 等待、超时边界）用同法排查，见 `docs/guides/testing.md` 的「时序相关的行」一节 |

## 5. 结论

- **L1-L8 覆盖了「库本身对不对、文件对不对、能不能连」，但没有一层检查
  「交付的二进制跑起来有没有泄漏」**。本轮补了 L9：`scripts/leak_smoke.py`
  （复用 `release_smoke.py` 的驱动与工具链）+ `scripts/test_leak_smoke.py`
  （正负两个 C 程序证明门禁有效），接入 `ci.yml` 的 `ffi` job。
- `release_smoke.py` 是「能用」门禁，`leak_smoke.py` 是「用完不还」门禁，两者
  共用同一个 C 驱动与工具链表，对归档的要求永远一致。
- **门禁本身也必须是确定的**：`max_recv_speed` 的覆盖率行曾因「请求是否比限速
  更快」这一真实时钟条件在两轮之间摇摆（2026-12-30 本机 `coverage.sh` 一轮
  `175/175` 全绿、下一轮 `uncovered code: bindings/ffi/src/lib.rs:7022`）。
  四处重复的等待逻辑收拢为 `pace_received(took: Duration, bytes, limit)`，由
  `#[tokio::test(start_paused = true)]` 的冻结时钟直接断言额度算术
  （`pacing_waits_out_what_the_cap_owes_and_nothing_more`），不再依赖真实时序。
  修复后连续两轮 `coverage.sh` 均为 `lines covered: 172/172 … OK`（172 是重构
  后行数，四个内联块合并成一个函数，总行数从 176 降到 172）。
- 证据：自测正负两例 + v0.7.0 真实归档 + 非原生架构正确 skip，均见 §2。
