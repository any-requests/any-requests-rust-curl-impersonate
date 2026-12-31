# 版本号与发版机制

这份文档是"以后怎么发版"的唯一操作手册。它把三件原本散在代码里的事情写成可执行的规则：
**哪些数字一起动**、**发版前逐条做什么**、**本地怎么预演**。规则能写进脚本的都写进了脚本，
这里只写"脚本查不出来的部分"以及每条命令的真实运行结果。

> 相关生成物：[ABI 时间线](abi-timeline.md)（每个函数属于哪个 ABI 版本）、
> [Native API 参考](../guides/native-api.md)（逐函数签名）。
> 指南里每一条能"跑出结果"的命令（门禁、生成、打包、核对、真跑归档、发布后下载校验）
> 都已在本机实跑，真实输出以 `**实跑（日期）**` 块或行内引用贴在对应命令处。
> 只有需要 macOS/Windows/Android NDK/iOS SDK 交叉工具链的构建不在本机执行（本机是
> Linux x86_64），它们由 `release.yml` 的 18 目标矩阵产出——也不靠本机验证，
> 而是靠发布后对下载到的真实归档跑 `verify_release.py` / `release_smoke.py`（见 4.3）。
> `git tag` / `git push` / Pages 重建这类不可逆或涉外的动作没有实跑（否则就是真发版），
> 文档按 workflow 定义写明它们分别触发什么。

---

## 一、两个版本号，各自管什么

这个项目有**两个互相独立、但一起发布**的版本号：

| 版本号 | 载体 | 含义 | 谁来动它 |
|---|---|---|---|
| **语义版本** `0.7.0` | `Cargo.toml:13`（根包）、`bindings/ffi/Cargo.toml:3`（FFI 包）、`Cargo.lock` | 面向使用者的发行版本：新功能、修复、破坏性变更 | 发版人手动改 |
| **C ABI 版本** `14` | `bindings/ffi/rci.h` 顶部 "ABI version 14"、`bindings/ffi/src/lib.rs:35` 的 `ABI_VERSION`、`bindings/ffi/abi-lock.json` 的 `"abi": 14` | C 接口契约的代数：新增的导出函数一批批进入哪个"ABI 版本" | 加新函数时由 `--add` 推进 |

两者的关系是**单向的**：

- **C ABI 版本只增不减**。已发布的函数签名与返回 JSON 形状冻结，新能力只能以**新函数**加入。
  这就是为什么 FFI 包可以停在 `0.x` 迭代，而 ABI 版本一路数到 14——每个 `0.x` 发布可能带进
  一到多个新 ABI 版本。
- **语义版本决定"这次发布"，C ABI 版本决定"这次发布里新增了哪些函数、从哪个 ABI 开始能用"**。
  使用者的兼容性判断看 ABI 版本（`rci_version()` 返回值），下载哪个归档看语义版本（tag 名）。

### 历史映射（v0.1.0 → v0.7.0）

| 语义版本 tag | 发布内容 | 该 tag 的 `rci.h` 声明 ABI | 该 tag 的 `Cargo.toml` 版本 | 相对上一版 |
|---|---|---|---|---|
| `v0.1.0` (2026-11-12) | 首个发布，C ABI 起步 | （`rci.h` 尚无 "ABI version" 行；头文件里 10 处 `rci_`） | 0.1.0 | — |
| `v0.2.0` (2026-11-26) | 补齐封装 | ABI 2（29 处 `rci_`） | **0.1.0（未升）** | ABI 2 |
| `v0.3.0` (2026-11-26) | 能力扩展 | ABI 2（同上） | **0.1.0（未升）** | 同 ABI |
| `v0.4.0` (2026-12-03) | 流式、WebSocket、insecure | ABI 3（37 处） | **0.1.0（未升）** | 3 |
| `v0.5.0` (2026-12-10) | 大规模扩展 | ABI 10（100 处） | 0.5.0 | 一次跨多个 ABI（4→10） |
| `v0.6.0` (2026-12-28) | 收口 | ABI 13（132 处） | 0.6.0 | 11→13 |
| `v0.7.0` (2026-12-29) | sessions / profiles / TLS 结果 | **ABI 14**（161 处） | 0.7.0 | 14，73 个导出函数 |

> 这个表是**事后回填的判断依据**：语义版本的 bump 幅度与 ABI 版本没有固定公式，但有一个铁律——
> **一个 tag 对应一个固定的 ABI 版本**，两者一旦打上 tag 就不再改动。回填时用：
> `git show <tag>:bindings/ffi/rci.h | grep -m1 "ABI version"`（表里的"处 `rci_`"是
> `grep -c rci_` 的原始输出，含注释里的提及，比导出函数数多，只用于区分历史快照大小）。
>
> **v0.2.0–v0.4.0 的 `Cargo.toml` 停在 0.1.0 是本项目真实踩过的坑**：tag 名已经升到 0.3.0/0.4.0，
> 清单里的 `version` 还是 0.1.0，导致归档名与库清单对不上。现在 `package_artifact.py:367`
> 会直接拒绝这样的组合；发版 checklist 第三节把"两处 `Cargo.toml` 一起改"列成必做项，就是为了不再重演。
>
> **ABI 版本的编号有一个"不连续"现象要会读**：`docs/ops/abi-timeline.md` 里
> `ABI 5` 出现两段（2026-12-03 四个函数、2026-12-04 八个函数），并没有 `ABI 13` 小节。
> 原因在 `tools/check_abi.py:426`：时间线按**每个函数的 `(since, added)` 二元组**分组渲染，
> 所以同一次 ABI 演进在不同日期补进函数就各占一段；而 `abi-lock.json` 的 `"abi"` 字段是
> **包的整体代数**，不要求存在一个 `since=13` 的函数才会写 "13"。实测 v0.6.0 的锁里
> `"abi": 13`，全部 132 个函数的 `since` 只到 12——**整体代数比最后一批函数高，是正常的**。

---

## 二、语义版本怎么 bump（决策表）

因为 FFI 包的公开接口是 C ABI（不是 Rust 的 semver），Rust 侧的 semver 规则不能直接套用。
按**使用者在 ABI 上感知到什么**来判：

| 情况 | bump | 例子 |
|---|---|---|
| 新增导出函数 / 新增 `options_json` 键 / 新增 JSON 返回键 | **minor**（`0.7.0`→`0.8.0`），C ABI +1 | 新增 `rci_session_*`、`rci_profile_install`（ABI 14） |
| 修 bug，接口与可观察行为不变 | **patch**（`0.7.0`→`0.7.1`），ABI 不变 | 某指纹记录发送字段修正、某条错误信息措辞 |
| 改变**已发布函数的可观察行为**（默认值、返回字段语义） | **minor**，且必须在 `rci.h` 的 `@since`/文档里写明"ABI n 的可观察变化"，并在 release notes 加粗 | 重定向默认（ABI 4）、`decoded_text` 替代旧 body 字段 |
| 改变**已发布函数的签名或参数** | **禁止**。ABI 冻结的话只能加新函数 | 需要换签名时，加一个新名字的函数，旧函数保留 |
| `1.0.0` 之前 | `0.x` 允许在 minor 内夹带可观察行为变化，但**依然要在 release notes 说清楚** | 本仓库现在全是 `0.x` |

> 头部一旦要进新函数，先改 `rci.h` 并给新函数写 `@since ABI n (date)` 标记，再跑下文里的
> `--add`，ABI 版本从头部顶行的"ABI version N"里读出来——**别手改 `abi-lock.json` 的 `abi` 字段**。

---

## 三、一次发版要同时动的数字（版本一致性）

一次发布里以下位置**必须一致**，否则 CI 或发布脚本会报错：

1. `Cargo.toml:13` 根包的 `version`
2. `bindings/ffi/Cargo.toml:3` FFI 包的 `version`
3. `cargo` 自动更新的 `Cargo.lock`：本仓库把它放在 `.gitignore:2`，**不入库**；打 tag 前用 `cargo metadata --offline` 让工作时树的 lock 与新版本一致即可，tag 之后 CI 会自己解析（所以下面的 `git add` 不带 `Cargo.lock`）
4. tag 名 `v<version>`（与上面两个一致；`package_artifact.py` 会拒绝不匹配的版本，见下文）
5. `rci.h` 顶行 "ABI version N" == `lib.rs` 的 `ABI_VERSION` == `abi-lock.json` 的 `"abi"`

> `scripts/package_artifact.py:367` 会用 `--version` 与 `Cargo.toml` 的 `version` 比对，
> 不一致就拒绝打包（除非是预发布 tag 或手动 run 显式加 `--allow-version-mismatch`）。
> CI 的 `release.yml` `Package` 步骤对 `v0.8.0-rc1` 这类带 `-` 的 tag 自动加这个开关。

---

## 四、发版 checklist（打 tag 之前 → 之后）

### 4.1 打 tag 之前（本地绿、ABI 冻结）

```bash
# 1. 工作树干净、在 main 上
git switch main && git pull --ff-only && git status --short

# 2. 改版本号（两处），提交
#    Cargo.toml:13 与 bindings/ffi/Cargo.toml:3 改成新版本
git add Cargo.toml bindings/ffi/Cargo.toml    # Cargo.lock 被 .gitignore 忽略，不入库
git commit -m "chore(release): bump to 0.8.0"

# 3. 若本次带进新 ABI 函数：先改 rci.h（写 @since 标记），再冻结
python3 tools/check_abi.py --add                # 冻结新函数、生成 abi_guard_generated.rs
python3 tools/check_abi.py --render-timeline    # 重写 docs/ops/abi-timeline.md
python3 tools/render_api_reference.py --render  # 重写 docs/guides/native-api.md 与站点副本
git add bindings/ffi/rci.h bindings/ffi/abi-lock.json bindings/ffi/abi-shapes.json \
        bindings/ffi/src/abi_guard_generated.rs docs/ops/abi-timeline.md \
        docs/guides/native-api.md website/public/docs/guides/native-api.md
git commit -m "feat(ffi): freeze ABI 15"

# 4. 全量门禁（CI 的 test job 与本地对齐的这组，本地先过）
python3 tools/check_abi.py                          # ABI 追加式契约
python3 tools/test_check_abi.py                     # 门禁自身的失败模式
python3 tools/render_api_reference.py --check       # Native API 参考不落后
python3 scripts/check_structure.py                  # 模块结构
python3 scripts/check_docs.py                       # 文档分类 / 索引 / 链接
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace

# 5. 本地预演发布（见第六节），至少 x86_64-linux-gnu 一个归档
```

**实跑（2026-12-30）**：`check_abi.py` → `OK: ABI 14, 73 functions, every shipped signature matches abi-lock.json`；
`render_api_reference.py --check` → `OK: native API reference covers 73 functions, 101 handle and 96 request option keys`；
`check_structure.py` → `OK: 54 modules, no cycles, every file under 900 product lines`；
`check_docs.py` → `OK: 12 documents under docs/ in category directories, every relative link resolves, every one is indexed`；
`tools/test_check_abi.py` → `Ran 16 tests … OK`；
`cargo clippy --workspace --all-targets -- -D warnings` → `Finished dev profile … in 21.33s`（无警告）；
`cargo test --workspace` → 各测试二进制全绿：`366 passed`（库/FFI 合计）、`26 passed`、`2 passed`、`6 passed`、`0 failed`。

### 4.2 打 tag 并发布

```bash
# 语义化 tag，注释式（带发布摘要）
git tag -a v0.8.0 -m "v0.8.0 — ABI 15" <commit>
git push origin main v0.8.0
```

推 tag 后 `.github/workflows/release.yml` 自动开始：

1. `test` job 再跑一遍（clippy + `check_abi.py` + `cargo test`）；
2. `build` job 按 18 目标矩阵并行构建 18 个归档（见第五节矩阵）；
3. `release` job（`if: startsWith(github.ref, 'refs/tags/')`，needs `[test, build]`）
   依次四步：`Checksums` → `Every target produced an archive`（从 workflow 文本
   数 `- target:` 条数并与实际归档数比对）→ `Archives carry rci.h` →
   `Every archive matches its target`（`python3 scripts/verify_release.py dist`），
   然后用 `softprops/action-gh-release`（`fail_on_unmatched_files: true`、
   `generate_release_notes: true`）发布。

> **`workflow_dispatch` 不等于发版。** workflow 同时接受手动触发，要求填 `version`
> （不带 `v` 的纯版本号）。手动 run 会跑 test + build，产出 18 个 archive 作为 workflow
> artifact，**但 `release` job 因 `if` 条件不成立而跳过，GitHub Release 不会创建**。
> 也就是说：手动 dispatch 只适合验证矩阵能不能构建（预演），真正对外发布必须推 tag。
>
> 只有 `release.yml` 的 `release` job 会在 `refs/tags/` 上发布；推 `main` 只触发 `ci.yml`（不发布）。
> 预发布 tag（形如 `v0.8.0-rc1`）会命中 `version == *-*` 分支，自动带 `--allow-version-mismatch`，
> 所以 RC 不必先把 `Cargo.toml` 改成带 `-rc1` 的版本。

### 4.3 打 tag 之后（验收）

```bash
# 1. 确认 release 产物：应为 18 个归档 + SHA256SUMS
gh release view v0.8.0 --json assets --jq '.assets[].name'

# 2. 只下载一个归档就校验时，SHA256SUMS 里其余 17 行会被报"没有那个文件"，
#    用 --ignore-missing 只校验本机存在的文件
gh release download v0.8.0 --dir /tmp/verify -p 'rust-curl-impersonate-ffi-0.8.0-x86_64-unknown-linux-gnu.tar.gz' -p 'SHA256SUMS'
cd /tmp/verify && sha256sum --ignore-missing -c SHA256SUMS

# 3. 对下载到的真实归档再跑一遍逐文件核对与冒烟（与 CI release job 同一脚本）
python3 scripts/verify_release.py /tmp/verify
python3 scripts/release_smoke.py /tmp/verify/rust-curl-impersonate-ffi-0.8.0-x86_64-unknown-linux-gnu.tar.gz
python3 scripts/leak_smoke.py /tmp/verify/rust-curl-impersonate-ffi-0.8.0-x86_64-unknown-linux-gnu.tar.gz

# 4. 站点入口指向的文档与归档全部可达
python3 scripts/check_agent_entry.py --live --site-only
```

**实跑（2026-12-30，对已发布的 v0.7.0 真下载真执行）**：

- `gh release view v0.7.0 --json assets --jq '.assets[].name'`
  → 恰好 18 行 `rust-curl-impersonate-ffi-0.7.0-<target>.tar.gz|.zip` + `SHA256SUMS`
- `gh release download v0.7.0 --dir /tmp/verify -p '…x86_64-unknown-linux-gnu.tar.gz' -p 'SHA256SUMS'`
  → `27464315` 字节归档与 `2290` 字节 `SHA256SUMS`
- `sha256sum --ignore-missing -c SHA256SUMS` →
  `rust-curl-impersonate-ffi-0.7.0-x86_64-unknown-linux-gnu.tar.gz: 成功`
- `scripts/verify_release.py /tmp/verify` → `ok x86_64-unknown-linux-gnu`、
  `rci.h declares ABI 14`、`73 exported rci_ functions, exactly the lock`、
  `README.md, EMBEDDING.md and LICENSE ship` → `1 archive(s) checked, 0 failure(s)`
- `scripts/release_smoke.py …tar.gz` → `all runtime checks passed`、
  `all shared-library checks passed`、`ok x86_64-unknown-linux-gnu`
- `scripts/leak_smoke.py …tar.gz` → 10 条运行时断言全 `ok`、`definitely lost: 0 bytes in 0 blocks`、
  `ERROR SUMMARY: 0 errors from 0 contexts`、`ok x86_64-unknown-linux-gnu: no definite leak under valgrind`

> 第一步 `gh release view` 在仓库目录外会报 `failed to run git: fatal: 不是 git 仓库`；
> 必须在仓库根目录执行（`gh` 靠 git remote 定位仓库），或在命令里写全 `-R owner/repo`。

> **站点路径与本地路径是两回事。** `scripts/check_agent_entry.py --live --site-only`
> 校验的是 `agent.md` 里指向本站的 URL，而站点是 `website/public/` 静态发布到 GitHub Pages
> 的结果（`pages.yml` 在 `main` 有 `website/**` 变更后重建）。仓库里把文档移进
> `docs/<类别>/`，站点上的 `docs/<类别>/` 要等 Pages 重建后才存在。2026-12-30 实测：
> 调整后提交前，`docs/native-api.md`、`docs/embedding.md` 仍为 `200`，
> `docs/guides/native-api.md`、`docs/guides/embedding.md` 为 `404`（`--live` 报 3 条 404，
> 均是新路径）；推送并等 Pages 重建后才会全绿——这是部署时序，不是断链。
> 另：旧的平铺 `website/public/docs/native-api.md` 被保留为**兼容副本**
> （`tools/render_api_reference.py` 每次同时写 `docs/guides/native-api.md` 与它），
> 让此前发出的旧链接继续可用。

---

## 五、资产矩阵（18 个目标）

`release.yml` 的 matrix 产出 18 个归档，命名 `rust-curl-impersonate-ffi-<version>-<target>.tar.gz`
（Windows 为 `.zip`）：

| 平台 | target | 归档形态 | `.so`/`.dylib`/`.dll` + 静态库 | `bin/echo` |
|---|---|---|---|---|
| Linux glibc | `x86_64-unknown-linux-gnu` | tar.gz | √ | √ |
| Linux glibc | `aarch64-unknown-linux-gnu` | tar.gz | √ | √ |
| Linux glibc | `armv7-unknown-linux-gnueabihf` | tar.gz | √ | √ |
| Linux glibc | `i686-unknown-linux-gnu`（32 位） | tar.gz | √ | √ |
| Linux musl（静态） | `x86_64-unknown-linux-musl` | tar.gz | √ | √ |
| Linux musl（静态） | `aarch64-unknown-linux-musl` | tar.gz | √ | √ |
| macOS | `x86_64-apple-darwin` | tar.gz | √ | √ |
| macOS | `aarch64-apple-darwin` | tar.gz | √ | √ |
| Windows | `x86_64-pc-windows-msvc` | zip | √（另 `.pdb`） | √ |
| Windows | `aarch64-pc-windows-msvc` | zip | √ | √ |
| Windows | `i686-pc-windows-msvc`（32 位） | zip | √ | √ |
| Android | `aarch64-linux-android` | tar.gz（仅库） | √ | ✗ |
| Android | `armv7-linux-androideabi` | tar.gz（仅库） | √ | ✗ |
| Android | `x86_64-linux-android` | tar.gz（仅库） | √ | ✗ |
| Android | `i686-linux-android` | tar.gz（仅库） | √ | ✗ |
| iOS | `aarch64-apple-ios` | tar.gz（仅库） | √ | ✗ |
| iOS 模拟器 | `aarch64-apple-ios-sim` | tar.gz（仅库） | √ | ✗ |
| iOS 模拟器 | `x86_64-apple-ios` | tar.gz（仅库） | √ | ✗ |

> **故意没有的**：`armv7-unknown-linux-musl`。btls 0.5.6 把 i64 传给 `time_t`，而
> 32 位 ARM 的 musl `time_t` 是 32 位，crate 在那编不过；32 位 ARM 由上面 `armv7-gnueabihf` 覆盖。
> 每个归档内都有：`include/rci.h`（+`.hpp`）、`include/abi-lock.json`、`include/abi-shapes.json`、
> `lib/`（各平台动态库 + `.a`/`.lib`/`.dll.lib`）、`ABI_TIMELINE.md`、`README.md`、`EMBEDDING.md`、
> `USING_THIS_ARCHIVE.md`、`LICENSE`、`python/`（含 `smoke.py` 与两套测试）、`java/`、`go/`、`node/`、
> `php/`、`ruby/`、`dart/`、`csharp/`、`cpp/`。
> 每条都可由 `python3 scripts/verify_release.py dist` 对一个目录里的全部归档验出来（见下）。

---

## 六、本地预演发布（每条命令的实跑结果）

本地能预演的部分：**打一个平台的归档 → 逐文件核对 → 真跑这个归档**。其余平台需要
macOS/Windows/Android NDK/iOS SDK，只能靠 `release.yml` 在 CI 里构建。

本机（Linux x86_64）预演 `x86_64-unknown-linux-gnu`：

```bash
# 前提：已 cargo build --release
cargo build --release -p rust-curl-impersonate-ffi --target x86_64-unknown-linux-gnu

# 打归档（版本要与 Cargo.toml 一致，否则脚本拒绝）
rm -rf /tmp/localdist && mkdir -p /tmp/localdist
python3 scripts/package_artifact.py --target x86_64-unknown-linux-gnu --version 0.7.0 --out /tmp/localdist

# 逐文件核对（与 CI release job 跑的是同一个脚本）
python3 scripts/verify_release.py /tmp/localdist

# 真跑归档：解包 → 编译一段 C 驱动 → 发真请求；再用 dlopen 加载交付的 .so
python3 scripts/release_smoke.py /tmp/localdist/rust-curl-impersonate-ffi-0.7.0-x86_64-unknown-linux-gnu.tar.gz

# 泄漏门禁：同一个驱动在 valgrind 下跑，C 调用方该还的堆字符串有没有还
python3 scripts/leak_smoke.py /tmp/localdist/rust-curl-impersonate-ffi-0.7.0-x86_64-unknown-linux-gnu.tar.gz
# 门禁自测：一个正确 free 的程序必须过，一个故意漏 free 的程序必须以退出码 7 失败
python3 scripts/leak_smoke.py --self-test
```

**实跑（2026-12-30）**：

- `scripts/package_artifact.py … --out /tmp/localdist`
  → `…/rust-curl-impersonate-ffi-0.7.0-x86_64-unknown-linux-gnu.tar.gz 23585161 bytes`
- `scripts/verify_release.py /tmp/localdist`
  → `ok   x86_64-unknown-linux-gnu`，明细：
  `rci.h declares ABI 14` / `rci.h prototypes equal abi-lock.json (73 functions)` /
  `ABI_TIMELINE.md is the rendered lock` / `64-bit X86-64 as the target says` /
  `glibc linkage: libc.so.6, no musl libc` / `73 exported rci_ functions, exactly the lock` /
  `python/smoke.py asserts ABI 14` / `README.md, EMBEDDING.md and LICENSE ship`
  → 末尾 `1 archive(s) checked, 0 failure(s)`
- `scripts/release_smoke.py …tar.gz`
  → 静态驱动段 `all runtime checks passed`（含 `rci_request_with` 真取到
  `hello from rust-curl-impersonate`、`rci_tls_info`、`rci_request_start`+`rci_request_wait`、
  `rci_cookie_header`、`rci_profile_info` 错误路径），dlopen 段 `all shared-library checks passed`
  （`abi version 14 through dlopen` / `rci_get` / `rci_request_with`）→ 末尾 `ok   x86_64-unknown-linux-gnu`
- `scripts/leak_smoke.py …tar.gz` → `definitely lost: 0 bytes in 0 blocks`、
  `ERROR SUMMARY: 0 errors from 0 contexts`、`ok   x86_64-unknown-linux-gnu: no definite leak under valgrind`（约 5 秒）
- `scripts/leak_smoke.py --self-test` → `clean driver: exit 0, no definite loss`、
  `leaking driver: exit 7, ==…== definitely lost: 631 bytes in 1 blocks`、
  `ok   the gate passes a clean run and fails a leak`

> 若本机有 qemu 与对应 sysroot，`release_smoke.py` 还能对 `aarch64-gnu`、`armv7-gnueabihf`、
> `i686-gnu`、`aarch64-musl` 逐目标真跑（用 `zig cc -target …-musl -static -lc++` 构建 musl 驱动）。
> Android 与 Apple 目标在本机自动 `skip`（无工具链 / 不可执行），以 `verify_release.py` 的文件级核对为准。

### 两个脚本的分工

| 脚本 | 查什么 | 什么时候跑 |
|---|---|---|
| `scripts/verify_release.py <dir>` | 归档**文件级**正确性：文件名 version/target、`rci.h` 声明的 ABI 与锁一致、头文件原型逐条等于 `abi-lock.json`、`ABI_TIMELINE.md` 是渲染结果、库的 machine/bits 属于目标、glibc/musl/android 依赖正确、导出符号集合恰等于锁、Python 冒烟脚本断言 ABI 14 | CI release job 的 `Every archive matches its target` 步骤；本地预演 |
| `scripts/release_smoke.py <archive>` | 归档**运行时**正确性：解包、编译真实 C 驱动并运行、`dlopen` 交付的 `.so`、发请求到本地测试服务器 | 本地预演（可在本机能执行的 6 个 Linux 目标上跑）；主机不支持的目标 `skip` |
| `scripts/leak_smoke.py <archive>` | 归档**运行时泄漏**：同一个 C 驱动在 `valgrind --errors-for-leak-kinds=definite --error-exitcode=7` 下跑，任何 `definitely lost` 字节即失败 | CI `ffi` job 的 `Test and run the leak gate`；本地预演；只在宿主原生架构上执行，其余 `skip` |

三者的失败模式都有测试钉住：`scripts/test_verify_release.py`（16 项，好坏归档各造一个）、
`scripts/test_release_smoke.py`（8 项）、`scripts/test_leak_smoke.py`（10 项，含真跑一个干净程序
与一个泄漏程序，证明门禁不空）。CI 的 `ffi` job 在 `Test the PE export reader` 之后依次跑它们。

**实跑（2026-12-30）**：`test_verify_release.py` → `Ran 16 tests … OK`；
`test_release_smoke.py` → `OK`（并 `skip armv7-linux-androideabi: this host cannot execute it;
verify_release.py covers its files`）；`test_leak_smoke.py` → `Ran 10 tests … OK`（含 `clean driver: exit 0`
/ `leaking driver: exit 7`）；`tools/test_check_abi.py` → `Ran 16 tests … OK`。

---

## 七、生成物与手动文件的边界

这几个文件**不要手改**，改了 CI 会判过期：

| 文件 | 生成命令 | CI 门禁 |
|---|---|---|
| `bindings/ffi/abi-lock.json` | `tools/check_abi.py --add` | `tools/check_abi.py` |
| `bindings/ffi/src/abi_guard_generated.rs` | `tools/check_abi.py --add` | `tools/check_abi.py` |
| `docs/ops/abi-timeline.md` | `tools/check_abi.py --render-timeline` | `tools/check_abi.py`（核对锁）与 `verify_release.py`（核对归档内副本） |
| `docs/guides/native-api.md` + `website/public/docs/guides/native-api.md` | `tools/render_api_reference.py --render` | `tools/render_api_reference.py --check`（CI `Native API reference is current` 步骤） |
| `website/public/` 下镜像的 README/docs/rci.h | `scripts/sync_agent_mirror.py` | `check_agent_entry.py`（离线核对副本 == 源） |

**实跑（2026-12-30，文档归入分类目录后重新生成）**：

- `python3 tools/check_abi.py --render-timeline` → `docs/ops/abi-timeline.md is up to date`，
  随后 `python3 tools/check_abi.py` → `OK: ABI 14, 73 functions, every shipped signature matches abi-lock.json`
- `python3 tools/render_api_reference.py --render` → `wrote docs/guides/native-api.md and website/public/docs/native-api.md`
  （`website/public/docs/guides/` 下的那份由 `scripts/sync_agent_mirror.py` 同步，两者内容相同，
  `md5sum` 三份一致 `cea1d9ba…aef14e`）
  随后 `python3 tools/render_api_reference.py --check` → `OK: native API reference covers 73 functions, 101 handle and 96 request option keys`
- `python3 scripts/sync_agent_mirror.py --check` → `mirror matches 30 published files, archive packs the same 30`
- `python3 scripts/check_agent_entry.py` → `14 published documents match their source` 等全绿
- `python3 scripts/check_docs.py` → `OK: 12 documents under docs/ in category directories, every relative link resolves, every one is indexed`

---

## 八、常见失误与后果

| 失误 | 后果 | 拦住它的是什么 |
|---|---|---|
| 只改了根 `Cargo.toml`，没改 `bindings/ffi/Cargo.toml` | 两个包版本不一致 | 发版 checklist 第三节；`verify_release.py` 会读归档名与内含文件 |
| tag 名与 `Cargo.toml` 版本不一致（如 `v0.5.0` 但 manifest 是 `0.1.0`） | 归档叫 v0.5.0 但库/清单是 0.1.0 | `package_artifact.py:367` 的版本比对（历史真发生过，见 `package_artifact.py` 注释） |
| 改了已发布函数的参数却只 bump 语义版本 | 老使用者二进制崩溃 | `tools/check_abi.py`：已发布函数签名变化直接 FAIL，且与所有 `v*` tag 比对 |
| 加了新函数但不写 `@since` 标记 / 不 `--add` | 头文件与锁不一致 | `tools/check_abi.py`：新增函数必须 `--add` 冻结，否则 FAIL |
| 手改 `docs/ops/abi-timeline.md` 或 `docs/guides/native-api.md` | 下次生成被覆盖，CI 判过期 | `render_api_reference.py --check`、`check_abi.py` |
| 归档里 `EMBEDDING.md` 丢失（文档移动后路径没更新） | 下载者拿不到内嵌指南；`verify_release.py` 报 `no EMBEDDING.md` | `verify_release.py`（本次归文档目录时真的触发过一次，已修 `package_artifact.py` 的路径） |
| matrix 少出一个目标 | 少一个平台 | `release.yml` 的 `Every target produced an archive` 步骤数归档数 |

---

## 九、一句话流程

1. 改代码 → 若新增 ABI 函数，改 `rci.h`（带 `@since`）→ `check_abi.py --add` → 两个渲染命令 → 提交。
2. 改两处 `Cargo.toml` 版本 → 提交。
3. 本地跑第四节 4.1 的全部门禁 + 第六节预演一个归档。
4. `git tag -a vX.Y.Z` + `git push origin main vX.Y.Z`。
5. 等 `release.yml` 绿；`gh release view` 核对 18 个资产；下载一个归档跑
   `verify_release.py` + `release_smoke.py` + `leak_smoke.py` + `check_agent_entry.py --live --site-only`。

---

## 十、发出去的版本怎么被查、被换（升级与回退）

本项目的发行物只存在于 GitHub Release：一个 tag 一组附件，仓库本身不托管文件。
所以使用者（以及自动化）的版本管理只依赖两个原语：

```bash
python3 -I scripts/release_versions.py list            # 可切换的版本全集
python3 -I scripts/release_versions.py latest --abi    # 最新版本、资产表、ABI
python3 -I scripts/release_versions.py download --version <tag> --dest DIR --unpack
```

- `list` 给出每个 tag 的发布时间、归档数、是否带 `SHA256SUMS`；`v0.4.0` 这类
  只有说明没有附件的 release 会显示 `0`，下载会被明确拒绝。
- `download` 先取 `SHA256SUMS`、逐个校验通过才落盘/解包，并在目录里写 `VERSION`；
  ABI 从归档内 `include/rci.h` 读（`--abi` / `--json`）。
- 组合：「有更新吗」= `latest --json` 的 tag 与本地 `VERSION` 比对；「升级」与
  「回退」都是 `download --version <tag>` 换目录/原地换。旧版本一直留在 GitHub，
  没有额外的回滚机制。
- 前提是目标机器能到 `api.github.com` 与 `github.com`；匿名 60 次/小时容易耗尽，
  CI 里设 `GITHUB_TOKEN`，内网用 `--release-dir` 或 `GITHUB_API_URL` 指向镜像。

完整用法、限流、镜像与离线兜底、以及「为什么不给 C ABI 加查询/下载接口」的结论见
指南：[`docs/guides/version-upgrade.md`](../guides/version-upgrade.md)。
