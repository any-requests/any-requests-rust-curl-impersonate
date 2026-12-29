# Chrome 扩展位的持续监控

Chrome 的 ClientHello 扩展一直在变。要做到“第一时间知道有新扩展”，需要盯住
两个来源，本仓库各有一个脚本处理。

## 一、有哪些来源，为什么是这两个

| 来源 | 覆盖什么 | 更新节律 | 脚本 |
|---|---|---|---|
| **IANA TLS ExtensionType 注册表** | 所有走标准流程登记的扩展位（含 RFC 与私有使用区） | 每个记录带 `updated` 日期，RFC 发布即更新 | `tools/watch_extensions.py` |
| **BoringSSL `tls1.h`**（vendored 副本） | Chromium 自己实现、不走 IANA 的扩展（4832、30032 等） | 随 BoringSSL 提交更新 | 同上 |

为什么不是别的来源：

- **Chromium 源码**（`net/ssl/`、`SSL_set_server_padding_request`）能让新扩展第一次
  出现，但 googlesource 在本网络下经常连不上，且 diff 噪声大。BoringSSL 头文件是
  它的下位信号：Chromium 要发一个扩展，先得在 BoringSSL 里写出来。
- **Chrome for Testing 的版本列表**（`last-known-good-versions.json`）只告诉你
  有新版本，不告诉你扩展变了；它更适合用来触发“重新抓包”，不适合发现新扩展位。

## 二、怎么用

```bash
python3 -I tools/watch_extensions.py           # 报告
python3 -I tools/watch_extensions.py --update  # 同时更新基线
```

输出示例（有新增时）：

```
IANA: 104 records, 1 new or changed
BoringSSL: 33 ids, 0 not in the baseline

New or changed extension ids:
  1234    iana          some_new_extension   2026-11-20
```

基线在 `goal-evidence/extension-watch-baseline.json`。没有变化时输出
`Nothing new since the baseline.`，适合放进 cron 里当静默检查。

## 三、发现新扩展之后做什么

1. **确认 Chrome 真的发了它**：抓一次当前 Chrome 的 ClientHello
   （`tools/capture/chromium_capture.py`，用 Chrome for Testing 的最新构建），看新 id
   是否出现。IANA 登记 ≠ Chrome 使用。
2. **判断 BoringSSL 能否表达**：
   - 头文件里已有 `TLSEXT_TYPE_*` 并带 `add_clienthello` → 直接映射；
   - 没有 → 在 `vendor/btls-sys/patches/boringssl-chrome-extensions.patch` 里加一个
     开关（`scripts/boringssl/chrome4832.patch` 是它的独立副本，两处要保持一致），
     参照现有的 `SSL_CTX_set_server_padding_request` / `SSL_CTX_set_channel_id_offer` /
     `SSL_CTX_set_force_padding_len` 三例；
   - 需要调用方提供数据（如 trust anchors 的标识符列表）→ 记录字段 + builder 方法。
3. **补抓包**：把新版本的 Chrome 抓包放进 `tools/capture/raw/`，
   `python3 -I tools/gen_fingerprints.py` 重新生成库，
   `python3 -I tools/extension_registry.py` 刷新扩展登记表。
4. **验证**：`cargo test --workspace` + 线上 `echo <记录名> tls.peet.ws` 对比 JA4。
   `tests/wire.rs` 里的 `chrome_156_and_up_records_send_their_private_extensions`
   会读真实 ClientHello，断言 4832/51764/ML-DSA/GREASE 都在，防止补丁从默认构建里
   悄悄掉出去。

## 四、三道门禁：改动时全量回归，新版本主动发现

上一轮的缺口（补丁没进默认构建、Chrome 153 的 4832 发不出去）不是某一条记录
的问题，而是"没有机制在每次改动时全量核对"。现在有三道：

| 门禁 | 跑什么 | 抓什么 |
|---|---|---|
| **线上全量核对** | `tests/extensions.rs::every_record_reproduces_its_captures_extension_set`，随 `cargo test` 跑 | 为**每条记录**开本地 socket 读真实 ClientHello，逐扩展与抓包比对；构建丢了补丁、记录少发扩展，失败信息直接给出记录名和扩展 id |
| **声明完整性** | `tools/check_extensions.py`（CI + 发布） | 抓包里出现的每个扩展，必须在记录的 `extension_order` 里，或写进 `deviations`；新版本加了扩展但没跟，这里第一个失败 |
| **形态冻结** | `tools/check_regression_baseline.py`（CI + 发布） | 每条记录的扩展集/cipher/group/sigalg/ALPN/padding/fidelity 与 `tools/regression-baseline.json` 比对；重新生成记录时任何静默漂移都按记录名报出来 |
| **豁免不膨胀** | `tools/check_escape_hatches.py`（CI + 发布） | `REQUIRED_EXTENSIONS` 行数、抓包差异豁免（21/41）、生成器 `SUPPORTED_EXTENSIONS` 计数变化都必须显式 `--update` |
| **门禁自测** | `tools/test_check_extensions.py`（CI） | 用改坏的抓包/基线/计数验证上面几道门禁确实会失败 |

六道一起跑就是"每种浏览器、每个版本都有 case，每次改动全量回归"：
243 条记录 × 每条记录的每个扩展。`REQUIRED_EXTENSIONS`（在
`tests/extensions.rs`）额外钉住"必须能发"的 id（4832/30032/51764），即使
`deviations` 想说"发不了"也不算数——这正是补丁掉出构建时最容易被放过的一类。

发现**新版本**（还不只是新扩展）：

```bash
python3 -I tools/capture/check_new_versions.py          # Chrome for Testing 与 Firefox 官方版本列表
python3 -I tools/capture/check_new_versions.py --json   # 给定时任务用
```

它把每个通道的主版本号和库内已记录的最高版本比，报出"库还缺哪个版本"，并给出
下一步抓包命令。抓完 → `tools/gen_fingerprints.py` 重新生成 → 三道门禁自动验证
新记录发得出它声明的每个扩展。

接入定时：

```bash
# cron：每天检查新版本与新扩展位，有输出才发邮件
0 9 * * * cd /path/to/repo && {
  python3 -I tools/capture/check_new_versions.py
  python3 -I tools/watch_extensions.py
} | grep -qv "nothing newer" && echo "browser changed" | mail -s "chrome extensions" you@example.com

# Claude Code 的 /loop：让会话自己定期跑
/loop 1d python3 -I tools/capture/check_new_versions.py
```

## 五、当前的覆盖面

`tools/extension_registry.py` 生成的
[`extension-registry.md`](https://github.com/any-requests/any-requests-rust-curl-impersonate/blob/main/goal-evidence/extension-registry.md) 是当前快照：Chrome 抓包里出现过的
扩展位、BoringSSL 认识但 Chrome 没用的扩展位，逐条标明本仓库怎么发（native /
patch / cache / unsupported）。

2026-11-18 的快照结论：

- Chrome 抓包里出现过 **22** 个扩展位，**没有一个是 unsupported**；
- 其中 18 个原生可发，3 个需要 BoringSSL 补丁（4832、30032、padding 21），
  1 个（pre_shared_key）走会话缓存（登记表 `native` 计数含 BoringSSL 认识的
  全部 id，因此是 30 而非 18）；
- BoringSSL 另外认识 30 个 Chrome 没用到的扩展位，登记表一并列出，方便未来比对。

2026-12-03 更新：登记表里的 `patch` 三项（4832、30032、padding 21）不再依赖
调用方手动打补丁。此前「默认 `cargo build` 能发什么」和「登记表说的能发什么」
是两回事：补丁只在设置了 `BORING_BSSL_SOURCE_PATH` 时才应用，CI 与发布流程从不
设置它，于是发布出来的库（含 C ABI 绑定）在 chrome153–160 上静默少发 4832、
ML-DSA 与签名算法 GREASE，记录的 `deviations` 却仍是空。现在补丁收在
`vendor/btls-sys/patches/boringssl-chrome-extensions.patch`，普通构建、CI 与发布
压缩包都会应用，登记表描述的也就是实际构建发出的东西。`tests/wire.rs` 中新增的
`chrome_156_and_up_records_send_their_private_extensions` 读真实 ClientHello 断言
这几项在现场，防止同类缺口再出现。

## 六、Chromium 主版本号之外的版本判据

Chromium 的 `chrome_series` 决定它发哪些扩展，但**同一份二进制也受构建配置影响**：

- 本机 Snap Chromium **158.0.8127.36**（`--headless=new`，全新 profile，未续连）
  实测只发 **17** 个扩展，没有 4832，JA4 `t13d1517h2_..._cb7bf5808d99`；
  而 Chrome for Testing 的 158 记录（`tools/capture/raw/chrome158.json`）是
  **19** 个（含 4832 与 51764），JA4 `t13d1518h2_...`。同一主版本、不同发行包，
  扩展集可以不同。
- 所以「Chrome N 应该发什么」不能按版本号推，只能按**该发行包的实测抓包**。
  新增或刷新记录时以实际抓包为准；`chrome_capture` 只能证明这一份二进制。
- 4832 从 Chrome **153** 起出现在 CFT 抓包里（chrome153/154/155/158/159/160 都带），
  不是 156+ 才有的；而同一主版本的 Snap 158 不带。它是构建/实验开关驱动的，
  不是主版本号驱动的，所以不能拿版本号当判据。
