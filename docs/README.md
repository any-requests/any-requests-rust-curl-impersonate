# 文档索引

`docs/` 采用分类目录，根目录只放这份索引；新增文档必须落到某个类别目录并在下方补一行，
脚本 `python3 -I scripts/check_docs.py` 会检查「根目录平铺」「目录外文档未索引」「相对链接
断链」三类问题，CI 每次提交都跑。

| 类别 | 放什么 | 被谁读 |
|---|---|---|
| [`audits/`](audits/) | 做过什么核查、量到了什么数字（ABI 缺口审查、参考项目覆盖对比） | 决定下一步发什么版的人 |
| [`design/`](design/) | 代码怎么分层、模块边界、扩展契约、外部变化的持续监控 | 改代码的人 |
| [`guides/`](guides/) | 怎么用、怎么内嵌、怎么测、怎么在库之上写封装 | 使用者与封装作者 |
| [`ops/`](ops/) | 生成物与运维流程（ABI 时间线、版本与发版指南） | 发版的人 |
| `archive/`（按需新建） | 已被取代的旧文档 | 想追溯历史的人 |

## audits/

| 文档 | 内容 |
|---|---|
| [`abi-gap-audit.md`](audits/abi-gap-audit.md) | C ABI 能力缺口审查（ABI 11 → 14 的收口过程与逐项结论） |
| [`reference-coverage.md`](audits/reference-coverage.md) | 与参考项目 curl-impersonate 的功能覆盖对比（47/48 target、10 个 HTTP/3 指纹、真实缺口） |
| [`2026-12-30-native-test-framework.md`](audits/2026-12-30-native-test-framework.md) | native 层测试框架逐层评估（L1-L8 覆盖与缺口、本轮补的 valgrind 泄漏门禁、仍存在的缺口） |

## design/

| 文档 | 内容 |
|---|---|
| [`architecture.md`](design/architecture.md) | 模块划分、每文件 900 行产品代码预算、唯一允许的模块环、新增代码放哪五条规则 |
| [`provider-protocol.md`](design/provider-protocol.md) | Provider 扩展契约：`FingerprintProvider` 四方法、优先级/遮蔽、记录字段全表、三种数据源 |
| [`extension-watch.md`](design/extension-watch.md) | Chrome 扩展位的持续监控：怎么比对新版本、为什么不能按主版本号推断、什么时候补抓包 |

## guides/

| 文档 | 内容 |
|---|---|
| [`embedding.md`](guides/embedding.md) | 把库内嵌进其它语言的逐语言走查（C/C++/Python/Node/Go/Java/PHP/C#/Swift/Dart/Ruby），每段命令都实跑过 |
| [`native-api.md`](guides/native-api.md) | 逐函数 Native API 参考（**生成物**，由 `tools/render_api_reference.py` 从 `rci.h` 与 `abi-shapes.json` 生成，不要手改） |
| [`wrapper-guide.md`](guides/wrapper-guide.md) | 在本库之上写封装层的指引：路径选择、封装层该加什么、状态放哪、怎么扩 ABI、验收清单 |
| [`testing.md`](guides/testing.md) | 单元测试与覆盖率门禁：怎么跑、分母口径、不可达分支的登记规则 |
| [`version-upgrade.md`](guides/version-upgrade.md) | 基于 GitHub Release 的版本查询、任意版本下载、升级/回退组合、限流与离线镜像兜底 |

## ops/

| 文档 | 内容 |
|---|---|
| [`abi-timeline.md`](ops/abi-timeline.md) | C ABI 时间线（**生成物**，由 `tools/check_abi.py --render-timeline` 从 `abi-lock.json` 生成，不要手改） |
| [`versioning-and-releases.md`](ops/versioning-and-releases.md) | 版本号与发版机制：语义版本 ↔ C ABI 映射、发版 checklist、tag 流程、18 目标资产矩阵、本地预演命令 |
