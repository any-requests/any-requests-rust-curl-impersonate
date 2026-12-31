# 版本升级与回退（基于 GitHub Release）

这个项目不在任何地方自己托管发行物：每个 tag 的 18 个归档就是 GitHub Release 的
附件。所以「检查有没有新版本」「升级到最新」「回退到某个旧版本」都不需要新服务，
只需要两个原语——**查版本**和**按 tag 下载**——再由上层组合。仓库里的
`scripts/release_versions.py` 就是这两个原语，本页说清它怎么用、边界在哪、
以及为什么 C ABI 本身不加这套接口。

## 一、前提：目标机器能连上 GitHub

调用方只需要访问两个地方：

| 用途 | 默认地址 | 可覆盖的环境变量 |
|---|---|---|
| 版本列表、最新版本（JSON） | `https://api.github.com/repos/any-requests/any-requests-rust-curl-impersonate/releases` | `GITHUB_API_URL`（GitHub Enterprise 或 API 镜像） |
| 归档、`SHA256SUMS`（字节） | `https://github.com/any-requests/any-requests-rust-curl-impersonate/releases/download` | `GITHUB_RELEASES_URL` |

内网/Air-gap 机器如果连不上，就只能把发布物搬到镜像目录再离线用（见第五节）；本
仓库没有、也不会自己托管文件。

## 二、两个原语

```bash
python3 -I scripts/release_versions.py list          # 有哪些版本，哪个是最新
python3 -I scripts/release_versions.py latest        # 最新版本是什么，带哪些资产
python3 -I scripts/release_versions.py download --version <tag> [--dest DIR] [--unpack]
```

三个子命令的输出都兼顾人读与脚本读：`list --json`、`latest --json`、
`download --json` 给出稳定字段（`tag`、`published`、`abi`、`archives[].sha256` 等），
上层不需要解析表格。

### 2.1 `list`：可切换的版本全集

```
$ python3 -I scripts/release_versions.py list
tag       version  published  latest archives files sums
v0.7.1    0.7.1    2026-12-31 yes          18    19 yes
v0.7.0    0.7.0    2026-12-29              18    19 yes
v0.6.0    0.6.0    2026-12-27              18    19 yes
v0.5.0    0.5.0    2026-12-09              18    19 yes
v0.4.0    0.4.0    2026-12-02               0     0 NO
v0.3.0    0.3.0    2026-11-26              18    19 yes
v0.2.0    0.2.0    2026-11-25               9    10 yes
v0.1.0    0.1.0    2026-11-11               9    10 yes
```

`version` 列优先取 release notes 里的 `RCI_VERSION`；本仓库的 release notes 由
`generate_release_notes` 生成，只有 changelog 链接，所以这一列实际上是 tag 去掉 `v`
（tag 名与清单版本一一对应）。自定义的 release（notes 里写了 `RCI_VERSION`）仍按
notes 报，tag 不是语义版本的则留 `-`。

- `latest` 列标出会由 `latest` 返回的那一行（GitHub 的 `releases/latest` 不含预发布）。
- `archives` 是该 release 的归档数：v0.1.0/v0.2.0 是 9 个（当时矩阵更小）；
  **v0.4.0 是 0 个**——那次 release 只有说明没有附件，下载它会直接报「没有可用资产」。
  升级前用 `latest --json` 或 `list` 确认目标是可下载的版本，不要盲选。
- `sums` 列显示该 release 是否带 `SHA256SUMS`：没有它 `download` 会拒绝解包。

### 2.2 `latest`：最新版本和资产

```
$ python3 -I scripts/release_versions.py latest --abi
latest    v0.7.1
published 2026-12-31
page      https://github.com/any-requests/any-requests-rust-curl-impersonate/releases/tag/v0.7.1
ABI       14
sums      yes

target                           size      archive
aarch64-apple-darwin               33.4 MB rust-curl-impersonate-ffi-0.7.1-aarch64-apple-darwin.tar.gz
...
```

ABI 不在 release notes 里，而在归档里的 `include/rci.h`（`ABI version N`）。`--abi`
直接从主机目标的归档里读出来，读一次就够——升级前知道 ABI 变不变，决定要不要
重新编译绑定。

**判断「要不要升级」**：拿本地 `<dest>/VERSION`（`download` 写的）和
`latest --json` 的 `tag` 比。不一致就有新版本；`abi` 相同可以直接换库，不同则要
重新编译绑定（语义版本 major 或 ABI 增加）。

### 2.3 `download`：任意标签

```bash
# 本机目标，解包进新目录
python3 -I scripts/release_versions.py download --version 0.7.1 --dest /opt/rci-0.7.1 --unpack

# 原地升级/回退（只替换归档带的文件，`VERSION` 最后写）
python3 -I scripts/release_versions.py download --version 0.6.0 --dest /opt/rci --unpack --keep-old

# 镜像整版（18 个归档 + SHA256SUMS 下载到本地后自建 release 目录）
python3 -I scripts/release_versions.py download --version 0.7.0 --all --dest /srv/rci-mirror
```

- 下载始终先取 `SHA256SUMS`、逐个校验 SHA-256，**只有校验通过才落盘/解包**；
  不一致直接非零退出，`--dest` 不会被创建或替换。
- `--dest` 里会写 `VERSION`（如 `v0.7.1`），这是升级判断的锚点；它在所有文件就位
  之后才写，半截下载不会被当成完成。
- `--keep-old` 用于在同一目录原地换版本：归档里的文件覆盖同名的，目录里其它文件
  保留（回退到旧版本亦如此，旧版本没有的文件不会自动删）。要洁癖就换新目录。
- `--all` 不解析目标，整版归档全下来（自建镜像/私有分发用）。

## 三、两个组合：升级与回退

**升级到最新**（定时任务/启动时跑一次即可）：

```bash
latest=$(python3 -I scripts/release_versions.py latest --json |
         python3 -I -c 'import json,sys;print(json.load(sys.stdin)["tag"])')
current=$(cat /opt/rci/VERSION 2>/dev/null || echo none)
[ "$latest" = "$current" ] || python3 -I scripts/release_versions.py download \
    --version "$latest" --dest /opt/rci --unpack --keep-old
```

`--keep-old` 让升级就地完成：只覆盖归档里带的文件，目录里的其它内容不动。

**回退到指定版本**：`download --version <旧 tag> --dest /opt/rci --unpack --keep-old`。
旧归档一直在 GitHub 上，回退和新版本发布是同一个动作，没有额外机制。

**ABI 是否变化**：升级前后各跑一次 `latest --abi`（下载后也可用 `download --json`
里的 `abi`），相同则绑定的 `.so/.dylib/.dll` 可以直接替换；不同则必须用对应
`rci.h` 重新编译——`rci_version()` 在运行时会返回不一致，绑定按它自检即可。

## 四、限流、私有仓库与镜像

- **匿名调用**：GitHub 对匿名 API 是 60 次/小时/IP，而且是整个出口共享的。CI
  机器或办公室出口经常已经耗尽，此时脚本报 `HTTP 403` 并提示设置 `GITHUB_TOKEN`。
- **`GITHUB_TOKEN` / `GH_TOKEN`**：有 token 时配额是 5000 次/小时，且能看私有仓库。
  脚本自动读取这两个环境变量，不打印、不落盘。
- **GitHub Enterprise**：设 `GITHUB_API_URL=https://ghe.example.com/api/v3`，
  `GITHUB_RELEASES_URL=https://ghe.example.com/<owner>/<repo>/releases/download`。
- **不要用匿名 API 做门禁**：CI 里要么带 token，要么走离线目录。

## 五、离线与镜像兜底

`--release-dir DIR` 让三个子命令完全不碰网络，目录里放 GitHub API 形状的 release JSON
（一个文件一个 release，或一个文件是一个数组），归档放在 `DIR/<tag>/<asset>`（单 release
目录也接受 `DIR/<asset>`）。自建镜像的两个来源：

1. 能从 GitHub 下载的机器：`download --version <tag> --all --dest <dir>`（含校验）后，
   把 `gh api repos/.../releases` 的 JSON 存成 `DIR/<tag>.json`；
2. 完全隔离的机器：把上面的目录整体拷贝过去，`list`/`latest`/`download` 都加上
   `--release-dir DIR` 即可，行为与在线一致。

离线目录只用于「已经有镜像」的场景，不会替你从 GitHub 拉取。

## 六、为什么不给 C ABI 加查询/下载接口

结论：**不加**。`rci_` 函数是 HTTP 客户端的原生接口，它的调用方已经把库加载起来了；
版本管理发生在「库还没装/要换库」之前，和请求无关。把这套逻辑放进 C ABI 会带来三件事：

1. **ABI 膨胀**：`list` 返回的 JSON 结构、`latest` 的资产表、下载的进度与校验都需要
   新导出函数和新的 JSON 形状，每加一个字段就要动 ABI 版本；而这块能力不需要被所有
   调用方链接。
2. **职责错位**：C ABI 的承诺是「一个句柄、一个请求、同步返回、错误进 JSON」，下载
   归档要写文件、解压、校验、原子替换目录，和这个承诺不是一类事。
3. **移动端不可用**：iOS/Android 没有「把 `.so` 换成新的再加载」的常规做法（App
   Store / Play 分发），真正需要换库的场景主要是桌面与服务端，脚本层足够。

需要程序化调用时，直接复用 `scripts/release_versions.py`：
`download --json` 的 `tag`/`abi`/`archives[].sha256` 就是给上层脚本的稳定契约。

## 七、自测（不联网）

```bash
python3 -I scripts/test_release_versions.py
```

测试用本地假 release 目录（真 tarball/zip、真 SHA256SUMS）覆盖 `list`/`latest`/
`download`、校验不匹配、`SHA256SUMS` 缺项、未知版本/目标、`--all`、原地升级与回退；
单个用例约 1.6 秒，不需要网络和 token。
