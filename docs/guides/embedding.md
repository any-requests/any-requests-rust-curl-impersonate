# 把 any-requests-rust-curl-impersonate 内嵌进其它语言

本库的指纹逻辑只有 Rust 这一份实现。其它语言通过一份 **C ABI 共享库**
（或静态库）使用它：一个 `.so` / `.dylib` / `.dll`，加一个 `rci.h`。

- 想直接用 Rust：[README](../../README.md) 里的 `Client` / `Profile`。
- 想看完整函数语义：[bindings/ffi/README.md](../../bindings/ffi/README.md)。
- 想加自己的指纹记录但不发版：[provider-protocol.md](../design/provider-protocol.md)。

本文档回答三件事：**底层到底暴露了哪些函数和签名**、**这些函数返回的 JSON
长什么样**，以及**每种语言怎么把库接进来**。文中「已实测」的说法，都在本机
同一份 ABI 动态库上实际编译并运行过（ABI 11 时逐语言跑通，ABI 12/13 只追加函数与响应键、签名不变，ABI 14 再追加 12 个函数；Python 绑定与 curl_cffi 兼容层在 0.6.0 的 ABI 13 库上、以及本机构建的 ABI 14 库上都已重跑）：C（动态/静态）、C++、Python
（ctypes 封装）、Java（JNA 封装，含 HTTP/3）、Node（koffi）、Go（cgo）、
PHP（FFI）、Ruby（Fiddle）、C#（P/Invoke）、Dart（`dart:ffi`，SDK 3.14.2）。
Swift 与 Android 本机没有对应工具链，那几节按标准写法给出、未实测。

---

## 0. 先回答「封装时怎么知道底层有什么」

C ABI 没有反射，语言侧能知道的信息只有三处，这份文档把三处都写全了：

| 来源 | 位置 | 机器可读？ |
|---|---|---|
| 权威 C 声明 | 归档内 `include/rci.h` | 是（C 语法） |
| 共享库导出表 | `nm -D` / `readelf -s` / `objdump -T` / `dumpbin /exports` | 是（符号名） |
| 各语言声明文件 | 归档内 `python/rci_bindings.py`、`java/.../RciLibrary.java`、`docs/embedding.md` 各节 | 是 |

检查三者是否一致：

```sh
# 头文件里声明的函数，是否每一个都在动态库里导出
grep -oE 'rci_[a-z0-9_]+' include/rci.h | sort -u > /tmp/declared.txt
nm -D --defined-only lib/librust_curl_impersonate_ffi.so \
  | awk '{print $3}' | sort > /tmp/exported.txt
comm -23 /tmp/declared.txt /tmp/exported.txt      # 应为空

# 签名：以头文件为准，Rust 侧每个参数顺序都与它一一对应
sed -n '/^uint32_t rci_version/,/^void rci_string_free/p' include/rci.h
```

Windows 上 `nm` 不一定有，本仓库带 `scripts/peexports.py`，纯 Python 读 PE 导出表；
macOS/iOS 的 `.dylib` GNU `nm` 直接不认，同目录的 `scripts/machoexports.py` 读
Mach-O 的符号表（`LC_SYMTAB`/`LC_DYSYMTAB`），两者都在 Linux 上跑得起来。

### 完整签名从哪来

C ABI 没有反射，语言侧只能从头文件和导出表得到真相。本仓库提供两件工具，
把「头文件是唯一权威」变成可执行的门禁：

**`python/rci_bindings.py` 在加载时直接读 `rci.h`**，把每条 `char *rci_x(...)`
解析成 ctypes 的 `argtypes` / `restype`——头文件新增一条函数，Python 侧不改
代码就跟着出现。解析规则只有两条：`char *` 结果归库所有（用 `c_void_p` 接，
再 `rci_string_free`），`const char *` 结果归调用方（用 `c_char_p` 直接读）。
找不到 `rci.h`（例如只复制了 `.so`）时退回内置的 22 条签名表；
`python/tests/test_rci_bindings.py::test_signatures_match_the_header` 断言
内置表与解析出的头文件逐条相同。

**`tools/gen_signatures.py` 是命令行版，并且是 CI 门禁**：

```sh
python3 -I tools/gen_signatures.py --check  # Java 声明必须与 rci.h 一致（当前 52 条）
python3 -I tools/gen_signatures.py --java   # 打印该 Java 接口方法体
python3 -I tools/gen_signatures.py --go     # 打印一个可编译的 C 声明块（cgo /* */ 里用）
python3 -I tools/gen_signatures.py --list   # 打印全部函数签名与 ABI 版本
```

`--check` 已经接进 CI：头文件加了函数而 Java 封装没跟，构建就红。Java 封装
本身（`java/`）的测试也在 CI 里跑，所以「文档、头文件、封装」三者不会互相
脱节到把下游坑了。`--go` 的输出已实测能被 `cc -Wall -Wextra -Werror` 编译。

---

## 1. 拿到库

从 [Releases](https://github.com/any-requests/any-requests-rust-curl-impersonate/releases)
下载对应平台归档，解压后（`v0.4.0` 起）：

```
include/rci.h              C 头文件（权威声明）
lib/librust_curl_impersonate_ffi.so    动态库（.dylib / .dll）
lib/librust_curl_impersonate_ffi.a     静态库（Windows 上是 .lib）
python/rci_bindings.py    完整 ctypes 封装（Client / Profile / Response 类）
python/demo.py            最小用法示例
java/                     可发布的 JNA 封装（pom.xml + 源码 + 测试）
EMBEDDING.md              本文档
USING_THIS_ARCHIVE.md     归档级说明
README.md                 完整函数表
```

### 支持的平台（18 个）

| 系统 | 架构 | 归档 target |
|---|---|---|
| Linux (glibc) | x86_64 | `x86_64-unknown-linux-gnu` |
| Linux (glibc) | aarch64 | `aarch64-unknown-linux-gnu` |
| Linux (glibc) | armv7 硬浮点 | `armv7-unknown-linux-gnueabihf` |
| Linux (glibc) | i686 | `i686-unknown-linux-gnu` |
| Linux (musl) | x86_64 | `x86_64-unknown-linux-musl` |
| Linux (musl) | aarch64 | `aarch64-unknown-linux-musl` |
| macOS | x86_64 | `x86_64-apple-darwin` |
| macOS | arm64 | `aarch64-apple-darwin` |
| Windows | x86_64 | `x86_64-pc-windows-msvc` |
| Windows | arm64 | `aarch64-pc-windows-msvc` |
| Windows | i686 | `i686-pc-windows-msvc` |
| Android | arm64-v8a | `aarch64-linux-android` |
| Android | armeabi-v7a | `armv7-linux-androideabi` |
| Android | x86_64 | `x86_64-linux-android` |
| Android | x86 | `i686-linux-android` |
| iOS | 真机 arm64 | `aarch64-apple-ios` |
| iOS | 模拟器 arm64 | `aarch64-apple-ios-sim` |
| iOS | 模拟器 x86_64 | `x86_64-apple-ios` |

`armv7-musl` 与 `i686-musl` 不提供：上游 `btls` crate 在 32 位 musl 上无法编译
（把 `i64` 传给 `time_t`）。需要这两个组合时，用对应的 glibc 构建。

### 动态库还是静态库

| | 动态（`.so`/`.dylib`/`.dll`） | 静态（`.a`/`.lib`） |
|---|---|---|
| 分发 | 库文件要和程序一起发 | 链接进程序自己的二进制 |
| 适用 | Python / Node / Java / PHP 等运行时加载 | iOS App、Android App、单文件 CLI、不想附带 .so 的场景 |
| 注意 | 运行时加载器要能找到（rpath / `LD_LIBRARY_PATH` / `DYLD_LIBRARY_PATH` / 与 exe 同目录） | **必须用 C++ 链接器**，见下 |

**静态库依赖 C++ 运行时**（内含 BoringSSL，是 C++）。用 C 源文件时：

```sh
g++ -x c main.c -x none -L lib -l:librust_curl_impersonate_ffi.a \
    -lpthread -ldl -lm -o app
```

或保留 C 编译器并显式加 C++ 运行时：

```sh
cc main.c -L lib -l:librust_curl_impersonate_ffi.a -lstdc++ -lpthread -ldl -lm
```

（Windows MSVC：`cl main.c rust_curl_impersonate_ffi.lib` 即可，MSVC 自带 C++ 运行时。）

**动态库同样依赖 `libstdc++` / `libgcc_s`**，Linux 极简镜像（如 `scratch`、
无 C++ 运行时的 alpine）要么装 `libstdc++`，要么改用静态库。

---

## 2. native API 全表

ABI 版本 **14**，`rci_version()` 返回它。共 **73 个函数**，全部 `extern "C"`，
逐函数的完整参考（原型、所有权、`options_json` 键、回调 typedef、返回 JSON 键）
见 [native-api.md](native-api.md)；下表是快速摘要，
签名以 `rci.h` 为准。v1 的全部签名和 JSON 字段在 v2 里保持不变。

下表的「引入」一列是每个函数进入公共契约的 ABI 版本（与 `rci.h` 的
`@since` 标记一一对应，完整日期见 [abi-timeline.md](../ops/abi-timeline.md)）；
「所有权」一列是封装时最容易出错的地方：

| 引入 | 种类 | 签名 | 返回 | 所有权 |
|---|---|---|---|---|
| ABI 1 | 值 | `uint32_t rci_version(void)` | `2` | 无 |
| ABI 2 | 字符串 | `char *rci_targets(void)` | JSON 字符串数组，48 个预设名 | 库持有，`rci_string_free` |
| ABI 2 | 字符串 | `char *rci_profiles(void)` | JSON 字符串数组，预置 + 库记录全部名字 | 库持有 |
| ABI 2 | 字符串 | `char *rci_profile_info(const char *name)` | JSON 对象或 `{"error"}` | 库持有 |
| ABI 1 | 句柄 | `RciClient *rci_client_new(const char *profile)` | 句柄或 `NULL` | 调用方持有，`rci_client_free` |
| ABI 2 | 句柄 | `RciClient *rci_client_new_with_options(const char *profile, const char *options_json)` | 同上 | 同上 |
| ABI 1 | 无 | `void rci_client_free(RciClient *h)` | — | 传入 `NULL` 无害 |
| ABI 2 | 字符串 | `char *rci_client_profile(RciClient *h)` | 预设名字符串（裸串，非 JSON） | 库持有 |
| ABI 1 | 字符串 | `char *rci_request(RciClient *h, const char *method, const char *url, const uint8_t *body, size_t body_len)` | 响应 JSON | 库持有 |
| ABI 2 | 字符串 | `char *rci_request_with(RciClient *h, const char *method, const char *url, const char *headers_json, const char *body)` | 响应 JSON | 库持有 |
| ABI 4 | 字符串 | `char *rci_request_with_options(RciClient *h, const char *method, const char *url, const char *options_json)` | 响应 JSON + ok/reason/elapsed_ms/sizes | 库持有 |
| ABI 5 | 字符串 | `char *rci_request_upload(RciClient *h, const char *method, const char *url, const char *options_json, RciReadCallback read, void *userdata)` | 响应 JSON，body 由回调按块提供 | 库持有 |
| ABI 5 | 句柄 | `RciRequestJob *rci_request_start(RciClient *h, const char *method, const char *url, const char *options_json)` | job 或 `NULL` | 调用方，`rci_request_job_free` |
| ABI 5 | 字符串 | `char *rci_request_poll(RciRequestJob *job)` | 运行中返回 `NULL`，完成后返回响应 JSON | 库持有 |
| ABI 5 | 无 | `void rci_request_job_free(RciRequestJob *job)` | — | 传入 `NULL` 无害；运行中释放只是分离 |
| ABI 1 | 字符串 | `char *rci_get(const char *profile, const char *url)` | 响应 JSON（一次性建/发/释） | 库持有 |
| ABI 2 | 字符串 | `char *rci_http3_get(const char *profile, const char *addr, const char *host, const char *path)` | 响应 JSON | 库持有 |
| ABI 2 | 字符串 | `char *rci_client_last_headers(RciClient *h)` | JSON `[名,值]` 数组 | 库持有 |
| ABI 2 | 字符串 | `char *rci_client_activity(RciClient *h)` | JSON 对象 | 库持有 |
| ABI 4 | 字符串 | `char *rci_client_cookies(RciClient *h)` | JSON `{"cookies":[{name,value,domain,path,secure,http_only,expires}]}` | 库持有 |
| ABI 2 | 字符串 | `char *rci_load_fingerprints(const char *json)` | `"{}"` 或 `{"error"}` | 库持有 |
| ABI 1 | 字符串 | `const char *rci_last_error(void)` | 线程最近错误串 | 库持有，**不要释放** |
| ABI 1 | 无 | `void rci_string_free(char *text)` | — | 传入 `NULL` 无害 |

所有 `char *` 返回值**都由库分配**，必须且只能用 `rci_string_free()` 释放；
`rci_request` 等查询函数**不返回 `NULL`**（出错也返回 `{"error":...}` JSON），
只有 `rci_client_new*` 失败时返回 `NULL`，原因读 `rci_last_error()`。

`rci_last_error()` 是**线程局部**的：它只记录「建句柄失败」这一件事，
发出请求失败不会更新它（请求失败看返回的 `error` 字段）。

### 2.1 建客户端的选项（`options_json`）

全部可选，**未知键会报错**（`deny_unknown_fields`），键名拼错会失败而不是被忽略：

```json
{
  "timeout_ms": 30000,
  "proxy": "socks5://127.0.0.1:1080",
  "proxy_auth": ["user", "pass"],
  "follow_redirects": true,
  "follow_safe": false,
  "pool_max_idle_per_host": 4,
  "headers": [["accept-language", "zh-CN"]],
  "split_cookies": false,
  "http1_only": false
}
```

| 键 | 类型 | 默认 | 语义（已实测） |
|---|---|---|---|
| `timeout_ms` | 整数 | `30000` | 整个请求的总超时 |
| `proxy` | 字符串 | 无 | `http://`、`https://`、`socks5://`、`socks5h://` |
| `proxies` | 对象 | 无 | 按 scheme/主机选代理（curl_cffi 的 `proxies=`）：`{"http":…,"https":…,"all":…,"https://host":…}`，先取 URL scheme 的条目、再退回 `all`，主机专属条目最高优先；不能与 `proxy` 同用 |
| `proxy_auth` | `["user","pass"]` | 无 | 所选代理的 Basic 认证（curl_cffi 的 `proxy_auth=`）；代理 URL 里的 userinfo 同样可用 |
| `follow_redirects` | 布尔 | `true` | 是否跟随重定向；`false` 原样返回第一个 3xx（与 curl_cffi 的 `allow_redirects=True` 一致）。这是 ABI 4 的行为变化：按 ABI 3 写的封装若要旧的"返回 3xx"，必须显式设 `false` |
| `follow_safe` | 布尔 | `false` | 跟随重定向时，`true` 拒绝解析到环回/私网/链路本地的目标；解析用的是句柄自己的 `dns=`/`doh_url=` 解析器，而非系统解析器 |
| `max_redirects` | 整数 | `30` | 跟随链的跳数上限 |
| `default_encoding` | 字符串 | `utf-8` | 响应没有 Content-Type charset 时 `text`/`encoding` 用的编码 |
| `cache` | 布尔 / 整数 / 对象 | 关 | 响应缓存：`true` 为 1 秒 TTL，整数为秒数（`0` 永不过期），对象可设 `expires_seconds`/`methods`/`ignored`/`max_entries` |
| `dns` | 字符串或字符串数组 | 系统解析器 | 自定义 DNS 服务器（`ip` 或 `ip:port`） |
| `doh_url` | 字符串 | 无 | DNS-over-HTTPS 端点，只接受 `https://`，优先于 `dns` |
| `debug` | 布尔 | `false` | 在响应 `debug` 数组里记录 `>`/`<`/`*` 轨迹 |
| `curl_options` | 对象 `{数字码: 值}` | `{}` | 数字 `CURLOPT_*` 码映射到具名选项；不支持的码报错 |
| `perk` | 字符串 | 无 | curl_cffi 的 `settings\|pseudo_order\|quic_transport_parameters`，展开成 HTTP/3 的三个设置 |
| `pool_max_idle_per_host` | 整数 | 无 | 连接池空闲上限 |
| `headers` | `[["名","值"],…]` 或对象 | `[]` | 加到每个请求；同名替换预设默认头，空值抑制该头；ABI 11 起对象/dict 形态也可 |
| `split_cookies` | 布尔 | 无 | HTTP/2 里每个 cookie 一条 `Cookie` 头 |
| `http1_only` | 布尔 | 无 | 强制 HTTP/1.1 |

`NULL`、`""`、`"{}"`、纯空白都表示「用默认」。实测两处容易踩的行为：

```text
{"headers":[["accept-language","zh-CN"]]}  → 只是替换预设的 accept-language
{"headers":[["user-agent",""]]}            → user-agent 被抑制，预设其余头保留
{"headers":[["x-test","1"],["x-test","2"]]}→ 同名后出现的值生效（x-test: 2）
```

### 2.1b `rci_request_with_options` 的逐请求选项

`options_json` 的键都可选，未知键报错；这是 curl_cffi 里 `params=`、`json=`、
`files=`/`auth=`、逐请求 `timeout=`/`allow_redirects=`/`http3` 的等价物：

| 键 | 类型 | 语义 |
|---|---|---|
| `headers` | `[["名","值"],…]` 或对象 | 本次请求的头（ABI 11 起对象形态也可） |
| `body` / `body_hex` | 字符串 / 布尔 | 文本 body；`body_hex:true` 时按十六进制解成字节 |
| `params` | `[["k","v"],…]` 或对象 | 追加到 URL 查询串（`+` 表示空格，其余百分号编码）；ABI 11 起对象形态也可 |
| `json` | 任意 JSON | 序列化成 body，并带 `Content-Type: application/json` |
| `form` | `[["k","v"],…]` 或对象 | 表单 body，并带 `Content-Type: application/x-www-form-urlencoded`；ABI 11 起对象形态也可 |
| `auth` | `["user","pass"]` | `Authorization: Basic …` |
| `cookies` | `[["名","值"],…]` 或对象 | 本次请求的 cookie，叠加在句柄 jar 之上（同名覆盖，jar 本身不变）；ABI 11 起对象形态也可 |
| `discard_cookies` | 布尔 | 本次请求记录 `Set-Cookie` 但不入 jar（派生连接器） |
| `timeout_ms` | 整数 | 本次请求超时 |
| `allow_redirects` | 布尔、`"safe"` 或 `CurlFollow` 数字 | `true`/`false` 覆盖句柄的跟随策略；`"safe"` 仅 GET/HEAD 跟随；ABI 11 起也接受 curl 的 1/2/3/4 数字 |
| `max_redirects` | 整数 | 本次重定向上限；与 `allow_redirects` 同时给出时以它为准 |
| `http1_only` | 布尔 | 本次请求强制 HTTP/1.1（按请求的版本字段生效，不重建客户端） |
| `accept_encoding` | 字符串 | 覆盖本次的 `Accept-Encoding` |
| `http3` | 对象 `{addr,host,path}` | 用 HTTP/3 发；支持任意 method、`headers`（`null` 删除预设头）、`body`/`json`/`form`、`cookies`、`auth`；multipart `files` 与逐请求 `ech_config` 报错 |
| `proxy` / `proxies` | 字符串 / 对象 | 本次请求的代理；`proxies` 按 scheme 选且**替换**句柄的映射，不能与 `proxy` 同用 |
| `proxy_auth` | `["user","pass"]` | 本次代理的 Basic 认证；不设则沿用句柄的 |
| `interface` | 字符串 | 本次请求的出口网卡 |
| `verify` / `default_headers` | 布尔 | 本次请求关闭证书校验（派生连接器）/ `base_headers` 的 curl_cffi 名字 |
| `impersonate` | 字符串 | 本次请求换成另一条 profile（派生连接器，仍共享 cookie 与重定向日志） |
| `akamai` / `perk` | 字符串 | 本次请求的 Akamai h2 串 / perk h3 串（`settings\|pseudo_order\|quic_transport_parameters`） |
| `dns` / `doh_url` | 字符串 / 字符串 | 本次请求的 DNS 服务器 / DoH 端点（派生连接器，仍共享 cookie 与重定向日志） |
| `cert_pem_base64` + `key_pem_base64` / `pkcs12_base64` + `pkcs12_password` | 字符串 | 本次请求的客户端证书（PEM+PKCS#8，或 PKCS#12） |
| `default_encoding` | 字符串 | 本次响应的默认编码 |
| `debug` | 布尔 | 本次响应记录轨迹 |
| `curl_infos` | 整数数组 | 要放进 `infos` 的 `CURLINFO_*` 码；不支持的码报错 |
| `curl_options` | 对象 | 本次请求的数字 `CURLOPT_*` 码 |

### 2.1c curl_cffi 参数形状（ABI 10/11）

句柄和逐请求的 `options_json` 都接受 `requests` 形状的 curl_cffi 参数，**不必**在
每种语言绑定里各自翻译一遍：

- 顶层键直接可用（不必包 `curl_cffi`）：`timeout`（秒，或 `[connect, read]` 对）、
  `cert`（路径或 `[cert, key]` 路径对）、`verify`（布尔或 CA 路径）、
  `allow_redirects`/`follow`（布尔、名字或 curl 的 `CurlFollow` 数字）、`extra_fp`
  （curl_cffi 的 `ExtraFingerprints` 字段名）、`base_url`、`proxy`/`proxies`/`proxy_auth`；
  句柄上再加 `trust_env`（`false` → `no_system_proxy`）、`retry`（整数或
  `{count, delay, jitter, backoff}` 对象）、`allow_redirects`。
- 或把整组塞进 `"curl_cffi": {...}`，展开到同样的键；显式顶层键覆盖展开结果。
- `files` 接受 curl_cffi 的 `{"name": [file_name, bytes]}` / `(file_name, mime, bytes)`，
  也接受 ABI 的 `[name, base64value, [file_name, mime]]` 三元组。
- `http_version` 接受 curl 的 `CURL_HTTP_VERSION_*` 数字；`"v3"`（同 curl 的
  `CURL_HTTP_VERSION_V3`）在没有 QUIC 对端时回退到句柄的 HTTP/2 或 1.1 路径，
  `"v3only"` 不回退。

响应对象在 `rci_request` 的形状上多出 `ok`、`reason`、`elapsed_ms`、
`download_size`、`upload_size`、`header_size`、`response_size`、
`redirect_count`、`primary_ip`/`primary_port`、`local_ip`/`local_port`，
以及 `request`、`request_size`、`redirect_url`、`text`、`encoding`、`cached`、
`infos`、`debug`（含义见 `docs/native-api.md` 的 `rci_request` 表）。

### 2.2 `rci_profile_info` 的 JSON 对象

```json
{
  "name": "go1.26",
  "wire": "go1.26",
  "family": "go",
  "platform": "linux",
  "fidelity": "close",
  "deviation": "BoringSSL always sends the TLS 1.3 cipher suites before …",
  "http1_only": false,
  "has_http3": false,
  "source": "tls.peet.ws capture, tools/capture/raw/go1.26.json"
}
```

- `wire`：实际发出的线路参数来自哪个预置（别名会指向基座）。
- `fidelity`：`"exact"` / `"close"` / `"partial"` / `null`（内置预设为 `null`）。
- `deviation`：抓包里发不出来的字段说明，用 `; ` 连接成一条字符串，没有则 `null`。
- `has_http3`：该 profile 有没有 QUIC 配置，决定 `rci_http3_get` 能否用。
- 未知名字返回 `{"error":"unknown profile <name>"}`。

实测值：`chrome150` → `has_http3: true`、`fidelity: null`；`go1.26` → `has_http3:
false`、`fidelity: "close"`。

### 2.3 响应 JSON

```json
{
  "status": 200,
  "version": "HTTP/2.0",
  "url": "https://example.com/",
  "headers": [["content-type", "text/html"], ["server", "nginx"]],
  "body": "<内容>",
  "body_is_text": true
}
```

- `version`：`"HTTP/0.9"` / `"HTTP/1.0"` / `"HTTP/1.1"` / `"HTTP/2.0"` /
  `"HTTP/3.0"`，其它为 `"unknown"`。
- `url`：经过重定向后的最终地址。
- `headers`：保持到达顺序的 `[名, 值]` 数组；HTTP/2 的同名多值也在这里逐条列出。
- `body_is_text: true` 时 `body` 是 UTF-8 文本；`false` 时 `body` 是**小写十六进制**，
  解成字节即可（这样二进制内容不会被截断或损坏）。
- 失败：`{"error":"..."}`。

`rci_http3_get` 的 `addr` 是 `"ip:port"`（也可以是主机名，会先解析），
`host` 是 SNI 与 `:authority`，`path` 是请求路径。HTTP/3 响应体遵循同一文本/十六进制规则。

HTTP/3 的代理只支持 SOCKS5（QUIC 需要 UDP，走 UDP ASSOCIATE），且代理主机必须是
IP：句柄的 `proxy`、句柄 `proxies` 的选择结果、逐请求的 `proxy`/`proxies` 都会应用；
`http://`/`https://` 代理会明确报错而不是被静默忽略，`proxy_auth` 与 SOCKS URL 里的
userinfo 也会报错（UDP ASSOCIATE 的握手是 no-auth）。

### 2.4 句柄内省

| 函数 | 返回 |
|---|---|
| `char *rci_client_last_headers(h)` | 最近一次响应的头，JSON `[名,值]` 数组；未发过请求时是 `[]` |
| `char *rci_client_activity(h)` | `{"cookies":["SET\t…"],"redirects":["302\t…"]}` |

实测：新建句柄后 `last_headers` 是 `[]`、`activity` 是 `{"cookies":[],"redirects":[]}`；
跟随过的每一跳都会写进 `redirects`（默认即跟随；`follow_redirects: false` 时为空）。

### 2.5 运行时加指纹记录

| 函数 | 说明 |
|---|---|
| `char *rci_load_fingerprints(const char *json)` | 把一份库 schema 的 JSON 文档注册进当前进程 |

文档是 `{...}` 单条、`[...]` 列表、或 `{"fingerprints":[...]}` 包装（schema 见
[provider-protocol.md](../design/provider-protocol.md)）。注册后新名字立刻能用于
`rci_client_new`；与内置记录同名时覆盖内置的那条（本进程内，优先级 user=100）。
文档先整体校验再接纳，坏的一份整份拒绝。成功返回 `"{}"`，失败 `{"error":"…"}`。

实测（`goal-evidence/cloud-library.json`）：

```text
注册前 go1.26 source = "tls.peet.ws capture, tools/capture/raw/go1.26.json"
注册后 go1.26 source = "cloud.acme.example/fingerprints, overrides built-in go1.26 until unregistered"
新记录 cloud_premium → wire=chrome150, fidelity=exact
```

---

## 2.6 现成封装一览（不需要自己写）

归档里除了 Python 和 Java，还带 Go、Node、PHP、C++、Ruby、C#、Dart 七套封装，每个都有测试与 README：

| 语言 | 位置 | 测试 | 读懂它的入口 |
|---|---|---|---|
| Python | `python/rci_bindings.py` | 41 项 | `python/tests/test_rci_bindings.py` |
| Java | `java/`（Maven + JNA） | 22 项 | `java/README.md` |
| Go | `go/` | 16 项 | `bindings/ffi/go/README.md` |
| Node | `node/rci.js` + koffi | 17 项 | `bindings/ffi/node/README.md` |
| PHP | `php/rci.php` | 38 项 | `bindings/ffi/php/README.md` |
| C++ | `include/rci.hpp`（仓库里是 `bindings/ffi/c/`） | 42 项 | `bindings/ffi/c/README.md` |
| Ruby | `ruby/rci.rb`（Fiddle，标准库） | 44 项 | `bindings/ffi/ruby/README.md` |
| C# / .NET | `csharp/Rci.cs`（P/Invoke） | 46 项 | `bindings/ffi/csharp/README.md` |
| Dart | `dart/lib/rci.dart`（dart:ffi） | 40 项 | `bindings/ffi/dart/README.md` |

每个封装都做同样的四件事：释放所有 `char *`、把 `{"error": ...}` 变成异常、
非 UTF-8 身体解十六进制、把句柄生命周期绑到语言的作用域；选项名用类型或白名单
表达，未知键在调用库之前就被拒。语言侧的差异只剩 FFI 层本身。

离线测试服务器（`python/testserver.py`，skill 里是 `local_echo_server.py`）提供
`/`、`/index.html`、`/redirect`、`/echo`（GET 与 POST）、`/cookie`（两条
`Set-Cookie`）、`/rci-smoke.bin`，足以验证请求路径、头合并、重定向策略、cookie
罐与二进制解码。

## 3. Python

归档里的 `python/rci_bindings.py` 是完整封装：`Library`（加载 + 按 `rci.h`
声明签名）、`Profile`（元数据）、`Client`（上下文管理器）、`Response`（
`text` / `content` / `headers` / `status`）、`load_fingerprints`。
可直接复制进项目，`demo.py` 是最小用法。

### 3.1 装进你自己的项目

```python
# myapp/http.py
from rci_bindings import Client          # 把 rci_bindings.py 放进包里

with Client("chrome150", timeout_ms=10_000) as client:
    reply = client.get("https://tls.peet.ws/api/all")
    print(reply.status, reply.version, reply.header("server"))
    if reply.body_is_text:
        print(reply.text[:200])
    else:
        print(len(reply.content), "bytes")   # 二进制 body 自动解十六进制
```

库文件位置：默认按 `lib/` 旁边找，可用 `Library(path=...)` 或环境变量
`RCI_LIB` 指向任意路径（发布包里放在 `python/` 同级即可）。

`Client.request(method, url, headers=..., body=...)` 会按参数挑 ABI 函数：
有逐请求头或有字符串 body 时走 `rci_request_with`，否则走长度分隔的
`rci_request`。ABI 里没有「逐请求头 + 二进制 body」这个组合，所以 Python 层
对这种组合直接报 `ValueError`，而不是悄悄丢掉 body。

### 3.2 不用封装、只用 ctypes 的最小写法

```python
import ctypes, json

lib = ctypes.CDLL("./lib/librust_curl_impersonate_ffi.so")
lib.rci_get.argtypes = [ctypes.c_char_p, ctypes.c_char_p]
lib.rci_get.restype = ctypes.c_void_p          # 不是 c_char_p！
lib.rci_string_free.argtypes = [ctypes.c_void_p]

p = lib.rci_get(b"chrome150", b"https://example.com")
reply = json.loads(ctypes.string_at(p).decode())
lib.rci_string_free(p)
print(reply["status"], reply["version"])
```

要点：

- `restype` 必须是 `c_void_p`。写成 `c_char_p` 会让 ctypes 先复制再丢掉原始指针，
  再调 `rci_string_free` 就是释放野指针。
- `rci_last_error` 返回 `const char*`，用 `c_char_p` 是对的（不释放）。
- 二进制 body：`bytes.fromhex(reply["body"])`，仅当 `body_is_text` 为 `False`。

---

## 4. Java / Kotlin

归档里的 `java/` 是一份**可直接 `mvn package` 的 JNA 封装**：`RciLibrary`
`RciLibrary` 接口声明 73 个函数，`RustCurlImpersonate` 门面类包出
`Profile` / `Settings` / `Client` / `Response`，并带 23 个 JUnit 测试（对本地
测试服务器跑 HTTP/1.x 与 HTTP/2 请求，另有一条真实 HTTP/3 用例）。

### 4.1 Maven 依赖

```xml
<dependency>
  <groupId>net.java.dev.jna</groupId>
  <artifactId>jna</artifactId>
  <version>5.17.0</version>
</dependency>
```

### 4.2 关键约定

> 为什么用 JNA 而不是 Panama（FFM API）：Panama 在 JDK 21 是 preview，
> JDK 22+ 才正式，且要求调用方 `--enable-preview`/`--enable-native-access`。
> JNA 在 JDK 8–25 上没这类限制，所以封装默认用它。需要 Panama 时见 §4.4。

```java
import com.sun.jna.Library;
import com.sun.jna.Native;
import com.sun.jna.Pointer;

public interface RciLibrary extends Library {
    RciLibrary INSTANCE = Native.load("rust_curl_impersonate_ffi", RciLibrary.class);

    int rci_version();
    Pointer rci_targets();                 // 返回值声明成 Pointer！
    Pointer rci_get(String profile, String url);
    void rci_string_free(Pointer text);
}
```

- 返回 `char*` 的函数在 Java 侧一律声明成 **`Pointer`**，自己 `getString` 后
  `rci_string_free`。声明成 `String` 会让 JNA 自动转换并丢掉原始指针，再释放就崩。
- 句柄声明成 `Pointer`（`RciClient` 在 C 里是 opaque struct）。
- 字符串参数用 `String` 即可，JNA 会做 UTF-8 转换；`body_len` 用 `long`（size_t，64 位）。
- `rci_last_error` 声明成 `String` 是**安全**的——它不归调用方释放，JNA 直接拷贝文本。

### 4.3 用法

```java
try (RustCurlImpersonate.Client client = RustCurlImpersonate.client("chrome150")) {
    RustCurlImpersonate.Response r = client.get("https://tls.peet.ws/api/all");
    System.out.println(r.status() + " " + r.version());
    System.out.println(r.bodyText().substring(0, 200));
}
```

`Settings` 是同一组选项的类型化写法（未知字段由库拒绝）。`Response` 的
`content()` 自动把二进制 body 的十六进制解回字节；`header(name)` 大小写不敏感；
`Client.activity()` 返回 cookie 变更与重定向历史。

### 4.4 可选：JDK 22+ 的 Panama

如果项目已经统一到 Panama，函数签名可写成：

```java
MethodHandle rciGet = linker.downcallHandle(
    SymbolLookup.loaderLookup().find("rci_get").orElseThrow(),
    FunctionDescriptor.of(ValueLayout.ADDRESS, ValueLayout.ADDRESS, ValueLayout.ADDRESS));
// 调用后拿到 MemorySegment，读 UTF-8，再调 rci_string_free(segment)
```

要点与 JNA 一致：返回值当地址处理，释放走 `rci_string_free`。

### 4.5 Android / Kotlin

- `.so` 放 `src/main/jniLibs/<abi>/librust_curl_impersonate_ffi.so`，
  JNA 在 Android 上同样可用（`Native.load` 会自动从 `jniLibs` 找）。
  Android 共享库运行时需要 NDK 的 `libc++_shared.so`。
- 更常见的是走 NDK C++ + JNI：include `rci.h`，在 `.cpp` 里调 73 个函数，
  Kotlin 侧只面对你写的 `external fun`。静态库则不必带 `libc++_shared.so`。

---

## 5. 其它语言

C、C++、Node、Go、PHP、Ruby、C#（.NET 8）、Java 这几节已实测；Swift、Android
与 Dart 本机没有工具链（Dart 的测试只做过静态核对），命令按公开工具链的标准
写法给出，接进来之前先按 §8 跑一次自检。

实测方式：`main.c` 用 `gcc` 动态链接、`g++ -x c` 与 `cc … -lstdc++` 两种静态
链接都跑通（均输出 `abi 2` 与 200）；`main.cpp` 用 `g++` 跑通；Go 经 cgo、
Node 经 koffi、PHP 经 FFI 各返回 HTTP/1.1 200。

### 5.1 C

```c
#include <stdio.h>
#include "rci.h"

int main(void) {
    printf("abi %u\n", rci_version());

    RciClient *c = rci_client_new("chrome150");
    if (!c) { printf("err: %s\n", rci_last_error()); return 1; }

    char *r = rci_request_with(c, "GET", "https://example.com",
                               "[ [\"accept-language\",\"zh-CN\"] ]", NULL);
    printf("%.200s\n", r);      /* {"status":200,…} */
    rci_string_free(r);
    rci_client_free(c);
    return 0;
}
```

```sh
gcc -I include main.c -L lib -lrust_curl_impersonate_ffi \
    -Wl,-rpath,'$ORIGIN/lib' -o app
```

### 5.2 C++

```cpp
#include <cstdio>
#include "rci.h"

int main() {
    char *p = rci_profiles();
    std::printf("%.60s…\n", p);
    rci_string_free(p);
}
```

```sh
g++ -I include main.cpp -L lib -lrust_curl_impersonate_ffi \
    -Wl,-rpath,'$ORIGIN/lib' -o app
```

### 5.3 Node.js（koffi）

```js
import koffi from "koffi";

const lib = koffi.load("./lib/librust_curl_impersonate_ffi.so");
const rci_get = lib.func("void *rci_get(const char *profile, const char *url)");
const rci_string_free = lib.func("void rci_string_free(void *p)");

const p = rci_get("chrome150", "https://example.com");
const reply = JSON.parse(koffi.decode(p, "char", -1));
rci_string_free(p);
console.log(reply.status, reply.version, reply.headers.length);
```

要点：返回值声明成 `void *`，koffi 就不会把它当字符串接管所有权。`ffi-napi` 同理。

### 5.4 Go（cgo）

```go
package main

/*
#cgo LDFLAGS: -L./lib -lrust_curl_impersonate_ffi -Wl,-rpath,${SRCDIR}/lib
#include <stdint.h>
#include <stdlib.h>
extern uint32_t rci_version(void);
extern char *rci_get(const char *profile, const char *url);
extern void rci_string_free(char *text);
*/
import "C"

import (
	"encoding/json"
	"fmt"
	"unsafe"
)

func main() {
	fmt.Println("abi", uint32(C.rci_version()))

	profile := C.CString("chrome150")
	url := C.CString("https://example.com")
	defer C.free(unsafe.Pointer(profile))
	defer C.free(unsafe.Pointer(url))

	out := C.rci_get(profile, url)
	defer C.rci_string_free(out)

	var reply map[string]any
	json.Unmarshal([]byte(C.GoString(out)), &reply)
	fmt.Println(reply["status"], reply["version"])
}
```

要点：`C.CString` 出来的要 `C.free`；库返回的要 `rci_string_free`，用 `defer` 漏不掉。

### 5.5 PHP（FFI，7.4+）

```php
<?php
$h = FFI::cdef("
typedef struct RciClient RciClient;
uint32_t rci_version(void);
char *rci_profile_info(const char *profile);
char *rci_get(const char *profile, const char *url);
void rci_string_free(char *text);
", "./lib/librust_curl_impersonate_ffi.so");

echo "abi ", $h->rci_version(), "\n";
$p = $h->rci_get("chrome150", "https://example.com");
echo substr(FFI::string($p), 0, 200), "\n";
$h->rci_string_free($p);
```

要点：PHP 的 `FFI::cdef` 解析不了 `rci.h` 里的注释与 `#include`，所以内联一份
精简声明（函数名与参数类型必须与 `rci.h` 一致）。

### 5.6 C#

```csharp
[DllImport("rust_curl_impersonate_ffi")]
static extern IntPtr rci_get([MarshalAs(UnmanagedType.LPUTF8Str)] string profile,
                             [MarshalAs(UnmanagedType.LPUTF8Str)] string url);

[DllImport("rust_curl_impersonate_ffi")]
static extern void rci_string_free(IntPtr text);
```

返回 `IntPtr`，再 `Marshal.PtrToStringUTF8`，最后 `rci_string_free`。
Windows 默认按 ANSI 转换，所以要显式 `LPUTF8Str`——`rci.h` 的字符串全是 UTF-8。

### 5.7 Swift（iOS/macOS）

链接静态库 `.a`，在 bridging header 里 `#import "rci.h"` 之后直接用
`rci_client_new` 等函数（Swift 会自动导入 `extern "C"` 声明）。iOS 必须用 `.a`，
App Store 不收随包动态库。返回的 `UnsafeMutablePointer<CChar>` 用完调
`rci_string_free`。

### 5.8 Python：一行 import 的 curl_cffi 兼容层

已经在用 `curl_cffi` 的项目，不必改代码。把归档的 `python/`（或仓库的
`bindings/ffi/python/`）放进 `PYTHONPATH`，让里面的 `curl_cffi` 包排在真正的
curl_cffi 前面即可：

```sh
export PYTHONPATH=/path/to/archive/python
```

```python
from curl_cffi import requests          # 解析到这个项目的兼容层

s = requests.Session(impersonate="chrome150")
r = s.get("https://tls.peet.ws/api/all", params={"a": "1"}, timeout=20)
print(r.status_code, r.http_version, r.headers["content-type"], r.json()["tls"]["ja4"])
```

兼容层重新实现了 curl_cffi 的那一层 API，指数字节仍由本项目的指纹与 HTTP 栈发出：

- `Session` / `AsyncSession`：`impersonate=`、`headers`、`cookies`、`auth`、
  `params`、`proxies`/`proxy`/`proxy_auth`、`verify`（bool 或 CA 路径）、
  `cert`（路径或 `(cert, key)`）、`timeout`（秒或 `(连接, 读取)`）、
  `allow_redirects`（含 `CurlFollow`）、`max_redirects`、`retry`（int 或
  `RetryStrategy`）、`ja3`/`akamai`/`perk`、`extra_fp`、`default_headers`、
  `default_encoding`、`curl_options`/`curl_infos`、`http_version`
  （`CurlHttpVersion` 或 `"v1"`/`"v2"`/`"v3"`）、`interface`、`discard_cookies`、
  `base_url`、`trust_env`。请求方法另收 `data=`（dict/str/bytes）、`json=`、
  `files=`（dict）、`stream=`、`content=`。
- `Response`：`status_code`、`url`、`content`、`text`、`encoding`/`charset`、
  `json()`、`headers`（大小写不敏感 multi-dict，含 `get_list`）、
  `cookies`、`reason`、`ok`、`elapsed`（`timedelta`）、`http_version`
  （libcurl 的 `2`/`3` 数值）、`history`、`redirect_url`、`primary_ip/port`、
  `local_ip/port`、`download_size`/`upload_size`/`header_size`/`request_size`/
  `response_size`、`request`、`infos`、`iter_content`、`iter_lines`、
  `raise_for_status`、`is_redirect`、`bool()`。
- `Headers`、`Cookies`（含 `get`/`set`/`delete`/`clear`/`get_dict`）、
  `WebSocket`/`AsyncWebSocket`（`send`/`send_str`/`send_bytes`/`send_json`/
  `recv`/`recv_str`/`recv_json`/`ping`/`close`/`run_forever`）。
- 异常体系：`RequestException` 及其子类（`Timeout`、`ConnectTimeout`、
  `ReadTimeout`、`ConnectionError`、`DNSError`、`ProxyError`、`SSLError`、
  `CertificateVerifyError`、`HTTPError`、`IncompleteRead`、`TooManyRedirects`、
  `InvalidURL`、`InvalidSchema`、`CookieConflict`、`SessionClosed` …），
  `curl_cffi.exceptions`、`curl_cffi.requests.exceptions`、
  `curl_cffi.requests.errors` 三个路径是同一个类。
- `CurlHttpVersion`、`CurlFollow`、`BrowserType`、`is_pro()`、
  `config_warnings()`、模块级 `get`/`post`/`put`/`patch`/`delete`/`head`/
  `options`/`request`。

异常类型不是猜的：ABI 的每个错误对象现在带 `kind`
（`timeout`/`connection`/`dns`/`proxy`/`ssl`/`too_many_redirects`/
`incomplete_read`/`content_decoding`/`invalid_url`/`invalid_schema`/
`invalid`/`request`/`other`，见 `rci.h`），兼容层把 `kind` 映射到上面的类；
其他语言绑定也能用同一个字段做同样的事。

已知的不同（不影响迁移，写清楚以免误解）：

- `response.history` 本项目的 ABI 有逐响应数据，curl_cffi 0.15.0 本身返回 `[]`；
  这里**多**给了。
- 低层 `Curl`/`CurlM`/`CurlMime`/`CurlShare` 与全量 `CurlOpt` 枚举没有（本项目
  不链接 libcurl）；`curl_options`/`curl_infos` 接受文档化的数字子集。
- `params=` 里 dict/bool 值按 `str()` 编码，curl_cffi 会 `json.dumps`；`files=`
  的 dict 形态已翻译成 ABI 需要的 base64 三态。
- 低层 `Curl`/`AsyncCurl` 构造会抛出 `NotImplementedError`（本项目不链接
  libcurl），不是静默假对象；`CurlOpt`/`CurlInfo`/`CurlECode`/`CurlWsFlag`
  提供枚举名，`CurlSslVersion` 同 curl_cffi 的位值。

覆盖到什么程度：用 ``dir()`` 逐类比对 curl_cffi 0.15.0，`curl_cffi` 顶层、
`Session`、`Response`、`WebSocket`、`Headers`、`Cookies` 的公开成员**一个不差**
（0 缺项）。具体新增的：

- 会话属性可写：``s.headers.update({...})``（就地生效）、``s.params = {...}``、
  ``s.auth = ("u","p")``、``s.verify = False``；会话与逐请求的 headers/params
  按 curl_cffi 的规则合并（请求侧覆盖同名键）。
- ``Response.json(path="$.a.b")``、``markdown()``、可链式的 ``raise_for_status()``、
  ``aiter_content``/``aiter_lines``/``acontent``/``atext``/``aclose``、
  ``__aiter__``。
- ``CurlMime``（``addpart(name, data=, filename=, content_type=, local_path=)``、
  ``from_list``、``close``），``multipart=`` 直接接受；``content=`` 接受
  bytes/str/文件对象/可迭代。
- ``Headers``/``Cookies`` 补齐 ``clear``/``pop``/``popitem``/``setdefault`` 与
  curl 形态的 ``get_cookies_for_curl``/``update_cookies_from_curl``。
- ``WebSocket`` 补齐 ``closed``/``keep_running``/``autoclose``/``terminate``/
  ``recv_fragment``。
- ``ExtraFingerprints`` 数据类、``RetryStrategy``、``WsCloseCode``、
  ``BrowserTypeLiteral``/``CookieTypes``/``HeaderTypes``/``ProxySpec`` 可从
  ``curl_cffi`` 导入；``extra_fp=`` 读数据类的字段并翻译成 ABI 的逐键。
- ``AsyncSession.stream`` 与 ``Response.aiter_*``。

native 侧同时补了两项（文档同步在 ``rci.h`` 与 ``docs/native-api.md``）：

- 逐请求 ``connect_timeout_ms``：只限定连接建立阶段（``tokio::time::timeout``
  包住 `send()`），**不重建客户端**、不丢连接池（单测：三连请求仍复用一条 TCP），
  慢响应也不会被它误杀（单测：6 s 响应在 1 s 连接时限下仍返回 200）。
- 逐请求 ``http_version="v3"``/``"v3only"``/``"3"``：从 URL 推导 QUIC peer
  （无端口用 443），走 HTTP/3；``"v3"`` 在 QUIC 失败时回落，``"v3only"`` 不回落。
  与显式 ``http3`` 对象同用报错；非 https URL 报错。实测 ``quic.nginx.org``
  用 ``http_version="v3"`` 返回 ``200 HTTP/3.0``。

验证：`python3 -m pytest bindings/ffi/python/tests_cffi -q`（24 项，其中
`test_dual_run` 会在装了真实 curl_cffi 的机器上把同一段用户代码在两套实现上
各跑一遍逐字段比对）。

### 5.9 Rust 自身

不想要 C ABI 时直接依赖 crate：

```toml
[dependencies]
rust-curl-impersonate = { git = "https://github.com/any-requests/any-requests-rust-curl-impersonate" }
```

---

## 6. 当前实现里必须知道的差异（实测）

这三条在任何语言封装里都会遇到，且与直觉不一致，值得先看：

1. **重定向默认跟随。** 建句柄后访问 302 会跟随到最终响应，最终 URL 在 `url`；
   `{"follow_redirects": false}` 让它**原样返回 302**。`{"follow_safe": true}`
   在跟随的同时拒绝重定向到私网/回环，`{"follow_safe": false}` 跟随且不过滤
   地址；`max_redirects` 限制跳数（默认 30）。跟随过的每一跳都会写进
   `rci_client_activity` 的 `redirects`（逐请求响应的 `redirect_count` 同样准确）。
2. **`headers` 里的同名值后者胜。** 想设多值头（例如两条 `Cookie`）用
   `split_cookies: true` 或 `rci_request_with` 的逐请求头数组，不要靠重复键。
3. **`rci_last_error` 只记建句柄失败。** 请求失败看返回 JSON 的 `error`，
   不要读 `rci_last_error`（那里还是上一次建句柄的旧字）。
4. **只支持 HTTP(S) 与 WebSocket。** libcurl 的 `ftp://`、`smtp://`、`telnet://`
   等协议不在范围内，传给请求函数会返回 `{"error":"unsupported scheme …"}`，
   不会尝试连接。
5. **逐请求 cookie 的拆分跟随协商结果。** `cookies` 叠加进句柄 jar 后由传输层
   在版本协商完成后写头：HTTP/1.1 合成一条 `Cookie`，HTTP/2 按预设拆分。
   `https://` 最终协商到 HTTP/1.1 也不会多出重复的头。

---

### 2.7 非 HTTP 协议：FTP、SMTP STARTTLS 与自定义协议（ABI 6）

指纹是 **TLS 记录层**的属性，不是 HTTP 的：cipher 顺序、曲线、扩展顺序、GREASE、
ALPS、ECH、padding、签名算法都不依赖 HTTP。所以同一个预置的 ClientHello 可以架在
FTP 控制通道、SMTP/IMAP/POP3 STARTTLS，或你自己的协议上。

ABI 6 用六个 `rci_tls_*` 函数（connect / connect_with_ca / read / write / shutdown / free）把这条路径暴露出来（Rust 侧是 `rust_curl_impersonate::raw_tls::TlsProfile`）：

```c
/* 连 TCP，再用手指定预置的握手。alpn_json 传 NULL 用预置自己的 ALPN，
 * "[]" 表示不带 ALPN，或 ["smtp"] / ["ftp"] 这样的 JSON 数组。 */
RciTlsStream *s = rci_tls_connect("chrome150", "host", 465, "smtp.host", "[]");
if (!s) { fprintf(stderr, "%s\n", rci_last_error()); return 1; }
char buf[4096];
/* 之后就是被加密的普通协议字节：读问候语、写命令、读回复 */
long n = rci_tls_read(s, (unsigned char *)buf, sizeof buf);
rci_tls_write(s, (const unsigned char *)"NOOP\r\n", 6);
rci_tls_shutdown(s);   /* close_notify */
rci_tls_free(s);
```

一个流从创建它的线程使用（与 ABI 其他部分一致的"一线程一个对象"）。STARTTLS 的
形态一样：先用明文说话，服务器回 `220 Ready to start TLS` 后，把 socket 交给
`rci_tls_connect` 之后的同一路径（Rust 侧是 `TlsProfile::connect`，直接接管已有
的 `TcpStream`）。


### 2.8 FTP / FTPS（ABI 6）

FTP 也不是 HTTP，但它一样有 TLS 控制通道与数据通道（RFC 4217），而 ClientHello
就是访问 `https://` 时那一份。`rci_ftp_get` 用预置的指纹跑完整的下载流程
（`USER`/`PASS`/`TYPE I`/`CWD`/`EPSV`(或 `PASV`)/`RETR`/`QUIT`）：

```c
/* ftps:// 隐式 TLS；ftpes:// 显式（先明文问候，再 AUTH TLS） */
char *reply = rci_ftp_get("chrome150", "ftps://files.example.com/readme.txt",
                          NULL, NULL, NULL);
/* {"status":226,"version":"FTP","url":"...","body":"...","download_size":N,...} */
```

`URL` 自带 `user:pass@` 时省略后两个参数；`ca_pem` 传额外信任根（自签测试服务端）。
明文 `ftp://` 不涉及 TLS，也能用（做协议对比时有用）。Rust 侧是
`rust_curl_impersonate::ftp::FtpClient`（`from_url` / `credentials` / `sni` /
`with_cert_store` / `get`）。

映射到"能带 TLS 指纹的协议"这一条：FTP/FTPS 已内置；SMTP/IMAP/POP3/LDAP 等用
`rci_tls_connect`（或在 Rust 里 `TlsProfile::connect`）握手后由调用方实现各自的
命令行，指纹与 FTP 完全一致。


## 7. 通用注意事项

1. **调用是阻塞的**。每个请求等响应才返回。**复用一个句柄**，不要每请求都
   `rci_get`（那会重建 runtime 和连接池）。
2. **线程**：句柄不是线程安全的，一个线程一个句柄；`rci_last_error` 是线程局部的。
3. **内存**：`char *` 返回值用 `rci_string_free`；句柄用 `rci_client_free`。
   两者都允许传 `NULL`。
4. **错误**：请求失败返回 `{"error":"…"}` 的 JSON，不是 `NULL`。只有
   `rci_client_new*` 失败返回 `NULL`，原因读 `rci_last_error()`。
5. **二进制响应**：`body_is_text == false` 时 `body` 是十六进制，别当文本用。
6. **HTTP/3 需要 QUIC 配置**：先用 `rci_profile_info(name).has_http3` 判断；
   没有的 profile 调 `rci_http3_get` 会返回 `{"error":"HTTP/3 is unavailable"}`，
   不会静默退回 HTTP/2。
7. **动态库加载路径**：Linux `rpath`/`LD_LIBRARY_PATH`，macOS
   `@rpath`/`DYLD_LIBRARY_PATH`，Windows 与 exe 同目录即可。
8. **在 async 运行时内调用（Rust 封装必看）**：C ABI 同步、且内部会自建
   runtime 并 `block_on`；在已进入 tokio runtime 的线程上这是非法的。库内已用
   `off_runtime` 把这类调用挪到独立线程，**不会 abort 进程**（回归测试
   `bindings/ffi/tests/abi.rs::calls_from_inside_a_runtime_do_not_abort`），但那条
   线程会阻塞到响应返回。在 Rust 里写封装、且本身跑在 async 服务中时，优先像
   §5.8 那样直接用 Rust 异步 API（`spawn_blocking` 只在必须用 C ABI 时才用）。
9. **句柄持有 runtime 与连接池**，重定向策略、cookie、本次连接会话都挂在句柄上；
   `rci_get` 每次新建并销毁句柄，所以它不跨请求保留任何东西（见 §11.3）。
10. **`version` 是服务端协议版本**，不是 profile 的能力标签：一个 h2/h3 profile
   连到只支持 HTTP/1.1 的服务端，返回的仍是 `"HTTP/1.1"`；判断 profile 是否带
   HTTP/3 配置要看 `rci_profile_info(name).has_http3`。

---

## 8. 验证你的接入是否正确

先跑离线自检（不依赖外网，仓库里已带两套封装的测试）：

```sh
# Python
python3 bindings/ffi/python/testserver.py 8765 &
python3 -m pytest bindings/ffi/python/tests -q     # 需要 pytest

# Java（发布归档里把 java/ 整体拿出来即可，Maven 会自己找依赖）
cd java
RCI_LIB=/path/to/lib/librust_curl_impersonate_ffi.so RCI_BASE=http://127.0.0.1:8765 \
  mvn -o test
# 想连真实 HTTP/3 再加 -Drci.h3=1（需要外网 UDP，quic.nginx.org 会间歇关流，
# 测试自己重试 6 次）
```

两套测试覆盖的内容一致（Python 20 条、Java 16 条）：ABI 版本、48 个预置、profile 元数据、一次性 GET、
二进制 body 十六进制解码、POST + 逐请求头、默认头覆盖/抑制、未知选项被拒、
未知 profile 被拒、连接失败转异常、默认跟随重定向（可显式关闭）、`follow_safe` 拒绝环回
并记录 redirect、last_headers / wire_profile / activity、运行时注册指纹、
HTTP/3 不可用的报错，以及可选的 HTTP/3 真实请求。

再对真实回显做一次指纹校验：拿 `chrome150` 请求 `https://tls.peet.ws/api/all`，
回显里的 JA4 应为 `t13d1516h2_8daaf6152771_d8a2da3f94cd`，Akamai h2 指纹应为
`1:65536;2:0;4:6291456;6:262144|15663105|0|m,a,s,p`。对不上说明 profile 没生效。

实测输出（2026-12-03，本机构建）：

```text
abi version: 4                  48 presets, 360 selectable profiles
ja4: t13d1516h2_8daaf6152771_d8a2da3f94cd
akamai: 1:65536;2:0;4:6291456;6:262144|15663105|0|m,a,s,p
```

---

## 9. 版本与兼容

- `rci_version()` 是运行时 ABI 版本。全部现成封装加载后都断言它 >= 自己的最低
  版本（ABI 5 的封装断言 >= 5）。ABI 3 新增了 5 个函数（流式 `rci_request_stream`、WebSocket 四个），
  ABI 4 又新增了 5 个（`rci_client_terminate` / `rci_client_reset_terminate`、
  `rci_request_with_options`、`rci_client_options`、`rci_client_cookies`）；ABI 5
  新增了 4 个（`rci_request_upload` 流式上传，`rci_request_start` / `rci_request_poll` /
  `rci_request_job_free` 后台任务），后来又补了 8 个（H3 流式、WebSocket 回调与
  ping/pong、cookie 写入口）；ABI 6 新增 6 个 raw TLS 函数（`rci_tls_connect` /
  `rci_tls_connect_with_ca` / `rci_tls_read` / `rci_tls_write` / `rci_tls_shutdown` /
  `rci_tls_free`）加上 FTP 与协议运行器，让 FTP、SMTP STARTTLS 等**非 HTTP 协议**
  也能带同一个预置的 ClientHello。ABI 4 还
  带一个**可观察的语义变化**：重定向默认改为跟随（与 curl_cffi 一致）；依赖 ABI 3
  「返回首个 3xx」行为的封装必须显式传 `follow_redirects: false`。
- **ABI 是只增不改的。** 一个函数一旦随某个 `v*` 发布，它的签名和它返回的 JSON
  形状就冻结：新能力只能作为新函数加入，不能改签名、不能改所有权规则、不能给
  已返回的对象改名或删字段。JSON 对象**只允许加键**，不允许重命名、改类型或
  删除——要改名就先加新键、旧键保留。
- **每个函数都带引入版本。** `rci.h` 里每个原型上方的注释块都有一行
  `@since ABI n (yyyy-mm-dd)`，Rust 侧对应一行 `/// ABI n, added yyyy-mm-dd.`。
  两个数字由 CI 对照，改一个就会红。
- **强制手段不是约定，是编译器与门禁一起堵。** 不是「大家说好别改」，而是改了
  就构建不过或 CI 红：
  1. **编译期类型断言（最强的一道）。** `bindings/ffi/src/abi_guard_generated.rs`
     由 `tools/check_abi.py --add` 从 `abi-lock.json` 生成并纳入版本库，每个已发布
     函数一行 `const _: extern "C" fn(...) -> ... = crate::rci_x;`，由 `src/lib.rs`
     用相对路径 `include!`。**函数的返回类型或任一参数类型一变，`cargo build`
     直接 E0308 编译失败**——不依赖任何脚本、测试或 CI 运行，本地 `cargo check`
     就拦下。`src/lib.rs` 用 `pub use abi_guard::ABI_GUARD_FUNCTIONS` 重导出生成
     模块里的常量，所以连「删掉 `include!` 把守卫变成空操作」也是编译错误。
     （用相对路径 include 而非 build script：build script 会让 llvm-cov 把本包
     自身的测试归到 cdylib 那份代码上，报出一大片假未覆盖，搞挂覆盖率门禁。）
  2. **测试期兜底。** `bindings/ffi/tests/shapes.rs`：一个测试核对生成的守卫
     正好钉住全部 52 个导出（防止守卫被裁或锁文件被抽空），另外几个测试调用真实
     实现产出 JSON 样本，与 `abi-shapes.json` 冻结的键比对（返回体改名/删键会
     失败）。这些都在 `cargo test --workspace` 里跑。
  3. **CI 门禁。** `tools/check_abi.py` 每次提交核对多处一致：锁文件、头文件、
     Rust 定义、`@since` 标记、**每个已发布 `v*` 标签里的头文件**、生成的守卫
     文件是否与锁一致（防止有人改了锁却忘了重生成守卫），以及防拆检查（守卫文件
     在不在、`lib.rs` 有没有 `include!`、有没有重导出 `ABI_GUARD_FUNCTIONS`，任一
     缺失都红）。它还核对锁文件本身没被改成某个标签从没发布过的形状。
     `tools/test_check_abi.py` 另有 16 条自测，证明门禁真的会拦。
  4. `docs/abi-timeline.md` 由 `--render-timeline` 从锁文件生成，是给人看的
     「哪个接口是哪一版加的」总表；它过期 CI 也红。
- **加一个新函数的标准流程：**
  1. 在 `rci.h` 写原型，上方注释块加 `@since ABI n (当前 ABI 版本) (今天的日期)`。
     **不要**为了加函数而把顶部 `ABI version` 往上抬——只有不兼容的 ABI 才抬版本。
  2. Rust 侧写 `#[no_mangle] pub extern "C" fn`，文档注释加 `ABI n, added 日期.`。
  3. 若返回结构化 JSON，在 `abi-shapes.json` 加对应条目。
  4. `python3 -I tools/check_abi.py --add` 冻结它（会重写 `abi-lock.json` 并重生成
     `abi_guard_generated.rs`），再 `--render-timeline` 重生成总表。三个文件一起提交。
  5. `python3 -I tools/gen_signatures.py --check` 看缺了哪条 Java 声明，按 `--java`
     补上。Python 封装不用动——它读头文件。
  6. 提交。CI 会再核对六处一致。

当前的完整时间线见 [`abi-timeline.md`](../ops/abi-timeline.md)（ABI 1 的 7 个函数、
ABI 2 的 10 个函数、ABI 3 的 5 个函数、ABI 4 的 5 个函数、ABI 5 的 12 个函数、ABI 6 的 8 个（raw TLS 6 个 + FTP 与 `rci_protocol_run`），ABI 7 的 1 个流式带选项请求（`rci_request_stream_with_options`）、ABI 8 的 `rci_cookie_header`、ABI 9 的 `rci_form_boundary`、ABI 10 的 `rci_request_wait`、ABI 11 的 `rci_option_keys`、ABI 12 的 9 个（库目录 `rci_libraries`/`rci_library_records`/`rci_library_version`/`rci_client_new_from_pool`、provider 生命周期 `rci_provider_*`、`rci_client_direct_queries`）、ABI 14 的 12 个（`rci_profile_install`/`rci_profile_register`/`rci_profile_headers_after_negotiation`、`rci_tls_info`、会话句柄 `rci_session_open`/`send`/`send_nl`/`recv`/`take`/`take_line`/`starttls`/`close`），共 73 个；ABI 13 不加函数，统一响应形状）。

---

## 10. 给 AI agent：可安装的 skill

上面的步骤对人可读，但 agent 容易在「哪个目标」「签名长什么样」「谁负责释放」
这三处靠猜。仓库 [any-requests-rust-curl-impersonate-skills](https://github.com/any-requests/any-requests-rust-curl-impersonate-skills)
把这三处变成可执行的东西：一个 `SKILL.md` 流程 + 四个脚本。

```sh
claude plugin marketplace add any-requests/any-requests-rust-curl-impersonate-skills
claude plugin install rust-curl-impersonate-native@any-requests-rust-curl-impersonate-skills
```

装上后 agent 能自己做这些事，且每一步都能被验证：

| 脚本 | 作用 |
|---|---|
| `fetch_library.py` | 按本机（含 musl/glibc 区分）或 `--target` 选 18 个目标之一，从 GitHub 下载（断点续传）、对 `SHA256SUMS` 校验、解包到 `rci/` |
| `verify_abi.py` | 离线检查（ABI >= 3 且声明的导出一个不少——按库自己报告的版本检查到那一代：最新 ABI 14 要求 73 个，`v0.4.0` 的 ABI 3 按 22 个放行；48 预置、`NULL` 句柄/字符串、错误路径）；加 `--echo` 再断言 JA4 与 Akamai h2 与抓包一致 |
| `gen_declarations.py` | 从 `rci.h` 生成 Java 接口、可编译的 cgo 声明块、ctypes `argtypes/restype`，不靠手抄 |
| `local_echo_server.py` | 离线回显服务，验证请求路径、头合并、重定向策略、二进制 body 解码 |

`assets/` 里还带两套现成封装（ctypes 的 `rci_bindings.py` 与 JNA 的 Maven 工程），
它们与本章源码同源。skill 的 `references/api.md` 就是 §2 的机器可读化版本，
`references/troubleshooting.md` 把常见故障映射到原因。

这个 skill 在 2026-12-29 更新到 **ABI 14**（skill 0.5.0）：`verify_abi.py` 现在按版本检查
每一代新增的导出（ABI 3 的 22 个、直到 ABI 12 的库目录与 provider 九项、ABI 14 的 12 个；ABI 13 不加函数），
旧库按自己的版本只检查到那一代，所以 `v0.4.0` 的 ABI 3 库仍然可用。`rci_client_options`/
`rci_client_cookies`/terminate 的检查都在里面。本机构建的 ABI 14 库上 18 项离线
检查全过（`target/release/librust_curl_impersonate_ffi.so`，18 行 ok + `all checks passed`，
含 `ok   every export of ABI 14 present`）；`v0.3.0` 发布归档在 2026-11-27
实测过下载续传、`SHA256SUMS` 校验与 `--echo`（JA4
`t13d1516h2_8daaf6152771_d8a2da3f94cd`），并从 GitHub 远程 `plugin
marketplace add` + `plugin install` 走通。
