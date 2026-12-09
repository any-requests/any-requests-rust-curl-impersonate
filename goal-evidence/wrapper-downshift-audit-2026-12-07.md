# 上层封装重复逻辑下沉审计 — 2026-12-07

检查对象：父目录 `~/github/any-requests/` 下基于本仓库 C ABI 的封装：

- `requests-python`（`requests_core`，构建在 ABI 5 的 vendored `.so` 上）
- `requests-java`（`RciLibrary`/`RciClient`，ABI 2 声明面）
- `requests-go`（`internal/rci` + `Session`，ABI 6/7 声明）
- 以及本仓库内 9 套 `bindings/ffi/*`（Python/Java/Go/Node/PHP/Ruby/C#/Dart/C++）

其余 `requests-*`（javascript、kotlin、scala、cpp、swift、php、ruby、csharp、dart、
rs、lua、perl）没有引用本仓库的 native 库（`requests-rs` 是另一套 reqwest 实现，
不是本 C ABI 的封装）。

## 结论

native 层已经覆盖了下沉条件最好的那几块：请求体编码（`json`/`form`/`files`）、
params 拼接、cookie 属性解析、错误分类（`kind`）、重试策略（句柄级 `retry*`）、
响应 meta（elapsed/ip/size/history/request/cookies）。**真正确认能下沉、且当前
各语言重复实现的只有下面 6 项**；其中 2 项是已发现并已修掉的真实缺陷。

### 已修（本轮）

1. **句柄级选项的校验只看「是否给了 retry」，不看值**（真缺陷）。
   `{"retry_backoff":"sometimes"}` 单独出现在句柄选项里会被接受并静默忽略
   （`rci_client_new_with_options` 返回句柄），只有同时给了 `retry` 才报错。
   探针：
   ```
   {"retry":2,"retry_backoff":"xponential"} -> HANDLE   (应为错误)
   {"retry":2}                                -> HANDLE
   {"bogus":1}                                -> NULL b'invalid options: unknown field `bogus`, ...'
   ```
   上层每个绑定都会把 `retry_backoff` 原样透传，因此这是所有语言的共同缺陷。

2. **重试预算默认开启，`retry` 形同虚设**（真缺陷）。
   `RetryPolicy::default()` 的 `budget: None` 在 `RetryPolicy::new` 里被转成
   `TpsBudget::new(10s, 10, 0.2)`（20% 额外负载），没有对应关闭 API 被调用。
   立即对本地服务连续 retry 时，第 6 次起会被预算拒绝（每 10 秒只允许 2 次
   withdraw 基础上的 20%），与 curl_cffi 的「计数重试」契约不一致。
   上层各语言的 `retry=` 语义（重试 N 次）需要 `no_budget()`。

### 建议下沉（尚未实现，按收益排序）

3. **cookie 请求头的拼接与排序**。
   `Session(cookies=)` / `cookies=` 的 header 字节在 curl_cffi 是
   **last-in first-out**（`c=3; b=2; a=1`，实测 curl_cffi 0.15.0），本仓库 native
   的 jar 是 **FIFO**（`a=1; b=2; c=3`），所以 `requests-python` 只能在语言层
   再实现一次 `encode_cookie_header`（含反转），并为此保留
   `_jar_cookies_for` 的 domain/path/secure 过滤。把这一层（jar 过滤 + extra
   合并 + 反向拼接 + HTTP/2 split）作为新函数暴露（例如
   `rci_cookie_header(url, request_cookies)` 返回分组好的 header 值），三个语言
   封装就能删掉各自的手写拼接头逻辑，且与 curl_cffi 的字节序一致。

4. **cookie 值里的非 ASCII / 控制字符清洗**（`_ascii_scrub`）。
   curl_cffi 对 set 的值会丢弃控制字符并告警；本仓库 native 的 `set_cookie`
   原样存。`requests-python` 因此自己在 `_cookies.py` 里再做一次。移到 native
   的 `rci_client_set_cookie`（或新增 scrub 开关）可删掉该实现。

5. **`base_url` 解析规则的语言级复刻**。
   native 的 `resolve_request_url` 只处理「有 scheme / 以 / 开头 / 相对路径」，
   且只有句柄级 `base_url`。`requests-python` 还有 `_full_url` 与 `urljoin` 的
   路径拼接、`requests` 的 `MissingSchema` 判定。把逐请求 `base_url` + 与
   `urljoin` 一致的路径 mer(es) 规则放到 native，可删掉 `_full_url`。

6. **multipart 边界的风格选择**（`_boundary_kind(profile)`）。
   引擎已经按 preset 的 `form_boundary` 生成 webkit/firefox 边界
   （`Client::multipart()`），但 `files=` 的上层入口在各语言仍各自决定
   「这个 profile 该用哪种边界」。files 走 native 后这一步可直接复用
   `client.multipart()`，删掉各语言里的 `_boundary_kind` / `FormBoundary` 映射。

## 不该下沉（明确边界）

- **JSON / form / multipart 正文编码本身**：native 的 `json` / `form` / `files`
  已经存在（`request_body` + `multipart_form`，`rci_request_with_options`）。
  上层应当直接传入这些键，不要自己 `encode_multipart`/`String.Join` 再塞
  `body`。本轮只修了 native 的 multipart 长度上报（见下），没有改 API。
- **`encode_curl_cffi_options` 类的键名翻译**（`timeout=` 秒 → `timeout_ms`、
  `data=`→`json/form`、`files=` dict → `files` 数组）：这是 curl_cffi 的 Python
  API 契约，不是通用能力，只能留在 Python 层。
- **`params` 的 dict 值 JSON 序列化**：curl_cffi 的 Python 糖，已在
  `native-vs-curl-cffi-2026-12-05.md` 定为不回填。
- **`response_class=` / `content_callback=` 的 Python 回调形态**：语言层语义。

## 本轮顺带修掉 / 验证的

- native 的 `form`/`files`/`json` 三从此前优先级隐式（`json` > `form` > `body`，
  `files` 独立）改为**互斥校验**：同时给两个会返回
  `{"error": "... more than one body source ..."}`，与各语言「选一个 body 来源」
  的检查一致，避免语言层各自写一遍冲突检测。
- `files` 的 multipart 在 native 侧生成 preset 边界并上报 `upload_size`，探针
  确认 webkit 边界与文件 part 的 `Content-Type`、文件名正确。
- 观察（无需动作）：`split_cookies` 在 HTTP/1.1 上不生效是 curl_cffi 的一致行为
  （只有 HTTP/2/3 才分裂）；HTTP/3 的 `http3_cookie_headers` 已是 native 内部使用。
- 观察：`requests-go` 的 vendor `.so` 是 v6、`RciLibrary` 声明是 ABI 2、本仓库
  `rci.h` 是 ABI 7。ABI 是 append-only，旧库缺的函数新绑定调用会「未导出」，
  因此是延迟失败而非破坏性；升级 vendor 库到 7 后 `rci_request_stream_with_options`
  可让 Go 的流式路径也带上逐请求选项（当前靠语言层拼 query/header）。

## 本轮实际动作对照

上面的 1、2 已修（native 缺陷）。第 3 项（Cookie 头构造）**已作为 ABI 8
`rci_cookie_header` 下沉完成**，九套绑定同步；`any-requests-python` 的
`encode_cookie_header` 可以改为调用它（尚未改，避免改变它当前与 curl_cffi 的
逐字节对齐验证）。第 4/5/6 项（非 ASCII cookie 清洗、`base_url` 的 urljoin、
multipart 边界风格）没有下沉：它们与各语言现有的 curl_cffi 对齐行为耦合，
改动会改变语义，只留在文档里当下一步。

另：`json`/`form`/`files` 三个 body 源的互斥校验已放回 native
（`more than one body source set (...)`），语言层的重复冲突检测可以删。
