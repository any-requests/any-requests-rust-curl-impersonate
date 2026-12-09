# curl_cffi 兼容层：迁移成本审计（2026-12-05）

## 一步迁移

```sh
export PYTHONPATH=/path/to/archive/python     # 兼容层所在的 python/
```

```python
from curl_cffi import requests   # 解析到本项目，而非真正的 curl_cffi

s = requests.Session(impersonate="chrome150")
r = s.get("https://tls.peet.ws/api/all", params={"a": "1"}, timeout=20)
print(r.status_code, r.http_version, r.headers["content-type"], r.json()["tls"]["ja4"])
```

脚本里除了那一行 `PYTHONPATH` 之外不做任何修改。

## 已对齐的 curl_cffi 面

| curl_cffi | 兼容层行为 |
|---|---|
| `Session(impersonate=, headers=, cookies=, auth=, params=, proxies=, proxy=, proxy_auth=, verify=, cert=, timeout=, allow_redirects=, max_redirects=, retry=, ja3=, akamai=, perk=, extra_fp=, default_headers=, default_encoding=, curl_options=, curl_infos=, http_version=, interface=, discard_cookies=, base_url=, trust_env=)` | 全部接受，翻译成 ABI 选项；会话级 headers/params/cookies 与逐请求合并，请求侧优先（与 curl_cffi 相同） |
| `session.get/post/put/patch/delete/head/options/trace/query/ws_connect/stream/terminate` | 同名方法 |
| 请求参数 `data=`（dict/str/bytes）、`json=`、`files=`（dict）、`stream=`、`content=`、`params=`（dict/序列）、`headers=`（dict/序列，`None` 删除） | 逐项翻译到 `form`/`body`/`body_hex`/`files`/`params`/`headers` |
| `Response.status_code/url/content/text/encoding/charset/json()/headers/cookies/reason/ok/elapsed/http_version/history/redirect_url/primary_ip/primary_port/local_ip/local_port/download_size/upload_size/header_size/request_size/response_size/request/infos/iter_content/iter_lines/raise_for_status/is_redirect/__bool__` | 全部存在；`http_version` 用 libcurl 的 `2`/`3` 数值 |
| `Headers`（大小写不敏感、`get_list`、`multi_items`、`raw`、`keys`、`encoding`） | 同名同语义 |
| `Cookies`（映射、`get`/`set`/`delete`/`clear`/`get_dict`/`update`、`CookieConflict`） | 同名同语义；会话的 `cookies` 写回句柄 |
| `WebSocket`（`send`/`send_str`/`send_bytes`/`send_binary`/`send_json`/`recv`/`recv_str`/`recv_json`/`ping`/`close(code,message)`/`run_forever`/迭代/`close_code`）与 `AsyncWebSocket` | 同名同语义 |
| 异常 `RequestException` + `Timeout`/`ConnectTimeout`/`ReadTimeout`/`ConnectionError`/`DNSError`/`ProxyError`/`SSLError`/`CertificateVerifyError`/`HTTPError`/`IncompleteRead`/`TooManyRedirects`/`InvalidURL`/`InvalidSchema`/`InvalidHeader`/`CookieConflict`/`SessionClosed`/`ContentDecodingError`/`InterfaceError`/`RetryError`/`JSONDecodeError` | 同名同继承；三个导入路径同一类 |
| `CurlHttpVersion`/`CurlFollow`/`CurlSslVersion`/`BrowserType`/`is_pro()`/`config_warnings()`/模块级 `get`/`post`/`put`/`patch`/`delete`/`head`/`options`/`request` | 同名同值 |

## 为了对齐做的 ABI 改动（增量、向后兼容）

- **错误对象新增 `kind`**：`{"error":"…","kind":"timeout"}`。取值
  `timeout`/`connection`/`dns`/`proxy`/`ssl`/`too_many_redirects`/
  `incomplete_read`/`content_decoding`/`invalid_url`/`invalid_schema`/
  `invalid`/`request`/`other`（`rci.h` 里是契约，`abi-shapes.json` 冻结）。
  分类读 wreq `Error` 的结构化方法与 `source()` 链。
- `rci_bindings.RciError.kind` 暴露同一字段。

## 仍然不同（写清楚，不影响迁移）

1. 没有低层 `Curl`/`CurlM`/`CurlMime`/`CurlShare` 与全量 `CurlOpt` 枚举
   （本项目不链接 libcurl）；`curl_options`/`curl_infos` 接受文档化数字子集。
2. `params=` 的 dict/bool 值按 `str()` 编码（curl_cffi `json.dumps`）。
3. `response.history` 本项目逐响应**更全**（curl_cffi 0.15.0 返回 `[]`）。
4. `WebSocket` 的 `recv_fragment`/帧模型内部方法不在兼容层。
5. `response_class=` 与可调用 `default_encoding` 走兼容层自己的实现。

## 验证

- `pytest bindings/ffi/python/tests_cffi`：18 项通过；其中
  `test_dual_run` 在装了真实 curl_cffi 的机器上把同一段用户代码在两套实现上
  各跑一遍，逐字段比对，全部相等。
- 端到端：同一脚本对 `tls.peet.ws` 分别用真实 curl_cffi（chrome146）与本兼容层
  （chrome150）运行，`status/http_version/ja4/h2_settings/h2_pseudo/ok` 逐行相同。
- 归档：`scripts/package_artifact.py` 打出的归档里 `python/curl_cffi/` 与
  `python/tests_cffi/` 就位，归档内 18 项通过。
- 全 workspace 测试、clippy `-D warnings`、fmt、ABI/结构/扩展/镜像门禁全绿。
