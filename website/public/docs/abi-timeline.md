# C ABI 时间线

这份表由 `python3 tools/check_abi.py --render-timeline` 从
`bindings/ffi/abi-lock.json` 生成，**不要手改**；CI 会对照锁文件检查它是否过期。
它记录每个 `rci_*` 导出函数是在哪个 ABI 版本、哪一天进入公共契约的。

- 当前 ABI 版本：**14**
- 已冻结函数：**73** 个
- 规则：已发布的函数签名与返回 JSON 形状不可变更；新能力只能以新函数加入。

## ABI 1 — 2026-11-12（7 个函数）

| 函数 | 返回值 | 参数 |
|---|---|---|
| `rci_client_free` | `void` | `RciClient *` |
| `rci_client_new` | `RciClient *` | `const char *` |
| `rci_get` | `char *` | `const char *, const char *` |
| `rci_last_error` | `const char *` | `void` |
| `rci_request` | `char *` | `RciClient *, const char *, const char *, const uint8_t *, size_t` |
| `rci_string_free` | `void` | `char *` |
| `rci_version` | `uint32_t` | `void` |

## ABI 2 — 2026-11-25（10 个函数）

| 函数 | 返回值 | 参数 |
|---|---|---|
| `rci_client_activity` | `char *` | `RciClient *` |
| `rci_client_last_headers` | `char *` | `RciClient *` |
| `rci_client_new_with_options` | `RciClient *` | `const char *, const char *` |
| `rci_client_profile` | `char *` | `RciClient *` |
| `rci_http3_get` | `char *` | `const char *, const char *, const char *, const char *` |
| `rci_load_fingerprints` | `char *` | `const char *` |
| `rci_profile_info` | `char *` | `const char *` |
| `rci_profiles` | `char *` | `void` |
| `rci_request_with` | `char *` | `RciClient *, const char *, const char *, const char *, const char *` |
| `rci_targets` | `char *` | `void` |

## ABI 3 — 2026-12-03（5 个函数）

| 函数 | 返回值 | 参数 |
|---|---|---|
| `rci_request_stream` | `char *` | `RciClient *, const char *, const char *, const char *, const char *, RciHeadCallback, RciChunkCallback, void *` |
| `rci_websocket_close` | `char *` | `RciClient *` |
| `rci_websocket_open` | `char *` | `RciClient *, const char *, const char *` |
| `rci_websocket_recv` | `char *` | `RciClient *` |
| `rci_websocket_send` | `char *` | `RciClient *, void *, size_t, int` |

## ABI 4 — 2026-12-03（5 个函数）

| 函数 | 返回值 | 参数 |
|---|---|---|
| `rci_client_cookies` | `char *` | `RciClient *` |
| `rci_client_options` | `char *` | `RciClient *` |
| `rci_client_reset_terminate` | `char *` | `RciClient *` |
| `rci_client_terminate` | `char *` | `RciClient *` |
| `rci_request_with_options` | `char *` | `RciClient *, const char *, const char *, const char *` |

## ABI 5 — 2026-12-03（4 个函数）

| 函数 | 返回值 | 参数 |
|---|---|---|
| `rci_request_job_free` | `void` | `RciRequestJob *` |
| `rci_request_poll` | `char *` | `RciRequestJob *` |
| `rci_request_start` | `RciRequestJob *` | `RciClient *, const char *, const char *, const char *` |
| `rci_request_upload` | `char *` | `RciClient *, const char *, const char *, const char *, RciReadCallback, void *` |

## ABI 5 — 2026-12-04（8 个函数）

| 函数 | 返回值 | 参数 |
|---|---|---|
| `rci_client_delete_cookies` | `char *` | `RciClient *, const char *` |
| `rci_client_set_cookie` | `char *` | `RciClient *, const char *` |
| `rci_http3_stream` | `char *` | `RciClient *, const char *, const char *, const char *, const char *, const char *, const char *, RciHeadCallback, RciChunkCallback, void *` |
| `rci_websocket_close_with` | `char *` | `RciClient *, uint16_t, const char *` |
| `rci_websocket_open_with_callbacks` | `char *` | `RciClient *, const char *, const char *, const char *, RciEventCallback, RciMessageCallback, RciTextCallback, RciCloseCallback, void *` |
| `rci_websocket_open_with_options` | `char *` | `RciClient *, const char *, const char *, const char *` |
| `rci_websocket_run` | `char *` | `RciClient *` |
| `rci_websocket_send_kind` | `char *` | `RciClient *, void *, size_t, const char *` |

## ABI 6 — 2026-12-04（8 个函数）

| 函数 | 返回值 | 参数 |
|---|---|---|
| `rci_ftp_get` | `char *` | `const char *, const char *, const char *, const char *, const char *` |
| `rci_protocol_run` | `char *` | `const char *, const char *, const char *, const char *` |
| `rci_tls_connect` | `RciTlsStream *` | `const char *, const char *, unsigned short, const char *, const char *` |
| `rci_tls_connect_with_ca` | `RciTlsStream *` | `const char *, const char *, unsigned short, const char *, const char *, const char *` |
| `rci_tls_free` | `void` | `RciTlsStream *` |
| `rci_tls_read` | `int64_t` | `RciTlsStream *, unsigned char *, size_t` |
| `rci_tls_shutdown` | `void` | `RciTlsStream *` |
| `rci_tls_write` | `int64_t` | `RciTlsStream *, const unsigned char *, size_t` |

## ABI 7 — 2026-12-06（1 个函数）

| 函数 | 返回值 | 参数 |
|---|---|---|
| `rci_request_stream_with_options` | `char *` | `RciClient *, const char *, const char *, const char *, RciHeadCallback, RciChunkCallback, void *` |

## ABI 8 — 2026-12-07（1 个函数）

| 函数 | 返回值 | 参数 |
|---|---|---|
| `rci_cookie_header` | `char *` | `RciClient *, const char *, const char *` |

## ABI 9 — 2026-12-07（1 个函数）

| 函数 | 返回值 | 参数 |
|---|---|---|
| `rci_form_boundary` | `char *` | `const char *, const char *` |

## ABI 10 — 2026-12-08（1 个函数）

| 函数 | 返回值 | 参数 |
|---|---|---|
| `rci_request_wait` | `char *` | `RciRequestJob *, uint64_t` |

## ABI 11 — 2026-12-10（1 个函数）

| 函数 | 返回值 | 参数 |
|---|---|---|
| `rci_option_keys` | `char *` | `void` |

## ABI 12 — 2026-12-28（9 个函数）

| 函数 | 返回值 | 参数 |
|---|---|---|
| `rci_client_direct_queries` | `char *` | `RciClient *` |
| `rci_client_new_from_pool` | `RciClient *` | `const char *, const char *, const char *, const char *` |
| `rci_libraries` | `char *` | `void` |
| `rci_library_records` | `char *` | `const char *` |
| `rci_library_version` | `char *` | `const char *, const char *` |
| `rci_provider_list` | `char *` | `void` |
| `rci_provider_of` | `char *` | `const char *` |
| `rci_provider_refresh` | `char *` | `void` |
| `rci_provider_remove` | `char *` | `const char *` |

## ABI 14 — 2026-12-28（12 个函数）

| 函数 | 返回值 | 参数 |
|---|---|---|
| `rci_profile_headers_after_negotiation` | `char *` | `const char *, int64_t` |
| `rci_profile_install` | `char *` | `const char *` |
| `rci_profile_register` | `char *` | `const char *, const char *` |
| `rci_session_close` | `void` | `RciSession *` |
| `rci_session_open` | `RciSession *` | `const char *, const char *, const char *, const char *` |
| `rci_session_recv` | `char *` | `RciSession *, int64_t` |
| `rci_session_send` | `char *` | `RciSession *, const char *` |
| `rci_session_send_nl` | `char *` | `RciSession *, const char *` |
| `rci_session_starttls` | `char *` | `RciSession *, const char *` |
| `rci_session_take` | `char *` | `RciSession *, uint32_t` |
| `rci_session_take_line` | `char *` | `RciSession *` |
| `rci_tls_info` | `char *` | `RciTlsStream *` |
