# 从 curl_cffi / requests 迁移到 geektls 速查指南

本文面向已熟悉 `requests` 或 `curl_cffi` 的 Python 开发者，整理常用接口映射、核心差异与进阶能力。

## 1. 常用 API 对照

| 场景 | curl_cffi / requests | geektls |
|---|---|---|
| 发起单次请求 | `requests.get(url, impersonate="chrome")` | `geektls.get(url)`（或 `with geektls.Session(impersonate="chrome_154_windows") as s:`） |
| 异步高并发 | `AsyncSession(impersonate="...")` | `AsyncSession(impersonate="chrome_154_windows", max_workers=64)` |
| 读取最终落地 URL | `r.url` | `r.url`（重定向后已自动更新为最终落地 URL） |
| 查看重定向跳转记录 | `r.history` | `r.history`（列表，含每跳 `status` / `url` / `location`） |
| 指定代理 | `proxies={"https": "..."}` | `proxies={"https": "..."}`（严格按目标 scheme 匹配，不串用） |
| 自签证书 / mTLS | `verify=False` / `cert=(crt, key)` | `Session(..., verify=False, cert=(crt, key))`（会话级配置） |
| 超时控制 | `timeout=(connect, read)` | `timeout=(connect, read)` 或 `read_timeout=...` |
| 流式下载 | `s.get(url, stream=True)` | `s.get(url, stream=True)` + `r.iter_content()`（默认非 `stream` 时退出 `with` 会自动读完缓存） |
| 抓包一键复刻 | 无（需手写 `ja3`/`extra_fp`） | `geektls.import_pcap("cap.pcapng")` -> `Session(clienthello_hex=...)` |
| 自检实际发出指纹 | 无 | `r.selfcheck["ja4"]` / `r.selfcheck["ja3_hash"]` |

## 2. 异步并发示例

```python
import asyncio
from geektls.asyncio import AsyncSession

async def main():
    async with AsyncSession(impersonate="chrome_154_windows", max_workers=64) as s:
        resps = await asyncio.gather(*[s.get("https://tls.peet.ws/api/all") for _ in range(20)])
        for r in resps:
            body = await r.json()
            print(r.status_code, r.url, body["tls"]["ja4"])

asyncio.run(main())
```

## 3. 需要注意的差异边界

1. **必须提供环境特征**：`Session()` 要求传入 `impersonate` / `profile` / `ja3` / `ja4` / `clienthello_hex` 之一。
2. **`verify` 与 `cert` 为会话级**：TLS 上下文在 `Session` 创建时编译，不可在单次 `request()` 中切换。
3. **代理失败不回退直连**：配置代理后若代理不可达会直接报错，避免真实 IP 意外泄漏。
4. **底层协议栈差异**：`geektls` 基于自研 Go 协议栈（`utls` + `fhttp` + `quic-go-utls`），强项在于逐字节 `clienthello_hex` 回放、HPACK 四档策略、QUIC 布局与 `selfcheck` 自证；受限于 Go 栈边界，暂不支持 TCP 侧 0-RTT early_data 与 TLS record 分片序列定制（HTTP/3 侧 0-RTT 已支持）。
