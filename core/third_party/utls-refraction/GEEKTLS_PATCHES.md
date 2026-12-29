# geektls patch 清单：utls-refraction fork

本目录是 [refraction-networking/utls](https://github.com/refraction-networking/utls)
**v1.8.2** 的内联 fork，是 geektls **TCP 侧**（TLS over TCP：H1/H2）在用的 uTLS。
QUIC/H3 侧用的是另一份 fork（`../utls-bogdanfinn`，见其 GEEKTLS_PATCHES.md）。

- 与上游的差异可逐文件复核：把本目录文件的 import 路径
  `github.com/geekbyter/geektls/core/third_party/utls-refraction` 反向替换回
  `github.com/refraction-networking/utls` 后，与模块缓存里的 v1.8.2 做 diff。
  除 import 路径改写外，**只有下列 4 个文件有改动**，改动处均带 `[GEEKTLS PATCH]` 注释。
- 原则：**纯增量**。补丁引入的新字段/分支在"单 key_share"与"服务端选首组"的
  常规路径上不参与计算，线上字节与握手语义与上游完全一致。
- LICENSE（BSD-3，The Go Authors）原样保留；`examples/` 目录未 vendored。

## patch #1（2026-12-28）：多 key_share 的逐组私钥

- **位置**：
  - `key_schedule.go`：`keySharePrivateKeys` 新增 `ecdheByGroup map[CurveID]*ecdh.PrivateKey`。
  - `u_public.go`：`KeySharePrivateKeys` 新增 `EcdheByGroup`，`ToPrivate()` / `ToPublic()`
    互相转换时携带该表。
  - `u_parrots.go`：`ApplyPreset` 的 `*KeyShareExtension` 分支，每个经典曲线 share
    生成密钥后，除原有的"首个非 GREASE 组写入 `Ecdhe`"外，同时写入 `EcdheByGroup[curveID]`。
  - `handshake_client_tls13.go`：`establishHandshakeKeys` 按**服务端实际选中的组**
    从表中取私钥；表中没有该组（nil map / 单 share / HRR 重建的结构体）时回落到 `ecdhe`。
- **症状（上游）**：`ApplyPreset` 为 key_share 里的每个经典曲线 share 都生成密钥对并把
  公钥写进 ClientHello，但**只保存首个非 GREASE 组的私钥**（`KeyShareKeys.Ecdhe`）。
  服务端一旦选中后面的组，`establishHandshakeKeys` 拿首组私钥去解，握手以
  `tls: invalid server key share` 失败。HRR 也救不了：被选的组已在 share 里，
  uTLS 会判 "server sent an unnecessary HelloRetryRequest key_share"。
- **触发条件**：`key_shares` 在首组之外含经典 NIST 曲线（P-256/P-384/P-521）。
  Go 1.26+ 服务端的默认曲线偏好把 P-384/P-521 排在 X25519 之前
  （`crypto/tls/defaults.go`，受 `GODEBUG=tlsdemote256ecc` 控制），所以
  `[X25519, P-384]` 这类预设对**默认配置的 Go 服务端**即可复现。
  ML-KEM 混合组（X25519MLKEM768 等）有专门的 `Mlkem`/`MlkemEcdhe` 字段，不受影响。
- **影响面（修复前）**：内置 398 条预设里 36 条属此形态；其中 4 条
  （`curl_8_14_1_2`、`curl_8_16_0`、`powershell_5_1_26100_6899_zh_cn`、`powershell_7_5_3`）
  对默认 Go 服务端必失败，其余 31 条（Firefox 系，非首组为 P-256）仅在服务端显式偏好 P-256 时失败。
- **为什么不能在上游之外修**：私钥选择发生在 uTLS 握手状态机的内部
  （`establishHandshakeKeys` 读私有字段 `hs.keyShareKeys.ecdhe`），公开 API
  （`PubClientHandshakeState` ↔ 私有状态的互转）只在握手**之前**可用，握手进行中没有钩子。
- **验证**：本目录 `geektls_keyshare_test.go`（patch #1 的 4 例）：逐组表被填充且与
  线上公钥配对、公开↔私有往返携带该表、单 share 只有首项、HRR 形态的结构体表为 nil 不 panic。
  - `tests/e2e/multi_keyshare_test.go`：对全部 36 条预设做真实握手（Go 标准库 TLS
    服务端），覆盖"服务端默认偏好"与"强制选每个非首组"两种形态，并用服务端
    `ConnectionState().CurveID` 断言**确实**选中了目标组。
- **回归基线**：vendored 但未打补丁时，core 全量 vet + test 与打补丁后一致
  （9 个包 ok）。

## 已知上游测试失败（与本 fork 无关，纯净 v1.8.2 逐项复现）

上游自带的测试套件在**本仓的 Go / 依赖版本**下有 65 个顶层测试失败，全部是
"录制回放"式的逐字节比对（`handshake_test.go`、`u_conn_test.go` 用预录的消息序列
比对线上输出），失败信息为 `write mismatch` / `mismatch on read: got … want …` /
`Client.Write failed: EOF`。输出字节取决于依赖库与标准库的实现细节，在
Go 1.26 + `x/crypto v0.57` / `x/net v0.59` 下与录制值不一致。

**对照实验（2026-12-28，本机 Go 1.26.12）**：把纯净 v1.8.2 的 go.mod 依赖提升到与
core 相同的版本后，其失败集合与本 fork **逐项完全相同**（65 = 65，两个方向的差集
都为空）；去掉本 fork 全部补丁后结果亦相同。即 vendoring 与 patch #1 对上游测试
**行为中性**，没有引入任何回归。

因此 `go test ./...` 在本目录报 FAIL 是预期的；判断本 fork 是否健康的依据是：
- 本目录 `geektls_keyshare_test.go`（5 例：patch #1 的 4 例 + spec 单次使用的观测 1 例）通过；
- core 自身 9 个包（`tls`、`engine`、`h2`、`h3`、`profiles`…）通过——它们才是
  geektls 实际使用的路径；
- `tests/e2e` 的 `TestPresetsLoopback` / `TestH2FrameCapture` /
  `TestMultiKeyShareHandshake` 通过（全预设真实握手 + 线上字节回读）。

跑回归时请这样排除上游套件：
`go test $(go list ./... | grep -v third_party/)`。

## 评估后**未采纳**：让 ClientHelloSpec 可跨连接复用（2026-12-28）

曾试验在 `ApplyPreset` 里克隆 `KeyShareExtension`，使公钥不再回写调用方 spec、同一
spec 可用于第二条连接（QUIC 侧 fork `../utls-bogdanfinn` patch #2 就是这样做的）。
**已回退**，原因：

- `ApplyPreset` 的回写点**不止 key_share**：同一循环里还把 SNI 主机名
  （`ext.ServerName = uconn.config.ServerName`）、GREASE 扩展值、GREASE 组写回调用方
  spec（GREASE 类每连接重取，无害；**SNI 不是**）。
- 只克隆 key_share 会得到一个更糟的中间态：以前复用 spec 会以 `tls: internal error`
  **安全失败**；只克隆后复用会**握手成功却带着上一台主机的主机名**——静默的跨主机
  身份泄漏。要做完整就得克隆全部回写点，范围与风险都超出"修多 key_share"的本意。
- 项目对"spec 单次使用"已有成体系的约定：`core/tls/client.go` 的 Handshake 文档与
  失败提示、`core/tls/spec_reuse_test.go` 的特征测试、engine 每次拨号重新
  `CompileDetail`。TCP 侧没有任何 spec 复用的生产路径，不存在需要修的实际问题。

因此本 fork **保持**上游的 spec 单次使用契约。

**这次试验的副产物（两个 core 侧的真实 bug，已修）**：spec 不再被 key_share 污染后，
`core/tls/check.go` 暴露出两处此前被"污染副作用"掩盖的估算错误——
1. `keyShareDataLen` 估算表缺 `X25519Kyber768Draft00`（返回 0）。离线 `CheckProfile`
   走 `CompileDetailCanonical`，spec 未经 ApplyPreset，长度全靠这张表补算；缺这一条
   使含 Kyber draft00 的 17 条预设 ClientHello 长度被少算 1216 字节，其中带
   `padding_to` 的 `chrome_101_109_safe_windows` 的 padding 判定因此出错。已按线上
   实测补为 1216。
2. `estimateClientHelloLen` 把扩展长度**重复计算**了一次（`unpadded` 已含全部扩展，
   之后又逐个相加），`wire_len` 恒偏大一个"扩展总长"（Chrome 系约 1.4KB）。已修，
   并用 e2e 实测的单个 ClientHello record 长度钉住
   （`TestCheckProfileWireLenMatchesWire`：1533 − SNI 扩展 20 = 1513）。

## 升级流程（rebase 上游新版本时）

1. 用新版本模块缓存内容覆盖本目录（保留本文件与 `geektls_keyshare_test.go`）。
2. 全目录把 `github.com/refraction-networking/utls` 改写为
   `github.com/geekbyter/geektls/core/third_party/utls-refraction`。
3. 重打 patch #1 的 4 处（`grep -rn 'GEEKTLS PATCH'` 可定位锚点，共 5 个）。
4. 跑 `go test ./third_party/utls-refraction/` 与 `tests/e2e` 的
   `TestMultiKeyShareHandshake`、`TestPresetsLoopback`、`TestH2FrameCapture`。

## 备注：`net.Pipe()` 上 HRR 握手会互等（测试工具假象，非本 fork 的问题）

uTLS 收到 HelloRetryRequest 后先写第二个 ClientHello 再读 ServerHello；在
`net.Pipe()`（同步、无缓冲，`Write` 阻塞到对端 `Read`）上，客户端写第二个
ClientHello 时服务端正阻塞在写 HRR 之后的读上——时序上可能两侧都在等对方，
直到超时。**真实 TCP 上同一场景 2~4ms 完成**（`chrome_133`、`firefox_156_windows`
对偏好 P-384 的服务端，已实测）。e2e 里用 `net.Pipe()` 的测试对这种预设带超时
并 skip 即可；需要验证 HRR 路径时请用 `net.Listen("tcp", "127.0.0.1:0")`。
