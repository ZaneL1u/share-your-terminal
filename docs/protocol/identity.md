# P02 临时身份与注册

本页描述临时身份与注册。真实 TLS WSS、SSH 网关、内层签名鉴权和目标自动恢复
已接线，恢复状态和本机动作见[网络恢复](recovery.md)。执行、文件传输与管理网页
仍由后续阶段负责；这里的鉴权测试不等于远程执行验收。当前用途是受控本地开发
和私有候选验证，不是生产部署说明。

## P09 当前身份与注册（2026-11-05）

本节是当前合同；下文 P02 各节保留为设计与验收历史，与本节冲突处以本节为准。

- **被控端身份**：每次启动生成 Ed25519 内层主机密钥、路由恢复密钥和随机 routeID/processNonce。每会话主控登录密钥、主控网关密钥与连接包（bundle v1）已删除。协助方使用平台登记的长期公钥。
- **注册 AUTH v3**：固定 225 bytes，依序为 action u8=1、invitation 32、tuple 128（routeID32、routePub32、processNonce32、hostPub32）、signature 64。proof transcript domain 为 `syt-route-register-v3`，依序覆盖 epoch、nonce、connectionNonce、routeID、routePub、processNonce、hostPub，每项 u32 长度前缀。不需要邀请时 invitation 字段不是已签发邀请即被忽略，不会被消费；开关打开时沿用原邀请流程。
- **ACCEPT**：generation u64、ticket 长度 u32 + ticket、max streams u32、会话编号长度 u8（0 或 14）+ 会话编号、主机证书长度 u16 + 证书（最多 4096 bytes）。会话编号是 `syt-` 加 10 个小写 base32 字符（字母表 `0123456789abcdefghjkmnpqrstvwxyz`，约 50 位熵），平台在进程内保证唯一。主机证书为 OpenSSH host cert：第一个 principal 为会话编号，`ValidAfter=0`、`ValidBefore` 无限，不引入会话时限；平台没有签发密钥时证书为空。
- **SSH 名称兼容**：新被控端在 WSS 握手中声明 `Share-Your-Terminal-Helper-Name: 1`。平台只为支持该能力的被控端追加第二个 principal，即 `share-your-terminal-` 加同一编号的 10 个字符。被控端只接受原单名称或这对精确匹配的名称，收到双名称证书后才展示全称命令。网关将两种写法映射到同一在线路由，内部票据和恢复签名不变。旧版主机规则需更新一次才能验证新名称。
- **恢复票据 v3**：固定 240 bytes，依序为 version u16=3、deploymentID 16、tuple 128、会话编号 14、signingKeyID 16、signature 64；签名 domain 为 `syt-route-ticket-v3`。票据同时绑定会话编号与主机公钥，所以网络恢复或平台重启后同一进程沿用原会话编号，并为同一主机公钥重新签发证书。recover transcript 仍为 `syt-route-recover-v1`。v1/v2 票据被拒绝。
- **HELPERKEYS（帧类型 15）**：平台在 ACCEPT 之后经已认证的 WSS 控制通道发送，之后每次协助方密钥变更再发送。负载为 flags u8、revision u64、count u16，每把密钥是公钥 SSH wire 编码的 SHA-256 摘要（即 OpenSSH `SHA256:` 指纹），flags bit 0 置位时再带名称长度 u8 + 名称。最多 256 把、名称最多 128 bytes，整个负载最多 41,227 bytes，放得进一帧 64 KiB 消息。revision 必须递增；保留 flag 位、重复或零摘要、截断与尾随字节均拒绝。展示名单开关关闭时只发指纹。
- **上线顺序**：被控端收到第一份名单之前不报告上线，名单为空时不接受任何协助方。收到新名单后关闭用已移除公钥认证的内层连接；平台同时关闭该指纹的网关连接，两侧独立执行。

## 同意与四种身份（P02 历史）

`consent.Request` 的 No、EOF、无真实终端和取消均拒绝；`--yes` 是当前进程显式启动选择。`lifecycle.Admit` 创建本次存活授权，身份生成、register/recover proof、ACCEPT 保存以及后续 SSH signer/login 准入都再次检查它。停止不可逆，网络回调没有创建新 grant 的入口。

每次启动分别生成四对 Ed25519 密钥与独立随机 routeID/processNonce。inner host 与 inner login 用于后续内层 SSH；route key 仅在目标内存签注册/恢复证明；controller gateway key 独立绑定路由。平台只接收 route/gateway 公钥和必要路由字段，不接收内层私钥、host pin 或 login key。新进程不恢复旧身份。Go 内存清理不能保证所有内存副本被物理擦除。

P02 的连接包（bundle v1）及其本机导出已在 P09 删除，平台和被控端都不再生成或交接任何协助方私钥。

## 固定二进制协议（P02 v1 历史）

接口合同 是字段顺序权威。实际 v1 采用 16-byte header、big endian、完整 WebSocket binary message 一帧、无 compression、严格 `syt.relay.v1`。连接级帧 streamID 必须为零；控制最多 16 KiB，整个消息最多 65552 bytes。未知类型、flags、长度、授权顺序以及文本消息关闭连接，关闭 reason 不带输入值。

HELLO → CHALLENGE → AUTH → ACCEPT。register proof 输入依序为 domain `syt-route-register-v1`、epoch、nonce、connectionNonce、routeID、routePub、processNonce、gatewayPub。recover 依序为 `syt-route-recover-v1`、deploymentID、action byte=2、epoch、nonce、connectionNonce、完整 ticket 的 SHA256。每个 transcript 项均以 u32 长度前缀编码，包括 domain。不得签未验证对象的 JSON。

Ticket wire 固定 226 bytes，顺序为 version u16=1、deploymentID16、routeID32、routePub32、gatewayPub32、processNonce32、signingKeyID16、signature64。签名 domain 为 `syt-route-ticket-v1`，其后按 wire 顺序对 signature 之前的各个字段逐项加长度前缀。target 对 ACCEPT 的 generation、limits、deployment 和完整本地 tuple 逐项核验。v1 没有向 target 分发 ticket 签名公钥，target 依赖已验证 TLS 获取票据；relay 在 recovery 时验证 infrastructure signature 和新的 route-key proof。不能把 target tuple 检查描述为额外独立的 publisher 验签。

服务器每次启动产生新随机 epoch。邀请只在当前进程内以摘要保存；原子消费时验证 route proof 和全部 tuple，再建立唯一 route。首次响应丢失后仅同完整 tuple 重新签新 challenge 可重取同 ticket；仍在线的 owner 冲突拒绝，不挤走活连接。挑战收到一次 AUTH 即消费，失败也不能重试同 challenge。generation 单调递增，旧 Close 不影响新 owner。

已得到 ticket 的目标可在服务器重启后证明 route 私钥恢复同一 gateway 授权。复制 ticket、换 gateway、错 action/epoch/connection nonce、重放、无 route 私钥或停止后的目标都不能恢复。基础设施公钥保持相同才有稳定 deploymentID，它是 `syt-deployment-v1` 加 signing public key 与 gateway public key 的长度前缀 SHA256 前 16 bytes；signingKeyID 使用独立 domain `syt-ticket-key-v1`。更换任一基础设施身份会改变 deploymentID；本片不提供旧签名钥匙迁移，不能声称轮换后恢复仍保证。

首次 ACCEPT 未被目标收到就重启属于 `REGISTRATION_INCOMPLETE`，需要新邀请。仍存活的同一个 Identity 可使用新邀请而不重新 consent；当前最小 CLI 遇此错误会退出，用户重新启动自然属于新进程。完整暂停/再次输入/自动重连 UX 属后续任务。未中断的 SSH 字节流以及结果未知的命令/文件写从不被重放。

## 配额与停止

使用已有 typed config 的真实默认：heartbeat 20s、transport failure 90s、未认证握手 15s、pending handshakes 64；这些实现默认覆盖早期草案的 15/45/10/32，不表示用户逐项选择。routes 256、issued invitations 1024、每 route streams 8、每来源每分钟注册尝试 10。来源桶表本身有上限，过期桶只用于资源速率计数回收。issued、consumed ACK、route、revoked 均有界；live route 与 revoked 合计预留同一 route 上限，防止先准入后无法记录撤销。

没有 session TTL、idle expiry 或周期重新 consent。断开记录可被显式回收，签名 ticket 可重新申请配额；被回收的已消费邀请不返回 issued。撤销仅当前 relay 内存有效，重启丢失，不能宣称永久跨重启撤销。Service.Close 取消并 join pending/已升级连接；客户端取消 join reader/keepalive 和原生命周期。最小 post-auth 通道只接受固定 nonce PING/PONG，不提供占位 echo。

## 预配置和本地命令

P01 `config.Service` 仍是配置事务的唯一 writer。本片不增加 first-boot 或账户 writer。部署者必须先准备已有受保护配置，其中 `server.routing_ticket_signing_key` 和 `server.gateway_host_private_key` 是不同的规范 base64 Ed25519 64-byte 私钥，`tls.mode="direct"`，证书和私钥 PEM 文件位于私有目录。读取失败、缺钥匙、错误钥匙、无 TLS 或 reverse_proxy 模式明确拒绝，不静默生成/旋转。P07 负责安全 first-boot、admin 账户和受信任反向代理接线。

下列仅为本地开发命令形态（已按 P09 更新 host 参数），FILE/ENDPOINT 是公开配置或本机路径占位，不是可用连接凭据。Unix ENDPOINT 是短路径的私有目录 socket；Windows 是 `\\.\pipe\share-your-terminal-...`。

```text
share-your-terminal-server serve --config FILE --issuer ENDPOINT
share-your-terminal-server admin invite --config FILE --issuer ENDPOINT --output PRIVATE_FILE
share-your-terminal-server admin invite --config FILE --issuer ENDPOINT --tty
share-your-terminal-server health --config FILE [--tls-ca-file PRIVATE_CA_FILE]
share-your-terminal host --relay HTTPS_ORIGIN [--invitation-file PRIVATE_FILE] [--tls-ca-file PRIVATE_CA_FILE] [--yes]
```

邀请只经本机 OS 鉴权 channel 一次返回调用者；server stdout/stderr 不打印。Unix socket 在 0700 目录内为 0600，双方检查内核 peer UID。Windows named pipe 使用 protected 当前用户 DACL、first-instance exclusivity、拒绝远程客户端，双方核对 peer process token user。不能把此 channel 挂成公开 HTTP 服务。输出必须显式二选一可信 tty 或独占受保护文件；没有 secret flag、URL 或管理 API。

可选 CA 文件加入显式本机信任根，仍验证完整 TLS chain/hostname；不提供 insecure fallback，拒绝 redirect。host 默认无本机 Yes 即拒绝，管道中的 `yes` 不能代替真实 tty。原始 terminal 模式在输入后恢复；Windows 控制台人工输入/取消还需要真实桌面验收。Unix SIGINT/SIGTERM 走正常停止、join 和 cleanup；Windows本片只订阅可用 interrupt，进程强制终止不能承诺执行 defer。cleanup 失败返回固定 INTERNAL，不把路径/秘密拼进错误。

## 依赖与验证边界

保留 Go 1.26.6 和 `govulncheck@v1.8.0`、`-p=1` 基线。此次直接引入：

| 模块 | 固定版本 | 许可证 | 用途与官方来源 |
|---|---|---|---|
| golang.org/x/crypto | v0.57.0 | BSD-3-Clause | SSH key/signature 类型；[官方模块](https://pkg.go.dev/golang.org/x/crypto@v0.57.0) |
| github.com/coder/websocket | v1.8.15 | ISC | 真正 WSS Upgrade/context/limits；[源仓库](https://github.com/coder/websocket/tree/v1.8.15) |
| golang.org/x/term | v0.46.0 | BSD-3-Clause | 原生 tty 判断及模式恢复；[官方模块](https://pkg.go.dev/golang.org/x/term@v0.46.0) |
| golang.org/x/sys | v0.48.0 | BSD-3-Clause | Windows ACL/pipe、Unix peer credential；由 crypto 图从 v0.46.0 升级；[官方模块](https://pkg.go.dev/golang.org/x/sys@v0.48.0) |

官方模块 metadata 的最低 Go 分别为 crypto 1.26、websocket 1.23；`go.mod/go.sum` 锁定实际 graph，不只据 metadata 声称兼容。TOML 原有 v2.4.3 保留。新文件没有合成固定私钥，所有测试钥匙运行时生成。

本轮 `govulncheck@v1.8.0` 在 Go 1.26.6 上报告 0 reachable symbol / 0 imported-package 漏洞；module 层报告 [GO-2026-5932](https://pkg.go.dev/vuln/GO-2026-5932)，原因是 x/crypto 内未维护的 openpgp。本项目不导入/调用该包，没有把这个 module finding 隐藏成全图零漏洞。

验证命令为任务定义的八包 race、`make verify`、`go run ./tools/checktests -phase P01`、`make vuln`。`TestP02InvitationEpoch`/`TestP02RecoveryPossession` 使用真实 HTTPS Upgrade、受保护持久 synthetic 基础设施、真正 server restart；`TestP02CompiledShutdown` 在 Unix 启动两份实际 CLI，覆盖非TTY默认拒绝、同一邀请之后成功、原生 TLS 信任、无输出、SIGTERM及精确 cleanup。首次 Windows 原生快照发现两项失败：Lstat 延迟 file ID 查询误认替换文件，以及测试夹具普通句柄不允许目录重命名。实现改为从写入时原句柄返回身份，失败写清理同样核验身份；重命名夹具显式设置 delete-sharing 并替换文件路径（Windows仍拒绝带打开子文件的目录移动），生产分享权限不变。修复须由新的完整源摘要复验，不能沿用首次失败报告。

Windows专用测试实际检查新 DACL、有效 Everyone 拒绝、原句柄保护、named-pipe DACL与peer token；只有在 Windows 原生运行的报告才算原生证据，交叉编译仅算编译。Host 在冻结源摘要上保存独立原生报告，本页不提前声称其结果。

完整 SSH/SFTP、网关 reverse-channel 拒绝、内层主机替换攻击、管理 DTO、桌面控制台、其他架构、>24h 和最终签名资产原生矩阵尚不在 T001/T002 验收范围。没有把它们标为通过。

## P02 transport authentication boundary

Both gateway transports now use the same signed SSH authentication handler. Public
key probes only produce candidate Permissions; no stream allocation or authenticated
state update happens until `NewServerConn` succeeds. Every direct channel verifies
its original route generation again. Target OPEN dispatch now reaches a real inner
SSH server behind the original live `lifecycle.Session`, using the target's host key
and only the independent `support` login key. Exec/shell/SFTP remain explicitly
unsupported until their owning phases implement them.

A stored gateway public key has one route binding. Registration/recovery rejects a
conflicting newcomer atomically before consuming its invitation or mutating the
original route. The existing wire proof proves possession of the route key, not a
separate gateway-key signature; no additional signature fields were invented.
Conflicting previously issued tickets after a full restart fail closed against the
first accepted binding. Public keys are not secrets, and this availability limit
is not a promise of protection against all malicious admitted endpoints.

Transport limits, cancellation acknowledgement state and actual P01 operational
defaults are documented in [relay v1](relay.md). Connection commands, route names,
host pins and exported grants remain private data-plane/local material; none is
added to a management API.


## 恢复终止与容量补充

完整 route proof 与同 tuple 授权通过后仍有在线 owner，返回空 reason 的 1013；
错误身份/策略保持 1008，不能挤走活连接。Mux 保留首个安全终止原因，目标仅恢复
transport，不重放未知 SSH 操作。容量压力下合法准入可回收最早断开的记录，
签名 ticket 仍有效，但被回收的首次 ACK 不再可取。具体边界见[恢复合同](recovery.md)。

## P02 主控身份验证与本机 OpenSSH 导出（已删除）

P02 的 Go 主控（`controller.Dial`）、`/v1/controller` WSS 主控接入、bundle v1 与 target-local OpenSSH 导出均在 P09 删除；`/v1/controller` 现在返回 403。协助方改用标准 OpenSSH `ssh -J`，见 [协助方 SSH 接入](../usage/ssh.md)。
