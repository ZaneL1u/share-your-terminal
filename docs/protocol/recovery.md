# 目标状态与网络恢复

P02 T004 的生产入口是 `share-your-terminal host` → `session.Target` → 同一进程的
`Identity` → `Registration` → 现有 `protocol.Mux` → `sshserver.Server`。
本页描述目标注册、端到端 SSH 鉴权及网络恢复。exec、PTY 与 SFTP 的实现和
完整验收由 P03/P04 负责；本页的恢复夹具不代替这些能力的验收。没有生产部署或正式发行含义。

## P09 变化（2026-11-05）

- 注册 AUTH 为 v3（225 bytes，tuple 含主机公钥），恢复票据为 v3（240 bytes），同时绑定会话编号与主机公钥，字段见[临时身份与注册](identity.md)。网络恢复或平台重启后，同一进程沿用原会话编号，平台为同一主机公钥重新签发主机证书，用户已经发给协助方的那一行命令继续有效。
- ACCEPT 之后平台先发 HELPERKEYS；被控端收到第一份协助方名单之前不报告上线。每个新 transport 都重新收到完整名单。
- 默认无需邀请即可注册；只有平台开启“注册需要邀请”时，下文的邀请、`REGISTRATION_INCOMPLETE` 与新邀请输入才会出现。
- 被控端每次启动只生成内层主机密钥和路由恢复密钥；下文提到的“四种独立密钥”、gateway binding 与 bundle 均是 P02 历史，已删除。

## 状态与所有权

`created → consent_pending → authorized → registering → waiting ↔ connected`。
本机拒绝进入 `denied → stopped`，没有注册副作用。网络失败进入
`reconnecting`；用户停止进入 `stopping → stopped`，不可逆。
`Done` 在全部受控工作 join 后关闭，拒绝与 Start 前停止同样关闭。

`waiting` 表示已注册且当前 generation 没有已准入的认证内层 SSH 连接。
`connected` 表示至少一个。`Status.AuthenticatedConnections` 只统计这些连接，
不是 relay stream 数，也不是执行 channel 数。原始 OPEN、SSH server 开始运行、
PublicKeyCallback 候选、unsigned probe 与错误钥匙都不增加它。
只有 `ssh.NewServerConn` 完成签名验证、仍存活的 consent 与当前 owner 再次通过检查，
才准入一次。最后连接退出返回 waiting。通知通过有界、取消感知的同步 ownership
检查与恰好一次 release 完成；无事件历史队列，回调不调用 Stop/join。

Target 串行维护进程内单调 generation；平台重启后的平台 generation 可以重新计数。
旧 admission/release/Close 不能移除新 owner、增加新连接或令 stopped 复活。
每个新外层 transport 都重新 AUTH、分配自己的 stream IDs，并要求新的内层 SSH 握手。
仍存活目标保留原来的四种独立密钥和 consent；新进程永远创建新身份。

## 安全终止原因与重试

`Mux.Err()` 在活跃时返回 nil；首个终止原因在取消其它协程与 `Done` 关闭前发布。
并发 reader/writer/heartbeat/Close 不覆盖它。返回值仅含固定产品错误，不附加
WebSocket reason、URL、标识、输入片段或底层 parser/OS 错误。

| 连接终止边界 | 本机分类 | 自动动作 |
|---|---|---|
| EOF/reset、网络探测/写入预算失败、1000/1001/1006 | TRANSPORT_LOST | 仅恢复 transport |
| 已提交 AUTH 后收到 1013 | TRANSPORT_LOST | full-jitter 重试；不能抢占旧 owner |
| TLS 身份错误、1008、HTTP 永久拒绝 | UNAUTHORIZED | 暂停，要求明确本机动作 |
| malformed/unsupported framing、1002/1003/1007/1009/1010 | PROTOCOL_VERSION | 暂停 |
| 本地预算/控制队列耗尽 | RESOURCE_LIMIT | 暂停 |
| 1011 或无法安全识别的本地故障 | INTERNAL | 暂停 |
| 主动 Close/本机取消 | CANCELLED | join，停止 |

首次注册 AUTH 后的 1008 显示 `REGISTRATION_INCOMPLETE`。v1 不发送敏感拒绝细节，
客户端不能区分邀请失效与其它注册拒绝；不能擅自称为已建立会话的 ticket 恢复失败。
1013 只允许在 route-key proof、完整 tuple/邀请或 ticket/realm/gateway 授权全部成功后，
发现同 tuple owner 仍在线时发送，reason 为空。错误签名不能探测 busy 状态。
1013 在提交 AUTH 前出现属于永久拒绝。（P02 时 AUTH 与 ticket 仍为 v1；P09 已升级为 v3。）

`errors.CanRetry` 必须与操作类别一致。已得 ticket 的连接恢复是
TRANSIENT_TRANSPORT；未得首次 ACCEPT 的原 tuple/原 invitation ACK 重取是
IDEMPOTENT_FETCH。full jitter 从 `[0,250ms)` 指数增长，封顶 `[0,30s)`，
成功 AUTH 后重置；没有重试年龄上限。取消立即打断等待并停止 timer。
所有未知 SSH 操作保持 `OPERATION_UNKNOWN`，即使连接原因允许重试也不能重放。
丢弃旧 DATA/OPEN buffer，不把旧 stream、命令请求或文件写续接到新连接。

## 首次响应、重启与容量

首次 ACCEPT 在网络中丢失时仅同完整注册 tuple 重新签新 challenge 幂等取 ACK。
旧 owner 仍在线时等待网络失败检测释放它。没有 ticket 就不能跨平台重启恢复旧邀请；
目标进入注册未完成状态，由用户提供新邀请，仍使用本进程原 consent 和密钥。
不自动发行新邀请，不周期请求同意。

持有 ticket 后，真实平台重启可用新的 route proof 恢复原 gateway binding。
复制 ticket 但缺少 route 私钥、修改 gateway、错 epoch/realm、重放签名均失败。
基础设施 signing/gateway 身份必须保留；没有旧签名 key 迁移保证。
平台没有持久化撤销表，因此不承诺跨重启永久撤销。

当有合法新准入且 route 容量已满时，平台在完成所有 proof/policy 检查后回收最早
断开的一个记录。不会删除在线 owner 或 revoked tombstone，也不按时间清除授权。
有签名 ticket 的目标仍可重新申请容量。记录被回收后，同 tuple 的旧首次 ACK
也被删除；未收到 ticket 的目标须明确领取新邀请。该区别防止把服务器并发容量
变成累计终身会话配额，同时不承诺无限保留已消费邀请。

## 时间、取消与资源

实际配置仍来自 P01 typed settings：heartbeat 默认 20s，failure 默认 90s，
未认证 handshake 默认 15s，pending 默认 64；覆盖值同样生效。
Clock/Timer 注入覆盖 heartbeat、写入/注册/网关 OPEN 与 SSH 握手预算、退避和
relay admission rate 时间。真实 socket deadline 使用 Go 网络时钟作为额外边界。
这些只用于网络/资源保护，不是业务 TTL、idle expiry 或重新授权。

Stop 首先取消准入，然后关闭并 join 注册 watcher、mux reader/writer/heartbeat、
内层 SSH 和取消回调；从 session-owned worker 调用其 Session.Stop 被禁止。
取消等待 OPEN_OK、credit、注册或 backoff 都有退出路径。现有 32MiB SSH transport、
12MiB SSH channel、46MiB relay/34MiB target 最低预算保持不变。
pending OPEN 与取消后等待一次 ACK/RESET 的记录共用八个限额，旧帧不复活流。

## 当前 CLI 与本机操作

以下是结构化 argv/cwd 示例。`<...>` 均为合成占位符，替换为本机已验证的值；
需要邀请时，邀请通过受保护文件或真实本机 tty 交接，不放 argv/URL。
在仓库根构建已有 CLI 后，以明确工作目录调用，不把 JSON 本身当作 shell 脚本。

```json
{"cwd":"<checkout>","argv":["go","build","-o","<private-bin>/share-your-terminal","./cmd/syt"]}
{"cwd":"<private-workdir>","argv":["<private-bin>/share-your-terminal","host","--relay","https://relay.example","--invitation-file","<private-directory>/invitation","--tls-ca-file","<private-directory>/ca.pem"]}
```

选择初始为 No；显式 `--yes` 只改变本次启动 consent。首次成功注册后显示连接命令，
网络恢复沿用同一会话编号。强杀/崩溃残留限制仍适用。

stderr 的固定本机诊断如下；不向平台上传，也不输出连接内容。

```text
share-your-terminal: RECONNECTING: restoring transport with the existing local authorization
share-your-terminal: OPERATION_UNKNOWN: interrupted operation result unknown; do not replay
share-your-terminal: REGISTRATION_INCOMPLETE: request a new invitation; this process retains local consent
share-your-terminal: RECOVERY_PAUSED: check relay identity, policy and protocol; explicit local retry required
```

注册未完成时在隐藏的本机提示输入新邀请。其它暂停状态须先检查身份、策略或协议，
再在提示输入 `retry`；输入 `stop` 或本机 interrupt 停止。无 tty/输入失败保留暂停，
由本机 interrupt 结束，不自动接受或忙循环。程序正常取消返回 0；拒绝 consent
返回 3；内部错误返回固定 INTERNAL/1。

## 验证与明确限制

`TestP02RecoveryDisruption` 使用真实 TLS WSS、gateway SSH 和内层签名认证，覆盖
raw OPEN/unsigned/wrong-key 不变 connected、并发认证/最后断开、原请求中断、
新连接重新认证、首次 ACCEPT 丢失、无票据与有票据的实际平台重启，以及旧 owner
单向黑洞后的 1013/heartbeat 回收。测试桥在 controller/relay→target 的 DATA
边界截留一个合成不支持的 SSH global request 密文；跨新连接与分帧边界检查它
不被重放。它没有解密、执行命令或写文件，不能作为 P03/P04 验收。
`TestP02RecoveryPossession` 保留真实重启后复制 ticket 与绑定篡改负向覆盖。

状态单测用注入 monotonic Clock 模拟多年的 active/idle 授权，验证不旋转身份或
重新同意；这不是实际 >24h soak。故障测试还覆盖永久拒绝不重试、注册/退避停止、
首因竞争、control/credit/pending 清理与容量回收。

```json
{"cwd":"<checkout>","argv":["go","test","-p=1","-count=1","-race","-timeout","10m","./internal/protocol","./internal/session","./internal/relay","./internal/sshserver","./internal/lifecycle","./cmd/syt","./cmd/syt-server","./tests/integration"]}
{"cwd":"<checkout>","argv":["make","verify"]}
```

原生 Windows/macOS 证据由 host 对冻结源摘要单独采集；跨编译不算原生通过。
真实桌面 console、非豁免权限场景、其它原生矩阵、真实长时运行与最终签名发行
仍需对应阶段验证。当前 strict P02 gate 要求 integration 五个 root 与 contract 的
AdminDTO root，全部六项及所有观察到的子项必须实际完成；结果以源绑定执行记录为准。

## 当前连接的本地只读观察

P02 T009 的 `Target.LocalDiagnostics()` 沿用原 Registration/Mux；返回定长 `TargetLocalDiagnostics{Current, Last}`，每项为 `TargetTransportDiagnostics{Generation, Available, Active, Transport}`。generation 是本进程尝试代数，未注册为零；不可用时 transport 全零。Current 只在同一 owner 的 waiting/connected、未取消状态提供真实观察；Closed 为 true 的 transport 永不 active。观察到关闭而 owner 尚未 join 时原因仍可能增强，不是已冻结 Last。

Last 至多保留一代 detached value，在原 Close/join 后捕获最终 selected cause，Active 永为 false；不保存退休 Registration/connection 或代际列表。新恢复代尚未建立时 Current.Generation 属于新代，Current.Available 为 false，Last.Generation 仍属上一完成代。停止先撤销当前 publication，原 owner join 后保存最终值；Stop 返回后稳定。getter 在 Target 锁外读取 mux，重新验证 owner/generation/lifecycle；竞争时退回当下不可用 Current 与 Last，不无限重试、不做网络/恢复/授权动作。全部字段、零值、计数边界与验证命令见 本地观察合同。

该 API 仅本地读取，不能输出到平台管理 API、日志或持久化。它不改变 heartbeat、failure、握手限额、backoff、同意、身份或未知操作不重放。公开 compiled-host consumer/export 由 P04 T010 原 owner 授权本次 P02 T009 串行前置支持实现；完整 P04 验收仍由 T010 负责，本文不声称接纳。历史失败原因不因增加此接口而获得解释。


公开下载的显式合成夹具在精确数据/hash 验收后关闭其既有 relay，先观察已 join Registration 的 Last，再执行原进程组/Job 清理。该 cleanup-induced 终态不证明自发传输失败、whole-process Target.Stop 或整个进程 join；这些边界仍由原 P02 真实子项独立验收。健康下载样本不解释历史 UNKNOWN 原因。

## Stop 终态的因果发布顺序

P02 T010 将取消与终态发布交给现有 mux 关闭 owner。mux 的 I/O 子上下文保留
parent 的值，但不直接继承其取消信号；`Run` 的原有 `AfterFunc` 监听 parent，
包括 caller deadline 到达，并先在原锁下发布首因和退役前快照，再取消 I/O、
关闭 socket 和 join。没有新增业务时限或观察回调。`Registration.Close` 先调用
已有 `Mux.Close` 完成发布与传输 join，再取消 registration scope 并等待其原有
worker；不在发布前另行 `CloseNow`。已经发布的真实 transport、policy 或 protocol
原因和 first origin 保持；不会依据 parent.Err 或取消意图改写旧终态。

两个同名因果测试 root 分别在 protocol 和 session 包运行五种同步顺序。
取消优先用真实 verified TLS/WSS 上已经进入的写入和现有 Clock 的发布 gate，
分别确认取消、socket 返回、终态发布与 join。mux 要求 Parent/Cancelled，
registration 主动 Close 要求 LocalClose/Cancelled。writer/reader 故障优先时先确认
实际 I/O 返回和原终态，再 Stop 并逐字段比较冻结值；已发布的 1008/1002
分别保留 Policy/Protocol 和 Reader origin。没有用直接调用 shutdown 代替这些路径。

Target 的原 Stop 子项保留 generation 2、Current 不可用、Last 可用且 inactive/closed、
精确 Cancelled、稳定 Last、身份撤销、timer 清零和 Done 断言。新的 socket gate
先确认真实内层 SSH response 写入已进入且无终态，再并发四次 Stop；饱和 PULL
读取继续与退役竞争。独立 prior-writer-fault 子项先发布 Writer/Transport，再确认
Stop 保留整个 Last。注册发布前取消同时检查身份撤销、Done 和 timer 清零。
这些 join 证明只覆盖各自 owner，不代表整机或整个进程树已清理。

原 `make verify` 的日志摘要
`388e5c01d98245dcedbc3d46ba6c76132eb97e7bf05fa835026bc2d7b655c9ec`
及 Writer/Transport、ParentCancelled=true 的失败继续保留。新 gate 证明当前取消
可以先到达 I/O、随后才发布终态；它没有还原原始失败中 transport error 的先后顺序，
也没有解释历史 Windows 上传或公开下载的 UNKNOWN 原因。完整冻结源的工程、
native 和最终发行证据仍由协调器单独产生，定向回归通过不等于阶段接纳。
