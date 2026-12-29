# 配置、环境变量与秘密

P01 已实现 `schema_version = 1` 的类型化解析、不可变快照和唯一配置 writer。`deploy/config.example.toml` 可由解析器校验，但远程服务、管理员登录和密码输入转换仍由后续阶段实现。以下有界默认属于实施选择，不是逐项用户确认或实测容量。

## 来源与优先级

同一字段：显式 CLI > 显式环境变量 > TOML > 编译默认值。先逐层类型解析，再整体语义校验。
未知字段、拼写错误、非法布尔/端口/单位拒绝启动；不能静默忽略后退到不安全默认。
环境变量只读取白名单映射，优先使用 `SHARE_YOUR_TERMINAL_`，仅在对应变量未设置时兼容 `SYT_`，不自动映射任意 struct 字段。
空字符串不是所有类型通用的“未设置”；显式空值按该字段规则处理。
CLI/env 覆盖只在内存生效，不把合并结果全部写回 TOML。通过后台修改只更新允许持久化的字段。

| 环境变量 | 对应设置/作用 | 秘密 | 持久化 |
|---|---|---|---|
| `SHARE_YOUR_TERMINAL_CONFIG` | 平台 TOML 路径 | 否 | 否 |
| `SHARE_YOUR_TERMINAL_PUBLIC_URL` | `server.public_url` | 否 | 否 |
| `SHARE_YOUR_TERMINAL_HTTP_LISTEN` | `server.http_listen` | 否 | 否 |
| `SHARE_YOUR_TERMINAL_SSH_LISTEN` | `server.ssh_listen` | 否 | 否 |
| `SHARE_YOUR_TERMINAL_SSH_ADVERTISE_HOST` | 公告网关 hostname | 否 | 否 |
| `SHARE_YOUR_TERMINAL_SSH_ADVERTISE_PORT` | 公告网关端口 | 否 | 否 |
| `SHARE_YOUR_TERMINAL_TLS_MODE` | 直接 TLS / trusted reverse proxy | 否 | 否 |
| `SHARE_YOUR_TERMINAL_LANG` | 被控端语言覆盖 | 否 | 否 |
| `SHARE_YOUR_TERMINAL_DOWNLOAD_MODE` | cached / ephemeral | 否 | 否 |
| `SHARE_YOUR_TERMINAL_CACHE_DIR` | 显式缓存目录 | 否 | 否 |
| `SHARE_YOUR_TERMINAL_ADMIN_PASSWORD_FILE` | 部署者明确的初始化/重置输入文件，仅相关管理命令读取 | 是，文件内容 | 只写摘要 |

不提供 `SHARE_YOUR_TERMINAL_ADMIN_PASSWORD`、`SHARE_YOUR_TERMINAL_SESSION_KEY` 或 `SHARE_YOUR_TERMINAL_DISABLE_HOST_KEY_CHECK`。
密钥/密码不放 argv、URL、容器 ENV、错误信息或系统进程列表。首选交互 stdin/受保护文件/本地管理 socket。
容器挂载的 secret 文件可能只读，读取后不擅自删除外部文件；明文输入的清理由其提供者负责。

## TOML 写入

- 运行配置 0600 或等效当前用户 ACL；目录受限。仅对明确的部署者目录操作。
- 密码摘要 Argon2id，编码包括版本/参数/独立 salt；参数解析设置上限，防畸形 hash 导致资源耗尽。
- P01 解析器和 writer 拒绝 `password_plaintext`，不能把它发布为有效配置。P07 将提供独立、受控的临时输入解析与 Argon2id 转换，只有不含明文的类型化候选可提交给唯一 writer。
- Windows 原子替换与被占用文件单独验证；写入失败不得应用新密码或丢失旧配置。
- 并发更新使用配置 revision/CAS 与锁；revision 是实现防冲突字段，用户不手动维护。
- 密码修改使旧后台登录失效；不得要求正在运行的被控端重新同意。
- 后台 API 只返回脱敏 DTO，不返回摘要/私钥/内部路由，不通过 UI 隐藏字段替代服务端过滤。
- 固定安全不变量（平台内容日志、暴露连接命令、会话到期等）不因环境覆盖被打开。

## 网络与环境

- 被控端支持用户显式 HTTP(S) proxy/NO_PROXY 标准行为；不能从远端覆盖主控环境。
- TLS 验证默认开启，失败要解释恢复方式，不提供隐式 insecure fallback。
- 终端尺寸、locale、临时目录等从本机获取，远端 env 请求仅允许明确的非敏感项。
- 配置 reload 不自动重启活跃会话；需要重启的字段说明影响，不能悄悄更换现有传输身份。

## 提交点与故障语义补充

原子replace之前失败保留旧磁盘和snapshot；replace已成功但目录sync失败可能已经改变磁盘，必须返回CONFIG_DURABILITY_UNKNOWN，后台degraded并冻结后续配置/密码写。重新读取核验摘要/权限/无明文并完成sync后才发布snapshot和撤销旧login；失败要求本地恢复，不能报告成功或默默恢复默认密码。详见P01模型。外部编辑器不遵守文件锁的最后窗口无法提供数据库式CAS保证，文档要求原子编辑和显式reload。


## 当前 schema 与草案迁移

文件最多 1 MiB，必须声明 `schema_version = 1`；空文件、未知字段、重复键、非法类型、空必填字符串均拒绝。不存在文件的显式路径报错，不回退默认账号。未指定文件可使用编译默认，但尚未实现的命令仍返回 unsupported。密码摘要只接受有界 Argon2id 编码，P01 不执行密码验证。revision 用 uint64 检查递增溢出，TOML 标准整数及当前编码器最多表示 MaxInt64；到达编码上限同样拒绝更新，绝不绕回零。

| 原草案 | schema 1 |
|---|---|
| `session.max_duration_seconds = 0` | `max_duration = "0s"` |
| `session.idle_timeout_seconds = 0` | `idle_timeout = "0s"` |
| `session.heartbeat_interval_seconds = 20` | `heartbeat_interval = "20s"` |
| `session.transport_failure_timeout_seconds = 90` | `transport_failure_timeout = "90s"` |
| `session.unauthenticated_handshake_timeout_seconds = 15` | `unauthenticated_handshake_timeout = "15s"` |
| `metrics.sample_interval_ms = 2000` | `sample_interval = "2s"` |
| `limits.max_exec_channels_per_session` | `max_channels_per_connection`，明确每个内层连接的 channel 预算 |
| 以无单位整数给出的 byte 字段 | 带 `B` / `KiB` / `MiB` / `GiB` 的整数字符串 |

旧字段拒绝，不猜单位、不自动写回迁移。持续时间用 Go duration 字符串；负值、溢出拒绝。字节单位仅接受上表二进制后缀，拒绝小数及乘法溢出。每一来源先独立验证再叠加，非法低优先级值不能被高优先级掩盖。显式 `false` 保留。环境/CLI source 标签可查询，值不作为诊断返回。

| 配置 | 默认 | 可接受上限/约束 |
|---|---|---|
| sessions / invitations | 256 / 1024 | 各 1..65536 |
| 每 session 连接 / 每 connection channel / 并行传输 | 8 / 16 / 4 | 各 1..65536 |
| pending handshakes / 每来源每分钟注册 / 登录 | 64 / 10 / 5 | 各 1..65536 |
| relay buffer | 256 MiB | 1 MiB..4 GiB，按实际使用另做全内存验收 |
| heartbeat / transport failure / 未认证握手 | 20s / 90s / 15s | 1s..10m，failure 大于 heartbeat |
| target history 条数 / 总字节 / 每命令输出 | 10000 / 32 MiB / 1 MiB | 100000 / 256 MiB / 不超过总字节 |
| metrics | 2s / 60 samples | 固定 2s，1..3600 samples，仅当前协助 session |
| 未使用缓存版本 | 1 | 0..10，始终校验并保护活动版本 |

所有业务时限和空闲到期保持零，周期重授权保持 false。privacy 日志/遥测、history/metrics persist、管理连接命令/路由身份、agent/X11/reverse/arbitrary TCP forwarding 均不可开启。TLS public URL 必须是无用户名/密码、查询、fragment 的 HTTPS origin；路径仅允许为空或 `/`，没有 insecure fallback。省略端口合法；显式端口必须为非空 ASCII 十进制数字且数值在 1..65535，拒绝空端口、0、越界/溢出、符号和非数字。hostname 与方括号 IPv6 使用同一规则，例如 `https://relay.example:443`、`https://[::1]:65535`；IPv6 方括号内的冒号不表示端口。TOML、`SHARE_YOUR_TERMINAL_PUBLIC_URL` 与 `--public-url` 各层分别校验，合法覆盖不能掩盖低优先级非法端口。默认监听 loopback，部署示例明确选择容器监听地址。缓存根默认为 `auto`，后续缓存实现须解析为每用户目录。

`share-your-terminal` 的操作命令校验本地启动覆盖，不读取平台 `SHARE_YOUR_TERMINAL_CONFIG`；`share-your-terminal-server` 在操作前读取显式 `--config` 或 `SHARE_YOUR_TERMINAL_CONFIG`。help/version 不读取配置。上述参数校验成功并不表示远程操作已经实现。CLI 布尔扩展只能显式传入，不能以 false/zero 判断是否设置。`SHARE_YOUR_TERMINAL_ADMIN_PASSWORD_FILE` 只预留给 P07 管理命令，P01 不读取它。

## writer 使用与恢复

`config.Open(ctx, path, overrides, store)` 仅打开已存在的受保护文件；`Snapshot.Values()` 返回有效值副本，`DiskValues()` 返回未加覆盖的磁盘副本。更新必须编辑 DiskValues，再调用 `Update(ctx, expectedRevision, digest, candidate)`；digest 是原文件精确字节的 SHA256。writer 自增 revision，拒绝 stale revision/digest 及溢出。文件级用户配置不能直接作为管理 DTO。

每实例可取消 gate 与持久 sidecar `.lock` 上的 OS 锁协调同/跨进程。锁文件不包含账号或会话内容，进程退出由 OS 释放锁；不删除并重建锁 inode。POSIX 文件拒绝其他用户权限且要求当前用户所有，目录要求当前用户所有的 0700；Windows 检查 owner/DACL，只允许当前用户、SYSTEM、Administrators 的有效 allow ACE，拒绝未知 ACE 类型。临时文件权限复制原文件，不扫描或清理其他任务临时文件。崩溃时可能留下 `.syt-config-*`，由部署者确认无活动 writer 后处理；不承诺零残留。

顺序为校验 → 持锁重读 CAS → 同目录独占 temp → 权限保留 → 全量写 → 文件 sync/close → 最后字节/权限 CAS → 平台 replace → 耐久屏障 → snapshot publication。replace 前取消/失败保留旧文件及快照。replace 之后不因取消声称撤销，必须完成耐久判断。Windows 使用 `MoveFileEx(REPLACE_EXISTING | WRITE_THROUGH)` 和 `LockFileEx`；没有通用非提权 POSIX directory-fsync 等价操作，完成保证限定于 Windows API/文件系统，不声称断电测试已通过。POSIX 使用 rename 与目录 fsync；存储硬件、网络文件系统及 OS 的耐久保证仍有边界。

replace 已成功而耐久屏障失败返回 `CONFIG_DURABILITY_UNKNOWN`，旧运行快照保留且 `Degraded()` 为 true。后续 Update/Reload 全部冻结。只有 `Recover(ctx)` 对精确 pending digest、原权限、安全配置/无明文重读并同步成功才发布。恢复过程中取消保持冻结。成功 Change 的 `Published` / `AccountChanged` 为 P07 提供撤销旧管理登录的提交信号；普通失败或未知耐久性不得发出该信号。P01 尚未实现管理登录，因此不声称已撤销实际 cookie。

显式 `Reload` 需要调用者旧 revision/digest，外部变更须提升 revision，合法新文件才发布。不同进程的快照并非广播同步，消费者显式 reload。非协作编辑器在最后 CAS 与 replace 之间仍可竞争，本地文件不能提供数据库式 CAS；外部编辑要求原子保存并显式 reload。禁止用默认密码或新账号掩盖读取、权限或恢复失败。

## 依赖与证据

TOML 使用固定 `github.com/pelletier/go-toml/v2 v2.4.3`（MIT），采用官方 strict unknown-field decoder；系统边界使用固定 `golang.org/x/sys v0.46.0`（BSD-3-Clause）。标准库没有 TOML parser 与跨平台文件锁。依赖锁在 go.mod/go.sum；产品不依赖外部解释器。实际发布体积和漏洞门禁由 P01 后续工具任务记录。

测试包含真实临时目录/替换、跨进程锁、读/写/短写/sync/close/权限/replace/CAS 注入、合成账号 hash、恢复取消、immutable snapshot、override 不落盘及 parser fuzz。当前 worker 的 macOS 自动验证不等于 Windows 原生验证，Windows 编译检查仅为编译证据；目录耐久、占用文件和 ACL 仍需 Windows 原生验收。


## P01 配置边界回归

测试专用 Windows helper 创建当前用户拥有、禁止继承外部 ACL 的私有目录，并给配置、锁、临时文件提供当前用户的可继承 full-access ACE；Unix helper 保留 0700/0600。生产 owner/DACL 白名单没有放宽。Windows 负向用例分别构造目录与文件的有效 Everyone allow ACE，以及从真实父目录继承的 Builtin Users allow ACE；先读取实际 ACE、权限 mask 与 inherited/inherit-only flags，再断言拒绝。目录继承用例不伪造 inherited 标记。原生结果与未验边界见 P01 基础证据。

编译后的 CLI 对非法 public URL 精确返回退出 2、空 stdout 和固定 INVALID_CONFIG 文本；合法 origin 仍返回 UNSUPPORTED/退出 1，表示远程服务尚未实现。回归隔离 SYT 环境变量，保留每次进程五秒终止约束，并检查原文件没有因环境/CLI 覆盖被写回。
