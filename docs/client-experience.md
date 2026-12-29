# 被控端缓存、Go TUI 与会话指标

2026-09-27。设计要求已更新；本文件不是 SSH 服务实现完成证明。

## 已确认决定

- 连接命令（`ssh -J HOST[:PORT] SESSION-ID`）仅在被控端本地显示，由用户发给协助方；它不含秘密。平台后台/API 不提供复制、模板、会话编号或路由身份。
- 用户排除 SSH 客户端和终端自身漏洞后，产品按能力边界默认禁止被控端控制主控。不开放反向执行/RPC、agent/X11/远程转发、主控本地服务；文件下载必须由主控主动发起。
- **最终技术选择：客户端与平台用 Go 实现，被控端 TUI 不引入 Vue TUI、Node 或 Bun。** 管理后台网页自 P10 起用 React、shadcn（Base UI 版本）与 Tailwind CSS v4 编写，构建产物由 `go:embed` 内置（见 [ADR-0002](decisions/0002-admin-web-ui-react.md)）；最终用户和平台运行时都不需要 Node 或其他 JavaScript 运行时。
- 终端深色，网页后台浅色。指标每 2 秒更新，仅当前协助会话。

## 推荐目录与两种下载模式

默认建议 `cached`：缓存二进制，重复启动只在缓存缺失或校验失败时下载。另提供 `ephemeral`：本次程序也放临时目录，正常退出清理。

| 系统 | 程序缓存建议 | 会话临时数据 |
|---|---|---|
| macOS | `~/Library/Caches/share-your-terminal/releases/<version>/<arch>/<digest>/` | 系统临时目录下独占的 `share-your-terminal-*` 目录 |
| Linux | `$XDG_CACHE_HOME/share-your-terminal/releases/`，未设置时 `~/.cache/share-your-terminal/releases/` | 合适的 `$XDG_RUNTIME_DIR`（验证权限/容量）或系统临时目录下独占目录 |
| Windows | `%LOCALAPPDATA%\ShareYourTerminal\Cache\releases\<version>\<arch>\<digest>\` | `%TEMP%` 对应的系统临时目录下独占 `share-your-terminal-*` 目录 |

目录路径通过系统 API/Go `os.UserCacheDir`、`os.TempDir` 解析，不硬编码某用户的绝对路径。Windows 可以用 Known Folder API 处理重定向。程序如受企业 noexec/应用控制限制，报告原因并允许显式指定目录，不提权绕过。

Program Files 更适合正式的全机安装，通常需要管理员授权，不适合作为本工具普通用户一行启动的默认目录。若未来支持长期手工安装，可使用 Windows 用户级 Programs 目录/正式安装包，但它是另一种分发方式。缓存目录可以删除再下载，不是必须永久保留的安装位置。

`tmp` 不是“解除占用自动删除”的通用约定；重启是否清理取决于系统与策略。应用自己清理才是主要机制，系统清理仅是补充。不得宣传重启必定删除 Windows `%TEMP%` 中全部文件。

## 复用、更新与清理

1. 从可信发行清单解析目标版本、OS、架构、发行身份和摘要；不因服务器返回任意 URL 就执行代码。
2. 缓存命中必须校验实际字节/签名、文件类型与用户所有权，不能只看文件名或 `--version`。
3. 下载写入同卷 `.partial` 临时文件，验证后原子发布；下载锁和运行锁协调并发，避免部分文件被另一个启动器执行。
4. 运行时固定一个版本目录，不原地覆盖正在运行的 EXE。程序持有可跨进程验证的使用锁；PID 文件只能辅助，不能单独应对 PID 复用。
5. 退出时清理会话目录；缓存模式保留已验证程序。清理旧版本先非阻塞获取独占锁，正在使用则跳过。
6. 下次启动回收已确认属于本工具且未使用的孤儿目录，不追随 symlink/reparse point，不扫描删除不归本工具管理的临时文件。
7. 提供 `share-your-terminal cache clean`（计划接口）删除未使用版本。无需注册开机清理服务。未运行工具时，不承诺持续后台清理。
8. 缓存只含程序、发行验证材料和缓存管理信息。私钥、授权、命令输出、文件活动历史全部不得进入缓存。每次新会话照常生成新密钥。

Windows 由启动 PowerShell 等待 EXE 结束后清理一次性目录；文件仍被占用时报告并下次重试。

## TUI 技术与 Vue 调研结论

`vue-termui` 确实存在，基于 Vue 3 + OpenTUI；Bun 和 OpenTUI 官方提供单可执行文件打包途径，所以 **使用 Vue TUI 不等于要求最终用户手工安装 Node/Bun**。但二进制需要携带运行时/原生组件，Go 控制内核与该 UI 之间也要设计进程通信和生命周期。

用户随后选择以体积为优先、仅用 Go，因此不采用该方案。被控 TUI 建议用 Go 的 Bubble Tea/Lip Gloss，按需求选择组件，不引入 Markdown/WebView/浏览器引擎等无关依赖。开始实现前固定依赖版本并测量实际产物。

体积预算通过各目标平台发布构建测量：未压缩二进制、下载包、是否有附带动态库分别列出。可评估 `CGO_ENABLED=0`、`-trimpath`、`-ldflags='-s -w'`，但须先验证对应终端/SSH 库支持。不上来承诺某个 MB 数，也不默认采用可能干扰签名与安全软件识别的可执行压缩器。

## 指标语义

### 采样与流量边界

- 单位：速率 `KiB/s` / `MiB/s`，累计量 `KiB` / `MiB` / `GiB`，明确二进制单位。
- 方向相对被控端：发送＝被控到主控；接收＝主控到被控。UI 同时用文字方向，不只依赖箭头或颜色。
- 本地统计点放在内层 SSH 会话流进入/离开中继传输适配器的边界，每字节只计一次；包含内层 SSH 协议开销，不含外层 TLS/WebSocket/IP 重传。标签为“协助通道流量”，不称网卡线速或纯文件大小。
- 文件传输进度另按文件有效载荷统计，两者有合理差异，不互相累加。
- shell 子进程自行 `curl` 外部站点、系统更新或浏览器流量不经过该协助通道，不能计入本指标；其随后经 SSH 返回的输出会被计入。
- 使用单调时钟，速率＝累计字节差/实际 elapsed time；UI 每 2000ms 获取一次快照，不假设调度间隔永远精确 2 秒。
- 采样窗口默认最近 120 秒/60 点，仅内存；事件流中的命令、断链、停止等即时更新，不被 2 秒采样节奏阻塞。

### 延迟

- “到中继 RTT”由当前连接的应用层 ping/pong 实测，明确是链路段而不是 ICMP。
- “主控↔被控 RTT”仅在双方支持端到端探测时显示独立样本；标准 OpenSSH 没有可依赖的通用主控探针时显示 `— / 对端未提供`，不拿中继 RTT 加倍或拼凑成端到端延迟。
- 过期/超时样本显示未知与样本年龄，不能显示 0ms；低延迟/断线状态附文字，不能只用绿/红色。

### 双向同步不会打开反向控制

Go 内核作为状态源；本地 TUI 订阅有类型的事件，并发送经过 allowlist 的本地意图（展开、过滤、暂停滚动、结束会话）。如果提供主控可见状态，则仅经已授权内层通道发送声明过的状态消息，不暴露通用远端 RPC 或本地执行入口。

平台网页通过其管理通道接收脱敏计数快照，只含独立展示 ID、状态、系统/版本、通道数与流量计数，不含 RTT（见[管理后台](deployment/admin.md)）；没有终端文本、文件路径、身份指纹或连接命令。平台的网络统计与被控端统计点可能不同，必须标注边界，不能声称两个计数逐字节天然相等。

## 界面方向与原型边界

- 深色终端：btop 式紧凑信息密度，顶部会话状态/显眼停止，指标带与120秒趋势，左命令右文件活动，底部覆盖说明和键盘提示。
- 浅色后台：轻量导航、在线列表和必要的状态/网络数据。无“连接”“复制 SSH”“终端回放”“文件浏览”入口。
- 原型全部采用明确标记的合成数据。模拟每 2 秒更新，证明布局与交互，不证明真实 SSH 流量采集或双向安全边界已实现。

## 官方参考

- [Go UserCacheDir](https://pkg.go.dev/os#UserCacheDir)
- [XDG Base Directory](https://specifications.freedesktop.org/basedir/latest/)
- [Windows Known Folders](https://learn.microsoft.com/en-us/windows/win32/shell/knownfolderid)
- [Windows 安装上下文](https://learn.microsoft.com/en-us/windows/win32/msi/installation-context)
- [Apple 文件系统目录](https://developer.apple.com/library/archive/documentation/FileManagement/Conceptual/FileSystemProgrammingGuide/FileSystemOverview/FileSystemOverview.html)
- [Vue TermUI](https://github.com/vue-terminal/vue-termui)
- [Bun 独立可执行文件](https://bun.sh/docs/bundler/executables)
- [OpenTUI 独立可执行文件](https://opentui.com/docs/reference/standalone-executables/)

## 历史滚动补充

命令与文件面板拥有独立的固定高度滚动区；标题、筛选与覆盖说明留在滚动区之外。事件按旧到新排列。位于底部时跟随追加，离开底部后保持阅读位置，下方悬浮向下箭头显示“回到最新”与新动态数量；点击或在列表按 End 回到底部并恢复跟随。两个面板互不影响，命令展开也不触发页面级滚动。

当前浏览器原型每 6 秒追加合成活动，亦可点击“新增示例”；每栏最多保留 200 条示例，实际产品历史上限按配置决定。指标的暂停不暂停活动流，结束模拟会话则停止追加。
