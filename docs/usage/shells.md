# Shell 与执行语义

`share-your-terminal host` 在本机同意后提供 exec 与 PTY shell。执行器绑定这次启动的本机同意，停止共享后不能再创建进程；连接恢复不会重放命令。

## 非交互 exec

SSH `exec` 载荷必须为完整、合法 UTF-8，最大 32768 字节，拒绝 NUL、截断、额外尾部和超限内容。Unix 校验目标本机 `SHELL` 为绝对路径、普通可执行文件，通过 `-c` 调用；缺失或不可用时报启动失败，没有静默备用 shell。Windows 默认使用 `%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe`，即 Windows PowerShell 5.1，参数为 `-NoLogo -NoProfile -NonInteractive -Command`。

Windows 使用固定短 launcher，严格解码受保护的目标本机临时文件。原始命令不会放进 Windows 命令行，也不把应用 stdin 当脚本。目录先建立当前用户保护 DACL，文件在第一字节之前验证 DACL；持有原目录、file ID 与读取句柄，进程和泵全部 join 后只删除原对象。文件不进入平台、缓存或历史。异常退出、断电、同账号恶意修改和系统级缓存仍可能造成残留，不承诺完美擦除。

stdout 和 stderr 使用独立 SSH data / extended-data 1，保留实际 shell 进程给出的字节，排空后发送原始 unsigned uint32 exit-status。Unix 被信号结束使用独立 exit-signal；没有可靠结果的 EOF 属于 unknown，不生成成功。

Windows PowerShell 的对象管道会格式化、编码和转换 native 程序输出，`-Command` 也会把普通 native child 的退出状态归一化为 PowerShell 的成功/失败语义；传输不能撤销 shell 本身的转换。需要字节输出时，使用 `[Console]::OpenStandardOutput()` / `OpenStandardError()` 写 bytes。显式 `exit` 保留 PowerShell 进程的 uint32 值，包含负 int32 所表达的高位状态；SSH `exit-status` 原样携带该 uint32 值，不能用 int-only 便捷结果冒称原始退出状态。PowerShell 语言错误按实际失败结束，不伪造成功。

## cwd 与环境

启动目录默认是目标进程的工作目录。显式目标本机目录必须存在，并通过进程属性设置。SSH RFC4254 没有 cwd 请求，本后端拒绝该扩展，不插入 `cd`。

子进程默认继承目标本机进程的环境，不继承主控的环境。SSH env 默认全部拒绝；嵌入者可通过目标本机明确策略启用 LANG、LC_ALL、LC_CTYPE、TERM、COLORTERM 的子集。每通道最多 64 项、合计 32768 字节；值必须合法 UTF-8、没有 NUL，以进程属性覆盖同名环境。策略不来自平台，环境不会插入 shell 语句。

## 交互终端

Unix PTY 使用独立 session / controlling terminal；Windows ConPTY 使用真实 pseudo-console，每个通道一个终端。Windows 交互入口先移除 PSReadLine，使用 ConsoleHost 输入，避免默认 PSReadLine 自动保存本次输入；用户自己加载模块或 shell 代码仍能写入文件，这不构成文件沙箱。两种终端本来合并 stdout/stderr，不能声称可拆出独立 stderr。`shell`、`exec`、`subsystem` 互斥，每通道最多尝试一次启动。`subsystem` 只接受 `sftp`，且只在没有分配 PTY 的通道上；其他子系统一律拒绝。

尺寸为 1–32767 行/列，像素尺寸也有上限；请求必须完整。terminal modes 校验 RFC4254 已定义的有界值，重复 opcode、截断的 uint32 和错误终止符均拒绝。[RFC4254 第 8 节](https://www.rfc-editor.org/rfc/rfc4254.html#section-8) 的未知 1–159 mode 是可忽略提示；160–255 立即停止解析，整个模式字符串仍受 1024 字节限制。IUTF8（[RFC8160](https://www.rfc-editor.org/rfc/rfc8160.html) opcode 42）接受 0/1，在 Linux 应用，在没有该属性的 macOS/ConPTY 忽略。Unix 应用目标平台存在的控制字符及输入/输出/local/parity flags；目标平台没有的兼容 mode、CS7/CS8 和传输 baud 提示不改变 PTY 默认值。PTY 是软件通道，不承诺硬件串口 baud。Windows ConPTY 不提供 Unix termios，接受合法模式提示并由 Console/application 管理实际模式。完整 terminal stream 的控制序列保留原样，需配合经验证的主控终端安全配置；本模块不声称桌面交互/剪贴板安全已验收。

Unix 支持 HUP、INT、QUIT、TERM、KILL、USR1、USR2，发送到仍被原子拥有的进程组；其它信号拒绝。Windows TERM/KILL 终止整个受管 Job，不模拟 POSIX graceful signal；其它信号拒绝。resize、signal、退出与取消同步保护，终端输入 EOF 不提前关闭终端输出端点。

Windows 子进程以 suspended 创建，使用原 CreateProcess process/thread 句柄，加入原 Job 后才 resume。pipe 模式只继承 stdin/stdout/stderr；ConPTY 清空父进程标准句柄，防止输出绕过终端。Job 禁止 breakaway，结束后确认活跃成员归零。Unix 先观察直接子进程退出，保持未 reap 的身份，在终止原进程组之后 reap，避免 PID 重用竞态。

取消关闭受管树和流端点并 join 所有本地 worker；5 秒只用于清理，不是命令执行期限。Unix daemonize / 新 session、同账号恶意进程及用户显式操作仍可逃离受管树；不承诺撤销命令对文件、服务或网络的所有影响。

## 活动与依赖证据

真实 exec 和 PTY 的创建、输出、终止与取消发出 target-local Started、Chunk、Exited、Cancelled；包含独立 execution / connection / channel ID。Chunk 为复制且不可变的原始字符串，单块最多 4096 字节。TryPublish 为非阻塞协议，内置 Queue 有固定容量，满队列丢观察事件而不改变或截断真实传输；这里不实现 store 或历史持久化。

Unix 终端边界新增 [creack/pty v1.1.24](https://github.com/creack/pty/tree/v1.1.24)，MIT，Go module/checksum 锁定；Windows ConPTY/Job 继续用 x/sys v0.48.0，SSH 保持 x/crypto v0.57.0，x/term v0.46.0，Go 1.26.6。依赖选择只为 Open/resize terminal 的 OS 边界，不使用演示代码的无界复制模式。Windows 行为依据 [Microsoft ConPTY 文档](https://learn.microsoft.com/en-us/windows/console/creating-a-pseudoconsole-session) 与 [父进程重定向标准句柄的 ConPTY 说明](https://github.com/microsoft/terminal/discussions/15814)。

2026-10-05 使用 govulncheck v1.8.0 扫描 process slice，实际调用/导入包为 0 漏洞；已有 x/crypto/openpgp 模块级 GO-2026-5932 不在产品调用/导入路径，保留报告，不宣称模块级零告警。PTY module 只有 Go 源码，没有产品动态运行时依赖。当前公开 CLI host 已组装真实执行后端，六目标 cross build 仍只证明编译；最终产品体积、完整三 OS/native 和真实 24 小时验证仍由后续验收任务绑定候选摘要。

依赖体积测量（2026-10-05，macOS arm64，Go 1.26.6）：v1.1.24 模块的 48 个非测试 Go 源文件合计 28246 字节；本机 process 测试二进制的 4 个实际链接 creack/pty 符号合计 1056 字节（`go tool nm -size`）。完整测试二进制 7027410 字节包含测试框架与其它依赖，不能当作发行资产或完整产品增量；P03 公开 CLI 接线后仍须测量最终下载包/二进制。

执行 handle 的 owner 必须调用 `Close`，即使 SSH 启动应答失败、stream 尚未建立，或此前已经调用 `Cancel`。`Close` 取消并且 exactly-once wait/reap、join、清理；取消请求本身不代表清理已完成。shell exit-status 仍描述真实 shell 结果，不能当作临时文件清理成功的证明。T003 后续负责将最终本地清理错误独立呈现，不能据此伪造 shell 非零退出。

## P03 channel 收尾与本地诊断

正常 exit-status 与两路输出排空后，只关闭该 channel 并 join 输入/输出/wait；不因正常 requests EOF 取消同一认证连接的 sibling 或后续 channel。结果尚未发完、提前关闭、Stop、传输丢失和饱和输出仍走可取消清理。公开 host 的固定 stderr 诊断与最终错误报告共用受拥有的可取消 writer，满 pipe 不阻止本机停止和 owned material 清理。精确的旧源码证明、调度边界与仍未验范围见 P03 生命周期修复。

三 OS dispatcher 的 P03 模式会实际运行并记录 PTY/ConPTY/Job、resize、信号、部分启动、受管资源关闭及公开 CLI 行为，不能用 crossbuild 或普通 SSH 远程启动等同真实桌面验收。Windows 仅 ordinary-user 验证获用户豁免；记录实际 token/elevation/admin，支持仍 pending。
