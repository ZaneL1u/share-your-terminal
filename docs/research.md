# 同类产品与可复用设计

核对日期：2026-09-27。以下描述来自官方项目/文档。本轮没有部署这些新产品做横向性能测试；Upterm 0.24.0 的实际行为另有前序受控测试。当前源码/官网可能晚于部署版本，不混称能力。

| 项目 | 官方定位及做法 | 对本项目的参考 | 明确差距 |
|---|---|---|---|
| [Upterm](https://github.com/owenthereal/upterm) / [文档](https://upterm.dev/) | 反向 SSH 隧道，共享终端；会话公钥授权、可选 SFTP，支持 WebSocket 接入 | 一行启动、反向连接、标准 SSH 使用体验 | 既有 0.24.0 会话 handler 要求 PTY，不能直接当可靠非交互 exec；现有部署启动参数禁用 SFTP，不代表所有版本都不支持 SFTP |
| [tmate](https://github.com/tmate-io/tmate) / [自托管服务](https://github.com/tmate-io/tmate-ssh-server) | 基于 tmux 的终端共享，支持 SSH 加入；服务端提供 Docker 镜像 | 简短连接命令、临时终端协作、读写/只读会话概念 | 主目标是共享终端；不能据此推断满足我们的原生 Windows、完整 exec 与文件事件观测要求 |
| [sshx](https://sshx.io/) / [源码](https://github.com/ekzhang/sshx) | Rust 轻量服务、多平台客户端、浏览器多人协作；官方明确端到端加密、服务端看不到输入内容 | 平台不读取内容、跨平台启动、实时协作 | 官网主要入口是浏览器共享终端，不应当作标准 SSH exec/SFTP 平台替代品 |
| [MeshCentral](https://docs.meshcentral.com/) / [Assistant](https://docs.meshcentral.com/meshcentral/assistant/) | 开源设备管理、远程终端、文件和桌面；有协助组件及管理接口 | 部署、设备状态、协助可见性与界面设计 | 偏设备管理，包含与“无历史临时平台”不同的状态和功能；纯 SSH、零驻留及平台不见内容不能未经验证就宣称满足 |
| [sish](https://github.com/antoniomika/sish) | 使用 SSH 提供 HTTP/WebSocket/TCP 反向隧道 | 路由层与会话端点分离 | 隧道本身不实现被控端 SSH exec、授权、文件事件和 TUI |

结论是可借鉴现有工具的连接体验与协议实现，不把任何一个工具未经适配直接认作全部需求的完成品。本项目的主要组合是：标准 SSH 的可靠 exec/SFTP、无固定工作站公钥、被控端本地透明活动、平台不持有用户私钥与内容、无业务会话时限。

## 技术事实与约束依据

1. [微软：Windows curl](https://learn.microsoft.com/en-us/windows/curl/)：Windows 有 curl.exe；PowerShell 5.1 的 curl 别名可能指向 Invoke-WebRequest。下载工具相似不意味着 shell 执行语法相同。
2. [微软：DeleteFileW](https://learn.microsoft.com/en-us/windows/win32/api/fileapi/nf-fileapi-deletefilew)：打开的文件句柄/映射会影响删除，不能假设运行中的 EXE 随时可清理。由引导父进程等待退出后清理更适合该场景。
3. [OpenSSH ssh_config](https://man.openbsd.org/ssh_config)：ProxyJump 通过跳板建立到目标的转发连接；最终目标配置不一定适用于跳板；agent/X11 转发会扩展远端对本地资源的访问。
4. [RFC 4253](https://www.rfc-editor.org/rfc/rfc4253.html) 与 [RFC 4252](https://www.rfc-editor.org/rfc/rfc4252.html)：SSH 传输和认证协议基础。平台不持有私钥与平台网络从未传输公钥是不同命题；主机身份验证不能靠禁用检查替代。
5. [Go SSH 包](https://pkg.go.dev/golang.org/x/crypto/ssh)：提供 Go SSH 协议客户端/服务端基础，不自动提供跨平台进程管理、完整授权策略和可视化审计。
6. [微软：ConPTY](https://learn.microsoft.com/en-us/windows/console/pseudoconsoles)：Windows 交互终端用伪控制台；非交互 exec 的独立 stdout/stderr 应使用独立进程管道。
7. [OWASP 密码存储](https://cheatsheetseries.owasp.org/cheatsheets/Password_Storage_Cheat_Sheet.html)：新系统优先考虑带盐 Argon2id，密码不得用普通 SHA256 或可逆加密代替密码哈希。配置参数需经平台资源评估。
8. [Bubble Tea](https://github.com/charmbracelet/bubbletea) 与 [鼠标示例](https://github.com/charmbracelet/bubbletea/blob/main/examples/mouse/main.go)：Go TUI 可处理键盘、鼠标和终端视图；可展开列表仍需项目实现。

## 尚需 PoC 的工程判断

- 固定 SSH 网关端口 + ProxyJump + 反向 WSS 字节流应可满足普通 SSH 与内层端到端加密，但本项目尚未写代码验证流控、取消和重连竞态。
- 普通用户态 SSH/SFTP 事件不能保证覆盖任意子程序内部所有文件读取；设计必须公开观察范围，系统级审计是另一项工程。
- 程序退出尽力清理工具文件，不承诺消除系统缓存、日志、转储或用户命令造成的修改。
- 同账号完整 shell 能力不构成对被控端观察器的防篡改隔离。
- 无持久化会话历史与跨重启永久撤销名单相互牵制；本项目以被控进程本地销毁授权作为主要终止机制。
