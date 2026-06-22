# Share Your Terminal

临时分享当前用户的终端，使用标准 SSH/SFTP 进行协助。目标端采用深色 Go TUI，管理员后台采用浅色网页。

身份中继、SSH 执行与终端、SFTP/SCP 传输、本地活动显示、一行启动与缓存、TUI 与管理后台均已实现。项目处于早期版本（0.1.x），在 macOS、Linux 与 Windows 上做过真机验证；接口与部署方式仍可能调整。

从[使用说明](guide/getting-started.md)或[贡献指南](development/contributing.md)开始。查看发行状态与[安全边界](security/model.md)。

协助方使用平台登记的固定公钥，用标准 `ssh -J` 一行接入；被控用户在本机用方向键确认（默认 No），把屏幕上的一行命令发给协助方。平台只保存协助方公钥，不保存会话内容、私钥或访问历史，内层 SSH 端到端加密。平台是“谁能连”的信任根，见[安全边界](security/model.md)。会话没有业务期限、空闲到期或周期重新授权。
