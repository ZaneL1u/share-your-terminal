# Share Your Terminal

Temporary, consent-based remote terminal assistance in pure Go. The person who needs help pastes one line (`irm https://<domain>/win | iex` or `curl -fsSL https://<domain>/mac | sh`), reads the security notice and confirms with Enter (YES is preselected; Esc, q and Ctrl-C refuse) and sends the helper the single `ssh -J <domain>[:port] <session-id>` line shown on screen. The helper connects with their own standard `ssh`, `scp` or `sftp`, using a public key registered on the self-hosted platform; the inner SSH session is end-to-end encrypted. The shared terminal shows a live dark TUI of every connection, command and transfer, and stopping the process revokes access immediately. The platform (`syt-server`, Docker) stores helper public keys only, never private keys, commands, file contents or session history. It is the trust root for who may connect: a compromised platform can register its own key, so run it on a dedicated server. Documentation is currently in Chinese.

纯 Go 临时远程终端协助。被控用户粘贴一行命令（`irm https://<域名>/win | iex` 或 `curl -fsSL https://<域名>/mac | sh`），看清安全提示后回车同意（默认 YES），把屏幕上的一行 `ssh -J <域名>[:端口] <会话编号>` 发给协助方；协助方用平台登记过的公钥和自己的标准 `ssh`、`scp`、`sftp` 连接，内层 SSH 端到端加密。被控端用深色 TUI 实时显示连接、命令与传输，平台提供浅色单管理员后台，用于管理协助方公钥（每次变更需重新输入密码，可选 TOTP）。

当前状态：早期版本（0.1.x）。身份中继、SSH 执行与终端、SFTP/SCP 传输、被控端活动界面、一行启动与缓存、管理后台均已实现，在 macOS、Linux 与 Windows 上做过真机验证；接口与部署方式仍可能调整。欢迎试用和反馈。

平台只保存协助方公钥，只转发加密会话载荷与明确允许的路由元数据，不保存私钥、命令、文件内容、访问日志或会话历史。后台不提供连接命令或会话编号。平台是“谁能连”的信任根：平台被攻破时攻击者可以登记自己的密钥连进会话，因此建议部署在独立的小服务器上，见[安全边界](docs/security/model.md)。用户可随时停止；授权提示默认选中 YES，Esc、q、Ctrl-C 都会拒绝；没有会话期限、空闲到期或周期重新授权。

开发机使用 [go.mod](go.mod) 固定的 Go 1.26.10：

```sh
go build ./cmd/syt ./cmd/syt-server
make verify
make race
```

文档、真实浏览器测试和修改管理后台前端额外使用 Node，仅用于研发。后台产物已构建并提交，`go build` 与 `make verify` 不需要 Node；修改 `web/admin/` 的步骤见[贡献](CONTRIBUTING.md)：

```sh
npm ci
npm run docs:build
npm run docs:check-links
npm run admin:build   # 仅在修改管理后台前端时
```

[使用](docs/guide/getting-started.md) · [部署](docs/guide/deployment.md) · [架构](docs/architecture.md) · [贡献](CONTRIBUTING.md) · [安全](SECURITY.md) · [MIT](LICENSE)
