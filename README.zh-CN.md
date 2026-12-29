<p align="center">
  <img src="docs/public/logo.svg" width="96" height="96" alt="Share Your Terminal 标志">
</p>

<h1 align="center">Share Your Terminal</h1>

<p align="center">
  纯 Go 编写的临时远程终端协助工具。<br>
  一行命令分享，协助方用标准 <code>ssh -J</code> 接入，端到端加密，随时可以停止。
</p>

<p align="center">
  <a href="LICENSE"><img alt="License: MIT" src="https://img.shields.io/badge/license-MIT-blue.svg"></a>
  <a href="https://github.com/ZaneL1u/share-your-terminal/releases/latest"><img alt="Release" src="https://img.shields.io/github/v/release/ZaneL1u/share-your-terminal?sort=semver"></a>
  <a href="go.mod"><img alt="Go 1.26.12" src="https://img.shields.io/badge/go-1.26.12-00ADD8.svg?logo=go&logoColor=white"></a>
  <a href="https://github.com/ZaneL1u/share-your-terminal/actions/workflows/verify.yml"><img alt="Verify" src="https://github.com/ZaneL1u/share-your-terminal/actions/workflows/verify.yml/badge.svg"></a>
  <a href="https://github.com/ZaneL1u/share-your-terminal/actions/workflows/codeql.yml"><img alt="CodeQL" src="https://github.com/ZaneL1u/share-your-terminal/actions/workflows/codeql.yml/badge.svg"></a>
  <a href="https://github.com/ZaneL1u/share-your-terminal/actions/workflows/pages.yml"><img alt="Docs" src="https://github.com/ZaneL1u/share-your-terminal/actions/workflows/pages.yml/badge.svg"></a>
</p>

<p align="center">
  <a href="README.md">English</a> · <b>简体中文</b> ·
  <a href="https://zanel1u.github.io/share-your-terminal/">文档站</a> ·
  <a href="https://zanel1u.github.io/share-your-terminal/playground">在线演示</a> ·
  <a href="CHANGELOG.md">更新日志</a>
</p>

---

有人电脑出了问题需要帮忙。对方在终端里粘贴一行命令，看完一段简短的安全提示后回车，屏幕上就会出现一行 `ssh -J …`，把它发给你。你用自己电脑上的 OpenSSH 客户端连进去，凭的是团队事先登记在自托管平台上的公钥。协助过程中，对方在全屏界面里看得到每一次连接、每一条命令和每一次文件传输；按一下 Ctrl-C，协助立即结束。

中间的平台看不到会话内容：内层 SSH 连接端到端加密，平台只保存协助方公钥，不保存私钥、命令、输出、文件内容、访问日志或会话历史。

## 目录

- [工作方式](#工作方式)
- [功能](#功能)
- [快速开始](#快速开始)
- [安全与隐私](#安全与隐私)
- [项目状态](#项目状态)
- [文档](#文档)
- [从源码构建](#从源码构建)
- [参与贡献](#参与贡献)
- [许可证](#许可证)

## 工作方式

```text
被协助的人                        平台                                   协助方
┌──────────────┐  WSS 注册 + 转发  ┌───────────────────────┐   SSH 网关   ┌──────────────┐
│ 被控端       │ ────────────────▶ │ 只转发加密载荷         │ ◀────────── │ ssh -J …     │
│ 本机同意 + TUI│ ◀──────────────── │ 保存协助方公钥         │             │ scp / sftp   │
└──────────────┘     内层 SSH 端到端加密，平台无法解密                 └──────────────┘
```

一共三个角色：

| 角色 | 频率 | 要做的事 |
|---|---|---|
| 部署者 | 一次 | 用 Docker 部署 `share-your-terminal-server`，在管理后台登记团队成员的 SSH 公钥 |
| 协助方 | 一次 | 把平台的两行 `known_hosts` 加入本机；需要能直接访问平台的 SSH 网关端口 |
| 被协助的人 | 每次 | 粘贴一行启动命令，确认安全提示，把屏幕上的一行命令发给协助方 |

## 功能

- **一行启动，先问再连。** 启动脚本先验证发布者签名的清单和程序的 SHA-256，再运行程序。安全提示总会显示，默认选中 YES，回车即同意；Esc、`q`、Ctrl-C、EOF 或没有终端都是拒绝。
- **协助方只用标准 OpenSSH。** `ssh`、`scp`、`sftp` 加 `-J` 即可，协助方不需要安装任何程序。
- **各系统都是真终端。** Windows（ConPTY）、macOS、Linux 上的交互式 PTY shell，stdout/stderr/退出码精确分开的命令执行，以及 SFTP 和 SCP。
- **协助过程看得见。** 深色全屏界面实时列出连接、命令、输出和文件传输，每 2 秒刷新本次会话的流量。点击连接命令或按 `C` 即可复制。
- **中英双语。** 终端语言或系统界面语言任一为中文就显示中文，否则显示英文。
- **不留后门。** 没有会话期限、空闲到期、开机自启或系统服务，停止进程即收回授权。每个用户的缓存只保留验证过的发行程序。
- **小而自托管的平台。** `share-your-terminal-server` 自带浅色单管理员后台，每次修改密钥都要重新输入密码，可选 TOTP；在 Docker 中以只读根文件系统运行，不写容器日志。

## 快速开始

> 没有公共的托管平台，需要部署自己的 `share-your-terminal-server`（用 Docker 一条命令即可，见下文）。下面的域名都是占位符。

**被协助的人**：粘贴一行命令。

```powershell
irm https://relay.example/win | iex          # Windows PowerShell
```

```sh
curl -fsSL https://relay.example/mac | sh    # macOS / Linux
```

确认安全提示后，把屏幕上显示的那一行发给协助方，例如：

```text
ssh -J relay.example:2222 share-your-terminal-k7m2p9x4qa
```

这一行不含秘密，只有在平台登记过的公钥才能用它连接。按 Ctrl-C 或关闭窗口即可结束。

**协助方**：先一次性信任平台的主机密钥，之后直接使用收到的命令。

```sh
curl -fsSL https://relay.example/ssh/known_hosts >> ~/.ssh/known_hosts
ssh -J relay.example:2222 share-your-terminal-k7m2p9x4qa                 # 交互终端，或在末尾加要执行的命令
scp -J relay.example:2222 ./fix.patch share-your-terminal-k7m2p9x4qa:    # 传文件
sftp -J relay.example:2222 share-your-terminal-k7m2p9x4qa
```

**部署者**：在一台装好 Docker、域名已解析过来的 Linux 服务器上，一条命令部署好平台并自动配置 HTTPS（[说明](deploy/docker/README.md)）：

```sh
curl -fsSL https://raw.githubusercontent.com/ZaneL1u/share-your-terminal/main/deploy/docker/install.sh | sh -s -- --domain relay.example.com
```

服务端镜像是 `ghcr.io/zanel1u/share-your-terminal`；二进制、签名的客户端清单、SBOM 和来源证明在 [GitHub Releases](https://github.com/ZaneL1u/share-your-terminal/releases)。手工部署见[部署指南](docs/guide/deployment.md)。

想先看看界面，可以打开[在线演示](https://zanel1u.github.io/share-your-terminal/playground)：它用真实的渲染代码和合成数据回放，不连接任何机器。

## 安全与隐私

- **平台保存什么：** 协助方公钥、平台自己的基础设施密钥与配置、管理员密码摘要。平台转发端到端加密的会话载荷和必要的路由元数据。
- **平台从不保存：** 私钥、连接授权、命令、输出、文件内容、访问日志或会话历史。
- **信任根：** 平台决定谁能连进来。平台被攻破时，攻击者可以登记自己的公钥连进会话，或改发启动脚本。请把平台部署在独立的小服务器上，并限制能登录这台服务器的人。
- **协助方能做什么：** 以当前账号的权限操作这台电脑，运行程序、读写该账号能访问的文件，不会额外取得管理员权限。只把命令发给你主动联系的协助人员。
- **如实说明的限制：** 基于 SSH/SFTP 事件显示的活动不是完整的文件系统审计；任何工具都无法完全防住恶意的远端。

完整说明见[安全边界](docs/security/model.md)。安全漏洞请按 [SECURITY.md](SECURITY.md) 私下报告。

## 项目状态

项目处于早期版本（0.1.x，2026 年 12 月）：上面的功能都已实现并在实际使用，但接口与部署方式仍可能调整。各版本连同签名的客户端清单发布在 [GitHub Releases](https://github.com/ZaneL1u/share-your-terminal/releases)，服务端镜像在 `ghcr.io/zanel1u/share-your-terminal`，版本变化见[更新日志](CHANGELOG.md)。

| 平台 | 状态 |
|---|---|
| macOS arm64 | `0.1.0-private.8` 跑过完整真机套件；每个 0.1.x 版本做过真机启动、连接、停止检查 |
| Windows 10 22H2 amd64 | `0.1.0-private.8` 跑过完整真机套件（管理员账户）；0.1.x 用普通账户做过真机检查；Windows 11 与 PowerShell 7 未覆盖 |
| Linux amd64 / arm64 | 交叉编译与容器测试通过；被控端真机验收待做 |
| macOS amd64、Windows arm64 | 仅交叉编译 |

系统代码签名（Authenticode、Developer ID）是可选项，目前没有做，SmartScreen、Gatekeeper 或杀毒软件可能告警。

## 文档

文档站有[简体中文](https://zanel1u.github.io/share-your-terminal/)和[English](https://zanel1u.github.io/share-your-terminal/en/)两种语言，Markdown 源文件在 [`docs/`](docs/index.md)。

- [开始使用](docs/guide/getting-started.md) · [协助方 SSH 接入](docs/usage/ssh.md) · [本机授权](docs/usage/consent.md) · [本机活动终端](docs/usage/tui.md)
- [部署](docs/guide/deployment.md) · [平台配置](docs/deployment/configuration.md) · [管理后台](docs/deployment/admin.md) · [排错](docs/guide/troubleshooting.md)
- [架构](docs/architecture.md) · [开发环境与贡献](docs/development/contributing.md) · [安全边界](docs/security/model.md)

## 从源码构建

产品只需要 Go 1.26.12（固定在 [go.mod](go.mod)）：

```sh
make build
./bin/share-your-terminal host --help
```

最终用户不需要 Go、Node 或系统 sshd。Node（22.12–26，建议 24 LTS）只用于文档站、浏览器测试和管理后台前端源码；后台产物已提交，`go build` 与 `make verify` 不需要 Node。

```sh
make verify        # 仓库合同、gofmt、go vet、全部 Go 测试（需要 Linux Docker daemon）
make race          # 竞态检测
npm ci && npm run docs:dev -- --host 127.0.0.1
```

## 参与贡献

欢迎提交问题反馈、文档、翻译和代码。请先阅读[贡献指南](CONTRIBUTING.zh-CN.md)并遵守[行为准则](CODE_OF_CONDUCT.md)，使用中的问题见 [SUPPORT.md](SUPPORT.md)。

## 许可证

[MIT](LICENSE)。第三方组件及其许可证见[第三方声明](docs/release/third-party-notices.md)。

如果 Share Your Terminal 帮到了你，欢迎在 GitHub 上点个 ⭐，让更多人看到它。
