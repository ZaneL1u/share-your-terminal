---
layout: home

hero:
  name: Share Your Terminal
  text: 一行命令，临时把终端交给信任的人
  tagline: 纯 Go 远程终端协助。被协助的人粘贴一行命令并确认，协助方用标准 ssh -J 接入；内层 SSH 端到端加密，停止进程即收回授权。
  image:
    src: /logo.svg
    alt: Share Your Terminal
  actions:
    - theme: brand
      text: 开始使用
      link: /guide/getting-started
    - theme: alt
      text: 在线演示
      link: /playground
    - theme: alt
      text: GitHub
      link: https://github.com/ZaneL1u/share-your-terminal

features:
  - title: 一行启动，先问再连
    details: Windows 用 irm …/win | iex，macOS/Linux 用 curl …/mac | sh。启动后总会先显示安全提示，回车同意；Esc、q、Ctrl-C、EOF 或没有终端都是拒绝。
    link: /usage/consent
    linkText: 本机授权
  - title: 协助方只用标准 SSH
    details: 协助方把屏幕上的 ssh -J 一行复制过去即可，scp、sftp 同样可用。不需要安装客户端，只需要一把在平台登记过的公钥。
    link: /usage/ssh
    linkText: 协助方接入
  - title: 端到端加密，平台不留内容
    details: 平台只转发加密载荷和必要的路由元数据，不保存私钥、命令、输出、文件内容、访问日志或会话历史。
    link: /security/model
    linkText: 安全边界
  - title: 看得见的协助过程
    details: 被协助的人看到深色全屏界面，实时列出连接、命令、输出与文件传输，并显示本次会话的流量与延迟。
    link: /usage/tui
    linkText: 本机活动终端
  - title: 随时结束，没有残留授权
    details: 按 Ctrl-C 或关闭窗口立即断开。没有会话期限、空闲到期或开机自启，也不安装服务。
    link: /usage/start
    linkText: 启动与结束
  - title: 自托管平台
    details: share-your-terminal-server 以 Docker 运行，内置浅色单管理员后台，用来登记协助方公钥；建议放在独立的小服务器上。
    link: /guide/deployment
    linkText: 部署指南
---

## 它是怎么工作的

```text
被协助的人                        平台                                  协助方
┌──────────────┐  WSS 注册 + 转发   ┌──────────────────────┐   SSH 网关   ┌──────────────┐
│ 被控端       │ ─────────────────▶ │ 只转发加密载荷        │ ◀────────── │ ssh -J …      │
│ 本机同意 + TUI│ ◀───────────────── │ 登记协助方公钥        │             │ scp / sftp    │
└──────────────┘   内层 SSH 端到端加密（平台解不开）            └──────────────┘
```

1. **部署者**（一次性）部署 `share-your-terminal-server`，在后台登记团队成员的 SSH 公钥。
2. **协助方**（一次性）把平台给出的 `known_hosts` 两行加入本机。
3. **被协助的人**（每次）粘贴一行命令，确认安全提示，把屏幕上的 `ssh -J 域名 share-your-terminal-…` 发给协助方。

## 需要先知道的边界

- 平台是“谁能连进来”的信任根。平台被攻破时，攻击者可以登记自己的公钥并连进会话，所以请把它部署在独立服务器上，见[安全边界](security/model.md)。
- 协助方能以当前账号的权限操作这台电脑（运行程序、读写该账号能访问的文件），不会额外取得管理员权限。只把命令交给你主动联系的协助人员。
- 项目处于早期版本（0.1.x），接口与部署方式仍可能调整。各版本发布在 [GitHub Releases](https://github.com/ZaneL1u/share-your-terminal/releases)，服务端可以[一键 Docker 部署](guide/deployment.md#一键-docker-部署-推荐)。版本变化与各版本的验证范围见[更新日志](changelog.md)。

想先看看界面？打开[在线演示](playground.md)，它用真实的渲染代码和合成数据回放，不连接任何机器。
