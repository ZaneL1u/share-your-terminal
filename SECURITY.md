# Security Policy

**English** · [简体中文](#安全策略)

Share Your Terminal gives another person access to a computer, so security reports are taken seriously. Please report privately and give us a chance to fix the problem before it is disclosed.

## Supported versions

| Version | Supported |
|---|---|
| `main` | ✅ fixes land here first |
| latest `0.1.x` release ([GitHub Releases](https://github.com/ZaneL1u/share-your-terminal/releases/latest)) | ✅ |
| older `0.1.x` and `0.1.0-private.*` candidates | ❌ upgrade to the latest version |

Operators upgrade by re-running `deploy/docker/install.sh` or by deploying the latest release.

## Reporting a vulnerability

Report privately through GitHub: open the repository's **Security** tab and choose **Report a vulnerability** ([private vulnerability reporting](https://docs.github.com/en/code-security/security-advisories/guidance-on-reporting-and-writing-information-about-vulnerabilities/privately-reporting-a-security-vulnerability)). Do not disclose details in public issues, discussions or pull requests.

There is no separate security e-mail address, and we cannot promise a response time. We will acknowledge the report in the advisory, keep you informed while we investigate, and credit you in the advisory and changelog unless you ask us not to.

Please include:

- the affected component (`share-your-terminal`, `share-your-terminal-server`, a launcher script, the admin UI, the release tooling) and the version or commit;
- the operating system, architecture and account type;
- the impact you expect, and the steps to reproduce it;
- a minimal proof of concept using **synthetic** keys, sessions and files.

Never send real connection commands, SSH private keys, passwords, admin credentials, user command output or file contents — not in the report, not in attachments, not in screenshots.

## Scope

In scope, for example:

- connecting to a session without a registered, enabled helper key, or after the key was disabled or the target stopped;
- reverse channels, port forwarding or any routing the design does not allow;
- the platform storing or exposing session content, private keys, connection grants or session IDs;
- bypassing local consent, or a skip-consent launch that hides the process or creates persistence;
- launcher or cache attacks that run an unverified binary;
- admin UI authentication, CSRF, session or Content-Security-Policy weaknesses;
- terminal escape sequences in helper output that change the local terminal.

Known limits, documented in the [security model](docs/en/security/model.md), are not vulnerabilities by themselves: a compromised platform can register its own helper key; a helper with consent can do anything the current account can; activity shown from SSH/SFTP events is not a complete filesystem audit; unsigned binaries may trigger SmartScreen or Gatekeeper warnings.

## Automated checks

CodeQL scans Go, TypeScript and the workflows on every pull request and weekly. Dependabot raises alerts and security-update pull requests for vulnerable dependencies, and secret scanning with push protection blocks pushes that contain recognized credentials. These help; they do not replace private reports.

## Safe harbor

We will not pursue action against good-faith research that respects this policy: test only against your own deployment and computers, do not access other people's data or sessions, and do not degrade services you do not own.

---

## 安全策略

本项目会让他人访问一台电脑，因此我们认真对待每一份安全报告。请私下报告，并在公开之前给我们修复的时间。

### 支持的版本

| 版本 | 是否支持 |
|---|---|
| `main` | ✅ 修复先进入这里 |
| 最新的 `0.1.x` 版本（[GitHub Releases](https://github.com/ZaneL1u/share-your-terminal/releases/latest)） | ✅ |
| 更早的 `0.1.x` 与 `0.1.0-private.*` 候选 | ❌ 请升级到最新版本 |

部署者重新运行 `deploy/docker/install.sh` 或部署最新版本即可升级。

### 报告漏洞

请通过 GitHub 私密漏洞报告提交：在仓库的 **Security** 页签选择 **Report a vulnerability**。不要在公开 issue、讨论或 PR 中披露漏洞细节。

没有单独的安全邮箱，也不承诺响应时限。我们会在 advisory 里确认收到、在调查期间同步进展，并在 advisory 和更新日志里致谢（如你不希望署名请告知）。

报告请包含：受影响的组件（`share-your-terminal`、`share-your-terminal-server`、启动脚本、管理后台、发行工具）及版本或提交；系统、架构和账户类型；预期影响与复现步骤；使用**合成**密钥、会话和文件的最小复现。

不要上传真实连接命令、SSH 私钥、密码、管理员凭据、用户命令输出或文件内容，包括附件和截图。平台只保存允许的基础设施配置和管理员密码摘要，不保存用户会话秘密、内容、历史或访问日志。

### 范围

属于漏洞的例子：没有已登记且启用的协助方密钥也能连进会话，或密钥停用、被控端停止后仍能连接；设计不允许的反向通道、端口转发或路由；平台保存或暴露会话内容、私钥、连接授权或会话编号；绕过本机同意，或免确认启动隐藏进程、创建持久化；让启动脚本或缓存运行未经验证的程序；管理后台的认证、CSRF、会话或 CSP 缺陷；协助方输出中的终端转义序列改变本机终端。

[安全边界](docs/security/model.md)中已说明的限制本身不算漏洞：平台被攻破时可以登记自己的协助方密钥；获得同意的协助方可以做当前账号能做的任何事；基于 SSH/SFTP 事件显示的活动不是完整的文件系统审计；未签名程序可能触发 SmartScreen 或 Gatekeeper 告警。

### 自动检查

CodeQL 在每个 PR 和每周扫描 Go、TypeScript 与工作流；Dependabot 对有漏洞的依赖发出告警并自动提安全更新 PR；密钥扫描与推送保护会拦下含已知凭据格式的推送。这些只是辅助，不能代替私下报告。

### 善意研究

只要遵守本策略，我们不会追究善意的安全研究：只在你自己的部署和电脑上测试，不访问他人的数据或会话，不影响不属于你的服务。
