# 开始使用

当前没有正式下载或生产发行。下面的流程描述 P09 已实现的行为；示例域名、端口和会话编号都是占位符。

## 三个角色

- **部署者（一次性）**：部署 `share-your-terminal-server`，在浅色后台的“协助方密钥”页面输入当前密码后添加团队成员的 SSH 公钥，可随时停用或删除；可选开启 TOTP 两步验证。见[部署](deployment.md)。
- **协助方（一次性）**：把平台给出的两行 `known_hosts` 加入自己的 `~/.ssh/known_hosts`，确认能直连平台的 SSH 网关端口。见[协助方 SSH 接入](../usage/ssh.md)。
- **被协助的用户（每次）**：粘贴一行启动命令，在本机选择 Yes，把屏幕上的一行 `ssh` 命令发给协助方。

## 被协助的用户

```powershell
irm https://relay.example/win | iex          # Windows PowerShell
```

```sh
curl -fsSL https://relay.example/mac | sh    # macOS / Linux
```

确认界面初始选中 No，用左右方向键选 Yes 再回车；在 No 上回车、Esc、Ctrl-C、EOF 或没有终端都是拒绝。随后顶栏显示：

```text
ssh -J relay.example:2222 share-your-terminal-k7m2p9x4qa
```

把这一行发给协助方。它不含秘密，没登记过密钥的人拿到也连不上。深色界面实时显示连接、命令与文件传输；按 Ctrl-C 结束，授权立即失效。`--yes` 是写在启动命令里的显式免确认，进程仍然可见，不创建开机项或服务。

## 协助方

```sh
ssh -J relay.example:2222 share-your-terminal-k7m2p9x4qa             # 交互终端或在末尾加命令
scp -J relay.example:2222 ./file share-your-terminal-k7m2p9x4qa:      # 传文件
sftp -J relay.example:2222 share-your-terminal-k7m2p9x4qa
```

## 从源码构建

```sh
make build
./bin/share-your-terminal host --help
./bin/share-your-terminal-server --help
```

Windows 将输出文件命名为 `share-your-terminal.exe` 和 `share-your-terminal-server.exe`。用户运行最终二进制无需安装 Go、Node 或系统 sshd。开发者构建使用 Go 1.26.12。

继续阅读[连接与文件](connections.md)、[部署](deployment.md)及[安全边界](../security/model.md)。版本变化见[更新日志](../changelog.md)。
