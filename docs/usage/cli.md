# 命令行参考

本页列出 `share-your-terminal`（被控端）和 `share-your-terminal-server`（平台端）的全部命令。每个命令的完整参数以 `<program> help <command>` 或 `<command> --help` 的输出为准。协助方不需要本项目的任何程序，只用系统自带的标准 `ssh`、`scp`、`sftp`，见 [协助方 SSH 接入](ssh.md)。

## 构建

终端用户通过一行启动命令获得已验证的 `share-your-terminal`，不需要安装 Go。从源码构建：

```sh
make build
```

为兼容旧脚本，`make build` 也会在 `bin/` 下生成旧命令 `syt` 和 `syt-server`。两种名称运行相同的程序。环境变量优先读取 `SHARE_YOUR_TERMINAL_*`，未设置时才读取对应的 `SYT_*`。

Windows 输出 `bin/share-your-terminal.exe` 与 `bin/share-your-terminal-server.exe`。正式候选通过链接参数写入版本号，`share-your-terminal version` 输出如 `share-your-terminal 0.1.0-private.7`；直接 `go build` 的开发构建输出 `share-your-terminal dev`。

## share-your-terminal

| 命令 | 作用 |
|---|---|
| `share-your-terminal host` | 被控端：本机确认后注册到平台，显示一行 `ssh -J` 命令，等待已登记的协助方连接 |
| `share-your-terminal cache clean` | 清理每用户缓存目录中未使用的已验证版本和孤儿临时目录 |
| `share-your-terminal version` | 输出版本 |

`share-your-terminal connect`、连接包（`--bundle-output`）和 OpenSSH 导出（`--openssh-output`）已在 P09 删除。`share-your-terminal connect` 现在是未知命令：stderr 为 `share-your-terminal: INVALID_ARGUMENTS: invalid arguments; use --help`，退出码 2。

### share-your-terminal host

```text
share-your-terminal host --relay HTTPS_ORIGIN [--invitation-file FILE] [--tls-ca-file FILE]
         [--yes[=true|false]] [--show-tui[=true|false]]
         [--lang LANGUAGE] [--download-mode MODE] [--cache-dir PATH]
```

1. 启动后显示本机确认界面，初始选中 YES，回车即同意；用左右方向键切到 NO 再回车、Esc、q、Ctrl-C、EOF 或没有终端都视为拒绝，详见[本机授权](consent.md)。`--yes` 是写在启动命令里的显式同意，不会隐藏进程。
2. 注册成功后显示一行 `ssh -J HOST[:PORT] SESSION-ID`。把这一行发给协助方；它不含秘密，只有平台上登记且启用的协助方密钥能用它连接。网关端口为 22 时省略 `:PORT`。
3. 按 Ctrl-C 或结束进程即停止共享，授权立即失效。

- 默认显示深色 TUI，这一行在顶栏，旁边是复制提示；程序不写剪贴板。`--show-tui=false` 时 stdout 只输出这一行（一次，以换行结束），`SHARING`/`CONNECTED` 状态行写 stderr。
- 平台开启“注册需要邀请”时才需要邀请：从受保护的 `--invitation-file` 或受信任的本机终端读取，从不作为命令行参数传入。默认不需要邀请。
- `--tls-ca-file` 为平台 HTTPS origin 增加一个受信任 CA。
- 网络中断后自动恢复传输，沿用本次的本机同意、密钥和会话编号；结果未知的操作不会重放。

### share-your-terminal cache clean

```text
share-your-terminal cache clean [--cache-dir PATH]
```

清理所选缓存根目录下工具拥有且未使用的版本，以及孤儿 stage/run 目录。正在运行的版本受锁保护；未知、不安全或无法访问的内容会保留并报告。详见[程序缓存](cache.md)。

## share-your-terminal-server

| 命令 | 作用 |
|---|---|
| `share-your-terminal-server serve` | 运行 TLS 注册与中继服务、SSH 网关、一行启动脚本和管理后台 |
| `share-your-terminal-server health` | 健康探测，5 秒内退出 |
| `share-your-terminal-server admin init` | 初始化配置（同时生成主机证书签发密钥） |
| `share-your-terminal-server admin claim` | 通过本机受操作系统认证的通道领取首个管理员密码 |
| `share-your-terminal-server admin reset` | 本机重置管理员密码，同时关闭 TOTP（离线重置前先停止 serve） |
| `share-your-terminal-server admin invite` | 签发一次性的被控端注册邀请（仅在“注册需要邀请”开启时有用） |
| `share-your-terminal-server helper known-hosts` | 输出协助方一次性加入 `~/.ssh/known_hosts` 的两行 |
| `share-your-terminal-server launch` | 生成固定脚本摘要的被控端本地启动文件（比 `/win`、`/mac` 更严格的可选方式） |
| `share-your-terminal-server version` | 输出版本 |

```text
share-your-terminal-server serve --config FILE --issuer ENDPOINT [配置选项]
share-your-terminal-server health --config FILE [--tls-ca-file FILE]
share-your-terminal-server admin init --config FILE
share-your-terminal-server admin claim --bootstrap ENDPOINT (--output FILE | --tty)
share-your-terminal-server admin reset --config FILE (--password-file FILE | --stdin)
share-your-terminal-server admin invite --issuer ENDPOINT (--output FILE | --tty) [--config FILE]
share-your-terminal-server helper known-hosts [--config FILE]
```

`helper known-hosts` 只输出平台公钥：`@cert-authority share-your-terminal-*,syt-* <主机证书签发公钥>` 和网关主机公钥一行，不含会话编号、被控端密钥或私钥。同样的内容公开在 `GET /ssh/known_hosts`。

部署方式与配置项见[部署](../guide/deployment.md)与[平台配置](../deployment/configuration.md)。管理后台和管理 API 不提供连接命令、会话编号或主机身份。

## 参数规则

- 值型参数支持 `--name value` 与 `--name=value`，写在子命令之后。
- 未知命令、未知参数、重复参数、缺失值和空值都会被拒绝；秘密不通过命令行参数传递。
- 参数上限：最多 64 项，每项 4096 字节，总计 16384 字节。

## 退出码

| 退出码 | 含义 |
|---|---|
| 0 | 成功 |
| 1 | 内部错误或操作失败 |
| 2 | 参数或配置错误 |
| 3 | 未获得本机授权（`CONSENT_REQUIRED`） |

诊断只写 stderr，格式为 `share-your-terminal: CODE: message`，不包含秘密、命令输出或文件内容。远程命令的退出码由协助方的 `ssh` 报告，与 `share-your-terminal host` 的退出码无关。
