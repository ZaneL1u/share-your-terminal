# 协助方 SSH 接入

协助方只用系统自带的标准 OpenSSH 客户端（`ssh`、`scp`、`sftp`），不需要安装本项目的程序。被控用户发来的那一行命令不含秘密；能不能连进去，只取决于你的公钥是否已在平台登记并处于启用状态。以下域名、端口和会话编号均为合成占位符。

## 一次性准备

1. **登记公钥**。把你的 SSH 公钥（`ssh-ed25519`，或至少 3072 位的 `ssh-rsa`）交给平台部署者，由部署者在后台“协助方密钥”页面输入当前管理员密码后添加。私钥始终留在你自己的电脑上，平台只保存公钥。部署者停用或删除这把公钥后，你已有的连接会立即断开，之后也无法再连接。
2. **加入 known_hosts**。从平台取得两行公钥，追加到自己的 `~/.ssh/known_hosts`，之后连接任何会话都不需要再确认指纹：

   ```sh
   curl -fsSL https://relay.example/ssh/known_hosts >> ~/.ssh/known_hosts
   ```

   部署者也可以在服务器本机运行 `share-your-terminal-server helper known-hosts` 输出同样两行，再通过可信渠道交给你。第一行是 `@cert-authority share-your-terminal-*,syt-* <主机证书签发公钥>`，信任平台为每个会话签发的主机证书，匹配新旧两种会话名称；第二行是网关自己的主机公钥，端口为 22 时写主机名，否则写 `[主机名]:端口`。平台还没有签发密钥时该端点返回 503。
3. **网络**。你的电脑必须能直接访问平台的 SSH 网关端口。只放行 HTTPS 的网络不受支持：P09 起不再提供经 HTTPS/WSS 接入的方式。

**从旧版升级时**，请在首次连接新名称前更新一次上面的两行公钥配置。若在 SSH 配置中用 `Host syt-*` 选择密钥，请将规则扩为 `Host share-your-terminal-* syt-*`。旧连接命令仍能使用原有的主机密钥配置，请保持主机校验开启。

## 每次连接

被控用户同意后，屏幕上会出现这样一行，原样粘贴执行即可：

```sh
ssh -J relay.example:2222 share-your-terminal-k7m2p9x4qa
```

网关端口为 22 时命令是 `ssh -J relay.example share-your-terminal-k7m2p9x4qa`。会话编号是 `share-your-terminal-` 加 10 个小写 base32 字符（不含 i、l、o、u），大写会被规范化为小写。用户名不限；外层由平台网关校验你的公钥，内层由被控端再校验一次同一份启用名单，两边独立执行。

- 不带命令时打开交互终端（PTY；Windows 被控端为 ConPTY）。
- 带命令时是非交互执行：`ssh -J relay.example:2222 share-your-terminal-k7m2p9x4qa 'git status'`。stdout、stderr 分开返回，`ssh` 的退出码就是远端退出码；`ssh` 自身失败时为 255。
- 有多把密钥时，可加 `-i ~/.ssh/helper_ed25519 -o IdentitiesOnly=yes` 只出示登记的那把。
- 被控端拒绝 agent 转发、X11、反向端口转发和任意 TCP 转发；网关只接受到在线会话编号 22 端口的 `direct-tcpip`，未知、离线或格式错误的编号一律返回同一个拒绝。
- 取消一条正在执行的命令会断开整条内层连接（P03 起的既有行为），同一连接里的其它通道一起结束，需要重新连接。

### 已知限制：无本地终端时不要用 `-tt`

系统 `ssh -tt` 在没有本地终端时（例如在脚本、CI 或管道里）会发送 0×0 尺寸的 `pty-req`，被控端拒绝这个请求，OpenSSH 会提示 `PTY allocation request failed`。自动化场景请直接执行命令、不加 `-t`/`-tt`；需要交互终端时在真实终端里运行 `ssh`。

### 已知限制：Windows 自带 `ssh.exe` 的输出不要接管道

Windows 自带的 OpenSSH 客户端（Win32-OpenSSH，验收时为 9.5）在标准输出是管道时，远端命令结束后不会退出：它已经收到全部输出和退出码，但停在关闭本地输出这一步。在 PowerShell 或 CMD 里交互运行，或者把输出重定向到文件（`ssh -J … SESSION-ID 命令 > out.txt`）都正常。脚本里需要处理输出时，先写入文件再读取。

同一客户端用 `-J` 时，跳板（平台网关）上的失败不会立即传回：未登记的密钥、网关主机密钥不匹配等情况下，提示会先打印出来，`ssh.exe` 要等到连接超时才以 255 退出。建议加 `-o ConnectTimeout=15`；验收只验证了设置这个值时会在约 15 秒后退出，未设置时的等待时长没有验证。这是客户端行为，平台网关的拒绝本身是即时的。

## 主机身份

被控端每次启动生成新的主机密钥，平台在注册时为它签发 OpenSSH 主机证书：principal 是会话编号，没有过期时间（不引入会话时限）。你的 `ssh` 用 `@cert-authority` 那一行校验证书，所以证书签错 principal、来自其它 CA 或只是普通主机公钥，都会被拒绝。

这也意味着平台能为任意会话编号签发证书。平台是“谁能连进来”的信任根，后果见[安全边界](../security/model.md)。

## 停止与结果

被控用户按 Ctrl-C 或结束 `share-your-terminal host` 后，授权立即失效，新连接被拒绝，已有连接关闭。网络中断时被控端自动恢复传输并沿用同一会话编号，但被中断的 SSH 连接需要你重新执行 `ssh`；结果未知的命令不会被自动重放，先核实副作用再决定是否重试。

## 实际父 shell 与本地环境

非交互命令由被控端的 shell 解释，请使用对应系统的语法，见 [shell 差异](shells.md)。Unix 使用被控本机 `SHELL` 指定的已验证绝对路径，未设置时使用 `/bin/sh`。Windows 默认执行与 ConPTY 子 shell 为 Windows PowerShell 5.1；从 PowerShell 7 启动 `share-your-terminal host` 时，子进程环境单独移除继承的 `PSModulePath`，由 PS5 构造自己的模块搜索路径，不修改父进程或系统环境。工作目录是被控启动目录，协助方不能修改；SSH `env` 请求仍受白名单限制。验证记录见 P03 PS7 专项验收。

## 验证状态

`tests/internal/helperclient`（`x/crypto/ssh` 实现的 ProxyJump 测试客户端）核对 exec 的精确 stdout、stderr、退出码与取消；另有一组调用系统 OpenSSH `ssh -J`、`scp`、`sftp` 的端到端用例，系统没有 OpenSSH 客户端时如实跳过。P09 的接入方式已在最终候选 `0.1.0-private.8` 上于 macOS 与 Windows 虚拟机（elevated）各验收一次，见 P09 最终候选验收记录；Windows 普通账户与人工桌面控制台尚未验收。官方语义参考：[OpenSSH ssh](https://man.openbsd.org/ssh.1)、[ssh-keygen 证书](https://man.openbsd.org/ssh-keygen.1#CERTIFICATES)、[sshd known_hosts 格式](https://man.openbsd.org/sshd.8#SSH_KNOWN_HOSTS_FILE_FORMAT)。
