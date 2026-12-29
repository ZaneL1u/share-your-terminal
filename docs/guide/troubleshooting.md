# 排错

TLS 失败时，核实系统时间、受信任 CA 和 origin；不要关闭 TLS 校验。协助方 `ssh` 报主机身份错误时，先确认 `~/.ssh/known_hosts` 里有平台当前的两行（`@cert-authority share-your-terminal-*,syt-* ...` 与网关主机公钥，可从 `/ssh/known_hosts` 重新取得）；不要关闭 `StrictHostKeyChecking`，也不要接受未知主机密钥。`Permission denied (publickey)` 通常表示该公钥未登记、已停用，或 `ssh` 出示了别的密钥，可加 `-i` 与 `-o IdentitiesOnly=yes`。连接超时请检查能否直连网关 SSH 端口，只放行 HTTPS 的网络不受支持。无本地终端时用 `ssh -tt` 会看到 `PTY allocation request failed`，改为不加 `-t` 直接执行命令。

平台开启“注册需要邀请”时，邀请被消费或握手失败后，从部署者的本机受保护入口取得新的邀请。`/win`、`/mac` 返回 503 表示平台没有可用的已验证发行目录。未认证握手限制是防滥用边界，不是业务会话期限。后台 display ID 仅用于运营展示，不能用来连接目标。

断网后旧命令结果可能未知。程序不自动重放未知操作；用户先确认副作用，再发起新命令。平台重启后实时状态不恢复为历史记录，同一目标进程可按协议恢复。

配置提交在原子替换前失败会保留旧配置；替换后的目录同步失败可能已经改变磁盘，进入 degraded 状态并冻结后续写入。按[配置恢复合同](../engineering/configuration.md)在本地核验；不要重试写入来掩盖未知结果。

报告问题只提供版本、OS/arch、稳定错误类别、重现步骤与合成输入。不要附真实连接命令、会话编号、密钥、文件内容或会话输出。安全问题遵循[安全报告](../security/reporting.md)。
