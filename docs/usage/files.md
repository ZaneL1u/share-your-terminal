# 文件传输

已同意的 `share-your-terminal host` 在配置允许时提供 SFTP v3 与基于 SFTP 的现代 SCP。协助方用自己的标准 `scp`、`sftp`，加上与 `ssh` 相同的 `-J` 选项；前提（登记公钥、一次性 known_hosts、直连网关端口）见 [协助方 SSH 接入](ssh.md)。平台管理接口不提供路径、内容、命令、历史或连接模板。Legacy `scp -O` 未列为支持入口。

## 用法

以下域名、端口、会话编号和路径均为合成占位符。

```sh
# 上传到被控端
scp -J relay.example:2222 ./report.txt share-your-terminal-k7m2p9x4qa:'报告 space.txt'
# 从被控端下载
scp -J relay.example:2222 share-your-terminal-k7m2p9x4qa:'/home/target/报告 space.txt' ./
# 交互式 SFTP
sftp -J relay.example:2222 share-your-terminal-k7m2p9x4qa
```

网关端口为 22 时写 `-J relay.example`。远端路径按被控系统解释，权限是被控当前账号的权限。

## 下载由协助方决定落盘位置

P09 删除了本项目自带的下载器（`share-your-terminal connect --action download`）。下载到协助方本机的保存位置、文件名检查和覆盖行为由 OpenSSH 的 `scp`/`sftp` 自己负责，不再由本项目保证。被控端仍不能向协助方发起任何通道：网关和内层都拒绝服务端发起的通道、agent、X11 与反向转发。测试另用系统 `scp` 验证远端恶意文件名不会写出目标目录，这是 OpenSSH 自身的检查。

## 被控端行为与覆盖范围

被控 SFTP 写入只执行协助方指定的 offset/bytes；中断保留可报告的部分文件，不自动 rename/续写。Windows SFTP 普通文件句柄采用 read/write/delete sharing，rename 后 fstat/ftruncate 仍指向原对象，不会改写旧路径上的新替换对象。分享 delete 不增加 DELETE access；创建、只读属性、EXCL 与 TRUNC 语义保留。

SFTP 记录协议操作、聚合字节和结果。exec 保存独立 stdout/stderr 与准确退出状态；PTY/ConPTY 保存合并终端流与关闭状态，不把回车解析成完整命令审计。唯一 ActivityStore 只在被控内存中，最多 10,000 entries/16MiB/64KiB per entry、32 subscriptions、每订阅队列 128，全部计入共同预算。截断、淘汰、producer drop 与 slow subscriber gap 明确呈现；fallback 的 seq=0/truncated 表示缺口，不能当完整历史。观察饱和不改变真实传输、stdout/stderr 或进程 join。

任意 shell、子进程、mmap 文件访问不经过 SFTP，不能声称完整文件读取审计。

## 验证状态

SFTP 与现代 SCP（含 1 GiB 双向传输）曾在 macOS 与 Windows 10 虚拟机上随 private.7 候选通过验收，当时协助方走的是已删除的连接包方式。P09 改为系统 OpenSSH 的 `-J` 方式后，自动化用例覆盖系统 `scp`/`sftp`（系统未安装 OpenSSH 客户端时如实跳过），并已在最终候选 `0.1.0-private.8` 上于 macOS 与 Windows 虚拟机（elevated）各做过一次真机验收；Windows 普通账户与人工桌面控制台尚未验收。历史记录见 P04 验证 和 private.7 验收记录。
