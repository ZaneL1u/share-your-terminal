# 启动临时远程协助

## 快速开始

被控用户在终端粘贴平台提供的一行命令（`<域名>` 是平台的 HTTPS 地址）：

```powershell
# Windows PowerShell
irm https://<域名>/win | iex
```

```sh
# macOS / Linux
curl -fsSL https://<域名>/mac | sh
```

Windows 上，`irm` 要先取回整个 `/win` 脚本。这一步如果网络慢，窗口可能暂时没有提示。脚本开始运行后，交互终端会显示启动阶段。首次下载时，进度条按已收到的字节显示百分比和下载量，随后还要校验程序。看到 `Using verified cache` 表示已复用[本机缓存](cache.md)，本次只需获取启动脚本、发行清单和签名。等待期间请勿反复按回车，以免在授权提示出现时误选 YES。

1. 屏幕显示“安全提示”和“是否允许远程协助？”，初始选中 YES，回车即同意；用左右方向键切到 NO 再回车，或按 Esc、q、Ctrl-C 都是拒绝，见[本机授权](consent.md)。
2. 屏幕顶栏出现一行 `ssh -J <域名>:<端口> <会话编号>`，把这一行发给协助方（网关端口为 22 时没有 `:<端口>`）。它不含秘密，只有平台登记过的协助方密钥能用它连接。
3. 深色界面实时显示连接、执行的命令和传输的文件，见[本机活动终端](tui.md)。按 Ctrl-C 停止，授权立即失效。

脚本由平台按 `launch.release_directory` 中已验证的发行生成，固定平台地址、publisher 公钥与确切版本，下载后先校验 manifest 签名和资产大小、SHA-256，再运行程序。平台没有有效发行目录时 `/win`、`/mac` 返回 503。平台开启“注册需要邀请”时，程序会在本机终端隐藏输入邀请；默认不需要。

**信任说明**：`irm | iex` 和 `curl | sh` 直接运行平台返回的脚本，脚本本身没有独立校验，完整性依赖平台的 TLS。这是在“平台是信任根”（用户决定第 7 条）的前提下接受的，见[安全边界](../security/model.md)。需要更严格的方式时，部署者可以用 `share-your-terminal-server launch` 生成固定脚本摘要的本地启动文件，publisher 公钥和脚本摘要由独立可信渠道提供；下面几节描述这条更严格的方式，平台脚本复用其中 manifest 与资产的校验部分。

## 固定摘要的启动文件

从独立可信的发行说明复制对应版本、系统和架构的一行命令。命令固定 bootstrap 脚本的 SHA256；不要接受中继或未经核实消息提供的替换摘要。脚本在执行程序前验证原始 manifest 的 RSA-3072/SHA256 签名、发布者、确切版本、系统、架构，以及发行包和最终程序的大小与摘要。

脚本拒绝重定向。Go 下载器最多接受三次同一 authority 内的 HTTPS 重定向。安全的发行 GET 最多尝试三次，每次网络超时为 60 秒，两次重试分别等待 100、200 毫秒；重试前丢弃不完整文件。传输中断和 HTTP 5xx 可以重试，证书、签名、摘要、大小、发布者和策略失败不能重试。这些数字是实现默认值，不代表用户逐项确认。命令执行、文件写入和结果未知的会话操作不会因此重放，下载限制也不限制协助会话时长。

发布工具分别生成 macOS/Linux shell 和 Windows PowerShell 命令。已验证的本地脚本接受以下参数形式。

```sh
/bin/sh /path/to/verified-bootstrap.sh --download https://publisher.example/1.2.3/darwin-arm64 cached auto host --lang en
```

示例展示本地参数格式，不是正式发行命令。生产发布者、下载域名和独立脚本摘要需要另行确定，合成私有候选仍属于测试发行。`host` 还需要平台地址 `--relay`；只有平台开启“注册需要邀请”时才需要邀请，邀请通过受限本地文件或真实 tty 输入。协助方的用法见 [协助方 SSH 接入](ssh.md)。

Windows 已验证脚本接受 `-BaseURL`、`-Mode cached|ephemeral`、`-Cache auto|绝对路径`，以及含 `host` 参数的本地 `-Arguments` 字符串数组。shell argv 和 PowerShell 数组保持参数为数据；manifest 不会被 source 或 eval，也不会先执行下载来的校验器。

macOS 和 Linux 的脚本使用系统 `/bin/sh`、curl、OpenSSL（签名与 SHA-256 校验）、awk、sed 等基础命令，以及 Perl 的 Fcntl、Digest::SHA、File::Temp、File::Copy、File::Path、POSIX 等核心模块。Perl 父进程负责发布缓存、持有运行租约并等待 Go 子进程。zip 发行还需要 unzip，tar.gz 发行需要 gzip 和 tar。脚本把自己的 PATH 固定为 `/usr/bin:/bin`，不需要目标安装 Go、Node 或开发 sshd，也不会替用户安装工具。

运行前脚本先一次检查上面这些依赖，在创建缓存目录之前就失败，不留下任何文件。缺什么就全部列出来，并按 `/etc/os-release` 识别的发行版给出安装命令。精简系统上常见的情况是缺 unzip、openssl，或者只装了 `perl-base` 而缺少完整的 Perl 核心模块，例如在 Debian 精简镜像上会看到：

```text
share-your-terminal: missing required tools: curl unzip openssl perl(core-modules)
share-your-terminal: install them, then run the same command again: sudo apt-get install -y curl unzip openssl perl
```

退出码为 1。按提示安装后重新运行同一行命令即可。识别不出发行版时只提示用系统包管理器安装。

归档发行还需要系统 gzip、tar 或 unzip。tar.gz 先解压到受限文件，总解压大小不得超过签名中的最终程序大小加 64 KiB 元数据余量；完整检查 gzip 的 CRC、截断和退出状态后才调用 tar。列表和提取进程也必须成功。只接受一个普通文件 `share-your-terminal`；Windows zip 对应 `share-your-terminal.exe`。多余条目、链接、错误 CRC 或超预算解压均拒绝。

Windows 需要 PowerShell 5.1 或 7 和系统 .NET RSA、ACL 接口。目录在创建时设置当前用户 owner 和受保护 DACL，5.1 使用 Framework API，7 使用 FileSystemAclExtensions。新锁、下载文件、提取文件和公共元数据同样在创建时指定当前 SID 和私有 DACL，避免提升令牌的默认 owner 变成 Administrators。ConstrainedLanguage 或企业执行策略阻止运行时立即停止，不绕过策略、提权、创建账号、修改全局 PATH 或安装服务。

授权选择初始为 YES（2026-12-04 用户决定），回车同意，Esc、q、Ctrl-C 拒绝；`--yes` 只代表这次启动的显式选择。可在可见终端中按 Ctrl-C 停止。父进程等待子进程后释放租约；一次性文件在安全时清理，清理锁忙则保留并报告本地错误。Windows PowerShell 5.1/7、其他原生系统和架构、桌面交互、完整签名候选一行启动到中继的闭环，需要分别绑定真实证据，交叉编译不能替代。

## 当前原生验收入口

当前 P05 真实一行测试使用明显标记的隔离 test publisher、实际客户端/平台和临时 TLS relay，详见 P05 启动与缓存验收。协调器生成的当前源绑定报告保存在 Git 私有 common dir 的 `native-validation/`。PS5.1、PS7、macOS 自动化、普通用户 Windows 与人工桌面交互分别记录；普通用户 Windows 仍为 user-deferred UNVERIFIED。测试候选不代表已有正式 publisher、公开下载域名或生产部署。

Windows 启动完成后保留程序退出码，默认拒绝授权为 3，其它非零也可能是已完成程序的结果。stdout 与 stderr 分别传递，成功程序也可输出 stderr。下载、发行信任、真实启动或清理失败仍会报错；不会将这类错误当作正常完成。生成的 launcher 与本地 `launch.ps1` 均要求被验证脚本明确提供完成状态。

本地已审阅脚本入口保留 `launch.ps1 -Script <local-script> -Digest <sha256> -Arguments <positional-values>`。需要向 bootstrap 传递命名参数及程序 argv 时，可用 `-Parameters @{BaseURL='https://release.example'; Mode='ephemeral'; Cache='<private-cache>'; Arguments=@('version')}`；仍先校验本地脚本摘要。示例的域名、缓存目录与摘要必须由可信发布说明提供。新结果传播实现的 PS5.1/固定 PS7 原生证据由 P05 冻结后报告给出，不能由源码检查或交叉编译代替。

Windows 启动验证期间会暂时抑制 PowerShell 自身的进度记录，以免混入原生程序的 stderr。进入已验证脚本或原生程序之前恢复调用者原有设置，启动失败也恢复。此处理不清除、合并或改写程序输出；它的完整 PS5.1/PS7 验收仍以最终冻结源码的 P05 报告为准。
