# 经验证的程序缓存

默认 `cached` 模式把验证后的发行资产保存在当前用户的系统缓存位置。macOS 使用 `~/Library/Caches/share-your-terminal`，Linux 使用 `$XDG_CACHE_HOME/share-your-terminal` 或 `~/.cache/share-your-terminal`，Windows 使用 LocalApplicationData/share-your-terminal。`--cache-dir` 可指定本机绝对路径，不默认写入 Program Files，不要求提升权限。

不可变目录名包含发布者、确切版本、系统、架构和最终程序 SHA256。缓存只允许发行程序、原始签名 manifest、签名、公共 owner 标记和稳定锁。会话私钥、grant、命令输出、文件内容和会话历史不能进入缓存。已有目录按实际文件身份比较，避免大小写或 Windows 短文件名别名绕过。

每次启动重新验证签名、程序大小和摘要：程序在持有不允许写入和删除的句柄时完成 SHA256 核对后才运行，这是唯一的信任边界。上级目录（用户目录、AppData、盘符根目录等）的所有者和权限不参与判断（2026-12-06 起）：真实电脑上常见旧账号 SID、改过权限的用户目录、在其他盘上的用户目录或组可写的主目录，这些都不再阻止启动；上级目录是链接（例如把 AppData 挪到其他盘）也照常使用。缓存目录和其中由本工具创建的条目在创建时仍设为当前用户私有。

缓存只用来省一次下载，出问题时自动降级而不是报错：缓存根不是目录、无法创建或锁文件打不开时，本次改为一次性运行（Windows 放在私有临时目录，macOS/Linux 放在私有的 `syt-cache-*` 临时根并在退出后删除）；缓存根属于本人但权限过宽时收紧为 0700；已缓存的程序摘要不符或权限不对时删除后重新下载，删不掉就本次一次性运行。稳定独占下载锁覆盖缓存复查、下载、提取和原子发布，因此并发冷启动只下载一次同一程序。父进程一直持有共享运行租约，直到子进程 Wait 完成。新发布不替换正在运行的版本；Unix 使用 flock，Windows 使用 LockFileEx 和禁止删除的句柄。

`ephemeral` 使用工具拥有的私有运行目录。shell 父进程先在随机系统临时目录准备资产，等待子进程后清理；Go 父进程在私有用户根目录的 `.run-` 目录运行，以便协调跨进程清理。Windows 的一次性程序保存在私有随机系统临时目录中直到退出。中断可能留下工具拥有的孤儿目录，不能假定重启或进程退出会自动删除文件。

运行 `share-your-terminal cache clean` 清理所选用户缓存根目录下、工具拥有且未使用的版本和孤儿 stage/run 目录。缓存根内的条目仍要求当前用户 owner 与私有权限，不符合的条目保留并报告。不存在的根目录成功退出且输出为空；活动共享租约保护运行版本。清理使用同一下载锁和独占版本租约，检查 owner 和文件类型，保留未知、不安全或不可访问内容并报告有界本地错误。Windows 占用程序或共享冲突安全保留，不强制删除，不创建计划任务。

退出后的自动一次性清理不等待其他下载持有的锁。锁忙时立即释放本次运行句柄、保留完整 owner 标记和资产，并报告清理未完成，稍后可显式清理。锁不是 PID 文件或到期租约。Unix 停止先中断子进程，Go 父进程最多等待四秒后升级终止；Windows 直接终止并等待。原生取消测试使用五秒预算覆盖等待、租约释放和清理。该停止预算不限制活动协助会话，OS I/O 或外部占用失败仍按真实结果保留和报告。

崩溃、断电、同账号恶意进程或不可访问文件可能留下残留。私有 ACL、内核锁和已观察的身份检查不能完整隔离同账号攻击者；本工具不承诺完美文件审计或零残留。

当前 macOS 测试覆盖真实 flock、并发 HTTPS 下载一次、tty 授权、活动清理、精确子进程输出与状态、取消，以及清理锁忙时保留资产。Windows PowerShell 5.1/7、运行程序占用和普通用户支持需要 Windows VM 原生证据，管理员结果不能证明普通用户行为。其他架构和六项 CI 检查继续独立记录。


Windows 目录权限的定向原生回归入口为 `internal/bootstrap` 的五个 `TestWindows` 测试：上级与缓存目录带任意额外 ACE、未知 owner、回调 ACE 或未保护 DACL 时 Go 与 PowerShell 都必须放行；缓存内由本工具创建的条目仍按私有规则检查。普通 `go test ./...` 未设置 `SYT_T007_NATIVE=1` 时明确跳过这组专用验收；该跳过不能作为原生通过。协调者在冻结的完整源码目录内，先校验主机 profile、PS7 官方资产与工具摘要，再设置以下环境并执行已编译测试；启用后的输入缺失、版本/摘要不符、夹具建立失败和零匹配都不能算通过。

```powershell
$env:SYT_T007_NATIVE='1'
$env:SYT_T007_PS7='C:\Validation\PowerShell\pwsh.exe'
$env:SYT_T007_PS7_VERSION='<已验证的确切 7.x.y 版本>'
$env:SYT_T007_PS7_SHA256='<已验证 PS7 可执行文件 SHA256>'
$env:SYT_T007_BOOTSTRAP='C:\Validation\frozen-source\scripts\bootstrap\bootstrap.ps1'
$env:SYT_T007_BOOTSTRAP_SHA256='<冻结源码脚本 SHA256>'
& 'C:\Validation\bootstrap.test.exe' -test.v -test.count=1 -test.timeout=10m '-test.run=^TestWindows(DirectoryACLsDoNotBlock|ReparseBoundaries|SystemAncestorsColdAcquire|PowerShellPrivateCreation|PrivateFileACLBoundaries)$'
```

路径为合成示例，由协调者绑定到实际冻结目录与已验证 profile；测试使用系统 PowerShell 5.1 与显式指定的 PS7，均禁用 profile 并核对真实 edition/version。通过解析实际脚本的函数 AST 执行 ACL 检查与私有目录创建，不用复制策略实现代替脚本。相同临时对象同时交给 Go 与两种 PowerShell 检查；修改后核对实际 owner、ACE mask/type/flags/SID、DACL 保护与文件身份，重解析测试创建真实 junction。冷 Acquire 只在本次拥有的临时目录内创建与清理资产，并检查活动版本保留、复用和退出后清理。

未知 owner 与 TrustedInstaller owner 夹具只在当前提升令牌已拥有 SeRestorePrivilege 时运行，临时线程令牌启用该权限后立即恢复，所有失败路径也恢复并核对令牌状态；不修改机器权限或账户。这些用例只能证明当前提升令牌环境，普通用户支持仍须独立原生验证。编译通过不证明 Windows 或 PowerShell 行为通过，最终结果由协调者消费完整 test2json 事件及脚本执行证据。
