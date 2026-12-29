# 发行信任合同

P05-T001 提供独立发布者策略、严格清单签名/验证、原生脚本验证模板和研发生成工具。该切片验证本地提供的资产；下载完整产品、解包、缓存、授权、启动和清理由 P05 后续任务连接。生产发布者身份、签名密钥、域名和公开发行仍属于 P08 发布决定，当前没有默认生产信任根。

## P09 平台一行脚本

P09 起平台另提供 `GET /win`（`irm https://<域名>/win | iex`）与 `GET /mac`（`curl -fsSL https://<域名>/mac | sh`）。脚本由平台按 `launch.release_directory`（`publisher.pem`、`<os>-<arch>.manifest`、`<os>-<arch>.manifest.sig` 与资产）生成，固定平台地址、publisher 公钥与确切版本，复用本页的 manifest 签名与资产摘要校验链，资产在 `/releases/*` 下提供；发行目录无效时返回 503。脚本本身没有独立校验，完整性依赖平台 TLS，这一点在“平台是信任根”的用户决定下接受。下文独立于 relay、固定 bootstrap 摘要的启动方式保留为更严格的可选方式（`share-your-terminal-server launch`）。

## 两级信任

可信发布说明必须独立于 relay，给出固定版本的一行命令。命令包含 bootstrap 的固定 SHA-256，先下载为数据，再用系统原语计算摘要，匹配后才解释脚本。摘要不会从同一下载站点另取；relay/account/infrastructure/target 密钥与协助方公钥均不参与 PublisherPolicy。

脚本由本机已审阅模板生成，固定发布者 RSA modulus/exponent、公钥、版本、OS、架构和资产名。RSA-3072、exponent 65537、SHA-256、PKCS#1 v1.5 的 384-byte detached signature 覆盖清单的**原始 bytes**。验证签名后才解析清单，不能先解析再重新序列化验签。发布者公钥证明持有受信任密钥，不能独立证明现实组织身份，也不能保护来自不可信入口的整个 launcher。

macOS 使用 `/usr/bin/shasum` 和 `/usr/bin/openssl`；Linux 使用 POSIX sh、curl、sha256sum、openssl、awk、sed、od、tail、tr、wc、mktemp 和 rm。Windows 使用 PowerShell 5.1 FullLanguage、Get-FileHash 和 .NET Framework RSA ImportParameters/VerifyData。Windows 下载目录以当前用户 SID 为 owner，仅该 SID 获得 FullControl，禁止继承 DACL；PowerShell 5.1 Desktop 使用 .NET Framework `CreateDirectory(path, DirectorySecurity)`；Windows PowerShell 7 Core 使用 `FileSystemAclExtensions.Create(DirectoryInfo, DirectorySecurity)`，两者均在创建时应用保护，下载前和执行前核验 owner、DACL、文件类型及 reparse point，拒绝既有目录。ACL 读取同样区分 Framework `Directory.GetAccessControl` 与 Core `FileSystemAclExtensions.GetAccessControl(DirectoryInfo)`；所需运行时 API 缺失时失败关闭。该保护不隔离同账号恶意进程。CSP provider type 24、CreateEphemeralKey、PersistKeyInCsp=false，释放 RSA/SHA 对象；没有 ImportFromPem、下载 verifier 或 jq/Python/Go/Node 产品依赖。缺失原语或受限策略失败关闭，不安装工具、提权或修改执行策略。

生成的一行命令只接受 HTTPS，无 URL 凭据/query/fragment，拒绝重定向，单次下载最多 64 KiB、curl 下载有 60 秒总超时；PowerShell 请求/读取各有 60 秒网络超时。该超时只约束获取脚本，不设置会话 lifetime、idle expiry 或重新授权。

## 清单与资产

固定 11 行 ASCII，LF 结尾，顺序如下。

```text
schema=1
product=share-your-terminal
publisher=<safe-id>
version=<exact-numeric-version>
os=<darwin|windows|linux>
arch=<amd64|arm64>
asset=<safe-basename>
size=<positive-decimal>
sha256=<64-lowercase-hex>
binary_size=<positive-decimal>
binary_sha256=<64-lowercase-hex>
```

清单上限 64 KiB。拒绝 BOM、CRLF、控制字符、Unicode、空行、缺少末尾 LF、重复/未知/乱序字段。publisher/asset 为最多 128 字符的 `[a-z0-9][a-z0-9._-]*`，不能包含 `..`；不接受点开头、路径分隔符或 shell 元字符。版本最多 128 字符，为 `major.minor.patch` 加可选安全 prerelease，不能用 latest 或跨路径版本。size/binary_size 是规范正十进制，禁止前导零、符号、溢出，每项最多 1 GiB。这是有界实现上限，不是体积预算验收结果。

archive 与最终 binary 分别验证精确字节数和 SHA-256。识别的归档后缀为 `.tar.gz`、`.tgz`、`.zip`；其它安全 basename 视为直接 binary 分发，两组值必须相同；归档则必须在安全解包后再次验证最终 binary。T001 的脚本只验证调用者提供的两个普通文件，不做解包或执行。后续调用者必须以可信期望资产名选择下载目标，负责安全解包、锁、原子提交及活跃版本保护。测试用不同 archive/binary 内容证明两组检查独立。

## 研发工具与生产护栏

`go run ./scripts/release` 只供研发/发行机器使用。生成参数为 `--policy <local-json> --template <reviewed-local-template> --output <new-script> --source <https-url> --version <exact> --os <target> --arch <target> --asset <basename>`。输出文件排他创建，不能覆盖既有资产；stdout 为可信一行命令。

policy JSON 严格拒绝未知字段，包含 `publisher`、`mode` 和 `public_key_pem`（PKIX PUBLIC KEY）。默认入口必须显式提供 `mode=production` 的独立生产策略，拒绝 `test-*`、`synthetic-*` 发布者及测试模式。闭合合成候选必须同时使用 `--closed-test-candidate`、`mode=closed-test-candidate` 和上述测试前缀，输出显著标记 `CLOSED SYNTHETIC TEST CANDIDATE; NOT A PRODUCTION RELEASE`。没有内置密钥、测试根或默认 policy。

签名参数为 `--policy <local-json> --manifest <raw-file> --private-key <protected-local-pkcs8-pem> --signature <new-output>`，测试签名额外传显式闭合候选开关。私钥及其父目录必须属于当前用户并通过既有 `controller.ReadPrivate` 原生保护检查，匹配策略公钥。该 helper 固定文件/目录身份、拒绝 symlink/reparse，并分别检查 Unix 权限和 Windows DACL；Unix chmod 不是 Windows DACL 证据；不会写入公钥策略、脚本、URL、日志或 source。测试签名私钥仅在测试进程内存中生成和使用；未使用的 PEM 落盘已移除。t.TempDir 只存公钥策略、签名和合成资产，chmod 不用于宣称 Windows ACL 保护。

策略的测试模式和测试 issuer 不会自动升级为生产。密钥字节自身没有可验证的“测试/生产”属性，生产负责人必须独立配置新生产密钥与身份，不得将合成测试密钥重新标注为生产；此处不声称能密码学识别人为错误标注的任意公钥。生产候选 build 接线和发布来源证明由 P08 负责，本切片不改变现有产品 build 默认。

## 证据边界

`TestP05BootstrapTrust` 执行本机原生验签和 hash-before-interpret 路径，并覆盖恶意脚本未执行、有效签名、篡改/截断签名、发行者/版本/目标/路径/大小/摘要和签名有效但格式不合法的清单。POSIX 生成命令测试使用本地 transport stub，实际摘要和解释器仍为系统原语；它不证明 HTTPS、证书、代理或真实发行下载。Windows 分支执行 PS5.1 模板时才形成该机器原语证据，源码检查仅验证使用约定 API，不能算 Windows 原生验证。

`TestP05TestPublisherGuard` 和 `scripts/release` 测试验证生产默认拒绝测试 policy/issuer、显式候选生成及不可覆盖输出。`FuzzManifest` 含有效清单、BOM、CRLF、超长十进制、空/额外行种子，并检查每个可接受输入与规范编码一致。

完整 generated PowerShell 下载命令、HTTP/重定向、无开发工具 PATH、最终候选资产、普通用户权限、真实 console、缓存/进程清理与各 OS/arch 仍需 T002–T006/P08 证明。T006 必须分别运行 Windows PowerShell 5.1 与 PowerShell 7 的目录保护/拒绝和完整 launcher 用例，不能将一个运行时的结果归给另一个。当前未运行 Windows DACL 创建/拒绝测试、开发签名私钥 DACL 读取、完整网络 launcher、Linux 或其它原生矩阵，不将交叉编译、分支未执行、skip 或未来测试计为通过。不保证系统级零残留或恶意同账号进程隔离。


Core 兼容 API 的依据是 Microsoft [FileSystemAclExtensions.Create](https://learn.microsoft.com/en-us/dotnet/api/system.io.filesystemaclextensions.create) 与 [GetAccessControl](https://learn.microsoft.com/en-us/dotnet/api/system.io.filesystemaclextensions.getaccesscontrol)。.NET Core 3.1 的[实现](https://github.com/dotnet/corefx/blob/release/3.1/src/System.IO.FileSystem.AccessControl/src/System/IO/FileSystemAclExtensions.cs)已将 DirectorySecurity 的二进制描述符传入目录创建调用；这里没有退回先继承创建再 Set-Acl 的路径。这是 API/源码兼容性依据，仍须真实 Windows 运行证据。

## Windows 已完成程序的结果

Windows bootstrap 使用 `ProcessStartInfo.UseShellExecute=false` 启动已验证的程序，继承前台 console 与三个原生标准句柄，不将程序输出送入 PowerShell 对象管线。argv 按 Windows 引号与反斜杠规则编码，保留空参数。程序完成后先捕获退出码，再清理运行目录、文件句柄和活动锁；取消等待时先终止并等待本工具拥有的程序。下载、签名、参数、启动或清理错误仍失败关闭。

生成的一行 launcher 和本地 `launch.ps1` 要求被验证脚本给出整数完成状态。程序正常退出 0、默认拒绝 3 或其它非零都按原状态传出；非零不自动成为信任错误。未给出完成状态的脚本不能继承调用者旧状态而被当成功。`launch.ps1 -Arguments` 保留原位置参数入口；可选 `-Parameters` hashtable 将显式命名参数传给已验证脚本，用于保留 bootstrap 的嵌套程序 argv。这是实现兼容性选择，不是新增用户需求或远程能力。

新增源绑定 Windows 原生用例同时覆盖 PS5.1 与已固定 PS7 的真实生成 launcher、本地 `launch.ps1`、签名 bootstrap、0/3/19 结果、成功时 stderr、含 NUL/非 UTF-8 的独立流及 argv。另拒绝无完成状态、非可执行资产、获取/签名/验证器和清理失败。新增源码尚须以完整冻结后的原生报告验收；macOS 本机测试或 Windows 交叉编译不证明这些 Windows 行为。历史失败保持有效，不将 PS5.1 的具体流转换机制推测写作已证实旧故障原因。

Windows launcher、`launch.ps1` 和 bootstrap 在启动验证阶段保存 `ProgressPreference`，暂时抑制 PowerShell 进度对象；`finally` 在成功或启动失败时恢复。launcher 在调用已验证脚本前恢复，bootstrap 在启动原生程序前恢复。原生程序的 stdout/stderr 不经过过滤，`ErrorActionPreference=Stop`、签名/摘要、目录权限、锁和清理的失败边界保持。原生夹具新增严格签名的 assertion-only handoff checkpoint，实际执行时分别检查被验证脚本入口与 `$child.Start()` 前已恢复调用者偏好；检查点不替换启动流程或程序输出。
