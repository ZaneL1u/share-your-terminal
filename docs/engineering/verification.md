# 验证与工程门禁

## 已可运行的仓库门禁

`make verify` 顺序执行仓库合同/格式/本地文档链接检查、go vet、Go tests 和 git diff --check。默认 Go tests 包含始终要求真实 Linux Docker daemon 的 `TestP07ContainerLifecycle`，研发前置见[贡献指南](../development/contributing.md)。
`make race` 执行本机 race 测试；`make cross` 使用固定 Go1.26.12 与原有构建参数，编译六个平台架构的 `share-your-terminal` 和 `share-your-terminal-server` 共12份资产，记录依赖、每份资产的 SHA256、build info 和字节数。
交叉构建报告默认写入 Git 忽略的 `dist/foundation/cross-build.json`；可用 `go run ./tools/crossbuild -output /path/to/ignored/cross-build.json` 显式指定研发证据位置。报告仅证明交叉构建，不证明原生运行或候选发行验收。
`docs/testing/p01-cross-build.json` 是不可改写的 P01 历史快照，工具拒绝将其作为输出。显式输出同样应选 Git 忽略或仓库外路径。
每次核心、阶段及里程碑门禁均核对验证前后 tracked diff、未跟踪源码和源码摘要；`make cross` 或其它命令返回0但改变源码仍属门禁失败，不能通过恢复历史报告或关闭检查隐藏失败。
这些命令从仓库根运行，不能宣称尚不存在的产品测试已覆盖真实 SSH。

## 每项产品能力的验收

- 身份：错误钥匙、旧会话、主机替换、重放/恢复竞态、只拥有后台账号时均不能访问内层会话。
- 路由：任意 hostname/IP/端口、未经授权的流类型、跨会话访问被拒绝；限制长度、并发和缓冲。
- 执行：stdout/stderr 不混流、二进制输出、非零退出、取消、并发、背压、断线未知结果不重放。
- 进程：Windows Job Objects/ConPTY，POSIX PTY/process group 与可能逃逸边界各有本机测试；不承诺敌对同账号不可逃逸。
- 文件：Unicode/空格、权限不足、符号链接/reparse point、部分写入、取消、超大文件和双向有效载荷一致性。
- 本地 UX：默认 No/EOF、无 tty、语言回退、停止快捷键、两栏独立滚动、新事件保持位置与跳回最新。
- 指标：注入已知字节和假时钟；无关下载不计入，单计数边界，缺失延迟不伪报 0。
- 缓存：同版本复用、摘要篡改、并发下载、运行锁、断电残留、Windows 占用文件、清理拒绝越界。
- 后台：CSRF、cookie 属性、暴力尝试、密码 hash 参数上限、原子写回失败、API 无路由/连接命令/秘密。
- 无日志：检查容器 stdout/stderr、挂载卷、反代与 API，合成秘密和内容不可出现；初始密码只能本地领取。
- 长会话：超过2小时活跃/空闲（2026-11-03 用户由24小时缩短）、网络恢复、平台重启；不增加时限或重新授权，不宣称原 TCP 必然存活。

## 工具与证据

使用标准 testing、httptest、net.Pipe、t.TempDir 与受控时钟；安全协议解析增加 fuzz corpus/有界 fuzz job。
网络集成默认本机闭环，不访问真实客户；故障注入不依赖 sleep 猜时序。
`govulncheck` 与依赖扫描在有依赖后固定工具版本、记录结果；引入 lint 工具必须 pin，不使用未锁定 `latest` 作为门禁。
每项验证记录 commit、OS/arch、命令、结果和限制；截图只证明对应界面，不证明传输安全。

## CI 与发布门槛

CI 使用 Linux、macOS、Windows 的 fast checks；发布前补齐六目标所需原生证据。
没有可用 runner 的目标明确保留 native pending，不增加一个永远无法执行的必过 job。
失败门禁修复原因，不删除检查或把失败替换为成功 echo。自动化检查只配置已存在且可执行的命令。

## 最终资产与证据等级

P08先构建candidate再验收。每份证据绑定commit、manifest/script/archive/binary或image digest、命令、OS版本/arch、有效权限、结果和限制；binary改变使相关证据失效。当前macOS darwin/arm64及windows-legacy windows/amd64是用户指定必测目标。远程SSH执行native harness只能证明该harness行为，不能自动声称真实桌面console交互/剪贴板安全已人工验收。普通账号必须记录non-elevated token证据；不通过创建账号、更改UAC或提权补假证据。

测试分层为unit（状态/解析/错误）、integration（真实SSH/WSS/SFTP/配置）、e2e（候选CLI/bootstrap/界面/容器）、fuzz（framing/配置/终端序列）、native（PTY/ConPTY/Job/锁/清理）和真实>24h。每层有必需case清单，go test零匹配/skip不计通过。模拟时钟长寿命与实际长会话稳定性分开。合成测试输出可保存在研发报告，真实平台会话内容仍不落盘。

冷启动需要先证明恶意bootstrap未执行，再验证manifest/asset字段、签名和下载错误；测试机开发工具存在不能证明无开发依赖，须限制PATH/清洁目标验证及missing-verifier fail-closed测试。Windows/macOS一行命令最终验收使用正式待交付语法，test publisher明显标记且production gate拒绝。

对抗回归必含 unsigned SSH public-key probe无副作用、复制恢复ticket无私钥不能抢占、平台重启gateway binding不丢、首次ACCEPT丢失后重启明确注册未完成、OSC52三profile、慢活动观察不阻塞数据、配置rename后sync失败不报告成功、发布前后摘要一致。证据不足阻止public-ready；私有源码交付不意味着公网可用。

## 2026-10-09 当前工程维护

当前工具链选择、严格来源/版本匹配和证据状态见 Go 安全补丁维护。历史 Go 1.26.6 记录保持；当前安全验收必须使用新冻结候选的完整门禁与新原生/CI 证据。

## P08 研发工具与当前入口

当前固定 Go 1.26.12；历史报告中的旧工具链名称不重写。Node 22.12–26（建议 24 LTS）仅为开发文档和浏览器依赖，观察到的开发机为 Node 26.5.0/npm 11.17.0。`npm ci` 使用精确 lock；VitePress 与 Playwright 的变更原因、可复制安装和实际证据边界见[贡献指南](../development/contributing.md)和可移植浏览器。`npm run docs:build` 与 `npm run docs:check-links` 组成文档门禁；P08 选择性合同见分阶段 harness。缺输入的显式选择验收必须失败，默认 Go tests 只运行其分发合同。

## 2026-11-03 验收范围调整

用户选择缩减验收流程，细节与原因见宪章 1.2.0。本页上文中与之冲突的“二进制改变使相关证据失效”“各阶段分别重验”等要求，按以下方式执行：

- 中间修改：`make verify` 与本机测试；不触发 Mac/Windows VM 真机重跑。
- 最终候选：Mac 与 Windows VM 各执行一次完整真机套件、一次浏览器交接、一次超过2小时实测（用户 2026-11-03 由24小时缩短）；结果同时用于各阶段勾选。最终候选之后的二进制改变仍须重做受影响的真机用例。
- 重型集成用例（1 GiB SFTP、容器等）独立运行、各用原有时限；Windows 集成测试不带 `-race`，race 由 macOS 覆盖。
- 测试工具缺陷直接修复，不新开 spec 任务，不为测试工具编写元测试。

## 2026-12-08 托管 CI 的覆盖范围

托管 CI（`.github/workflows/verify.yml`）在 Ubuntu、macOS、Windows 的 GitHub runner 上跑完整 race 套件。runner 缺少的本机条件由工作流按名称声明在 `SYT_HOSTED_CI_WITHOUT` 中，需要这些条件的测试通过 `tests/internal/hostedci` 报告为“未运行”（skip），不算通过：

| runner | 声明缺少 | 未运行的测试 | 由谁覆盖 |
|---|---|---|---|
| ubuntu-latest | `clean-path`：`/usr/bin` 里有 go、node 或 sshd | 使用受限产品 PATH 的原生一行启动用例（`TestP05NativeConsent`、`TestP06TerminalProfiles`、`TestP06StopUnderLoad`） | macOS runner 与原生验收 |
| macos-15-intel | `linux-docker`：没有 Docker | `TestP07ContainerLifecycle`、`TestP09BootstrapNamesMissingDependencies` | Ubuntu runner（有 Linux Docker） |
| macos-15-intel | `suite-transfer-budget`：Intel runner 偶尔放不进整包 10 分钟预算 | 整包测试中的 `TestP04SFTPTransfer/real-0-and-1GiB-two-way` | 同一任务紧接着的独立步骤（`-race`，20 分钟时限）实跑 |
| windows-latest | `linux-docker`：只有 Windows 容器 | 同上 | Ubuntu runner |

没有声明时，本机 `make verify` 与原生验收主机仍对缺失条件直接失败。Windows 任务把 runner 自带 `pwsh.exe` 的路径和 SHA-256 作为固定的 PS7 测试配置传入，并以 Windows PowerShell 5.1 作为测试父 shell；继承 PS7 `PSModulePath` 的场景由单独的 `windows-ps7-product-shell` 任务覆盖。托管 runner 通过不代表真实桌面控制台、普通账户或 Windows 11 已验收。
