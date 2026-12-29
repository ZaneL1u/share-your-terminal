# 第一里程碑技术方案

状态：实施设计。P01–P08 已有实现和阶段证据；P09（协助方固定密钥与标准 `ssh -J`，见 010 规格）已实现，真机验收只在最终候选执行一次。下文设计本身不构成验证证明，当前边界见发行与支持状态。

## 运行形态与依赖

两种发布二进制：`share-your-terminal`（host、cache）与 `share-your-terminal-server`（serve、health、admin、helper、launch）。协助方只用标准 OpenSSH，P09 删除了 `share-your-terminal connect`。
Go 版本由 go.mod 和 CI 精确 patch 共同约束；产品无 Node/Bun/Vue。后台 HTML/CSS/少量原生 JS 由 Go embed 提供，不使用 CDN 字体、前端运行时或远端脚本。

SSH 复用 `golang.org/x/crypto/ssh`，密码哈希使用 x/crypto/argon2，SFTP 选维护中的 Go 库；WebSocket 选有 context/限额支持的 Go 实现；PTY 使用 Unix PTY/Windows ConPTY 独立适配；TUI 选 Bubble Tea/Lip Gloss 的最小组件集。阶段研究须验证六平台支持并锁定具体版本/go.sum，不在规划中捏造已实测的版本组合。

## 数据面

1. 被控进程完成本机同意（或明确 --yes）后创建随机会话身份、内层主机钥匙和路由恢复钥匙。
2. 外层 WSS 经 HTTPS/443 主动向平台登记（默认无需邀请，邀请为后台开关），平台分配会话编号、签发主机证书并推送启用的协助方公钥名单。
3. 协助方经标准 OpenSSH `ssh -J` 到固定网关端口，网关只接受登记且启用的公钥，只把在线会话编号:22 映射至该被控进程的流，不提供 shell 或通用 Dial。
4. SSH 握手在协助方与被控之间完成；被控端出示平台签发的主机证书，内层只接受名单中的公钥。平台作为信任根能签发证书，平台被攻破即可冒充被控端，这是用户接受的边界。
5. 每条内层连接承载独立 exec/shell/SFTP 通道；有连接/通道预算、长度验证和背压，取消能传播到 owner。
6. WSS 多路流需固定协议版本、stream ID、方向、最大帧、窗口与关闭语义；不能把整个大文件放内存或把解析器未识别字段当授权。

外层可以知道内部路由 ID、对端网络地址、连接时序和计数；这是中继必须处理的元数据。它不能读取内层控制内容。
后台使用专用 DTO 和随机展示 ID，不能复用内部 route struct 或返回构造连接命令所需材料。
“后台不提供命令”不是声称拥有服务器 root 权限者看不到任何路由元数据；拥有服务器的人还能登记自己的公钥，因此平台是信任根，见[安全边界](security/model.md)。

## 控制面与管理面

- 本地内核是状态权威，事件不可携带可在主控执行的任意代码/函数名。
- 允许的本地意图明确枚举：停止、视图筛选/展开、缓存清理。远端请求只能走 SSH 明确白名单。
- 管理面仅认证后的配置、协助方公钥管理（只显示名称、指纹、状态、添加时间）与脱敏实时在线清单；无命令历史、文件列表、录屏、会话编号、连接命令或目标指纹。
- 单账号 cookie 使用 Secure/HttpOnly/SameSite；更改状态需 CSRF 与同源校验；WebSocket origin 不等于认证。
- 初始随机密码仅本地 socket 一次领取；平台主进程不打印密码，不写内容日志。无诊断日志不意味着吞错误：健康端点和后台实时错误返回稳定代码与恢复建议。

## 身份和会话状态

建议显式状态：created → consent_pending → authorized → registering → waiting → connected → reconnecting → stopped。
状态转换单 owner，连接回调不能令 stopped 会话复活。新进程永远新密钥；进程内恢复保留本次授权。
路由恢复证明不得等同内层登录授权；仅允许重新登记规定的路由身份，并沿用原会话编号。平台重启后重新校验恢复证明与在线冲突。
用户停止销毁本地授权并关闭外层流；平台断网时禁止接受新控制。任何未知写操作结果显示 unknown，不自动重试执行。

## 执行与文件

- exec 通过结构化 process adapter 创建子进程，分别接 stdout/stderr、等待退出、返回原 exit-status；不通过 PSReadLine 回显推断完成。
- shell 使用 PTY/ConPTY，每个交互通道单独终端；本机 TUI 不与远端争抢同一个 tty。
- Windows 使用 Job Object 清理受管进程树并测试 breakaway/句柄继承；Unix 使用会话/进程组并记录 daemonize 的限制。敌对同账号隔离不属于该普通用户工具承诺。
- 用户进程的环境、cwd、编码、控制信号映射写入协议契约。默认不继承主控秘密环境变量，也不让平台 env 指令覆盖本地进程。
- SFTP 统一 operation wrapper 发出有类型文件事件，使用流式传输，区分 progress 与最终状态；文件写入取消后的部分文件策略明确。
- path 清理不等于权限沙箱。避免把远端文件名拼接到主控任意绝对路径；符号链接/reparse point 按实际 OS 规则测试。拒绝不支持的文件类型/请求，不替用户提权。
- 允许当前账号的完整 shell，故不把 SFTP 包装器宣称为完整文件审计或防篡改系统。

## TUI 与指标

深色双栏继承已确认原型，采用键盘优先交互，独立滚动/新动态箭头。事件保留有界内存；输出截断只影响展示，不影响真实流。
每2秒采样同一 SSH 流边界的收发计数，速率按单调时间计算。SFTP 文件有效载荷另计，外层网络开销不重复累加。
中继 RTT 与端到端 RTT 分开显示，标准 SSH 无可用探针时后者显示未知。终端字符先清理危险控制序列；UI 不渲染远端任意 HTML/链接执行意图。

## 一行启动与缓存

Windows PowerShell 与 Unix shell 保留两种一行入口；下载稳定版本发行包并验证身份，不隐式提升权限。
缓存键＝发行身份+版本+OS+arch+摘要；使用运行锁/下载锁和原子发布。active version 不覆盖不删除，孤儿清理不追随 link。
按用户缓存目录存程序，私钥和授权仅本次运行。一次性模式正常退出由父进程清理，不能承诺强杀/断电/系统缓存全无痕。
P09 起平台提供 `curl -fsSL https://<域名>/mac | sh` 与 `irm https://<域名>/win | iex`，脚本完整性依赖平台 TLS，在信任根决定下接受。更严格的可选方式是可信独立发布说明的一行launcher固定bootstrap摘要，先用系统hash验证脚本；脚本内固定publisher公钥并验证签名manifest与payload才执行。RSA3072/SHA256方案及无开发依赖验证在P05前半完成，正式身份缺失可做隔离test candidate，但不能正式发布。

## 交付边界与风险

首个里程碑要交付可用三端闭环、文档、自动/本机证据及候选发行物，不自动推广到现有 relay。
六架构构建不等于六架构本机验收；无 Windows ARM64/特定 Linux 环境的原生证据应保留 pending。
MIT 许可；源码仓库为 ZaneL1u/share-your-terminal（公开）。正式TLS/下载域名、安全报告渠道与生产publisher身份在公开发行前配置；缺失不阻止隔离测试候选和实现，但阻止production-ready声称。
阶段可以并行研究独立能力，但身份/路由/执行约定必须先统一；写集合冲突由调度器串行化。


## 数据模型、扩展与工程验收

阶段002–009各自拥有真实data-model、contracts和quickstart；接口变更先修改owner合同再改变消费者，不提前引入多租户/持久会话数据库。持久模型仅ConfigDocument/AdminAccount/基础设施身份，schema_version与revision独立；其余会话、授权、活动、邀请、管理login与计数是有界内存。关联ID是内部随机值，与管理displayID无推导关系。

协议major不兼容拒绝，optional能力显式协商；未知授权字段拒绝。Go各包按owner分层，消费方定义小接口，便于Clock/FileStore/ProcessRunner/Transport故障注入；禁止为未来扩展先建空泛RPC或内容存储。cmd只组装。go module使用 `github.com/ZaneL1u/share-your-terminal`，依赖版本锁定并记录许可证。

P01完成fail-closed同意token后P02/P03才能构造生产会话。重试full-jitter base250ms cap30s，保留同进程授权；只重试安全transport/幂等fetch，身份/协议失败暂停，exec/文件写结果unknown绝不重放。配置事务区别rename之前失败与之后durability uncertain，不能把后者声称已回滚。

工程顺序保持八阶段DAG，任务从42项细化为52项（6/7/6/7/6/6/6/8）。P04额外负责真实exec/PTY事件接线；P06负责三种终端profile安全；P08构建候选→准确digest原生/e2e/安全/真实长时验收→私有交付。VitePress与贡献规范同产品维护。编译/单测/模拟/原生/桌面交互各列证据，不宣称“所有问题不存在”。
