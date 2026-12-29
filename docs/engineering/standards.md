# 编码、命名、注释与文档规范

适用新产品代码。既有视觉原型是独立演示，不作为 minified JS/CSS 等生产编码风格的模板。

## 代码组织

- 一个 Go module。`cmd/syt` 是被控/可选主控 CLI，`cmd/syt-server` 是平台；`cmd/design-preview` 仅开发预览。
- 业务实现放 `internal/`。按 session、relay、sshserver、process、transfer、activity、tui、admin、config、bootstrap 等实际边界逐步建包；不预建空目录或每类一个包。
- `cmd` 只做依赖组装、参数解析和进程退出；内部库返回错误，禁止调用 `os.Exit`/`log.Fatal`。
- 接口定义在使用方，只为真正替换的时钟、存储、进程或传输边界建立小接口；不为测试复制整个实现。
- Windows/Unix 细节用 `_windows.go`、`_unix.go` 与明确 build constraints；不要把 shell 命令字符串伪装成跨平台 API。
- 原生 UI 与协议通过有类型事件/意图交互，不能向另一端暴露任意函数名/代码执行 RPC。

## Go 编码与命名

- 必须 gofmt；包名小写短单词，不用下划线、复数杂物包 `utils/common/helpers`。
- 导出标识符 MixedCaps，缩写保留 `ID`、`URL`、`HTTP`、`SSH`、`RTT`；如 `SessionID`、`ParseURL`。
- bool 说清含义（`connected`、`allowSFTP`），类型名不用冗余包前缀；常量不用全大写蛇形。
- `context.Context` 为首参，命名 `ctx`，跨阻塞操作传递取消；不要用无意义 context.Background 替代调用方。
- 时间用 `time.Duration`、字节数明确单位；流量差分用单调时间；不要把时间戳当计时器。
- 错误用 `%w` 保留原因，`errors.Is/As` 分类；文本小写、不含敏感字段，不在每层重复输出。
- 请求输入、路径、消息大小、并发和缓冲都有明确上限；无界 goroutine/channel/bytes.Buffer 属缺陷。
- goroutine 有明确 owner、退出信号与 join；关闭 channel 的责任唯一；共享状态显式同步，测试竞争路径。
- 网络客户端/服务端设置握手和非流式请求的合理超时；长 SSH/WSS 流不设整体会话时限。
- 默认不使用反射/泛型框架、包 init 副作用、全局可变单例。标准库能完成的能力不引入框架。
- 配置/协议字段不能直接注入 shell。执行工具用结构化 argv；用户明确请求的远程 shell 命令仍按该 OS 的已文档化语义执行。

## 注释

- Go 包和导出 API 使用英文 Go doc comments，以被说明的符号/Package 开头；产品/设计文档默认中文。
- 解释为什么、不变量、并发/所有权、取消和平台差异，不逐句复述代码。
- 对 slice/buffer 生命周期、关闭责任、零值、线程安全等容易误用的边界必须注释。
- TODO 必须指向具体任务/问题和移除条件，不提交无依据的将来式 TODO。
- 生成文件标注 `Code generated ... DO NOT EDIT.` 和可重现命令；不要把手写文件伪装成生成物。

## CLI、协议与文件命名

- 二进制 `share-your-terminal`、`share-your-terminal-server`；子命令/flags 用 kebab-case；flag 不从不受信任对象拼接。
- JSON/TOML 字段用 snake_case，时间字段带明确语义；持续时间配置默认可解析字符串，已有 `_seconds/_ms` 草案迁移须显式说明，不能混用单位。
- 协议消息有版本、类型、长度/边界和未知字段策略。未知权限/请求类型默认拒绝，不静默开放。
- Go 文件小写下划线，文档 kebab-case；测试 `_test.go`，测试样本放 `testdata/`。
- 使用稳定会话内部 ID 与独立展示 ID；后台不能序列化内部路由结构。

## 文档

- README 是入口与当前能力，架构说明设计，阶段 spec 是需求，plan 是技术选择，tasks 是执行清单。
- ADR 使用 `docs/decisions/NNNN-title.md`，写背景、选择、备选、后果、验证；重大变更追加替代记录，不抹历史。
- 需求、草案、已实现、自动验证、本机验证分开表述；命令必须可复制或明确标“计划接口”。
- 示例用 `example.com`/`relay.example` 和合成数据；禁止个人路径、真实连接凭据、密码或用户输出。
- 文档链接优先相对路径；敏感信息不通过截图绕过限制。
- 每项公开 CLI/配置/行为变更同步帮助、配置说明、测试与 release notes。
- 提交聚焦单一目的；消息如 `feat(relay): reject unknown destinations`。功能分支按用途命名，不强推他人分支。

## 官方依据

- [Effective Go](https://go.dev/doc/effective_go)
- [Go Code Review Comments](https://go.dev/wiki/CodeReviewComments)
- [Go Doc Comments](https://go.dev/doc/comment)
- [Go module layout](https://go.dev/doc/modules/layout)

## 2026-10-04 实施与贡献规则

module采用 `github.com/ZaneL1u/share-your-terminal`。每任务同步真实行为测试，提交可审阅且不混入秘密/运行态；MIT为用户已确认许可。VitePress提供产品/开发双入口，CONTRIBUTING包含本机环境、make verify/race、native/e2e与安全边界；SECURITY只写真实可用的私密报告渠道，未配置公开发布前解决。PR模板要求范围、测试证据、隐私/协议影响和原生限制。协议不兼容修改需major与迁移说明；不以未来扩展为理由提前引入数据库或通用RPC。


## P01 生命周期、预算和安全错误接口

`internal/errors.ProductError` 的 code/hint 固定，不包装可能带路径、凭据或输入片段的 OS/parser 错误。通过 errors.Is 按 code 判断，通过 errors.As 获取重试类别；未知 code 归 INTERNAL。只有显式 TRANSIENT_TRANSPORT 或 IDEMPOTENT_FETCH 与调用方同类操作匹配时可重试。认证/策略/协议失败、配置写、exec/SFTP 写和 OPERATION_UNKNOWN 均不重试。

`lifecycle.Owner` 在 Go 启动前登记 worker，Close 取消并 join，重复/并发 Close 同样等待完成；worker 必须遵守 context，不从自己内部 join 同一个 owner。`Clock`/`Timer` 明确拥有者，RealClock 保留 monotonic time，Wait 在 cancel 时停止 timer，不加入业务 TTL。测试通过注入 timer/channel 同步，不用 sleep 猜执行顺序。

`limits.Budget` 是有界 count/byte 额度，Acquire 检查取消与安全减法，不建立内部无界排队列表。Lease 的 Close 并发且恰好释放一次，context 取消也归还额度并关闭 Done；使用者必须在取消时停止使用资源。请求准入仍须限制调用方 goroutine 数量；预算等待非 FIFO，不承诺公平调度。额度不随会话时长过期。
