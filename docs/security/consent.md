# P01 本机同意与生命周期边界

## 当前行为（P09）

本页下文是 P01 建立的授权边界，仍然有效；其中“当前 CLI”一节是 P01 当时的历史状态。现在的行为：

- 本机确认是方向键选择器，初始选中 YES（2026-12-04 用户决定），回车提交当前选择；Esc、q、Ctrl-C、Ctrl-D/EOF、无终端都拒绝，无终端时 stderr 提示可用 `--yes` 重新启动，再返回 `CONSENT_REQUIRED`/3。见[本机授权](../usage/consent.md)。
- `--yes` 只跳过本次启动的提示，不隐藏进程、不创建持久化，也不会改变已经运行的会话。
- 同意只决定这台电脑是否开放；谁能连进来由平台登记的协助方公钥决定。平台是信任根（用户决定第 7 条），平台被攻破的后果见[安全边界](model.md)。内层 SSH 端到端加密，平台不持有任何私钥，不记录访问日志。

## P01 授权边界

`internal/consent.Request(ctx, launchYes, prompt)` 只在当前进程显式 `--yes`，或本机输入适配器返回 `Yes` 且无错误时创建授权。默认值 `No`、nil prompt、EOF、未知 decision、已取消 context 均拒绝；回调返回之后再次检查取消。Prompt 必须响应 context 取消并负责本机终端检测、输入关闭；不能由网络消息或后台设置提供。

`Grant` 只有隐藏状态指针，内部包含随机 nonce、明确决定与取消 context。公开零值不能授权，复制的 Grant 共享撤销；没有有效期、空闲到期或周期重新授权。JSON、text、gob 编码及解码明确返回错误，不能从磁盘恢复。此对象是进程内能力边界，不是防御同进程恶意 Go 代码或同账号进程的隔离机制，也不承诺内存所有副本物理擦除。

`lifecycle.Admit(parent, grant)` 是当前真实准入边界。`Session.Go` 每次准入检查活跃授权；`Stop` 永久标记停止、撤销授权、取消并 join 已登记工作，重复或并发调用同样等待完成。Grant 撤销传播 context 取消，取消之后不接纳新工作。与撤销同时发生的准入在线性化检查之前可能成功，已接纳 worker 必须遵守 context 并停止。不能在自己的 worker 内调用同一个 Session.Stop，否则会等待自己。网络恢复不能改变 stopped 状态或替换已有授权。

P02 路由注册、恢复与 P03 执行器构造必须消费活跃的 `Session`，在准入时 `Check` 或通过 `Go` 登记受取消管理的工作，不能仅传 bool，不能绕过到通用 `Owner`。具体协议仍需自己的原子提交/取消处理；P01 不声称已经阻止不存在的 SSH 服务或路由注册。Go 回调的并发上限由其资源预算消费者负责；此边界不自行创建无限队列。

## 当前 CLI

`share-your-terminal host` 与 `share-your-terminal host --yes=false` 返回退出码 3、固定 `CONSENT_REQUIRED`。`share-your-terminal host --yes` 或 `--yes=true` 经过生产同意/准入边界后返回退出码 1、`UNSUPPORTED`，并撤销和关闭准备对象，不开启网络、执行器或持久驻留。`--yes` 只属于 host，不从环境或持久配置加载。Ctrl+C 的进程 context 传入准备路径。

P01 尚无交互提示，因而普通入口始终拒绝。完整 zh-CN/en 说明、真实控制台输入、默认 No 选择、TUI/停止 UX 属于 P05/P06。P01 的 Prompt 接口由测试模拟本机选择；此自动测试不等于真实桌面控制台验收。

## 证据

`TestP01ConsentRequired` 经生产 API 验证零值、默认 No、EOF、显式本机/launch Yes、撤销、取消和序列化拒绝。包级 race tests 另测晚到回调、共享撤销、并发 Stop join、准入/撤销竞态。严格四项合同检查为 `go run ./tools/checktests -phase P01`。

参见 P01 工程证据。真实原生交互、进程树清理、P02/P03 集成和超过 24 小时稳定性仍未由本任务验证。
