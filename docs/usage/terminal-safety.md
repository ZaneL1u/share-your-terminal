# 输出与终端安全边界

A 为产品自有安全显示。TUI 使用有界增量解析器（`internal/controller` 的 `Sanitizer`），跨分片消费 ESC/C1、OSC52、标题、超链接、DCS 等序列，只输出受控文本；自有界面仅生成自身布局控制。界面输入来自实际本机终端，远程输出不能生成停止、查看或执行 RPC 意图。未标记粘贴的键盘来源无法可靠区分，保留已记录的紧急停止与 bracketed-paste 边界。

B 原为 `share-your-terminal connect` 的 raw-stream 模式，已随 `share-your-terminal connect` 在 P09 删除。协助方现在用标准 `ssh`，其 stdout/stderr 字节与退出码由 OpenSSH 直接交给协助方自己的终端或管道，属于下面的 C。

C 为第三方标准 SSH（协助方唯一的接入方式）。自动化以系统 OpenSSH 的确切版本运行真实 OS PTY/ConPTY，80×24 终端请求产生合成 OSC52、标题、链接及 DCS；拥有的字节接收器版本 1 无剪贴板、标题或终端集成解释能力，断言原始序列存在及安全观察过滤后的行为。SSH 协议及 OS PTY/ConPTY 的自动化结果不能证明真实桌面终端安全。必须记录终端产品和确切版本、OSC52/标题/clipboard/集成设置及实际行为。没有桌面证据的组合保持 pending，不能用 A 的解析器或模拟终端结果代替 C。当前没有批准任何 raw TTY profile。

未知或恶意 endpoint 不能据此获得协助方的 agent、X11、反向通道或本地 RPC 权限；项目也不承诺完全防御任意客户端漏洞、系统级零残留或完整文件系统审计。
