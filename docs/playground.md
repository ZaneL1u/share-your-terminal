---
aside: false
---

# 在线演示

这里可以直接在浏览器里体验被协助的人运行 `share-your-terminal host` 后看到的画面：先是本机授权卡片，允许后进入深色的全屏界面，等待协助方连接，然后看着协助方的命令和文件传输一条条出现。不需要安装任何东西。

这是演示，不是远程会话。页面不会连接任何机器或平台，也不会运行任何命令；所有内容都是预先生成好的画面。

- 画面由产品的真实渲染代码生成：授权卡片来自 `internal/consent`，全屏界面来自 `internal/tui` 的 `Model`，终端大小固定为 132 列 × 40 行（活动页因此是两列的 btop 风格网格）。
- 输入是合成数据：域名 `relay.example.com`、会话编号 `share-your-terminal-k7m2p9x4qa`、账号 `demo`、协助方 `alice` / `bob`（指纹明显是假的），命令与文件都在 `/home/demo/...` 下。时钟固定，所以每次生成的结果逐字节相同。
- 演示支持的按键：授权卡片 ←/→、Enter、Esc/Q/Ctrl-C；全屏界面 Tab、E、C、Q/Ctrl-C/F10。滚动、Enter 展开单项、`/` 搜索、End 等其余按键没有模拟，真实行为见 [本机授权](usage/consent.md) 和 [本机活动终端](usage/tui.md)。
- “复制命令”会把示例命令写进浏览器剪贴板（浏览器允许时）。这条命令只是示例，不能连到任何地方。

<SytPlayground lang="zh-CN" />

## 重新生成画面

画面保存在 `docs/.vitepress/theme/playground/frames.json`，由开发工具 `tools/playgroundframes` 生成。修改授权卡片或全屏界面的渲染代码后运行：

```sh
make playground
```

`go test ./tools/playgroundframes` 会重新生成一遍并与提交的文件比较，文件过期时测试失败。
