---
name: Share Your Terminal
description: 深色协助终端与浅色管理后台的合成数据交互预览
colors:
  target-bg: "#111718"
  target-surface: "#172021"
  target-text: "#e0e9e6"
  target-muted: "#9eaeaa"
  target-line: "#344341"
  target-hover: "#243331"
  target-accent: "#a6d5b1"
  target-selection: "#345c45"
  target-receive: "#8bced5"
  target-warning: "#dec798"
  stop-text: "#f1b5a9"
  stop-bg: "#332522"
  stop-hover: "#49302b"
  platform-bg: "#fafbf8"
  platform-surface: "#fff"
  platform-text: "#26332d"
  platform-muted: "#637269"
  platform-line: "#dce3dc"
  platform-hover: "#eff3ed"
  platform-accent: "#276349"
  platform-selection: "#d2e8d6"
  platform-sidebar: "#f4f6f0"
  platform-active: "#e3ebdf"
  platform-active-text: "#24583d"
  platform-primary-hover: "#1c5039"
  platform-waiting: "#856a27"
typography:
  body:
    fontFamily: '-apple-system, BlinkMacSystemFont, "Segoe UI", "Noto Sans SC", sans-serif'
    fontSize: "14px"
    lineHeight: 1.55
  mono:
    fontFamily: 'ui-monospace, "SFMono-Regular", Menlo, Consolas, monospace'
  platform-headline-compact:
    fontSize: "24px"
  platform-mobile-input:
    fontSize: "16px"
  platform-section:
    fontSize: "15px"
  platform-metric-compact:
    fontSize: "25px"
  platform-metric:
    fontSize: "30px"
  platform-headline:
    fontSize: "28px"
    fontWeight: 600
    lineHeight: 1.3
    letterSpacing: "-.035em"
  target-title:
    fontSize: "13px"
    fontWeight: 600
  target-metric:
    fontFamily: "ui-monospace, Menlo, Consolas, monospace"
    fontSize: "30px"
    fontWeight: 500
    lineHeight: 1.35
    letterSpacing: "-.02em"
  platform-label:
    fontSize: "12px"
rounded:
  tag: "4px"
  field: "5px"
  control: "6px"
  table: "7px"
  dialog: "8px"
spacing:
  compact: "8px"
  control: "12px"
  row: "18px"
  section: "24px"
components:
  button-primary:
    backgroundColor: "{colors.platform-accent}"
    textColor: "{colors.platform-surface}"
    rounded: "{rounded.control}"
    padding: "8px 12px"
  button-primary-hover:
    backgroundColor: "{colors.platform-primary-hover}"
  button-stop:
    backgroundColor: "{colors.stop-bg}"
    textColor: "{colors.stop-text}"
    rounded: "{rounded.control}"
    padding: "8px 12px"
  button-stop-hover:
    backgroundColor: "{colors.stop-hover}"
  navigation-active:
    backgroundColor: "{colors.platform-active}"
    textColor: "{colors.platform-active-text}"
    rounded: "{rounded.field}"
    padding: "11px 12px"
  search-field:
    backgroundColor: "{colors.platform-surface}"
    textColor: "{colors.platform-text}"
    rounded: "{rounded.field}"
    padding: "7px 10px"
  target-tag:
    backgroundColor: "{colors.target-hover}"
    textColor: "{colors.target-muted}"
    rounded: "{rounded.tag}"
    padding: "2px 7px"
---

# Design System: Share Your Terminal

## Overview

**Creative North Star: "本机看操作，后台看状态"**

已实现的视觉依据是用户选定的深色 btop 式终端和浅色后台：细线分区、紧凑数据、绿青状态色与系统中文字体。被控端保留命令、文件活动及主动结束入口；后台以在线列表和运行策略为中心。

此文记录 `cmd/design-preview/assets/` 的浏览器实现，不宣称原生 Go TUI、SSH 或生产平台已经完成。页面由 Go 提供 HTML/CSS 和浏览器原生脚本，数据全部合成；未来原生 TUI 应保留信息层次与键盘行为，不能把 CSS 像素直接视为终端单元格规范。真实管理后台自 P10 起改由 `web/admin` 的 React 实现，沿用本文的 `platform-*` tokens，见文末“P10 管理后台实现”；被控端 TUI 部分不受影响。

**Key Characteristics:**

- 深浅双表面共享绿色语义、等宽数值与单线边框。
- 本地操作细节与管理信息严格分离。
- 数值、文字和形状共同传达状态；模拟性质始终可见。

## Colors

前置 tokens 对应现有 CSS 的实际值；两种表面的同名角色分别带 `target-` 与 `platform-` 前缀。

### Primary

柔和终端绿用于发送曲线、连接成功和选中状态；后台深绿用于主要保存动作、运行状态和当前筛选。

### Secondary

终端青用于接收曲线与接收速率，和发送绿配合文字图例区分方向。

### Tertiary

终端浅琥珀表示非零退出码；后台赭色表示等待主控。结束动作使用低饱和红褐底与浅红文字，不能与普通导航混用。

### Neutral

终端用墨绿黑底、浅灰绿文字和较亮细边框；后台用暖白主区、白色内容区与浅灰绿侧栏。次级文字仍承担有效信息，不能借低对比度隐藏隐私说明。

## Typography

正文使用系统无衬线栈；命令、文件名、时间和数值使用等宽栈及表格数字。没有下载字体或大幅装饰标题。

终端面板标题采用 `target-title`，主要速率采用 `target-metric`；行内命令为 (12px)，展开输出为 (11px)，辅助图例与时间为 (9–11px)。后台功能文字至少 (12px)，列表名称为 (13px)，汇总数字为 (25px)。管理后台标题在窄屏为 (24px)，从 (851px) 起为 (28px)。汇总数字从 (1024px) 起为 (30px)。

长命令默认单行省略，展开后显示完整命令和换行输出；不让长数据撑破容器。

## Layout

终端容器最大宽度 (1510px)，常规边距 (22px 30px 14px)。上方是状态及网络区，下方命令与文件按 (1.65:1) 排列，栏间距 (18px)。网络区为速率、趋势、延迟三组；在 (1050px) 以下先将延迟移到下一行，在 (720px) 以下改为纵向，命令先于文件，页面横向留白收为 (14px)。大于等于 (1450px) 时增加行高和顶部留白。

后台常规为 (218px) 侧栏与主区，主区最大宽度 (1500px)，内边距 (41px 44px 20px)。在 (1150px) 以下侧栏收为 (185px)，在 (850px) 以下变为顶部导航。中间宽度表格可横向滚动；在 (540px) 以下每个会话重排为两列字段块，补充字段标签，搜索独占一行、策略区与表单纵向堆叠。

间距是现有组件的局部尺度，非单一倍数网格。复用前置 spacing 时仍应遵循同类组件的实际密度。预览条在 (650px) 以下省略补充描述，但保留“模拟数据”。

## Elevation & Depth

静态界面无投影、无渐变。边框和小幅底色差表达分区及展开层级，避免层层套卡。模态框以半透明黑色遮罩 (`#0008`) 区分前后；底部状态提示通过固定位置出现，不依赖阴影。

## Shapes

控件和终端面板为轻圆角，后台表格与表单略大；圆形只用于状态点。分区线以 (1px) 为主，后台筛选的选中下划线为 (2px)。图标为轻量 SVG 线条，常用尺寸 (16px)，品牌符号为终端提示符形状。

## Components

### Buttons

普通按钮透明底、细边框，悬停使用所属表面的 hover 色；主要保存按钮采用后台深绿。结束按钮一直保留在终端顶部，结束后文案切换为“重新演示”，连接信息及采样动作禁用。禁用透明度为 (.48)。键盘焦点统一为强调色 (2px) 外轮廓、偏移 (4px)。按钮颜色过渡 (.15s)；减少动效偏好关闭过渡与动画。

### Navigation and Filters

后台当前导航使用浅绿底、深绿字与较高字重；筛选采用下划线而非浮动胶囊。导航使用 `aria-current`，筛选按钮同步 `aria-pressed`；窄屏导航仍可直接操作。文件筛选为全部、传输、访问。

### Commands and Transfers

命令使用原生 `details/summary`，支持逐条展开和全部展开，退出码始终可见，输出明确区分 STDOUT/STDERR。文件条目显示方向、协议内观察到的动作、名称及时间；进度条同时提供数值与 `aria-valuenow`，填充变化使用 (.4s linear)。保留“内部文件读取不保证完整可见”的覆盖边界。

### Metrics and Session List

每 (2 秒) 更新合成样本，只表达协助通道数据。终端显示本会话速率、累计与最近 (120 秒) 趋势，发送和接收共用 (0–5 MiB/s) 图尺度；中继 RTT 与端到端 RTT 分开，无探测时显示“—”及原因。暂停停止采样；结束显示停止状态并冻结更新。

后台仅展示无路由用途的“协助 A/B/C”、系统、连接状态、时长、通道收发速率与 RTT；汇总速率包括收发方向。支持筛选、搜索、展开网络说明与“清除筛选”空状态。定时渲染避开当前聚焦的表格控件，减少键盘焦点丢失。

### Forms, Dialog and Feedback

搜索框以整组强调色焦点框反馈；设置表单使用原生 select，标签与说明成对。保存只反馈本页预览，不写实际配置。连接信息对话框只存在于被控页，当前仅解释本地交接，不生成可用凭据。toast 使用礼貌播报。终端提供 E 全部展开、P 暂停、Q 结束，且避开输入控件及带修饰键的操作；Enter 操作聚焦的命令项。

## Do's and Don'ts

### Do:

- **Do** 保持深色被控端、浅色后台及用户本地主动停止的层次。
- **Do** 持续标明合成数据，缺失指标显示缺失原因，发送与接收写清相对方向。
- **Do** 保留键盘焦点、窄屏字段标签、状态文字与减少动效支持。
- **Do** 以 `PRODUCT.md`、`docs/design/preview-brief.md` 和现有资产作为当前预览依据；复核桌面及窄屏截图位于 `.impeccable/review/`。

### Don't:

- **Don't** 在后台增加连接命令、命令模板、可路由身份、主机身份材料、密钥、文件名、命令输出或操作历史。
- **Don't** 把协助流量写成整机网卡流量，把界面预览当作真实 SSH、原生 TUI 或已验证的安全能力。
- **Don't** 增加会话到期、周期重授权或持久化预览输入；不承诺完整文件审计或系统绝对无痕。

## 历史滚动补充

命令与文件面板拥有独立的固定高度滚动区；标题、筛选与覆盖说明留在滚动区之外。事件按旧到新排列。位于底部时跟随追加，离开底部后保持阅读位置，下方悬浮向下箭头显示“回到最新”与新动态数量；点击或在列表按 End 回到底部并恢复跟随。两个面板互不影响，命令展开也不触发页面级滚动。

当前浏览器原型每 6 秒追加合成活动，亦可点击“新增示例”；每栏最多保留 200 条示例，实际产品历史上限按配置决定。指标的暂停不暂停活动流，结束模拟会话则停止追加。

## P06 原生 Go 视图核心

新增 `internal/tui` 是真实 P04 store 的目标本地视图核心，保留深色终端、命令/文件双面板及明确 STOP 入口。2026-12-04 改版：标题栏与底部按键栏用 `#1d2a2b` 底色收边，连接状态为文字徽标（等待为琥珀底、已连接为绿底、连接平台中为灰底、异常为红褐底），停止按钮为红褐底浅红字，面板标题行用 `#182122` 底色且当前面板标题为绿色，选中行用 `#223132` 底色；次要文字统一为 `#7d8f8a`，接收用青色、发送用绿色。所有界面文字随本机语言切换，调试计数只在不为 0 时出现。宽度 >=60 cells 使用 3:2 分栏；较窄终端用 Tab 切换聚焦面板，始终保留 Ctrl-C/F10。图标由终端文字与简单线条构成，选择项使用 `>`，展开使用 `+/-`，回到最新使用向下箭头及计数，颜色不承担唯一状态表达。

显示行以真实 exec/PTY/file 观察为单位，不改变输出或文件操作。键盘/鼠标、展开、筛选、独立锚点及界限说明见 [TUI 使用说明](docs/usage/tui.md)。源 store 保留原始有界历史，视图只保留 4096 个安全行索引/2 MiB 文本，标题、剪贴板和超链接字符串由共用增量 parser 丢弃。metrics/目标代际/完整 host CLI 的生产组装与原生交互验证仍属于 P06 runtime，不把此核心或浏览器原型当作已通过原生验收。

选用已有 x/term v0.46.0（BSD-3-Clause）的 MakeRaw/Restore/GetSize，新增 MIT uniseg v0.4.7 的字素及 cell width API；官方来源分别为 [x/term API](https://pkg.go.dev/golang.org/x/term@v0.46.0) 和 [uniseg API](https://pkg.go.dev/github.com/rivo/uniseg@v0.4.7)。版本已经 pin/hash，Go1.26.12 不降级。单个宽度依赖比引入完整 Bubble Tea/Lip Gloss 栈更贴近当前有界、双面板运行模型；本实现未声称未经测量的二进制节省量。无需用户安装 Node/Go/字体，发行体积、不同终端 Unicode/font 差异和三 OS 真正互动仍需要完整组装后的证据。

## P10 管理后台实现

`share-your-terminal-server` 内置的管理后台自 P10 起用 React、shadcn（Base UI 版本）和 Tailwind CSS v4 实现，源码在 `web/admin/`，Vite 构建到 `internal/admin/assets/dist/`，产物随源码提交并由 `go:embed` 内置；运行时和 `go build` 不需要 Node。技术栈、保留本文的浅色后台色板、只重写前端不改功能，是 2026-11-06 用户明确选择；构建与内置方式、下面的变量映射、断点和组件取舍都是实施默认，依据见 P10 规格、research 与 [ADR-0002](docs/decisions/0002-admin-web-ui-react.md)。界面只有浅色，只提供简体中文，只用系统字体栈，不加载网络字体。

### Token 映射

主题变量写在 `web/admin/src/index.css` 的 `:root`，按 research R3 把前置 `platform-*` tokens 映射到 shadcn 变量：

| shadcn 变量 | DESIGN.md token |
|---|---|
| `--background` | `platform-bg` |
| `--card`、`--popover` | `platform-surface` |
| `--foreground` | `platform-text` |
| `--muted-foreground` | `platform-muted` |
| `--border`、`--input` | `platform-line` |
| `--accent` | `platform-hover` |
| `--primary`、`--ring` | `platform-accent` |
| `--sidebar` | `platform-sidebar` |
| `--sidebar-accent` | `platform-active` |

R3 表以外的取值也是实施默认：`--primary-foreground` 取 `platform-surface`（`button-primary` 的文字色），`--primary-hover` 取 `platform-primary-hover`，`--sidebar-accent-foreground` 取 `platform-active-text`，`--secondary` 取 `platform-hover`，`--muted` 取 `platform-sidebar`，选区取 `platform-selection`，等待状态取 `platform-waiting`。`--destructive` 沿用结束动作的红褐语义，但 `stop-*` 是深色表面的取值，浅色背景上改用对比度足够的 `#9b3d2e`。圆角基准 `--radius` 取 `rounded.control`（6px），`sm`/`md`/`xl` 分别对应 `rounded.tag`、`rounded.field`、`rounded.dialog`。代码里从不设置 `.dark`，shadcn 源码里的 `dark:` 样式因此不会随系统深色偏好生效。

### 布局与断点

- 宽度 ≥851px：左侧 218px 侧栏，含品牌、导航与“退出登录”；主区最大宽度 1180px。
- 宽度 ≤850px：侧栏隐藏，顶部是带品牌的导航条，“打开导航”按钮打开抽屉式导航（Base UI 对话框），当前页带 `aria-current`，Esc 关闭。
- 宽度 ≤540px：会话表格将状态、通道和中继流并排，密钥和变更记录表格改为每行两列的字段块，单元格用 `data-label` 补上字段标签，表头只做视觉隐藏，长指纹换行完整显示。541–850px 之间表格容器可以横向滚动。
- 1440px 下公钥指纹单行省略，元素带 `title` 可悬停查看完整值。

### 组件取舍

- 组件由 `shadcn init --base base` 生成，放在 `web/admin/src/components/ui/`，再按本文的尺度改写：按钮、输入框、开关、下拉选择、对话框、抽屉、表格、徽标和卡片。图标用 `lucide-react`，渲染为内联 SVG 元素。
- 状态消息不用 shadcn 默认的 sonner，因为它运行时注入 `<style>` 元素，会被 `style-src 'self'` 拦截。改为自写的 `role="status"`、`aria-live="polite"` 区域：区域一直挂载，宽屏出现在右下角，窄屏固定在顶部导航条下方，可以手动关闭。
- 根组件包在 Base UI 的 `CSPProvider disableStyleElements` 里，阻止 Base UI 运行时渲染 `<style>` 元素。Select 原本靠这种元素隐藏滚动条，等价规则 `.base-ui-disable-scrollbar` 改写进 `index.css`。React 和 Base UI 通过 CSSOM 设置的定位样式不受 CSP 影响。是否真的没有违规由浏览器测试监听 `securitypolicyviolation` 判断，不靠推断。
- 模态对话框沿用半透明黑色遮罩；重输密码的确认对话框有焦点限制，Esc 等于取消，关闭后清空密码。
- 键盘焦点统一为 2px 强调色外轮廓；有“跳至主要内容”链接；“减少动效”偏好把动画和过渡缩到可忽略。

2026-11-07 在本机 Playwright Chromium 上跑过一次浏览器端到端，1440px 与 375px 的截图经过审阅，结果和未覆盖项见 P10 浏览器记录。Firefox、WebKit、移动真机和屏幕阅读器都没有验证。

### 管理后台易用性调整（2026-12-13）

本次需求是改善管理后台的观感与实用性。以下是这次前端实现的设计选择，沿用 P10 技术栈、浅色主题和管理接口。

- 侧栏按平台和账号安全分组。首页把更新时间和暂停、刷新放在一起，汇总合并为一行，手机改为两列。暂停冻结快照并禁用刷新，继续后收到新数据才恢复实时标识。
- 会话与密钥使用带计数的筛选按钮和搜索框。状态与关键词可叠加，清除后恢复全表。“需关注”合并断开和在线但通道未知两组，暂停或数据过旧时按最近快照筛选。汇总基于全部会话，每行收发条分别表示该行占全部 RX、TX 的比例，不记录历史。
- 验收覆盖真实服务的登录、轮询、暂停、筛选、密钥操作和 CSP，以及窄屏布局。搜索只在页面内存中处理，禁止新增会话数据字段或存储。

### 后台文案与视觉细化（2026-12-13）

沿用现有浅色主题。侧栏只保留产品名、导航和退出操作，账号数量不作为身份标签。常用操作优先，解释性文字靠近相关控件，断开连接、重新登录等实际影响仍需明确。会话页把筛选与列表作为操作中心，统计数字使用等宽数字特性，编号和精确字节使用等宽字体。验收覆盖桌面、抽屉导航、窄屏列表、键盘操作与原有管理流程。

### 批量查看协助状态（2026-12-13）

沿用浅色主题与现有信息边界。此次细化以同时查看多条会话、区分未知原因和小屏操作为重点。设计选择如下。

- 默认保留按展示编号排列，可切换为需关注优先或按收发量降序。排序与筛选只影响列表。每页 20 条，更新不得让详情错配到同一行号的新会话。
- 会话详情按展示编号展开，只显示本次快照能确认的状态和精确字节数。后台暂停或更新中断时不推断远端故障。无需悬停、无需额外请求，不存储历史。
- 关键路径验收包含键盘展开、筛选、翻页、窄屏和表单报错。在 850px 及以下，常用按钮和输入框至少高 44px，文本输入字号为 16px。表单错误靠近输入框，保留凭据清理和提交确认。
