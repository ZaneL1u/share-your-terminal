# 参与贡献 Share Your Terminal

[English](CONTRIBUTING.md) · **简体中文**

感谢你愿意帮忙。问题反馈、文档修正、翻译、测试和代码都欢迎。本指南说明项目怎么组织，以及一项改动合并前需要满足什么。

参与本项目即表示你同意遵守[行为准则](CODE_OF_CONDUCT.md)。安全问题不要发公开 issue，见 [SECURITY.md](SECURITY.md)。

## 可以怎么参与

- **报告缺陷**：使用 Bug report 表单，只用合成数据。
- **提出功能建议**：使用 Feature request 表单，先讲清要解决的问题，方案可以再讨论。
- **改进文档**：面向用户的页面有中文（`docs/`）和英文（`docs/en/`）两份。修正任一语言，或让两种语言重新一致，都很有价值。
- **修复 issue**：动手前先在 issue 下留言，避免重复劳动。标记为 `good first issue` 的问题适合入门。

比小修复更大的改动，请先开 issue 讨论再写代码。行为变化要先在 issue 里对齐（见下文），有些方向按设计就不会接受（见[基本规则](#基本规则)）。

## 基本规则

以下是项目的设计约束。违反其中任何一条的改动，无论看起来多有用，都不会合并。

- **平台不碰会话内容。** 平台不得持久化、也不得经管理 API 传递 SSH 私钥、连接授权、命令输出、文件内容、访问日志或会话历史；只转发端到端加密载荷和明确允许的路由元数据。
- **不加隐藏期限。** 不得增加会话期限、空闲到期或周期性重新授权。网络故障检测和未认证握手限制是另一回事，可以有。
- **同意必须可见。** 除非使用显式免确认启动（`--yes`），同意提示总会显示。默认选中 YES；Esc、`q`、Ctrl-C、EOF 和没有终端都是拒绝。免确认启动不得隐藏进程、不得创建持久化、不得改变正在运行会话的同意。
- **后台不显示连接材料。** 管理后台和 API 不出现连接命令、会话编号、可路由标识或主机身份材料。
- **如实表述。** 不承诺完整的文件系统审计、绝对零残留或对恶意远端的完全防护。交叉编译不等于原生验证；没跑过的测试就是没通过。
- **任何地方都不放秘密。** 不把私密凭据放进 URL、日志、测试样本、截图或提交。示例用 `example.com` / `relay.example` 和合成数据。
- **视觉约定固定。** 被控端 TUI 是深色，管理后台是浅色。指标每 2 秒刷新，只统计本次协助会话。

## 开发环境

| 工具 | 版本 | 用途 |
|---|---|---|
| Go | 1.26.11（取自 [go.mod](go.mod)，Makefile 会设置 `GOTOOLCHAIN`） | 全部 |
| Docker（**Linux** daemon） | 近期版本 | `make verify`：`TestP07ContainerLifecycle` 会构建并运行真实容器，没有 daemon 时失败 |
| C 编译器 | 系统默认 | macOS/Linux 上的 `make race`；Windows 需设置 `CGO_ENABLED=1` 与 `CC`/`CXX`（例如 llvm-mingw） |
| Node.js | `>=22.12.0 <27`（建议 24 LTS） | 只用于文档站、浏览器测试和管理后台前端源码 |

确认 Docker 的 Server 是 Linux：`docker version` 的 Server 段 `OS/Arch` 必须是 `linux/...`。macOS 上可用 Docker Desktop 或 OrbStack。

```sh
git clone https://github.com/ZaneL1u/share-your-terminal.git
cd share-your-terminal
make verify
```

Node 是可选的。管理后台的构建产物已提交在 `internal/admin/assets/dist/`，`go build` 和 `make verify` 不需要 Node。

## 仓库结构

| 路径 | 内容 |
|---|---|
| `cmd/syt` | 被控端客户端（`syt host`、`syt cache clean`、`syt version`） |
| `cmd/syt-server` | 平台：中继、SSH 网关、管理后台、启动脚本 |
| `cmd/design-preview` | 仅开发用的设计预览 |
| `internal/` | 全部产品代码，按真实边界分包（`consent`、`tui`、`relay`、`sshserver`、`transfer`、`admin`、`bootstrap` 等） |
| `web/admin/` | 管理后台前端源码（React、shadcn Base UI 版本、Tailwind CSS v4、Vite） |
| `scripts/` | 一行启动脚本与发行候选工具 |
| `tools/` | 仓库检查（`checkrepo`、`checktests`）、交叉构建、在线演示帧生成器 |
| `tests/` | 集成、合同、端到端、fuzz 与原生测试 |
| `deploy/` | 示例配置与 Compose 文件 |
| `docs/` | VitePress 文档站（`docs/en/` 是英文版） |

## 常用命令

| 命令 | 作用 |
|---|---|
| `make verify` | 仓库合同、后台产物新鲜度、gofmt、本地 Markdown 链接、`go vet`、全部 Go 测试、P01 合同门禁、`git diff --check` |
| `make race` | 带竞态检测的 Go 测试 |
| `make cross` | 为六个目标交叉构建 `syt` 与 `syt-server`，输出到 Git 忽略的 `dist/` |
| `make vuln` | 固定版本的 `govulncheck` |
| `make docs` | 构建文档站并检查所有生成的链接 |
| `make browser-install`、`make browser` | 安装固定版本的 Playwright 浏览器，运行真实的管理后台浏览器测试 |
| `make playground` | 用真实渲染代码重新生成在线演示的画面帧 |
| `npm run docs:dev -- --host 127.0.0.1` | 只监听回环地址的文档开发服务器 |

`make verify` 是每个 PR 的基础门禁。涉及并发的改动加跑 `make race`；涉及网络、协议、进程或供应链的改动，还要在受影响的平台上运行[验证与门禁](docs/engineering/verification.md)中的原生测试。

托管 CI 在 Ubuntu、macOS、Windows runner 上跑完整 race 套件。需要 runner 不具备的条件（Linux Docker、不含开发工具的产品 PATH）的测试在那里报告为“未运行”，不算通过；缺少的条件由工作流在 `SYT_HOSTED_CI_WITHOUT` 中声明，[验证与门禁](docs/engineering/verification.md)列出了这些测试改由谁覆盖。

## 提交一项改动

1. **Fork 并建分支。** 从 `main` 建主题分支，一个分支只做一件事。
2. **行为变化先对齐。** 新行为或需求变化，请先在 issue 里讲清问题、用户可见的行为以及隐私和安全影响，等维护者认可方向后再提交大的 PR。缺陷修复和文档改动不需要。
3. **遵守[编码规范](docs/engineering/standards.md)**：gofmt；按真实边界分小包；错误用 `%w` 包装且不含敏感信息；缓冲和 goroutine 有上限、有明确所有者；`context.Context` 作为首参；Go doc 注释用英文。
4. **测试真实行为。** 相关时覆盖认证边界、反向通道拒绝、进程清理，以及精确的 stdout/stderr/退出码。使用 `t.TempDir`、`httptest`、注入时钟和合成数据，不要用 `sleep` 猜时序。
5. **两种语言的文档一起改。** 改了面向用户的行为，就在同一个 PR 里同时更新 `docs/<页面>.md` 和 `docs/en/<页面>.md`。协议、工程规范和测试证据只有中文。如果你写不了其中一种语言，在 PR 里说明，维护者会跟进。
6. **写更新日志。** 用户或部署者能察觉的变化，都在 [CHANGELOG.md](CHANGELOG.md) 的 `## [Unreleased]` 下加一条（英文）。
7. **跑门禁**（`make verify`；改了 `docs/` 再加 `make docs`），并把结果写进 PR。

### 提交信息

使用带 scope 的 [Conventional Commits](https://www.conventionalcommits.org/zh-hans/v1.0.0/)，用祈使句：

```text
feat(relay): reject unknown destinations
fix(bootstrap): name missing Linux dependencies before touching the cache
docs(usage): describe the copy shortcut
```

常用类型：`feat`、`fix`、`docs`、`test`、`refactor`、`perf`、`build`、`ci`、`chore`、`release`、`spec`。每个提交聚焦一件事，在正文里说明原因，不要混入秘密或运行时状态。

### 管理后台前端

源码在 `web/admin/`，构建产物提交在 `internal/admin/assets/dist/`，由 `go:embed` 内置。只有修改 `web/admin/`、根目录 `package.json` 或 `package-lock.json`（三者都计入源码摘要）时才需要 Node。

```sh
npm ci
npm run admin:dev     # 只监听回环的开发服务器，带合成数据的内存模拟 API
npm run admin:build   # 类型检查后构建到 internal/admin/assets/dist/
npm run admin:check   # 在临时目录重新构建，与已提交产物逐字节比较
```

改完源码要运行 `npm run admin:build`，把产物和源码一起提交，否则 `make verify` 会报 `admin web assets are stale`。界面只有浅色，Content-Security-Policy 不放宽，新依赖固定精确版本。见 [DESIGN.md](DESIGN.md)。

### 文档站

文档站使用 VitePress（`docs/.vitepress/config.mjs`）。中文是根语言，英文在 `docs/en/`，目录结构与中文相同。新增页面要同时加进两种语言的侧边栏。`npm run docs:build` 会拒绝失效链接，`npm run docs:check-links` 检查每个生成页面、锚点、导航项和源文件下载。`main` 分支上的文档由 `.github/workflows/pages.yml` 部署到 GitHub Pages。

更详细的研发说明见[开发环境与贡献](docs/development/contributing.md)。

## Pull Request

请填写 PR 模板。审阅者会关注：

- 要解决的问题和改动后的行为；
- 对应的 issue；
- 实际执行过的命令、结果和环境（系统、架构）；
- 隐私、协议、兼容性和生命周期影响；
- 原生平台的限制和尚未完成的检查；
- 依赖、许可证和文档影响。

依赖升级由 Dependabot 提出。`.github/workflows/dependabot.yml` 会为 npm 升级重新构建已提交的管理后台产物，并对补丁版和次版本升级开启自动合并，等必需检查全部通过后自动合入；每小时的清扫任务会把这类落后于 `main` 的 PR 逐个更新。大版本升级和 GitHub Actions 升级仍需维护者处理。npm 升级 PR 在机器人重建后若出现冲突，在 PR 下评论 `@dependabot recreate` 即可。

`main` 已开启分支保护：改动通过 PR 合入，合入前 Verify 的各任务（三个系统、交叉构建、Windows PowerShell 任务）、文档与浏览器任务和 CodeQL（Go、TypeScript 和工作流）都必须通过；历史保持线性（squash 合并）。

PR 尽量小到便于审阅。维护者可能要求修改、拆分 PR，或拒绝与基本规则冲突的方向。合并 PR 不代表发布版本、提供公开下载或部署到生产环境，这些都是维护者另行决定的事。

## 发布

维护者用 `go run ./scripts/release candidate …` 构建冻结的发行候选，验证（生产 publisher 用 `candidate verify --production`），按 [docs/release/candidate.md](docs/release/candidate.md) 做原生验收，再把结果记录到更新日志，最后用 `scripts/release/publish.sh 候选目录 --image --latest` 发布（GitHub Release、标签和 `ghcr.io/zanel1u/share-your-terminal` 镜像）。发布者签名私钥只留在维护者本机，所以发行不在托管 CI 中构建。

## 许可证

提交贡献即表示你同意以与本项目相同的 [MIT 许可证](LICENSE) 授权你的贡献。
