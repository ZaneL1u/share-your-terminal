# 开发环境与贡献

产品只有一个 Go module，入口为 `cmd/syt`、`cmd/syt-server`，业务代码放 `internal`。标准库优先，操作系统适配器使用文件 build constraints。Node 不进入发行二进制或产品容器。

```sh
go version
node --version
npm --version
npm ci
make verify
make race
make cross
npm run docs:build
npm run docs:check-links
```

Go 使用 1.26.12。Node 按 `package.json` 的 `engines`（`>=22.12.0 <27`），建议 24 LTS，已观察开发环境为 26.5.0。Playwright 1.64.1 默认使用锁定的 Chromium（revision 1248），可选 Firefox revision 1555。VitePress 2.0.0-alpha.20 是开发文档依赖，选择该预发布版本因为实施时稳定 1.6.4 的锁包含三项开发依赖 advisory，而该 alpha 的精确锁审计为零；精确 lock 和构建/链接门禁限制升级风险。这是工具选择的审计与兼容性取舍，不是预发布版本的长期安全承诺；每次升级须重新审计和验收。它不影响 Go runtime。

本次开发兼容性覆盖 Node 24.22.0 与 26.5.0 的真实浏览器、文档构建和链接检查；协调者当前 SDK 使用 Node 24.18.1，最终任务检查还会在该环境独立执行。已观察的构建警告包括 sshconfig 语法高亮回退和文档 chunk 体积建议，不代表 Go 产品运行依赖。

`make verify` 是源码、格式、vet、全部默认 Go 测试及 P01 门禁。默认 Go 测试并不只是分发合同：`tests/integration` 里的 `TestP07ContainerLifecycle` 总是构建并运行真实容器，要求一个可用的 **Linux Docker daemon**（`docker version` 的 Server 段 `OS/Arch` 必须是 `linux/...`），没有 daemon 时该用例失败而不是跳过。候选构建、native 主机验收、真实浏览器和超过24小时实测仍需各自的显式命令，默认测试不会启动它们。`npm run test:browser` 才显式启动真实浏览器。P08 harness解释各独立阶段与失败关闭规则。

文档开发可运行 `npm run docs:dev -- --host 127.0.0.1`，只绑定回环，不公开开发服务。生成目录已忽略，package.json、package-lock.json 和测试源码必须保持可跟踪；管理后台产物 `internal/admin/assets/dist/` 是例外，必须提交。

复杂改动先更新原生 spec/plan/tasks 和责任；提交粒度聚焦。遵循 [编码规范](../engineering/standards.md)，不要把测试候选描述成正式发行，也不要修改历史证据中的工具版本。

## 管理后台前端

`share-your-terminal-server` 内置的管理后台源码在 `web/admin/`，用 React、shadcn（Base UI 版本）、Tailwind CSS v4 和 Vite 构建，产物提交在 `internal/admin/assets/dist/`，由 `go:embed` 内置。Node 只在开发机上修改这个前端时需要；`go build`、Dockerfile、发行候选工具链和 `make verify` 都不需要 Node，发行二进制和产品容器里也没有 Node。依据见 [ADR-0002](../decisions/0002-admin-web-ui-react.md) 与宪章 2.1.0。

```sh
npm ci
npm run admin:dev
npm run admin:build
npm run admin:check
```

- `admin:dev`：Vite 开发服务器，只绑定 127.0.0.1，带一个开发用模拟 API，覆盖全部 `/api/*`，数据是合成的、只在内存中。它只用来迭代界面，不能代替真实接口验证；模拟 API 不进入产物，Go 测试会扫描产物确认这一点。
- `admin:build`：先做 TypeScript 类型检查，再构建到 `internal/admin/assets/dist/`，同时写出 `build-manifest.json`（源码摘要与各产物摘要）和 `third-party-licenses.json`（实际打包的 npm 包及许可证全文）。改完源码后运行它，并把产物和源码一起提交。
- `admin:check`：在临时目录重新构建，与已提交产物逐字节比较，产物过期或构建不可复现时失败。它需要 Node，所以不放进 `make verify`。
- `make verify` 里的 `go run ./tools/checkrepo` 不用 Node，按同样规则重新计算源码摘要（`web/admin/` 下的文件加根目录 `package.json`、`package-lock.json`），并核对每个产物文件的摘要。源码改了而产物没有重新构建时报 `admin web assets are stale; run npm run admin:build`。
- `go test ./internal/admin/...` 覆盖静态资源路由与 404、响应头、产物扫描（无内联脚本或样式、`data:`、外部资源引用、模拟 API 字符串）、清单一致性和体积预算（gzip 后 JS 与 CSS 合计不超过 250 KiB）。
- 浏览器端到端：`npm run test:browser`，默认 Playwright Chromium，`SYT_TEST_BROWSER=firefox` 改用 Firefox，见可移植浏览器。P10 的一次本机运行记录见 P10 浏览器记录。

修改界面时遵守 [DESIGN.md](../../DESIGN.md) 的“P10 管理后台实现”：只有浅色，系统字体，不放宽 CSP，不使用会运行时插入 `<style>` 的组件，后台不显示会话编号、连接命令或路由身份。新增打包依赖要固定精确版本，并重新构建以更新许可证清单。

## 研发机前置

- Go 1.26.12；macOS/Linux 的 `make race` 使用系统 C 编译器。
- Linux Docker daemon：macOS 可用 Docker Desktop 或 OrbStack，Linux 直接安装 Docker Engine；先用 `docker version` 确认 Server 的 `OS/Arch` 为 linux。
- Windows 上的 `-race` 需要 cgo 与 C 编译器（例如 llvm-mingw），并设置 `CGO_ENABLED=1`、`CC`/`CXX`；按当前验收规则，Windows 只对单元测试包运行 `-race`，集成测试不带 `-race`。
- Windows/macOS 原生验收主机通过 Git 忽略的 `native-validation/hosts.json` 声明，字段与校验见原生主机配置。
- 托管 CI（`.github/workflows/verify.yml`）在 Ubuntu、macOS、Windows 上运行完整 race 套件；需要 Linux Docker 的容器用例只在 Ubuntu runner 实跑（2026-12-08 首次在托管 CI 通过），macOS/Windows 按 `SYT_HOSTED_CI_WITHOUT` 声明报告为未运行。覆盖范围见[验证与门禁](../engineering/verification.md)。

这些都是研发依赖。终端用户使用的 Go 客户端不需要 Go、Node 或 Docker。

`docs:build` 保留 VitePress 的断链拒绝。指向站点外仓库规范、历史 JSON 或已提交截图的引用显式标为“仓库源文件”下载；只复制被引用、Git 已跟踪且受限大小的普通文件到生成目录，不扫描运行态或凭据。`docs:check-links` 遍历全部生成 HTML 的实际链接、资源与 anchor，同时检查真实 nav/sidebar 配置和源文件下载摘要；缺页面、缺 anchor、缺资源或导航断链的负向夹具必须被拒绝。
