# ADR-0002: 管理后台前端改用 React、shadcn（Base UI）与 Tailwind CSS v4

日期：2026-11-06。状态：Accepted。技术栈、保留浅色主题和功能范围不变按 2026-11-06 用户明确选择；构建与内置方式是实施默认，不是用户逐项确认。

## 背景

P07 与 P09 的管理后台由手写 HTML、原生 JS 和一份 CSS 组成，由 `syt-server` 内置。用户在公网部署上看过后认为界面很丑，要求用 shadcn、Base UI、React 和 Tailwind CSS v4 重写前端，保留 [DESIGN.md](../../DESIGN.md) 中的浅色后台色板，后台功能不变。

宪章 2.0.0 原则 IV 要求分发产品是纯 Go 程序，Development Workflow 只允许 Node 用于 VitePress 和研发验证。React 与 Tailwind 需要构建步骤，因此宪章需要先修订，见 宪章 2.1.0 修订记录。需求见 P10 规格。

## 选择

- 前端源码放在 `web/admin/`，用 Vite、`@vitejs/plugin-react` 和 TypeScript 构建；组件由 `shadcn init --base base` 生成后按项目主题修改；Tailwind v4 通过 `@tailwindcss/vite` 接入。
- 构建产物输出到 `internal/admin/assets/dist/`，随源码提交，由 `syt-server` 通过 `go:embed` 内置。Node 只在开发机上构建前端时使用，`go build`、Dockerfile、发行候选工具链和 `make verify` 都不需要 Node。
- 产物附带 `build-manifest.json`，记录前端源码摘要和各产物文件摘要。`tools/checkrepo` 用 Go 重新计算并比对，源码改了而产物没有重新构建时失败。
- 管理 API、DTO、会话 cookie、CSRF 和响应头不变，Content-Security-Policy 不放宽。产物不含内联脚本或样式、`data:` URL 和外部资源；不用运行时注入 `<style>` 的 sonner，状态消息改用自写的 `aria-live` 区域。
- 视觉沿用 DESIGN.md 的 `platform-*` 色板、圆角与系统字体栈，映射到 shadcn 的 CSS 变量，不加载网络字体，不提供深色模式。
- npm 依赖固定精确版本并提交锁文件；打包进产物的依赖许可证写入 `third-party-licenses.json`，由第三方声明引用。

上面除技术栈、浅色主题和功能范围外，各项都是实施默认，依据见 P10 的 plan.md 与 research.md。

## 备选

- 在 Docker 或 CI 里用 Node 构建前端：产品构建会依赖 Node，发行候选的构建流程也要改动，不采用。
- 继续手写 HTML、原生 JS 和 CSS，或改用 Go 模板：不符合用户指定的技术栈，不采用。
- 产物不提交、每次 `go build` 前现场构建：`go build` 会依赖 Node，违反原则 IV，不采用。
- 使用 shadcn 默认的 sonner 做提示：运行时插入 `<style>` 元素，会被现有 CSP 拦截，放宽 CSP 又违背安全不变量，不采用。

## 后果

- 开发者修改后台前端时需要在开发机安装 Node，按 `package.json` 的 `engines` 选择版本，并负责重新构建、提交产物。只改 Go 代码或只构建产品的人不需要 Node。
- 仓库会多出一份已构建的 JS 与 CSS。产物体积受预算约束，gzip 后的 JS 与 CSS 合计不超过 250 KiB，由测试测量并记录。
- 新增的 npm 依赖带来供应链与许可证维护成本，需要固定版本、审阅升级并更新第三方声明。
- 某个 Base UI 组件在运行时是否会插入 `<style>` 无法只靠推断确定，需要浏览器测试来发现；若出现 CSP 违规，处理方式是替换或改写组件，而不是放宽 CSP。
- 后台只提供简体中文和浅色界面，与现有后台一致。

## 验证

- `go run ./tools/checkrepo` 校验需求归属、文档链接和前端产物新鲜度；`go test ./internal/admin/...` 覆盖静态资源路由与 404、响应头与 P09 一致、产物扫描（无内联脚本或样式、`data:`、外部引用、模拟 API 字符串）、体积预算和清单一致性。
- `npm run admin:check` 在临时目录重新构建并与已提交产物逐字节比较。它需要 Node，所以不进入 `make verify`。
- 浏览器端到端测试连接真实 `syt-server`，按角色和标签定位元素，并监听 `securitypolicyviolation`，违规即失败（SC-011）；1440px 与 375px 两种宽度的截图经过审阅（SC-012）。实际运行的浏览器如实记录，交叉编译和截图都不代替原生平台验收。
