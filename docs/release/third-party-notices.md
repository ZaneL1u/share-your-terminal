# 第三方声明

Go 产品使用 MIT，Go runtime/标准库和实际 Go 模块的声明另外随候选 `licenses.json` 交付。`share-your-terminal-server` 内置的管理后台前端打包了一组 npm 包，见下文“管理后台前端”。

## 文档站点

文档站点使用 VitePress 及其打包的 Vue、MiniSearch、Inter 字体等资源，不能只用 VitePress 顶层 MIT 覆盖所有这些资源。

以下原文来自精确锁定版本 [VitePress v2.0.0-alpha.20 的 THIRD-PARTY-NOTICES.md](https://github.com/vuejs/vitepress/blob/v2.0.0-alpha.20/THIRD-PARTY-NOTICES.md)。它包括 bundled code 和字体的许可声明，Inter 为 OFL-1.1。保留的[原始文本](./licenses/vitepress-2.0.0-alpha.20-notices.txt)与候选 SBOM/许可库存交叉核对；发行工具还收集安装后与 package-lock 匹配的完整 npm 开发闭包实际 notices，明确未安装的平台可选项。这些工具不进入客户端或服务器运行依赖。

<<< ./licenses/vitepress-2.0.0-alpha.20-notices.txt

### 精确 npm 缺失声明映射

以下锁定的 npm 发布包没有随包提供 legal notice。候选工具仅对这些版本、package-lock integrity 与声明许可使用本仓库校验 SHA256 的上游原文，库存为每份 notice 记录来源 URL。版本、integrity、许可或原文变化均拒绝，不能自动借用最新版声明。

| npm 包 | 精确上游来源 | 保存原文 |
| --- | --- | --- |
| @docsearch/css、@docsearch/js、@docsearch/sidepanel-js 4.7.1 | [DocSearch v4.7.1 LICENSE](https://github.com/algolia/docsearch/blob/v4.7.1/LICENSE) | [MIT](./licenses/docsearch-4.7.1-LICENSE.txt) |
| @iconify-json/simple-icons 1.2.100 | 包内 info.json 标明 Simple Icons 16.35.0、CC0-1.0；[16.35.0 LICENSE.md](https://github.com/simple-icons/simple-icons/blob/16.35.0/LICENSE.md) | [CC0](./licenses/simple-icons-16.35.0-LICENSE.txt) |
| @rolldown/binding-darwin-arm64 1.2.14 | [Rolldown v1.2.14 LICENSE](https://github.com/rolldown/rolldown/blob/v1.2.14/LICENSE) 与同 tag [THIRD-PARTY-LICENSE](https://github.com/rolldown/rolldown/blob/v1.2.14/THIRD-PARTY-LICENSE) | [MIT](./licenses/rolldown-1.2.14-LICENSE.txt)、[第三方声明](./licenses/rolldown-1.2.14-THIRD-PARTY-LICENSE.txt) |

Rolldown 上游 LICENSE 中的 main 链接保留原始 bytes；实际收集的第三方原文固定到 v1.2.14，未跟随 main。Iconify 的 CC0 不授予商标权或保证第三方权利；具体图标的第三方权利边界仍以原文为准。这个开发闭包清单不声称每个开发包都进入站点最终 bundle，也不声称平台可选而未安装的绑定已经验收。

## 管理后台前端

P10 起，`share-your-terminal-server` 通过 `go:embed` 内置 `web/admin` 的构建产物，其中一个 JS 和一个 CSS 文件里有第三方代码，随服务器二进制和容器一起分发。这些包不是开发工具，和上面的文档站点开发闭包是两回事。

每次 `npm run admin:build` 都会生成仓库源文件 `internal/admin/assets/dist/third-party-licenses.json`，它是这部分声明的原文来源。生成规则：JS 部分取实际进入输出 chunk 的 npm 包，CSS 部分取入口样式表 `@import` 的包（Tailwind 把它们内联进唯一的 CSS 文件）；每项记录包名、精确版本、`package.json` 声明的许可证标识和包内许可证文件全文，按名称排序，不含时间戳和绝对路径。`make verify` 通过 `build-manifest.json` 核对该文件和其余产物一致，`npm run admin:check` 核对它可以重新生成。该文件随产物内置进二进制，但服务器不对外提供它。

当前产物（`index-C7Xc2nC7.js`、`style-BDLNKGdr.css`）的清单共 17 个包：

| npm 包 | 版本 | 许可证 | 进入方式 |
| --- | --- | --- | --- |
| @base-ui/react | 1.9.0 | MIT | JS |
| @base-ui/utils | 0.5.0 | MIT | JS |
| @floating-ui/core | 1.8.0 | MIT | JS |
| @floating-ui/dom | 1.8.0 | MIT | JS |
| @floating-ui/react-dom | 2.1.9 | MIT | JS |
| @floating-ui/utils | 0.2.12 | MIT | JS |
| class-variance-authority | 0.7.1 | Apache-2.0 | JS |
| clsx | 2.1.1 | MIT | JS |
| lucide-react | 1.61.0 | ISC | JS |
| react | 19.3.1 | MIT | JS |
| react-dom | 19.3.1 | MIT | JS |
| scheduler | 0.28.0 | MIT | JS |
| shadcn | 4.22.1 | MIT | CSS（`shadcn/tailwind.css`） |
| tailwind-merge | 3.7.0 | MIT | JS |
| tailwindcss | 4.3.3 | MIT | CSS（preflight 与生成的工具类） |
| tw-animate-css | 1.4.0 | MIT | CSS |
| use-sync-external-store | 1.7.0 | MIT | JS |

表格是对该 JSON 的摘录，两者不一致时以重新构建生成的 JSON 为准。依赖或版本变化后重新构建，并同步更新这张表。界面只用系统字体，产物里没有字体文件，也没有图片资源；lucide 图标以内联 SVG 元素渲染。发行候选工具（`internal/release/candidate`）目前不读取这份清单；候选的 `licenses.json` 是否纳入它属于后续发行工作，本文不声称已经纳入。
