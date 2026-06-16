# Contributing

欢迎提交 issue 和 PR。动手前请先读[工程规范](docs/engineering/standards.md)和[开发指南](docs/development/contributing.md)；改动较大时建议先开 issue 讨论方案。

Go 1.26.10 是产品构建工具链。Node（`package.json` 的 `engines`：`>=22.12.0 <27`，建议受支持的 Node 24 LTS）只用于文档、浏览器测试和修改管理后台前端；开发机 Node 26.5.0/npm 11.17.0 也须通过相同命令。开发依赖精确版本及浏览器 revision 位于 package-lock.json。

```sh
npm ci
make verify
make race
npm run docs:build
npm run docs:check-links
```

本地测试优先；受账户预算限制而未执行的托管 CI 不能标为通过。修改网络、协议、进程或供应链时，重新运行受影响平台的原生验证；交叉编译不替代原生。

提交 PR 说明问题、最终行为、执行过的命令、来源/摘要绑定、隐私和兼容影响及原生限制。测试只使用合成信息。不得在平台持久化会话内容或添加业务 TTL、空闲到期、周期重新授权。安全问题不要发公开 issue，见 [SECURITY.md](SECURITY.md)。

## 修改管理后台前端

后台前端源码在 `web/admin/`（React、shadcn Base UI 版本、Tailwind CSS v4，Vite 构建），产物提交在 `internal/admin/assets/dist/`，由 `go:embed` 内置。就后台而言，只有修改 `web/admin/`、根目录 `package.json` 或 `package-lock.json`（三者都计入源码摘要）时才需要 Node；`go build` 和 `make verify` 不需要 Node。

```sh
npm ci
npm run admin:dev     # 回环开发服务器 + 开发用模拟 API，数据全部是合成的
npm run admin:build   # 类型检查后构建到 internal/admin/assets/dist/
npm run admin:check   # 在临时目录重新构建，与已提交产物逐字节比较
```

改完源码必须运行 `npm run admin:build`，并把 `internal/admin/assets/dist/` 与源码一起提交。`make verify` 中的 `tools/checkrepo` 用 Go 重新计算前端源码摘要并与 `build-manifest.json` 比对，源码改了而产物没有重新构建就失败。模拟 API 只在开发服务器里存在，不进入产物。验证新前端用 `npm run test:browser`，默认 Playwright Chromium，`SYT_TEST_BROWSER=firefox` 可改用 Firefox。设计约束见 [DESIGN.md](DESIGN.md) 的“P10 管理后台实现”，打包进产物的 npm 包许可证见[第三方声明](docs/release/third-party-notices.md)。
