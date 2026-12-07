<!--
Thank you for contributing! Please read CONTRIBUTING.md first.
感谢贡献！请先阅读 CONTRIBUTING.zh-CN.md。
Use synthetic data only. Never attach connection commands, session IDs, keys, user output or file contents.
只使用合成数据，不要附上连接命令、会话编号、密钥、用户输出或文件内容。
-->

## Summary / 概述

<!-- The problem and the resulting behaviour. Link the issue: Fixes #123 -->

## Type of change / 改动类型

- [ ] Bug fix / 缺陷修复
- [ ] New feature or behaviour change (agreed in an issue) / 新功能或行为变化（已在 issue 中对齐）
- [ ] Documentation or translation / 文档或翻译
- [ ] Tests, tooling or CI / 测试、工具或 CI
- [ ] Refactor without behaviour change / 不改变行为的重构

## Verification / 验证

<!-- Commands you actually ran, with results and environment (OS, arch, account type).
     Do not list checks you did not run. Cross-compilation is not native verification. -->

- [ ] `make verify`
- [ ] `make race` (concurrency changes)
- [ ] `make docs` (documentation changes)
- [ ] `npm run admin:build` and committed the build (admin web UI changes)
- [ ] Native platform checks: <!-- which, where, or "pending" -->

## Impact / 影响

- Privacy, protocol and lifecycle / 隐私、协议与生命周期：
- Compatibility and configuration / 兼容性与配置：
- Dependencies and licenses / 依赖与许可证：
- Native platform limits and pending checks / 原生平台限制与待做检查：

## Checklist / 检查清单

- [ ] Follows the ground rules in CONTRIBUTING.md (no session content on the platform, no session lifetime or idle expiry, consent stays visible) / 遵守贡献指南的基本规则
- [ ] User-facing docs updated in both `docs/` and `docs/en/`, or not needed / 已同步更新中英文文档，或无需更新
- [ ] `CHANGELOG.md` updated under `[Unreleased]`, or not needed / 已更新 CHANGELOG，或无需更新
- [ ] Only synthetic data in code, tests, fixtures and screenshots / 代码、测试、样本和截图只含合成数据

<!-- Merging does not imply a release, public download or production deployment. / 合并不代表发布或生产部署。 -->
