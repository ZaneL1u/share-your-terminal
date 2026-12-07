import { defineConfig } from 'vitepress';
import { installSourceReferences, copySourceReferences } from './source-references.mjs';

// GitHub Pages serves the site under /<repository>/; local builds and the link
// checker use the root. The Pages workflow sets DOCS_BASE explicitly.
const base = process.env.DOCS_BASE || '/';
const repository = 'https://github.com/ZaneL1u/share-your-terminal';

const zhSidebar = [
 {text: '开始', items: [
  {text: '项目简介', link: '/'},
  {text: '开始使用', link: '/guide/getting-started'},
  {text: '在线演示', link: '/playground'},
 ]},
 {text: '使用', items: [
  {text: '被协助的用户：启动与结束', link: '/usage/start'},
  {text: '本机授权', link: '/usage/consent'},
  {text: '本机活动终端', link: '/usage/tui'},
  {text: '协助方 SSH 接入', link: '/usage/ssh'},
  {text: '连接与传输', link: '/guide/connections'},
  {text: '文件传输', link: '/usage/files'},
  {text: 'Shell 与终端', link: '/usage/shells'},
  {text: '会话指标', link: '/usage/metrics'},
  {text: '终端安全', link: '/usage/terminal-safety'},
  {text: '程序缓存', link: '/usage/cache'},
  {text: '命令行参考', link: '/usage/cli'},
 ]},
 {text: '部署与运维', items: [
  {text: '部署', link: '/guide/deployment'},
  {text: '平台配置', link: '/deployment/configuration'},
  {text: 'Docker', link: '/deployment/docker'},
  {text: '管理后台', link: '/deployment/admin'},
  {text: '排错', link: '/guide/troubleshooting'},
  {text: '卸载', link: '/guide/uninstall'},
 ]},
 {text: '安全', items: [
  {text: '安全边界', link: '/security/model'},
  {text: '同意与授权', link: '/security/consent'},
  {text: '报告漏洞', link: '/security/reporting'},
 ]},
 {text: '开发', items: [
  {text: '开发环境与贡献', link: '/development/contributing'},
  {text: '架构', link: '/architecture'},
  {text: '客户端体验', link: '/client-experience'},
  {text: '技术设计', link: '/technical-design'},
  {text: '编码规范', link: '/engineering/standards'},
  {text: '验证与门禁', link: '/engineering/verification'},
 ]},
 {text: '协议', collapsed: true, items: [
  {text: '身份', link: '/protocol/identity'},
  {text: '中继', link: '/protocol/relay'},
  {text: '恢复', link: '/protocol/recovery'},
  {text: '后台 DTO', link: '/protocol/admin-dto'},
 ]},
 {text: '发行', items: [
  {text: '更新日志', link: '/changelog'},
  {text: '发行与信任', link: '/release/trust'},
  {text: '发行候选', link: '/release/candidate'},
  {text: '第三方声明', link: '/release/third-party-notices'},
 ]},
];

const enSidebar = [
 {text: 'Introduction', items: [
  {text: 'Overview', link: '/en/'},
  {text: 'Getting started', link: '/en/guide/getting-started'},
  {text: 'Playground', link: '/en/playground'},
 ]},
 {text: 'Usage', items: [
  {text: 'Starting and stopping', link: '/en/usage/start'},
  {text: 'Local consent', link: '/en/usage/consent'},
  {text: 'Target terminal UI', link: '/en/usage/tui'},
  {text: 'Helper SSH access', link: '/en/usage/ssh'},
  {text: 'Connections and transfers', link: '/en/guide/connections'},
  {text: 'File transfer', link: '/en/usage/files'},
  {text: 'Shells and terminals', link: '/en/usage/shells'},
  {text: 'Session metrics', link: '/en/usage/metrics'},
  {text: 'Terminal safety', link: '/en/usage/terminal-safety'},
  {text: 'Binary cache', link: '/en/usage/cache'},
  {text: 'CLI reference', link: '/en/usage/cli'},
 ]},
 {text: 'Deployment and operations', items: [
  {text: 'Deployment', link: '/en/guide/deployment'},
  {text: 'Platform configuration', link: '/en/deployment/configuration'},
  {text: 'Docker', link: '/en/deployment/docker'},
  {text: 'Admin UI', link: '/en/deployment/admin'},
  {text: 'Troubleshooting', link: '/en/guide/troubleshooting'},
  {text: 'Uninstall', link: '/en/guide/uninstall'},
 ]},
 {text: 'Security', items: [
  {text: 'Security model', link: '/en/security/model'},
  {text: 'Consent and authorization', link: '/en/security/consent'},
  {text: 'Reporting vulnerabilities', link: '/en/security/reporting'},
 ]},
 {text: 'Development', items: [
  {text: 'Development and contributing', link: '/en/development/contributing'},
  {text: 'Architecture', link: '/en/architecture'},
  {text: 'Client experience', link: '/en/client-experience'},
 ]},
 {text: 'Reference (Chinese)', collapsed: true, items: [
  {text: 'Technical design', link: '/technical-design'},
  {text: 'Coding standards', link: '/engineering/standards'},
  {text: 'Verification gates', link: '/engineering/verification'},
  {text: 'Protocol: identity', link: '/protocol/identity'},
  {text: 'Protocol: relay', link: '/protocol/relay'},
  {text: 'Protocol: recovery', link: '/protocol/recovery'},
  {text: 'Protocol: admin DTO', link: '/protocol/admin-dto'},
 ]},
 {text: 'Releases', items: [
  {text: 'Changelog', link: '/en/changelog'},
 ]},
];

export default defineConfig({
 base,
 title: 'Share Your Terminal',
 cleanUrls: false,
 head: [
  ['link', {rel: 'icon', type: 'image/svg+xml', href: base + 'logo.svg'}],
  ['meta', {name: 'theme-color', content: '#111718'}],
 ],
 markdown: {config: installSourceReferences},
 buildEnd: copySourceReferences,
 themeConfig: {
  logo: '/logo.svg',
  socialLinks: [{icon: 'github', link: repository}],
  search: {provider: 'local', options: {locales: {root: {translations: {button: {buttonText: '搜索文档', buttonAriaLabel: '搜索文档'}, modal: {noResultsText: '没有找到结果', resetButtonTitle: '清除查询', footer: {selectText: '选择', navigateText: '切换', closeText: '关闭'}}}}}}},
 },
 locales: {
  root: {
   label: '简体中文', lang: 'zh-CN',
   description: '纯 Go 临时远程终端协助：一行命令分享，标准 ssh -J 协助，端到端加密，用户随时停止。',
   themeConfig: {
    nav: [
     {text: '开始使用', link: '/guide/getting-started'},
     {text: '在线演示', link: '/playground'},
     {text: '部署', link: '/guide/deployment'},
     {text: '开发', link: '/development/contributing'},
     {text: '更新日志', link: '/changelog'},
    ],
    sidebar: zhSidebar,
    editLink: {pattern: repository + '/edit/main/docs/:path', text: '在 GitHub 上编辑此页'},
    outline: {label: '本页目录', level: [2, 3]},
    docFooter: {prev: '上一页', next: '下一页'},
    returnToTopLabel: '回到顶部', sidebarMenuLabel: '菜单', darkModeSwitchLabel: '外观',
    lightModeSwitchTitle: '切换到浅色模式', darkModeSwitchTitle: '切换到深色模式', langMenuLabel: '切换语言',
    footer: {message: '基于 MIT 许可证发布 · 尚无公开下载的正式发行版', copyright: 'Copyright © 2026 Share Your Terminal contributors'},
   },
  },
  en: {
   label: 'English', lang: 'en-US', link: '/en/',
   description: 'Temporary, consent-based remote terminal assistance in pure Go: one line to share, standard ssh -J to help, end-to-end encrypted.',
   themeConfig: {
    nav: [
     {text: 'Get started', link: '/en/guide/getting-started'},
     {text: 'Playground', link: '/en/playground'},
     {text: 'Deploy', link: '/en/guide/deployment'},
     {text: 'Develop', link: '/en/development/contributing'},
     {text: 'Changelog', link: '/en/changelog'},
    ],
    sidebar: enSidebar,
    editLink: {pattern: repository + '/edit/main/docs/:path', text: 'Edit this page on GitHub'},
    outline: {level: [2, 3]},
    footer: {message: 'Released under the MIT License · No public binary release yet', copyright: 'Copyright © 2026 Share Your Terminal contributors'},
   },
  },
 },
});
