import { defineConfig } from 'vitepress';
import { installSourceReferences, copySourceReferences } from './source-references.mjs';
export default defineConfig({
 title: 'Share Your Terminal', description: '临时远程终端协助', lang: 'zh-CN',
 markdown: {config: installSourceReferences},
 buildEnd: copySourceReferences,
 themeConfig: {
  nav: [{text:'使用',link:'/guide/getting-started'},{text:'开发',link:'/development/contributing'}],
  sidebar: [{text:'使用与维护',items:[{text:'开始',link:'/guide/getting-started'},{text:'部署',link:'/guide/deployment'},{text:'连接与传输',link:'/guide/connections'},{text:'排错',link:'/guide/troubleshooting'},{text:'卸载',link:'/guide/uninstall'}]},{text:'开发与证据',items:[{text:'贡献',link:'/development/contributing'},{text:'架构',link:'/architecture'},{text:'安全边界',link:'/security/model'}]}],
  search: {provider:'local'}, footer:{message:'MIT License · 私有开发候选，未公开发行'}
 }
});
