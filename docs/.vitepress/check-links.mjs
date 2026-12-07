// Check the actual generated website, including navigation, downloads and anchors.
import fs from 'node:fs/promises';
import path from 'node:path';
import { createHash } from 'node:crypto';
import { mkdtemp, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { fileURLToPath } from 'node:url';
const repository=path.resolve(path.dirname(fileURLToPath(import.meta.url)),'../..');
const decode=s=>s.replace(/&(?:amp|quot|apos|lt|gt|#\d+|#x[\da-f]+);/gi,m=>{const named={'&amp;':'&','&quot;':'"','&apos;':"'",'&lt;':'<','&gt;':'>'};return named[m]??String.fromCodePoint(m[2].toLowerCase()==='x'?parseInt(m.slice(3,-1),16):parseInt(m.slice(2,-1),10));});
export function htmlInventory(html){
 const ids=new Set(),links=[];
 // Input is VitePress-generated HTML. Respect quoted attributes containing >;
 // escaped code examples never become tags in this controlled serialization.
 for(const match of html.matchAll(/<([a-z][\w:-]*)(\s+(?:"[^"]*"|'[^']*'|[^'">])*)?\s*\/?>/gi)){
  const tag=match[1].toLowerCase(),attrs={};
  for(const a of (match[2]??'').matchAll(/([\w:-]+)\s*=\s*(?:"([^"]*)"|'([^']*)')/g))attrs[a[1].toLowerCase()]=decode(a[2]??a[3]);
  if(attrs.id)ids.add(attrs.id);
  if(attrs.name&&tag==='a')ids.add(attrs.name);
  if(attrs.href&&['a','link'].includes(tag))links.push({href:attrs.href,download:Object.hasOwn(attrs,'download')});
  if(attrs.src&&['script','img','source'].includes(tag))links.push({href:attrs.src,download:false});
 }
 return {ids,links};
}
async function filesBelow(dir){const out=[];for(const item of await fs.readdir(dir,{withFileTypes:true})){const f=path.join(dir,item.name);if(item.isSymbolicLink())throw new Error('Symlink in built site');if(item.isDirectory())out.push(...await filesBelow(f));else out.push(f)}return out;}
export async function validateSite(root,config={}){
 const absolute=path.resolve(root),files=await filesBelow(absolute),pages=new Map();let count=0;
 for(const f of files.filter(f=>f.endsWith('.html')))pages.set(f,htmlInventory(await fs.readFile(f,'utf8')));
 if(!pages.size)throw new Error('No generated HTML pages');
 async function target(from,link){
  if(/^[a-z][a-z\d+.-]*:/i.test(link.href)||link.href.startsWith('//'))return;
  const relative=path.relative(absolute,from).split(path.sep).join('/');const url=new URL(link.href,'https://site.invalid/'+relative);
  // Sites built for GitHub Pages carry the repository base; files live at the dist root.
  const base=config.base&&config.base!=='/'?config.base:'/';
  let pathname=decodeURIComponent(url.pathname);
  if(base!=='/'&&pathname.startsWith(base))pathname='/'+pathname.slice(base.length);
  // Resolve against the site root; URL normalization cannot escape that root.
  let file=path.join(absolute,pathname.replace(/^\//,''));
  let stat=await fs.stat(file).catch(()=>null);
  if(stat?.isDirectory()){file=path.join(file,'index.html');stat=await fs.stat(file).catch(()=>null)}
  if(!stat&&!path.extname(file)){file+='.html';stat=await fs.stat(file).catch(()=>null)}
  // Chinese-only pages (protocol, engineering, test evidence) have no English
  // twin; the language switcher still points at /en/<same page>, and the theme's
  // not-found handler sends readers back to the Chinese page. Accept exactly that
  // link, and only when the Chinese page exists.
  if(!stat&&pathname==='/en/'+relative&&!relative.startsWith('en/')&&pages.has(from)){count++;return;}
  if(!stat?.isFile())throw new Error(`Broken generated target: ${relative} -> ${link.href}`);
  const anchor=decodeURIComponent(url.hash.slice(1).split(':~:')[0]);
  if(anchor&&pages.has(file)&&!pages.get(file).ids.has(anchor))throw new Error(`Broken generated anchor: ${relative} -> ${link.href}`);
  if(anchor&&!pages.has(file)&&!link.download)throw new Error('Anchor on non-HTML target: '+link.href);
  count++;
 }
 for(const [file,page] of pages)for(const link of page.links)await target(file,link);
 // Check the actual config tree, including nav/sidebar items hidden by layout.
 async function navigation(value){if(!value||typeof value!=='object')return;if(typeof value.link==='string'&&!/^[a-z][a-z\d+.-]*:/i.test(value.link))await target(path.join(absolute,'index.html'),{href:value.link.startsWith('/')?value.link:'/'+value.link,download:false});for(const v of Object.values(value))if(typeof v==='object')await navigation(v)}
 await navigation(config.themeConfig?.nav);await navigation(config.themeConfig?.sidebar);
 // Every locale carries its own nav/sidebar; check them all.
 for(const locale of Object.values(config.locales??{})){await navigation(locale.themeConfig?.nav);await navigation(locale.themeConfig?.sidebar)}
 return {pages:pages.size,links:count};
}
async function negativeFixtures(){
 const dir=await mkdtemp(path.join(tmpdir(),'syt-site-links-'));
 try{
  await fs.writeFile(path.join(dir,'index.html'),'<main id="known"><a href="/next.html#target">next</a><script src="/asset.js"></script></main>');
  await fs.writeFile(path.join(dir,'next.html'),'<div id="target">ok</div>');await fs.writeFile(path.join(dir,'asset.js'),'');
  await validateSite(dir,{themeConfig:{nav:[{link:'/next.html#target'}]}});
  for(const [name,mutate,restore,config]of[
   ['page',()=>fs.rename(path.join(dir,'next.html'),path.join(dir,'gone.html')),()=>fs.rename(path.join(dir,'gone.html'),path.join(dir,'next.html')),{}],
   ['anchor',()=>fs.writeFile(path.join(dir,'next.html'),'<div id="wrong">bad</div>'),()=>fs.writeFile(path.join(dir,'next.html'),'<div id="target">ok</div>'),{}],
   ['asset',()=>fs.rm(path.join(dir,'asset.js')),()=>fs.writeFile(path.join(dir,'asset.js'),''),{}],
   ['navigation',async()=>{},async()=>{},{themeConfig:{sidebar:[{items:[{link:'/missing.html'}]}]}}],
   ['locale navigation',async()=>{},async()=>{},{locales:{en:{themeConfig:{nav:[{link:'/missing.html'}]}}}}],
  ]){await mutate();let rejected=false;try{await validateSite(dir,config)}catch{rejected=true}await restore();if(!rejected)throw new Error('Broken '+name+' fixture accepted')}
 }finally{await rm(dir,{recursive:true,force:true})}
}
async function verifyDownloads(root){
 const manifest=JSON.parse(await fs.readFile(path.join(root,'_source/manifest.json'),'utf8'));
 if(manifest.schema_version!==1||!Array.isArray(manifest.files)||manifest.files.length>64)throw new Error('Source download manifest invalid');
 const seen=new Set();let total=0;
 for(const item of manifest.files){if(seen.has(item.source)||!item.source||item.source.startsWith('../')||path.isAbsolute(item.source)||item.source.includes('\\'))throw new Error('Duplicate or unsafe source download');seen.add(item.source);const original=await fs.readFile(path.join(repository,item.source));const built=await fs.readFile(path.join(root,decodeURIComponent(item.url).replace(/^\//,'')));total+=built.length;if(total>64<<20||built.length!==item.bytes||!original.equals(built)||createHash('sha256').update(built).digest('hex')!==item.sha256)throw new Error('Changed source download');}
 return seen.size;
}
if(process.argv[1]&&path.resolve(process.argv[1])===fileURLToPath(import.meta.url)){
 await negativeFixtures();
 const {default:config}=await import('./config.mjs');
 const root=path.join(repository,'docs/.vitepress/dist');
 const result=await validateSite(root,config),downloads=await verifyDownloads(root);
 console.log(`Checked all ${result.pages} generated pages, ${result.links} local links/assets/anchors, actual nav/sidebar, ${downloads} exact source downloads and five negative fixtures.`);
}
