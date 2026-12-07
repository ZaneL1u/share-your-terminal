// Source references are real, labeled downloads, never nonexistent site routes.
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { execFileSync } from 'node:child_process';
import { createHash } from 'node:crypto';
export const repository = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../..');
const docs = path.join(repository, 'docs');
const tracked = new Set(execFileSync('git', ['ls-files', '-z'], {cwd:repository, encoding:'utf8', maxBuffer:4<<20}).split('\0').filter(Boolean));
const references = new Map();
const mime = {'.md':'text/markdown', '.json':'application/json', '.png':'image/png'};
// Plain text is published only from the reviewed license inventory.
function contentType(relative) {
 return relative.startsWith('docs/release/licenses/') && path.extname(relative)==='.txt' ? 'text/plain' : mime[path.extname(relative)];
}
export function sourceReference(file, href) {
 if (!href || href.startsWith('#') || /^[a-z][a-z\d+.-]*:/i.test(href) || href.startsWith('//')) return null;
 const url = new URL(href, 'https://source.invalid/');
 const target = href.startsWith('/') ? path.resolve(docs, '.'+decodeURIComponent(url.pathname)) : path.resolve(path.dirname(file), decodeURIComponent(href.split(/[?#]/)[0]));
 if (target.startsWith(docs+path.sep) && path.extname(target)==='.md') return null;
 const relative = path.relative(repository,target).split(path.sep).join('/');
 if (!relative || relative.startsWith('../') || path.isAbsolute(relative) || !tracked.has(relative) || /(^|\/)(?:\.git|node_modules|dist|bin|data|secrets|credentials)(\/|$)/.test(relative) || /(?:\.key|\.pem|\.p12|\.pfx)$|(^|\/)\.env(?:\.|$)|(^|\/)config\.toml$/i.test(relative) || !contentType(relative)) throw new Error('Unsafe or untracked documentation source reference: '+relative);
 let current=repository;
 for (const part of relative.split('/')) {current=path.join(current,part);if(fs.lstatSync(current).isSymbolicLink())throw new Error('Symlink documentation source reference');}
 const info=fs.lstatSync(target);
 if (!info.isFile() || info.size>16<<20 || url.hash || url.search) throw new Error('Invalid source download (regular bounded file without fragment required): '+relative);
 references.set(relative,target);
 if(references.size>64)throw new Error('Source download inventory exceeds bound');
 return {relative,href:'/_source/'+relative.split('/').map(encodeURIComponent).join('/')};
}
export function installSourceReferences(md) {
 const original=md.renderer.rules.link_open;
 md.renderer.rules.link_open=(tokens,index,options,env,self)=>{
  const token=tokens[index], ref=sourceReference(env.path,token.attrGet('href'));
  // English pages live under docs/en/ and get English labels.
  const english=ref&&path.relative(docs,env.path).split(path.sep)[0]==='en';
  if(ref){token.attrSet('href',ref.href);token.attrSet('download',path.basename(ref.relative));token.attrSet('data-source-ref',ref.relative);token.attrSet('title',(english?'Download repository source · ':'下载仓库源文件 · ')+ref.relative);}
  return original(tokens,index,options,env,self)+(ref?`<span class="source-reference-label">${english?'Repository source · ':'仓库源文件 · '}</span>`:'');
 };
}
export async function copySourceReferences(config) {
 const output=path.join(config.outDir,'_source');
 const records=[];let total=0;
 for(const [relative,file] of [...references].sort()){
  // Recheck after compilation; never copy a newly replaced/symlinked source.
  sourceReference(path.join(docs,'index.md'),path.relative(docs,file));
  const data=fs.readFileSync(file);total+=data.length;if(total>64<<20)throw new Error('Source download total exceeds bound');
  const target=path.join(output,relative);fs.mkdirSync(path.dirname(target),{recursive:true});fs.writeFileSync(target,data);
  records.push({source:relative,url:'/_source/'+relative.split('/').map(encodeURIComponent).join('/'),bytes:data.length,sha256:createHash('sha256').update(data).digest('hex'),content_type:contentType(relative)});
 }
 fs.mkdirSync(output,{recursive:true});fs.writeFileSync(path.join(output,'manifest.json'),JSON.stringify({schema_version:1,files:records},null,2));
}
