import assert from 'node:assert/strict';
import { test } from 'node:test';
import fs from 'node:fs';
import path from 'node:path';
import { tmpdir } from 'node:os';
import { execFileSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { fileURLToPath, pathToFileURL } from 'node:url';

// Copy the actual mapper into an owned repository, so import-time Git inventory
// and filesystem checks run unmodified without changing project sources.
async function fixture(t, setup) {
 const root=fs.realpathSync(fs.mkdtempSync(path.join(tmpdir(),'syt-source-references-')));
 t.after(()=>fs.rmSync(root,{recursive:true,force:true}));
 fs.mkdirSync(path.join(root,'docs/.vitepress'),{recursive:true});
 fs.copyFileSync(fileURLToPath(new URL('./source-references.mjs',import.meta.url)),path.join(root,'docs/.vitepress/source-references.mjs'));
 const write=(file,data='synthetic fixture\n')=>{const target=path.join(root,file);fs.mkdirSync(path.dirname(target),{recursive:true});fs.writeFileSync(target,data);return target;};
 const git=(...args)=>execFileSync('git',args,{cwd:root,stdio:'pipe'});
 git('init','--quiet');
 await setup({root,write,git});
 git('add','--force','.');
 const mapper=await import(pathToFileURL(path.join(root,'docs/.vitepress/source-references.mjs')).href);
 return {root,write,git,...mapper,from:path.join(root,'docs/index.md'),outDir:path.join(root,'site')};
}
const sha256=data=>createHash('sha256').update(data).digest('hex');

test('tracked license text and existing MIME types preserve exact bytes, hashes, routes and labels',async t=>{
 const license=Buffer.from('Synthetic license ©\r\nAll fixture rights reserved.\n');
 const f=await fixture(t,({write})=>{
  write('docs/release/licenses/notice space.txt',license);
  write('specs/example.md','# source\n');write('data-example.json','{"synthetic":true}\n');write('image.png',Buffer.from([137,80,78,71]));
 });
 const expected=[['docs/release/licenses/notice space.txt','text/plain'],['specs/example.md','text/markdown'],['data-example.json','application/json'],['image.png','image/png']];
 for(const [file] of expected){const ref=f.sourceReference(f.from,path.relative(path.dirname(f.from),path.join(f.root,file)));assert.deepEqual(ref,{relative:file,href:'/_source/'+file.split('/').map(encodeURIComponent).join('/')});}
 assert.equal(f.sourceReference(f.from,'/guide/page.md'),null);
 for(const href of ['#local','https://example.com/file.txt','//example.com/file.txt'])assert.equal(f.sourceReference(f.from,href),null);
 const attrs=new Map([['href','release/licenses/notice%20space.txt']]);
 const token={attrGet:key=>attrs.get(key),attrSet:(key,value)=>attrs.set(key,value)};
 const md={renderer:{rules:{link_open:()=>'<a>'}}};f.installSourceReferences(md);
 assert.equal(md.renderer.rules.link_open([token],0,{}, {path:f.from},{}),'<a><span class="source-reference-label">仓库源文件 · </span>');
 assert.equal(attrs.get('href'),'/_source/docs/release/licenses/notice%20space.txt');
 assert.equal(attrs.get('download'),'notice space.txt');assert.equal(attrs.get('data-source-ref'),expected[0][0]);assert.equal(attrs.get('title'),'下载仓库源文件 · '+expected[0][0]);
 await f.copySourceReferences({outDir:f.outDir});
 const manifest=JSON.parse(fs.readFileSync(path.join(f.outDir,'_source/manifest.json')));
 assert.equal(manifest.schema_version,1);assert.equal(manifest.files.length,4);
 for(const [file,type] of expected){const original=fs.readFileSync(path.join(f.root,file)),record=manifest.files.find(r=>r.source===file);assert.deepEqual(record,{source:file,url:'/_source/'+file.split('/').map(encodeURIComponent).join('/'),bytes:original.length,sha256:sha256(original),content_type:type});assert.deepEqual(fs.readFileSync(path.join(f.outDir,'_source',file)),original);}
});

test('license exception does not allow tracked outside text, secret paths/suffixes or other MIME types',async t=>{
 const denied=['outside.txt','docs/release/license.txt','docs/release/licenses-extra/notice.txt','docs/release/licenses/secrets/notice.txt','docs/release/licenses/credentials/notice.txt','docs/release/licenses/.git/notice.txt','docs/release/licenses/node_modules/notice.txt','docs/release/licenses/dist/notice.txt','docs/release/licenses/bin/notice.txt','docs/release/licenses/data/notice.txt','docs/release/licenses/notice.key','docs/release/licenses/notice.pem','docs/release/licenses/notice.p12','docs/release/licenses/notice.pfx','docs/release/licenses/.env','docs/release/licenses/.env.txt','docs/release/licenses/config.toml','docs/release/licenses/notice.html'];
 // Git reserves .git paths; it is tested separately by the forbidden path call.
 const f=await fixture(t,({write})=>{for(const file of denied.filter(p=>!p.includes('/.git/')))write(file);});
 for(const file of denied)assert.throws(()=>f.sourceReference(f.from,path.relative(path.dirname(f.from),path.join(f.root,file))),/Unsafe or untracked/,file);
 f.write('docs/release/licenses/untracked.txt');assert.throws(()=>f.sourceReference(f.from,'release/licenses/untracked.txt'),/Unsafe or untracked/);
});

test('rejects repository escape, encoded escape, queries and fragments',async t=>{
 const f=await fixture(t,({write})=>{write('docs/release/licenses/license.txt');write('outside.txt');});
 for(const href of ['../../escape.json','%2e%2e/%2e%2e/escape.json','release/licenses/../../%2e%2e/outside.txt','/release/licenses/%2e%2e/%2e%2e/%2e%2e/outside.txt','release/licenses/license.txt?download=1','release/licenses/license.txt#fragment'])assert.throws(()=>f.sourceReference(f.from,href),/Unsafe or untracked|Invalid source download/,href);
});

test('rejects tracked symlink files and every symlinked directory component',async t=>{
 const f=await fixture(t,({root,write})=>{
  write('docs/release/licenses/real/notice.txt');
  fs.symlinkSync('real/notice.txt',path.join(root,'docs/release/licenses/file.txt'));
  write('docs/release/licenses/nested/notice.txt');
 });
 assert.throws(()=>f.sourceReference(f.from,'release/licenses/file.txt'),/Symlink/);
 fs.renameSync(path.join(f.root,'docs/release/licenses/nested'),path.join(f.root,'docs/release/licenses/moved'));
 fs.symlinkSync('moved',path.join(f.root,'docs/release/licenses/nested'));
 assert.throws(()=>f.sourceReference(f.from,'release/licenses/nested/notice.txt'),/Symlink/);
});

test('rejects oversized and nonregular tracked licenses',async t=>{
 const f=await fixture(t,({write})=>{write('docs/release/licenses/large.txt');write('docs/release/licenses/directory.txt');});
 fs.truncateSync(path.join(f.root,'docs/release/licenses/large.txt'),(16<<20)+1);
 assert.throws(()=>f.sourceReference(f.from,'release/licenses/large.txt'),/Invalid source download/);
 fs.rmSync(path.join(f.root,'docs/release/licenses/directory.txt'));fs.mkdirSync(path.join(f.root,'docs/release/licenses/directory.txt'));
 assert.throws(()=>f.sourceReference(f.from,'release/licenses/directory.txt'),/Invalid source download/);
});

test('compilation-time recheck refuses replaced links, oversized and nonregular sources',async t=>{
 for(const replacement of ['symlink','directory','oversized']){
  const f=await fixture(t,({write})=>{write('docs/release/licenses/license.txt');write('docs/release/licenses/other.txt');});
  f.sourceReference(f.from,'release/licenses/license.txt');const file=path.join(f.root,'docs/release/licenses/license.txt');
  if(replacement==='oversized')fs.truncateSync(file,(16<<20)+1);
  else{fs.rmSync(file);if(replacement==='symlink')fs.symlinkSync('other.txt',file);else fs.mkdirSync(file);}
  await assert.rejects(f.copySourceReferences({outDir:f.outDir}),/Symlink|Invalid source download/);
  assert.equal(fs.existsSync(path.join(f.outDir,'_source/docs/release/licenses/license.txt')),false);
 }
});

test('retains 64-file inventory and 64 MiB aggregate bounds',async t=>{
 const f=await fixture(t,({write})=>{for(let i=0;i<65;i++)write(`docs/release/licenses/license-${i}.txt`);});
 for(let i=0;i<64;i++)f.sourceReference(f.from,`release/licenses/license-${i}.txt`);
 assert.throws(()=>f.sourceReference(f.from,'release/licenses/license-64.txt'),/inventory exceeds bound/);
 const g=await fixture(t,({write})=>{for(let i=0;i<5;i++)write(`docs/release/licenses/license-${i}.txt`);});
 for(let i=0;i<5;i++){fs.truncateSync(path.join(g.root,`docs/release/licenses/license-${i}.txt`),16<<20);g.sourceReference(g.from,`release/licenses/license-${i}.txt`);}
 await assert.rejects(g.copySourceReferences({outDir:g.outDir}),/total exceeds bound/);
 assert.equal(fs.existsSync(path.join(g.outDir,'_source/manifest.json')),false);
});
