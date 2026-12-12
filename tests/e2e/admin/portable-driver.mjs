// Portable acceptance of the P10 React admin UI against the compiled
// syt-server. Independent of personal Ego state. Elements are located by
// role, accessible name, label and visible text, never by build-internal ids.
// Backends: Playwright Chromium with a per-run SPKI pin of the synthetic leaf
// (default), or Playwright Firefox with an isolated NSS profile.
import fs from 'node:fs/promises';
import http from 'node:http';
import path from 'node:path';
import { spawnSync } from 'node:child_process';
import { createHmac } from 'node:crypto';
import { chromium, firefox } from 'playwright';
import { certutilPath } from './install-browser.mjs';
const context = JSON.parse(process.env.SYT_P08_BROWSER_CONTEXT || '{}');
const {output,control_socket:controlPath,wave_id:wave,certificate,browser:browserName='chromium',spki_pin:spkiPin} = context;
const backends={chromium:'playwright-chromium-spki-v1',firefox:'playwright-firefox-nss-v1'};
const cases={}, checks={}, assetHashes={}, layout=[];
const required=['tls','login','unauthenticated','csrf','cross_origin','empty','dynamic','traffic','stale','reconnect','privacy','storage','selection_copy','keyboard','config','password','poll_stop','responsive','mobile_scroll','timeout_stale'];
const requiredChecks=['assets','csp','page_errors','login_cleared','helpers','confirm_cancel','switches','totp','unauthorized','confirm_reset_cleared','password_cleared','logout','mobile_nav','screenshots'];
const DESKTOP={width:1440,height:900}, MOBILE={width:375,height:812};
let setup, raw, ctx, browser, originalClipboard, stage='setup', shotIndex=0;
const events=[], violations=[];
const expect=(condition, message)=>{if(!condition) throw new Error(message)};
const privateJSON=async(file,value)=>fs.writeFile(file,JSON.stringify(value),{mode:0o600});
const sleep=(ms)=>new Promise((resolve)=>setTimeout(resolve,ms));
async function control(route) {
 return new Promise((resolve,reject)=>{const req=http.request({socketPath:controlPath,path:route,method:'POST',timeout:10000},res=>{let data='';res.on('data',chunk=>{data+=chunk;if(data.length>65536)req.destroy(new Error('control bound'))});res.on('end',()=>{try{expect(res.statusCode===200,'fixture control rejected');resolve(JSON.parse(data))}catch(e){reject(e)}})});req.on('error',reject);req.on('timeout',()=>req.destroy(new Error('control timeout')));req.end()});
}
// Polls a condition built from locator reads; locators carry no wait-for-text.
async function until(condition,label,timeout=10000) {
  const end=Date.now()+timeout;
  for(;;){
    let ok=false;try{ok=await condition()}catch{}
    if(ok) return;
    if(Date.now()>end) throw new Error('timed out: '+label);
    await sleep(100);
  }
}
const text=async(locator)=>((await locator.textContent({timeout:2000}))||'').replace(/\s+/g,' ').trim();
const visible=async(locator)=>(await locator.count())>0 && await locator.first().isVisible();
const pageTitles={'在线协助':'在线协助','协助方密钥':'协助方密钥','平台设置':'平台设置','两步验证':'两步验证','修改密码':'修改管理员密码'};
const heading=(name)=>raw.getByRole('heading',{level:1,name,exact:true});
const loginHeading=()=>heading('登录管理后台');
const button=(name,scope=raw)=>scope.getByRole('button',{name,exact:true});
const sidebar=()=>raw.getByRole('navigation',{name:'平台功能'});
// The notice region is the aria-live status that carries a dismiss button.
const notice=()=>raw.getByRole('status').filter({has:raw.getByRole('button',{name:'关闭提示'})});
async function waitNotice(message,timeout=12000) {
  await until(async()=>(await text(notice().locator('p')))===message,'notice '+message,timeout);
}
async function waitNoticeIncludes(fragment,timeout=12000) {
  await until(async()=>(await text(notice().locator('p'))).includes(fragment),'notice containing '+fragment,timeout);
}
async function waitHeading(name,timeout=12000){await heading(name).waitFor({state:'visible',timeout});}
async function setViewport(size){await raw.setViewportSize(size);await raw.waitForFunction(({width,height})=>innerWidth===width&&innerHeight===height,size);await raw.evaluate(()=>new Promise((resolve)=>requestAnimationFrame(()=>requestAnimationFrame(resolve))));}
// Navigation uses the sidebar at desktop widths and the drawer at <=850px.
async function openView(label) {
  const width=raw.viewportSize().width;
  if(width>850) {
    await button(label,sidebar()).click();
  } else {
    await button('打开导航').click();
    const drawer=raw.getByRole('dialog',{name:'平台功能导航'});
    await drawer.waitFor({state:'visible'});
    await button(label,drawer.getByRole('navigation',{name:'平台功能'})).click();
    await drawer.waitFor({state:'hidden'});
  }
  await waitHeading(pageTitles[label]);
}
// Screenshots: every view at 1440x900 and 375x812, full page, synthetic data
// only. Each capture also records horizontal overflow and clipped text.
async function shot(name,{mask=[],restore=DESKTOP}={}) {
  shotIndex++;
  for(const [label,size] of [['1440',DESKTOP],['375',MOBILE]]) {
    await setViewport(size);
    const review=await raw.evaluate(()=>{
      const clipped=[];
      for(const element of document.querySelectorAll('body *')) {
        if(getComputedStyle(element).textOverflow!=='ellipsis'||element.closest('.sr-only')) continue;
        if(element.scrollWidth>element.clientWidth+1) clipped.push({text:element.textContent.trim().slice(0,60),titled:element.hasAttribute('title')});
      }
      const offscreen=[...document.querySelectorAll('main *, header *, aside *, [role=dialog] *')].filter(element=>{const r=element.getBoundingClientRect();return r.width>0&&r.height>0&&(r.right>innerWidth+1||r.left<-1)&&getComputedStyle(element).position!=='fixed'&&!element.closest('.sr-only,[data-slot=table-container]')}).length;
      return {scroll_width:document.documentElement.scrollWidth,viewport:innerWidth,overflow:document.documentElement.scrollWidth>innerWidth,clipped,offscreen};
    });
    const file=`${String(shotIndex).padStart(2,'0')}-${name}-${label}.png`;
    await raw.screenshot({path:path.join(output,'screenshots',file),fullPage:true,mask,maskColor:'#7a8a80'});
    await fs.chmod(path.join(output,'screenshots',file),0o600);
    layout.push({file,view:name,width:size.width,...review});
  }
  await setViewport(restore);
}
async function privateScan() {
  const sentinels = (await control("/sentinels")).secrets.filter((value) => value !== setup.password);
  const inspection = await raw.evaluate(() => {
    const storage = [];
    for (const store of [localStorage,sessionStorage]) for (let i=0;i<store.length;i++) { const key=store.key(i); storage.push(key,store.getItem(key)); }
    // The product adds no globals, no browser storage and no route-bearing state.
    const globals = Object.keys(window).filter((key) => /^syt|session|route|grant|command|hostpin/i.test(key)).map((key) => String(window[key]));
    return {markup:document.documentElement.outerHTML,values:[...document.querySelectorAll("input,textarea")].map((input) => input.value),storage,globals,url:location.href};
  });
  const responses=await raw.evaluate(() => window.__p07.responses);
  const serialized = JSON.stringify([inspection,responses]);
  expect(!sentinels.some((secret) => serialized.includes(secret)),"forbidden DOM or JS value");
  expect(inspection.storage.length === 0,"unexpected browser storage");
  cases.privacy = true; cases.storage = true;
  const status = await fetchText("/api/session-status");
  expect(status.ok && !sentinels.some((secret) => status.body.includes(secret)),"forbidden response value");
  const parsed = JSON.parse(status.body);
  const keys = ["display_id","version","os","arch","state","target_channels","relay_streams","status_stale","rx_bytes","tx_bytes"].sort();
  expect(parsed.every((row) => JSON.stringify(Object.keys(row).sort())===JSON.stringify(keys)),"non-closed DTO");
  expect(!sentinels.some((secret) => JSON.stringify(events).includes(secret)),"forbidden console value");
}
const fetchText=(url,options={})=>raw.evaluate(async({url,options})=>{const response=await fetch(url,options);return {ok:response.ok,status:response.status,body:await response.text()}},{url,options});
const readClipboard=()=>raw.evaluate(()=>navigator.clipboard.readText());
const sessionsTable=()=>raw.getByRole('table',{name:'协助会话状态表格'});
const statusFilter=(prefix)=>raw.getByRole('group',{name:'按状态筛选'}).getByRole('button',{name:new RegExp('^'+prefix)});
const sessionRows=()=>sessionsTable().locator('tbody').getByRole('row');
const sessionCell=(index)=>sessionRows().first().getByRole('cell').nth(index);
const helperTable=()=>raw.getByRole('table',{name:'协助方密钥表格'});
const changeTable=()=>raw.getByRole('table',{name:'密钥变更记录'});
const rowCount=async(table)=>(await table.count())===0?0:await table.locator('tbody').getByRole('row').count();
const confirmDialog=()=>raw.getByRole('dialog',{name:'确认修改'});
async function confirmWith(password,submit='确认') {
  const dialog=confirmDialog();await dialog.waitFor({state:'visible'});
  const field=dialog.getByLabel('当前密码',{exact:true});
  expect(await field.inputValue()==='','confirm dialog password not cleared');
  await field.fill(password);await button(submit,dialog).click();await dialog.waitFor({state:'hidden'});
}
const statCard=(label)=>raw.locator('main p',{hasText:label}).first().locator('xpath=following-sibling::p[1]');
const totpCode=(secret,step)=>{const alphabet="ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";let bits="";for(const c of secret)bits+=alphabet.indexOf(c).toString(2).padStart(5,"0");const key=Buffer.alloc(Math.floor(bits.length/8));for(let i=0;i<key.length;i++)key[i]=parseInt(bits.slice(i*8,i*8+8),2);const msg=Buffer.alloc(8);msg.writeBigUInt64BE(BigInt(step));const mac=createHmac("sha1",key).update(msg).digest();const o=mac[19]&15;return String((mac.readUInt32BE(o)&0x7fffffff)%1000000).padStart(6,"0");};
const nowStep=()=>Math.floor(Date.now()/30000);
const afterStep=async(step)=>{while(nowStep()<=step)await sleep(250);return nowStep();};
async function login(password,code) {
  await loginHeading().waitFor({state:'visible'});
  await raw.getByLabel('管理员密码',{exact:true}).fill(password);
  if(code!==undefined) await raw.getByLabel('动态码',{exact:true}).fill(code);
  await button('登录').click();
  await waitHeading('在线协助');
}

try {
 expect(output&&wave&&controlPath&&certificate&&backends[browserName],'explicit current browser context required');
 setup=await control('/setup');
 await fs.mkdir(path.join(output,'screenshots'),{mode:0o700});
 if(browserName==='firefox') {
  const profile=path.join(output,'profile');await fs.mkdir(profile,{mode:0o700});
  const nss=certutilPath();
  for(const args of [['-N','-d','sql:'+profile,'--empty-password'],['-A','-d','sql:'+profile,'-n','synthetic-p08-loopback','-t','C,,','-i',certificate]]) {
   const r=spawnSync(nss,args,{timeout:10000,encoding:'utf8'});expect(!r.error&&r.status===0,'isolated NSS trust failed');
  }
  // Never import operating-system roots or relax certificate checks.
  ctx=await firefox.launchPersistentContext(profile,{headless:true,viewport:DESKTOP,firefoxUserPrefs:{'security.enterprise_roots.enabled':false,'dom.events.testing.asyncClipboard':true}});
  browser=ctx.browser();
 } else {
  // Chromium trusts exactly this run's synthetic leaf key by SPKI pin; system
  // roots and the keychain are untouched and no other certificate error is ignored.
  expect(/^[A-Za-z0-9+/]{43}=$/.test(spkiPin||''),'synthetic SPKI pin required');
  browser=await chromium.launch({headless:true,args:['--ignore-certificate-errors-spki-list='+spkiPin]});
  ctx=await browser.newContext({viewport:DESKTOP,deviceScaleFactor:1});
  await ctx.grantPermissions(['clipboard-read','clipboard-write'],{origin:setup.origin});
 }
 // Installed before any product script; a CSP violation anywhere fails the run.
 await ctx.addInitScript(()=>{window.__csp=[];document.addEventListener('securitypolicyviolation',event=>{window.__csp.push({directive:event.effectiveDirective||event.violatedDirective,blocked:String(event.blockedURI).slice(0,80),sample:String(event.sample||'').slice(0,40)})});});
 raw=ctx.pages()[0]||await ctx.newPage();raw.setDefaultTimeout(12000);
 raw.on('console',m=>{const entry={type:m.type(),console:m.text().slice(0,300)};if(events.length<200)events.push(entry);if(/content security policy|content-security-policy/i.test(entry.console))violations.push({console:entry.console.slice(0,160)})});
 raw.on('pageerror',e=>{if(events.length<200)events.push({exception:String(e.message).slice(0,300)})});
 await raw.goto(setup.origin,{waitUntil:'load'});await loginHeading().waitFor({state:'visible'});
 expect(raw.url()===setup.origin+'/','trusted HTTPS required');cases.tls=true;
 stage="public-assets";
 // The served set is "/" plus every /assets/* file of the committed build.
 const routes=Object.keys(setup.asset_hashes).sort();
 expect(routes.includes('/')&&routes.some(r=>r.endsWith('.js'))&&routes.some(r=>r.endsWith('.css'))&&routes.every(r=>r==='/'||r.startsWith('/assets/')),'unexpected asset route set');
 const loaded=await raw.evaluate(()=>performance.getEntriesByType('resource').map(entry=>new URL(entry.name).pathname));
 expect(routes.filter(r=>r!=='/').every(r=>loaded.includes(r)),'page did not load the committed bundle');
 for(const route of routes){const hash=await raw.evaluate(async route=>{const response=await fetch(route,{cache:'no-store'});if(!response.ok)return '';return [...new Uint8Array(await crypto.subtle.digest('SHA-256',await response.arrayBuffer()))].map(byte=>byte.toString(16).padStart(2,'0')).join('')},route);expect(hash===setup.asset_hashes[route],'served asset hash mismatch');assetHashes[route]=hash;}
 checks.assets=true;
 await raw.evaluate(() => { const original=window.fetch; window.__p07={statusCount:0,responses:[],stall:false}; window.fetch=async (...args)=>{ const url=String(args[0]); if(url==="/api/helpers"&&window.__p07.helpersHeld&&args[1]?.method==="GET") { window.__p07.helpersWaiting=true; await window.__p07.helpersHeld; window.__p07.helpersWaiting=false; } if(url==="/api/session-status") { window.__p07.statusCount++; if(window.__p07.stall) return await new Promise((resolve,reject)=>{ args[1].signal.addEventListener("abort",()=>reject(new DOMException("aborted","AbortError")),{once:true}); }); } const response=await original(...args); if(["/api/session-status","/api/config","/api/helpers"].includes(url)&&window.__p07.responses.length<100){window.__p07.responses.push(await response.clone().text());} return response; }; });
 expect((await text(raw.locator('body'))).includes('登录'),'observed login text missing');
 const unauthenticated = await fetchText("/api/session-status"); expect(unauthenticated.status === 401,"unauthenticated status exposed"); cases.unauthenticated = true;
 await shot('login');
 stage="login";
 await raw.bringToFront();
 // A wrong password is rejected and the field is empty right after submit.
 const loginPassword=raw.getByLabel('管理员密码',{exact:true});
 await loginPassword.fill('synthetic-wrong-password-012345');await loginPassword.press('Enter');
 await raw.getByRole('alert').filter({hasText:'密码不正确，请重新输入。'}).waitFor({state:'visible'});
 expect(await loginPassword.inputValue()==='','login password not cleared after submit');
 expect(await loginPassword.getAttribute('aria-invalid')==='true'&&await loginPassword.evaluate(el=>document.activeElement===el),'login error not linked or focused');checks.login_cleared=true;
 await shot('login-error');
 await loginPassword.fill(setup.password);await loginPassword.press('Enter');
 await waitHeading('在线协助');
 await until(async()=>await text(statCard('当前在线'))==='0','active count 0');cases.login=true;
 cases.empty=await visible(raw.getByRole('heading',{name:'当前没有协助会话'}));
 const privacy=raw.locator('summary').filter({hasText:'会话与隐私'});
 await privacy.focus();await raw.keyboard.press('Enter');
 expect(await visible(raw.getByText('会话没有时限，也不需要定期重新授权。')),'session policy not available from the keyboard');
 await privacy.click();
 await shot('sessions-empty');
 stage="csrf";
 const csrf = await fetchText("/api/logout",{method:"POST",headers:{"Content-Type":"application/json"},body:"{}"}); expect(csrf.status===403,"missing CSRF accepted"); cases.csrf = true;
 stage="boundaries";
 // A real foreign origin: a synthetic page on another loopback port. Opaque
 // data: origins are refused loopback access by Chromium before any request.
 const foreignServer=http.createServer((req,res)=>{res.writeHead(200,{'Content-Type':'text/html; charset=utf-8','Cache-Control':'no-store'});res.end('<!doctype html><title>synthetic foreign origin</title>');});
 foreignServer.unref();
 await new Promise((resolve)=>foreignServer.listen(0,'127.0.0.1',resolve));
 const foreign=await ctx.newPage();
 await foreign.goto(`http://127.0.0.1:${foreignServer.address().port}/`);
 // Chromium withholds CORS-blocked responses from Playwright's response event;
 // its raw network log (CDP extra response info) still reports the real status.
 let observedStatus;
 if(browserName==='chromium') {
  const cdp=await ctx.newCDPSession(foreign);await cdp.send('Network.enable');
  observedStatus=new Promise((resolve,reject)=>{const timer=setTimeout(()=>reject(new Error('foreign request unobserved')),10000);const ids=new Set();cdp.on('Network.requestWillBeSent',event=>{if(event.request.url===setup.origin+'/api/session-status')ids.add(event.requestId)});cdp.on('Network.responseReceivedExtraInfo',event=>{if(ids.has(event.requestId)){clearTimeout(timer);resolve(event.statusCode)}})});
 } else {
  observedStatus=foreign.waitForResponse(response=>response.url()===setup.origin+'/api/session-status',{timeout:10000}).then(response=>response.status());
 }
 await foreign.evaluate(async origin=>{try{await fetch(origin+'/api/session-status',{credentials:'include'})}catch{}},setup.origin);
 const foreignStatus=await observedStatus;
 expect(foreignStatus===403,'actual foreign browser origin accepted');await foreign.close();await new Promise((resolve)=>foreignServer.close(resolve));await raw.bringToFront();
 const cross = await control("/boundaries"); expect(cross.cross_origin && cross.forwarded && cross.unknown && cross.wss_origin,"server boundaries"); cases.cross_origin = true;
 stage="activate";
 await control("/activate");
 stage="dynamic-status";
 await until(async()=>await sessionRows().count()===1&&await text(sessionCell(2))==='7','one live session with 7 channels',12000);
 expect(await text(sessionCell(1))==='在线','session state not online');cases.dynamic=true;
 stage="timeout-status";
 await raw.evaluate(() => { window.__p07.stall=true; });
 await until(async()=>await text(sessionCell(2))==='未知','stale channels after 4 s',8000);
 await waitNoticeIncludes('超时',14000);
 expect(await visible(raw.getByRole('heading',{name:'状态不可用'})),'timeout did not mark status unavailable');cases.timeout_stale=true;
 stage="restore-views";
 await raw.evaluate(() => { window.__p07.stall=false; }); await openView('平台设置'); await openView('在线协助');
 await until(async()=>await sessionRows().count()===1,'session row restored',12000);
 stage="traffic-control";
 await control("/traffic");
 stage="traffic-status";
 const bytes=()=>sessionCell(4).locator('[aria-label^="RX "]');
 await until(async()=>{const value=await bytes().getAttribute('aria-label');return value&&!value.includes('RX 0 B')&&!value.includes('TX 0 B')},'traffic counters',12000);cases.traffic=true;
 stage="stale-status";
 await until(async()=>await text(sessionCell(2))==='未知','stale channels',10000);cases.stale=true;
 stage="session-detail";
 const toggle=sessionCell(0).getByRole('button',{name:/详情$/});
 await toggle.focus();await raw.keyboard.press('Enter');
 expect(await toggle.getAttribute('aria-expanded')==='true','detail did not open');
 const detail=sessionsTable().getByRole('cell').filter({hasText:'未收到通道数'});
 await detail.waitFor({state:'visible'});
 expect(/下载.*B.*上传.*B/.test(await text(detail)),'exact download and upload missing');
 await raw.keyboard.press('Enter');
 expect(await toggle.getAttribute('aria-expanded')==='false','detail did not close');
 await raw.getByRole('combobox',{name:'会话排序'}).click();
 await raw.getByRole('option',{name:'需关注优先'}).click();
 stage="session-filters";
 const search=raw.getByLabel('搜索编号、系统、架构或版本');
 await statusFilter('通道未知').click();
 expect(await sessionRows().count()===1,'missing online session with unknown channels');
 await search.fill('no-such-display');
 expect(await sessionRows().count()===0&&await text(statCard('当前在线'))==='1','filter changed summary or retained row');
 await button('清除筛选').click();
 expect(await search.inputValue()===''&&await statusFilter('全部').getAttribute('aria-pressed')==='true','reset left filters applied');
 await statusFilter('需关注').click();
 expect(await sessionRows().count()===1,'attention missed unknown channels');
 stage="disconnect";
 await control("/disconnect");await until(async()=>await text(sessionCell(1))==='断开','disconnected state',12000);
 expect(/通道未知\s*0$/.test(await text(statusFilter('通道未知')))&&/断开\s*1$/.test(await text(statusFilter('断开'))),'offline counted as online with unknown channels');
 await statusFilter('断开').click();
 expect(await sessionRows().count()===1,'disconnect filter lost row');
 await statusFilter('全部').click();
 stage="reconnect";
 await control("/reconnect");await until(async()=>await text(sessionCell(1))==='在线','reconnected state',12000);cases.reconnect=true;
 stage="privacy";
 await privateScan();
 const beforePause=await text(statusFilter('需关注'));
 await button('暂停更新').click();
 await until(async()=>await visible(button('继续更新')),'paused');
 expect(await button('刷新状态').isDisabled()&&await text(statusFilter('需关注'))===beforePause,'pause allowed refresh or changed classification');
 await shot('sessions-active');
 stage="mobile-layout";
 // <=540px: the session table becomes labelled field blocks with no
 // horizontal scrolling; <=850px: the sidebar becomes a drawer.
 await setViewport(MOBILE);
 const stacked=await sessionsTable().evaluate(table=>{const frame=table.parentElement,row=table.querySelector('tbody tr'),cells=[...row.querySelectorAll('td')];return {row_display:getComputedStyle(row).display,head_hidden:table.querySelector('thead').getBoundingClientRect().height<=1,labels:cells.map(cell=>getComputedStyle(cell,'::before').content),frame_scroll:frame.scrollWidth-frame.clientWidth,cells_inside:cells.every(cell=>{const r=cell.getBoundingClientRect();return r.left>=0&&r.right<=innerWidth})}});
 expect(stacked.row_display==='grid'&&stacked.head_hidden&&stacked.labels.every(label=>label&&label!=='none'&&label!=='normal')&&stacked.frame_scroll<=1&&stacked.cells_inside,'mobile field blocks missing');
 cases.mobile_scroll=true;
 expect(!await visible(sidebar()),'sidebar visible at mobile width');
 await button('打开导航').click();
 const drawer=raw.getByRole('dialog',{name:'平台功能导航'});await drawer.waitFor({state:'visible'});
 expect(await button('在线协助',drawer).getAttribute('aria-current')==='page','drawer aria-current missing');
 await shot('nav-drawer',{restore:MOBILE});
 await raw.keyboard.press('Escape');await drawer.waitFor({state:'hidden'});
 await openView('协助方密钥');await openView('在线协助');checks.mobile_nav=true;
 await setViewport(DESKTOP);
 // Copy is the browser's normal text-selection action. The application has no
 // connection-copy command, clipboard template or hidden export state.
 stage="clipboard-read";
 await raw.bringToFront();
 await raw.getByLabel('搜索编号、系统、架构或版本').click();
 originalClipboard = await readClipboard();
 await raw.evaluate(() => navigator.clipboard.writeText("synthetic-p08-clipboard"));
 stage="selection-copy";
 const display = await sessionCell(0).locator('span').first().evaluate(span=>{const range=document.createRange();range.selectNodeContents(span);const selection=getSelection();selection.removeAllRanges();selection.addRange(range);return span.textContent;});
 await raw.keyboard.press(process.platform === "darwin" ? "Meta+C" : "Control+C");
 await raw.waitForFunction(async display => (await navigator.clipboard.readText()) === display, display, {timeout:3000});
 const copied = await readClipboard(); expect(copied===display,"native selection copy mismatch");
 await raw.evaluate(value => navigator.clipboard.writeText(value), originalClipboard); originalClipboard=undefined;cases.selection_copy=true;
 await raw.evaluate(()=>getSelection().removeAllRanges());
 stage="keyboard-nav";
 // Native keyboard navigation: Enter on a sidebar entry opens the page, sets
 // aria-current and moves focus into the page; Tab continues from there.
 await button('协助方密钥',sidebar()).focus();await raw.keyboard.press('Enter');
 await waitHeading('协助方密钥');
 expect(await button('协助方密钥',sidebar()).getAttribute('aria-current')==='page'&&await button('在线协助',sidebar()).getAttribute('aria-current')===null,'aria-current not moved');
 expect(await raw.evaluate(()=>document.activeElement?.id==='main'),'focus not moved into the page');
 await raw.keyboard.press('Tab');
 expect(await raw.evaluate(()=>document.activeElement?.tagName==='BUTTON'&&document.activeElement.textContent.trim()==='刷新'),'Tab order does not continue into the page');
 stage="helpers";
 // Every mutation asks for the current password in a modal; a wrong password
 // changes nothing. The private half of this synthetic key was discarded.
 const syntheticHelperKey="ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIMbg+3qnn525/Ruz0zeeo1bp0QhqnMOAHiGfLKOnDvaJ synthetic-p09-helper";
 const syntheticName='synthetic helper';
 await until(async()=>(await text(raw.locator('main p[role=status]').first())).startsWith('已登记'),'helpers loaded');
 const baseKeys=await rowCount(helperTable()), baseChanges=await rowCount(changeTable());
 await shot('helpers');
 await raw.getByLabel('名称',{exact:true}).fill(syntheticName);await raw.getByLabel('SSH 公钥（一行）',{exact:true}).fill(syntheticHelperKey);
 await button('添加密钥').click();
 await confirmDialog().waitFor({state:'visible'});
 await shot('confirm-dialog',{restore:DESKTOP});
 await confirmWith(setup.password);
 await waitNotice('协助方密钥已添加。');
 await until(async()=>await rowCount(helperTable())===baseKeys+1&&await rowCount(changeTable())===baseChanges+1,'helper added');
 expect(await raw.getByLabel('名称',{exact:true}).inputValue()===''&&await raw.getByLabel('SSH 公钥（一行）',{exact:true}).inputValue()==='','add form not cleared');
 const syntheticRow=()=>helperTable().locator('tbody').getByRole('row').filter({hasText:syntheticName});
 const keySearch=raw.getByLabel('搜索名称或公钥指纹');
 await keySearch.fill(syntheticName.toUpperCase());
 expect(await rowCount(helperTable())===1,'name filter failed');
 await keySearch.fill(await text(syntheticRow().getByRole('cell').nth(1)));
 await statusFilter('已停用').click();
 expect(await rowCount(helperTable())===0,'disabled filter includes an enabled key');
 await statusFilter('已启用').click();
 expect(await syntheticRow().count()===1,'fingerprint and status filter failed');
 await keySearch.clear();
 await statusFilter('全部').click();
 // Esc cancels the dialog, changes nothing and drops the typed password.
 await button('停用',syntheticRow()).click();
 const dialogPassword=confirmDialog().getByLabel('当前密码',{exact:true});
 await dialogPassword.fill('synthetic-typed-then-cancelled');await raw.keyboard.press('Escape');
 await confirmDialog().waitFor({state:'hidden'});await waitNotice('已取消修改。');
 await button('停用',syntheticRow()).click();await confirmDialog().waitFor({state:'visible'});
 expect(await dialogPassword.inputValue()==='','cancelled dialog password survived');
 await until(async()=>await raw.evaluate(()=>document.activeElement?.closest('[role=dialog]')!==null&&document.activeElement.type==='password'),'dialog focus on its password field',3000);
 // Focus stays inside the modal: Tab cycles through its controls only.
 const trapped=[];
 for(let i=0;i<6;i++){await raw.keyboard.press('Tab');try{await until(async()=>await raw.evaluate(()=>document.activeElement?.closest('[role=dialog]')!==null),'focus',1000);trapped.push(await raw.evaluate(()=>document.activeElement.textContent.trim()||document.activeElement.type))}catch{throw new Error('dialog focus not trapped: '+await raw.evaluate(()=>{const e=document.activeElement;return e.tagName+' '+(e.getAttribute('data-base-ui-focus-guard')!==null?'guard ':'')+e.textContent.trim().slice(0,20)}))}}
 expect(new Set(trapped).size>=3,'dialog Tab cycle too short');
 await button('取消',confirmDialog()).click();await confirmDialog().waitFor({state:'hidden'});await waitNotice('已取消修改。');
 checks.confirm_cancel=true;
 stage="confirm-reset";
 // FR-068: a real 401 that arrives while the dialog is open closes it from
 // outside (resetLogin). The pending confirmation resolves as a cancel, no
 // mutation is sent, and the typed password does not reach the next request.
 // A held 刷新 (/api/helpers) request is released after the cookie is gone.
 const mutations=[];
 const onMutation=(request)=>{const pathname=new URL(request.url()).pathname;if(request.method()!=='GET'&&['/api/helpers','/api/switches'].includes(pathname))mutations.push(request.method()+' '+pathname)};
 raw.on('request',onMutation);
 const changesBeforeReset=await rowCount(changeTable());
 await raw.evaluate(()=>{window.__p07.helpersHeld=new Promise(resolve=>{window.__p07.releaseHelpers=resolve})});
 await button('刷新').click();
 await until(async()=>await raw.evaluate(()=>window.__p07.helpersWaiting===true),'helpers refresh held',3000);
 await button('停用',syntheticRow()).click();await confirmDialog().waitFor({state:'visible'});
 await dialogPassword.fill('synthetic-typed-then-reset');
 await ctx.clearCookies();
 await raw.evaluate(()=>{const release=window.__p07.releaseHelpers;window.__p07.helpersHeld=null;window.__p07.releaseHelpers=null;release()});
 await loginHeading().waitFor({state:'visible',timeout:8000});await confirmDialog().waitFor({state:'hidden'});
 // The cancelled confirmation may replace the 401 notice; either is honest.
 await until(async()=>['登录已失效，请重新登录。','已取消修改。'].includes(await text(notice().locator('p'))),'notice after 401 reset');
 await login(setup.password);
 await openView('协助方密钥');
 await until(async()=>(await text(raw.locator('main p[role=status]').first())).startsWith('已登记')&&await syntheticRow().count()===1,'helpers reloaded');
 await button('停用',syntheticRow()).click();await confirmDialog().waitFor({state:'visible'});
 expect(await dialogPassword.inputValue()==='','confirm dialog password survived a 401 reset');
 await button('取消',confirmDialog()).click();await confirmDialog().waitFor({state:'hidden'});await waitNotice('已取消修改。');
 raw.off('request',onMutation);
 expect(mutations.length===0,'mutation sent after a 401 reset: '+mutations.join(','));
 expect(await rowCount(changeTable())===changesBeforeReset,'keys changed after a 401 reset');
 checks.confirm_reset_cleared=true;
 await button('停用',syntheticRow()).click();await confirmWith("synthetic-wrong-password-012345");
 await waitNotice('当前密码不正确，未做任何修改。');
 expect(await rowCount(changeTable())===baseChanges+1,'wrong password changed keys');
 await button('停用',syntheticRow()).click();await confirmWith(setup.password);
 await waitNotice('密钥已停用，现有连接已断开。');
 await until(async()=>(await text(syntheticRow().getByRole('cell').nth(2)))==='已停用'&&await rowCount(changeTable())===baseChanges+2,'disabled state shown');
 await button('删除',syntheticRow()).click();await confirmWith(setup.password);
 await waitNotice('密钥已删除，现有连接已断开。');
 await until(async()=>await rowCount(helperTable())===baseKeys&&await rowCount(changeTable())===baseChanges+3,'helper deleted');
 checks.helpers=true;
 cases.keyboard=true;
 const showHelpers=()=>raw.getByRole('switch',{name:'向用户展示协助方名单'});
 const requireInvitation=()=>raw.getByRole('switch',{name:'注册需要邀请'});
 for(const enabled of [true,false]){await showHelpers().click();expect(await showHelpers().getAttribute('aria-checked')===String(enabled),'switch did not toggle');await raw.getByRole('button',{name:/^保存访问设置\s*（有未保存的修改）$/}).click();await confirmWith(setup.password);await waitNotice('访问设置已保存。');}
 expect(await requireInvitation().getAttribute('aria-checked')==='false'&&await showHelpers().getAttribute('aria-checked')==='false','switch defaults not restored');
 checks.switches=true;
 await shot('helpers-changes');
 await openView('在线协助');
 await until(async()=>{const value=await text(raw.locator('dt',{hasText:'协助方密钥上次变更'}).locator('xpath=following-sibling::dd[1]'));return value&&!['—','尚无变更','未知'].includes(value)},'last key change shown');
 stage="config";
 await openView('平台设置');
 const loginLimit=raw.getByLabel('登录次数',{exact:true});
 await until(async()=>await loginLimit.inputValue()!=='','settings loaded');
 await shot('settings');
 const noticeZh=raw.getByLabel('中文',{exact:true});
 const savedZh=await noticeZh.inputValue();
 await noticeZh.fill('字'.repeat(201));
 await button('保存设置').click();
 expect(await noticeZh.getAttribute('aria-invalid')==='true'&&await noticeZh.evaluate(el=>document.activeElement===el),'long notice error was not focused');
 await noticeZh.fill(savedZh);
 await raw.getByRole('combobox',{name:'界面语言'}).click();
 await raw.getByRole('option',{name:'English',exact:true}).click();
 expect((await text(raw.getByRole('combobox',{name:'界面语言'}))).includes('English'),'select value not applied');
 expect(await visible(raw.getByText('有未保存的修改',{exact:true})),'dirty settings not signalled');
 await button('保存设置').click();await waitNotice('设置已保存。');
 await until(async()=>(await text(raw.locator('dt',{hasText:'界面语言'}).locator('xpath=following-sibling::dd[2]'))).startsWith('English'),'persisted language shown');
 await shot('settings-saved');
 await button('取消修改').click();await waitNotice('已重新加载设置。');
 cases.config=true;
 stage="totp";
 // FR-061 optional TOTP: enable with password+code, two-step login, disable.
 // The synthetic fixture secret is computed locally and never logged; it is
 // masked in screenshots.
 await openView('两步验证');
 await until(async()=>(await text(raw.locator('main p[role=status]').first()))==='尚未开启，当前仅使用密码登录。','TOTP off');
 await shot('totp-off');
 await button('生成密钥').click();
 const secretBox=(label)=>raw.locator('dt',{hasText:label}).locator('xpath=following-sibling::dd[1]').locator('code');
 await secretBox('密钥（base32）').waitFor({state:'visible'});
 const totpSecret=await text(secretBox('密钥（base32）'));
 expect(/^[A-Z2-7]{32}$/.test(totpSecret) && (await text(secretBox('otpauth 文本'))).startsWith("otpauth://totp/"),"TOTP enrollment text missing");
 await shot('totp-secret',{mask:[raw.locator('main dd code')]});
 let totpStep=nowStep();
 await raw.getByLabel('当前密码',{exact:true}).fill(setup.password);await raw.getByLabel('动态码',{exact:true}).fill(totpCode(totpSecret,totpStep));
 await button('确认开启').click();
 await loginHeading().waitFor({state:'visible'});await waitNotice('两步验证已开启，请用密码和动态码重新登录。');
 expect(await visible(raw.getByLabel('动态码',{exact:true})),"TOTP login code field not shown");
 await shot('login-code');
 totpStep=await afterStep(totpStep);
 await login(setup.password,totpCode(totpSecret,totpStep));
 await openView('两步验证');
 await until(async()=>(await text(raw.locator('main p[role=status]').first()))==='已开启，登录时需要密码和动态码。','TOTP on');
 await shot('totp-on');
 totpStep=await afterStep(totpStep);
 await raw.getByLabel('当前密码',{exact:true}).fill(setup.password);await raw.getByLabel('动态码',{exact:true}).fill(totpCode(totpSecret,totpStep));
 await button('关闭两步验证').click();
 await loginHeading().waitFor({state:'visible'});await waitNotice('两步验证已关闭，请重新登录。');
 expect(!await visible(raw.getByLabel('动态码',{exact:true})),'code field still required after disable');
 await login(setup.password);
 checks.totp=true;
 stage="unauthorized";
 // A real 401: the session cookie disappears; the next 2 s poll returns to login.
 await ctx.clearCookies();
 await loginHeading().waitFor({state:'visible',timeout:8000});await waitNotice('登录已失效，请重新登录。');
 expect(await raw.getByLabel('管理员密码',{exact:true}).inputValue()==='','login field not empty after 401');
 expect(!await visible(raw.getByRole('table')),'session state survived 401');
 checks.unauthorized=true;
 await login(setup.password);
 stage="password";
 await openView('修改密码');
 await shot('password');
 const fields=['当前密码','新密码','确认新密码'].map(label=>raw.getByLabel(label,{exact:true}));
 await fields[0].fill(setup.password);await fields[1].fill('synthetic-replacement-password-012345');await fields[2].fill('synthetic-mismatch-password-012345');
 await button('保存密码').click();await raw.getByRole('alert').filter({hasText:'两次密码不一致，请重新输入。'}).waitFor({state:'visible'});
 for(const field of fields) expect(await field.inputValue()==='','password field not cleared after submit');
 checks.password_cleared=true;
 await fields[0].fill(setup.password);await fields[1].fill('synthetic-replacement-password-012345');await fields[2].fill('synthetic-replacement-password-012345');
 await button('保存密码').click();
 await loginHeading().waitFor({state:'visible'});await waitNotice('密码已修改，请重新登录。');cases.password=true;
 const stopped = await raw.evaluate(() => window.__p07.statusCount);await sleep(2300);const later=await raw.evaluate(() => window.__p07.statusCount);cases.poll_stop=stopped===later;
 stage="logout";
 await login('synthetic-replacement-password-012345');
 await button('退出登录').click();
 await loginHeading().waitFor({state:'visible'});await waitNotice('已退出登录。');
 expect(!await visible(raw.getByRole('table'))&&await raw.getByLabel('管理员密码',{exact:true}).inputValue()==='','state survived logout');
 checks.logout=true;
 stage="review";
 cases.responsive=layout.length>0&&layout.every(entry=>!entry.overflow);
 checks.screenshots=layout.length===shotIndex*2;
 await privateJSON(path.join(output,'layout-review.json'),layout);
 const csp=await raw.evaluate(()=>window.__csp);
 checks.csp=csp.length===0&&violations.length===0;
 checks.page_errors=!events.some(event=>event.exception);
 if(!checks.csp||!checks.page_errors) await privateJSON(path.join(output,'csp-violations.json'),{csp,console:violations,exceptions:events.filter(event=>event.exception)});
 expect(checks.csp,'CSP violation observed');expect(checks.page_errors,'page error observed');
 expect(cases.responsive,'horizontal overflow observed');
 expect(required.every((name)=>cases[name]===true),"incomplete browser observations");
 expect(requiredChecks.every((name)=>checks[name]===true),"incomplete P10 checks");
 const result={schema_version:1,backend:backends[browserName],passed:true,nonce:setup.nonce,source_hash:setup.source_hash,binary_hash:setup.binary_hash,pid:setup.pid,wave_id:wave,asset_hashes:assetHashes,cases,p10_checks:checks,browser_version:browserName+' '+(browser?.version()||'unknown'),node_version:process.version};
 await privateJSON(path.join(output,'portable-result.json'),result);console.log('P08_PORTABLE_RESULT '+JSON.stringify(result));
} catch(error) {
 let csp=[];try{csp=await raw.evaluate(()=>window.__csp)}catch{}
 await privateJSON(path.join(output,'portable-failure.json'),{stage,classification:'required-action-failed',message:String(error.message).split('\n')[0].slice(0,300),csp,console:violations,exceptions:events.filter(event=>event.exception).slice(0,10)});
 try{if(raw)await raw.screenshot({path:path.join(output,'screenshots','failure.png'),fullPage:true,mask:[raw.locator('main dd code')]})}catch{}
 process.exitCode=1;
} finally {if(originalClipboard!==undefined && raw){try{await raw.evaluate(value=>navigator.clipboard.writeText(value),originalClipboard)}catch{process.exitCode=1}originalClipboard=undefined;}if(ctx)await ctx.close();if(browser&&browserName!=='firefox')await browser.close();await fs.rm(path.join(output,'profile'),{recursive:true,force:true});}
