// Executed directly by ego-browser nodejs on stdin. Node remains a QA tool only.
const fs = await import("node:fs/promises");
const http = await import("node:http");
const path = await import("node:path");
const context = typeof p07Context === "undefined" ? {} : p07Context;
const output = context.output;
const controlPath = context.control_socket;
const stateDir = context.state_dir || output;
const wave = context.wave_id;
let task, page, setup, originalClipboard, stage = "setup";
const fixtureErrors=new Set(["target transport unavailable","hello failed","challenge failed","challenge invalid","recovery encoding failed","local invitation failed","proof failed","registration failed","accept invalid","metadata failed","controller transport failed","controller SSH failed","controller action deadline failed","real stream open failed","open acknowledgement failed","controller stream failed","controller DATA failed","controller write failed","target DATA failed","target DATA observation failed","fixture traffic read failed","fixture traffic frame invalid","invalid fixture heartbeat","fixture heartbeat encoding failed","fixture heartbeat response failed","fixture heartbeat budget exceeded"]);
const cases = {};
const assetHashes = {};
const required = ["tls","login","unauthenticated","csrf","cross_origin","empty","dynamic","traffic","stale","reconnect","privacy","storage","selection_copy","keyboard","config","password","poll_stop","responsive","mobile_scroll","timeout_stale"];
async function control(route) {
  return await new Promise((resolve,reject) => {
    const request = http.request({socketPath:controlPath,path:route,method:"POST",timeout:10000},(response) => {
      let data = "";
      response.on("data",(chunk) => { data += chunk; if (data.length > 65536) request.destroy(new Error("control bound")); });
      response.on("end",() => { try { if (response.statusCode !== 200) {const reason=JSON.parse(data)?.error;throw new Error(fixtureErrors.has(reason)?reason:"fixture control rejected");} resolve(JSON.parse(data)); } catch (error) { reject(error); } });
    });
    request.on("timeout",() => request.destroy(new Error("control deadline")));
    request.on("error",reject); request.end();
  });
}
const privateJSON = async (file,value) => { await fs.writeFile(file,JSON.stringify(value),{mode:0o600}); await fs.chmod(file,0o600); };
function expect(value,reason) { if (!value) throw new Error(reason); }
async function handoff(reason) {
  await task.handOff();
  await privateJSON(path.join(output,"handoff.json"),{reason,origin:setup.origin,space_id:task.spaceId,nonce:setup.nonce,pid:setup.pid,source_hash:setup.source_hash});
  const until = Date.now()+390000;
  while (Date.now() < until) {
    try {
      const confirmation = JSON.parse(await fs.readFile(path.join(output,"resume.json"),"utf8"));
      if (confirmation.nonce === setup.nonce && confirmation.user_confirmed === true) { task = await takeOverTaskSpace(task.spaceId); page = task.page("p1"); return; }
    } catch {}
    await new Promise((resolve) => setTimeout(resolve,500));
  }
  throw new Error(reason);
}
async function readClipboard() {
  const observed = await page.evaluate(async () => {
    try { return {ok:true,value:await navigator.clipboard.readText()}; }
    catch (error) {
      const message=String(error?.message||"");
      return {ok:false,name:["NotAllowedError","SecurityError","NotFoundError"].includes(error?.name)?error.name:"BrowserError",classification:/focus/i.test(message)?"document-focus":/permission|denied|allowed/i.test(message)?"permission-policy":"unclassified-read-rejection",document_focused:document.hasFocus(),visibility:document.visibilityState};
    }
  });
  if (!observed.ok) {
    await privateJSON(path.join(output,"clipboard-diagnostic.json"),observed);
    throw new Error("clipboard read rejected");
  }
  return observed.value;
}
async function privateScan() {
  const sentinels = (await control("/sentinels")).secrets.filter((value) => value !== setup.password);
  const inspection = await page.evaluate(() => {
    const storage = [];
    for (const store of [localStorage,sessionStorage]) for (let i=0;i<store.length;i++) { const key=store.key(i); storage.push(key,store.getItem(key)); }
    // The product adds no globals, no session storage and no route-bearing state.
    const globals = Object.keys(window).filter((key) => /^syt|session|route|grant|command|hostpin/i.test(key)).map((key) => String(window[key]));
    return {markup:document.documentElement.outerHTML,values:[...document.querySelectorAll("input")].map((input) => input.value),storage,globals};
  });
  const responses=await page.evaluate(() => window.__p07.responses);
  const text = JSON.stringify([inspection,responses]);
  expect(!sentinels.some((secret) => text.includes(secret)),"forbidden DOM or JS value");
  expect(inspection.storage.length === 0,"unexpected browser storage");
  cases.privacy = true; cases.storage = true;
  const status = await page.fetch("/api/session-status",{timeout:10000});
  expect(status.ok && !sentinels.some((secret) => status.body.includes(secret)),"forbidden response value");
  const parsed = JSON.parse(status.body);
  const keys = ["display_id","version","os","arch","state","target_channels","relay_streams","status_stale","rx_bytes","tx_bytes"].sort();
  expect(parsed.every((row) => JSON.stringify(Object.keys(row).sort())===JSON.stringify(keys)),"non-closed DTO");
  const events = await page.events();
  const observations = events.filter((event) => /console|exception/i.test(JSON.stringify(event))).slice(0,200);
  expect(!sentinels.some((secret) => JSON.stringify(observations).includes(secret)),"forbidden console value");
}
async function setMetrics(width,height,mobile) {
  await page.cdp("Emulation.setDeviceMetricsOverride",{width,height,deviceScaleFactor:1,mobile});
  await page.waitForFunction(({width,height})=>innerWidth===width && innerHeight===height && devicePixelRatio===1,{width,height},{timeout:5000});
}
// P10 React UI: elements are found by role, accessible name, label and visible
// text. Ego accepts loc=role:...[name='...'] for actions; reads use these
// in-page queries over the same semantics (no build-internal ids).
async function installQueries() {
  await page.evaluate(() => {
    const norm=(s)=>(s||"").replace(/\s+/g," ").trim();
    const shown=(e)=>!!e&&e.getClientRects().length>0&&getComputedStyle(e).visibility!=="hidden";
    const table=(label)=>document.querySelector(`table[aria-label="${label}"]`);
    const rows=(label)=>{const t=table(label);return t&&shown(t)?[...t.tBodies[0].rows]:[];};
    window.__p10q={
      h1:()=>[...document.querySelectorAll("h1")].filter(shown).map((h)=>norm(h.textContent)),
      notice:()=>{const close=[...document.querySelectorAll("[role=status] button")].find((b)=>norm(b.textContent)==="关闭提示");return close?norm(close.closest("[role=status]").querySelector("p")?.textContent):"";},
      rows:(label)=>rows(label).length,
      cell:(label,row,col)=>norm(rows(label)[row]?.cells[col]?.textContent),
      rowIndex:(label,text)=>rows(label).findIndex((row)=>norm(row.textContent).includes(text)),
      bytes:()=>rows("协助会话状态表格")[0]?.cells[4]?.querySelector("[aria-label]")?.getAttribute("aria-label")||"",
      field:(label)=>{const element=[...document.querySelectorAll("label")].filter(shown).find((l)=>norm(l.textContent)===label);return element?.htmlFor&&document.getElementById(element.htmlFor)?element.htmlFor:"";},
      value:(label)=>{const element=[...document.querySelectorAll("label")].filter(shown).find((l)=>norm(l.textContent)===label);return element?.htmlFor?document.getElementById(element.htmlFor)?.value??null:null;},
      stateText:()=>norm(document.querySelector("main p[role=status]")?.textContent),
      stat:(label)=>{const p=[...document.querySelectorAll("main p")].find((p)=>norm(p.textContent)===label);return norm(p?.nextElementSibling?.textContent);},
      detail:(term,index=0)=>{let node=[...document.querySelectorAll("main dt")].find((dt)=>norm(dt.textContent)===term);for(let i=0;i<=index&&node;i++)node=node.nextElementSibling;return norm(node?.textContent);},
      checked:(name)=>{const s=[...document.querySelectorAll("[role=switch]")].find((e)=>norm(document.getElementById(e.getAttribute("aria-labelledby"))?.textContent)===name);return s?.getAttribute("aria-checked");},
      heading:(name)=>[...document.querySelectorAll("h1,h2")].some((h)=>shown(h)&&norm(h.textContent)===name),
      dialog:()=>[...document.querySelectorAll("[role=dialog]")].some(shown),
    };
  });
}
const role=(kind,name)=>`loc=role:${kind}[name='${name}']`;
async function field(label) {
  const id=await page.evaluate((label)=>window.__p10q.field(label),label);
  expect(id,"labelled control missing");
  return `loc=css:[id="${id}"]`;
}
async function waitHeading(name,timeout=12000) { await page.waitForFunction((name)=>window.__p10q.h1().includes(name),name,{timeout}); }
async function waitNotice(message,timeout=12000) { await page.waitForFunction((message)=>window.__p10q.notice()===message,message,{timeout}); }
const pageTitles={"在线协助":"在线协助","协助方密钥":"协助方密钥","平台设置":"平台设置","两步验证":"两步验证","修改密码":"修改管理员密码"};
async function openView(label) {
  const narrow=await page.evaluate(()=>innerWidth<=850);
  if(narrow) { await page.click(role("button","打开导航"),{label:"open navigation drawer"}); await page.waitForFunction(()=>window.__p10q.dialog(),undefined,{timeout:5000}); }
  await page.click(role("button",label),{label:"open management section"});
  await waitHeading(pageTitles[label]);
}
async function login(password,code) {
  await waitHeading("登录管理后台");
  await page.fill(await field("管理员密码"),password);
  if(code!==undefined) await page.fill(await field("动态码"),code);
  await page.click(role("button","登录"),{label:"submit admin login"});
  await waitHeading("在线协助");
}
async function confirmWith(password,submit="确认") {
  await page.waitForFunction(()=>window.__p10q.dialog(),undefined,{timeout:10000});
  expect(await page.evaluate(()=>window.__p10q.value("当前密码"))==="","confirm dialog password not cleared");
  await page.fill(await field("当前密码"),password);
  await page.click(role("button",submit),{label:"confirm with current password"});
  await page.waitForFunction(()=>!window.__p10q.dialog(),undefined,{timeout:10000});
}
const sessions="协助会话状态表格", helpersTable="协助方密钥表格", changesTable="密钥变更记录";
const cell=(row,col)=>page.evaluate(({row,col})=>window.__p10q.cell("协助会话状态表格",row,col),{row,col});
const totpCode=(HMAC,secret,step)=>{const alphabet="ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";let bits="";for(const c of secret)bits+=alphabet.indexOf(c).toString(2).padStart(5,"0");const key=Buffer.alloc(Math.floor(bits.length/8));for(let i=0;i<key.length;i++)key[i]=parseInt(bits.slice(i*8,i*8+8),2);const msg=Buffer.alloc(8);msg.writeBigUInt64BE(BigInt(step));const mac=HMAC("sha1",key).update(msg).digest();const o=mac[19]&15;return String((mac.readUInt32BE(o)&0x7fffffff)%1000000).padStart(6,"0");};
try {
  expect(output && wave && controlPath,"verification context missing");
  setup = await control("/setup");
  let saved;
  try { saved = JSON.parse(await fs.readFile(path.join(stateDir,"task-space.json"),"utf8")); } catch {}
  task = saved && context.resume_authorized === true ? await takeOverTaskSpace(saved.space_id) : await taskSpace(saved?.space_id ?? "P07 production admin privacy QA");
  page = task.page("p1");
  await page.cdp("Page.bringToFront");
  await setMetrics(1280,900,false);
  await page.cdp("Network.enable");
  // Installed before any product script; a CSP violation anywhere fails the run.
  await page.cdp("Page.addScriptToEvaluateOnNewDocument",{source:"window.__csp=[];document.addEventListener('securitypolicyviolation',function(e){window.__csp.push({directive:e.effectiveDirective||e.violatedDirective,blocked:String(e.blockedURI).slice(0,80)})});"});
  await privateJSON(path.join(stateDir,"task-space.json"),{space_id:task.spaceId});
  const loginReady=()=>page.waitForFunction(()=>[...document.querySelectorAll("h1")].some((h)=>h.textContent.trim()==="登录管理后台"),undefined,{timeout:5000});
  try { await page.goto(setup.origin,{timeout:10000,waitUntil:"load"}); await loginReady(); }
  catch (error) {
    let observation = String(error?.message || "");
    try { observation += "\n"+String(await page.snapshot()); } catch {}
    const code = observation.match(/(?:NET::)?ERR_[A-Z_]+/)?.[0] || "BROWSER_ACCESS_FAILED";
    await privateJSON(path.join(output,"navigation-diagnostic.json"),{code,origin:setup.origin,space_id:task.spaceId});
    if (/ERR_SSL_|ERR_CONNECTION_|ERR_TIMED_OUT|ERR_NAME_/.test(observation)) throw new Error("browser TLS or network protocol failed");
    if (!/ERR_CERT_|certificate|Your connection is not private|您的连接不是私密|连接并非私密/i.test(observation)) throw new Error("browser page access failed");
    await handoff("browser certificate trust requires user action");
    await page.goto(setup.origin,{timeout:10000,waitUntil:"load"}); await loginReady();
  }
  const url = await page.url(); expect(url === setup.origin+"/","HTTPS origin mismatch"); cases.tls = true;
  await installQueries();
  stage="initial-load";
  const routes=Object.keys(setup.asset_hashes).sort();
  const readiness=await page.evaluate(()=>({ready:document.readyState,focused:document.hasFocus(),resources:performance.getEntriesByType("resource").filter(resource=>new URL(resource.name).pathname.startsWith("/assets/")).map(resource=>({path:new URL(resource.name).pathname,decoded_bytes:resource.decodedBodySize}))}));
  await privateJSON(path.join(output,"initial-load.json"),readiness);
  expect(routes.filter(route=>route!=="/").every(route=>readiness.resources.some(resource=>resource.path===route)),"page did not load the committed bundle");
  stage="public-assets";
  // The served set is "/" plus every /assets/* file of the committed build.
  for(const route of routes){const hash=await page.evaluate(async route=>{const response=await fetch(route,{cache:"no-store"});if(!response.ok)return "";return [...new Uint8Array(await crypto.subtle.digest("SHA-256",await response.arrayBuffer()))].map(byte=>byte.toString(16).padStart(2,"0")).join("")},route);expect(hash===setup.asset_hashes[route],"served asset hash mismatch");assetHashes[route]=hash;}
  await page.cdp("egoAutomated.disable"); await page.cdp("Runtime.enable"); await page.cdp("Network.enable");
  await page.evaluate(() => { const original=window.fetch; window.__p07={statusCount:0,responses:[],stall:false}; window.fetch=async (...args)=>{ const url=String(args[0]); if(url==="/api/session-status") { window.__p07.statusCount++; if(window.__p07.stall) return await new Promise((resolve,reject)=>{ args[1].signal.addEventListener("abort",()=>reject(new DOMException("aborted","AbortError")),{once:true}); }); } const response=await original(...args); if(["/api/session-status","/api/config","/api/helpers"].includes(url)&&window.__p07.responses.length<100){window.__p07.responses.push(await response.clone().text());} return response; }; });
  const initialSnapshot = await page.snapshot();
  expect(String(initialSnapshot).includes("登录"),"observed login selector missing");
  const unauthenticated = await page.fetch("/api/session-status",{timeout:10000}); expect(unauthenticated.status === 401,"unauthenticated status exposed"); cases.unauthenticated = true;
  stage="login";
  await page.cdp("Page.bringToFront");
  // A wrong password is rejected and the field is empty right after submit.
  await page.fill(await field("管理员密码"),"synthetic-wrong-password-012345"); await page.press(await field("管理员密码"),"Enter");
  await page.waitForFunction(() => document.querySelector('main [role="alert"]')?.textContent==="密码不正确，请重新输入。",undefined,{timeout:10000});
  expect(await page.evaluate(()=>window.__p10q.value("管理员密码"))==="","login password not cleared after submit");
  await page.fill(await field("管理员密码"),setup.password); await page.press(await field("管理员密码"),"Enter");
  await waitHeading("在线协助"); await page.waitForFunction(() => window.__p10q.stat("当前在线") === "0",undefined,{timeout:10000}); cases.login = true;
  cases.empty = await page.evaluate(() => window.__p10q.heading("当前没有协助会话"));
  stage="csrf";
  const csrf = await page.fetch("/api/logout",{method:"POST",headers:{"Content-Type":"application/json"},body:"{}",timeout:10000}); expect(csrf.status===403,"missing CSRF accepted"); cases.csrf = true;
  // Browsers protect Origin. A request with a cross-origin context is checked by
  // the fixture's real server request, alongside browser cookie enforcement.
  stage="boundaries";
  const cross = await control("/boundaries"); expect(cross.cross_origin && cross.forwarded && cross.unknown && cross.wss_origin,"server boundaries"); cases.cross_origin = true;
  stage="activate";
  await control("/activate");
  stage="dynamic-status";
  await page.waitForFunction(() => window.__p10q.rows("协助会话状态表格")===1 && window.__p10q.cell("协助会话状态表格",0,2)==="7",undefined,{timeout:12000}); cases.dynamic = true;
  stage="timeout-status";
  await page.evaluate(() => { window.__p07.stall=true; });
  await page.waitForFunction(() => window.__p10q.cell("协助会话状态表格",0,2)==="未知",undefined,{timeout:8000});
  await page.waitForFunction(() => window.__p10q.notice().includes("超时"),undefined,{timeout:14000}); cases.timeout_stale=true;
  stage="restore-views";
  await page.evaluate(() => { window.__p07.stall=false; }); await openView("平台设置"); await openView("在线协助");
  stage="traffic-control";
  await control("/traffic");
  stage="traffic-status";
  await page.waitForFunction(() => {const value=window.__p10q.bytes();return value && !value.includes("RX 0 B") && !value.includes("TX 0 B");},undefined,{timeout:12000}); cases.traffic = true;
  stage="stale-status";
  await page.waitForFunction(() => window.__p10q.cell("协助会话状态表格",0,2)==="未知",undefined,{timeout:10000}); cases.stale = true;
  stage="disconnect";
  await control("/disconnect");await page.waitForFunction(() => window.__p10q.cell("协助会话状态表格",0,1)==="断开",undefined,{timeout:12000});
  stage="reconnect";
  await control("/reconnect");await page.waitForFunction(() => window.__p10q.cell("协助会话状态表格",0,1)==="在线",undefined,{timeout:12000});cases.reconnect=true;
  stage="privacy";
  await privateScan();
  await page.click(role("button","暂停更新"),{label:"pause updates for inspection"});
  await setMetrics(1280,900,false);
  if(context.capture_screenshots!==false) await page.screenshot({path:path.join(output,"desktop.png"),fullPage:true});
  stage="mobile-layout";
  // <=540px: labelled field blocks without horizontal scrolling; <=850px: drawer navigation.
  await setMetrics(390,844,true);
  const stacked=await page.evaluate(()=>{const table=document.querySelector('table[aria-label="协助会话状态表格"]'),frame=table.parentElement,row=table.tBodies[0].rows[0],cells=[...row.cells];return {row_display:getComputedStyle(row).display,head_hidden:table.tHead.getBoundingClientRect().height<=1,labels:cells.map(cell=>getComputedStyle(cell,"::before").content),frame_scroll:frame.scrollWidth-frame.clientWidth,cells_inside:cells.every(cell=>{const r=cell.getBoundingClientRect();return r.left>=0&&r.right<=innerWidth}),page_overflow:document.documentElement.scrollWidth>innerWidth};});
  expect(stacked.row_display==="grid"&&stacked.head_hidden&&stacked.labels.every(label=>label&&label!=="none"&&label!=="normal")&&stacked.frame_scroll<=1&&stacked.cells_inside,"mobile field blocks missing");
  cases.mobile_scroll=true;
  cases.responsive=!stacked.page_overflow;
  if(context.capture_screenshots!==false) {
    await page.screenshot({path:path.join(output,"mobile.png"),fullPage:true});
    await fs.chmod(path.join(output,"desktop.png"),0o600);await fs.chmod(path.join(output,"mobile.png"),0o600);
  }
  await openView("协助方密钥");await openView("在线协助");
  await setMetrics(1280,900,false);
  // Copy is the browser's normal text-selection action. The application has no
  // connection-copy command, clipboard template or hidden export state.
  stage="clipboard-read";
  await page.cdp("Page.bringToFront");
  await page.click(await field("搜索编号、系统、架构或版本"),{label:"focus document for clipboard"});
  try { originalClipboard = await readClipboard(); }
  catch { await handoff("clipboard access requires user action; inspect diagnostic"); await page.click(await field("搜索编号、系统、架构或版本"),{label:"focus document after handoff"}); originalClipboard = await readClipboard(); }
  stage="selection-copy";
  const display = await page.evaluate(() => {
    const span=document.querySelector('table[aria-label="协助会话状态表格"] tbody tr td span');const range=document.createRange();range.selectNodeContents(span);const selection=getSelection();selection.removeAllRanges();selection.addRange(range);return span.textContent;
  });
  await page.keyboard.press("ControlOrMeta+C");
  const copied = await readClipboard(); expect(copied===display,"native selection copy mismatch");
  await page.evaluate((value) => navigator.clipboard.writeText(value),originalClipboard); originalClipboard=undefined;cases.selection_copy=true;
  await page.evaluate(()=>getSelection().removeAllRanges());
  stage="keyboard-nav";
  // Enter on a sidebar entry opens the page, sets aria-current and moves focus into the page.
  await page.focus(role("button","协助方密钥")); await page.keyboard.press("Enter");
  await waitHeading("协助方密钥");
  expect(await page.evaluate(()=>[...document.querySelectorAll("nav button[aria-current=page]")].map(b=>b.textContent.trim()).join()==="协助方密钥" && document.activeElement?.id==="main"),"keyboard navigation state");
  await page.keyboard.press("Tab");
  expect(await page.evaluate(()=>document.activeElement?.tagName==="BUTTON"&&document.activeElement.textContent.trim()==="刷新"),"Tab order does not continue into the page");
  stage="helpers";
  // P09 helper keys: every mutation asks for the current password in a modal;
  // a wrong password changes nothing. The private half of this synthetic key was discarded.
  const syntheticHelperKey="ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIMbg+3qnn525/Ruz0zeeo1bp0QhqnMOAHiGfLKOnDvaJ synthetic-p09-helper";
  await page.waitForFunction(() => window.__p10q.stateText().startsWith("已登记"),undefined,{timeout:10000});
  const counts=()=>page.evaluate(()=>[window.__p10q.rows("协助方密钥表格"),window.__p10q.rows("密钥变更记录")]);
  const [baseKeys,baseChanges]=await counts();
  const settled=async(message,check)=>{await waitNotice(message);await page.waitForFunction((check)=>window.__p10q.rows("协助方密钥表格")===check[0]&&window.__p10q.rows("密钥变更记录")===check[1],check,{timeout:10000});};
  const rowButton=async(nth)=>{const index=await page.evaluate(()=>window.__p10q.rowIndex("协助方密钥表格","synthetic helper"));expect(index>=0,"synthetic helper row missing");return `loc=css:table[aria-label='协助方密钥表格'] tbody tr:nth-child(${index+1}) button:nth-of-type(${nth})`;};
  await page.fill(await field("名称"),"synthetic helper");await page.fill(await field("SSH 公钥（一行）"),syntheticHelperKey);
  await page.click(role("button","添加密钥"),{label:"add synthetic helper key"});await confirmWith(setup.password);
  await settled("协助方密钥已添加。",[baseKeys+1,baseChanges+1]);
  // Esc cancels the dialog, changes nothing and drops the typed password.
  await page.click(await rowButton(1),{label:"disable synthetic helper key"});
  await page.waitForFunction(()=>window.__p10q.dialog(),undefined,{timeout:10000});
  await page.fill(await field("当前密码"),"synthetic-typed-then-cancelled");await page.keyboard.press("Escape");
  await waitNotice("已取消修改。");
  await page.click(await rowButton(1),{label:"disable synthetic helper key"});await confirmWith("synthetic-wrong-password-012345");
  await settled("当前密码不正确，未做任何修改。",[baseKeys+1,baseChanges+1]);
  await page.click(await rowButton(1),{label:"disable synthetic helper key"});await confirmWith(setup.password);
  await settled("密钥已停用，现有连接已断开。",[baseKeys+1,baseChanges+2]);
  expect(await page.evaluate(() => window.__p10q.cell("协助方密钥表格",window.__p10q.rowIndex("协助方密钥表格","synthetic helper"),2)==="已停用"),"disabled state not shown");
  await page.click(await rowButton(2),{label:"delete synthetic helper key"});await confirmWith(setup.password);
  await settled("密钥已删除，现有连接已断开。",[baseKeys,baseChanges+3]);
  cases.keyboard=true;
  for(const enabled of [true,false]){await page.click(role("switch","向用户展示协助方名单"),{label:"toggle helper list switch"});expect(await page.evaluate(()=>window.__p10q.checked("向用户展示协助方名单"))===String(enabled),"switch did not toggle");await page.click("loc=role:button[name*='保存访问设置']",{label:"save helper list switch"});await confirmWith(setup.password);await waitNotice("访问设置已保存。");}
  expect(await page.evaluate(() => window.__p10q.checked("注册需要邀请")==="false" && window.__p10q.checked("向用户展示协助方名单")==="false"),"switch defaults not restored");
  await openView("在线协助");await page.waitForFunction(() => !["","—","尚无变更","未知"].includes(window.__p10q.detail("协助方密钥上次变更")),undefined,{timeout:10000});
  stage="config";
  await openView("平台设置"); await page.waitForFunction(() => window.__p10q.value("登录次数"),undefined,{timeout:10000});
  await page.click(role("combobox","界面语言"),{label:"open target language list"});await page.click(role("option","English"),{label:"choose synthetic language"});
  await page.click(role("button","保存设置"),{label:"save synthetic settings"});await waitNotice("设置已保存。");cases.config=true;
  await page.click(role("button","取消修改"),{label:"reload saved settings"});
  const HMAC=(await import("node:crypto")).createHmac;
  stage="totp";
  // FR-061 optional TOTP: enable with password+code, two-step login, disable.
  // The synthetic fixture secret is computed locally and never logged.
  const nowStep=()=>Math.floor(Date.now()/30000);
  const afterStep=async(step)=>{while(nowStep()<=step)await new Promise((resolve)=>setTimeout(resolve,250));return nowStep();};
  await openView("两步验证");await page.waitForFunction(() => window.__p10q.stateText()==="尚未开启，当前仅使用密码登录。",undefined,{timeout:10000});
  await page.click(role("button","生成密钥"),{label:"generate synthetic TOTP secret"});
  await page.waitForFunction(() => window.__p10q.detail("密钥（base32）")!=="",undefined,{timeout:10000});
  const totpSecret=await page.evaluate(() => window.__p10q.detail("密钥（base32）"));
  expect(/^[A-Z2-7]{32}$/.test(totpSecret) && await page.evaluate(() => window.__p10q.detail("otpauth 文本").startsWith("otpauth://totp/")),"TOTP enrollment text missing");
  let totpStep=nowStep();
  await page.fill(await field("当前密码"),setup.password);await page.fill(await field("动态码"),totpCode(HMAC,totpSecret,totpStep));
  await page.click(role("button","确认开启"),{label:"confirm TOTP enable"});
  await waitHeading("登录管理后台");await waitNotice("两步验证已开启，请用密码和动态码重新登录。");
  expect(await page.evaluate(() => window.__p10q.field("动态码")!==""),"TOTP login code field not shown");
  totpStep=await afterStep(totpStep);
  await login(setup.password,totpCode(HMAC,totpSecret,totpStep));
  await openView("两步验证");await page.waitForFunction(() => window.__p10q.stateText()==="已开启，登录时需要密码和动态码。",undefined,{timeout:10000});
  totpStep=await afterStep(totpStep);
  await page.fill(await field("当前密码"),setup.password);await page.fill(await field("动态码"),totpCode(HMAC,totpSecret,totpStep));
  await page.click(role("button","关闭两步验证"),{label:"confirm TOTP disable"});
  await waitHeading("登录管理后台");await waitNotice("两步验证已关闭，请重新登录。");
  await login(setup.password);
  stage="unauthorized";
  // A real 401: only this synthetic origin's session cookie is removed.
  const {cookies}=await page.cdp("Network.getCookies",{urls:[setup.origin]});
  for(const cookie of cookies) await page.cdp("Network.deleteCookies",{name:cookie.name,url:setup.origin});
  await waitHeading("登录管理后台",8000);await waitNotice("登录已失效，请重新登录。");
  expect(await page.evaluate(()=>window.__p10q.value("管理员密码")===""&&!document.querySelector("table")),"state survived 401");
  await login(setup.password);
  stage="password";
  await openView("修改密码");
  await page.fill(await field("当前密码"),setup.password);await page.fill(await field("新密码"),"synthetic-replacement-password-012345");await page.fill(await field("确认新密码"),"synthetic-mismatch-password-012345");
  await page.click(role("button","保存密码"),{label:"submit mismatched passwords"});await page.waitForFunction(() => document.querySelector('main [role="alert"]')?.textContent==="两次密码不一致，请重新输入。",undefined,{timeout:10000});
  expect(await page.evaluate(()=>["当前密码","新密码","确认新密码"].every(label=>window.__p10q.value(label)==="")),"password fields not cleared after submit");
  await page.fill(await field("当前密码"),setup.password);await page.fill(await field("新密码"),"synthetic-replacement-password-012345");await page.fill(await field("确认新密码"),"synthetic-replacement-password-012345");
  await page.click(role("button","保存密码"),{label:"change fixture password"});await waitHeading("登录管理后台");await waitNotice("密码已修改，请重新登录。");cases.password=true;
  const stopped = await page.evaluate(() => window.__p07.statusCount);await new Promise((resolve)=>setTimeout(resolve,2300));const later=await page.evaluate(() => window.__p07.statusCount);cases.poll_stop=stopped===later;
  stage="csp";
  const csp=await page.evaluate(()=>window.__csp||null);
  const cspConsole=(await page.events()).filter(event=>/content security policy/i.test(JSON.stringify(event))).length;
  if(!Array.isArray(csp)||csp.length||cspConsole) await privateJSON(path.join(output,"csp-violations.json"),{csp,console_matches:cspConsole});
  expect(Array.isArray(csp)&&csp.length===0&&cspConsole===0,"CSP violation observed");
  expect(required.every((name)=>cases[name]===true),"incomplete browser observations");
  const result={schema_version:1,mode:"live",passed:true,nonce:setup.nonce,source_hash:setup.source_hash,binary_hash:setup.binary_hash,pid:setup.pid,wave_id:wave,space_id:task.spaceId,asset_hashes:assetHashes,cases};
  // Host finishes this same TaskSpace once final behavioral and visual review is complete.
  await privateJSON(path.join(output,"browser-result.json"),result);
  console.log("P07_RESULT "+JSON.stringify(result));
} catch (error) {
  if(output) {
    const text=String(error?.message||"");
    const reason=fixtureErrors.has(text)?text:/page\.waitForFunction timed out/.test(text)?"browser condition timed out":/page\.waitForSelector timed out/.test(text)?"browser selector timed out":/fixture control rejected/.test(text)?"fixture control rejected":null;
    if(reason) await privateJSON(path.join(output,"action-boundary-error.json"),{stage,reason});
    if(page && ["dynamic-status","timeout-status","restore-views","traffic-control","traffic-status","stale-status","disconnect","reconnect"].includes(stage)) {
      try {await privateJSON(path.join(output,"status-boundary.json"),await page.evaluate(()=>({rows:window.__p10q?.rows("协助会话状态表格"),counters:window.__p10q?.bytes(),focused:document.hasFocus(),stall:window.__p07?.stall})));}catch{}
    }
  }
  if(["initial-load","public-assets"].includes(stage) && page && output) {
    try { const events=await page.events();await privateJSON(path.join(output,"asset-network-error.json"),events.filter(event=>JSON.stringify(event).includes("loadingFailed")).slice(0,20).map(event=>({method:event.method,type:event.params?.type,error:event.params?.errorText,canceled:event.params?.canceled,blocked:event.params?.blockedReason,cors:event.params?.corsErrorStatus}))); } catch {}
  }
  if(["setup","initial-load","public-assets","keyboard-nav","mobile-layout","csp"].includes(stage) && output) await privateJSON(path.join(output,"safe-action-error.json"),{stage,message:String(error?.message||"").slice(0,300)});
  if(["keyboard-nav","mobile-layout"].includes(stage) && page && output) {
    try { await privateJSON(path.join(output,"layout-diagnostic.json"),await page.evaluate(()=>({focused:document.hasFocus(),active:document.activeElement?.tagName,width:innerWidth,scroll_width:document.documentElement.scrollWidth,headings:window.__p10q?.h1()}))); } catch {}
  }
  if(output) await privateJSON(path.join(output,"failure-diagnostic.json"),{stage,name:["NotAllowedError","SecurityError","TimeoutError","Error"].includes(error?.name)?error.name:"BrowserError",classification:/copy mismatch/i.test(error?.message||"")?"native-copy-mismatch":/clipboard/i.test(error?.message||"")?"clipboard-access-rejected":/complete|incomplete/i.test(error?.message||"")?"incomplete-case-evidence":"required-action-failed"});
  if (originalClipboard!==undefined && page) { try { await page.evaluate((value)=>navigator.clipboard.writeText(value),originalClipboard); } catch {} }
  const result={schema_version:1,mode:"live",passed:false,nonce:setup?.nonce || "",source_hash:setup?.source_hash || "",binary_hash:setup?.binary_hash || "",pid:setup?.pid || 0,wave_id:wave || "",space_id:task?.spaceId || 0,asset_hashes:assetHashes,cases,reason: error.message?.includes("TLS or network protocol") ? "browser TLS or network protocol failed" : error.message?.includes("certificate") ? "certificate trust requires user action" : error.message?.includes("clipboard") ? "clipboard permission requires user action" : "browser execution or required observations failed"};
  if(output) await privateJSON(path.join(output,"browser-result.json"),result);
  console.log("P07_RESULT "+JSON.stringify(result));
  process.exitCode=1;
}
