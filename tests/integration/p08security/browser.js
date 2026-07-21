// Direct ego-browser nodejs stdin script; product bytes execute in the browser.
const fs = await import('node:fs/promises');
const setup = JSON.parse(await fs.readFile(p08SecurityInput, 'utf8'));
const expect=(ok,reason)=>{if(!ok)throw new Error(reason)};
expect(Number.isSafeInteger(setup.space_id) && setup.space_id>0 && setup.space_id<=2147483647 && /^https:\/\/127\.0\.0\.1:62836$/.test(setup.origin),'explicit approved browser identity');
const task = await taskSpace(setup.space_id);
expect(task.spaceId===setup.space_id && task.ownership==='agent','approved agent browser space binding');
const page = task.page('p1');
// Ego hides page console events from CDP until automation masking is off.
await page.cdp('egoAutomated.disable');
await page.cdp('Runtime.enable');
await page.cdp('Log.enable');
await page.goto(setup.origin,{timeout:10000,waitUntil:'load'});
await page.waitForSelector('loc=css:#login-form',{state:'visible',timeout:5000});
const snapshot=String(await page.snapshot());
expect(snapshot.includes('登录'),'real product login semantics');
await page.fill('loc=css:#login-password',setup.password);
await page.press('loc=css:#login-password','Enter');
await page.waitForSelector('loc=css:#shell',{state:'visible',timeout:10000});
await page.waitForFunction(()=>document.querySelectorAll('#sessions tr').length>0,undefined,{timeout:10000});
const observation=await page.evaluate(async()=>{
 const storage=[];for(const s of [localStorage,sessionStorage])for(let i=0;i<s.length;i++){const k=s.key(i);storage.push(k,s.getItem(k))}
 const responses=[];for(const p of ['/api/config','/api/session-status']){const r=await fetch(p,{credentials:'same-origin'});if(r.status!==200)throw new Error('actual browser API denied');responses.push(await r.text())}
 const globals=Object.keys(window).filter(k=>/^syt|route|grant|command|hostpin/i.test(k)).map(k=>String(window[k]));
 return {markup:document.documentElement.outerHTML,inputs:[...document.querySelectorAll('input')].map(e=>e.value),storage,globals,responses};
});
await page.evaluate(()=>console.log('P08_SECURITY_CONSOLE_PROBE'));
const events=await page.events();
expect(JSON.stringify(events).includes('P08_SECURITY_CONSOLE_PROBE'),'console instrumentation missing');
const consoleEvents=events.filter(e=>/console|exception/i.test(JSON.stringify(e))).slice(0,200);
const encoded=JSON.stringify([observation,consoleEvents]);
expect(observation.storage.length===0,'browser persisted storage');
expect(!setup.sentinels.some(s=>s.length>8&&encoded.includes(s)),'session secret/content exposed in actual DOM/storage/API/console');
const rows=JSON.parse(observation.responses[1]);
expect(Array.isArray(rows)&&rows.length===1,'live Docker target missing in browser API');
const keys=['display_id','version','os','arch','state','target_channels','relay_streams','status_stale','rx_bytes','tx_bytes'].sort();
expect(rows.every(r=>JSON.stringify(Object.keys(r).sort())===JSON.stringify(keys)),'browser route-bearing DTO');
await page.goto('about:blank',{timeout:10000});
// This is an intentionally reused parent-task space; its owner completes it.
console.log('P08_SECURITY_BROWSER '+JSON.stringify({schema_version:1,space_id:task.spaceId,candidate_id:setup.candidate_id,nonce:setup.nonce,origin:setup.origin,dom:true,storage:true,api:true,console:true,live_rows:rows.length}));
