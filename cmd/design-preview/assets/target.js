import {toast,number,icon,sparkPoints} from './shared.js';
const commands=[
 {time:'14:38:42',command:'Get-ComputerInfo | Select-Object WindowsProductName, OsArchitecture',state:'0',duration:'238 ms',output:'WindowsProductName    OsArchitecture\n------------------    --------------\nWindows 11 Pro        64-bit'},
 {time:'14:39:06',command:'Get-Process | Sort-Object CPU -Descending | Select-Object -First 5',state:'0',duration:'84 ms',output:'Handles    CPU(s)  ProcessName\n    438      8.42  powershell\n    226      1.06  share-your-terminal'},
 {time:'14:39:31',command:'Test-NetConnection -ComputerName example.com -Port 443',state:'0',duration:'1.2 s',output:'ComputerName     : example.com\nRemotePort       : 443\nTcpTestSucceeded : True'},
 {time:'14:40:08',command:'Get-Service -Name ExampleService',state:'1',duration:'46 ms',output:'Get-Service: Cannot find any service with service name ExampleService.'},
 {time:'14:40:26',command:'Get-ChildItem -LiteralPath .\\logs -File | Select-Object Name, Length',state:'0',duration:'32 ms',output:'Name          Length\n----          ------\nstartup.log   48128\nnetwork.log   16640'},
 {time:'14:41:03',command:'Get-Content -LiteralPath .\\logs\\startup.log -Tail 20',state:'0',duration:'28 ms',output:'[info] Startup complete\n[info] Configuration loaded\n[info] Service ready'},
 {time:'14:41:47',command:'Compress-Archive -Path .\\logs\\* -DestinationPath .\\diagnostics.zip',state:'0',duration:'2.4 s',output:'Archive completed.'}
];
const list=document.querySelector('#command-list');
function appendCommand(c){const detail=document.createElement('details');detail.className='command';detail.open=!!c.open;const summary=document.createElement('summary');const time=document.createElement('time');time.className='mono';time.textContent=c.time;const cmd=document.createElement('span');cmd.className='cmdline mono';cmd.textContent=c.command;cmd.title=c.command;const state=document.createElement('span');state.className='exit mono'+(c.state==='1'?' failed':'');state.textContent='exit '+c.state;summary.append(time,cmd,state);const result=document.createElement('div');result.className='command-output';const full=document.createElement('p');full.className='full-command mono';full.textContent=c.command;const head=document.createElement('div');head.className='output-heading';head.innerHTML=`<span>${c.state==='1'?'STDERR':'STDOUT'}</span><span>${c.duration} · exit ${c.state}</span>`;const output=document.createElement('pre');output.textContent=c.output;result.append(full,head,output);detail.append(summary,result);list.append(detail)}
const fileEvents=[
 {kind:'download',type:'transfer',name:'startup.log',desc:'从此机下载 · 已完成 · 47 KiB',time:'14:41'},
 {kind:'folder',type:'access',name:'.\\logs\\',desc:'浏览目录 · 2 个文件',time:'14:40'},
 {kind:'file',type:'access',name:'network.log',desc:'读取文件 · 16.3 KiB',time:'14:40'},
 {kind:'upload',type:'transfer',name:'diagnose.ps1',desc:'上传到此机 · 已完成 · 4.2 KiB',time:'14:39'},
 {kind:'folder',type:'access',name:'.\\Downloads\\',desc:'查询目录属性 · 成功',time:'14:38'}
];
function appendFile(e){const row=document.createElement('div');row.className='file-event';row.dataset.type=e.type;row.innerHTML=icon(e.kind);const body=document.createElement('div');const title=document.createElement('strong');title.className='mono';title.textContent=e.name;const desc=document.createElement('p');desc.textContent=e.desc;body.append(title,desc);const time=document.createElement('time');time.className='mono';time.textContent=e.time;row.append(body,time);document.querySelector('#file-list').append(row)}
// Seed enough synthetic history to make independent scrolling observable immediately.
for(let i=0;i<12;i++)appendCommand({time:`14:${String(24+i).padStart(2,'0')}:12`,command:`Get-Date -Format o # 历史示例 ${i+1}`,state:'0',duration:'12 ms',output:'Synthetic history entry.'});
commands.forEach(appendCommand);
for(let i=0;i<10;i++)appendFile({kind:'file',type:'access',name:`sample-${i+1}.log`,desc:'读取文件 · 历史示例 · 1 KiB',time:`14:${String(26+i).padStart(2,'0')}`});
[...fileEvents].reverse().forEach(appendFile);
function followHistory(scrollID,buttonID){
 const viewport=document.getElementById(scrollID),button=document.getElementById(buttonID);
 let following=true,pending=0;
 const atEnd=()=>viewport.scrollHeight-viewport.clientHeight-viewport.scrollTop<=5;
 function draw(){button.hidden=following;button.querySelector('span').textContent=pending?`回到最新 · ${pending} 条新动态`:'回到最新';button.setAttribute('aria-label',`${viewport.getAttribute('aria-label').split('，')[0]}回到最新${pending?`，${pending} 条新动态`:''}`)}
 function latest(){following=true;pending=0;viewport.scrollTop=viewport.scrollHeight;draw()}
 viewport.addEventListener('scroll',()=>{following=atEnd();if(following)pending=0;draw()},{passive:true});
 button.addEventListener('click',()=>{latest();viewport.focus({preventScroll:true})});
 viewport.addEventListener('keydown',e=>{if(e.key==='End'&&!e.shiftKey){e.preventDefault();latest()}});
 return {latest,append(action,visible=true){const stick=following;const top=viewport.scrollTop;action();let removedHeight=0;const content=viewport.firstElementChild;while(content.children.length>200){const oldest=content.firstElementChild;removedHeight+=oldest.getBoundingClientRect().height;oldest.remove()}if(stick)latest();else{viewport.scrollTop=Math.max(0,top-removedHeight);if(visible)pending=Math.min(200,pending+1);draw()}},layout(){// Expanding a row is a reading action; do not drag it out of view.
 following=atEnd();if(following)pending=0;draw();}};
}
const commandHistory=followHistory('command-scroll','command-latest');
const fileHistory=followHistory('file-scroll','file-latest');
function updateCounts(){document.querySelector('#command-count').textContent=document.querySelectorAll('.command').length;document.querySelector('#file-count').textContent=document.querySelectorAll('.file-event').length+1}
updateCounts();requestAnimationFrame(()=>{commandHistory.latest();fileHistory.latest()});
list.addEventListener('toggle',()=>commandHistory.layout(),true);
let activeFilter='all',newEvents=0;
function newActivity(){if(ended)return;newEvents++;const seconds=42*60+newEvents*6;const time=`14:${String(Math.floor(seconds/60)).padStart(2,'0')}:${String(seconds%60).padStart(2,'0')}`;
 commandHistory.append(()=>appendCommand({time,command:`Get-Date -Format o # 实时示例 ${newEvents}`,state:'0',duration:'10 ms',output:`Synthetic update ${newEvents}.`}));
 const type=newEvents%2?'transfer':'access';fileHistory.append(()=>{appendFile({kind:type==='transfer'?'download':'file',type,name:`activity-${newEvents}.log`,desc:type==='transfer'?'从此机下载 · 已完成 · 模拟数据':'读取文件 · 模拟数据',time:time.slice(0,5)});const row=document.querySelector('#file-list').lastElementChild;row.hidden=activeFilter!=='all'&&type!==activeFilter},activeFilter==='all'||type===activeFilter);
 updateCounts();
}
document.querySelector('#simulate').addEventListener('click',newActivity);
// Explicitly synthetic activity. Event updates are independent from metric sampling.
setInterval(newActivity,6000);
let expanded=false,paused=false,ended=false,tick=0;
function expand(){expanded=!expanded;document.querySelectorAll('.command').forEach(d=>d.open=expanded);document.querySelector('#expand').textContent=expanded?'全部折叠':'全部展开'}
function pause(){if(ended)return;paused=!paused;document.querySelector('#pause').textContent=paused?'继续采样':'暂停采样';document.querySelector('#sample-state').textContent=paused?'采样已暂停':'每 2 秒采样';last=performance.now()}
const baseline={tx:126.8,rx:8.6};let last=performance.now(),totalTx=baseline.tx,totalRx=baseline.rx;
let txSeries=Array.from({length:60},(_,i)=>1.5+.6*Math.sin(i*.48)+.25*Math.cos(i*.92)+(i>38?1:0));let rxSeries=Array.from({length:60},(_,i)=>(84+20*Math.sin(i*.3))/1024);
function graph(){document.querySelector('#tx-line').setAttribute('points',sparkPoints(txSeries));document.querySelector('#rx-line').setAttribute('points',sparkPoints(rxSeries))}graph();
function stop(){ended=!ended;document.body.classList.toggle('ended',ended);document.querySelector('#session-status').innerHTML=`<span class="status-dot"></span>${ended?'协助已结束':'主控已连接'}`;document.querySelector('#stop span').textContent=ended?'重新演示':'结束协助';document.querySelector('#pause').disabled=ended;document.querySelector('#simulate').disabled=ended;document.querySelector('#share').disabled=ended;document.querySelector('#sample-state').textContent=ended?'连接已停止':(paused?'采样已暂停':'每 2 秒采样');document.querySelector('#transfer-state').textContent=ended?'传输已中止':'传输中';if(ended){document.querySelector('#tx').textContent='—';document.querySelector('#rx').textContent='—';document.querySelector('#latency').textContent='—'}else{document.querySelector('#tx').textContent=number(txSeries.at(-1),2);document.querySelector('#rx').textContent=number(84+20*Math.sin(tick*.72),1);document.querySelector('#latency').textContent=String(29+Math.round(5*(1+Math.sin(tick*.64))))}last=performance.now();toast(ended?'演示会话已结束；此原型没有远程连接。':'模拟会话已重新开始。')}
document.querySelector('#expand').addEventListener('click',expand);document.querySelector('#pause').addEventListener('click',pause);document.querySelector('#stop').addEventListener('click',stop);
document.querySelectorAll('[data-filter]').forEach(button=>button.addEventListener('click',()=>{document.querySelectorAll('[data-filter]').forEach(b=>{b.classList.toggle('selected',b===button);b.setAttribute('aria-pressed',String(b===button))});activeFilter=button.dataset.filter;document.querySelectorAll('.file-event').forEach(row=>row.hidden=button.dataset.filter!=='all'&&row.dataset.type!==button.dataset.filter);document.querySelector('#transfer-card').hidden=button.dataset.filter==='access';fileHistory.latest()}));
const dialog=document.querySelector('#share-dialog');document.querySelector('#share').addEventListener('click',()=>dialog.showModal());document.querySelector('#close-share').addEventListener('click',()=>dialog.close());
document.addEventListener('keydown',e=>{if(e.ctrlKey||e.metaKey||e.altKey||['INPUT','TEXTAREA','SELECT'].includes(e.target.tagName))return;const key=e.key.toLowerCase();if(key==='q'){if(dialog.open)dialog.close();stop();return}if(dialog.open)return;if(key==='e')expand();if(key==='p')pause()});
setInterval(()=>{const now=performance.now(),dt=(now-last)/1000;last=now;if(paused||ended)return;tick++;const tx=2.7+.65*Math.sin(tick*.58),rx=84+20*Math.sin(tick*.72);totalTx+=tx*dt;totalRx+=rx*dt/1024;document.querySelector('#tx').textContent=number(tx,2);document.querySelector('#rx').textContent=number(rx,1);document.querySelector('#tx-total').textContent=number(totalTx,1)+' MiB';document.querySelector('#rx-total').textContent=number(totalRx,1)+' MiB';document.querySelector('#latency').textContent=String(29+Math.round(5*(1+Math.sin(tick*.64))));txSeries.push(tx);txSeries.shift();rxSeries.push(rx/1024);rxSeries.shift();graph();const progress=Math.min(100,68+tick*2);document.querySelector('#transfer-percent').textContent=progress+'%';document.querySelector('#progress-fill').style.transform='scaleX('+progress/100+')';document.querySelector('.progress').setAttribute('aria-valuenow',progress);document.querySelector('#transfer-size').textContent=number(64*progress/100,1)+' / 64 MiB';document.querySelector('#transfer-state').textContent=progress===100?'已完成':'传输中';const seconds=1122+tick*2;document.querySelector('#elapsed').textContent=`00:${String(Math.floor(seconds/60)).padStart(2,'0')}:${String(seconds%60).padStart(2,'0')}`},2000);
