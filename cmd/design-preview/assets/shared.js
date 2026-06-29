export function toast(message){const el=document.querySelector('#toast');el.textContent=message;clearTimeout(toast.timer);toast.timer=setTimeout(()=>el.textContent='',3600)}
export function number(n,d=1){return n.toLocaleString('en-US',{minimumFractionDigits:d,maximumFractionDigits:d})}
export function icon(kind){const paths={file:'M4 2h5l3 3v9H4zM9 2v4h3',folder:'M2 4h5l1.5 2H14v7H2z',upload:'M8 11V2M5 5l3-3 3 3M3 10v4h10v-4',download:'M8 2v9M5 8l3 3 3-3M3 12v2h10v-2'};return `<svg class="icon" viewBox="0 0 16 16" aria-hidden="true"><path d="${paths[kind]||paths.file}"/></svg>`}
export function sparkPoints(values,width=440,height=84,scale=5){return values.map((v,i)=>`${(i/(values.length-1)*width).toFixed(1)},${(height-8-Math.min(v/scale,1)*(height-16)).toFixed(1)}`).join(' ')}
