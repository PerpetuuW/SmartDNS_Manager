'use strict';
let chartMinutes=60;
const chartData=new WeakMap();
const chartObserver=new ResizeObserver(entries=>{for(const {target} of entries)drawActivityChart(target)});
function activityGeometry(data,minutes,width,height){
 const now=Math.floor(new Date(data.now).getTime()/60000),begin=now-minutes+1,map=new Map((data.buckets||[]).map(b=>[b.minute,b]));
 const values=Array.from({length:minutes},(_,i)=>map.get(begin+i)||{total:0,cache:0,local:0,errors:0});
 const max=Math.max(1,...values.map(v=>v.total)),pad=Math.max(38,String(max).length*7+12),right=width-12,bottom=height-27,top=12;
 const x=i=>pad+i*(right-pad)/Math.max(1,minutes-1),y=v=>bottom-(bottom-top)*v/max;
 const grid=[0,.5,1].map(v=>`<line x1="${pad}" y1="${y(max*v)}" x2="${right}" y2="${y(max*v)}" class="chart-grid"/><text x="${pad-9}" y="${y(max*v)+4}" text-anchor="end">${num(Math.round(max*v))}</text>`).join('');
 const ticks=[0,Math.floor((minutes-1)/2),minutes-1].map((i,k)=>`<text x="${x(i)}" y="${height-5}" text-anchor="${k===0?'start':k===2?'end':'middle'}">${new Date((begin+i)*60000).toLocaleTimeString('ru-RU',{hour:'2-digit',minute:'2-digit'})}</text>`).join('');
 const paths=[['total','var(--accent)'],['cache','var(--indigo,#a78bfa)'],['local','var(--green)'],['errors','var(--red)']].map(([key,color])=>`<path d="${values.map((v,i)=>(i?'L':'M')+x(i).toFixed(1)+' '+y(v[key]||0).toFixed(1)).join(' ')}" stroke="${color}" fill="none" stroke-width="2" stroke-linejoin="round"/>`).join('');
 return grid+ticks+paths;
}
function drawActivityChart(host){
 const state=chartData.get(host);if(!state)return;
 const width=Math.max(200,Math.floor(host.clientWidth)),height=Math.max(120,Math.floor(host.clientHeight));
 const svg=host.querySelector('svg');svg.setAttribute('viewBox',`0 0 ${width} ${height}`);
 svg.innerHTML=activityGeometry(state.data,state.minutes,width,height);
}
function fitActivityCharts(data){
 chartObserver.disconnect();
 for(const host of document.querySelectorAll('.chart-canvas')){
  chartData.set(host,{data,minutes:Number(host.dataset.minutes)});drawActivityChart(host);chartObserver.observe(host);
 }
}
function activityChart(data,minutes=chartMinutes){
 return `<div class="chart-legend"><span class="cyan">● Все запросы</span><span class="violet">● Кэш</span><span class="green">● HOSTS</span><span class="error-text">● Ошибки</span></div><div class="chart-canvas" data-minutes="${minutes}"><svg class="activity-chart" viewBox="0 0 800 230" role="img" aria-label="Реальные DNS-запросы по минутам"></svg></div><p class="chart-caption muted">${data.total?'Показаны запросы, дошедшие до нашего движка.':'Запросов пока нет. График заполнится по мере работы DNS.'} Системный кэш роутера здесь не учитывается.</p>`
}
// Positions are decorative points on the land silhouette, in percent of the map.
const worldMapPoints=[[78.61,23],[33.61,52.67],[15.83,30],[85.69,72.33],[52.5,15.67],[49.72,51.33],
 [56.53,19.67],[36.81,11.67],[91.25,80.67],[81.81,37],[87.92,13.33],[19.03,27.67],
 [27.08,4],[93.33,14],[76.11,36],[86.94,59.33],[58.61,72],[57.92,62],[64.72,17.67],
 [34.58,65.67],[72.22,28],[65.42,40.67]]
 .map(([x,y],i)=>`<i style="--x:${x}%;--y:${y}%;--period:${(3.1+(i*37%47)/10).toFixed(1)}s;--delay:-${(i*19%67)/10}s"></i>`).join('');
function statCards(data){const count=data.paths||{},minute=Math.floor(new Date(data.now).getTime()/60000),current=(data.buckets||[]).find(b=>b.minute===minute)?.total||0;
 const errors=data.error_counts;
 const errorSummary=errors?`<span class="error-counts">
  <span>PTR ${num(errors.ptr)}</span>
  <span>DNS ${num(errors.other)}</span>
  <span>DNS-AI ${num(errors.dns_ai)}</span>
 </span>`:'SERVFAIL, REFUSED и FORMERR';
 const cacheTotal=count.cache??data.ready_cache??0;
 const readyCache=data.ready_cache??cacheTotal;
 const cards=[['В текущую минуту',num(current),'Запросов к DNS-движку','activity','cyan'],['Всего запросов',num(data.total),'С запуска DNS-процесса','globe','blue'],['Ошибки DNS',num(data.errors),errorSummary,'shield','rose'],['Средний ответ',data.total?ms(data.mean_ms):'—','HOSTS, кэш и внешние DNS','activity','green'],['Ответов из кэша',data.total?msNumber(100*cacheTotal/data.total)+'%':'—',num(cacheTotal)+' ('+num(readyCache)+' сразу) · '+num(data.shared_replies)+' общих всего · '+num(data.cache_entries)+' записей','database','violet'],['Локальные правила',num(status.domains),num(status.wildcards)+' масок · '+num(count.hosts)+' ответов HOSTS','layers','amber']];
 return `<div class="cards overview-metrics">${cards.map(([label,value,sub,i,tone])=>`<div class="card"><div><div class="label">${label}</div><div class="value">${value}</div><div class="sub">${sub}</div>${i==='globe'?'<span class="winter-tree" aria-hidden="true"></span>':''}</div><span class="metric-icon ${tone}">${icon(i)}</span>${i==='globe'?`<span class="world-map" aria-hidden="true">${worldMapPoints}</span>`:''}</div>`).join('')}</div>`}
function dashboardHosts(data){
 const enabled=status.applied_hosts_enabled;
 if(typeof enabled!=='boolean')return 'HOSTS · состояние неизвестно';
 let state='выключены';
 if(enabled){
  if(!status.dns_ok || data.offline)state='включены, DNS недоступен';
  else if(data.profile==='gateway' && data.gateway_local===false)state='пропускаются в профиле Gateway';
  else state=status.domains?'включены':'включены, активных записей нет';
 }
 if(enabled!==(cfg.hosts_enabled!==false))state+=' · ожидает применения';
 return 'HOSTS · '+state;
}
function components(data){
 const priority={active:'включён через локальный DoT',off:'выключен',fallback:'штатный DNS (резерв)',mixed:'локальный DoT и другие DNS'};
 if(status.platform==='OpenWrt') Object.assign(priority,{active:'включён через dnsmasq',mixed:'SmartDNS и штатные DNS'});
 const dot=status.dot_priority;
 const dotPort=dot!=='off' && status.dot_address?'Порт DoT · '+status.dot_address:'';
 const healthy=(data.upstreams||[]).filter(s=>s.state==='up').length;return `<div class="component-grid">${[
 ['DNS-служба',status.dns_ok?'Работает':'Проверьте DNS',status.dns_ok,'Приоритет SmartDNS · '+(priority[dot]||'состояние неизвестно'),'Адрес движка · '+status.dns_address,null,null,`<div class="service-actions">${ob('Проверить домен','tester','','small primary')}${ob('Очистить кэш DNS','flush-cache','','small')}</div>`,[dotPort,dashboardHosts(data)].filter(Boolean)],
 ['Менеджер и панель','Работает',true,'Источники, правила, обновления и диагностика','Версия '+status.version,duration(data.manager_uptime_seconds),memory(data.manager_rss_kib),`<div class="service-actions">${ob(status.dns_running===false?serviceIcon('play')+'Запустить DNS':serviceIcon('stop')+'Остановить DNS',status.dns_running===false?'start-dns':'stop-dns','',status.dns_running===false?'small dns-start':'small dns-stop')}${ob(serviceIcon('refresh')+'Перезапустить DNS','restart-dns','','small dns-restart')}</div>`],
 ['DNS-серверы',healthy+' / '+(data.upstreams||[]).length+' доступны',healthy>0,'Фоновые проверки каждые 30 секунд',status.dns_profile==='gateway'?'Cloudflare Gateway':'Обычный DNS','Основные и резервные раздельны','Проверка TLS включена',`<a class="button small" href="#profiles">Настроить серверы</a>`],
 ['Подписки HOSTS',cfg.sources.filter(s=>s.enabled).length+' включено',!status.state.last_error,'Последняя рабочая версия сохраняется при ошибке',cfg.auto_update?'Автообновление включено':'Автообновление выключено','Применено: '+date(status.state.applied),'Проверка: '+(cfg.auto_update?date(status.next_update):'выключена'),btn('Проверить подписки','check','small')]
 ].map(([name,state,ok,desc,port,up,mem,action,details=[]])=>`<section class="panel component"><div class="panel-head"><h2>${name}</h2><span class="badge ${ok?'ok':'warn'}">● ${esc(state)}</span></div><p class="muted">${esc(desc)}</p><div class="component-meta"><strong>${esc(port)}</strong>${details.map(detail=>`<span>${esc(detail)}</span>`).join('')}${up==null?'':`<span>${esc(up)}</span>`}${mem==null?'':`<span>${esc(mem)}</span>`}</div><div class="actions">${action}</div></section>`).join('')}</div>`}
let dashboardRequest=0;
async function dashboard(){
 const request=++dashboardRequest,content=$('#content');
 let data;
 try{data=await runtimeRead(10)}catch(e){
  if(page!=='home'||request!==dashboardRequest)return;
  $('#home-uptime').hidden=true;
  const alerts=content.querySelector('.dashboard-alerts');
  if(alerts){const note=document.createElement('div');note.className='note warning';note.textContent=e.message;if(alerts.textContent!==note.textContent)alerts.replaceChildren(note);return}
  content.innerHTML=`<section class="panel"><h2>Состояние DNS</h2><p class="error-text">${esc(e.message)}</p>${btn('Проверить DNS','check-dns')}</section>${components({offline:true,upstreams:[]})}`;
  return;
 }
 if(page!=='home'||request!==dashboardRequest)return;
 const uptime=$('#home-uptime'),routerSeconds=data.router_resources?.uptime_seconds;
 const uptimeParts=[];
 if(Number.isFinite(data.uptime_seconds))uptimeParts.push('DNS-служба работает '+duration(data.uptime_seconds));
 if(Number.isFinite(routerSeconds))uptimeParts.push('Роутер работает '+duration(routerSeconds));
 uptime.textContent=uptimeParts.join(' · ');
 uptime.hidden=!uptimeParts.length;
 const template=document.createElement('template');
 template.innerHTML=`${statCards(data)}<div class="dashboard-alerts">${status.state.pending?`<div class="note warning">Есть подготовленные изменения. Они ещё не применены к DNS. ${btn('Посмотреть различия','preview','small')}</div>`:''}${status.state.last_error?`<div class="note warning">${esc(status.state.last_error)}</div>`:''}</div>${components(data)}<div class="dashboard-grid"><section class="panel chart-panel"><div class="panel-head"><h2>Динамика DNS-запросов</h2><select class="compact-select" id="chart-window" aria-label="Период графика"><option value="60" ${chartMinutes===60?'selected':''}>Последний час</option><option value="1440" ${chartMinutes===1440?'selected':''}>24 часа</option></select></div>${activityChart(data)}</section>${resourcePanel(data)}</div>`;
 const chart=content.querySelector('.dashboard-grid .chart-canvas');
 if(!chart){
  document.body.dataset.dashboard='ready';
  content.replaceChildren(template.content);
  fitActivityCharts(data);
  return;
 }
 for(const selector of ['.overview-metrics','.dashboard-alerts','.component-grid','.resource-panel','.chart-caption']){
  patchLiveNode(content.querySelector(selector),template.content.querySelector(selector));
 }
 chart.dataset.minutes=String(chartMinutes);
 chartData.set(chart,{data,minutes:chartMinutes});
 drawActivityChart(chart);
}
function resourcePanel(data){
 const r=data.router_resources||{},d=data.dns_resources||{},m=data.manager_resources||{};
 const cpu=v=>v===null||v===undefined?'Сбор данных…':msNumber(v)+'%';
 const cores=r.cores%10===1&&r.cores%100!==11?'ядро':r.cores%10>=2&&r.cores%10<=4&&!(r.cores%100>=12&&r.cores%100<=14)?'ядра':'ядер';
 const peaks=[data.manager_last_update_peak_kib?'HOSTS — '+memory(data.manager_last_update_peak_kib):'',data.manager_last_task_peak_kib?'панель — '+memory(data.manager_last_task_peak_kib):''].filter(Boolean);
 return `<section class="panel resource-panel"><h2>Ресурсы роутера и менеджера</h2>${r.available?`<div class="resource-router"><div class="router-stat"><div class="status-row"><span>CPU роутера · ${r.cores} ${cores}</span><strong>${cpu(r.cpu_percent)}</strong></div><progress value="${r.cpu_percent||0}" max="100" aria-label="CPU роутера"></progress></div><div class="router-stat"><div class="status-row"><span>RAM роутера · занято / всего</span><strong>${memory(r.used_kib)} / ${memory(r.total_kib)}</strong></div><progress value="${r.used_kib}" max="${r.total_kib||1}" aria-label="RAM роутера"></progress></div></div><p class="resource-uptime muted">Доступно: ${memory(r.available_kib)}</p>`:'<p class="muted">Системные показатели недоступны.</p>'}<div class="resource-processes">${[['DNS-служба',d],['Менеджер и панель',m]].map(([name,v])=>`<div class="resource-process"><h3>${name}</h3><div class="status-row"><span>CPU</span><strong>${v.available?cpu(v.cpu_percent):'Недоступно'}</strong></div><div class="status-row"><span>RAM · RSS</span><strong>${v.available?memory(v.rss_kib):'Недоступно'}</strong></div><div class="status-row"><span>Анонимная память</span><strong>${v.available?memory(v.anonymous_kib):'Недоступно'}</strong></div></div>`).join('')}</div><p class="resource-note muted">CPU — доля общей мощности роутера. RSS включает общие страницы бинарника; сумму RSS нельзя считать точным общим расходом RAM.</p>${peaks.length?`<p class="resource-peaks muted">Пики временных процессов: ${peaks.join(' · ')}. Память освобождается после завершения.</p>`:''}</section>`
}
