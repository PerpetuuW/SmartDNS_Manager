'use strict';
let logRecording=false,journalRequest=0,runtimeBusy=false,logPaused=false,logSearch='',logPath='',logOffset=0,chartMinutes=60;
function observeError(message){notice(message,true);if($('#modal').open){let box=$('#modal-error');if(!box){box=document.createElement('div');box.id='modal-error';box.className='note warning';box.setAttribute('role','alert');$('#modal-body').prepend(box)}box.textContent=message}}
const pathNames={hosts:'Локальный HOSTS',cache:'Кэш',upstream:'Основной DNS',fallback:'Резервный DNS',gateway:'Cloudflare Gateway',gateway_fallback:'Обход Gateway',ntp:'NTP bootstrap',group:'DNS группы'};
const pathTone={hosts:'green',cache:'cyan',upstream:'blue',fallback:'amber',gateway:'violet',gateway_fallback:'amber',ntp:'slate',group:'violet'};
const num=v=>Number(v||0).toLocaleString('ru-RU'),ms=v=>Number(v||0).toLocaleString('ru-RU',{maximumFractionDigits:1})+' мс';
const serviceIcon=name=>`<svg class="svg-icon" aria-hidden="true"><use href="#i-${name}"/></svg>`;
const ob=(text,action,extra='',cl='')=>`<button type="button" class="${cl}" data-observe="${action}" ${extra}>${text}</button>`;
const pathBadge=(path,origin)=>`<span class="badge ${pathTone[path]||'slate'}">${esc((pathNames[path]||path||'Нет данных')+(origin==='ptr_failure'?' · повтор PTR':path==='cache'&&pathNames[origin]?' · '+pathNames[origin]:''))}</span>`;
const duration=seconds=>{if(!Number.isFinite(Number(seconds)))return '—';const s=Math.max(0,Math.floor(seconds));return `${Math.floor(s/86400)}д ${Math.floor(s%86400/3600)}ч ${Math.floor(s%3600/60)}м`};
const memory=k=>k?msNumber(k/1024)+' МиБ':'Недоступно',msNumber=v=>Number(v||0).toLocaleString('ru-RU',{maximumFractionDigits:1});
function groupName(id){return (cfg.groups||[]).find(g=>g.id===id)?.name||id||'Без группы'}
const rulePlural=new Intl.PluralRules('ru');
function groupCount(value){
 const count=Number(value)||0, form=rulePlural.select(count);
 return `<div class="group-count">${count.toLocaleString('ru-RU')} <small>${form==='one'?'правило':form==='few'?'правила':'правил'}</small></div>`;
}

async function renderImportedGroups(){
 const list=$('#imported-groups');
 list.textContent='Загрузка групп…';
 try{
  const groups=await api('imported-groups')||[];
  list.innerHTML=groups.map(g=>`<section class="panel"><div class="panel-head"><h2>${esc(g.name)}</h2><label class="group-switch"><input type="checkbox" data-imported-group="${esc(g.id)}" aria-label="Включить группу ${esc(g.name)}" ${g.enabled?'checked':''}></label></div>${groupCount(g.count)}<p class="muted">${esc(g.source)}</p><div class="group-domains">${(g.sample||[]).map(d=>`<span class="chip mono">${esc(d)}</span>`).join('')}</div></section>`).join('')||'<p class="muted">Включите импорт в настройках нужной подписки HOSTS.</p>';
 }catch(err){list.textContent=err.message}
}

document.addEventListener('change',async e=>{
 const input=e.target;
 if(!input.matches('[data-imported-group]'))return;
 const id=input.dataset.importedGroup,prior=cfg.disabled_imported_groups||[];
 const controls=Array.from($('#imported-groups').querySelectorAll('input'));
 for(const control of controls)control.disabled=true;
 cfg.disabled_imported_groups=input.checked?prior.filter(x=>x!==id):[...new Set([...prior,id])];
 try{
  await save();
  notice('Группа сохранена. Просмотрите и примените изменения HOSTS.');
 }catch(err){
  cfg.disabled_imported_groups=prior;
  input.checked=!input.checked;
  observeError(err.message);
 }finally{
  for(const control of controls)control.disabled=false;
 }
});
function ownerName(id){return id==='manual'?'Ручное правило':id==='active_hosts'?'Активный HOSTS (источник не записан в снимке)':cfg.sources.find(s=>s.id===id)?.name||id||'—'}
async function runtimeRead(limit=50){const journal=page==='logs';return api(`runtime?limit=${limit}&offset=${journal?logOffset:0}&q=${encodeURIComponent(journal?logSearch:'')}&path=${encodeURIComponent(journal?logPath:'')}&summary=${page==='home'?1:0}`);}
const dnsTransportNames={doh3:'DoH3',doh:'DoH',doq:'DoQ',dot:'DoT'};
const serverTestResults=new Map();
function rowTest(server){
 return ob('Проверить','test-server','data-url="'+esc(server)+'"','small')+
  '<output aria-live="polite" class="muted">'+esc(serverTestResults.get(server)||'')+'</output>';
}
function upstreamLatency({state,latency_ms},compact=false){
 const measured=state==='up' && Number.isFinite(latency_ms) && latency_ms>=0;
 const width=measured?Math.min(latency_ms/300,1)*100:0;
 const fill=measured?`<span class="${latency_ms>250?'slow':''}" style="width:${width}%"></span>`:'';
 const value=measured?ms(latency_ms):'—';
 const meter=`<div class="upstream-latency" aria-hidden="true">${fill}</div>`;
 return compact?`<span class="upstream-reading"><span>Отклик</span><strong>${value}</strong></span>${meter}`:value+(state==='down'?'':meter);
}
function probeFailure(s){
 if(!s.last_probe_tls_error)return '';
 return `<div class="tls-detail"><div class="muted">${s.probe_tls_failed?'Ошибка последней фоновой проверки':'Предыдущая ошибка TLS'} · ${date(s.last_probe_tls_at)}</div>
  <code>${esc(s.last_probe_tls_error)}</code></div>`;
}
function upstreamExchangeDetails(s){
 if(s.timeouts===undefined)return '';
 return `<div>Успехов ${num(s.successes)} · тайм-аутов ${num(s.timeouts)}</div>
  <div>TLS ${s.tls_verified?'подтверждён':'без подтверждения'}</div>
  <div>${s.connected?'Соединение было открыто после обмена':'Открытое соединение не зафиксировано'}${s.reused?' · повторное использование':''}</div>
  ${s.connect_ms?`<div>Установка соединения ${ms(s.connect_ms)}</div>`:''}${probeFailure(s)}`;
}
function upstreamTable(data){
 const headings=['Сервер / протокол','Список','Доступность','Последний отклик','Последняя проверка','Ошибок / обменов'];
 const reason={order:'по порядку',latency:'быстрее по проверкам',failure:'после сбоя'};
 const servers=data.upstreams||[];
 if(!servers.length)return '<p class="empty">Здесь пока ничего нет</p>';
 const items=servers.map(s=>{
  const pool=s.gateway?'Gateway':s.pool==='group'?'Группы':s.pool==='reserve'?'Резерв':'Основной';
  const [tone,state]=s.state==='up'?['ok','● Доступен']:s.state==='down'?['error','● Недоступен']:['warn','○ Не проверен'];
  return {s,pool,transport:esc(dnsTransportNames[s.transport]||s.transport||''),
   badge:`<span class="badge ${tone}">${state}</span>`,test:rowTest(s.server),
   error:s.last_error?`<div class="error-text">${esc(s.last_error)}</div>`:'',
   preferred:s.preferred_reason?`<div class="muted">Выбран · ${reason[s.preferred_reason]||'автоматически'}</div>`:'',
   details:upstreamExchangeDetails(s)};
 });
 const rows=items.map(({s,pool,transport,badge,test,error,preferred,details})=>`<tr>
  <td class="mono server-name">${esc(s.server)}${transport?`<div class="muted">${transport}</div>`:''}</td>
  <td>${pool}${preferred}</td>
  <td>${badge}${error}<div class="actions">${test}</div></td>
  <td>${upstreamLatency(s)}<div class="muted">Успех: ${date(s.last_success)}</div></td>
  <td>${date(s.checked)}<div class="muted">Последний отказ: ${date(s.last_failure)}</div></td>
  <td>${num(s.failures)} / ${num(s.checks)}${details?`<details class="muted"><summary>Подробности</summary>${details}</details>`:''}</td>
 </tr>`).join('');
 const cards=items.map(({s,pool,transport,badge,test,error,preferred,details})=>`<li class="adaptive-card upstream-card">
  <strong class="upstream-address">${esc(s.server)}</strong>
  <div class="upstream-card-meta"><span>${[transport,pool].filter(Boolean).join(' · ')}</span>${badge}</div>
  ${error}
  <div class="upstream-card-actions"><div>${upstreamLatency(s,true)}</div>${test}</div>
  <details class="adaptive-details upstream-details">
   <summary><span>Подробности</span><span class="muted">Ошибок: ${num(s.failures)}</span></summary>
   ${preferred}<dl>
    <dt>Проверен</dt><dd>${date(s.checked)}</dd>
    <dt>Последний успех</dt><dd>${date(s.last_success)}</dd>
    <dt>Последний отказ</dt><dd>${date(s.last_failure)}</dd>
    <dt>Ошибок / обменов</dt><dd>${num(s.failures)} / ${num(s.checks)}</dd>
   </dl>${details?`<div class="muted upstream-exchanges">${details}</div>`:''}
  </details>
 </li>`).join('');
 return `<div class="adaptive-list upstream-list"><div class="adaptive-table upstream-table">${table(headings,rows)}</div>
  <ul class="adaptive-cards upstream-cards" role="list" aria-label="DNS-серверы">${cards}</ul></div>`;
}
function aiJournalNote(r){
 const note={coalesced:'Объединён с таким же запросом',profile_pause:'Пауза маршрута группы',endpoint_pause:'Сервер на паузе или занят восстановлением'}[r.ai_note];
 const last=r.attempts?.[r.attempts.length-1];
 const reason={timeout:'Тайм-аут',certificate:'Ошибка сертификата',transport:'Ошибка соединения'}[last?.failure];
 const ptr={stored:'Ошибка PTR сохранена до 5 с',disabled:'Кэш отключён',cd:'PTR с флагом CD без кэша',protected:'Защищённый отказ без кэша',skipped:'Ошибка PTR не сохранена'}[r.ptr_cache];
 const label=[note || (r.rcode==='SERVFAIL' && reason),ptr].filter(Boolean).join(' · ');
 return label?`<div class="muted">${esc(label)}</div>`:'';
}
function queryRows(rows,compact=false){return rows.map(r=>`<tr><td class="mono">${new Date(r.time).toLocaleTimeString('ru-RU',{hour12:false})}${r.diagnostic?'<div class="muted">Проверка из панели</div>':''}</td><td><strong class="mono">${esc(r.domain)}</strong><div class="muted">${esc(r.type)}${!compact?' · '+esc(r.peer||'Локальная проверка'):''}</div></td><td>${pathBadge(r.path,r.origin)}${aiJournalNote(r)}<div class="muted mono">${esc(r.rule||r.upstream||r.exclusion||'')}</div>${r.group?`<div class="muted">${esc(groupName(r.group))}</div>`:''}</td><td class="mono">${esc((r.answers||[]).join(', ')||r.rcode)}${r.error?`<div class="error-text">${esc(r.error)}</div>`:''}</td><td class="mono">${ms(r.milliseconds)}</td><td>${ob('Разобрать','explain',`data-domain="${esc(r.domain)}" data-type="${esc(r.type)}"`,'small')}</td></tr>`).join('')}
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
function statCards(data){const count=data.paths||{},minute=Math.floor(new Date(data.now).getTime()/60000),current=(data.buckets||[]).find(b=>b.minute===minute)?.total||0;
 const cards=[['В текущую минуту',num(current),'Запросов к DNS-движку','activity','cyan'],['Всего запросов',num(data.total),'С запуска DNS-процесса','globe','blue'],['Ответов из кэша',data.total?msNumber(100*(count.cache||0)/data.total)+'%':'—',num(count.cache)+' ответов · '+num(data.cache_entries)+' записей','database','violet'],['Средний ответ',data.total?ms(data.mean_ms):'—','HOSTS, кэш и внешние DNS','activity','green'],['Ошибки DNS',num(data.errors),data.error_counts?`PTR ${num(data.error_counts.ptr)} · Обычный DNS ${num(data.error_counts.other)} · DNS-AI ${num(data.error_counts.dns_ai)}`:'SERVFAIL, REFUSED и FORMERR','shield','rose'],['Локальные правила',num(status.domains),num(status.wildcards)+' масок · '+num(count.hosts)+' ответов HOSTS','layers','amber']];
 return `<div class="cards overview-metrics">${cards.map(([label,value,sub,i,tone])=>`<div class="card"><div><div class="label">${label}</div><div class="value">${value}</div><div class="sub">${sub}</div></div><span class="metric-icon ${tone}">${icon(i)}</span></div>`).join('')}</div>`}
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
 const dot=status.dot_priority;
 const dotPort=dot!=='off' && status.dot_address?'Порт DoT · '+status.dot_address:'';
 const healthy=(data.upstreams||[]).filter(s=>s.state==='up').length;return `<div class="component-grid">${[
 ['DNS-служба',status.dns_ok?'Работает':'Проверьте DNS',status.dns_ok,'Приоритет SmartDNS · '+(priority[dot]||'состояние неизвестно'),'Адрес движка · '+status.dns_address,null,null,`<div class="service-actions">${ob('Проверить домен','tester','','small primary')}${ob('Очистить кэш DNS','flush-cache','','small')}</div>`,[dotPort,dashboardHosts(data)].filter(Boolean)],
 ['Менеджер и панель','Работает',true,'Источники, правила, обновления и диагностика','Версия '+status.version,duration(data.manager_uptime_seconds),memory(data.manager_rss_kib),`<div class="service-actions">${ob(status.dns_running===false?serviceIcon('play')+'Запустить DNS':serviceIcon('stop')+'Остановить DNS',status.dns_running===false?'start-dns':'stop-dns','',status.dns_running===false?'small dns-start':'small dns-stop')}${ob(serviceIcon('refresh')+'Перезапустить DNS','restart-dns','','small dns-restart')}</div>`],
 ['DNS-серверы',healthy+' / '+(data.upstreams||[]).length+' доступны',healthy>0,'Фоновые проверки каждые 30 секунд',status.dns_profile==='gateway'?'Cloudflare Gateway':'Обычный DNS','Основные и резервные раздельны','Проверка TLS включена',`<a class="button small" href="#dns">Настроить серверы</a>`],
 ['Подписки HOSTS',cfg.sources.filter(s=>s.enabled).length+' включено',!status.state.last_error,'Последняя рабочая версия сохраняется при ошибке',cfg.auto_update?'Автообновление включено':'Автообновление выключено','Применено: '+date(status.state.applied),'Проверка: '+(cfg.auto_update?date(status.next_update):'выключена'),btn('Проверить подписки','check','small')]
 ].map(([name,state,ok,desc,port,up,mem,action,details=[]])=>`<section class="panel component"><div class="panel-head"><h2>${name}</h2><span class="badge ${ok?'ok':'warn'}">● ${esc(state)}</span></div><p class="muted">${esc(desc)}</p><div class="component-meta"><strong>${esc(port)}</strong>${details.map(detail=>`<span>${esc(detail)}</span>`).join('')}${up==null?'':`<span>${esc(up)}</span>`}${mem==null?'':`<span>${esc(mem)}</span>`}</div><div class="actions">${action}</div></section>`).join('')}</div>`}
function upstreamStatus(data){
 return data.error?`<p class="error-text">${esc(data.error)}</p>`:upstreamTable(data);
}
async function refreshUpstreamStatus(){
 const container=$('#dns-server-status');
 if(!container)return;
 let data;
 try{data=await api('upstreams')}catch(e){data={error:e.message}}
 if(page!=='dns'||!container.isConnected)return;
 const template=document.createElement('template');
 template.innerHTML=upstreamStatus(data);
 patchLiveNode(container.firstElementChild,template.content.firstElementChild);
}
function patchLiveNode(current,next){
 if(current.nodeName!==next.nodeName){current.replaceWith(next.cloneNode(true));return}
 if(current.nodeType===Node.TEXT_NODE){
  if(current.data!==next.data)current.data=next.data;
  return;
 }
 for(const name of current.getAttributeNames()){
  if(name==='open'&&current.tagName==='DETAILS')continue;
  if(!next.hasAttribute(name))current.removeAttribute(name);
 }
 for(const {name,value} of next.attributes)if(current.getAttribute(name)!==value)current.setAttribute(name,value);
 const children=[...current.childNodes];
 next.childNodes.forEach((child,i)=>{
  if(i<children.length)patchLiveNode(children[i],child);
  else current.append(child.cloneNode(true));
 });
 for(let i=next.childNodes.length;i<children.length;i++)children[i].remove();
}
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
let journalLoading=false;
async function journalPage(refresh=false){
 if(refresh&&(journalLoading||!$('#journal-live')))return;
 const request=++journalRequest;
 if(!refresh)journalLoading=true;
 let data;
 try{data=await runtimeRead()}catch(err){
  if(page==='logs'&&request===journalRequest)throw err;
  return;
 }finally{if(request===journalRequest)journalLoading=false}
 if(page!=='logs'||request!==journalRequest)return;
 if(refresh&&(logPaused||document.activeElement?.closest('#journal-filters')))return;
 logRecording=data.logging;
 if(refresh){updateJournal(data);return}
 $('#content').innerHTML=`<section class="panel journal-panel"><div class="panel-head"><div><h2>Журнал DNS-запросов</h2><p class="muted">Последние ${data.capacity} записей · в памяти · очищаются при перезапуске DNS</p></div><div class="actions">${ob('<span class="switch-track" aria-hidden="true"></span>Автообновление','pause-log',`role="switch" aria-checked="${!logPaused}"`)}${ob('<span class="switch-track" aria-hidden="true"></span>Запись','toggle-log',`role="switch" aria-checked="${!!data.logging}"`)}${link('Скачать журнал','journal')}${ob('Очистить журнал','clear-log','','danger')}</div></div><form id="journal-filters" class="filters"><div class="journal-search"><input name="q" aria-label="Поиск в журнале" placeholder="Домен, отправитель, IP или CNAME…" value="${esc(logSearch)}"><button type="button" aria-label="Очистить поиск" title="Очистить поиск (Esc)">×</button></div><select name="path" aria-label="Способ обработки"><option value="">Все способы обработки</option>${Object.entries(pathNames).map(([k,v])=>`<option value="${k}" ${logPath===k?'selected':''}>${v}</option>`).join('')}</select><button>Найти</button></form><div id="journal-live"></div><p class="note">В схеме через штатный DNS роутера адрес отправителя может принадлежать самому роутеру. Это журнал запросов, дошедших до SmartDNS, а не полный список действий устройств.</p></section>`;
 const input=$('#journal-filters input[name=q]');
 const clear=$('.journal-search button');
 function syncClear(){clear.hidden=!input.value&&!logSearch}
 function clearSearch(){
  input.value='';
  input.form.requestSubmit();
 }
 syncClear();
 input.addEventListener('input',syncClear);
 clear.addEventListener('click',clearSearch);
 input.addEventListener('keydown',e=>{
  if(e.key==='Escape'&&!e.isComposing&&!clear.hidden){e.preventDefault();clearSearch()}
 });
 updateJournal(data);
}
function updateJournal(data){const el=$('#journal-live');if(!el)return;
 const recording=document.querySelector('[data-observe="toggle-log"]');
 if(recording)recording.setAttribute('aria-checked',String(!!data.logging));
 const rows=data.rows||[],template=document.createElement('template');
 template.innerHTML=`<div id="journal-live"><div class="log-status"><span class="badge ${data.logging?'ok':'warn'}">${data.logging?'● Запись включена':'○ Запись отключена'}</span><span class="muted">${logPaused?'Просмотр приостановлен':'Обновление каждые 5 секунд'} · сохранено ${data.retained} · найдено ${data.filtered}</span></div>${table(['Время','Домен / тип / отправитель','Обработка','Ответ / код','Задержка','Действия'],queryRows(rows))}<div class="pager"><span class="muted">${data.filtered?Math.min(logOffset+1,data.filtered):0}–${Math.min(logOffset+50,data.filtered)} из ${data.filtered}</span><div class="actions">${ob('←','log-prev','',logOffset?'':'disabled')}${ob('→','log-next','',logOffset+50<data.filtered?'':'disabled')}</div></div></div>`;
 patchLiveNode(el,template.content.firstElementChild);
}
function diagnosticStatistics(data){
 const failures=(data.upstreams||[]).filter(s=>s.last_probe_tls_error);
 const paths=data.paths||{};
 const ranked=values=>Object.entries(values||{}).sort((a,b)=>b[1]-a[1]);
 const rows=entries=>entries.map(([label,count])=>`<tr><td class="mono">${esc(label)}</td><td>${num(count)}</td></tr>`).join('');
 const processing=Object.entries(pathNames).map(([path,label])=>`
  <div class="distribution-row">
   <div><span>${label}</span><strong>${num(paths[path])}</strong></div>
   <progress value="${paths[path]||0}" max="${Math.max(1,data.total)}" aria-label="${label}"></progress>
  </div>`).join('');
 return `<div class="diagnostic-stats-grid">
  <section class="panel"><h2>Способы обработки</h2>${processing}</section>
  <section class="panel"><h2>Типы DNS-запросов</h2>${table(['Тип','Запросов'],rows(ranked(data.types)))}
   ${data.error_counts?`<h2>Ошибки с запуска DNS</h2>
   ${table(['Запросы','Ошибок'],rows([['PTR',data.error_counts.ptr],['Обычный DNS',data.error_counts.other],['DNS-AI',data.error_counts.dns_ai]]))}
   <p class="muted">Из них повторных PTR из кэша — ${num(data.cached_ptr_errors||0)}. Обычный DNS включает ручные группы и Gateway.</p>`:''}
  </section>
  <section class="panel">
   <h2>Частые домены в сохранённом журнале</h2>
   <p class="muted">По последним ${num(data.retained)} записям журнала.</p>
   ${table(['Домен','Запросов'],rows(ranked(data.top_domains).slice(0,20)))}
  </section>
  ${failures.length?`<section class="panel tls-history"><h2>Ошибки TLS при фоновых проверках DNS</h2>
   ${failures.map(s=>`<div><strong>${esc(s.server)}</strong>${probeFailure(s)}</div>`).join('')}
  </section>`:''}
 </div>`;
}
async function refreshDiagnosticStatistics(){
 const container=$('#diagnostic-statistics');
 if(!container)return;
 try{
  const data=await runtimeRead(1);
  if(page!=='diagnostics'||!container.isConnected)return;
  const template=document.createElement('template');
  template.innerHTML=diagnosticStatistics(data);
  if(container.firstElementChild?.matches('.diagnostic-stats-grid')){
   patchLiveNode(container.firstElementChild,template.content.firstElementChild);
  }else{
   container.replaceChildren(template.content);
  }
 }catch(e){
  if(page==='diagnostics'&&container.isConnected)container.innerHTML=`<p class="error-text">Статистика недоступна. ${esc(e.message)}</p>`;
 }
}
const aiGroupPresets = {
 'ai-chatgpt': {name:'ChatGPT', domains:[
  'chatgpt.com', 'openai.com', 'oaistatic.com', 'oaiusercontent.com', 'oaistatsig.com',
  'cdn.openaimerge.com', 'cdn.workos.com', 'forwarder.workos.com',
  'frontend-apps-multi-region.workos.com', 'setup.workos.com', 'images.workoscdn.com',
  'workos.imgix.net', 'challenges.cloudflare.com', 'intercom.io', 'intercomcdn.com',
  'ct.sendgrid.net', 'js.stripe.com', 'o207216.ingest.sentry.io', 'o33249.ingest.sentry.io',
  'rum.browser-intake-datadoghq.com', 'humb.apple.com', 'android.chat.openai.com',
  'auth.openai.com', 'codex-cloud-backend.chatgpt.com', '*.chatgpt.com', 'chat.com',
  'www.chat.com', '*.openai.com', '*.oaistatic.com', '*.oaiusercontent.com', '*.oaistatsig.com',
  'ws.chatgpt.com', 'codex-cloud-environments.chatgpt.com', 'api.openai.com',
  'ios.chat.openai.com', 'desktop.chat.openai.com', 'releases.openai.com'
 ]},
 'ai-claude': {name:'Claude', domains:[
  'claude.ai', '*.claude.ai', 'claude.com', '*.claude.com',
  'anthropic.com', '*.anthropic.com', 'claudeusercontent.com', '*.claudeusercontent.com',
  'claude.app', '*.claude.app', '*.claudemcpcontent.com',
  'api.anthropic.com', 'assets-proxy.anthropic.com', 'mcp-proxy.anthropic.com',
  'platform.claude.com', 'sso.claude.com', 'downloads.claude.ai', 'bridge.claudeusercontent.com'
 ]},
 'ai-gemini': {name:'Gemini', domains:[
  'gemini.google.com', 'gemini.google', 'gemini.gstatic.com', 'bard.google.com',
  'aistudio.google.com', 'ai.google.dev', 'ai.studio', 'makersuite.google.com',
  'generativeai.google', 'generativelanguage.googleapis.com', 'geminiweb-pa.clients.google.com',
  'geminiweb-pa.clients6.google.com', 'alkalicore-pa.clients6.google.com',
  'alkalimakersuite-pa.clients6.google.com', 'webchannel-alkalimakersuite-pa.clients6.google.com',
  'jnn-pa.googleapis.com', 'geller-pa.googleapis.com', 'robinfrontend-pa.googleapis.com',
  'proactivebackend-pa.googleapis.com', 'antigravity.google', 'antigravity.google.com',
  'antigravity-unleash.goog', 'antigravity-pa.googleapis.com', 'antigravity.googleapis.com',
  'cloudcode-pa.googleapis.com', 'daily-cloudcode-pa.googleapis.com',
  'cloudaicompanion.googleapis.com', 'aicode.googleapis.com', 'aida.googleapis.com',
  'businessaicode.googleapis.com', 'businessaicode.us.rep.googleapis.com',
  'businessaicode.eu.rep.googleapis.com', 'aiplatform.googleapis.com',
  'aiplatform.us.rep.googleapis.com', 'aiplatform.eu.rep.googleapis.com',
  'discoveryengine.googleapis.com', 'us-discoveryengine.googleapis.com',
  'eu-discoveryengine.googleapis.com',
  'lh3.googleusercontent.com', 'lh5.googleusercontent.com', 'edgedl.me.gvt1.com',
  'antigravity-cli-auto-updater-974169037036.us-central1.run.app',
  'antigravity-hub-auto-updater-974169037036.us-central1.run.app', '*.gemini.google.com',
  '*.gemini.google', '*.antigravity.google', '*.antigravity.google.com',
  'businessaicode.mtls.googleapis.com', 'aiplatform.mtls.googleapis.com',
  'discoveryengine.mtls.googleapis.com', 'us-discoveryengine.mtls.googleapis.com',
  'eu-discoveryengine.mtls.googleapis.com', 'serviceusage.googleapis.com'
 ]},
 'ai-grok': {name:'Grok', domains:[
  'grok.com', '*.grok.com', 'grokusercontent.com', '*.grokusercontent.com',
  'accounts.x.ai', 'accounts.spacexsi.com', 'api.x.ai', 'us.api.x.ai',
  'app-media.x.ai', 'media.x.ai'
 ]}
};
function groupState(group,changes){
 if(!changes.known || changes.changed?.[group.id] || changes.hosts_enabled!==(cfg.hosts_enabled!==false))return 'Ожидает применения';
 if(!group.enabled)return 'Отключена';
 if(status.dns_running===false)return 'DNS-служба остановлена';
 if(group.ai_dns)return 'Проверяем маршрут DNS-AI';
 if(group.dns)return 'Настроен отдельный DNS';
 return status.dns_profile==='gateway'?'Общий DNS · Cloudflare Gateway':'Общий DNS';
}
function groupMark(id){
 const brand=Object.hasOwn(aiGroupPresets,id) ? id.slice(3) : '';
 const symbol=brand ? 'brand-'+brand : 'i-layers';
 return `<span class="group-mark" data-brand="${brand}" aria-hidden="true"><svg width="20" height="20"><use href="#${symbol}"/></svg></span>`;
}
function alignGroupSummaries(grid){
 const summaries=Array.from(grid.querySelectorAll('.rule-group-summary'));
 const observer=new ResizeObserver(()=>{
  if(!grid.isConnected){observer.disconnect();return}
  const height=Math.max(...summaries.map(summary=>summary.offsetHeight));
  grid.style.setProperty('--group-summary-height',height+'px');
 });
 for(const summary of summaries)observer.observe(summary);
}
async function groupsPage(){
 const groups=cfg.groups||[],assignments=cfg.rule_groups||{},changes=await api('group-changes');
 if(page!=='groups')return;
 const presets=Object.entries(aiGroupPresets).map(([id,preset])=>{
  const exists=groups.some(g=>g.id===id);
  return ob(groupMark(id)+(exists?'Дополнить: ':'Добавить: ')+esc(preset.name),'preset-group','data-id="'+id+'"');
 }).join('');
 const summaries=new Map();
 for(const domain in assignments){
  const id=assignments[domain];
  if(!summaries.has(id))summaries.set(id,{count:0,preview:[]});
  const summary=summaries.get(id);
  summary.count++;
  if(summary.preview.length<10)summary.preview.push(domain);
 }
 const cards=groups.map(g=>{
  const state=groupState(g,changes),id=esc(g.id);
  const {count,preview}=summaries.get(g.id)||{count:0,preview:[]};
  return `<section class="panel"><div class="rule-group-summary"><div class="panel-head"><h2 class="group-heading">${groupMark(g.id)}${esc(g.name)}</h2><input type="checkbox" data-group-toggle="${id}" aria-label="Включить группу ${esc(g.name)}" ${g.enabled?'checked':''}></div>
   ${groupCount(count)}
   <p${g.ai_dns?' data-ai-group="'+id+'" data-group-state="'+esc(state)+'"':''}>${esc(state)}</p></div>
   <details data-group-details="${id}"><summary>Подробности</summary>
    <p class="muted">${g.ai_dns?'Умный DNS-AI':esc(g.dns||'Общий DNS')}</p>
    ${g.ai_dns?`<div data-ai-detail="${id}"><div></div></div>`:''}
    <div class="group-domains">${preview.map(d=>`<span class="chip mono">${esc(d)}</span>`).join('')}${count>preview.length?'<span class="muted">и другие</span>':''}</div>
    ${ob('Удалить','delete-group','data-id="'+id+'"','small danger')}</details>
   <div class="actions">${ob('Изменить','edit-group','data-id="'+id+'"','small')}</div></section>`;
 }).join('');
 $('#content').innerHTML=`<section class="panel group-presets"><div class="panel-head"><h2>Готовые группы</h2>${applyButton()}</div>
  <div class="actions">${presets}</div></section>${hostsModeForm()}
  <div class="panel-head"><h2>Мои группы</h2>${ob('＋ Создать группу','new-group')}</div><div class="group-grid rule-group-grid">${cards}</div>
  <details class="panel" id="imported-group-panel"><summary>Группы из источников</summary><div id="imported-groups" class="group-grid"></div></details>`;
 alignGroupSummaries(document.querySelector('.rule-group-grid'));
 await refreshAiGroups();
}
document.addEventListener('toggle',event=>{
 if(event.target.id==='imported-group-panel' && event.target.open)renderImportedGroups();
},true);
const aiPhases={
 paused:'Приостановлен', unsupported:'Добавьте домены ChatGPT, Claude, Gemini или Grok',
 pending:'Ожидание проверки', checking:'Проверяем серверы', ready:'Сервер подобран',
 retry:'Восстанавливается', unavailable:'Нет подтверждённого маршрута'
};
async function refreshAiGroups(){
 const nodes=[...document.querySelectorAll('[data-ai-group]')];
 if(!nodes.length)return;
 try{
  const statuses=await api('ai-dns');
  if(page!=='groups')return;
  for(const node of nodes){
   if(!node.isConnected)continue;
   const state=statuses[node.dataset.aiGroup]||{};
   const recovering=state.phase==='unavailable' && state.incident_name && !state.search?.complete;
   const browserCheck=state.phase==='ready' && state.probe?.services?.claude==='browser_check';
   const detail=[browserCheck?'Регион подходит · Claude запрашивает проверку браузера':recovering?'Восстанавливается':aiPhases[state.phase]||aiPhases.pending];
   if(state.url)detail.push(state.name||state.url);
   if(state.active_transport)detail.push(dnsTransportNames[state.active_transport]||state.active_transport);
   if(state.checked)detail.push(date(state.checked));
   let text=node.dataset.groupState;
   if(text==='Проверяем маршрут DNS-AI'){
    text=detail[0];
    if(state.phase==='ready' && state.url && state.active_url===state.url)
     text=(browserCheck?text:'Работает через DNS-AI')+' · '+state.url;
   }
   else if(text==='Ожидает применения')text+=' · '+detail[0];
   if(state.scan_error && !['paused','unsupported'].includes(state.phase)){
    const notice=state.active_url?'Проверка не завершена · сохранён маршрут '+state.active_url:'Проверка не завершена · ожидается повтор';
    text=node.dataset.groupState==='Ожидает применения'?'Ожидает применения · '+notice:notice;
   }else if(state.claude_challenge_url && ['retry','unavailable'].includes(state.phase))text=detail[0]+' · Cloudflare запросил проверку для Claude';
   if(node.textContent!==text)node.textContent=text;
   node.title=state.active_url||state.url||'';
   const diagnostic=node.closest('section')?.querySelector('[data-ai-detail] div');
   if(diagnostic){
    const reason={another_transport:'Другой транспорт того же поставщика',another_provider:'Замена поставщика',first_choice:'Первый выбранный адрес'};
    const proof={confirmed:'подтверждён',blocked:'ограничен',unknown:'неопределён',cloudflare_challenge:'— требуется проверка Cloudflare',browser_check:'— регион подходит, вход требует проверки браузера',failed:'не подтверждён'};
    const serviceNames={chatgpt:'ChatGPT',claude:'Claude',gemini:'Gemini',grok:'Grok'};
    const stats=state.statistics;
    const lines=[
     ['Подобранный адрес',state.url],
     ['Активный маршрут',state.active_url],
     ['Доступный резерв',stats ? stats.available?.join(', ') || 'Нет' : state.standby_url],
     ['Сбои DNS с запуска',stats && ('Связь '+stats.transport+' · REFUSED '+stats.refused+' · SERVFAIL '+stats.servfail+' · защищённые отказы '+stats.protected_dns)],
     ['Отказы сервиса',stats && String(stats.service)],
     ['Ответы при сбоях',stats && ('Резерв '+stats.standby+' · устаревший кэш '+stats.stale)],
     ['Без ответа при отказе',stats && String(stats.exhausted)],
     ['Пропуски из-за паузы',stats && String(stats.skipped)],
     ['Ограничение основного маршрута',stats?.pause_seconds?`До ${stats.pause_seconds} с · возможно досрочное восстановление`:''],
     ['Проверяем после клиентских ошибок',state.incident_name],
     ['Поиск по каталогу',searchSummary(state.search)],
     ['Сбой проверки',state.scan_error && ((state.scan_error==='invalid_result'?'Не удалось прочитать результат':'Процесс проверки не завершился успешно')+' · '+date(state.scan_error_at))],
     ['Ошибка TLS при проверке',state.probe?.tls_error],
     ['Проверка Cloudflare для Claude',state.claude_challenge_url && ((state.scan_error?'Предыдущая проверка через ':'Запрошена через ')+state.claude_challenge_url)],
     ['Последнее переключение',state.switched&&[date(state.switched),reason[state.switch_reason]].filter(Boolean).join(' · ')],
     ['Геообход',Object.entries(state.probe?.services||{}).map(([k,v])=>serviceNames[k]+' '+(proof[v]||v)).join(' · ')],
     ['Проверка',state.probe?`${state.probe.encrypted_dns_ok?'Защищённый DNS подтвердился':'Без ответа DNS'} · ${state.probe.service_tls_ok?'TLS сервиса подтверждён':'Без подтверждения TLS'} · ${ms(state.probe.latency_ms)} · тайм-аутов ${state.probe.timeouts}`:''],
     ['Недавние рабочие альтернативы',(state.alternatives||[]).map(alt=>alt.url).join(', ')]];
    const markup=lines.filter(([,v])=>v).map(([label,v])=>`<div class="status-row"><span>${label}</span><span>${esc(v)}</span></div>`).join('')||'<p>Подтверждённых результатов пока нет.</p>';
    if(diagnostic.innerHTML!==markup)diagnostic.innerHTML=markup;
   }
  }
 }catch{
  for(const node of nodes)if(node.isConnected)node.textContent=node.dataset.groupState+' · диагностика недоступна';
 }
}
function searchSummary(search){
 if(!search)return '';
 if(!search.total)return 'Для выбранного транспорта в каталоге нет адресов';
 const counts=[['region','ограничение региона'],['timeout','тайм-аут'],['unknown','результат неопределён'],['failed','другой отказ']];
 const checked=counts.reduce((sum,[key])=>sum+search[key],0);
 const results=counts.filter(([key])=>search[key]).map(([key,label])=>label+' — '+search[key]);
 return [search.complete?'Каталог перебран':'Идёт поиск',`проверено адресов ${checked} из ${search.total}`,...results].join(' · ');
}
function hostsModeForm(){
 return `<section class="panel"><h2>Обработка доменов</h2>
  <form id="hosts-mode-form">
   ${toggle('hosts_enabled','Применять локальные записи HOSTS',cfg.hosts_enabled!==false)}
   <p class="muted">Сначала применяются включённые HOSTS, затем отдельный DNS группы. Остальные домены используют общий профиль. В режиме Cloudflare Gateway запросы к DNS группы проходят вне фильтрации Gateway.</p>
   <button class="primary">Сохранить режим</button>
  </form>
 </section>`;
}
function groupDomainKey(entry){
 const domain=entry.toLowerCase().replace(/[。．｡]/g,'.').replace(/\.$/,'');
 const zone=domain.startsWith('*.')||domain.startsWith('.');
 const inclusive=!zone&&domain.startsWith('*');
 const fragment=domain.endsWith('*');
 if(fragment&&zone)return null;
 let name=zone?domain.replace(/^\*?\./,''):domain.slice(inclusive?1:0,fragment?-1:undefined);
 if(fragment&&/[^\x00-\x7f]/.test(name))return null;
 if(/[^\x00-\x7f]/.test(name)){
  // Reject URL syntax before letting the browser apply its IDNA conversion.
  if(!/^[\p{L}\p{N}\p{M}.\-]+$/u.test(name))return null;
  const suffix='.invalid'; // A fixed suffix prevents URL from treating numeric labels as IPv4.
  try{name=new URL('https://'+name+suffix).hostname.slice(0,-suffix.length)}
  catch{return null}
 }
 const key=(zone?'*.':inclusive?'*':'')+name+(fragment?'*':'');
 const labels=name.split('.');
 if((!zone&&!fragment&&labels.length<2)||key.length>253||
    !labels.every(label=>/^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/.test(label)))return null;
 return key;
}
function groupDomainList(text){
 const unique=new Map();
 let duplicates=0,invalid='';
 for(const entry of text.match(/\S+/g)||[]){
  const key=groupDomainKey(entry);
  if(key===null){invalid||=entry;continue}
  if(unique.has(key))duplicates++;
  else unique.set(key,entry);
 }
 return {unique,duplicates,invalid};
}
function groupForm(id='', presetId=''){
 const assignments=cfg.rule_groups||{}, preset=aiGroupPresets[presetId];
 const g=(cfg.groups||[]).find(group=>group.id===id)||
  (preset?{id:presetId,name:preset.name,enabled:true,ai_dns:true}:{id:'group-'+Date.now().toString(36),name:'',enabled:true});
 const existing=Object.keys(assignments).filter(domain=>assignments[domain]===id);
 const additions=(preset?.domains||[]).filter(domain=>!Object.hasOwn(assignments,domain));
 const skipped=(preset?.domains||[]).filter(domain=>Object.hasOwn(assignments,domain)&&assignments[domain]!==id).length;
 const domains=[...existing,...additions];
 const presetNote=preset?`<p class="muted">${id?`Добавлено в список из шаблона: ${additions.length}. `:''}${skipped?`Правил в других группах: ${skipped}. `:''}Точное имя действует на один домен. Маска *.chatgpt.com охватывает поддомены.</p>`:'';
 modal(id?'Изменить группу':'Новая группа',`<form id="group-form" data-id="${esc(id)}"${preset?" data-preset":""}>${field('id','ID группы',g.id,'text',id||preset?'readonly':'required pattern="[a-z0-9](?:[a-z0-9_]|-){0,47}"')}${field('name','Название',g.name,'text','required maxlength="64"')}<label>Домены и маски этой группы<textarea name="domains" rows="8" placeholder="example.com&#10;*.example.com&#10;.ru">${esc(domains.join('\n'))}</textarea><span class="muted">Можно вводить кириллицу, например *.пример.рф. При сохранении домен переводится в Punycode. Для зоны используйте .ru или *.ru. *example.com включает сам домен и поддомены, *.example.com — только поддомены. lord* ищет в начале имени, *lord* — в любой части (латиница, цифры, дефис и точка). Сначала действует точный домен, затем самая конкретная доменная маска, затем самый длинный фрагмент.</span></label>
  <div class="actions"><button type="button" class="small" data-deduplicate>Удалить дубли</button><span class="muted" role="status" data-duplicates></span></div>
  ${presetNote}${toggle('ai_dns','Умный DNS-AI',g.ai_dns)}${field('dns','Отдельный DNS группы',g.dns||'','text','maxlength="2047" placeholder="https://dns.example.com/dns-query"'+(g.ai_dns?' disabled':''))}${select('ai_transport','Транспорт DNS-AI',[['auto','Автоматически'],...Object.entries(dnsTransportNames)],g.ai_transport||'auto').replace('<select ',g.ai_dns?'<select ':'<select disabled ')}${toggle('enabled','Группа включена',g.enabled)}<p class="muted">DNS-AI автоматически подбирает один сервер для доменов ChatGPT, Claude, Gemini или Grok. Для ручного режима доступны h3://, quic://, tls:// и https://. Пустое поле использует общий DNS.</p><button class="primary">Сохранить группу</button></form>`);
 const form=$('#group-form'),input=form.elements.domains;
 const remove=form.querySelector('[data-deduplicate]'),status=form.querySelector('[data-duplicates]');
 function updateDuplicates(){
  const {duplicates,invalid}=groupDomainList(input.value);
  remove.disabled=!!invalid||duplicates===0;
  status.textContent=invalid?'Проверьте домен: '+invalid:'Дублей: '+duplicates;
 }
 input.addEventListener('input',updateDuplicates);
 remove.addEventListener('click',()=>{
  const {unique,duplicates}=groupDomainList(input.value);
  input.value=[...unique.values()].join('\n');
  remove.disabled=true;
  status.textContent='Удалено дублей: '+duplicates;
 });
 updateDuplicates();
}
const dnsCatalogStates={confirmed:'Геообход проверен',experimental:'Экспериментальный',unavailable:'Временно недоступен',retired:'Устаревший'};
let dnsCatalog,dnsSubscriptionStatuses={},dnsCatalogSubscription;
function dnsCatalogPanel(){return `<section class="panel" id="dns-catalog">
 <div class="panel-head"><h2>Каталог Smart DNS</h2><div class="actions">${ob('Обновить каталог','dns-catalog-refresh')}${ob('Добавить DNS-подписку','dns-subscription-edit','','primary')}</div></div>
 <p class="muted" id="dns-catalog-meta">Загружаем каталог…</p>
 <div class="field-grid" id="dns-catalog-filters"></div><div id="dns-catalog-results"></div>
 <h3>Внешние DNS-подписки</h3>
 <p class="muted">Укажите HTTPS-ссылку на TXT или JSON. Чтобы задействовать адрес, выберите его и сохраните профиль DNS.</p>
 <div id="dns-subscriptions"></div></section>`}
async function refreshCatalogPanel(){
 const panel=$('#dns-catalog');if(!panel)return;
 const [catalog,subscriptions]=await Promise.all([api('dns-catalog'),api('dns-subscriptions')]);
 if(!panel.isConnected)return;
 dnsCatalog=catalog;dnsSubscriptionStatuses=subscriptions;
 renderCatalogFilters();renderDnsSubscriptions();
 await renderCatalogAddresses();
}
const catalogHealth={reachable:'Доступен из GitHub Actions',unreachable:'Отказ из GitHub Actions',untested:'Без проверки GitHub Actions'};
function renderCatalogFilters(){
 const el=$('#dns-catalog-filters'),meta=$('#dns-catalog-meta');
 if(!el||!meta)return;
 const sources=cfg.dns_subscriptions||[],providers=dnsCatalog?.catalog?.providers||[];
 const old=Object.fromEntries([...el.querySelectorAll('select')].map(field=>[field.name,field.value]));
 const origin=sources.some(s=>s.id===old.origin)?old.origin:'@catalog';
 meta.textContent=[dnsCatalog?.builtin?'Встроенный каталог':'Каталог GitHub',dnsCatalog?.updated&&'Проверен '+date(dnsCatalog.updated),dnsCatalog?.error].filter(Boolean).join(' · ');
 el.innerHTML=select('origin','Источник',[['@catalog','Каталог Smart DNS'],...sources.map(s=>[s.id,s.name])],origin)+
  select('provider','Поставщик',[['','Все'],...providers.map(p=>[p.id,p.name])],old.provider||'')+
  select('protocol','Протокол',[['','Все'],...Object.entries(dnsTransportNames)],old.protocol||'')+
  select('health','Доступность',[['','Любая'],...Object.entries(catalogHealth)],old.health||'')+
  select('service','Геообход',[['','Любой'],['chatgpt','ChatGPT'],['claude','Claude'],['gemini','Gemini'],['grok','Grok']],old.service||'');
}
function catalogProtocol(url){
 return {'h3':'doh3','https':'doh','quic':'doq','tls':'dot'}[url.split(':')[0]];
}
async function renderCatalogAddresses(){
 const container=$('#dns-catalog-results'),el=$('#dns-catalog-filters');
 if(!container||!el||!el.querySelector('select'))return;
 const [origin,provider,protocol,health,service]=[...el.querySelectorAll('select')].map(f=>f.value);
 el.querySelector('[name=provider]').disabled=origin!=='@catalog';
 let rows=[];
 if(origin==='@catalog'){
  for(const p of dnsCatalog?.catalog?.providers||[]){
   if(provider&&p.id!==provider)continue;
   for(const e of p.endpoints||[{url:p.url,protocol:catalogProtocol(p.url)}])rows.push({...e,name:p.name,enabled:p.enabled!==false});
  }
 }else{
  if(dnsCatalogSubscription?.id!==origin){
   const data=await api('dns-subscriptions?id='+encodeURIComponent(origin));
   if(!container.isConnected||el.querySelector('[name=origin]').value!==origin)return;
   dnsCatalogSubscription={id:origin,data};return renderCatalogAddresses();
  }
  const name=(cfg.dns_subscriptions||[]).find(s=>s.id===origin)?.name||origin;
  rows=(dnsCatalogSubscription.data.endpoints||[]).map(url=>({url,protocol:catalogProtocol(url),name,enabled:true}));
 }
 rows=rows.filter(r=>(!protocol||r.protocol===protocol)&&(!health||(r.reachability||'untested')===health)&&(!service||r.services?.includes(service)));
 container.innerHTML=rows.length?table(['Поставщик / адрес','Протокол','Проверка',''],rows.map(r=>`<tr>
  <td>${esc(r.name)}<div class="mono server-name">${esc(r.url)}</div></td><td>${esc(dnsTransportNames[r.protocol]||r.protocol)}</td>
  <td>${esc(r.enabled?dnsCatalogStates[r.status]||'Без проверки геообхода':'Отключён')}<div class="muted">${esc(catalogHealth[r.reachability]||catalogHealth.untested)}</div></td>
  <td>${r.enabled&&r.status!=='retired'?ob('Выбрать','dns-catalog-use',`data-url="${esc(r.url)}"`,'small'):''}</td></tr>`).join('')):'<p class="muted">Нет адресов для выбранных фильтров.</p>';
}
function renderDnsSubscriptions(){
 const container=$('#dns-subscriptions');if(!container)return;
 const rows=(cfg.dns_subscriptions||[]).map(s=>{
  const st=dnsSubscriptionStatuses[s.id]||{};
  return `<tr><td><strong>${esc(s.name)}</strong><div class="muted mono server-name">${esc(s.url)}</div><div class="muted">${s.enabled?'Автопроверка каждые '+num(s.interval_minutes)+' мин':'Автопроверка выключена'}</div></td>
   <td>${num(st.received||0)} / ${num(st.valid||0)} / ${num(st.duplicates||0)}</td>
   <td>${st.updated?date(st.updated):'Ещё не загружено'}${st.error?`<div class="error-text">${esc(st.error)}</div>`:''}</td>
   <td><div class="actions">${ob('Изменить','dns-subscription-edit',`data-id="${esc(s.id)}"`,'small')}${ob('Проверить','dns-subscription-refresh',`data-id="${esc(s.id)}"`,'small')}${ob('Удалить','dns-subscription-delete',`data-id="${esc(s.id)}"`,'small danger')}</div></td></tr>`;
 });
 container.innerHTML=rows.length?table(['Подписка','Получено / корректных / дублей','Последний успех','Действия'],rows.join('')):'<p class="muted">Подписок пока нет.</p>';
}
function dnsSubscriptionForm(id){
 const s=(cfg.dns_subscriptions||[]).find(s=>s.id===id)||{name:'',url:'',interval_minutes:360,enabled:true};
 modal(id?'Изменить DNS-подписку':'Новая DNS-подписка',`<form id="dns-subscription-form" data-id="${esc(id)}">${field('name','Название',s.name,'text','required maxlength="120"')}${field('url','HTTPS URL',s.url,'url','required maxlength="2047" placeholder="https://example.com/dns.txt"')}${field('interval_minutes','Интервал, минут',s.interval_minutes,'number','required min="10" max="1440"')}${toggle('enabled','Проверять автоматически',s.enabled)}<button class="primary">Сохранить</button></form>`);
}
async function saveDnsSubscriptions(next){
 const previous=cfg.dns_subscriptions;
 cfg.dns_subscriptions=next;
 try{await busy(()=>api('config',{method:'PUT',body:JSON.stringify(cfg)}))}
 catch(error){cfg.dns_subscriptions=previous;throw error}
 dnsCatalogSubscription=null;await refreshCatalogPanel();
}
function stageCatalogAddress(url){
 editProfile();
 const form=$('#dns-profile-form');
 const reserve=form.elements.fallbacks;
 const values=reserve.value.trim().split(/\s+/).filter(Boolean);
 if(!values.includes(url))reserve.value=[...values,url].join('\n');
 if(!reserve.closest('[hidden]'))reserve.focus();
 notice('Адрес добавлен в поле резервных серверов. Проверьте и сохраните профиль.');
}
function groupAssignmentForm(domain){modal('Группа правила',`<form id="group-assignment" data-domain="${esc(domain)}">${select('group',domain,[['','Без группы'],...(cfg.groups||[]).map(g=>[g.id,g.name])],cfg.rule_groups?.[domain]||'')}<button class="primary">Сохранить</button></form>`)}
async function openExplanation(domain='',type='A'){
 const types=[['A','A · IPv4'],['AAAA','AAAA · IPv6'],['HTTPS','HTTPS'],['SVCB','SVCB']];
 const selected=types.some(([value])=>value===type)?type:'A';
 modal('Как обрабатывается домен',`<form id="explain-form"><div class="field-grid">${field('domain','Точный домен',domain,'text','required placeholder="chatgpt.com"')}${select('type','Тип запроса',types,selected)}</div><button class="primary">Выполнить запрос и объяснить</button></form><div id="explain-result"><p class="muted">Проверка выполняет настоящий запрос внутри DNS-движка. Она не меняет правила и не входит в счётчики трафика.</p></div>`)
}
function explainResult(r){const local=r.path==='hosts',cached=r.path==='cache';return `<div class="explanation"><div class="panel-head"><h2 class="mono">${esc(r.domain)}</h2>${pathBadge(r.path)}</div><div class="status-list">${[['Тип / результат',r.type+' · '+r.rcode],['Ответ',(r.answers||[]).join(', ')||'Записей этого типа нет'],['Время обработки',ms(r.milliseconds)],['Сработавшее локальное правило',r.rule||'Нет'],['Источник',r.source?ownerName(r.source):'—'],['Группа',r.group?groupName(r.group):'—'],['Исключение',r.exclusion||'Нет'],['DNS-сервер',r.upstream||(local?'Внешний сервер не запрашивался':r.path==='ntp'?'Обычный DNS на bootstrap IP':'—')],['Ответ в кэше первоначально от',cached?(pathNames[r.origin]||r.origin):'—']].map(([k,v])=>`<div class="status-row"><span>${k}</span><span>${esc(v)}</span></div>`).join('')}</div>${r.error?`<div class="note warning">${esc(r.error)}</div>`:''}${r.profile==='gateway'&&[r.path,r.origin].includes('gateway')?`<div class="note">Активен Cloudflare Gateway. ${r.gateway_local===false?'Локальные подмены отключены. ':''}NXDOMAIN может быть результатом политики Gateway; это не отказ сервера.</div>`:''}${r.exclusion?'<p class="note">Исключение имеет приоритет над локальным HOSTS. Дальше действуют DNS-группы и общий профиль.</p>':''}${r.attempts?.length?`<h3>Попытки обращения к DNS</h3>${table(['Сервер','Результат','Время'],r.attempts.map(a=>`<tr><td class="mono">${esc(a.server)}${a.error?`<div class="error-text">${esc(a.error)}</div>`:''}</td><td>${a.state==='success'?'Получен ответ':a.state==='cancelled'?'Отменена после выбора ответа':'Ошибка обмена'}${a.error?`<div class="error-text">${esc(a.error)}</div>`:''}</td><td>${a.state==='cancelled'?'—':ms(a.milliseconds)}</td></tr>`).join(''))}`:''}<div class="actions">${ob('Открыть правило','rule',`data-domain="${esc(r.rule||r.domain)}"`)}${r.rule?ob('Назначить группу','assign-group',`data-domain="${esc(r.rule)}"`):''}</div></div>`}
document.addEventListener('click',async e=>{const b=e.target.closest('[data-observe]');if(!b)return;if(b.classList.contains('disabled'))return;const a=b.dataset.observe;try{
 if(a==='dns-catalog-open'){
  const host=$('#catalog-host');if(!host)return;
  host.innerHTML=host.firstElementChild?'':dnsCatalogPanel();
  if(host.firstElementChild){host.scrollIntoView();try{await refreshCatalogPanel()}catch(err){host.replaceChildren();throw err}}
  return;
 }
 if(a==='test-server'){
  const url=b.dataset.url,output=b.nextElementSibling;
  if(serverTestResults.get(url)==='Проверяем…')return;
  serverTestResults.set(url,'Проверяем…');output.textContent='Проверяем…';
  let message;try{message=await act('engine',{command:'test',argument:url})}catch(err){message=err.message}
  serverTestResults.set(url,message);output.textContent=message;
  return;
 }
 if(a==='dns-catalog-refresh'){
  dnsCatalog=await act('dns-catalog-refresh');renderCatalogFilters();await renderCatalogAddresses();
  notice(dnsCatalog.error||'Каталог проверен',!!dnsCatalog.error);return;
 }
 if(a==='dns-catalog-use')return stageCatalogAddress(b.dataset.url);
 if(a==='dns-subscription-edit')return dnsSubscriptionForm(b.dataset.id||'');
 if(a==='dns-subscription-refresh'){
  const st=await act('dns-subscription-refresh',{id:b.dataset.id});
  dnsSubscriptionStatuses[b.dataset.id]=st;dnsCatalogSubscription=null;renderDnsSubscriptions();
  notice(st.error||'Подписка проверена',!!st.error);
  return await renderCatalogAddresses();
 }
 if(a==='dns-subscription-delete'){
  if(confirm('Удалить DNS-подписку?'))await saveDnsSubscriptions((cfg.dns_subscriptions||[]).filter(s=>s.id!==b.dataset.id));
  return;
 }
 if(a==='tester'||a==='explain')return await openExplanation(b.dataset.domain,b.dataset.type);
 if(a==='rule')return await recordForm(b.dataset.domain);
 if(a==='assign-group')return groupAssignmentForm(b.dataset.domain);
 if(a==='new-group'||a==='edit-group')return groupForm(b.dataset.id||'');
 if(a==='preset-group'){
  const id=b.dataset.id;
  if(!Object.hasOwn(aiGroupPresets,id))return;
  if((cfg.groups||[]).some(g=>g.id===id))return groupForm(id,id);
  const preset=aiGroupPresets[id],previousGroups=cfg.groups,previousRules=cfg.rule_groups;
  const domains=preset.domains.filter(d=>!Object.hasOwn(previousRules||{},d));
  if(!domains.length)throw Error('Все домены уже назначены другим группам');
  cfg.groups=[...(previousGroups||[]),{id,name:preset.name,enabled:true,ai_dns:true,ai_transport:'auto',dns:''}];
  cfg.rule_groups={...previousRules,...Object.fromEntries(domains.map(d=>[d,id]))};
  try{await save()}catch(error){cfg.groups=previousGroups;cfg.rule_groups=previousRules;throw error}
  notice('Группа добавлена. Примените изменения.');
  return await groupsPage();
 }
 if(a==='delete-group'){if(!confirm('Удалить группу? Её правила останутся без группы. Просмотрите изменения перед применением.'))return;cfg.groups=cfg.groups.filter(g=>g.id!==b.dataset.id);for(const [d,id]of Object.entries(cfg.rule_groups||{}))if(id===b.dataset.id)delete cfg.rule_groups[d];await save();return groupsPage()}
 if(a==='pause-log'){logPaused=!logPaused;return await journalPage()}
 if(a==='toggle-log'){await api('journal',{method:'POST',body:JSON.stringify({enabled:!logRecording})});return await journalPage()}
 if(a==='clear-log'){if(!confirm('Очистить сохранённый журнал? Общие счётчики сохранятся.'))return;await api('journal',{method:'POST',body:JSON.stringify({clear:true})});logOffset=0;return await journalPage()}
 if(a==='flush-cache'){if(!confirm('Очистить кэш нашего DNS-движка? Кэш системного DNS и браузера не меняется.'))return;await api('cache',{method:'POST',body:'{}'});notice('Кэш DNS-движка очищен.');if(page==='home')return await dashboard()}
 if(a==='start-dns'||a==='stop-dns'){if(a==='stop-dns'&&!confirm('Остановить DNS? Панель останется доступна, но разрешение имён через службу прекратится.'))return;await act('engine',{command:a==='start-dns'?'start':'stop'});return await load()}
 if(a==='restart-dns'){if(confirm('Перезапустить DNS? Журнал и статистика в памяти будут сброшены.')){await act('engine',{command:'restart'});return await load()}}
 if(a==='log-prev'||a==='log-next'){logOffset=Math.max(0,logOffset+(a==='log-next'?50:-50));return await journalPage()}
 }catch(err){observeError(err.message)}});
document.addEventListener('change',async e=>{if(e.target.closest('#dns-catalog-filters')){try{await renderCatalogAddresses()}catch(err){observeError(err.message)}return}if(e.target.matches('#group-form [name=ai_dns]')){e.target.form.elements.dns.disabled=e.target.checked;e.target.form.elements.ai_transport.disabled=!e.target.checked;return}if(e.target.id==='chart-window'){chartMinutes=Number(e.target.value);return dashboard()}if(e.target.matches('[data-group-toggle]')){const g=cfg.groups.find(g=>g.id===e.target.dataset.groupToggle);g.enabled=e.target.checked;try{await save();notice('Группа сохранена. Просмотрите и примените изменения HOSTS.');if(page==='groups')groupsPage()}catch(err){g.enabled=!g.enabled;e.target.checked=g.enabled;observeError(err.message)}}});
document.addEventListener('submit',async e=>{const f=e.target;if(!['explain-form','journal-filters','group-form','group-assignment','hosts-mode-form','dns-subscription-form'].includes(f.getAttribute('id')))return;e.preventDefault();e.stopImmediatePropagation();const v=Object.fromEntries(new FormData(f));try{
 if(f.id==='dns-subscription-form'){
  const old=f.dataset.id;
  const source={id:old||'dns-'+Date.now().toString(36),name:v.name.trim(),url:v.url.trim(),interval_minutes:Number(v.interval_minutes),enabled:!!v.enabled};
  const sources=cfg.dns_subscriptions||[];
  await saveDnsSubscriptions(old?sources.map(s=>s.id===old?source:s):[...sources,source]);
  $('#modal').close();notice('DNS-подписка сохранена.');return;
 }
 if(f.getAttribute('id')==='explain-form'){const button=f.querySelector('button');button.disabled=true;$('#explain-result').innerHTML='<p class="muted">Выполняется DNS-запрос…</p>';try{const r=await api('explain',{method:'POST',body:JSON.stringify(v)});$('#explain-result').innerHTML=explainResult(r)}finally{button.disabled=false}return}
 if(f.getAttribute('id')==='journal-filters'){logSearch=v.q;logPath=v.path;logOffset=0;return await journalPage()}
 if(f.id==='hosts-mode-form'){
  const previous=cfg.hosts_enabled;
  if(previous&&!v.hosts_enabled&&!confirm('Отключить локальные записи HOSTS после применения изменений?')){f.elements.hosts_enabled.checked=true;return}
  cfg.hosts_enabled=!!v.hosts_enabled;
  try{await save()}catch(error){cfg.hosts_enabled=previous;throw error}
  notice('Режим HOSTS сохранён. Примените изменения.');
  return await groupsPage();
 }
 if(f.getAttribute('id')==='group-form'){
  const prior=JSON.parse(JSON.stringify(cfg)), id=v.id, old=f.dataset.id;
  const groups=cfg.groups||[], assignments=cfg.rule_groups||{};
  if(!old&&groups.some(group=>group.id===id))throw Error('Такой ID группы уже существует');
  const {unique,invalid}=groupDomainList(v.domains);
  if(invalid)throw Error('Проверьте домен: '+invalid);
  const domains=[...unique.keys()];
  const available=domains.filter(domain=>!f.hasAttribute('data-preset')||!Object.hasOwn(assignments,domain)||assignments[domain]===id);
  if(f.hasAttribute('data-preset')&&!available.length)throw Error('Добавьте домен, который ещё не назначен другой группе');
  const group={id,name:v.name,enabled:!!v.enabled,ai_dns:!!v.ai_dns,ai_transport:f.elements.ai_transport.value,dns:f.elements.dns.value.trim()};
  cfg.groups=old?groups.map(existing=>existing.id===old?group:existing):[...groups,group];
  cfg.rule_groups=assignments;
  for(const [domain,groupId] of Object.entries(assignments))if(groupId===id)delete assignments[domain];
  for(const domain of available)assignments[domain]=id;
  try{await save()}catch(err){cfg=prior;throw err}
  $('#modal').close();
  notice('Группа сохранена. Просмотрите и примените изменения HOSTS.');
  return groupsPage();
 }
 if(f.getAttribute('id')==='group-assignment'){const prior=JSON.parse(JSON.stringify(cfg));cfg.rule_groups=cfg.rule_groups||{};if(v.group)cfg.rule_groups[f.dataset.domain]=v.group;else delete cfg.rule_groups[f.dataset.domain];try{await save()}catch(err){cfg=prior;throw err}$('#modal').close();notice('Назначение сохранено. Просмотрите и примените изменения HOSTS.');if(page==='groups')groupsPage()}
 }catch(err){observeError(err.message)}});
setInterval(async()=>{if(typeof page==='undefined'||runtimeBusy||working||$('#modal').open||document.hidden)return;if(!['home','logs','diagnostics','dns','groups'].includes(page))return;if(page==='logs'&&logPaused)return;if(page==='logs'&&document.activeElement?.closest('#journal-filters'))return;runtimeBusy=true;try{if(page==='home')await dashboard();else if(page==='diagnostics')await refreshDiagnosticStatistics();else if(page==='dns')await refreshUpstreamStatus();else if(page==='groups')await refreshAiGroups();else await journalPage(true)}catch(err){if(page==='logs'&&$('#journal-live'))$('#journal-live').innerHTML=`<p class="error-text">${esc(err.message)}</p>`}finally{runtimeBusy=false}},5000);

function updateHeader(){
 document.body.dataset.page=page;if(page!=='home'){delete document.body.dataset.dashboard;chartObserver.disconnect()}
 const home=page==='home';$('#title').textContent=home?(status.dns_ok?'DNS работает под вашим контролем':status.dns_running===false?'DNS-служба остановлена':'DNS требует внимания'):titles[page];
 if(home)$('#subtitle').textContent=`${status.platform} / ${status.architecture}${status.dns_profile==='gateway'?' · Cloudflare Gateway':''}`;
}

function resourcePanel(data){
 const r=data.router_resources||{},d=data.dns_resources||{},m=data.manager_resources||{};
 const cpu=v=>v===null||v===undefined?'Сбор данных…':msNumber(v)+'%';
 const cores=r.cores%10===1&&r.cores%100!==11?'ядро':r.cores%10>=2&&r.cores%10<=4&&!(r.cores%100>=12&&r.cores%100<=14)?'ядра':'ядер';
 const peaks=[data.manager_last_update_peak_kib?'HOSTS — '+memory(data.manager_last_update_peak_kib):'',data.manager_last_task_peak_kib?'панель — '+memory(data.manager_last_task_peak_kib):''].filter(Boolean);
 return `<section class="panel resource-panel"><h2>Ресурсы роутера и менеджера</h2>${r.available?`<div class="resource-router"><div class="router-stat"><div class="status-row"><span>CPU роутера · ${r.cores} ${cores}</span><strong>${cpu(r.cpu_percent)}</strong></div><progress value="${r.cpu_percent||0}" max="100" aria-label="CPU роутера"></progress></div><div class="router-stat"><div class="status-row"><span>RAM роутера · занято / всего</span><strong>${memory(r.used_kib)} / ${memory(r.total_kib)}</strong></div><progress value="${r.used_kib}" max="${r.total_kib||1}" aria-label="RAM роутера"></progress></div></div><p class="resource-uptime muted">Доступно: ${memory(r.available_kib)}</p>`:'<p class="muted">Системные показатели недоступны.</p>'}<div class="resource-processes">${[['DNS-служба',d],['Менеджер и панель',m]].map(([name,v])=>`<div class="resource-process"><h3>${name}</h3><div class="status-row"><span>CPU</span><strong>${v.available?cpu(v.cpu_percent):'Недоступно'}</strong></div><div class="status-row"><span>RAM · RSS</span><strong>${v.available?memory(v.rss_kib):'Недоступно'}</strong></div><div class="status-row"><span>Анонимная память</span><strong>${v.available?memory(v.anonymous_kib):'Недоступно'}</strong></div></div>`).join('')}</div><p class="resource-note muted">CPU — доля общей мощности роутера. RSS включает общие страницы бинарника; сумму RSS нельзя считать точным общим расходом RAM.</p>${peaks.length?`<p class="resource-peaks muted">Пики временных процессов: ${peaks.join(' · ')}. Память освобождается после завершения.</p>`:''}</section>`
}
