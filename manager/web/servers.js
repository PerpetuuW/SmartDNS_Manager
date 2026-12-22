'use strict';
const selectionModes=[['ordered','По порядку'],['fastest','Авто по задержке']];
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
  ${s.probe_http_version?'<div>Фоновая проверка · '+esc(s.probe_http_version)+'</div>':''}
  <div>TLS ${s.tls_verified?'подтверждён':'без подтверждения'}</div>
  ${s.dnssec==='rejected'?'<div class="error-text">DNSSEC: проверка не пройдена, исключён из DNS-профилей</div>':
    s.dnssec==='validating'?'<div>DNSSEC: проверка пройдена</div>':
    s.dnssec==='unknown'?'<div>DNSSEC: проверка не дала подтверждения</div>':''}
  <div>${s.connected?'Соединение было открыто после обмена':'Открытое соединение не зафиксировано'}${s.reused?' · повторное использование':''}</div>
  ${s.connect_ms?`<div>Установка соединения ${ms(s.connect_ms)}</div>`:''}${probeFailure(s)}`;
}
function upstreamTable(data){
 const headings=['Сервер / протокол','Список','Доступность','Последний отклик','Последняя проверка','Ошибок / обменов'];
 const reason={order:'по порядку',latency:'быстрее по проверкам',failure:'после сбоя',dnssec:'по проверке DNSSEC'};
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
   <summary><span>Подробности</span><span class="error-text">Ошибок: ${num(s.failures)}</span></summary>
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
function statusFilter(){
 return new URLSearchParams(location.hash.split('?')[1]).get('profile')||'';
}
function upstreamStatus(data){
 if(data.error)return `<p class="error-text">${esc(data.error)}</p>`;
 const key=statusFilter();
 if(!key)return upstreamTable(data);
 const main=key==='main',p=main?dnsDraft:namedProfile(key.slice(8));
 if(!p)return '<p class="empty">Профиль не найден</p>';
 const addresses=new Set([...p.upstreams,...p.fallbacks]);
 const upstreams=(data.upstreams||[]).filter(s=>main?s.pool!=='group':s.pool==='group'&&addresses.has(s.server));
 return upstreams.length?upstreamTable({upstreams}):'<p class="empty">Нет активных серверов. Проверьте назначение групп и применение изменений.</p>';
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
const dnsCatalogStates={confirmed:'Геообход проверен',experimental:'Экспериментальный',unavailable:'Временно недоступен'};
let dnsCatalog,dnsSubscriptionStatuses={},dnsCatalogSubscription;
function dnsCatalogPanel(){return `<section class="panel" id="dns-catalog">
 <div class="panel-head"><h2>Каталог Smart DNS</h2><div class="actions">${ob('Обновить каталог','dns-catalog-refresh')}${ob('Добавить DNS-подписку','dns-subscription-edit','','primary')}</div></div>
 <p class="muted" id="dns-catalog-meta">Загружаем каталог…</p>
 <div class="field-grid" id="dns-catalog-filters"></div><div id="dns-catalog-results"></div>
 <form id="manual-catalog-form" hidden><label>Адреса для ротации DNS-AI<textarea name="urls" rows="5" placeholder="По одному адресу https://, tls://, quic:// или h3:// на строку">${esc((cfg.manual_smart_dns||[]).join('\n'))}</textarea></label><button class="primary">Сохранить ручные записи</button></form>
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
function visibleCatalogProviders(){
 return (dnsCatalog?.catalog?.providers||[]).map(p=>{
  const endpoints=p.endpoints||[{url:p.url,protocol:catalogProtocol(p.url),status:p.status}];
  return {...p,endpoints:endpoints.filter(e=>e.status!=='retired')};
 }).filter(p=>p.endpoints.length);
}
function renderCatalogFilters(){
 const el=$('#dns-catalog-filters'),meta=$('#dns-catalog-meta');
 if(!el||!meta)return;
 const sources=cfg.dns_subscriptions||[],providers=visibleCatalogProviders();
 const old=Object.fromEntries([...el.querySelectorAll('select')].map(field=>[field.name,field.value]));
 const origin=old.origin==='@manual'?'@manual':sources.some(s=>s.id===old.origin)?old.origin:'@catalog';
 meta.textContent=[dnsCatalog?.builtin?'Встроенный каталог':'Каталог GitHub',dnsCatalog?.updated&&'Проверен '+date(dnsCatalog.updated),dnsCatalog?.error].filter(Boolean).join(' · ');
 el.innerHTML=select('origin','Источник',[['@catalog','Каталог Smart DNS'],['@manual','Ручные записи'],...sources.map(s=>[s.id,s.name])],origin)+
  select('provider','Поставщик',[['','Все'],...providers.map(p=>[p.id,p.name])],old.provider||'')+
  select('protocol','Протокол',[['','Все'],...Object.entries(dnsTransportNames)],old.protocol||'')+
  select('health','Доступность',[['','Любая'],...Object.entries(catalogHealth)],old.health||'')+
  select('service','Геообход',[['','Любой'],['chatgpt','ChatGPT'],['claude','Claude'],['gemini','Gemini'],['grok','Grok'],['openrouter','OpenRouter']],old.service||'');
}
function catalogProtocol(url){
 return {'h3':'doh3','https':'doh','quic':'doq','tls':'dot'}[url.split(':')[0]];
}
async function renderCatalogAddresses(){
 const container=$('#dns-catalog-results'),el=$('#dns-catalog-filters');
 if(!container||!el||!el.querySelector('select'))return;
 const [origin,provider,protocol,health,service]=[...el.querySelectorAll('select')].map(f=>f.value);
 const manual=origin==='@manual';
 $('#manual-catalog-form').hidden=!manual;
 for(const name of ['health','service'])el.querySelector('[name='+name+']').disabled=manual;
 el.querySelector('[name=provider]').disabled=origin!=='@catalog';
 let rows=[];
 if(origin==='@catalog'){
  for(const p of visibleCatalogProviders()){
   if(provider&&p.id!==provider)continue;
   for(const e of p.endpoints)rows.push({...e,name:p.name,enabled:p.enabled!==false});
  }
 }else if(origin==='@manual'){
  rows=(cfg.manual_smart_dns||[]).map(url=>({url,protocol:catalogProtocol(url),name:'Ручная запись',enabled:true}));
 }else{
  if(dnsCatalogSubscription?.id!==origin){
   const data=await api('dns-subscriptions?id='+encodeURIComponent(origin));
   if(!container.isConnected||el.querySelector('[name=origin]').value!==origin)return;
   dnsCatalogSubscription={id:origin,data};return renderCatalogAddresses();
  }
  const name=(cfg.dns_subscriptions||[]).find(s=>s.id===origin)?.name||origin;
  rows=(dnsCatalogSubscription.data.endpoints||[]).map(url=>({url,protocol:catalogProtocol(url),name,enabled:true}));
 }
 rows=rows.filter(r=>(!protocol||r.protocol===protocol)&&(manual||!health||(r.reachability||'untested')===health)&&(manual||!service||r.services?.includes(service)));
 container.innerHTML=rows.length?table(['Поставщик / адрес','Протокол','Проверка',''],rows.map(r=>`<tr>
  <td>${esc(r.name)}<div class="mono server-name">${esc(r.url)}</div></td><td>${esc(dnsTransportNames[r.protocol]||r.protocol)}</td>
  <td>${esc(r.enabled?dnsCatalogStates[r.status]||'Без проверки геообхода':'Отключён')}<div class="muted">${esc(catalogHealth[r.reachability]||catalogHealth.untested)}</div></td>
  <td>${r.enabled?ob('Выбрать','dns-catalog-use',`data-url="${esc(r.url)}"`,'small'):''}</td></tr>`).join('')):'<p class="muted">Нет адресов для выбранных фильтров.</p>';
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
async function catalogPage(){
 const p=await pageRead('dns-profile');
 if(page!=='dns-catalog')return;
 dnsDraft=p;
 $('#content').innerHTML=profileTabs()+dnsCatalogPanel();
 await refreshCatalogPanel();
}
function profileOptions(){
 return namedProfiles().map(p=>['profile:'+p.id,p.name]);
}
function stageCatalogAddress(url){
 const options=[...profileOptions(),['new','＋ Новый профиль']];
 if(dnsDraft.mode!=='gateway')options.unshift(['main','Основной DNS']);
 modal('Добавить сервер',`<p class="mono">${esc(url)}</p>
  <div id="catalog-target">${select('target','Профиль',options,options[0][0])}
  ${select('pool','Список',[['upstreams','Основные'],['fallbacks','Резервные']],options[0][0]==='main'?'fallbacks':'upstreams')}
  <button type="button" class="primary">Открыть профиль</button></div>`);
 const box=$('#catalog-target');
 box.querySelector('button').onclick=()=>{
  const target=box.querySelector('[name=target]').value,pool=box.querySelector('[name=pool]').value;
  $('#modal').close();
  if(target==='main')editProfile();
  else profileForm(target==='new'?'':target.slice(8));
  const fields=$('#modal-body form').elements;
  const existing=['upstreams','fallbacks'].find(key=>fields[key].value.split(/\s+/).includes(url));
  if(!existing)fields[pool].value=[fields[pool].value.trim(),url].filter(Boolean).join('\n');
  fields[existing||pool].focus();
  if(existing)observeError('Адрес уже есть в этом профиле.');
 };
}
let dnsDraft=null;
function poolEditor(name,title,urls){
 return `<label>${title}<textarea name="${name}" rows="4" spellcheck="false">${esc(urls.join('\n'))}</textarea></label>
  <div class="actions">${['up','down'].map((dir,i)=>`<button type="button" class="small" data-move-pool="${name}" data-dir="${dir}">${i?'↓ Ниже':'↑ Выше'}</button>`).join('')}</div>`;
}
function showProfileFields(form){
 const gateway=form.elements.mode.value==='gateway';
 form.querySelector('[data-gateway-fields]').hidden=!gateway;
 form.querySelector('[data-normal-fields]').hidden=gateway&&!form.elements.allow_fallback.checked;
}
function editProfile(){
 const p=dnsDraft;
 modal('Основной DNS',`<form id="dns-profile-form">
  ${select('mode','Профиль',[['normal','Обычный DNS'],['gateway','Cloudflare Gateway']],p.mode)}
  <div data-gateway-fields>${select('gateway_selection','Выбор сервера Gateway',selectionModes,p.gateway_selection||'ordered')}
   ${poolEditor('gateway_endpoints','Персональные адреса Gateway (DoH или DoT)',p.gateway_endpoints||(p.endpoint?[p.endpoint]:[]))}
   <p class="muted">По одному адресу на строку. В режиме «По порядку» первым используется верхний адрес.</p>
   ${toggle('local','Сохранять локальные HOSTS в Gateway',p.local)}
   <p class="muted">Домены с отдельным DNS группы идут напрямую на её сервер. Политики Gateway действуют для остальных внешних запросов.</p>
   ${toggle('allow_fallback','При отказе разрешить обход фильтрации Gateway',p.allow_fallback)}
   ${status.platform==='OpenWrt'?'<p class="muted">Разрешение также включает переход на штатный DNS OpenWrt при остановке службы или отказе всех серверов. Без разрешения в этих случаях DNS будет недоступен.</p>':''}</div>
  <div data-normal-fields>${select('server_selection','Выбор сервера',selectionModes,p.server_selection||'ordered')}
   <p class="muted">В режиме «По порядку» серверы используются сверху вниз. Чтобы переместить адрес, выберите строку. Резерв используется при отказе основных.</p>
   ${poolEditor('upstreams','Основные серверы',p.upstreams)}${poolEditor('fallbacks','Резервные серверы',p.fallbacks)}
  </div><button class="primary">Применить профиль и перезапустить DNS</button></form>`);
 showProfileFields($('#dns-profile-form'));
}
async function dnsPage(){
 const hash=location.hash;
 const [p,live]=await Promise.all([pageRead('dns-profile'),pageRead('upstreams').catch(e=>({error:e.message}))]);
 if(page!=='dns'||location.hash!==hash)return;
 dnsDraft=p;
 $('#content').innerHTML=profileTabs()+`<section class="panel"><div class="panel-head"><h2>Состояние серверов</h2>
  ${select('status_profile','Показать',[['','Все серверы'],['main','Основной DNS'],...profileOptions()],statusFilter())}</div>
  <div id="dns-server-status">${upstreamStatus(live)}</div></section>
  <details class="panel"><summary>Проверка DNS-службы</summary><div class="actions">${btn('Состояние DNS-службы','engine-status')}${btn('Проверить HOSTS','engine-hosts-check')}${link('Скачать активный HOSTS','hosts')}</div>
  <form id="upstream-form">${field('url','Проверить другой сервер','','text','required placeholder="tls://dns.example.com"')}<button>Проверить</button></form>
  <output id="engine-output" aria-live="polite"></output></details>`;
 $('#content select[name=status_profile]').onchange=e=>{
  location.hash=e.target.value?'dns?profile='+encodeURIComponent(e.target.value):'dns';
 };
}
