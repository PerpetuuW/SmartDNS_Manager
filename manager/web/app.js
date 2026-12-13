'use strict';
const $=s=>document.querySelector(s), esc=s=>String(s??'').replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
const date=s=>!s||String(s).startsWith('0001')?'Ещё не было':new Date(s).toLocaleString('ru-RU',{dateStyle:'short',timeStyle:'short'});
let cfg,status,page='home',offset=0,query='',sourceFilter='',stateFilter='',groupFilter='',pending=null,working=0;
async function api(path,options={}){const r=await fetch('/api/'+path,{...options,headers:{'Content-Type':'application/json',...options.headers}});const v=await r.json();if(!r.ok)throw new Error(v.error||'Ошибка запроса');return v}
let noticeTimer;
function notice(text,error=false){
 clearTimeout(noticeTimer);
 const n=$('#notice');
 n.hidden=false;
 n.className=error?'error':'';
 n.textContent=text;
 if(!error)noticeTimer=setTimeout(()=>{n.hidden=true},10000);
}
async function busy(fn){working++;$('#busy').hidden=false;try{return await fn()}catch(e){notice(e.message,true);throw e}finally{working--;$('#busy').hidden=working===0}}
async function act(action,body={}){return busy(()=>api('action',{method:'POST',body:JSON.stringify({action,...body})}))}
async function save(next=cfg){await busy(()=>api('config',{method:'PUT',body:JSON.stringify(next)}));cfg=next;notice('Настройки сохранены. DNS-записи вступят в силу после просмотра и применения изменений.')}
function btn(text,action,cl=''){return `<button class="${cl}" data-action="${action}">${esc(text)}</button>`}
function link(text,kind,id=''){return `<a class="button small" href="/api/export?kind=${kind}&id=${encodeURIComponent(id)}">${esc(text)}</a>`}
function toggle(name,text,value){return `<label class="toggle"><input type="checkbox" name="${name}" ${value?'checked':''}>${esc(text)}</label>`}
function field(name,text,value,type='text',extra=''){return `<label>${esc(text)}<input name="${name}" type="${type}" value="${esc(value)}" ${extra}></label>`}
function select(name,text,values,value){return `<label>${esc(text)}<select name="${name}">${values.map(v=>`<option value="${esc(v[0])}" ${String(v[0])===String(value)?'selected':''}>${esc(v[1])}</option>`).join('')}</select></label>`}
function table(head,body){return `<div class="table-wrap"><table><thead><tr>${head.map(x=>`<th>${x}</th>`).join('')}</tr></thead><tbody>${body||`<tr><td colspan="${head.length}" class="empty">Здесь пока ничего нет</td></tr>`}</tbody></table></div>`}
function modal(title,html){$('#modal-title').textContent=title;$('#modal-body').innerHTML=html;$('#modal').showModal()}
const icon=name=>`<svg class="svg-icon" aria-hidden="true"><use href="#i-${name}"/></svg>`;
const sectionIcons={home:'grid',sources:'download',records:'list',dns:'globe',diagnostics:'activity',settings:'settings'};
const subtitles={home:'Всё важное — на одном экране.',sources:'Подписки и поставщики DNS-записей.',records:'Ваши правила разрешения доменов.',dns:'Зашифрованные запросы и состояние службы.',diagnostics:'Проверка доменов и статистика DNS-запросов.',settings:'Параметры и резервные копии.'};
const titles={home:'Обзор',sources:'Источники',records:'DNS-записи',dns:'DNS и DoQ',diagnostics:'Диагностика и статистика',settings:'Настройки'};
Object.assign(titles,{groups:'Группы правил',logs:'Журнал DNS-запросов',dns:'DNS-серверы'});
Object.assign(subtitles,{groups:'Правила по назначению, общие переключатели и явное применение.',logs:'Реальные ответы и способы обработки, без записи на флешку.'});
Object.assign(sectionIcons,{groups:'layers',logs:'list'});
async function load(){page=location.hash.slice(1)||'home';if(page==='updates')page='settings';if(page==='statistics')page='diagnostics';if(!titles[page])page='home';$('#title').textContent=titles[page];$('#subtitle').textContent=subtitles[page];$('#home-uptime').hidden=true;$('#section-icon use').setAttribute('href','#i-'+sectionIcons[page]);setNav(false);document.querySelectorAll('nav a').forEach(a=>(a.classList.toggle('active',a.hash==='#'+page),a.setAttribute('aria-current',a.hash==='#'+page?'page':'false')));const requested=page;try{const values=await Promise.all([api('config'),api(['sources','diagnostics'].includes(requested)?'status':'status?summary=1')]);if(page!==requested)return;[cfg,status]=values;$('#connection').className='badge '+(status.dns_ok?'ok':'error');$('#connection').textContent=status.dns_ok?'● DNS работает':'● DNS требует проверки';updateHeader();await render();if(page===requested)animateSection(requested)}catch(e){notice(e.message,true)}}
let lastAnimatedSection;
function animateSection(section){
 if(section===lastAnimatedSection)return;
 lastAnimatedSection=section;
 if(document.documentElement.hasAttribute('data-simple') || matchMedia('(prefers-reduced-motion: reduce)').matches || !getComputedStyle(document.documentElement).getPropertyValue('--violet-enter').trim())return;
 const cards=document.querySelectorAll('#content .panel, #content .overview-metrics .card');
 for(const [index,card] of Array.from(cards).entries()){
  if(index>=16)break;
  card.animate([{opacity:0,transform:'translateY(8px)'},{opacity:1,transform:'none'}],
   {duration:260,delay:Math.min(index,7)*32,easing:'ease-out',fill:'backwards'});
 }
}
async function render(){const fn={home,sources,records,dns:dnsPage,diagnostics,settings,groups:groupsPage,logs:journalPage}[page];try{await fn()}catch(e){notice(e.message,true)}}
async function home(){await dashboard()}
function applyButton(){return btn('Применить изменения','apply-rules','primary')}
function sources(){
 const items=cfg.sources.map(source=>{
  const st=status.state.sources[source.id]||{}, id=esc(source.id);
  const name=esc(source.name), state=esc(st.error||st.status||'Не загружен');
  const controls=`<input aria-label="Включить ${name}" type="checkbox" data-toggle-source="${id}" ${source.enabled?'checked':''}>`;
  const details=`${source.description?`<div class="muted">${esc(source.description)}</div>`:''}<div class="mono">${esc(source.url)}</div>
   <div>Приоритет ${Number(source.priority)} · Доменов / IP: ${st.domains||0} / ${st.ips||0}</div>
   <div>Проверка: ${date(st.checked)}</div>${st.sha256?'<div class="mono">SHA256 '+esc(st.sha256)+'</div>':''}
   <div class="actions">${btn('Изменить','edit-source:'+id,'small')}${btn('Проверить','fetch-source:'+id,'small')}${link('Файл','source',source.id)}${btn('Удалить','delete-source:'+id,'small danger')}</div>`;
  return {name,state,controls,details,error:!!st.error,success:date(st.success)};
 });
 const rows=items.map(({name,state,controls,details,error,success})=>`<tr><td><details><summary>${name}</summary>${details}</details></td>
  <td class="${error?'error-text':''}">${state}</td><td>${success}</td><td>${controls}</td></tr>`).join('');
 const cards=items.map(({name,state,controls,details,error,success})=>`<li class="adaptive-card source-card">
  <div class="source-card-head"><strong>${name}</strong>${controls}</div>
  <div class="${error?'error-text':'muted'}">${state}</div>
  <div class="source-card-date"><span class="muted">Последняя загрузка</span><span>${success}</span></div>
  <details class="adaptive-details"><summary>Подробности</summary>${details}</details>
 </li>`).join('');
 $('#content').innerHTML=`<section class="panel"><div class="panel-head"><h2>Подписки HOSTS</h2><div class="actions">${btn('＋ Добавить источник','add-source')}${applyButton()}</div></div>
  ${items.length?`<div class="adaptive-list source-list"><div class="adaptive-table">${table(['Источник','Состояние','Последняя успешная загрузка','Включён'],rows)}</div>
   <ul class="adaptive-cards source-cards" role="list" aria-label="Подписки HOSTS">${cards}</ul></div>`:'<p class="empty">Здесь пока ничего нет</p>'}</section>${hostsUpdates()}`;
}
const hostsIntervals=[[10,'10 минут'],[30,'30 минут'],[60,'1 час'],[120,'2 часа'],[180,'3 часа'],[360,'6 часов'],[720,'12 часов'],[1440,'24 часа']];
const hostsInterval=settings=>settings.interval_minutes??settings.interval_hours*60;
function sourceForm(id){const s=cfg.sources.find(x=>x.id===id)||{id:'custom-'+Date.now().toString(36),name:'',description:'',url:'https://',format:'hosts',enabled:false,priority:40,interval_minutes:360};modal(id?'Изменить источник':'Новый источник',`<form id="source-form" data-id="${esc(id||'')}"><div class="field-grid">${field('name','Название',s.name,'text','required maxlength="120"')}${field('id','ID',s.id,'text',id?'readonly':'required pattern="[a-z0-9](?:[a-z0-9_]|-){0,47}"')}${id?'':select('origin','Источник',[['url','По ссылке'],['file','Из файла']],'url')}<div data-source-url>${field('url',id?'Адрес источника':'HTTPS URL',s.url,'text','required')}</div>${id?'':'<label data-source-file hidden>Файл HOSTS<input type="file" name="file" disabled></label>'}${field('description','Описание',s.description)}${field('priority','Приоритет',s.priority,'number','required min="0" max="10000"')}${select('interval_minutes','Проверять каждые',hostsIntervals,hostsInterval(s))}</div>${toggle('enabled','Включить источник',s.enabled)}${toggle('import_groups','Импортировать группы из источника',s.import_groups)}<p class='muted'>Для своего HOSTS используйте заголовки # group: Название.</p><p class="muted">При смене URL старый кэш не применяется к новому адресу.</p><button class="primary">Сохранить</button></form>`)}
function recordGroupChoices(ungrouped='Без группы'){
 return [['',ungrouped],...(cfg.groups||[]).map(g=>[g.id,g.name])];
}
function assignRecordGroup(config,domain,group){
 if(group)config.rule_groups[domain]=group;
 else delete config.rule_groups[domain];
}
function recordRow(r){
 const domain=esc(r.domain),id=encodeURIComponent(r.domain);
 const state=r.pending?'Ожидает применения':r.hosts_enabled?'Применено':'HOSTS выключены';
 const reasons=[];
 if(!r.hosts_enabled&&r.pending)reasons.push('HOSTS выключены в настройках');
 if(!r.enabled)reasons.push('Запись отключена');
 if(r.exclusion)reasons.push('Исключение: '+r.exclusion);
 if(r.disabled_by)reasons.push('Отключено правилом '+r.disabled_by);
 if(r.group_disabled)reasons.push('Группа HOSTS отключена');
 const automatic=r.group?.startsWith('auto:')?'Из источника: '+r.group_name:
   cfg.sources.some(s=>s.id===r.source&&s.import_groups)?'Группа из источника':'Без группы';
 const options=recordGroupChoices(automatic).map(([v,t])=>`<option value="${esc(v)}" ${cfg.rule_groups[r.domain]===v?'selected':''}>${esc(t)}</option>`).join('');
 return `<tr><td><input type="checkbox" data-record-enabled="${domain}" aria-label="Включить запись ${domain}" ${r.enabled?'checked':''}></td>
 <td><strong>${domain}</strong>${r.conflicts?.length?'<span class="pill">конфликт</span>':''}</td>
 <td class="mono">${r.ips.map(esc).join('<br>')}</td><td>${esc(r.source)}<div class="muted">${esc(r.type)}</div></td>
 <td><span>${state}</span>${reasons.map(t=>`<div class="muted">${esc(t)}</div>`).join('')}</td>
 <td>${esc(r.status)}${r.last_check?`<div class="muted">${date(r.last_check.time)}</div>`:''}</td>
 <td><select data-record-group="${domain}" aria-label="Группа для ${domain}">${options}</select></td>
 <td><div class="actions">${btn('Правило','edit-record:'+id,'small')}${btn('Проверить','diagnose-record:'+id,'small')}</div></td></tr>`;
}
async function setRecordOption(control){
 const domain=control.dataset.recordGroup??control.dataset.recordEnabled;
 const next={...cfg,rule_groups:{...cfg.rule_groups},disabled:[...cfg.disabled]};
 if(control.hasAttribute('data-record-group'))assignRecordGroup(next,domain,control.value);
 else if(control.checked)next.disabled=next.disabled.filter(x=>x!==domain);
 else if(!next.disabled.includes(domain))next.disabled.push(domain);
 const content=$('#content');
 content.inert=true;
 try{
  await save(next);
  if(page==='records')await records();
 }catch(error){
  if(control.hasAttribute('data-record-group'))control.value=cfg.rule_groups[domain]||'';
  else control.checked=!cfg.disabled.includes(domain);
  notice(error.message,true);
 }finally{content.inert=false}
}
async function records(){const p=await api(`records?offset=${offset}&limit=50&q=${encodeURIComponent(query)}&source=${encodeURIComponent(sourceFilter)}&state=${encodeURIComponent(stateFilter)}&group=${encodeURIComponent(groupFilter)}`);if(page!=='records')return;$('#content').innerHTML=`<p class="help">Ручные записи важнее подписок. Исключения отключают подмену HOSTS для домена. Дальше действуют DNS-группы и общий профиль.</p><section class="panel"><div class="panel-head"><h2>Правила разрешения</h2><div class="actions tight">${applyButton()}${btn('＋ Добавить запись','add-record','primary')}</div></div><form id="filters" class="filters"><input name="q" aria-label="Поиск домена" placeholder="Найти домен…" value="${esc(query)}"><select name="source" aria-label="Источник"><option value="">Все источники</option>${[['manual','Ручные'],...cfg.sources.map(x=>[x.id,x.name])].map(([v,t])=>`<option value="${v}" ${sourceFilter===v?'selected':''}>${esc(t)}</option>`).join('')}</select><select name="group" aria-label="Группа"><option value="">Все группы</option><option value="ungrouped" ${groupFilter==='ungrouped'?'selected':''}>Без группы</option>${[...(cfg.groups||[]),...(p.imported_groups||[])].map(g=>`<option value="${esc(g.id)}" ${groupFilter===g.id?'selected':''}>${esc(g.name)}</option>`).join('')}</select><select name="state" aria-label="Проверка HTTPS">${['','Не проверено','Работает','DNS работает, сервис не проверен','Соединение недоступно','Ошибка TLS или сертификата','Таймаут','Неизвестно'].map(v=>`<option value="${v}" ${stateFilter===v?'selected':''}>${v||'Все проверки HTTPS'}</option>`).join('')}</select><button>Найти</button></form>${table(['Вкл.','Домен','IP-адреса','Источник / тип','Состояние правила','Проверка HTTPS','Группа','Действия'],p.rows.map(recordRow).join(''))}<div class="pager"><span class="muted">${p.total?offset+1:0}–${Math.min(offset+50,p.total)} из ${p.total}</span><div class="actions tight"><button data-action="prev" ${offset===0?'disabled':''}>←</button><button data-action="next" ${offset+50>=p.total?'disabled':''}>→</button></div></div></section><section class="panel"><h2>Исключения и отключённые записи</h2><p class="muted">Исключение важнее любой ручной записи. Маска *.example.com не исключает сам example.com.</p>${cfg.exclusions.map(d=>`<div class="status-row"><span>${esc(d)}</span>${btn('Убрать исключение','unexclude:'+encodeURIComponent(d),'small')}</div>`).join('')}${cfg.disabled.map(d=>`<div class="status-row"><span>${esc(d)}</span>${btn('Включить запись','enable:'+encodeURIComponent(d),'small')}</div>`).join('')}${cfg.exclusions.length||cfg.disabled.length?'':'<span class="muted">Нет исключений и отключённых записей</span>'}</section>`}
async function recordForm(domain=''){let ips=cfg.manual[domain]||[],variants=[];if(domain){const p=await api('records?limit=100&q='+encodeURIComponent(domain));const r=p.rows.find(r=>r.domain===domain);ips=r?.ips||ips;variants=r?.conflicts||[]}modal(domain?'Настроить правило':'Добавить DNS-запись',`<form id="record-form"><div class="field-grid">${field('domain','Домен или *.example.com',domain,'text','required')}${field('ips','IP через запятую',ips.join(', '),'text','required')}${select('group','Группа',recordGroupChoices(),cfg.rule_groups[domain]||'')}</div><p class="muted">Сохранение создаёт ручную запись. Она сохранится при обновлении подписок.</p><button class="primary">Сохранить ручную запись</button></form>${domain?`<div class="actions">${btn('Исключить из подмены','exclude:'+encodeURIComponent(domain),'small')}${cfg.manual[domain]?btn('Удалить ручную','delete-record:'+encodeURIComponent(domain),'small danger'):''}</div>${variants.length?`<form id="provider-form" data-domain="${esc(domain)}">${select('provider','Поставщик',variants.map(v=>[v.source,v.source+' — '+v.ips.join(', ')]),cfg.selected[domain]||'')}<button>Выбрать поставщика</button></form>`:''}<form id="pin-form" data-domain="${esc(domain)}">${select('ip','Закрепить IP выбранного поставщика',[['','Все адреса'],...ips.map(ip=>[ip,ip])],cfg.pinned[domain]||'')}<button>Закрепить</button></form>`:''}`)}
function updateForm(){
 const interval=select('interval_minutes','Интервал проверки',hostsIntervals,hostsInterval(cfg));
 const backups=field('keep_backups','Хранить резервных версий',cfg.keep_backups,'number','min="1" max="50" required');
 return `<form id="update-form">
  ${toggle('auto_update','Обновлять автоматически',cfg.auto_update)}
  <div class="field-grid">${interval}${backups}</div>
  ${toggle('auto_apply','Применять новые HOSTS автоматически',cfg.auto_apply)}
  ${toggle('guard_changes','Подтверждать подозрительные изменения',cfg.guard_changes)}
 </form>`;
}
async function preview(applyOrdinary=false){
 const result=await act(applyOrdinary?'apply-rules':'preview');
 if(result.applied){notice('Правила применены. Ответы DNS подтверждены.');return load()}
 pending=result;const d=pending.diff;
 modal('Применение правил DNS',`<p>Локальные HOSTS ${d.hosts_enabled===false?'выключены':'включены'}. DNS-группы применяются к оставшимся доменам.</p><div class="diff"><div><strong>${d.added.length}</strong>добавлено</div><div><strong>${d.changed.length}</strong>изменено</div><div><strong>${d.removed.length}</strong>удалено</div></div>${d.suspicious?'<div class="note warning">Массовое изменение. Подтвердите только после проверки списка.</div>':''}<pre>${esc([['Добавлены',d.added],['Изменены',d.changed],['Удалены',d.removed]].map(([n,a])=>n+':\n'+a.join('\n')).join('\n\n'))}</pre><p class="muted">Снимок ${esc(pending.hash.slice(0,16))}…</p>${btn('Подтвердить и применить','apply','primary')}`)}
const selectionModes=[['ordered','По порядку'],['fastest','Авто по задержке']];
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
 modal('Изменить профиль DNS',`<form id="dns-profile-form">
  ${select('mode','Профиль',[['normal','Обычный DNS'],['gateway','Cloudflare Gateway']],p.mode)}
  <div data-gateway-fields>${select('gateway_selection','Выбор сервера Gateway',selectionModes,p.gateway_selection||'ordered')}
   ${poolEditor('gateway_endpoints','Персональные адреса Gateway (DoH или DoT)',p.gateway_endpoints||(p.endpoint?[p.endpoint]:[]))}
   <p class="muted">По одному адресу на строку. В режиме «По порядку» первым используется верхний адрес.</p>
   ${toggle('local','Сохранять локальные HOSTS в Gateway',p.local)}
   <p class="muted">Домены с отдельным DNS группы идут напрямую на её сервер. Политики Gateway действуют для остальных внешних запросов.</p>
   ${toggle('allow_fallback','При отказе разрешить обход фильтрации Gateway',p.allow_fallback)}</div>
  <div data-normal-fields>${select('server_selection','Выбор сервера',selectionModes,p.server_selection||'ordered')}
   <p class="muted">В режиме «По порядку» серверы используются сверху вниз. Чтобы переместить адрес, выберите строку. Резерв используется при отказе основных.</p>
   ${poolEditor('upstreams','Основные серверы',p.upstreams)}${poolEditor('fallbacks','Резервные серверы',p.fallbacks)}
  </div><button class="primary">Применить профиль и перезапустить DNS</button></form>`);
 showProfileFields($('#dns-profile-form'));
}
async function dnsPage(){
 const p=await api('dns-profile');let live;
 try{live=await api('upstreams')}catch(e){live={error:e.message}}
 if(page!=='dns')return;
 dnsDraft=p;
 $('#content').innerHTML=`<section class="panel"><div class="panel-head"><div><h2>${p.mode==='gateway'?'Cloudflare Gateway':'Обычный DNS'}</h2>
  <span class="muted">${(p.mode==='gateway'?p.gateway_selection:p.server_selection)==='fastest'?'Авто по задержке':'Серверы используются сверху вниз'}</span></div>
  <div class="actions">${ob('Каталог Smart DNS','dns-catalog-open')}${btn('Изменить профиль','edit-profile','primary')}</div></div>
  <div id="dns-server-status">${upstreamStatus(live)}</div></section><div id="catalog-host"></div>
  <details class="panel"><summary>Проверка DNS-службы</summary><div class="actions">${btn('Состояние DNS-службы','engine-status')}${btn('Проверить HOSTS','engine-hosts-check')}${link('Скачать активный HOSTS','hosts')}</div>
  <form id="upstream-form">${field('url','Проверить другой сервер','','text','required placeholder="tls://dns.example.com"')}<button>Проверить</button></form>
  <output id="engine-output" aria-live="polite"></output></details>`;
}
async function diagnostics(){$('#content').innerHTML=`<p class="help">Проверка отдельно показывает DNS, TCP, TLS и сертификат. Успешный TLS и HTTP 403 не означают, что сервис полностью работает.</p><section class="panel"><h2>Проверка домена</h2><form id="diagnostic-form"><div class="field-grid">${field('domain','Домен','example.com','text','required')}${select('public','Сравнить с обычным публичным DNS',[['','Без сравнения'],['cloudflare','Cloudflare DoH'],['google','Google DoH']], '')}</div><button class="primary">Проверить</button></form></section><div id="diagnostic-result"></div><div id="diagnostic-statistics"><p class="muted">Загрузка статистики…</p></div>${ipSettings()}<details class="panel update-history"><summary>История обновлений</summary>${table(['Дата','Источник','Изменения','Результат'],status.state.history.map(x=>`<tr><td>${date(x.time)}</td><td>${esc(x.source)}</td><td class="mono">+${x.diff.added_count??x.diff.added?.length??0} ~${x.diff.changed_count??x.diff.changed?.length??0} −${x.diff.removed_count??x.diff.removed?.length??0}</td><td>${esc(x.result)}${x.error?`<div class="error-text">${esc(x.error)}</div>`:''}</td></tr>`).join(''))}</details>`;await refreshDiagnosticStatistics()}
function showDiagnostic(r){$('#diagnostic-result').innerHTML=`<section class="panel"><div class="panel-head"><h2>${esc(r.domain)}</h2><span class="badge">${r.override?'Подмена активна':r.expected_override?'Подмена не подтверждена' :'Внешний DNS'}</span></div><p class="muted">Источник: ${esc(r.source)} · ${esc(r.rule||'нет локального правила')}</p>${(r.attempts||[]).filter(a=>a.error).map(a=>`<div class="tls-detail"><strong>${esc(a.server)}</strong><div class="error-text">${esc(a.error)}</div></div>`).join('')}${table(['Запрос','Ответ','Результат'],r.dns.map(v=>`<tr><td>${v.type}</td><td class="mono">${esc(v.ips.join(', ')||'Нет записей')}</td><td>${esc(v.error||v.rcode)}</td></tr>`).join(''))}<div class="note ${r.system_bypass_suspected?'warning':''}">Системный DNS: ${esc(r.system_dns?.join(', ')||r.system_error||'Нет ответа')}${r.system_bypass_suspected?'<br>Возможен обход локальной службы системным DNS. Проверьте DNS роутера, DoH/DoT и кэш.':''}</div>${r.public_dns?`<p class="muted">Публичный DNS: ${esc(r.public_dns.join(', '))}. ${esc(r.public_dns_note)} ${esc(r.public_dns_error||'')}</p>`:''}</section><section class="panel"><h2>Проверка IP</h2>${table(['IP','Результат','TCP / TLS','Время','Сертификат'],r.checks.map(c=>`<tr><td class="mono">${esc(c.ip)}</td><td>${esc(c.status)}<div class="muted">${esc(c.error)}</div></td><td>${c.tcp?'✓':'×'} / ${c.tls?'✓':'×'}</td><td>${c.milliseconds} мс</td><td class="muted">${esc(c.certificate)}</td></tr>`).join(''))}<p class="muted">Проверка сервиса доступна для известных безопасных endpoint. Неизвестные сервисы остаются непроверенными; записи автоматически не отключаются.</p></section>`}
function hostsUpdates(){
 const next=cfg.auto_update?date(status.next_update):'Автообновление выключено';
 return `<section class="panel">
   <h2>Обновления HOSTS</h2>
   <div class="status-row"><span>Ближайшее обновление</span><strong>${esc(next)}</strong></div>
   ${updateForm()}
   <p class="muted">При сокращении списка более чем на 30% или смене IP у большинства доменов потребуется подтверждение снимка.</p>
   <div class="actions settings-actions">
    <button class="primary" type="submit" form="update-form">Сохранить настройки</button>
    ${btn('Проверить','check')}${btn('Обновить принудительно','force')}${btn('Посмотреть различия','preview')}
   </div>
  </section>`;
}
function ipSettings(){
 const primary=[...cfg.sources].sort((a,b)=>a.priority-b.priority)[0]?.id;
 return `<details class="panel"><summary>Диагностика и IP</summary>
   
   <form id="settings-form">
    ${select('primary','Основной источник',cfg.sources.map(s=>[s.id,s.name]),primary)}
    <div class="field-grid">
     ${field('retries','Последовательных проверок',cfg.diagnostic_retries,'number','min="1" max="3" required')}
     ${field('interval','Интервал повторов, секунд',cfg.diagnostic_interval_seconds,'number','min="1" max="30" required')}
    </div>
    ${toggle('check_ips','Проверять IP перед применением HOSTS',cfg.check_ips)}
    ${toggle('allow_special','Разрешить специальные и локальные IP',cfg.allow_special)}
    ${toggle('auto_select','Автоматически выбирать IP одного поставщика',cfg.auto_select_ip)}
   </form>
   <p class="muted">Автовыбор требует повторной успешной проверки. Если сервис неизвестен, сохраняются все адреса поставщика.</p>
   <div class="actions settings-actions">
    <button class="primary" type="submit" form="settings-form">Сохранить настройки</button>
    ${btn('Проверить альтернативы IP','select-ips')}
   </div>
  </details>`;
}
async function settings(){
 const backups=await api('backups');
 $('#content').innerHTML=`${managerUpdatePanel()}<section class="panel"><h2>Резервные копии</h2><div class="actions">${btn('Создать копию','backup','primary')}${link('Экспорт архива','archive')}${link('Экспорт настроек','config')}${link('Экспорт HOSTS','hosts')}</div>${table(['Копия','Размер','Действия'],backups.map(b=>`<tr><td>${date(b.time)}</td><td>${Math.round(b.size/1024)} КБ</td><td><div class="actions">${btn('Восстановить','restore:'+b.id,'small')}${link('JSON','backup',b.id)}</div></td></tr>`).join(''))}<form id="restore-form"><label>Восстановить snapshot.json или экспорт настроек<input type="file" name="file" accept=".json" required></label><button>Проверить файл и восстановить</button></form><p class="muted">Архив содержит snapshot.json. Для восстановления сначала извлеките его.</p></section><details class="panel"><summary>Дополнительно</summary><section class="panel"><h2>Обслуживание</h2><div class="actions">${btn('Использовать встроенный DNS-список','builtin')}${btn('Сбросить настройки менеджера','reset','danger')}</div><p class="muted">Встроенный снимок становится отдельным локальным источником. Ручные правила и исключения сохраняются. Сброс не меняет настройки DNS роутера.</p><p class="muted">Адрес панели: ${esc(cfg.listen)}. Чтобы сменить порт, измените listen в экспортированном config.json, импортируйте его и перезапустите менеджер.</p></section>${managerRemovalPanel()}</details>`;
 $('#content').insertAdjacentHTML('afterbegin',`<section class="panel"><h2>Интерфейс</h2>
  <label class="toggle"><input id="simple-view" type="checkbox" ${document.documentElement.hasAttribute('data-simple')?'checked':''}>Упрощённое оформление</label>
  <p class="muted">Отключает анимацию, размытие и свечение в этом браузере. Удобно для удалённого рабочего стола.</p>
 </section><section class="panel"><h2>Доступ к панели</h2>${toggle('reverse_proxy','Разрешить доступ через обратный прокси',cfg.reverse_proxy===true)}<p class="muted">Для доступа по внешнему адресу настройте HTTPS и авторизацию на прокси. У панели собственного пароля нет.</p></section>`);
 refreshManagerUpdater();
 if(status.platform==='Keenetic / Netcraze'){
  const section=document.createElement('section');
  section.className='panel';
  $('#content').prepend(section);
  section.innerHTML='<h2>Системный DNS роутера</h2>';
  try{
   const mode=await api('dns-priority');
   section.insertAdjacentHTML('beforeend',toggle('dns_priority','Включить режим «Приоритет SmartDNS»',mode.enabled));
   const hint=document.createElement('p');
   hint.className='muted';
   if(mode.enabled && mode.dot_priority==='fallback'){
    hint.textContent='Сейчас используется штатный DNS. После восстановления движка локальный DoT снова станет доступен.';
   }else if(mode.enabled && mode.dot_priority==='mixed'){
    hint.textContent='Локальный DoT работает вместе с другими DNS. Keenetic может отправлять им запросы в обход правил SmartDNS.';
   }else{
    hint.textContent='Режим добавляет локальный DoT. Если в системном профиле есть другие DoH или DoT, Keenetic может использовать и их.';
   }
   section.append(hint);
  }catch(err){
   const hint=document.createElement('p');hint.textContent=err.message;section.append(hint);
  }
 }
}
document.addEventListener('click',async e=>{const b=e.target.closest('[data-action]');if(!b)return;const [a,...parts]=b.dataset.action.split(':');const id=decodeURIComponent(parts.join(':'));try{
 if(a==='edit-profile')return editProfile();
 if(a==='apply-rules')return await preview(true);
 if(['check','update','force'].includes(a)){await act('update',{force:a==='force',apply:false});await preview();return}if(a==='preview')return await preview();if(a==='apply'){await act('apply',{hash:pending.hash});$('#modal').close();notice('Правила применены. Ответы DNS подтверждены.');return await load()}if(a==='check-dns'){const r=await act('engine',{command:'verify'});notice(r);return}if(a==='restart'){if(confirm('Перезапустить DNS-службу?')){notice(await act('engine',{command:'restart'}));await load()}return}if(a==='add-source')return sourceForm('');if(a==='edit-source')return sourceForm(id);if(a==='delete-source'){if(confirm('Удалить источник? Изменения DNS потребуют отдельного применения.')){cfg.sources=cfg.sources.filter(s=>s.id!==id);await save();await render()}return}if(a==='fetch-source'){await act('update',{id,apply:false});notice('Источник проверен; рабочий DNS не изменён.');return await load()}if(a==='add-record')return await recordForm();if(a==='edit-record')return await recordForm(id);if(a==='diagnose-record'){location.hash='diagnostics';await load();$('#diagnostic-form [name=domain]').value=id.replace(/^\*\./,'probe.');$('#diagnostic-form').requestSubmit();return}if(['exclude','enable','delete-record','unexclude'].includes(a)){if(a==='exclude')cfg.exclusions=[...new Set([...cfg.exclusions,id])];if(a==='delete-record')delete cfg.manual[id];if(a==='unexclude')cfg.exclusions=cfg.exclusions.filter(x=>x!==id);if(a==='enable')cfg.disabled=cfg.disabled.filter(x=>x!==id);await save();if($('#modal').open)$('#modal').close();await render();return}if(a==='prev'||a==='next'){offset=Math.max(0,offset+(a==='next'?50:-50));return await records()}if(a==='engine-status'||a.startsWith('engine-hosts-')){const command=a.slice(7);$('#engine-output').textContent=await act('engine',{command});return}if(a==='backup'){await act('backup');notice('Резервная копия сохранена.');return await settings()}if(a==='restore'){if(confirm('Восстановить HOSTS, настройки менеджера и DNS-службу из этой копии?')){await act('restore',{id});notice('Копия восстановлена, DNS проверен.');await load()}return}if(a==='select-ips'){await act('select-ips');notice('Альтернативные адреса проверены. Просмотрите HOSTS перед применением.');return}if(a==='builtin'||a==='reset'){if(confirm(a==='builtin'?'Выбрать встроенный снимок? Ручные правила сохранятся.':'Сбросить настройки менеджера? Ручные правила сохранятся.')){await act(a);notice('Настройки подготовлены. Просмотрите изменения перед применением.');await load()}return}}catch{}});
document.addEventListener('click',e=>{
 const button=e.target.closest('[data-move-pool]');if(!button)return;
 const field=button.form.elements[button.dataset.movePool], lines=field.value.split('\n');
 const index=field.value.slice(0,field.selectionStart).split('\n').length-1;
 const next=index+(button.dataset.dir==='up'?-1:1);
 if(next<0||next>=lines.length)return;
 [lines[index],lines[next]]=[lines[next],lines[index]];
 field.value=lines.join('\n');field.focus();
 const start=next?lines.slice(0,next).join('\n').length+1:0;
 field.setSelectionRange(start,start+lines[next].length);
});
document.addEventListener('change',async e=>{
 if(e.target.matches('[data-record-enabled],[data-record-group]'))return setRecordOption(e.target);
 if(page==='settings'&&e.target.matches('input[name=dns_priority]')){
  const control=e.target, enabled=control.checked;
  if(!confirm(enabled?'Включить локальный DoT для системного DNS роутера? Менеджер проверит компонент DNS-over-TLS и рабочий резерв.':'Вернуть обычную регистрацию SmartDNS в системном DNS роутера?')){
   control.checked=!enabled;return;
  }
  control.disabled=true;
  try{
   await busy(()=>api('dns-priority',{method:'PUT',body:JSON.stringify({enabled})}));
   notice(enabled?'Приоритет SmartDNS включён.':'Включён обычный режим DNS.');
  }catch{control.checked=!enabled}
  finally{if(page==='settings')await load()}
  return;
 }
 if(page==='settings'&&e.target.matches('input[name=reverse_proxy]')){
  const control=e.target,enabled=control.checked;
  const warning=enabled
   ?'Разрешить доступ через обратный прокси? Проверка адреса панели будет ослаблена. Панель работает без пароля. Используйте HTTPS-прокси с авторизацией и оставьте порт панели закрытым из интернета.'
   :'Отключить доступ через обратный прокси? Чтобы снова открыть панель, используйте локальный IP-адрес роутера.';
  if(!confirm(warning)){control.checked=!enabled;return}
  control.disabled=true;
  try{
   cfg.reverse_proxy=await busy(()=>api('panel-access',{method:'PUT',body:JSON.stringify({reverse_proxy:enabled})}));
   control.checked=cfg.reverse_proxy;
   notice(enabled?'Доступ через обратный прокси разрешён.':'Доступ через обратный прокси отключён. Откройте панель по IP-адресу роутера.');
  }catch{control.checked=!enabled}
  finally{control.disabled=false}
  return;
 }
 const form=e.target.form;
 if(form?.id==='dns-profile-form')showProfileFields(form);
 if(form?.id==='source-form'&&e.target.name==='origin'){
  const file=e.target.value==='file';form.elements.file.disabled=!file;form.elements.file.required=file;
  form.elements.url.disabled=file;form.querySelector('[data-source-url]').hidden=file;
  form.querySelector('[data-source-file]').hidden=!file;
 }
 if(e.target.matches('[data-toggle-source]')){
  const source=cfg.sources.find(s=>s.id===e.target.dataset.toggleSource),previous=source.enabled;
  source.enabled=e.target.checked;
  try{await save()}catch{e.target.checked=source.enabled=previous;return}
  for(const control of document.querySelectorAll('[data-toggle-source]')){
   if(control.dataset.toggleSource===source.id)control.checked=source.enabled;
  }
  const cache=status.state.sources[source.id];
  if(source.enabled&&(!cache?.sha256||cache.url!==source.url)){
   try{await act('update',{id:source.id,apply:false})}catch(err){notice(err.message,true)}
   await load();
  }
 }});
document.addEventListener('submit',async e=>{const f=e.target;if(f.method==='dialog')return;e.preventDefault();const v=Object.fromEntries(new FormData(f));try{if(f.getAttribute('id')==='source-form'){const old=f.dataset.id;
 if(!old&&cfg.sources.some(source=>source.id===v.id))throw Error('Источник с таким ID уже существует');
 if(v.origin==='file'){
  const file=f.elements.file.files[0];
  if(!file||file.size>8*1024*1024)throw Error('Выберите файл HOSTS размером до 8 МиБ');
  v.url='local:'+v.id;
  if(cfg.sources.some(source=>source.url===v.url))throw Error('Это имя локального файла уже используется');

 }
 const src={id:v.id,name:v.name,description:v.description,url:v.url,format:'hosts',priority:Number(v.priority),interval_minutes:Number(v.interval_minutes),enabled:!!v.enabled,import_groups:!!v.import_groups};
 if(v.origin==='file'){
  try{
   await act('import-source',{source:src,content:await f.elements.file.files[0].text()});
   $('#modal').close();notice('Файл загружен. Источник готов к применению.');
  }finally{await load()}
  return;
 }
 const before=cfg.sources;cfg.sources=old?before.map(s=>s.id===old?src:s):[...before,src];try{await save()}catch(error){cfg.sources=before;throw error}
 $('#modal').close();
 const previous=before.find(item=>item.id===src.id);
 if(src.enabled&&previous?.url!==src.url){
  try{await act('update',{id:src.id,apply:false})}finally{await load()}
  return;
 }
 return await load()}if(f.getAttribute('id')==='record-form'){const domain=v.domain.trim().toLowerCase().replace(/\.$/,'');
 const next={...cfg,manual:{...cfg.manual,[domain]:v.ips.split(/[,\s]+/).filter(Boolean)},rule_groups:{...cfg.rule_groups}};
 assignRecordGroup(next,domain,v.group);f.inert=true;try{await save(next)}finally{f.inert=false}$('#modal').close();return await render()}if(f.getAttribute('id')==='provider-form'){cfg.selected[f.dataset.domain]=v.provider;delete cfg.pinned[f.dataset.domain];delete cfg.manual[f.dataset.domain];await save();$('#modal').close();return await render()}if(f.getAttribute('id')==='pin-form'){if(v.ip)cfg.pinned[f.dataset.domain]=v.ip;else delete cfg.pinned[f.dataset.domain];await save();$('#modal').close();return await render()}if(f.getAttribute('id')==='filters'){query=v.q;sourceFilter=v.source;stateFilter=v.state;groupFilter=v.group;offset=0;return await records()}if(f.getAttribute('id')==='update-form'){for(const k of ['auto_update','auto_apply','guard_changes'])cfg[k]=!!v[k];cfg.interval_minutes=Number(v.interval_minutes);delete cfg.interval_hours;cfg.keep_backups=Number(v.keep_backups);await save();return await load()}if(f.getAttribute('id')==='settings-form'){cfg.check_ips=!!v.check_ips;cfg.allow_special=!!v.allow_special;cfg.auto_select_ip=!!v.auto_select;cfg.diagnostic_retries=Number(v.retries);cfg.diagnostic_interval_seconds=Number(v.interval);cfg.sources.forEach(s=>{if(s.id===v.primary)s.priority=0;else if(s.priority===0)s.priority=10});return await save()}if(f.getAttribute('id')==='dns-profile-form'){if(v.mode==='gateway'&&v.allow_fallback&&!confirm('Разрешить DNS в обход фильтрации Gateway при его отказе?'))return;await busy(()=>api('dns-profile',{method:'PUT',body:JSON.stringify({mode:v.mode,server_selection:v.server_selection,gateway_selection:v.gateway_selection,gateway_endpoints:v.gateway_endpoints.split(/\s+/).filter(Boolean),local:!!v.local,allow_fallback:!!v.allow_fallback,upstreams:v.upstreams.split(/\s+/).filter(Boolean),fallbacks:v.fallbacks.split(/\s+/).filter(Boolean)})}));$('#modal').close();notice('Профиль применён, DNS проверен.');return await load()}if(f.getAttribute('id')==='upstream-form'){const output=$('#engine-output');output.textContent='Проверяем…';try{output.textContent=await act('engine',{command:'test',argument:v.url})}catch(err){output.textContent=err.message}return}if(f.getAttribute('id')==='diagnostic-form'){const r=await act('diagnose',{domain:v.domain,public:v.public});showDiagnostic(r);return}if(f.getAttribute('id')==='restore-form'){const file=f.elements.file.files[0];if(file.size>20*1024*1024)throw Error('Файл больше 20 МиБ');const data=JSON.parse(await file.text());if(!confirm('Восстановить данные выбранного файла?'))return;if(data.schema){cfg=data;await save()}else await act('restore-upload',{snapshot:data});notice('Данные восстановлены.');return await load()}}catch(e){notice(e.message,true)}});
function setNav(open){document.body.classList.toggle('nav-open',open);$('#menu').setAttribute('aria-expanded',String(open));$('#nav-backdrop').hidden=!open}
$('#menu').addEventListener('click',()=>setNav(true));$('#close-nav').addEventListener('click',()=>setNav(false));$('#nav-backdrop').addEventListener('click',()=>setNav(false));document.addEventListener('keydown',e=>{if(e.key==='Escape')setNav(false)});
window.addEventListener('hashchange',load);load();
let statusPolling=false;
setInterval(async()=>{if(document.hidden||statusPolling||working||$('#modal').open)return;statusPolling=true;try{const requested=page, latest=await api('status?summary=1');if(requested!==page||!status)return;status={...status,...latest,state:{...status.state,...latest.state}};$('#connection').className='badge '+(status.dns_ok?'ok':'error');$('#connection').textContent=status.dns_ok?'● DNS работает':'● DNS требует проверки'}catch{$('#connection').textContent='Нет связи с менеджером'}finally{statusPolling=false}},30000);
