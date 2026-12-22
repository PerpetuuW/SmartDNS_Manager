'use strict';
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
const aiGroupPresets = {
 'ai-openrouter': {name:'OpenRouter', domains:['openrouter.ai','*.openrouter.ai']},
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
 if(group.dns_profile_id)return '';
 if(group.dns)return 'Настроен отдельный DNS';
 return status.dns_profile==='gateway'?'Cloudflare Gateway':'';
}
function groupMark(id){
 const brand=Object.hasOwn(aiGroupPresets,id) ? id.slice(3) : '';
 const symbol=brand && brand!=='openrouter' ? 'brand-'+brand : 'i-layers';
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
 const groups=cfg.groups||[],assignments=cfg.rule_groups||{},changes=await pageRead('group-changes');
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
   ${g.dns_profile_id && namedProfile(g.dns_profile_id)?ob(esc(namedProfile(g.dns_profile_id).name),'profile-edit','data-id="'+esc(g.dns_profile_id)+'"','chip'):groupDnsMode(g)==='default'?btn('Основной DNS','edit-profile','chip'):''}
   ${state?`<p${g.ai_dns?' data-ai-group="'+id+'" data-group-state="'+esc(state)+'"':''}>${esc(state)}</p>`:''}</div>
   <details data-group-details="${id}"><summary>Подробности</summary>
    <p class="muted">${g.ai_dns?'Умный DNS-AI':esc(g.dns_profile_id?profileTitle(g):g.dns||'Основной DNS')}</p>
    ${g.ai_dns?`<div data-ai-detail="${id}"><div></div></div>`:''}
    <div class="group-domains">${preview.map(d=>`<span class="chip mono">${esc(d)}</span>`).join('')}${count>preview.length?'<span class="muted">и другие</span>':''}</div>
    </details>
   <div class="actions">${ob('Изменить','edit-group','data-id="'+id+'"','small')} ${ob('Удалить','delete-group','data-id="'+id+'"','small danger')}</div></section>`;
 }).join('');
 $('#content').innerHTML=`<section class="panel group-presets"><div class="panel-head"><h2>Готовые группы</h2>${applyButton()}</div>
  <div class="actions">${presets}</div><details><summary>Как выбирается DNS</summary><p class="muted">Сначала применяются включённые записи HOSTS, затем DNS группы. Для остальных доменов используется основной DNS-профиль. В режиме Cloudflare Gateway запросы через отдельный DNS группы обходят фильтрацию Gateway.</p></details></section>
  <div class="panel-head"><h2>Мои группы</h2>${ob('＋ Создать группу','new-group')}</div><div class="group-grid rule-group-grid">${cards}</div>
  <details class="panel" id="imported-group-panel"><summary>Группы из источников</summary><div id="imported-groups" class="group-grid"></div></details>`;
 alignGroupSummaries(document.querySelector('.rule-group-grid'));
 await refreshAiGroups();
}
document.addEventListener('toggle',event=>{
 if(event.target.id==='imported-group-panel' && event.target.open)renderImportedGroups();
},true);
const aiPhases={
 paused:'Приостановлен', unsupported:'Добавьте домены ChatGPT, Claude, Gemini, Grok или OpenRouter',
 pending:'Ожидание проверки', checking:'Проверяем серверы', ready:'Сервер подобран',
 degraded:'Нестабильный DNS · ошибки клиентских запросов',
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
    if(['ready','degraded'].includes(state.phase) && state.url && state.active_url===state.url)
     text=(state.phase==='degraded'||browserCheck?text:'Работает через DNS-AI')+' · '+state.url;
   }
   else if(text==='Ожидает применения')text+=' · '+detail[0];
   if(state.scan_error && !['paused','unsupported'].includes(state.phase)){
    const notice=state.active_url?'Проверка не завершена · сохранён маршрут '+state.active_url:'Проверка не завершена · ожидается повтор';
    text=node.dataset.groupState==='Ожидает применения'?'Ожидает применения · '+notice:notice;
   }else if(state.claude_challenge_url && ['retry','unavailable'].includes(state.phase))text=detail[0]+' · Cloudflare запросил проверку для Claude';
   const available=state.statistics?.available;
   const conditional=state.conditional_standbys||[];
   const shared=state.shared_standbys||[];
   if(Array.isArray(available)&&state.active_url&&state.phase!=='paused'){
    const provisional=available.filter(url=>conditional.includes(url)).length;
    text+=' · Резерв '+available.length+'/3'+(provisional?' (условных '+provisional+')':'');
   }
   if(node.textContent!==text)node.textContent=text;
   node.title=state.active_url||state.url||'';
   const diagnostic=node.closest('section')?.querySelector('[data-ai-detail] div');
   if(diagnostic){
    const reason={another_transport:'Другой транспорт того же поставщика',another_provider:'Замена поставщика',first_choice:'Первый выбранный адрес',client_failures:'Ошибки клиентских запросов',slow_transport:'Повторные тайм-ауты или медленное подключение'};
    const proof={confirmed:'подтверждён',blocked:'ограничен',unknown:'неопределён',cloudflare_challenge:'— требуется проверка Cloudflare',browser_check:'— регион подходит, вход требует проверки браузера',failed:'не подтверждён'};
    const serviceNames={chatgpt:'ChatGPT',claude:'Claude',gemini:'Gemini',grok:'Grok',openrouter:'OpenRouter'};
    const stats=state.statistics;
    const loss=state.reserve_failure;
    const causes={region:'Регион недоступен',unknown:'Доступ не подтверждён',anti_abuse:'Антибот-проверка',https_failure:'Ошибка HTTPS',https_transient:'Временный сбой HTTPS',timeout:'Тайм-аут',failed:'Проверка не пройдена'};
    const lines=[
     ['Подобранный адрес',state.url],
     ['Активный маршрут',state.active_url],
     ['Первый DNS-ответ при проверке',state.probe?.first_exchange_ms!=null && state.probe?.encrypted_dns_ok && num(state.probe.first_exchange_ms)+' мс'],
     ['Тайм-ауты клиентских попыток',stats?.timeouts!=null && String(stats.timeouts)],
     ['Доступный резерв',stats ? available?.map(url=>url+(shared.includes(url)?' (доп. адрес того же поставщика)':'')+(conditional.includes(url)?' (Claude требует проверки браузера)':'')).join(', ') || 'Нет' : state.standby_url],
     ['Подбор резерва',reserveProgress(state.reserve_scan)],
     ['Последний сбой резерва',loss && [date(loss.at),loss.url,loss.retained?'Сохранён до повторной проверки':'Исключён',causes[loss.reason],loss.detail].filter(Boolean).join(' · ')],
     ['Сбои DNS с запуска',stats && ('Связь '+stats.transport+' · REFUSED '+stats.refused+' · SERVFAIL '+stats.servfail+' · защищённые отказы '+stats.protected_dns)],
     ['Отказы сервиса',stats && String(stats.service)],
     ['Ответы при сбоях',stats && ('Резерв '+stats.standby+' · устаревший кэш '+stats.stale)],
     ['Без ответа при отказе',stats && String(stats.exhausted)],
     ['Пропуски из-за паузы',stats && String(stats.skipped)],
     ['Превышен срок в очереди',stats?.queue_expired!=null && String(stats.queue_expired)],
     ['Ограничение основного маршрута',stats?.pause_seconds?`До ${stats.pause_seconds} с · возможно досрочное восстановление`:''],
     ['Проверяем после клиентских ошибок',state.incident_name],
     ['Поиск по каталогу',searchSummary(state.search)],
     ['Сбой проверки',state.scan_error && ((state.scan_error==='invalid_result'?'Не удалось прочитать результат':'Процесс проверки не завершился успешно')+' · '+date(state.scan_error_at))],
     ['Ошибка TLS при проверке',state.probe?.tls_error],
     ['Стабильность основного маршрута',state.stability!=null && (num(state.stability)+' из 100')],
     ['Тайм-ауты основного DNS за ~5 мин',stats?.client_exchanges!=null && (stats.client_exchanges ? num(stats.client_timeouts)+' из '+num(stats.client_exchanges)+' обменов' : 'Нет клиентских обменов')],
     ['Фоновые проверки',state.probe?.stability!=null && (num(state.probe.stability)+' из 100 · проверок '+num(state.probe.recent_checks?.length))],
     ['Успешные этапы',state.probe?.http_ok!=null && ('DNS '+num(state.probe.dns_replies)+' · TCP '+num(state.probe.tcp_ok)+' · TLS '+num(state.probe.https_tls_ok)+' · HTTP '+num(state.probe.http_ok))],
     ['Повторы HTTPS',state.probe?.https_retries!=null && num(state.probe.https_retries)],
     ['Пропущено повторных проверок IP',state.probe?.shared_failures>0 && num(state.probe.shared_failures)],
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
function reserveProgress(scan){
 if(!scan)return '';
 if(!scan.total)return 'Нет других адресов для резерва';
 const parts=['Проверено за обход '+scan.checked+' из '+scan.total];
 for(const [key,label] of [['region','регион'],['timeout','тайм-аут'],['unknown','доступ не подтверждён'],['failed','ошибка проверки']])
  if(scan[key])parts.push(label+' '+scan[key]);
 return parts.join(' · ');
}
function searchSummary(search){
 if(!search)return '';
 if(!search.total)return 'Для выбранного транспорта в каталоге нет адресов';
 const counts=[['region','ограничение региона'],['timeout','тайм-аут'],['unknown','результат неопределён'],['failed','другой отказ']];
 const checked=counts.reduce((sum,[key])=>sum+search[key],0);
 const results=counts.filter(([key])=>search[key]).map(([key,label])=>label+' — '+search[key]);
 return [search.complete?'Каталог перебран':'Идёт поиск',`проверено адресов ${checked} из ${search.total}`,...results].join(' · ');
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
function groupConflictMessage(keys,id){
 const owners=new Map();
 for(const [domain,owner] of Object.entries(cfg.rule_groups||{})){
  if(owner===id)continue;
  const key=groupDomainKey(domain);
  if(keys.has(key))owners.set(key,owner);
 }
 const names=new Map((cfg.groups||[]).map(g=>[g.id,g.name]));
 return [...owners].map(([domain,owner])=>domain+' — «'+(names.get(owner)||owner)+'»').join(', ');
}
let aiDomains;
function supportsAi(domains){
 return domains.some(domain=>{
  const name=domain.toLowerCase().replace(/^\*\.?/,'');
  return (aiDomains||[]).some(s=>name===s||name.endsWith('.'+s));
 });
}
function groupDnsMode(g){
 return g.ai_dns?'ai':g.dns_profile_id?'profile:'+g.dns_profile_id:g.dns?'manual':'default';
}
function groupDnsSelect(g){
 const mode=groupDnsMode(g);
 const domains=Object.keys(cfg.rule_groups||{}).filter(d=>cfg.rule_groups[d]===g.id);
 const eligible=supportsAi(domains);
 const option=(value,label)=>`<option value="${esc(value)}" ${value===mode?'selected':''} ${value==='ai'&&!eligible?'disabled hidden':''}>${esc(label)}</option>`;
 return `<select name="dns_mode" data-group="${esc(g.id)}" aria-label="Источник DNS · ${esc(g.name)}">
  ${option('default','Основной DNS')}${option('ai','Умный DNS-AI')}${option('manual','Свой DNS')}
  ${namedProfiles().length?`<optgroup label="DNS-профили">${namedProfiles().map(p=>option('profile:'+p.id,p.name)).join('')}</optgroup>`:''}</select>`;
}
function withGroupDns(g,mode,address,transport){
 const group={...g,ai_dns:mode==='ai',ai_transport:transport,dns:mode==='manual'?address.trim():''};
 if(mode==='manual')delete group.last_manual_dns;
 else if(g.dns)group.last_manual_dns=g.dns;
 delete group.dns_profile_id;
 if(mode==='manual'&&!group.dns)throw Error('Укажите DNS группы');
 if(mode.startsWith('profile:')){
  const p=namedProfile(mode.slice(8));
  if(!p)throw Error('Выберите DNS-профиль');
  group.dns_profile_id=p.id;
 }
 return group;
}
function groupDnsFields(g){
 return `<label>Источник DNS${groupDnsSelect(g)}</label>
  ${namedProfiles().length?'':'<p class="muted">Чтобы выбрать именованный профиль, сначала создайте его в разделе «DNS-профили».</p>'}
  <div data-mode="manual">${field('dns','Отдельный DNS группы',g.dns||g.last_manual_dns||'','text','maxlength="2047" placeholder="https://dns.example.com/dns-query"')}</div>
  <div data-mode="ai">${select('ai_transport','Транспорт DNS-AI',[['auto','Автоматически'],...Object.entries(dnsTransportNames)],g.ai_transport||'auto')}
   <p class="muted">Автоподбор поддерживает домены ChatGPT, Claude, Gemini, Grok и OpenRouter.</p></div>
  <div data-mode="profile">
   <p class="muted" data-profile-summary></p></div>
  <p data-mode="default" class="muted">Используется общий профиль DNS роутера.</p>`;
}
function syncGroupDns(form){
 const value=form.elements.dns_mode.value,mode=value.startsWith('profile:')?'profile':value;
 for(const block of form.querySelectorAll('[data-mode]')){
  block.hidden=block.dataset.mode!==mode;
  for(const field of block.querySelectorAll('input,select'))field.disabled=block.hidden;
 }
 form.elements.dns.required=mode==='manual';
 const p=mode==='profile'?namedProfile(value.slice(8)):null;
 form.querySelector('[data-profile-summary]').textContent=p?
  (p.server_selection==='fastest'?'Авто по задержке':'По порядку')+' · Основных — '+p.upstreams.length+' · Резервных — '+p.fallbacks.length:
  '';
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
  ${presetNote}${groupDnsFields(g)}${toggle('enabled','Группа включена',g.enabled)}<button class="primary">Сохранить и применить</button></form>`);
 const form=$('#group-form'),input=form.elements.domains;
 function updateAi(){
  const allowed=supportsAi([...groupDomainList(input.value).unique.keys()]);
  const option=form.elements.dns_mode.querySelector('[value="ai"]');
  if(!allowed && form.elements.dns_mode.value==='ai'){
   form.elements.dns_mode.value=form.elements.dns.value?'manual':'default';
   syncGroupDns(form);
  }
  option.hidden=option.disabled=!allowed;
 }
 updateAi();
 input.addEventListener('input',updateAi);
 syncGroupDns(form);
 form.elements.dns_mode.onchange=()=>syncGroupDns(form);
 const remove=form.querySelector('[data-deduplicate]'),status=form.querySelector('[data-duplicates]');
 function updateDuplicates(){
  const {unique,duplicates,invalid}=groupDomainList(input.value);
  const conflicts=groupConflictMessage(unique,id);
  input.setCustomValidity(conflicts?'Уже в другой группе: '+conflicts:'');
  remove.disabled=!!invalid||duplicates===0;
  status.textContent=invalid?'Проверьте домен: '+invalid:'Дублей: '+duplicates+(conflicts?' · Уже в другой группе: '+conflicts:'');
 }
 input.addEventListener('input',updateDuplicates);
 remove.addEventListener('click',()=>{
  const {unique,duplicates}=groupDomainList(input.value);
  input.value=[...unique.values()].join('\n');
  updateDuplicates();
 });
 updateDuplicates();
}
function groupAssignmentForm(domain){modal('Группа правила',`<form id="group-assignment" data-domain="${esc(domain)}">${select('group',domain,[['','Без группы'],...(cfg.groups||[]).map(g=>[g.id,g.name])],cfg.rule_groups?.[domain]||'')}<button class="primary">Сохранить</button></form>`)}
