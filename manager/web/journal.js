'use strict';
let logRecording=false,journalRequest=0,logPaused=false,logSearch='',logPath='',logOffset=0;
function aiJournalNote(r){
 const note={coalesced:'Объединён с таким же запросом',profile_pause:'Пауза маршрута группы',endpoint_pause:'Сервер на паузе или занят восстановлением',queue_timeout:'Истёк срок ожидания в очереди',stale:'Последний успешный ответ из кэша'}[r.ai_note];
 const last=r.attempts?.[r.attempts.length-1];
 const reason={timeout:'Тайм-аут',queue_timeout:'Время на обмен сократилось из-за очереди',certificate:'Ошибка сертификата',transport:'Ошибка соединения'}[last?.failure];
 const ptr={stored:'Ошибка PTR сохранена до 5 с',already_stored:'Ошибка PTR уже в кэше',
  no_memory:'Не хватило памяти для кэширования PTR',ineligible:'Ответ PTR не подходит для кэширования',
  disabled:'Кэш отключён',cd:'PTR с флагом CD без кэша',protected:'Защищённый отказ без кэша',skipped:'Ошибка PTR не сохранена'}[r.ptr_cache];
 const timing=(r.attempts||[]).filter(a=>a.exchange_ms!=null || a.address_attempts);
 const details=timing.length?`<details class="muted"><summary>Время обмена</summary>${timing.map(a=>{
  if (a.address_attempts) {
   const addresses=a.address_attempts.map(t=>`<div>${esc(t.family)} · <span class="mono">${esc(t.ip)}</span> · ${t.already_open?'соединение было открыто':'новое соединение'}${t.cancelled?' · отменено':''}<br>Бюджет ${ms(t.timeout_ms)} · TCP ${ms(t.tcp_ms)} · ${/^(quic|h3):/.test(a.server)?'QUIC/TLS':'TLS'} ${ms(t.tls_ms)} · обмен ${ms(t.exchange_ms)}</div>`).join('');
   return `<div>${esc(a.server)} · бюджет ${ms(a.timeout_ms)}${a.failure==="queue_timeout"?" · время ушло на очередь":""}${addresses || '<br>До подключения к IP дело не дошло'}</div>`;
  }
  return `<div>${esc(a.server)} · ${a.state==='error'?'':a.reused?'повторное соединение':'новое соединение'}<br>${a.socket_wait_ms!=null?`Ожидание соединения ${ms(a.socket_wait_ms)} · `: ''}Подключение ${ms(a.connect_ms)} · обмен ${ms(a.exchange_ms)}</div>`;
 }).join('')}</details>`:'';
 const miss={missing:'нет записи',disabled:'кэш выключен',type:'только A и AAAA',expired:'истекли 60 с после TTL',ineligible:'ответ не подходит',not_timeout:'нет подтверждения общего тайм-аута',unusable:'запись нельзя использовать'}[r.stale_status];
 const label=[r.dnssec_ede && ('Отказ DNSSEC (EDE '+num(r.dnssec_ede)+')'),r.rd===false && 'Клиент запросил ответ без рекурсии (RD=0)',miss && ('Аварийный кэш — '+miss),r.normal_note==='recovery_timeout' && 'Не дождались восстановления DNS',note || (r.rcode==='SERVFAIL' && reason),r.deferred_ms>0 && ((r.waited_for_reply?'Ожидание общего ответа ':'Ожидание повтора ')+num(r.deferred_ms)+' мс'),r.queue_ms>0 && ('Очередь '+num(r.queue_ms)+' мс'),ptr].filter(Boolean).join(' · ');
 return (label?`<div class="muted">${esc(label)}</div>`:'')+details;
}
function queryRows(rows,compact=false){return rows.map(r=>`<tr><td class="mono">${new Date(r.time).toLocaleTimeString('ru-RU',{hour12:false})}${r.diagnostic?'<div class="muted">Проверка из панели</div>':''}</td><td><strong class="mono">${esc(r.domain)}</strong><div class="muted">${esc(r.type)}${!compact?' · '+esc(r.peer||'Локальная проверка'):''}</div></td><td>${pathBadge(r.path,r.origin)}${aiJournalNote(r)}<div class="muted mono">${esc(r.rule||r.upstream||r.exclusion||'')}</div>${r.group?`<div class="muted">${esc(groupName(r.group))}</div>`:''}</td><td class="mono">${esc((r.answers||[]).join(', ')||r.rcode)}${r.error?`<div class="error-text">${esc(r.error)}</div>`:''}</td><td class="mono">${ms(r.milliseconds)}</td><td>${ob('Разобрать','explain',`data-domain="${esc(r.domain)}" data-type="${esc(r.type)}"`,'small')}</td></tr>`).join('')}
let journalLoading=false;
async function journalPage(mode='open'){
 const refresh=mode==='refresh';
 if(refresh&&(journalLoading||!$('#journal-live')))return;
 const request=++journalRequest;
 journalLoading=true;
 let data,reset=false;
 try{
  data=await runtimeRead();
  // Rotation or restart can remove the entire page while a filter is active.
  if(page==='logs'&&request===journalRequest&&logOffset>0&&logOffset>=data.filtered){
   reset=true;
   if(data.filtered)data=await runtimeRead(50,0);
  }
 }catch(err){
  if(page==='logs'&&request===journalRequest)throw err;
  return;
 }finally{if(request===journalRequest)journalLoading=false}
 if(page!=='logs'||request!==journalRequest)return;
 if(refresh&&(logPaused||document.activeElement?.closest('#journal-filters')))return;
 if(reset)logOffset=0;
 logRecording=data.logging;
 if(refresh||mode==='filter'){updateJournal(data);return}
 const toggle=(action,label,checked,hint)=>`<div class="journal-toggle">
  ${ob('<span class="switch-track" aria-hidden="true"></span>'+label,action,`role="switch" aria-checked="${checked}" aria-describedby="${action}-hint"`)}
  ${helpTip(action+"-hint",label,hint)}
 </div>`;
 $('#content').innerHTML=`<section class="panel journal-panel">
 <div class="journal-toolbar">
  <span id="journal-counts"></span>
  <div class="journal-pages"><span id="journal-range"></span>
   ${ob('←','log-prev','aria-label="Предыдущая страница"')}${ob('→','log-next','aria-label="Следующая страница"')}
  </div>
  ${toggle('pause-log','Автообновление',!logPaused,'Обновлять журнал каждые 5 секунд. Пауза не останавливает запись.')}
  ${toggle('toggle-log','Запись',!!data.logging,`Запросы хранятся в оперативной памяти. При перезапуске DNS журнал очищается. Видны только запросы, дошедшие до SmartDNS. Если их пересылает роутер, отправителем может быть он сам.`)}
  <label class="journal-capacity">Лимит записей<select id="journal-capacity">${[1024,2048,4096].map(n=>`<option value="${n}">${n}</option>`).join('')}</select></label>
  <div class="journal-files">${link('Скачать журнал','journal')}${ob('Очистить журнал','clear-log','','danger')}</div>
 </div>
 <form id="journal-filters" class="filters"><div class="journal-search"><input name="q" aria-label="Поиск в журнале" placeholder="Домен, маска, отправитель, IP или CNAME…" value="${esc(logSearch)}"><button type="button" aria-label="Очистить поиск" title="Очистить поиск (Esc)">×</button></div><select name="path" aria-label="Способ обработки"><option value="">Все способы обработки</option>${Object.entries(pathNames).map(([k,v])=>`<option value="${k}" ${logPath===k?'selected':''}>${v}</option>`).join('')}</select></form>
 <div id="journal-live"></div></section>`;
 bindHelpTips($('#content'));
 const capacity=$('#journal-capacity');
 capacity.onchange=async()=>{
  const size=Number(capacity.value);
  if(size<Number(capacity.dataset.retained)&&!confirm('Оставить последние '+size+' записей и удалить более старые?')){
   capacity.value=capacity.dataset.current;
   return;
  }
  capacity.disabled=true;
  try{
   await api('journal',{method:'POST',body:JSON.stringify({capacity:size})});
   cfg.query_log_capacity=size;
   if(page==='logs')await journalPage();
  }catch(err){
   capacity.value=capacity.dataset.current;
   observeError(err.message);
  }finally{capacity.disabled=false}
 };
 const input=$('#journal-filters input[name=q]');
 const clear=$('.journal-search button');
 let searchTimer;
 function syncClear(){clear.hidden=!input.value}
 function scheduleSearch(){
  syncClear();
  clearTimeout(searchTimer);
  ++journalRequest;
  journalLoading=false;
  searchTimer=setTimeout(()=>{
   if(page==='logs'&&input.isConnected)input.form.requestSubmit();
  },200);
 }
 function clearSearch(){
  input.value='';
  syncClear();
  input.focus();
  input.form.requestSubmit();
 }
 syncClear();
 input.addEventListener('input',e=>{if(!e.isComposing)scheduleSearch()});
 input.addEventListener('compositionend',scheduleSearch);
 input.form.addEventListener('submit',()=>clearTimeout(searchTimer));
 input.form.elements.path.addEventListener('change',()=>input.form.requestSubmit());
 clear.addEventListener('click',clearSearch);
 input.addEventListener('keydown',e=>{
  if(e.key==='Escape'&&!e.isComposing&&!clear.hidden){e.preventDefault();clearSearch()}
 });
 updateJournal(data);
}
function updateJournal(data){const el=$('#journal-live');if(!el)return;
 const capacity=$('#journal-capacity');
 if(capacity&&!capacity.disabled){
  capacity.dataset.current=String(data.capacity);
  capacity.dataset.retained=String(data.retained);
  capacity.value=capacity.dataset.current;
 }
 const recording=document.querySelector('[data-observe="toggle-log"]');
 if(recording)recording.setAttribute('aria-checked',String(!!data.logging));
 const rows=data.rows||[],template=document.createElement('template');
 $('#journal-counts').textContent=`Сохранено ${data.retained} · найдено ${data.filtered}`;
 $('#journal-range').textContent=`${rows.length?logOffset+1:0}–${rows.length?logOffset+rows.length:0} из ${data.filtered}`;
 $('[data-observe="log-prev"]').disabled=!logOffset;
 $('[data-observe="log-next"]').disabled=logOffset+50>=data.filtered;
 template.innerHTML=`<div id="journal-live">${table(['Время','Домен / тип / отправитель','Обработка','Ответ / код','Задержка','Действия'],queryRows(rows))}</div>`;
 patchLiveNode(el,template.content.firstElementChild);
}
