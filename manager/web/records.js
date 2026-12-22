'use strict';
function recordTabs(){
 const tabs=[['records','Записи'],['sources','Источники']];
 return `<div class="profile-bar"><div class="profile-tabs" role="group" aria-label="Разделы DNS-записей">${tabs.map(([key,label])=>
  `<a href="#${key}" ${page===key?'aria-current="page"':''}>${label}</a>`).join('')}</div></div>`;
}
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
 return `<tr><td data-label="Включена"><div><input type="checkbox" data-record-enabled="${domain}" aria-label="Включить запись ${domain}" ${r.enabled?'checked':''}></div></td>
 <td data-label="Домен"><div><strong>${domain}</strong>${r.conflicts?.length?'<span class="pill">конфликт</span>':''}</div></td>
 <td data-label="IP-адреса" class="mono"><div>${r.ips.map(esc).join('<br>')}</div></td><td data-label="Источник / тип"><div>${esc(r.source)}<div class="muted">${esc(r.type)}</div></div></td>
 <td data-label="Состояние правила"><div><span>${state}</span>${reasons.map(t=>`<div class="muted">${esc(t)}</div>`).join('')}</div></td>
 <td data-label="Проверка HTTPS"><div>${esc(r.status)}${r.last_check?`<div class="muted">${date(r.last_check.time)}</div>`:''}</div></td>
 <td data-label="Группа"><div><select data-record-group="${domain}" aria-label="Группа для ${domain}">${options}</select></div></td>
 <td data-label="Действия"><div><div class="actions">${btn('Правило','edit-record:'+id,'small')}${btn('Проверить','diagnose-record:'+id,'small')}</div></div></td></tr>`;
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
function hostsModeControl(){
 const applied=status.applied_hosts_enabled;
 return `<div class="hosts-mode"><label class="toggle"><input id="hosts-mode" type="checkbox" aria-describedby="hosts-mode-hint" ${applied===true?'checked':''} ${typeof applied==='boolean'?'':'disabled'}>Применять записи HOSTS</label>
  ${helpTip('hosts-mode-hint','Применять записи HOSTS','Действует для ручных записей и записей из подписок')}</div>`;
}
function manualHostsForm(){
 modal('Добавить DNS-записи',`<form id="manual-hosts-form">
  <label>Список HOSTS<textarea class="mono" name="content" rows="9" required spellcheck="false" autocapitalize="off" placeholder="# group: Дом&#10;192.168.1.10 nas.home.arpa&#10;192.168.1.20 printer.home.arpa&#10;&#10;# group: Работа&#10;10.10.10.10 git.example.com"></textarea></label>
  <p class="muted">IP и домены через пробел, IPv4/IPv6, маски *.example.com. Название группы через # group: необязательно.</p>
  ${cfg.allow_special?'':'<p class="muted">Для локальных IP включите «Разрешить специальные и локальные IP» в карточке «Проверка и выбор IP».</p>'}
  <div data-import-preview aria-live="polite" hidden></div>
  <button class="primary">Проверить список</button>
 </form>`);
 const form=$('#manual-hosts-form');
 form.addEventListener('input',()=>{
  delete form.dataset.confirmation;
  form.querySelector('[data-import-preview]').hidden=true;
  form.querySelector('button').textContent='Проверить список';
 });
}
function manualHostsPreview(result){
 const ips=(list,count)=>esc(list.join(', '))+(count>list.length?` и ещё ${count-list.length}`:'');
 const label={added:'Добавление',changed:'Изменение',unchanged:'Без изменений'};
 const rows=result.rows.map(row=>`<li><strong>${esc(row.domain)}</strong> · ${esc(label[row.state])}<br>${ips(row.ips,row.ip_count)}${row.group?` · ${esc(row.group)}${row.group_disabled?' (отключена)':''}`:''}</li>`).join('');
 const conflicts=result.warnings.map(row=>`<li><strong>${esc(row.domain)}</strong>${row.source?` · ${esc(row.source==='manual'?'Ручная запись':row.source)}`:''}<br>
  ${row.old_ips.length?`${ips(row.old_ips,row.old_ip_count)} → `:''}${ips(row.ips,row.ip_count)}${row.old_group!==row.group?`<br>Группа ${esc(row.old_group||'Без группы')} → ${esc(row.group||'Без группы')}`:''}${row.pin_removed?'<br>Прежний закреплённый IP будет снят':''}</li>`).join('');
 return `<p><strong>Добавится ${num(result.added)} · изменится ${num(result.changed)} · без изменений ${num(result.unchanged)}</strong></p>
  <p class="muted">Дублей в списке: ${num(result.duplicates)}${result.groups.length?` · Новые группы: ${result.groups.map(esc).join(', ')}`:''}</p>
  ${result.conflicts?`<div class="note warning"><strong>Конфликтов с сохранёнными правилами: ${num(result.conflicts)}</strong><p>Проверьте изменения IP, групп и закреплённых адресов перед сохранением. Ручные записи имеют приоритет над подписками.</p><ul>${conflicts}</ul>${result.conflicts>result.warnings.length?`<p>Показаны первые ${result.warnings.length} конфликтов.</p>`:''}</div>`:''}
  <details${result.rows.length<=10?' open':''}><summary>Предпросмотр записей</summary><ul>${rows}</ul>${result.added+result.changed+result.unchanged>result.rows.length?`<p class="muted">Показаны первые ${result.rows.length} записей.</p>`:''}</details>`;
}
async function submitManualHosts(form,content){
 const output=form.querySelector('[data-import-preview]'),button=form.querySelector('button');
 const confirmation=form.dataset.confirmation||'';
 form.inert=true;
 try{
  const result=await act('import-manual-hosts',{content,confirmation});
  if(result.saved){
   if(form.isConnected)$('#modal').close();
   notice('Ручные записи сохранены. Нажмите «Применить изменения» для обновления DNS.');
   return await load();
  }
  if(!form.isConnected)return;
  form.dataset.confirmation=result.confirmation;
  output.innerHTML=(confirmation?'<p class="note warning">Настройки изменились. Проверьте новый результат перед сохранением.</p>':'')+manualHostsPreview(result);
  output.hidden=false;
  button.textContent='Сохранить записи';
 }catch(error){
  if(form.isConnected){
   delete form.dataset.confirmation;
   output.innerHTML=`<p class="error-text" role="alert">${esc(error.message)}</p>`;
   output.hidden=false;
   button.textContent='Проверить список';
  }
 }finally{form.inert=false}
}
function ipSettings(){
 return `<details class="panel"><summary>Проверка и выбор IP</summary>
   <form id="settings-form">
    ${toggle('check_ips','Проверять IP перед применением HOSTS',cfg.check_ips)}
    ${toggle('allow_special','Разрешить специальные и локальные IP',cfg.allow_special)}
    ${toggle('auto_select','Автоматически выбирать IP одного поставщика',cfg.auto_select_ip)}
   </form>
   <p class="muted">Автовыбор требует двух успешных проверок известного сервиса. Если сервис неизвестен или подтверждённого IP нет, сохраняются все адреса поставщика.</p>
   <div class="actions settings-actions">
    <button class="primary" type="submit" form="settings-form">Сохранить настройки</button>
    ${btn('Проверить альтернативы IP','select-ips')}
   </div>
  </details>`;
}
async function records(){
 const sources=[['manual','Ручные'],...cfg.sources.filter(s=>s.enabled).map(s=>[s.id,s.name])];
 if(sourceFilter&&!sources.some(([id])=>id===sourceFilter)){
  sourceFilter='';offset=0;
 }
 const p=await pageRead(`records?offset=${offset}&limit=50&q=${encodeURIComponent(query)}&source=${encodeURIComponent(sourceFilter)}&state=${encodeURIComponent(stateFilter)}&group=${encodeURIComponent(groupFilter)}`);
 if(page!=='records')return;
 const groups=[...(cfg.groups||[]),...(p.imported_groups||[])];
 if(groupFilter&&groupFilter!=='ungrouped'&&!groups.some(g=>g.id===groupFilter)){
  groupFilter='';offset=0;
  return records();
 }
 $('#content').innerHTML=recordTabs()+`<p class="help">Ручные записи важнее подписок. Исключения отключают подмену HOSTS для домена. Дальше действуют DNS-группы и общий профиль.</p><section class="panel records-panel"><div class="panel-head"><h2>Правила разрешения</h2>${hostsModeControl()}<div class="actions tight">${applyButton()}${btn('＋ Добавить запись','add-record','primary')}</div></div>${typeof status.applied_hosts_enabled==='boolean'?'':'<p class="muted">Действующий режим HOSTS неизвестен.</p>'}<form id="filters" class="filters"><input name="q" aria-label="Поиск домена" placeholder="Найти домен…" value="${esc(query)}"><select name="source" aria-label="Источник"><option value="">Все источники</option>${sources.map(([v,t])=>`<option value="${v}" ${sourceFilter===v?'selected':''}>${esc(t)}</option>`).join('')}</select><select name="group" aria-label="Группа"><option value="">Все группы</option><option value="ungrouped" ${groupFilter==='ungrouped'?'selected':''}>Без группы</option>${groups.map(g=>`<option value="${esc(g.id)}" ${groupFilter===g.id?'selected':''}>${esc(g.name)}</option>`).join('')}</select><select name="state" aria-label="Проверка HTTPS">${['','Не проверено','Работает','DNS работает, сервис не проверен','Соединение недоступно','Ошибка TLS или сертификата','Таймаут','Неизвестно'].map(v=>`<option value="${v}" ${stateFilter===v?'selected':''}>${v||'Все проверки HTTPS'}</option>`).join('')}</select><button>Найти</button></form>${table(['Вкл.','Домен','IP-адреса','Источник / тип','Состояние правила','Проверка HTTPS','Группа','Действия'],p.rows.map(recordRow).join(''))}<div class="pager"><span class="muted">${p.total?offset+1:0}–${Math.min(offset+50,p.total)} из ${p.total}</span><div class="actions tight"><button aria-label="Предыдущая страница записей" data-action="prev" ${offset===0?'disabled':''}>←</button><button aria-label="Следующая страница записей" data-action="next" ${offset+50>=p.total?'disabled':''}>→</button></div></div></section><section class="panel"><h2>Исключения и отключённые записи</h2><p class="muted">Исключение важнее любой ручной записи. Маска *.example.com не исключает сам example.com.</p>${cfg.exclusions.map(d=>`<div class="status-row"><span>${esc(d)}</span>${btn('Убрать исключение','unexclude:'+encodeURIComponent(d),'small')}</div>`).join('')}${cfg.disabled.map(d=>`<div class="status-row"><span>${esc(d)}</span>${btn('Включить запись','enable:'+encodeURIComponent(d),'small')}</div>`).join('')}${cfg.exclusions.length||cfg.disabled.length?'':'<span class="muted">Нет исключений и отключённых записей</span>'}</section>${ipSettings()}`;bindHelpTips($('#content'))}
async function recordForm(domain=''){if(!domain)return manualHostsForm();let ips=cfg.manual[domain]||[],variants=[];if(domain){const p=await api('records?limit=100&q='+encodeURIComponent(domain));const r=p.rows.find(r=>r.domain===domain);ips=r?.ips||ips;variants=r?.conflicts||[]}modal(domain?'Настроить правило':'Добавить DNS-запись',`<form id="record-form"><div class="field-grid">${field('domain','Домен или *.example.com',domain,'text','required')}${field('ips','IP через запятую',ips.join(', '),'text','required')}${select('group','Группа',recordGroupChoices(),cfg.rule_groups[domain]||'')}</div><p class="muted">Сохранение создаёт ручную запись. Она сохранится при обновлении подписок.</p><button class="primary">Сохранить ручную запись</button></form>${domain?`<div class="actions">${btn('Исключить из подмены','exclude:'+encodeURIComponent(domain),'small')}${cfg.manual[domain]?btn('Удалить ручную','delete-record:'+encodeURIComponent(domain),'small danger'):''}</div>${variants.length?`<form id="provider-form" data-domain="${esc(domain)}">${select('provider','Поставщик',variants.map(v=>[v.source,v.source+' — '+v.ips.join(', ')]),cfg.selected[domain]||'')}<button>Выбрать поставщика</button></form>`:''}<form id="pin-form" data-domain="${esc(domain)}">${select('ip','Закрепить IP выбранного поставщика',[['','Все адреса'],...ips.map(ip=>[ip,ip])],cfg.pinned[domain]||'')}<button>Закрепить</button></form>`:''}`)}
