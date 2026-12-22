'use strict';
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
 $('#content').innerHTML=recordTabs()+`<section class="panel"><div class="panel-head"><h2>Подписки HOSTS</h2><div class="actions">${btn('＋ Добавить источник','add-source')}${applyButton()}</div></div>
  ${items.length?`<div class="adaptive-list source-list"><div class="adaptive-table">${table(['Источник','Состояние','Последняя успешная загрузка','Включён'],rows)}</div>
   <ul class="adaptive-cards source-cards" role="list" aria-label="Подписки HOSTS">${cards}</ul></div>`:'<p class="empty">Здесь пока ничего нет</p>'}${sourcePriority()}</section>${hostsUpdates()}${hostsUpdateHistory()}`;
}
function sourcePriority(){
 if(!cfg.sources.length)return '';
 const primary=[...cfg.sources].sort((a,b)=>a.priority-b.priority||(a.id<b.id?-1:a.id>b.id?1:0))[0].id;
 return `<form id="source-priority-form" class="source-priority-form">
  ${select('primary','Основной источник',cfg.sources.map(s=>[s.id,s.name]),primary)}
  <button>Сохранить приоритет</button>
 </form><p class="muted">При совпадении доменов среди включённых источников используется меньший номер приоритета.</p>`;
}
function hostsUpdateHistory(){
 return `<details class="panel update-history"><summary>История обновлений</summary>${table(['Дата','Источник','Изменения','Результат'],(status.state.history||[]).map(x=>`<tr><td>${date(x.time)}</td><td>${esc(x.source)}</td><td class="mono">+${x.diff.added_count??x.diff.added?.length??0} ~${x.diff.changed_count??x.diff.changed?.length??0} −${x.diff.removed_count??x.diff.removed?.length??0}</td><td>${esc(x.result)}${x.error?`<div class="error-text">${esc(x.error)}</div>`:''}</td></tr>`).join(''))}</details>`;
}
const hostsIntervals=[[10,'10 минут'],[30,'30 минут'],[60,'1 час'],[120,'2 часа'],[180,'3 часа'],[360,'6 часов'],[720,'12 часов'],[1440,'24 часа']];
const hostsInterval=settings=>settings.interval_minutes??settings.interval_hours*60;
function sourceForm(id){const s=cfg.sources.find(x=>x.id===id)||{id:'custom-'+Date.now().toString(36),name:'',description:'',url:'https://',format:'hosts',enabled:false,priority:40,interval_minutes:360};modal(id?'Изменить источник':'Новый источник',`<form id="source-form" data-id="${esc(id||'')}"><div class="field-grid">${field('name','Название',s.name,'text','required maxlength="120"')}${field('id','ID',s.id,'text',id?'readonly':'required pattern="[a-z0-9](?:[a-z0-9_]|-){0,47}"')}${id?'':select('origin','Источник',[['url','По ссылке'],['file','Из файла']],'url')}<div data-source-url>${field('url',id?'Адрес источника':'HTTPS URL',s.url,'text','required')}</div>${id?'':'<label data-source-file hidden>Файл HOSTS<input type="file" name="file" disabled></label>'}${field('description','Описание',s.description)}${field('priority','Приоритет',s.priority,'number','required min="0" max="10000"')}${select('interval_minutes','Проверять каждые',hostsIntervals,hostsInterval(s))}</div>${toggle('enabled','Включить источник',s.enabled)}${toggle('import_groups','Импортировать группы из источника',s.import_groups)}<p class='muted'>Для своего HOSTS используйте заголовки # group: Название.</p><p class="muted">При смене URL старый кэш не применяется к новому адресу.</p><button class="primary">Сохранить</button></form>`)}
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
