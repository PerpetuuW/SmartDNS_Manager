'use strict';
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
async function records(){const p=await pageRead(`records?offset=${offset}&limit=50&q=${encodeURIComponent(query)}&source=${encodeURIComponent(sourceFilter)}&state=${encodeURIComponent(stateFilter)}&group=${encodeURIComponent(groupFilter)}`);if(page!=='records')return;$('#content').innerHTML=`<p class="help">Ручные записи важнее подписок. Исключения отключают подмену HOSTS для домена. Дальше действуют DNS-группы и общий профиль.</p><section class="panel records-panel"><div class="panel-head"><h2>Правила разрешения</h2>${hostsModeControl()}<div class="actions tight">${applyButton()}${btn('＋ Добавить запись','add-record','primary')}</div></div>${typeof status.applied_hosts_enabled==='boolean'?'':'<p class="muted">Действующий режим HOSTS неизвестен.</p>'}<form id="filters" class="filters"><input name="q" aria-label="Поиск домена" placeholder="Найти домен…" value="${esc(query)}"><select name="source" aria-label="Источник"><option value="">Все источники</option>${[['manual','Ручные'],...cfg.sources.map(x=>[x.id,x.name])].map(([v,t])=>`<option value="${v}" ${sourceFilter===v?'selected':''}>${esc(t)}</option>`).join('')}</select><select name="group" aria-label="Группа"><option value="">Все группы</option><option value="ungrouped" ${groupFilter==='ungrouped'?'selected':''}>Без группы</option>${[...(cfg.groups||[]),...(p.imported_groups||[])].map(g=>`<option value="${esc(g.id)}" ${groupFilter===g.id?'selected':''}>${esc(g.name)}</option>`).join('')}</select><select name="state" aria-label="Проверка HTTPS">${['','Не проверено','Работает','DNS работает, сервис не проверен','Соединение недоступно','Ошибка TLS или сертификата','Таймаут','Неизвестно'].map(v=>`<option value="${v}" ${stateFilter===v?'selected':''}>${v||'Все проверки HTTPS'}</option>`).join('')}</select><button>Найти</button></form>${table(['Вкл.','Домен','IP-адреса','Источник / тип','Состояние правила','Проверка HTTPS','Группа','Действия'],p.rows.map(recordRow).join(''))}<div class="pager"><span class="muted">${p.total?offset+1:0}–${Math.min(offset+50,p.total)} из ${p.total}</span><div class="actions tight"><button aria-label="Предыдущая страница записей" data-action="prev" ${offset===0?'disabled':''}>←</button><button aria-label="Следующая страница записей" data-action="next" ${offset+50>=p.total?'disabled':''}>→</button></div></div></section><section class="panel"><h2>Исключения и отключённые записи</h2><p class="muted">Исключение важнее любой ручной записи. Маска *.example.com не исключает сам example.com.</p>${cfg.exclusions.map(d=>`<div class="status-row"><span>${esc(d)}</span>${btn('Убрать исключение','unexclude:'+encodeURIComponent(d),'small')}</div>`).join('')}${cfg.disabled.map(d=>`<div class="status-row"><span>${esc(d)}</span>${btn('Включить запись','enable:'+encodeURIComponent(d),'small')}</div>`).join('')}${cfg.exclusions.length||cfg.disabled.length?'':'<span class="muted">Нет исключений и отключённых записей</span>'}</section>`;bindHelpTips($('#content'))}
async function recordForm(domain=''){let ips=cfg.manual[domain]||[],variants=[];if(domain){const p=await api('records?limit=100&q='+encodeURIComponent(domain));const r=p.rows.find(r=>r.domain===domain);ips=r?.ips||ips;variants=r?.conflicts||[]}modal(domain?'Настроить правило':'Добавить DNS-запись',`<form id="record-form"><div class="field-grid">${field('domain','Домен или *.example.com',domain,'text','required')}${field('ips','IP через запятую',ips.join(', '),'text','required')}${select('group','Группа',recordGroupChoices(),cfg.rule_groups[domain]||'')}</div><p class="muted">Сохранение создаёт ручную запись. Она сохранится при обновлении подписок.</p><button class="primary">Сохранить ручную запись</button></form>${domain?`<div class="actions">${btn('Исключить из подмены','exclude:'+encodeURIComponent(domain),'small')}${cfg.manual[domain]?btn('Удалить ручную','delete-record:'+encodeURIComponent(domain),'small danger'):''}</div>${variants.length?`<form id="provider-form" data-domain="${esc(domain)}">${select('provider','Поставщик',variants.map(v=>[v.source,v.source+' — '+v.ips.join(', ')]),cfg.selected[domain]||'')}<button>Выбрать поставщика</button></form>`:''}<form id="pin-form" data-domain="${esc(domain)}">${select('ip','Закрепить IP выбранного поставщика',[['','Все адреса'],...ips.map(ip=>[ip,ip])],cfg.pinned[domain]||'')}<button>Закрепить</button></form>`:''}`)}
