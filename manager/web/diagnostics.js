'use strict';
function queueStats(p) {
  return `<details><summary>Очередь DNS · занято потоков ${num(p.busy)} из ${num(p.workers)} · готовы к обработке ${num(p.ready)}</summary>
    ${p.max_growth_us!=null?`<p>Расширение пула · последнее ${num(p.last_growth_us)} мкс · максимум ${num(p.max_growth_us)} мкс</p>`:''}
    ${p.tcp_received!=null?`<p>С меткой времени сокета · TCP ${num(p.tcp_timestamped)}/${num(p.tcp_received)} · UDP ${num(p.udp_timestamped)}/${num(p.udp_received)}</p>`:''}
    ${p.prequeue_samples?`<p>До очереди · максимум ${num(p.max_prequeue_us)} мкс · максимум в сокете ${num(p.max_socket_us)} мкс · замеров ${num(p.prequeue_samples)}</p>`:''}
    <p>Пик потоков — ${num(p.peak)} · расширений — ${num(p.expansions)} · отклонено при постановке — ${num(p.rejected)}</p>
    <p>Пик очереди независимых запросов — ${num(p.max_ready)} · ждут общего ответа или повтора — ${num(p.waiting)}</p>
    ${p.ptr_ready!=null?`<p>PTR · выполняются ${num(p.ptr_busy)} · в очереди ${num(p.ptr_queued)} · готовы к обработке ${num(p.ptr_ready)} · дольше всех ждёт ${num(p.ptr_oldest_ms)} мс</p>`:''}
    <p>Ожидание обработки · в среднем ${num(p.mean_us)} мкс · максимум ${num(p.max_ms)} мс · сейчас до ${num(p.oldest_ms)} мс</p>
  </details>`;
}

function networkEvidence(e){
 const tcp={ok:'доступен',failed:'нет соединения',timeout:'тайм-аут',local_error:'локальная ошибка',pending:'проверка'};
 const reason={timeout:'тайм-аут',certificate:'ошибка сертификата',tls:'ошибка TLS',exchange:'ошибка обмена'};
 const phase={closed:'соединение закрыто',connected:'соединение установлено',reused:'повторное соединение'};
 const details=Object.entries(e.transports||{}).map(([name,v])=>
  esc(name)+' '+esc(v.host||'')+' · '+(reason[v.failure]||'ошибка')+' · '+(phase[v.phase]||'')+' · '+ms(v.ms)+(v.stage?' · '+esc(v.stage):'')+(v.openssl?' · OpenSSL '+esc(Number(v.openssl).toString(16)):'')+(v.errno?' · errno '+num(v.errno):''));
 if(e.tcp_cloudflare || e.tcp_google) details.push('TCP 443 · 1.1.1.1 — '+(tcp[e.tcp_cloudflare]||'нет данных')+' · 8.8.8.8 — '+(tcp[e.tcp_google]||'нет данных'));
 if(e.dns_cloudflare) details.push('DNS UDP 53 · 1.1.1.1 · example.com — '+(tcp[e.dns_cloudflare]||({invalid:'неверный ответ',dns_error:'ошибка DNS'})[e.dns_cloudflare]||'нет данных'));
 const misses={missing:'нет записи',expired:'истёк срок',type:'тип запроса',disabled:'кэш выключен',ineligible:'запись не подходит',unusable:'запись недоступна',not_timeout:'другая ошибка'};
 for(const [key,n] of Object.entries(e.stale_reasons||{})) details.push('Аварийный кэш · '+(misses[key]||esc(key))+' · '+num(n));
 if(e.active_probes!=null) details.push('Фоновых проверок при последнем тайм-ауте — '+num(e.active_probes)+(e.active_probes?' · старейшая занимала поток '+ms(e.oldest_probe_ms):''));
 if(e.queue_samples===0) details.push('Нет завершённых запросов с замером очереди');
 else if(e.max_queue_ms!=null) details.push('Максимум в очереди — '+ms(e.max_queue_ms)+' · отложенное ожидание — '+ms(e.max_deferred_ms)+(e.queue_samples!=null?' · запросов с замером: '+num(e.queue_samples):''));
 if(e.tcp_received!=null) details.push(`Метки TCP ${num(e.tcp_timestamped)}/${num(e.tcp_received)} · UDP ${num(e.udp_timestamped)}/${num(e.udp_received)}`);
 if(e.prequeue_samples!=null) details.push(e.prequeue_samples?'До очереди: максимум '+num(e.max_prequeue_us)+' мкс · максимум в сокете '+num(e.max_socket_us)+' мкс · замеров '+num(e.prequeue_samples):'До очереди: нет замеров');
 if(e.growth_us!=null) details.push('Последнее расширение пула — '+num(e.growth_us)+' мкс ('+num(Math.abs(e.growth_offset_ms))+' мс '+(e.growth_offset_ms<0?'до начала сбоя':'после начала сбоя')+')');
 return details.length?'<br>'+details.join('<br>'):'';
}
function diagnosticStatistics(data){
 const ai=data.dns_ai_errors;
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
  <section class="panel diagnostic-paths"><h2>Способы обработки</h2>${processing}</section>
  <section class="panel diagnostic-types"><h2>Типы DNS-запросов</h2>${table(['Тип','Запросов'],rows(ranked(data.types)))}
   ${data.error_counts?`<h2>Ошибки с запуска DNS</h2>
   ${table(['Запросы','Ошибок'],rows([['PTR',data.error_counts.ptr],['Обычный DNS',data.error_counts.other],['DNS-AI',data.error_counts.dns_ai]]))}
   <p class="muted">Из них повторных PTR из кэша — ${num(data.cached_ptr_errors||0)}. Обычный DNS включает ручные группы и Gateway.</p>`:''}
   ${data.dnssec_refusals!=null?`<p>Отказы DNSSEC — <strong>${num(data.dnssec_refusals)}</strong></p>
   <p class="muted">Учитываются отдельно от ошибок DNS, если сервер указал причину отказа DNSSEC в ответе SERVFAIL.</p>`:''}
   ${data.rd0_replies?`<h2>Запросы без рекурсии (RD=0)</h2>
   ${table(['Итоговый ответ','Запросов'],rows(Object.entries(data.rd0_replies).filter(([,n])=>n)))}
   <p class="muted">Транспортные тайм-ауты попыток с запуска: ${num(data.attempt_timeouts)} · из них при RD=0: ${num(data.rd0_attempt_timeouts)}. У одного запроса может быть несколько попыток.</p>`:''}
  </section>
  <section class="panel diagnostic-domains">
   <h2>Частые домены</h2>
   <p class="muted">По последним ${num(data.retained)} записям журнала.</p>
   ${table(['Домен','Запросов'],rows(ranked(data.top_domains).slice(0,20)))}
  </section>
  ${data.network_incidents!=null?`<section class="panel diagnostic-network">
   <h2>Доступность внешних DNS</h2>
   ${data.worker_pool?queueStats(data.worker_pool):''}
   ${ai?`<p>Ошибки DNS-AI с запуска · после обращения к DNS <strong>${num(ai.attempted)}</strong> · повторы общего запроса <strong>${num(ai.coalesced)}</strong> · пауза <strong>${num(ai.paused)}</strong> · истёк срок в очереди <strong>${num(ai.queued)}</strong>${ai.other?' · прочие '+num(ai.other):''}</p>`:''}
   <div class="network-summary"><p>${data.network_incident_active?'<strong class="error-text">Сейчас несколько серверов не отвечают</strong> · ':''}Массовых сбоев с запуска — <strong>${num(data.network_incidents)}</strong>${data.last_network_incident?' · Последний — '+esc(date(data.last_network_incident)):''}</p>
   <p>Запросов сразу через резерв после тайм-аутов основных DNS — <strong>${num(data.reserve_priority_queries||0)}</strong></p></div>
   <p>Обычный DNS · из аварийного кэша — <strong>${num(data.normal_stale||0)}</strong> · без внешней попытки при восстановлении — <strong>${num(data.normal_skipped||0)}</strong></p>
   ${data.network_history?.length?`<details><summary>История сбоев DNS</summary>
    ${data.network_history.map(e=>`<p><strong>${esc(date(e.at))}</strong> · ${e.reason==='mixed_timeout'?'Тайм-ауты UDP и TCP':'Все серверы профиля недоступны'} · ${e.active?'продолжается · ':''}${ms(e.duration_ms)}<br>
    ${esc(e.hosts.join(', '))}<br>Без внешней попытки — ${num(e.skipped)} · аварийный кэш — ${num(e.stale)}${e.stale_misses!=null?" · без подходящей записи — "+num(e.stale_misses):""}${networkEvidence(e)}</p>`).join('')}
   </details>`:''}
   <p class="muted">Сбой фиксируется при тайм-аутах трёх разных хостов общего профиля по UDP и TCP за 10 секунд без успешного обмена. Проверка TCP 443 идёт отдельно от DNS. Она показывает доступность двух адресов, причину сбоя по ней одной определить нельзя.</p>
   ${data.error_peaks?.length?`<details><summary>Всплески ошибок · от 5 за минуту</summary>
    ${data.error_peaks.map(p=>`<p><strong>${esc(date(p.at))}</strong> · ${num(p.errors)} из ${num(p.total)} · DNS-AI ${num(p.dns_ai)} · PTR ${num(p.ptr)} · Остальные ${num(p.errors-p.ptr-p.dns_ai)}</p>`).join('')}
   </details>`:''}
  </section>`:''}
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
async function openExplanation(domain='',type='A'){
 const types=[['A','A · IPv4'],['AAAA','AAAA · IPv6'],['HTTPS','HTTPS'],['SVCB','SVCB']];
 const selected=types.some(([value])=>value===type)?type:'A';
 modal('Как обрабатывается домен',`<form id="explain-form"><div class="field-grid">${field('domain','Точный домен',domain,'text','required placeholder="chatgpt.com"')}${select('type','Тип запроса',types,selected)}</div><button class="primary">Выполнить запрос и объяснить</button></form><div id="explain-result"><p class="muted">Проверка выполняет настоящий запрос внутри DNS-движка. Она не меняет правила и не входит в счётчики трафика.</p></div>`)
}
function explainResult(r){const local=r.path==='hosts',cached=r.path==='cache';return `<div class="explanation"><div class="panel-head"><h2 class="mono">${esc(r.domain)}</h2>${pathBadge(r.path)}</div><div class="status-list">${[['Тип / результат',r.type+' · '+r.rcode],['Ответ',(r.answers||[]).join(', ')||'Записей этого типа нет'],['Время обработки',ms(r.milliseconds)],['Сработавшее локальное правило',r.rule||'Нет'],['Источник',r.source?ownerName(r.source):'—'],['Группа',r.group?groupName(r.group):'—'],['Исключение',r.exclusion||'Нет'],['DNS-сервер',r.upstream||(local?'Внешний сервер не запрашивался':r.path==='ntp'?'Обычный DNS на bootstrap IP':'—')],['Ответ в кэше первоначально от',cached?(pathNames[r.origin]||r.origin):'—']].map(([k,v])=>`<div class="status-row"><span>${k}</span><span>${esc(v)}</span></div>`).join('')}</div>${r.error?`<div class="note warning">${esc(r.error)}</div>`:''}${r.profile==='gateway'&&[r.path,r.origin].includes('gateway')?`<div class="note">Активен Cloudflare Gateway. ${r.gateway_local===false?'Локальные подмены отключены. ':''}NXDOMAIN может быть результатом политики Gateway; это не отказ сервера.</div>`:''}${r.exclusion?'<p class="note">Исключение имеет приоритет над локальным HOSTS. Дальше действуют DNS-группы и общий профиль.</p>':''}${r.attempts?.length?`<h3>Попытки обращения к DNS</h3>${table(['Сервер','Результат','Время'],r.attempts.map(a=>`<tr><td class="mono">${esc(a.server)}${a.error?`<div class="error-text">${esc(a.error)}</div>`:''}</td><td>${a.state==='success'?'Получен ответ':a.state==='cancelled'?'Отменена после выбора ответа':'Ошибка обмена'}${a.error?`<div class="error-text">${esc(a.error)}</div>`:''}</td><td>${a.state==='cancelled'?'—':ms(a.milliseconds)}</td></tr>`).join(''))}`:''}<div class="actions">${ob('Открыть правило','rule',`data-domain="${esc(r.rule||r.domain)}"`)}${r.rule?ob('Назначить группу','assign-group',`data-domain="${esc(r.rule)}"`):''}</div></div>`}
async function diagnostics(){$('#content').innerHTML=`<p class="help">Проверка отдельно показывает DNS, TCP, TLS и сертификат. Успешный TLS и HTTP 403 не означают, что сервис полностью работает.</p><section class="panel"><h2>Проверка домена</h2><form id="diagnostic-form"><div class="field-grid">${field('domain','Домен','example.com','text','required')}${select('public','Сравнить с обычным публичным DNS',[['','Без сравнения'],['cloudflare','Cloudflare DoH'],['google','Google DoH']], '')}</div><button class="primary">Проверить</button></form><form id="diagnostic-settings-form" class="diagnostic-settings-form"><div class="field-grid">
 ${field('retries','Последовательных проверок',cfg.diagnostic_retries,'number','min="1" max="3" required')}
 ${field('interval','Интервал повторов, секунд',cfg.diagnostic_interval_seconds,'number','min="1" max="30" required')}
 </div><button>Сохранить настройки проверки</button></form></section><div id="diagnostic-result"></div><div id="diagnostic-statistics"><p class="muted">Загрузка статистики…</p></div>`;await refreshDiagnosticStatistics()}
function showDiagnostic(r){$('#diagnostic-result').innerHTML=`<section class="panel"><div class="panel-head"><h2>${esc(r.domain)}</h2><span class="badge">${r.override?'Подмена активна':r.expected_override?'Подмена не подтверждена' :'Внешний DNS'}</span></div><p class="muted">Источник: ${esc(r.source)} · ${esc(r.rule||'нет локального правила')}</p>${(r.attempts||[]).filter(a=>a.error).map(a=>`<div class="tls-detail"><strong>${esc(a.server)}</strong><div class="error-text">${esc(a.error)}</div></div>`).join('')}${table(['Запрос','Ответ','Результат'],r.dns.map(v=>`<tr><td>${v.type}</td><td class="mono">${esc(v.ips.join(', ')||'Нет записей')}</td><td>${esc(v.error||v.rcode)}</td></tr>`).join(''))}<div class="note ${r.system_bypass_suspected?'warning':''}">Системный DNS: ${esc(r.system_dns?.join(', ')||r.system_error||'Нет ответа')}${r.system_bypass_suspected?'<br>Возможен обход локальной службы системным DNS. Проверьте DNS роутера, DoH/DoT и кэш.':''}</div>${r.public_dns?`<p class="muted">Публичный DNS: ${esc(r.public_dns.join(', '))}. ${esc(r.public_dns_note)} ${esc(r.public_dns_error||'')}</p>`:''}</section><section class="panel"><h2>Проверка IP</h2>${table(['IP','Результат','TCP / TLS','Время','Сертификат'],r.checks.map(c=>`<tr><td class="mono">${esc(c.ip)}</td><td>${esc(c.status)}<div class="muted">${esc(c.error)}</div></td><td>${c.tcp?'✓':'×'} / ${c.tls?'✓':'×'}</td><td>${c.milliseconds} мс</td><td class="muted">${esc(c.certificate)}</td></tr>`).join(''))}<p class="muted">Проверка сервиса доступна для известных безопасных endpoint. Неизвестные сервисы остаются непроверенными; записи автоматически не отключаются.</p></section>`}
