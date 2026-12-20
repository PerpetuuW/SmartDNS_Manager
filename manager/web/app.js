'use strict';
const $ = (s) => document.querySelector(s),
  esc = (s) =>
    String(s ?? '').replace(
      /[&<>"']/g,
      (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' })[c],
    );
const date = (s) =>
  !s || String(s).startsWith('0001')
    ? 'Ещё не было'
    : new Date(s).toLocaleString('ru-RU', { dateStyle: 'short', timeStyle: 'short' });
let cfg,
  status,
  page = 'home',
  offset = 0,
  query = '',
  sourceFilter = '',
  stateFilter = '',
  groupFilter = '',
  pending = null,
  working = 0;
async function api(path, options = {}) {
  const r = await fetch('/api/' + path, {
    ...options,
    headers: { 'Content-Type': 'application/json', ...options.headers },
  });
  const v = await r.json();
  if (!r.ok) throw new Error(v.error || 'Ошибка запроса');
  return v;
}
let noticeTimer;
function notice(text, error = false) {
  clearTimeout(noticeTimer);
  const n = $('#notice');
  n.hidden = false;
  n.className = error ? 'error' : '';
  n.textContent = text;
  if (!error)
    noticeTimer = setTimeout(() => {
      n.hidden = true;
    }, 10000);
}
async function busy(fn) {
  working++;
  $('#busy').hidden = false;
  try {
    return await fn();
  } catch (e) {
    notice(e.message, true);
    throw e;
  } finally {
    working--;
    $('#busy').hidden = working === 0;
  }
}
async function act(action, body = {}) {
  return busy(() => api('action', { method: 'POST', body: JSON.stringify({ action, ...body }) }));
}
async function save(next = cfg) {
  await busy(() => api('config', { method: 'PUT', body: JSON.stringify(next) }));
  cfg = next;
  notice('Настройки сохранены. DNS-записи вступят в силу после просмотра и применения изменений.');
}
function btn(text, action, cl = '') {
  return `<button class="${cl}" data-action="${action}">${esc(text)}</button>`;
}
function link(text, kind, id = '') {
  return `<a class="button small" href="/api/export?kind=${kind}&id=${encodeURIComponent(id)}">${esc(text)}</a>`;
}
function toggle(name, text, value) {
  return `<label class="toggle"><input type="checkbox" name="${name}" ${value ? 'checked' : ''}>${esc(text)}</label>`;
}
function helpTip(id,label,text){
  return `<button type="button" class="journal-help" aria-label="Справка — ${esc(label)}" aria-describedby="${id}">?</button>
    <span class="journal-tip" role="tooltip" id="${id}">${esc(text)}</span>`;
}
function bindHelpTips(container){
  for(const help of container.querySelectorAll('.journal-help')){
    help.onclick=()=>help.focus();
    help.onmouseleave=()=>help.classList.remove('dismissed');
    help.onkeydown=e=>{if(e.key==='Escape'){help.classList.add('dismissed');help.blur()}};
  }
}
function field(name, text, value, type = 'text', extra = '') {
  return `<label>${esc(text)}<input name="${name}" type="${type}" value="${esc(value)}" ${extra}></label>`;
}
function select(name, text, values, value) {
  return `<label>${esc(text)}<select name="${name}">${values.map((v) => `<option value="${esc(v[0])}" ${String(v[0]) === String(value) ? 'selected' : ''}>${esc(v[1])}</option>`).join('')}</select></label>`;
}
function table(head, body) {
  return `<div class="table-wrap"><table><thead><tr>${head.map((x) => `<th>${x}</th>`).join('')}</tr></thead><tbody>${body || `<tr><td colspan="${head.length}" class="empty">Здесь пока ничего нет</td></tr>`}</tbody></table></div>`;
}
function modal(title, html) {
  $('#modal-title').textContent = title;
  $('#modal-body').innerHTML = html;
  $('#modal').showModal();
}
const icon = (name) => `<svg class="svg-icon" aria-hidden="true"><use href="#i-${name}"/></svg>`;
const sectionIcons = {
  home: 'grid',
  sources: 'download',
  records: 'list',
  diagnostics: 'activity',
  settings: 'settings',
};
const subtitles = {
  home: 'Всё важное — на одном экране.',
  sources: 'Подписки и поставщики DNS-записей.',
  records: 'Ваши правила разрешения доменов.',
  diagnostics: 'Проверка доменов и статистика DNS-запросов.',
  settings: 'Параметры и резервные копии.',
};
const titles = {
  home: 'Обзор',
  sources: 'Источники',
  records: 'DNS-записи',
  diagnostics: 'Диагностика и статистика',
  settings: 'Настройки',
};
Object.assign(titles, {
  profiles: 'DNS-профили',
  groups: 'Группы правил',
  logs: 'Журнал DNS-запросов',
});
Object.assign(subtitles, {
  profiles: 'Основные и резервные серверы для сети и отдельных групп.',
  groups: 'Правила по назначению, общие переключатели и явное применение.',
  logs: 'Реальные ответы и способы обработки, без записи на флешку.',
});
Object.assign(sectionIcons, { profiles: 'globe', groups: 'layers', logs: 'list' });
let navigation = new AbortController();
let shownRoute;
function pageRead(path) {
  return api(path, {signal: navigation.signal});
}
function pageError(error) {
  const loading = $('#content .section-loading');
  if (loading) {
    loading.className = 'panel error-text';
    loading.textContent = error.message;
  } else notice(error.message, true);
}
async function load() {
  navigation.abort();
  const current = navigation = new AbortController();
  page = location.hash.slice(1).split('?')[0] || 'home';
  if (page === 'updates') page = 'settings';
  if (page === 'statistics') page = 'diagnostics';
  let navPage = page === 'dns' || page === 'dns-catalog' ? 'profiles' : page;
  if (!Object.hasOwn(titles, navPage)) navPage = page = 'home';
  document.title = (page === 'dns' ? 'Состояние серверов' : page === 'dns-catalog' ? 'Каталог Smart DNS' : titles[navPage]) + ' · SmartDNS Manager';
  $('#title').textContent = titles[navPage];
  $('#subtitle').textContent = subtitles[navPage];
  $('#home-uptime').hidden = true;
  $('#section-icon use').setAttribute('href', '#i-' + sectionIcons[navPage]);
  setNav(false);
  const nav = $('#sidebar nav');
  for (const link of nav.querySelectorAll('a')) {
    const active = link.hash === '#' + navPage;
    link.classList.toggle('active', active);
    if (active && link.getAttribute('aria-current') !== 'page' && nav.scrollWidth > nav.clientWidth) {
      const item = link.getBoundingClientRect();
      const bounds = nav.getBoundingClientRect();
      if (item.left < bounds.left) nav.scrollLeft += item.left - bounds.left;
      if (item.right > bounds.right) nav.scrollLeft += item.right - bounds.right;
    }
    if (active) link.setAttribute('aria-current', 'page');
    else link.removeAttribute('aria-current');
  }
  const requested = page;
  if (shownRoute !== location.hash || !cfg) {
    $('#content').innerHTML = '<section class="panel section-loading" role="status">Загрузка…</section>';
  }
  shownRoute = location.hash;
  try {
    const values = await Promise.all([
      pageRead('config'),
      pageRead(['sources', 'diagnostics'].includes(requested) ? 'status' : 'status?summary=1'),
      (requested==='groups' || requested==='profiles') && !aiDomains ? pageRead('ai-domains') : null,
      requested==='settings' ? pageRead('backups') : undefined,
    ]);
    if (current !== navigation) return;
    [cfg, status] = values;
    if (values[2]) aiDomains = values[2];
    $('#connection').className = 'badge ' + (status.dns_ok ? 'ok' : 'error');
    $('#connection').textContent = status.dns_ok ? '● DNS работает' : '● DNS требует проверки';
    updateHeader();
    await render(values[3]);
    if (current === navigation) animateSection(requested);
  } catch (e) {
    if (current === navigation) pageError(e);
  }
}
let lastAnimatedSection;
function animateSection(section) {
  if (section === lastAnimatedSection) return;
  lastAnimatedSection = section;
  if (
    document.documentElement.hasAttribute('data-simple') ||
    matchMedia('(prefers-reduced-motion: reduce)').matches ||
    !getComputedStyle(document.documentElement).getPropertyValue('--violet-enter').trim()
  )
    return;
  const cards = Array.from(document.querySelectorAll('#content .panel, #content .overview-metrics .card')).slice(0, 16);
  const sideNote = $('#sidebar .side-note');
  if (sideNote?.offsetWidth) cards.push(sideNote);
  for (const [index, card] of cards.entries()) {
    card.animate(
      [
        { opacity: 0, transform: 'translateY(8px)' },
        { opacity: 1, transform: 'none' },
      ],
      { duration: 260, delay: Math.min(index, 7) * 32, easing: 'ease-out', fill: 'backwards' },
    );
  }
}
async function render(backups) {
  const current = navigation;
  const fn = {
    home,
    sources,
    records,
    dns: dnsPage,
    'dns-catalog': catalogPage,
    profiles: profilesPage,
    diagnostics,
    settings,
    groups: groupsPage,
    logs: journalPage,
  }[page];
  try {
    if((page==='groups'||page==='profiles')&&!aiDomains)aiDomains=await pageRead('ai-domains');
    if (current !== navigation) return;
    if (page === 'settings') await settings(backups);
    else await fn();
  } catch (e) {
    if (current === navigation) pageError(e);
  }
}
async function home() {
  await dashboard();
}
function applyButton() {
  return btn('Применить изменения', 'apply-rules', 'primary');
}
function ipSettings() {
  const primary = [...cfg.sources].sort((a, b) => a.priority - b.priority)[0]?.id;
  return `<details class="panel"><summary>Диагностика и IP</summary>
   
   <form id="settings-form">
    ${select(
      'primary',
      'Основной источник',
      cfg.sources.map((s) => [s.id, s.name]),
      primary,
    )}
    <div class="field-grid">
     ${field('retries', 'Последовательных проверок', cfg.diagnostic_retries, 'number', 'min="1" max="3" required')}
     ${field('interval', 'Интервал повторов, секунд', cfg.diagnostic_interval_seconds, 'number', 'min="1" max="30" required')}
    </div>
    ${toggle('check_ips', 'Проверять IP перед применением HOSTS', cfg.check_ips)}
    ${toggle('allow_special', 'Разрешить специальные и локальные IP', cfg.allow_special)}
    ${toggle('auto_select', 'Автоматически выбирать IP одного поставщика', cfg.auto_select_ip)}
   </form>
   <p class="muted">Автовыбор требует повторной успешной проверки. Если сервис неизвестен, сохраняются все адреса поставщика.</p>
   <div class="actions settings-actions">
    <button class="primary" type="submit" form="settings-form">Сохранить настройки</button>
    ${btn('Проверить альтернативы IP', 'select-ips')}
   </div>
  </details>`;
}
function addIsolationSetting(section, mode) {
  const state = mode.isolation_state;
  if (!state || state === 'absent') return;
  const [code, packages] = state.split(':');
  const enabled = mode.isolation_enabled;
  const repo = status.platform === 'OpenWrt' ? 'OpenWrt' : 'Entware';
  const messages = {
    ready: enabled ? 'Ожидание применения правил. Повторная проверка каждые 30 секунд.'
      : 'Для внешних DNS-серверов и HTTPS-проверок DNS-AI. Трафик устройств не меняется.',
    active: 'Изоляция DNS и HTTPS-проверок DNS-AI работает. Метки выбраны автоматически.',
    partial: 'Изоляция работает частично.',
    order_both: 'Нарушен порядок входящих и исходящих правил. Менеджер повторит проверку автоматически.',
    order_in: 'Нарушен порядок входящих правил. Менеджер повторит проверку автоматически.',
    order_out: 'Нарушен порядок исходящих правил. Менеджер повторит проверку автоматически.',
    missing_in: 'Отсутствует правило для входящих ответов.',
    missing_save: 'Отсутствует правило сохранения метки.',
    missing_out: 'Отсутствует правило для исходящих запросов.',
    busy: 'Таблица правил занята. Проверка отложена.',
    rules: 'Не удалось применить правила изоляции.',
    stopped: 'Цепочки D2K пока недоступны. После запуска D2K правила применятся автоматически.',
    no_pm: 'Не найден штатный apk или opkg. Нужны пакеты OpenWrt — ' + packages,
    missing: enabled ? `Для восстановления изоляции нужны пакеты ${repo} — ${packages}.`
      : `При включении менеджер установит недостающие пакеты ${repo} — ${packages}.`,
    opkg: `Не найден opkg. Для изоляции нужны пакеты Entware — ${packages}.`,
    unsupported: 'Не удалось проверить правила D2K. Проверьте наличие ip, nft или iptables в OpenWrt.',
    nft: 'D2K использует nftables. Изоляция поддерживается только с iptables.',
    socket: 'Прошивка не позволяет назначить сетевую метку SO_MARK.',
    mangle: 'Недоступна таблица mangle. Проверьте поддержку iptables в прошивке.',
    chains: 'Не найдены нужные цепочки D2K. Проверьте версию и состояние D2K.',
    policy: 'Не удалось прочитать правила маршрутизации роутера.',
    conflict: enabled ? 'Нет свободной метки. Подбор повторится автоматически.' : 'Нет свободной метки для изоляции.',
  };
  section.insertAdjacentHTML('beforeend', toggle('dns_isolation', 'Изолировать DNS и проверки DNS-AI от D2K', enabled));
  const input = section.querySelector('input[name=dns_isolation]');
  input.disabled = !enabled && !['ready', 'stopped', 'missing', 'active'].includes(code);
  const hint = document.createElement('p');
  hint.className = 'muted';
  hint.textContent = messages[code] || (code.startsWith('held_')
    ? 'Проверка отложена. Действующие правила сохранены.' : 'Не удалось проверить совместимость с D2K.');
  section.append(hint);
  if (mode.isolation_ipv4 && mode.isolation_ipv6 && code !== 'socket') {
    const labels = {
      active: 'работает', unused: 'не используется', ready: enabled ? 'ожидает правил' : 'готово',
      held_busy: 'xtables занят, правила сохранены', busy: 'xtables занят',
      held_mangle: 'ошибка чтения mangle, правила сохранены', mangle: 'недоступна таблица mangle',
      held_policy: 'ошибка чтения маршрутов, правила сохранены', policy: 'недоступны маршруты',
      stopped: 'D2K остановлен', chains: 'неполные правила D2K', conflict: 'нет свободной метки',
      socket: 'ошибка SO_MARK', rules: 'ошибка применения правил',
      order_both: 'нарушен порядок в обеих цепочках',
      order_in: 'нарушен порядок входящих правил', order_out: 'нарушен порядок исходящих правил',
      missing_in: 'нет sdm-dns-in', missing_out: 'нет sdm-dns-out', missing_save: 'нет sdm-dns-save',
    };
    const details = document.createElement('p');
    details.className = 'muted';
    details.textContent = (mode.isolation_backend ? mode.isolation_backend + ' · ' : '') + ['ipv4', 'ipv6'].map((key) =>
      `IP${key.slice(2)} — ${labels[mode['isolation_' + key]] || 'нет данных'}${mode['isolation_mark_' + key] ? ' · ' + mode['isolation_mark_' + key] : ''}`).join(' · ');
    section.append(details);
  }
  if (enabled && code === 'missing') {
    const repair = document.createElement('button');
    repair.type = 'button';
    repair.textContent = 'Установить компоненты';
    repair.onclick = () => updateIsolation(input, hint, repair);
    section.append(repair);
  }
  input.onchange = () => updateIsolation(input, hint);
}

async function updateIsolation(input, hint, repair) {
  const enabled = input.checked;
  input.disabled = true;
  if (repair) repair.disabled = true;
  if (enabled) hint.textContent = 'Проверяем совместимость с D2K…';
  try {
    await busy(() => api('dns-isolation', { method: 'PUT', body: JSON.stringify({ enabled }) }));
  } catch {
    if (!repair) input.checked = !enabled;
  } finally {
    if (page === 'settings') await load();
  }
}

async function settings(backups) {
  if (!backups) backups = await pageRead('backups');
  $('#content').innerHTML = `<div class="settings-panels">
    <section class="panel"><h2>Интерфейс</h2>
  <label class="toggle"><input id="simple-view" type="checkbox" ${document.documentElement.hasAttribute('data-simple') ? 'checked' : ''}>Упрощённое оформление</label>
  <p class="muted">Отключает анимацию, размытие и свечение в этом браузере. Удобно для удалённого рабочего стола.</p>
  <label class="toggle"><input id="winter-view" type="checkbox" ${document.documentElement.hasAttribute('data-winter-off') ? '' : 'checked'}>Новогоднее оформление</label>
  <p class="muted">С 20 декабря по 10 января включительно, по времени этого браузера.</p>
 <h3 class="panel-access-title">Доступ к панели</h3>${toggle('reverse_proxy', 'Разрешить доступ через обратный прокси', cfg.reverse_proxy === true)}<p class="muted">Для доступа по внешнему адресу настройте HTTPS и авторизацию на прокси. У панели собственного пароля нет.</p></section>
    ${managerUpdatePanel(cfg.manager_update)}
  </div>
  <section class="panel"><h2>Резервные копии</h2><div class="actions">${btn('Создать копию', 'backup', 'primary')}${link('Экспорт архива', 'archive')}${link('Экспорт настроек', 'config')}${link('Экспорт HOSTS', 'hosts')}</div>${table(['Копия', 'Размер', 'Действия'], backups.map((b) => `<tr><td>${date(b.time)}</td><td>${Math.round(b.size / 1024)} КБ</td><td><div class="actions">${btn('Восстановить', 'restore:' + b.id, 'small')}${link('JSON', 'backup', b.id)}</div></td></tr>`).join(''))}<form id="restore-form"><label>Восстановить snapshot.json или экспорт настроек<input type="file" name="file" accept=".json" required></label><button>Проверить файл и восстановить</button></form><p class="muted">Архив содержит snapshot.json. Для восстановления сначала извлеките его.</p></section><details class="panel"><summary>Дополнительно</summary><section class="panel"><h2>Обслуживание</h2><div class="actions">${btn('Использовать встроенный DNS-список', 'builtin')}${btn('Сбросить настройки менеджера', 'reset', 'danger')}</div><p class="muted">Встроенный снимок становится отдельным локальным источником. Ручные правила и исключения сохраняются. Сброс не меняет настройки DNS роутера.</p><p class="muted">Адрес панели: ${esc(cfg.listen)}. Чтобы сменить порт, измените listen в экспортированном config.json, импортируйте его и перезапустите менеджер.</p></section>${managerRemovalPanel()}</details>`;
  refreshManagerUpdater();
  if (status.platform === 'Keenetic / Netcraze') {
    const section = document.createElement('section');
    section.className = 'panel';
    $('.settings-panels').prepend(section);
    section.innerHTML = '<h2>Системный DNS роутера</h2>';
    try {
      const mode = await api('dns-priority');
      section.insertAdjacentHTML(
        'beforeend',
        toggle('dns_priority', 'Включить режим «Приоритет SmartDNS»', mode.enabled),
      );
      const hint = document.createElement('p');
      hint.className = 'muted';
      if (mode.enabled && mode.dot_priority === 'fallback') {
        hint.textContent =
          'Сейчас используется штатный DNS. После восстановления движка локальный DoT снова станет доступен.';
      } else if (mode.enabled && mode.dot_priority === 'mixed') {
        hint.textContent =
          'Локальный DoT работает вместе с другими DNS. Keenetic может отправлять им запросы в обход правил SmartDNS.';
      } else {
        hint.textContent =
          'Режим добавляет локальный DoT. Если в системном профиле есть другие DoH или DoT, Keenetic может использовать и их.';
      }
      section.append(hint);
      addIsolationSetting(section, mode);
    } catch (err) {
      const hint = document.createElement('p');
      hint.textContent = err.message;
      section.append(hint);
    }
  } else if (status.platform === 'OpenWrt') {
    const panels = $('.settings-panels');
    try {
      const mode = await api('dns-priority');
      const section = document.createElement('section');
      section.className = 'panel';
      section.innerHTML = '<h2>Системный DNS роутера</h2>';
      section.insertAdjacentHTML('beforeend', toggle('dns_priority', 'Включить режим «Приоритет SmartDNS»', mode.enabled));
      const hint = document.createElement('p');
      hint.className = 'muted';
      hint.textContent = mode.dot_priority === 'fallback' ? 'Сейчас работает штатный DNS. После восстановления SmartDNS вернётся автоматически.'
        : mode.enabled ? 'dnsmasq направляет запросы в SmartDNS. Для Gateway нужен включённый приоритет.'
        : 'dnsmasq может использовать SmartDNS и штатные DNS. Часть запросов может пройти мимо правил SmartDNS.';
      section.append(hint);
      if (status.dns_profile === 'gateway') section.querySelector('input[name=dns_priority]').disabled = true;
      addIsolationSetting(section, mode);
      panels.prepend(section);
    } catch (err) {
      console.warn('D2K', err.message);
    }
  }
}
document.addEventListener('click', async (e) => {
  const b = e.target.closest('[data-action]');
  if (!b) return;
  const [a, ...parts] = b.dataset.action.split(':');
  const id = decodeURIComponent(parts.join(':'));
  try {
    if (a === 'edit-profile') {
      if(page==='groups'){
        const profile=await api('dns-profile');
        if(!b.isConnected||page!=='groups')return;
        dnsDraft=profile;
      }
      return editProfile();
    }
    if (a === 'apply-rules') return await preview(true);
    if (['check', 'update', 'force'].includes(a)) {
      await act('update', { force: a === 'force', apply: false });
      await preview();
      return;
    }
    if (a === 'preview') return await preview();
    if (a === 'apply') {
      await act('apply', { hash: pending.hash });
      $('#modal').close();
      notice('Правила применены. Ответы DNS подтверждены.');
      return await load();
    }
    if (a === 'check-dns') {
      const r = await act('engine', { command: 'verify' });
      notice(r);
      return;
    }
    if (a === 'restart') {
      if (confirm('Перезапустить DNS-службу?')) {
        notice(await act('engine', { command: 'restart' }));
        await load();
      }
      return;
    }
    if (a === 'add-source') return sourceForm('');
    if (a === 'edit-source') return sourceForm(id);
    if (a === 'delete-source') {
      if (confirm('Удалить источник? Изменения DNS потребуют отдельного применения.')) {
        await save({...cfg, sources: cfg.sources.filter((s) => s.id !== id)});
        await render();
      }
      return;
    }
    if (a === 'fetch-source') {
      await act('update', { id, apply: false });
      notice('Источник проверен; рабочий DNS не изменён.');
      return await load();
    }
    if (a === 'add-record') return await recordForm();
    if (a === 'edit-record') return await recordForm(id);
    if (a === 'diagnose-record') {
      location.hash = 'diagnostics';
      await load();
      $('#diagnostic-form [name=domain]').value = id.replace(/^\*\./, 'probe.');
      $('#diagnostic-form').requestSubmit();
      return;
    }
    if (['exclude', 'enable', 'delete-record', 'unexclude'].includes(a)) {
      const next = {...cfg};
      if (a === 'exclude') next.exclusions = [...new Set([...cfg.exclusions, id])];
      if (a === 'delete-record') {
        next.manual = {...cfg.manual};
        delete next.manual[id];
      }
      if (a === 'unexclude') next.exclusions = cfg.exclusions.filter((x) => x !== id);
      if (a === 'enable') next.disabled = cfg.disabled.filter((x) => x !== id);
      await save(next);
      if ($('#modal').open) $('#modal').close();
      await render();
      return;
    }
    if (a === 'prev' || a === 'next') {
      offset = Math.max(0, offset + (a === 'next' ? 50 : -50));
      return await records();
    }
    if (a === 'engine-status' || a.startsWith('engine-hosts-')) {
      const command = a.slice(7);
      $('#engine-output').textContent = await act('engine', { command });
      return;
    }
    if (a === 'backup') {
      await act('backup');
      notice('Резервная копия сохранена.');
      return await settings();
    }
    if (a === 'restore') {
      if (confirm('Восстановить HOSTS, настройки менеджера и DNS-службу из этой копии?')) {
        await act('restore', { id });
        notice('Копия восстановлена, DNS проверен.');
        await load();
      }
      return;
    }
    if (a === 'select-ips') {
      await act('select-ips');
      notice('Альтернативные адреса проверены. Просмотрите HOSTS перед применением.');
      return;
    }
    if (a === 'builtin' || a === 'reset') {
      if (
        confirm(
          a === 'builtin'
            ? 'Выбрать встроенный снимок? Ручные правила сохранятся.'
            : 'Сбросить настройки менеджера? Ручные правила сохранятся.',
        )
      ) {
        await act(a);
        notice('Настройки подготовлены. Просмотрите изменения перед применением.');
        await load();
      }
      return;
    }
  } catch {}
});
document.addEventListener('click', (e) => {
  const button = e.target.closest('[data-move-pool]');
  if (!button) return;
  const field = button.form.elements[button.dataset.movePool],
    lines = field.value.split('\n');
  const index = field.value.slice(0, field.selectionStart).split('\n').length - 1;
  const next = index + (button.dataset.dir === 'up' ? -1 : 1);
  if (next < 0 || next >= lines.length) return;
  [lines[index], lines[next]] = [lines[next], lines[index]];
  field.value = lines.join('\n');
  field.focus();
  const start = next ? lines.slice(0, next).join('\n').length + 1 : 0;
  field.setSelectionRange(start, start + lines[next].length);
});
document.addEventListener('change', async (e) => {
  if (e.target.matches('[data-record-enabled],[data-record-group]')) return setRecordOption(e.target);
  if (page === 'settings' && e.target.matches('input[name=dns_priority]')) {
    const control = e.target,
      enabled = control.checked;
    if (
      !confirm(
        status.platform === 'OpenWrt'
          ? (enabled ? 'Направлять запросы dnsmasq в SmartDNS?' : 'Разрешить dnsmasq использовать штатные DNS вместе со SmartDNS? Часть запросов может пройти мимо правил.')
          : enabled
          ? 'Включить локальный DoT для системного DNS роутера? Менеджер проверит компонент DNS-over-TLS и рабочий резерв.'
          : 'Вернуть обычную регистрацию SmartDNS в системном DNS роутера?',
      )
    ) {
      control.checked = !enabled;
      return;
    }
    control.disabled = true;
    try {
      await busy(() => api('dns-priority', { method: 'PUT', body: JSON.stringify({ enabled }) }));
      notice(enabled ? 'Приоритет SmartDNS включён.' : 'Включён обычный режим DNS.');
    } catch {
      control.checked = !enabled;
    } finally {
      if (page === 'settings') await load();
    }
    return;
  }
  if (page === 'settings' && e.target.matches('input[name=reverse_proxy]')) {
    const control = e.target,
      enabled = control.checked;
    const warning = enabled
      ? 'Разрешить доступ через обратный прокси? Проверка адреса панели будет ослаблена. Панель работает без пароля. Используйте HTTPS-прокси с авторизацией и оставьте порт панели закрытым из интернета.'
      : 'Отключить доступ через обратный прокси? Чтобы снова открыть панель, используйте локальный IP-адрес роутера.';
    if (!confirm(warning)) {
      control.checked = !enabled;
      return;
    }
    control.disabled = true;
    try {
      cfg.reverse_proxy = await busy(() =>
        api('panel-access', { method: 'PUT', body: JSON.stringify({ reverse_proxy: enabled }) }),
      );
      control.checked = cfg.reverse_proxy;
      notice(
        enabled
          ? 'Доступ через обратный прокси разрешён.'
          : 'Доступ через обратный прокси отключён. Откройте панель по IP-адресу роутера.',
      );
    } catch {
      control.checked = !enabled;
    } finally {
      control.disabled = false;
    }
    return;
  }
  const form = e.target.form;
  if (form?.id === 'dns-profile-form') showProfileFields(form);
  if (form?.id === 'source-form' && e.target.name === 'origin') {
    const file = e.target.value === 'file';
    form.elements.file.disabled = !file;
    form.elements.file.required = file;
    form.elements.url.disabled = file;
    form.querySelector('[data-source-url]').hidden = file;
    form.querySelector('[data-source-file]').hidden = !file;
  }
  if (e.target.matches('[data-toggle-source]')) {
    const source = cfg.sources.find((s) => s.id === e.target.dataset.toggleSource),
      previous = source.enabled;
    source.enabled = e.target.checked;
    try {
      await save();
    } catch {
      e.target.checked = source.enabled = previous;
      return;
    }
    for (const control of document.querySelectorAll('[data-toggle-source]')) {
      if (control.dataset.toggleSource === source.id) control.checked = source.enabled;
    }
    const cache = status.state.sources[source.id];
    if (source.enabled && (!cache?.sha256 || cache.url !== source.url)) {
      try {
        await act('update', { id: source.id, apply: false });
      } catch (err) {
        notice(err.message, true);
      }
      await load();
    }
  }
});
document.addEventListener('submit', async (e) => {
  const f = e.target;
  if (f.method === 'dialog') return;
  e.preventDefault();
  const v = Object.fromEntries(new FormData(f));
  try {
    if (f.id === 'manager-schedule') {
      const [hour, minute] = f.elements.time.value.split(':').map(Number);
      const schedule = { enabled: !!v.enabled, minute: hour * 60 + minute };
      cfg.manager_update = await busy(() =>
        api('update-schedule', { method: 'PUT', body: JSON.stringify(schedule) }),
      );
      notice(schedule.enabled ? 'Расписание автообновления сохранено.' : 'Автообновление менеджера выключено.');
      return;
    }
    if (f.getAttribute('id') === 'source-form') {
      const old = f.dataset.id;
      if (!old && cfg.sources.some((source) => source.id === v.id))
        throw Error('Источник с таким ID уже существует');
      if (v.origin === 'file') {
        const file = f.elements.file.files[0];
        if (!file || file.size > 8 * 1024 * 1024) throw Error('Выберите файл HOSTS размером до 8 МиБ');
        v.url = 'local:' + v.id;
        if (cfg.sources.some((source) => source.url === v.url))
          throw Error('Это имя локального файла уже используется');
      }
      const src = {
        id: v.id,
        name: v.name,
        description: v.description,
        url: v.url,
        format: 'hosts',
        priority: Number(v.priority),
        interval_minutes: Number(v.interval_minutes),
        enabled: !!v.enabled,
        import_groups: !!v.import_groups,
      };
      if (v.origin === 'file') {
        try {
          await act('import-source', { source: src, content: await f.elements.file.files[0].text() });
          $('#modal').close();
          notice('Файл загружен. Источник готов к применению.');
        } finally {
          await load();
        }
        return;
      }
      const before = cfg.sources;
      cfg.sources = old ? before.map((s) => (s.id === old ? src : s)) : [...before, src];
      try {
        await save();
      } catch (error) {
        cfg.sources = before;
        throw error;
      }
      $('#modal').close();
      const previous = before.find((item) => item.id === src.id);
      if (src.enabled && previous?.url !== src.url) {
        try {
          await act('update', { id: src.id, apply: false });
        } finally {
          await load();
        }
        return;
      }
      return await load();
    }
    if (f.getAttribute('id') === 'record-form') {
      const domain = v.domain.trim().toLowerCase().replace(/\.$/, '');
      const next = {
        ...cfg,
        manual: { ...cfg.manual, [domain]: v.ips.split(/[,\s]+/).filter(Boolean) },
        rule_groups: { ...cfg.rule_groups },
      };
      assignRecordGroup(next, domain, v.group);
      f.inert = true;
      try {
        await save(next);
      } finally {
        f.inert = false;
      }
      $('#modal').close();
      return await render();
    }
    if (f.getAttribute('id') === 'provider-form') {
      const domain = f.dataset.domain;
      const next = {...cfg, selected: {...cfg.selected, [domain]: v.provider},
        pinned: {...cfg.pinned}, manual: {...cfg.manual}};
      delete next.pinned[domain];
      delete next.manual[domain];
      await save(next);
      $('#modal').close();
      return await render();
    }
    if (f.getAttribute('id') === 'pin-form') {
      const pinned = {...cfg.pinned};
      if (v.ip) pinned[f.dataset.domain] = v.ip;
      else delete pinned[f.dataset.domain];
      await save({...cfg, pinned});
      $('#modal').close();
      return await render();
    }
    if (f.getAttribute('id') === 'filters') {
      query = v.q;
      sourceFilter = v.source;
      stateFilter = v.state;
      groupFilter = v.group;
      offset = 0;
      return await records();
    }
    if (f.getAttribute('id') === 'update-form') {
      const next = {...cfg, interval_minutes: Number(v.interval_minutes), keep_backups: Number(v.keep_backups)};
      for (const k of ['auto_update', 'auto_apply', 'guard_changes']) next[k] = !!v[k];
      delete next.interval_hours;
      await save(next);
      return await load();
    }
    if (f.getAttribute('id') === 'settings-form') {
      const next = {...cfg, sources: cfg.sources.map(s => ({...s}))};
      next.check_ips = !!v.check_ips;
      next.allow_special = !!v.allow_special;
      next.auto_select_ip = !!v.auto_select;
      next.diagnostic_retries = Number(v.retries);
      next.diagnostic_interval_seconds = Number(v.interval);
      next.sources.forEach((s) => {
        if (s.id === v.primary) s.priority = 0;
        else if (s.priority === 0) s.priority = 10;
      });
      return await save(next);
    }
    if (f.getAttribute('id') === 'dns-profile-form') {
      if (
        v.mode === 'gateway' &&
        v.allow_fallback &&
        !confirm('Разрешить DNS в обход фильтрации Gateway при его отказе?')
      )
        return;
      await busy(() =>
        api('dns-profile', {
          method: 'PUT',
          body: JSON.stringify({
            mode: v.mode,
            server_selection: v.server_selection,
            gateway_selection: v.gateway_selection,
            gateway_endpoints: v.gateway_endpoints.split(/\s+/).filter(Boolean),
            local: !!v.local,
            allow_fallback: !!v.allow_fallback,
            upstreams: v.upstreams.split(/\s+/).filter(Boolean),
            fallbacks: v.fallbacks.split(/\s+/).filter(Boolean),
          }),
        }),
      );
      $('#modal').close();
      notice('Профиль применён, DNS проверен.');
      return await load();
    }
    if (f.getAttribute('id') === 'upstream-form') {
      const output = $('#engine-output');
      output.textContent = 'Проверяем…';
      try {
        output.textContent = await act('engine', { command: 'test', argument: v.url });
      } catch (err) {
        output.textContent = err.message;
      }
      return;
    }
    if (f.getAttribute('id') === 'diagnostic-form') {
      const r = await act('diagnose', { domain: v.domain, public: v.public });
      showDiagnostic(r);
      return;
    }
    if (f.getAttribute('id') === 'restore-form') {
      const file = f.elements.file.files[0];
      if (file.size > 20 * 1024 * 1024) throw Error('Файл больше 20 МиБ');
      const data = JSON.parse(await file.text());
      if (!confirm('Восстановить данные выбранного файла?')) return;
      if (data.schema) {
        await save(data);
      } else await act('restore-upload', { snapshot: data });
      notice('Данные восстановлены.');
      return await load();
    }
  } catch (e) {
    notice(e.message, true);
  }
});
function setNav(open) {
  document.body.classList.toggle('nav-open', open);
  $('#menu').setAttribute('aria-expanded', String(open));
  $('#nav-backdrop').hidden = !open;
}
$('#menu').addEventListener('click', () => setNav(true));
$('#close-nav').addEventListener('click', () => setNav(false));
$('#nav-backdrop').addEventListener('click', () => setNav(false));
document.addEventListener('keydown', (e) => {
  if (e.key === 'Escape') setNav(false);
});
window.addEventListener('hashchange', load);
load();
let statusPolling = false;
setInterval(async () => {
  if (document.hidden || statusPolling || working || $('#modal').open) return;
  statusPolling = true;
  try {
    const requested = page,
      latest = await api('status?summary=1');
    if (requested !== page || !status) return;
    status = { ...status, ...latest, state: { ...status.state, ...latest.state } };
    $('#connection').className = 'badge ' + (status.dns_ok ? 'ok' : 'error');
    $('#connection').textContent = status.dns_ok ? '● DNS работает' : '● DNS требует проверки';
  } catch {
    $('#connection').textContent = 'Нет связи с менеджером';
  } finally {
    statusPolling = false;
  }
}, 30000);
