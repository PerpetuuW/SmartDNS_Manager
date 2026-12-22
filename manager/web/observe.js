'use strict';
let runtimeBusy = false;
function observeError(message) {
  notice(message, true);
  if ($('#modal').open) {
    let box = $('#modal-error');
    if (!box) {
      box = document.createElement('div');
      box.id = 'modal-error';
      box.className = 'note warning';
      box.setAttribute('role', 'alert');
      $('#modal-body').prepend(box);
    }
    box.textContent = message;
  }
}
const pathNames = {
  hosts: 'Локальный HOSTS',
  cache: 'Кэш',
  upstream: 'Основной DNS',
  fallback: 'Резервный DNS',
  gateway: 'Cloudflare Gateway',
  gateway_fallback: 'Обход Gateway',
  ntp: 'NTP bootstrap',
  group: 'DNS группы',
  private_ptr: 'Локальный PTR',
  truncated_query: 'Усечённый запрос клиента (TC=1)',
};
const pathTone = {
  hosts: 'green',
  cache: 'cyan',
  upstream: 'blue',
  fallback: 'amber',
  gateway: 'violet',
  gateway_fallback: 'amber',
  ntp: 'slate',
  group: 'violet',
};
const num = (v) => Number(v || 0).toLocaleString('ru-RU'),
  ms = (v) => Number(v || 0).toLocaleString('ru-RU', { maximumFractionDigits: 1 }) + ' мс';
const serviceIcon = (name) => `<svg class="svg-icon" aria-hidden="true"><use href="#i-${name}"/></svg>`;
const ob = (text, action, extra = '', cl = '') =>
  `<button type="button" class="${cl}" data-observe="${action}" ${extra}>${text}</button>`;
const pathBadge = (path, origin) =>
  `<span class="badge ${pathTone[path] || 'slate'}">${esc((pathNames[path] || path || 'Нет данных') + (origin === 'ptr_failure' ? ' · повтор PTR' : path === 'cache' && pathNames[origin] ? ' · ' + pathNames[origin] : ''))}</span>`;
const duration = (seconds) => {
  if (!Number.isFinite(Number(seconds))) return '—';
  const s = Math.max(0, Math.floor(seconds));
  return `${Math.floor(s / 86400)}д ${Math.floor((s % 86400) / 3600)}ч ${Math.floor((s % 3600) / 60)}м`;
};
const memory = (k) => (k ? msNumber(k / 1024) + ' МиБ' : 'Недоступно'),
  msNumber = (v) => Number(v || 0).toLocaleString('ru-RU', { maximumFractionDigits: 1 });
function groupName(id) {
  return (cfg.groups || []).find((g) => g.id === id)?.name || id || 'Без группы';
}
function ownerName(id) {
  return id === 'manual'
    ? 'Ручное правило'
    : id === 'active_hosts'
      ? 'Активный HOSTS (источник не записан в снимке)'
      : cfg.sources.find((s) => s.id === id)?.name || id || '—';
}
async function runtimeRead(limit = 50, offset = logOffset) {
  const journal = page === 'logs';
  return api(
    `${journal ? 'journal-page' : 'runtime'}?limit=${limit}&offset=${journal ? offset : 0}&q=${encodeURIComponent(journal ? logSearch : '')}&path=${encodeURIComponent(journal ? logPath : '')}&summary=${page === 'home' ? 1 : 0}`,
  );
}
function patchLiveNode(current, next) {
  if (current.nodeName !== next.nodeName) {
    current.replaceWith(next.cloneNode(true));
    return;
  }
  if (current.nodeType === Node.TEXT_NODE) {
    if (current.data !== next.data) current.data = next.data;
    return;
  }
  for (const name of current.getAttributeNames()) {
    if (name === 'open' && current.tagName === 'DETAILS') continue;
    if (!next.hasAttribute(name)) current.removeAttribute(name);
  }
  for (const { name, value } of next.attributes)
    if (current.getAttribute(name) !== value) current.setAttribute(name, value);
  const children = [...current.childNodes];
  next.childNodes.forEach((child, i) => {
    if (i < children.length) patchLiveNode(children[i], child);
    else current.append(child.cloneNode(true));
  });
  for (let i = next.childNodes.length; i < children.length; i++) children[i].remove();
}
document.addEventListener('click', async (e) => {
  const b = e.target.closest('[data-observe]');
  if (!b) return;
  if (b.classList.contains('disabled')) return;
  const a = b.dataset.observe;
  try {
    if (a === 'copy-main' && dnsDraft.mode !== 'gateway') return profileForm('', true, {...dnsDraft, name:'Основной DNS'});
    if (a === 'test-server') {
      const url = b.dataset.url,
        output = b.nextElementSibling;
      if (serverTestResults.get(url) === 'Проверяем…') return;
      serverTestResults.set(url, 'Проверяем…');
      output.textContent = 'Проверяем…';
      let message;
      try {
        message = await act('engine', { command: 'test', argument: url });
      } catch (err) {
        message = err.message;
      }
      serverTestResults.set(url, message);
      output.textContent = message;
      return;
    }
    if (a === 'dns-catalog-refresh') {
      dnsCatalog = await act('dns-catalog-refresh');
      renderCatalogFilters();
      await renderCatalogAddresses();
      notice(dnsCatalog.error || 'Каталог проверен', !!dnsCatalog.error);
      return;
    }
    if (a === 'dns-catalog-use') return stageCatalogAddress(b.dataset.url);
    if (a === 'dns-subscription-edit') return dnsSubscriptionForm(b.dataset.id || '');
    if (a === 'dns-subscription-refresh') {
      const st = await act('dns-subscription-refresh', { id: b.dataset.id });
      dnsSubscriptionStatuses[b.dataset.id] = st;
      dnsCatalogSubscription = null;
      renderDnsSubscriptions();
      notice(st.error || 'Подписка проверена', !!st.error);
      return await renderCatalogAddresses();
    }
    if (a === 'dns-subscription-delete') {
      if (confirm('Удалить DNS-подписку?'))
        await saveDnsSubscriptions((cfg.dns_subscriptions || []).filter((s) => s.id !== b.dataset.id));
      return;
    }
    if (a === 'tester' || a === 'explain') return await openExplanation(b.dataset.domain, b.dataset.type);
    if (a === 'rule') return await recordForm(b.dataset.domain);
    if (a === 'assign-group') return groupAssignmentForm(b.dataset.domain);
    if (a === 'profile-new') return profileForm();
    if (a === 'profile-edit' || a === 'profile-copy') return profileForm(b.dataset.id, a === 'profile-copy');
    if (a === 'profile-delete') return await deleteProfile(b.dataset.id);
    if (a === 'new-group' || a === 'edit-group') return groupForm(b.dataset.id || '');
    if (a === 'preset-group') {
      const id = b.dataset.id;
      if (!Object.hasOwn(aiGroupPresets, id)) return;
      if ((cfg.groups || []).some((g) => g.id === id)) return groupForm(id, id);
      const preset = aiGroupPresets[id],
        previousGroups = cfg.groups,
        previousRules = cfg.rule_groups;
      const domains = preset.domains.filter((d) => !Object.hasOwn(previousRules || {}, d));
      if (!domains.length) throw Error('Все домены уже назначены другим группам');
      cfg.groups = [
        ...(previousGroups || []),
        { id, name: preset.name, enabled: true, ai_dns: true, ai_transport: 'auto', dns: '' },
      ];
      cfg.rule_groups = { ...previousRules, ...Object.fromEntries(domains.map((d) => [d, id])) };
      try {
        await save();
      } catch (error) {
        cfg.groups = previousGroups;
        cfg.rule_groups = previousRules;
        throw error;
      }
      notice('Группа добавлена. Примените изменения.');
      return await groupsPage();
    }
    if (a === 'delete-group') {
      if (
        !confirm('Удалить группу? Её правила останутся без группы. Просмотрите изменения перед применением.')
      )
        return;
      const groups = cfg.groups.filter((g) => g.id !== b.dataset.id);
      const rule_groups = {...cfg.rule_groups};
      for (const [d, id] of Object.entries(rule_groups))
        if (id === b.dataset.id) delete rule_groups[d];
      await save({...cfg, groups, rule_groups});
      return groupsPage();
    }
    if (a === 'pause-log') {
      logPaused = !logPaused;
      return await journalPage();
    }
    if (a === 'toggle-log') {
      await api('journal', { method: 'POST', body: JSON.stringify({ enabled: !logRecording }) });
      return await journalPage();
    }
    if (a === 'clear-log') {
      if (!confirm('Очистить сохранённый журнал? Общие счётчики сохранятся.')) return;
      await api('journal', { method: 'POST', body: JSON.stringify({ clear: true }) });
      logOffset = 0;
      return await journalPage();
    }
    if (a === 'flush-cache') {
      if (!confirm('Очистить кэш нашего DNS-движка? Кэш системного DNS и браузера не меняется.')) return;
      await api('cache', { method: 'POST', body: '{}' });
      notice('Кэш DNS-движка очищен.');
      if (page === 'home') return await dashboard();
    }
    if (a === 'start-dns' || a === 'stop-dns') {
      if (
        a === 'stop-dns' &&
        !confirm('Остановить DNS? Панель останется доступна, но разрешение имён через службу прекратится.')
      )
        return;
      await act('engine', { command: a === 'start-dns' ? 'start' : 'stop' });
      return await load();
    }
    if (a === 'restart-dns') {
      if (confirm('Перезапустить DNS? Журнал и статистика в памяти будут сброшены.')) {
        await act('engine', { command: 'restart' });
        return await load();
      }
    }
    if (a === 'log-prev' || a === 'log-next') {
      logOffset = Math.max(0, logOffset + (a === 'log-next' ? 50 : -50));
      return await journalPage();
    }
  } catch (err) {
    observeError(err.message);
  }
});
document.addEventListener('change', async (e) => {
  if (e.target.closest('#dns-catalog-filters')) {
    try {
      await renderCatalogAddresses();
    } catch (err) {
      observeError(err.message);
    }
    return;
  }
  if (e.target.id === 'chart-window') {
    chartMinutes = Number(e.target.value);
    return dashboard();
  }
  if (e.target.id === 'hosts-mode') {
    const control=e.target, enabled=control.checked;
    control.checked=!enabled;
    control.disabled=true;
    try {
      let result=await act('set-hosts-mode',{enabled});
      while (result.confirmation) {
        let warning=result.other_changes?'Есть другие сохранённые правки. Применить их вместе с переключением HOSTS?':'Подтвердить массовое изменение записей HOSTS?';
        if (result.guarded) warning+='\nДобавлено: '+result.diff.added.length+', изменено: '+result.diff.changed.length+', удалено: '+result.diff.removed.length+'.';
        if (!control.isConnected || !confirm(warning)) return;
        result=await act('set-hosts-mode',{enabled,confirmation:result.confirmation});
      }
      if (!result.applied) throw Error('Не удалось подтвердить применение HOSTS');
      await load();
      notice(enabled?'Записи HOSTS включены.':'Записи HOSTS выключены.');
    } catch (err) {
      await load();
      observeError(err.message);
    } finally { control.disabled=false }
    return;
  }
  if (e.target.matches('[data-profile-toggle]')) {
    const control=e.target, id=control.dataset.profileToggle;
    control.disabled=true;
    try {
      const before=await act('preview');
      if(before.diff?.pending_rules && !confirm('Применить также другие сохранённые изменения правил?')){
        control.checked=namedProfile(id)?.enabled!==false;
        return;
      }
      await save({...cfg,dns_profiles:namedProfiles().map(p=>p.id===id?{...p,enabled:control.checked}:p)});
      if(page==='profiles')renderProfiles();
      await preview(true);
    } catch (err) {
      control.checked=namedProfile(id)?.enabled!==false;
      observeError(err.message);
    } finally { control.disabled=false }
    return;
  }
  if (e.target.matches('[data-group-toggle]')) {
    const g = cfg.groups.find((g) => g.id === e.target.dataset.groupToggle);
    g.enabled = e.target.checked;
    try {
      await save();
      notice('Группа сохранена. Просмотрите и примените изменения HOSTS.');
      if (page === 'groups') groupsPage();
    } catch (err) {
      g.enabled = !g.enabled;
      e.target.checked = g.enabled;
      observeError(err.message);
    }
  }
});
document.addEventListener('submit', async (e) => {
  const f = e.target;
  if (
    ![
      'explain-form',
      'journal-filters',
      'named-profile-form',
      'group-form',
      'group-assignment',
      'dns-subscription-form',
      'manual-catalog-form',
    ].includes(f.getAttribute('id'))
  )
    return;
  e.preventDefault();
  e.stopImmediatePropagation();
  const v = Object.fromEntries(new FormData(f));
  try {
    if(f.id==='manual-catalog-form'){
      const urls=[...new Set(v.urls.split(/\s+/).filter(Boolean))];
      f.inert=true;
      try{await save({...cfg,manual_smart_dns:urls});await renderCatalogAddresses()}finally{f.inert=false}
      return;
    }
    if (f.id === 'dns-subscription-form') {
      const old = f.dataset.id;
      const source = {
        id: old || 'dns-' + Date.now().toString(36),
        name: v.name.trim(),
        url: v.url.trim(),
        interval_minutes: Number(v.interval_minutes),
        enabled: !!v.enabled,
      };
      const sources = cfg.dns_subscriptions || [];
      await saveDnsSubscriptions(
        old ? sources.map((s) => (s.id === old ? source : s)) : [...sources, source],
      );
      $('#modal').close();
      notice('DNS-подписка сохранена.');
      return;
    }
    if (f.getAttribute('id') === 'explain-form') {
      const button = f.querySelector('button');
      button.disabled = true;
      $('#explain-result').innerHTML = '<p class="muted">Выполняется DNS-запрос…</p>';
      try {
        const r = await api('explain', { method: 'POST', body: JSON.stringify(v) });
        $('#explain-result').innerHTML = explainResult(r);
      } finally {
        button.disabled = false;
      }
      return;
    }
    if (f.getAttribute('id') === 'journal-filters') {
      logSearch = v.q;
      logPath = v.path;
      logOffset = 0;
      return await journalPage('filter');
    }
    if (f.id === 'named-profile-form') return await saveProfile(f, v);
    if (f.getAttribute('id') === 'group-form') {
      const id = v.id,
        old = f.dataset.id;
      const groups = cfg.groups || [],
        assignments = {...cfg.rule_groups};
      if (!old && groups.some((group) => group.id === id)) throw Error('Такой ID группы уже существует');
      const { unique, invalid } = groupDomainList(v.domains);
      if (invalid) throw Error('Проверьте домен: ' + invalid);
      const conflict=groupConflictMessage(unique,old);
      if(conflict)throw Error('Уже в другой группе: '+conflict);
      const domains = [...unique.keys()];
      const available = domains.filter(
        (domain) =>
          !f.hasAttribute('data-preset') || !Object.hasOwn(assignments, domain) || assignments[domain] === id,
      );
      if (f.hasAttribute('data-preset') && !available.length)
        throw Error('Добавьте домен, который ещё не назначен другой группе');
      if(v.dns_mode==='ai'&&!supportsAi(available))throw Error('Добавьте домен поддерживаемого сервиса DNS-AI');
      const group = withGroupDns({...groups.find(item=>item.id===id),id, name:v.name, enabled:!!v.enabled}, v.dns_mode, v.dns, f.elements.ai_transport.value);
      const nextGroups = old
        ? groups.map((existing) => (existing.id === old ? group : existing))
        : [...groups, group];

      for (const [domain, groupId] of Object.entries(assignments))
        if (groupId === id) delete assignments[domain];
      for (const domain of available) assignments[domain] = id;
      f.inert=true;
      try {
        await save({...cfg,groups:nextGroups,rule_groups:assignments});
        $('#modal').close();
        await preview(true);
      } finally { f.inert=false }
      return;
    }
    if (f.getAttribute('id') === 'group-assignment') {
      const prior = JSON.parse(JSON.stringify(cfg));
      cfg.rule_groups = cfg.rule_groups || {};
      if (v.group) cfg.rule_groups[f.dataset.domain] = v.group;
      else delete cfg.rule_groups[f.dataset.domain];
      try {
        await save();
      } catch (err) {
        cfg = prior;
        throw err;
      }
      $('#modal').close();
      notice('Назначение сохранено. Просмотрите и примените изменения HOSTS.');
      if (page === 'groups') groupsPage();
    }
  } catch (err) {
    observeError(err.message);
  }
});
setInterval(async () => {
  if (typeof page === 'undefined' || runtimeBusy || working || $('#modal').open || document.hidden) return;
  if (!['home', 'logs', 'diagnostics', 'dns', 'groups'].includes(page)) return;
  if (page === 'logs' && logPaused) return;
  if (page === 'logs' && document.activeElement?.closest('#journal-filters')) return;
  runtimeBusy = true;
  try {
    if (page === 'home') await dashboard();
    else if (page === 'diagnostics') await refreshDiagnosticStatistics();
    else if (page === 'dns') await refreshUpstreamStatus();
    else if (page === 'groups') await refreshAiGroups();
    else await journalPage('refresh');
  } catch (err) {
    if (page === 'logs' && $('#journal-live'))
      $('#journal-live').innerHTML = `<p class="error-text">${esc(err.message)}</p>`;
  } finally {
    runtimeBusy = false;
  }
}, 5000);

function updateHeader() {
  document.body.dataset.page = page;
  if (page !== 'home') {
    delete document.body.dataset.dashboard;
    chartObserver.disconnect();
  }
  const home = page === 'home';
  $('#title').textContent = home
    ? status.dns_ok
      ? 'DNS работает под вашим контролем'
      : status.dns_running === false
        ? 'DNS-служба остановлена'
        : 'DNS требует внимания'
    : titles[navigationSection(page)];
  if (home)
    $('#subtitle').textContent =
      `${status.platform} / ${status.architecture}${status.dns_profile === 'gateway' ? ' · Cloudflare Gateway' : ''}`;
}
