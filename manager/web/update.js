/* SPDX-License-Identifier: MIT */
const managerUpdater = {
  info: null, check: null, operation: null, message: '', busy: false,
  timer: null, inFlight: false, deadline: 0, removing: false, removed: false
};
const removalConfirmation = 'УДАЛИТЬ';

function managerUpdatePanel(schedule) {
  const minute = schedule?.minute ?? 240;
  const time = [Math.floor(minute / 60), minute % 60].map(n => String(n).padStart(2, '0')).join(':');
  return `<section class="panel" id="manager-updater">
    <h2>Обновление менеджера</h2>
    <p class="muted" data-update-version></p>
    <p class="muted" role="status" aria-live="polite" data-update-message></p>
    <div class="actions">
      <button type="button" data-manager-update="check" disabled>Проверить обновления</button>
      <button type="button" class="primary" data-manager-update="online" hidden>Скачать и установить</button>
    </div>
    <div class="update-fields">
    <form id="manager-schedule" hidden>
      ${toggle('enabled', 'Автоматически устанавливать обновления', schedule?.enabled)}
      <div class="actions">
        <label>Ежедневная проверка <span class="muted" data-router-time></span>
          <input type="time" name="time" required value="${esc(time)}" ${schedule?.enabled ? '' : 'disabled'}>
        </label>
        <button type="submit">Сохранить расписание</button>
      </div>
      <p class="muted">Новый стабильный выпуск установится без подтверждения. При перезапуске DNS возможен короткий перерыв.</p>
    </form>
    <div class="actions manager-update-file">
      <label>Пакет для роутера (.tar.gz)<input type="file" id="manager-package" accept=".tar.gz,application/gzip"></label>
      <button type="button" data-manager-update="upload" disabled>Установить из файла</button>
    </div>
    </div>
  </section>`;
}

function managerRemovalPanel() {
  return `<section class="panel">
    <h2>Полное удаление</h2>
    <p class="muted">Вместе со SmartDNS удаляются настройки, правила, источники и резервные копии. Перед удалением экспортируйте нужные данные.</p>
    <button type="button" class="danger" id="manager-remove" disabled>Удалить SmartDNS Manager</button>
  </section>`;
}

async function updaterRequest(action, options = {}) {
  const response = await fetch('/api/manager-update/' + action, options);
  const data = await response.json();
  if (!response.ok) throw Error(data.message || data.error || 'Ошибка обновления');
  return data;
}

function renderManagerUpdater() {
  const panel = document.querySelector('#manager-updater');
  if (!panel) return;
  const {info, check, operation, message, busy, removed} = managerUpdater;
  const installed = info?.current || document.querySelector('.side-version b')?.textContent || '';
  panel.querySelector('[data-update-version]').textContent =
    'Установлена версия ' + installed + (info?.platform ? ' · ' + info.platform : '');
  const line = panel.querySelector('[data-update-message]');
  const state = operation?.stage === 'idle' ? check : operation || check;
  line.textContent = message || (removed ? 'SmartDNS Manager удалён.' : info?.supported === false
    ? 'Обновление доступно на поддерживаемом роутере.'
    : state?.message
      ? state.message + (state.version && state.stage === 'available' ? ' Версия ' + state.version + '.' : '')
      : 'Проверьте GitHub или загрузите официальный архив для своего роутера.');
  line.classList.toggle('error-text', state?.stage === 'failed');
  const controlsDisabled = busy || !info?.supported || removed;
  panel.querySelector('[data-manager-update="check"]').disabled = controlsDisabled;
  const schedule = panel.querySelector('#manager-schedule');
  schedule.hidden = !info?.supported || removed;
  schedule.querySelector('[data-router-time]').textContent = info?.router_time
    ? '· На роутере ' + info.router_time : '· По времени роутера';
  schedule.elements.enabled.disabled = controlsDisabled;
  schedule.elements.time.disabled = controlsDisabled || !schedule.elements.enabled.checked;
  schedule.querySelector('button').disabled = controlsDisabled;
  const online = panel.querySelector('[data-manager-update="online"]');
  online.hidden = check?.stage !== 'available' || check.version === installed;
  online.disabled = controlsDisabled;
  const file = panel.querySelector('#manager-package');
  file.disabled = controlsDisabled;
  panel.querySelector('[data-manager-update="upload"]').disabled = file.disabled || !file.files.length;
  document.querySelector('#manager-remove').disabled = controlsDisabled;
}

function pollManagerUpdate() {
  clearTimeout(managerUpdater.timer);
  managerUpdater.timer = setTimeout(refreshManagerUpdater, 1500);
}

async function refreshManagerUpdater() {
  if (managerUpdater.inFlight || managerUpdater.removing || managerUpdater.removed ||
      (managerUpdater.busy && !managerUpdater.deadline)) return;
  managerUpdater.inFlight = true;
  try {
    const data = await updaterRequest('status');
    if (managerUpdater.removing || managerUpdater.removed) return;
    managerUpdater.info = data;
    managerUpdater.operation = data;
    managerUpdater.busy = data.busy;
    managerUpdater.message = '';
    if (data.busy) {
      if (!managerUpdater.deadline) managerUpdater.deadline = Date.now() + 440000;
      pollManagerUpdate();
    } else {
      managerUpdater.deadline = 0;
      const displayed = document.querySelector('.side-version b')?.textContent;
      if (data.stage === 'done' && data.current !== displayed) location.reload();
    }
  } catch {
    if (managerUpdater.removing || managerUpdater.removed) return;
    if (managerUpdater.busy && Date.now() < managerUpdater.deadline) {
      managerUpdater.message = 'Панель временно недоступна. Ожидается перезапуск…';
      pollManagerUpdate();
    } else {
      managerUpdater.busy = false;
      managerUpdater.message = 'Не удалось прочитать статус. Обновите страницу для проверки.';
    }
  } finally {
    managerUpdater.inFlight = false;
    renderManagerUpdater();
  }
}

document.addEventListener('change', event => {
  if (event.target.form?.id === 'manager-schedule' && event.target.name === 'enabled')
    event.target.form.elements.time.disabled = !event.target.checked;
  if (event.target.id === 'manager-package') renderManagerUpdater();
});

function confirmManagerRemoval() {
  modal('Удалить SmartDNS Manager?', `<p>Настройки, DNS-правила, источники HOSTS и резервные копии будут удалены. Панель перестанет работать.</p>
    <label>Введите <b>${removalConfirmation}</b><input id="manager-remove-confirmation" autocomplete="off" spellcheck="false"></label>
    <p role="status" aria-live="polite" id="manager-remove-status" hidden></p>
    <div class="actions">
      <button type="button" id="manager-remove-cancel">Отмена</button>
      <button type="button" class="danger" id="manager-remove-submit" disabled>Удалить полностью</button>
    </div>`);
  document.querySelector('#manager-remove-confirmation').focus();
}

document.addEventListener('input', event => {
  if (event.target.id === 'manager-remove-confirmation')
    document.querySelector('#manager-remove-submit').disabled = event.target.value !== removalConfirmation;
});

async function removeManager() {
  const input = document.querySelector('#manager-remove-confirmation');
  if (managerUpdater.busy || input?.value !== removalConfirmation) return;
  const progress = document.querySelector('#manager-remove-status');
  const submit = document.querySelector('#manager-remove-submit');
  const cancel = document.querySelector('#manager-remove-cancel');
  const dialog = document.querySelector('#modal');
  const close = dialog.querySelector('.modal-head button');
  managerUpdater.busy = managerUpdater.removing = true;
  clearTimeout(managerUpdater.timer);
  renderManagerUpdater();
  input.disabled = submit.disabled = cancel.disabled = close.disabled = true;
  progress.hidden = false;
  progress.classList.remove('error-text');
  progress.textContent = 'Удаление запущено…';
  try {
    const data = await updaterRequest('uninstall', {
      method: 'POST', headers: {'X-SmartDNS-Update': '1'}, body: removalConfirmation
    });
    if (data.stage !== 'removed') throw Error('Результат удаления не подтверждён.');
    managerUpdater.removed = true;
    progress.textContent = data.message;
    input.closest('label').hidden = submit.hidden = true;
    cancel.textContent = 'Закрыть';
  } catch (error) {
    progress.classList.add('error-text');
    progress.textContent = error instanceof TypeError || error instanceof SyntaxError
      ? 'Связь с панелью потеряна. Проверьте результат удаления через SSH.' : error.message;
    input.value = '';
    input.disabled = false;
    input.focus();
  } finally {
    cancel.disabled = close.disabled = false;
    managerUpdater.busy = managerUpdater.removing = false;
    renderManagerUpdater();
  }
}

document.querySelector('#modal').addEventListener('cancel', event => {
  if (managerUpdater.removing) event.preventDefault();
});

document.addEventListener('click', async event => {
  if (event.target.closest('#manager-remove')) {
    if (!managerUpdater.busy && managerUpdater.info?.supported && !managerUpdater.removed)
      confirmManagerRemoval();
    return;
  }
  if (event.target.closest('#manager-remove-cancel')) {
    document.querySelector('#modal').close();
    return;
  }
  if (event.target.closest('#manager-remove-submit')) {
    await removeManager();
    return;
  }
  const button = event.target.closest('[data-manager-update]');
  if (!button || managerUpdater.busy || managerUpdater.removed || !managerUpdater.info?.supported) return;
  const action = button.dataset.managerUpdate;
  let payload;
  if (action === 'upload') {
    payload = document.querySelector('#manager-package').files[0];
    if (!payload || payload.size > 8 * 1024 * 1024 || !payload.name.endsWith('.tar.gz')) {
      managerUpdater.message = 'Выберите официальный архив .tar.gz размером до 8 МиБ.';
      renderManagerUpdater();
      return;
    }
  } else if (action === 'online') {
    payload = managerUpdater.check?.version;
    if (!payload) return;
  }
  managerUpdater.busy = true;
  managerUpdater.message = action === 'check' ? 'Проверяется GitHub…'
    : action === 'upload' ? 'Архив передаётся на роутер…' : 'Запускается обновление…';
  renderManagerUpdater();
  try {
    const data = await updaterRequest(action, {
      method: 'POST', headers: {'X-SmartDNS-Update': '1'}, body: payload
    });
    managerUpdater.message = '';
    if (action === 'check') {
      managerUpdater.check = data;
      managerUpdater.operation = null;
      managerUpdater.busy = false;
    } else {
      managerUpdater.operation = data;
      managerUpdater.deadline = Date.now() + 440000;
      pollManagerUpdate();
    }
  } catch (error) {
    managerUpdater.busy = false;
    managerUpdater.message = error.message || 'Не удалось обратиться к панели.';
  }
  renderManagerUpdater();
});
