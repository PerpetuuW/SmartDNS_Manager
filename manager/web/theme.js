/* Apply the saved preference before the stylesheets are painted. */
(() => {
  const system = matchMedia('(prefers-color-scheme: dark)');
  const key = 'smartdns-theme';
  const simpleKey = 'smartdns-simple';
  const root = document.documentElement;
  try { root.toggleAttribute('data-simple', localStorage.getItem(simpleKey) === '1'); } catch {}
  document.addEventListener('change', event => {
    if (event.target.id !== 'simple-view') return;
    const enabled = event.target.checked;
    root.toggleAttribute('data-simple', enabled);
    if (enabled) {
      for (const animation of document.getAnimations?.() || [])
        if (animation.effect?.target?.matches('#sidebar .side-note, #content .panel, #content .card')) animation.cancel();
    }
    try { localStorage.setItem(simpleKey, enabled ? '1' : '0'); } catch {}
  });
  const winterKey = 'smartdns-winter-off';
  try { root.toggleAttribute('data-winter-off', localStorage.getItem(winterKey) === '1'); } catch {}
  function updateWinter() {
    const now = new Date();
    const december = now.getMonth() === 11 && now.getDate() >= 20;
    const january = now.getMonth() === 0 && now.getDate() <= 10;
    root.toggleAttribute('data-winter', (december || january) && !root.hasAttribute('data-winter-off'));
    if (!root.hasAttribute('data-winter')) document.querySelector('.entry-snow')?.remove();
    return january ? now.getFullYear() - 1 : now.getFullYear();
  }
  updateWinter();
  document.addEventListener('visibilitychange', () => { if (!document.hidden) updateWinter(); });
  document.addEventListener('change', event => {
    if (event.target.id === 'simple-view' && event.target.checked) document.querySelector('.entry-snow')?.remove();
    if (event.target.id !== 'winter-view') return;
    root.toggleAttribute('data-winter-off', !event.target.checked);
    try { localStorage.setItem(winterKey, event.target.checked ? '0' : '1'); } catch {}
    updateWinter();
  });
  function entrySnow() {
    const season = String(updateWinter());
    if (!root.hasAttribute('data-winter') || root.hasAttribute('data-simple') ||
        !matchMedia('(min-width:901px) and (hover:hover) and (pointer:fine) and (prefers-reduced-motion:no-preference)').matches) return;
    try {
      if (sessionStorage.getItem('smartdns-snow-season') === season) return;
      sessionStorage.setItem('smartdns-snow-season', season);
    } catch {}
    const snow = document.createElement('span');
    snow.className = 'entry-snow';
    snow.setAttribute('aria-hidden', 'true');
    for (let i = 0; i < 6; i++) {
      const flake = document.createElement('i');
      flake.textContent = '❄︎';
      snow.append(flake);
    }
    document.querySelector('.topbar').append(snow);
    setTimeout(() => snow.remove(), 4200);
  }
  let choice;
  try { choice = localStorage.getItem(key); } catch {}
  if (choice !== 'light' && choice !== 'dark') choice = null;

  function apply() {
    const theme = choice || (system.matches ? 'dark' : 'light');
    document.documentElement.dataset.theme = theme;
    const button = document.getElementById('theme');
    if (!button) return;
    button.querySelector('use').setAttribute('href', theme === 'dark' ? '#i-sun' : '#i-moon');
    button.title = theme === 'dark' ? 'Включить светлую тему' : 'Включить тёмную тему';
    button.setAttribute('aria-label', button.title);
  }
  apply();
  system.addEventListener('change', () => { if (!choice) apply(); });
  document.addEventListener('DOMContentLoaded', () => {
    apply();
    entrySnow();
    document.getElementById('theme').addEventListener('click', () => {
      choice = document.documentElement.dataset.theme === 'dark' ? 'light' : 'dark';
      try { localStorage.setItem(key, choice); } catch {}
      apply();
    });
  });
})();
