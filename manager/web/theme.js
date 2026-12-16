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
  let choice;
  try { choice = localStorage.getItem(key); } catch {}
  if (choice !== 'light' && choice !== 'dark') choice = null;

  function apply() {
    const theme = choice || (system.matches ? 'dark' : 'light');
    document.documentElement.dataset.theme = theme;
    const button = document.getElementById('theme');
    if (!button) return;
    button.textContent = theme === 'dark' ? '☾' : '☀';
    button.title = theme === 'dark' ? 'Включить светлую тему' : 'Включить тёмную тему';
    button.setAttribute('aria-label', button.title);
  }
  apply();
  system.addEventListener('change', () => { if (!choice) apply(); });
  document.addEventListener('DOMContentLoaded', () => {
    apply();
    document.getElementById('theme').addEventListener('click', () => {
      choice = document.documentElement.dataset.theme === 'dark' ? 'light' : 'dark';
      try { localStorage.setItem(key, choice); } catch {}
      apply();
    });
  });
})();
