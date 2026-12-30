(() => {
  'use strict';
  const byId = id => document.getElementById(id);
  function preference(key, fallback, alternate, apply) {
    const name = 'abitRemote.' + key;
    let current = fallback;
    try { if (localStorage.getItem(name) === alternate) current = alternate; } catch {}
    apply(current);
    return value => {
      try { localStorage.setItem(name, value); } catch {}
      apply(value);
    };
  }
  const theme = byId('themeButton');
  const setTheme = preference('theme', 'dark', 'light', value => {
    document.documentElement.dataset.theme = value;
    theme.title = value === 'dark' ? 'Switch to light mode' : 'Switch to dark mode';
    theme.setAttribute('aria-label', theme.title);
  });
  theme.onclick = () => setTheme(document.documentElement.dataset.theme === 'dark' ? 'light' : 'dark');
  byId('addDeviceButton').onclick = () => byId('addDialog').showModal();
  const search = byId('deviceSearch');
  if (!search) return;
  const filter = byId('deviceFilter');
  const rows = Array.from(byId('deviceRows').rows);
  const cards = byId('deviceCards');
  let layout;
  function render() {
    const query = search.value.trim().toLowerCase();
    let count = 0;
    rows.forEach((row, i) => {
      const show = row.textContent.toLowerCase().includes(query) &&
        (filter.value === 'all' || filter.value === row.dataset.status);
      row.hidden = cards.children[i].hidden = !show;
      if (show) count++;
    });
    byId('deviceCount').textContent = count;
    byId('deviceTablePanel').hidden = !count || layout !== 'list';
    cards.hidden = !count || layout !== 'cards';
    byId('noMatches').hidden = count > 0 || !rows.length;
  }
  const setLayout = preference('layout', 'list', 'cards', value => {
    layout = value;
    byId('listLayout').setAttribute('aria-pressed', value === 'list');
    byId('cardLayout').setAttribute('aria-pressed', value === 'cards');
    render();
  });
  byId('listLayout').onclick = () => setLayout('list');
  byId('cardLayout').onclick = () => setLayout('cards');
  search.oninput = filter.onchange = render;
})();
