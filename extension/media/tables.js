'use strict';
/* global acquireVsCodeApi */
(() => {
  const vscode = acquireVsCodeApi();
  const content = document.getElementById('content');
  const actions = ['answer', 'show', 'dismiss', 'restore', 'resolve', 'reopen', 'accept', 'plan', 'done', 'verify', 'sign', 'keep', 'confirm', 'reject'];
  let filter = 'all';
  let team = 'all';
  let sorted; // [column, ascending]

  const apply = () => {
    content.querySelectorAll('[data-filter]').forEach((b) => b.setAttribute('aria-pressed', b.dataset.filter === filter));
    content.querySelectorAll('table.threats tbody tr').forEach((row) => { row.hidden = filter !== 'all' && row.dataset.status !== filter; });
    content.querySelectorAll('[data-team]').forEach((b) => b.setAttribute('aria-pressed', b.dataset.team === team));
    content.querySelectorAll('table.questions tbody tr').forEach((row) => { row.hidden = team !== 'all' && row.dataset.ask !== team; });
    if (!sorted) return;
    const [column, up] = sorted;
    const table = content.querySelector('table');
    if (!table) return;
    const key = (row) => row.cells[column].dataset.sort ?? row.cells[column].textContent.trim();
    table.querySelectorAll('th').forEach((th, i) => (i === column ? th.setAttribute('aria-sort', up ? 'ascending' : 'descending') : th.removeAttribute('aria-sort')));
    [...table.tBodies[0].rows].sort((a, b) => (up ? 1 : -1) * key(a).localeCompare(key(b), undefined, { numeric: true }))
      .forEach((row) => table.tBodies[0].append(row));
  };

  window.addEventListener('message', ({ data: message }) => {
    if (message.type !== 'body') return;
    const at = window.scrollY;
    content.innerHTML = message.html; // escaped by the framework; the page's policy runs no injected script
    apply();
    window.scrollTo(0, at);
  });

  content.addEventListener('click', (event) => {
    const button = event.target.closest('button');
    if (!button) return;
    if (button.dataset.filter) { filter = button.dataset.filter; apply(); return; }
    if (button.dataset.team) { team = button.dataset.team; apply(); return; }
    if (button.classList.contains('sort')) {
      const column = button.closest('th').cellIndex;
      sorted = [column, !(sorted && sorted[0] === column && sorted[1])];
      apply();
      return;
    }
    const type = actions.find((a) => button.dataset[a] !== undefined);
    if (type) vscode.postMessage({ type, id: button.dataset[type] });
  });
  vscode.postMessage({ type: 'ready' });
})();
