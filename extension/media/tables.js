'use strict';
/* global acquireVsCodeApi */
(() => {
  const vscode = acquireVsCodeApi();
  const content = document.getElementById('content');
  let filter = 'all';
  const apply = () => content.querySelectorAll('table.threats tbody tr').forEach((row) => { row.hidden = filter !== 'all' && row.dataset.status !== filter; });
  window.addEventListener('message', ({ data: message }) => {
    if (message.type !== 'body') return;
    content.innerHTML = message.html; // escaped by the framework; the page's policy runs no injected script
    apply();
  });
  content.addEventListener('click', (event) => {
    const button = event.target.closest('[data-filter]');
    if (button) { filter = button.dataset.filter; apply(); }
    const answer = event.target.closest('[data-answer]');
    if (answer) vscode.postMessage({ type: 'answer', key: answer.dataset.answer });
  });
  vscode.postMessage({ type: 'ready' });
})();
