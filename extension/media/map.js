'use strict';
/* global acquireVsCodeApi, holoMap */
(() => {
  const vscode = acquireVsCodeApi();
  let map;
  window.addEventListener('message', ({ data: message }) => {
    if (message.type === 'data') {
      if (map) return map.update(message.map);
      map = holoMap(document.getElementById('holo'), message.map, {
        fill: true,
        saved: message.saved,
        save: (positions) => vscode.postMessage({ type: 'layout', positions }),
        select: (id) => vscode.postMessage({ type: 'select', id }),
        edit: (key) => vscode.postMessage({ type: 'edit', key }),
        detach: () => vscode.postMessage({ type: 'detach' }),
      });
      window.holo = map;
    }
    if (map && message.type === 'focus') map.focus(message.id);
    if (map && message.type === 'path') map.showPath(message.key);
    return undefined;
  });
  vscode.postMessage({ type: 'ready' });
})();
