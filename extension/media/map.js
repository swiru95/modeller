'use strict';
/* global acquireVsCodeApi, holoMap */
(() => {
  const vscode = acquireVsCodeApi();
  const post = (type, fields) => vscode.postMessage({ type, ...fields });
  let map;
  window.addEventListener('message', ({ data: message }) => {
    if (message.type === 'data') {
      if (map) return map.update(message.map, message.saved, message.key);
      map = holoMap(document.getElementById('holo'), message.map, {
        fill: true,
        saved: message.saved,
        key: message.key,
        hideDetach: message.hideDetach,
        save: (positions) => post('layout', { positions }),
        select: (id) => post('select', { id }),
        answer: (key, value, note, also) => post('answer', { key, value, note, also }),
        waiting: (key, note) => post('waiting', { key, note }),
        notApplicable: (key, reason) => post('notApplicable', { key, reason }),
        resolve: (id, note) => post('resolve', { id, note }),
        dismiss: (id) => post('dismiss', { id }),
        detach: () => post('detach'),
        // where the interview stands, so that moving the map to another window does not lose it
        session: (vscode.getState() || {}).interview,
        keep: (interview) => vscode.setState({ ...vscode.getState(), interview }),
      });
      window.holo = map;
    }
    if (map && message.type === 'focus') map.focus(message.id);
    if (map && message.type === 'path') map.showPath(message.key);
    if (map && message.type === 'interview') map.startInterview();
    if (map && message.type === 'detached') map.setDetached(message.value);
    if (map && message.type === 'failed') map.failed();
    return undefined;
  });
  post('ready');
})();
