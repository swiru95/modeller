'use strict';
// The two kinds of editor tabs: the holographic map and the tables.
const vscode = require('vscode');
const crypto = require('crypto');
const fs = require('fs');
const path = require('path');

const TITLES = { components: 'Components', questions: 'Questions', threats: 'Threats', paths: 'Attack paths', controls: 'Existing controls', mitigations: 'Mitigations' };

/** A page that loads only its own scripts and styles; data arrives by message after "ready". */
function page(webview, { styles, scripts, body, bodyClass = '' }) {
  const nonce = crypto.randomBytes(16).toString('base64');
  const uri = (file) => webview.asWebviewUri(vscode.Uri.file(file));
  return `<!DOCTYPE html><html lang="en"><head><meta charset="utf-8">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src ${webview.cspSource} 'unsafe-inline'; script-src 'nonce-${nonce}';">
<meta name="viewport" content="width=device-width,initial-scale=1">
${styles.map((file) => `<link rel="stylesheet" href="${uri(file)}">`).join('')}
</head><body class="${bodyClass}">${body}
${scripts.map((file) => `<script nonce="${nonce}" src="${uri(file)}"></script>`).join('')}
</body></html>`;
}

const finite = (n) => typeof n === 'number' && Number.isFinite(n) && Math.abs(n) < 1e5;

function readLayout(dir) {
  try {
    const saved = JSON.parse(fs.readFileSync(path.join(dir, 'layout.json'), 'utf8'));
    return Object.fromEntries(Object.entries(saved.positions || {}).filter(([, p]) => Array.isArray(p) && p.length === 2 && p.every(finite)));
  } catch (e) {
    return {};
  }
}

function writeLayout(dir, known, positions) {
  const file = path.join(dir, 'layout.json');
  if (!positions) return fs.rmSync(file, { force: true });
  const clean = Object.fromEntries(Object.entries(positions).filter(([id, p]) => known.has(id) && Array.isArray(p) && p.length === 2 && p.every(finite)));
  return fs.writeFileSync(file, `${JSON.stringify({ positions: clean }, null, 2)}\n`);
}

class MapPanel {
  static type = 'threatModel.map';

  constructor(context, home, state, handlers) {
    Object.assign(this, { context, state, handlers, assets: path.join(home, 'framework', 'modeller'), panel: undefined, waiting: [], pending: [], ready: false, loads: 0 });
  }

  open(preserveFocus = false) {
    if (this.panel) {
      this.panel.reveal(undefined, preserveFocus);
      return this.panel;
    }
    const panel = vscode.window.createWebviewPanel(MapPanel.type, 'Threat map', { viewColumn: vscode.ViewColumn.Active, preserveFocus }, this.options());
    this.attach(panel);
    return panel;
  }

  options() {
    return { enableScripts: true, retainContextWhenHidden: true, localResourceRoots: [vscode.Uri.file(this.assets), vscode.Uri.file(path.join(this.context.extensionPath, 'media'))] };
  }

  attach(panel) {
    this.panel = panel;
    this.ready = false;
    panel.webview.options = this.options();
    panel.iconPath = new vscode.ThemeIcon('globe');
    panel.onDidDispose(() => { this.panel = undefined; this.ready = false; });
    panel.webview.onDidReceiveMessage((message) => this.receive(message));
    panel.webview.html = page(panel.webview, {
      styles: [path.join(this.assets, 'holo.css')],
      scripts: [path.join(this.assets, 'holo.js'), path.join(this.context.extensionPath, 'media', 'map.js')],
      body: '<div class="holo" id="holo"></div>', bodyClass: 'map-only',
    });
  }

  receive(message) {
    const { view, dir } = this.state;
    if (!view || !message) return;
    if (message.type === 'ready') { // also sent again after the tab moves to another window
      this.ready = true;
      this.loads += 1;
      this.send({ type: 'data', map: view.map, saved: readLayout(dir) });
      this.pending.splice(0).forEach((m) => this.send(m));
      this.waiting.splice(0).forEach((done) => done());
    }
    if (message.type === 'layout') writeLayout(dir, new Set(view.map.nodes.map((n) => n.id)), message.positions);
    if (message.type === 'select') this.handlers.select(String(message.id));
    if (message.type === 'edit' && view.editable[message.key]) this.handlers.edit(message.key);
    if (message.type === 'detach') this.detach();
  }

  send(message) {
    if (this.panel) this.panel.webview.postMessage(message);
  }

  update() {
    if (!this.panel || !this.state.view) return;
    this.panel.title = `Threat map: ${this.state.view.review.id}`;
    if (this.ready) this.send({ type: 'data', map: this.state.view.map, saved: readLayout(this.state.dir) });
  }

  /** Select an object or an attack path on the map, opening it first if needed. */
  show(message) {
    this.open(true);
    if (this.ready) this.send(message);
    else this.pending.push(message);
  }

  whenReady() {
    return this.ready ? Promise.resolve() : new Promise((done) => this.waiting.push(done));
  }

  /** A floating window of its own, using VS Code's own "move editor into new window". */
  async detach() {
    const panel = this.open();
    if (!panel.active) {
      await new Promise((done) => {
        const listener = panel.onDidChangeViewState(() => { if (panel.active) { listener.dispose(); done(); } });
        panel.reveal(undefined, false);
        setTimeout(() => { listener.dispose(); done(); }, 2000);
      });
    }
    if (panel.active) await vscode.commands.executeCommand('workbench.action.moveEditorToNewWindow');
  }
}

class TablePanels {
  constructor(context, state, handlers) {
    Object.assign(this, { context, state, handlers, open: new Map() });
  }

  show(section) {
    const existing = this.open.get(section);
    if (existing) return existing.reveal();
    const media = path.join(this.context.extensionPath, 'media');
    const panel = vscode.window.createWebviewPanel(`threatModel.table.${section}`, TITLES[section], vscode.ViewColumn.Active,
      { enableScripts: true, enableFindWidget: true, localResourceRoots: [vscode.Uri.file(media)], retainContextWhenHidden: true });
    this.open.set(section, panel);
    panel.onDidDispose(() => this.open.delete(section));
    panel.webview.onDidReceiveMessage((message) => {
      if (message.type === 'ready') this.send(section);
      if (message.type === 'answer' && this.state.view.editable[message.key]) this.handlers.edit(message.key);
    });
    panel.webview.html = page(panel.webview, {
      styles: [path.join(media, 'tables.css')], scripts: [path.join(media, 'tables.js')],
      body: `<h2>${TITLES[section]}</h2><div id="content"></div>`,
    });
    return undefined;
  }

  send(section) {
    const panel = this.open.get(section);
    // the HTML is produced and escaped by framework/modeller/report.py
    if (panel && this.state.view) panel.webview.postMessage({ type: 'body', html: this.state.view.tables[section] });
  }

  update() {
    for (const section of this.open.keys()) this.send(section);
  }
}

module.exports = { MapPanel, TablePanels, TITLES };
