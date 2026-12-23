'use strict';
const vscode = require('vscode');
const fs = require('fs');
const path = require('path');
const { Core, findHome, findPython } = require('./lib/core');
const { Tree, builders } = require('./lib/trees');
const { MapPanel, TablePanels, TITLES } = require('./lib/panels');

const isReview = (file) => {
  try {
    const data = JSON.parse(fs.readFileSync(file, 'utf8'));
    return typeof data.schema_version === 'string' && !!data.objectives && Array.isArray(data.elements);
  } catch (e) {
    return false;
  }
};

async function findReviews() {
  const files = await vscode.workspace.findFiles('**/review.json', '**/{node_modules,.venv,.git}/**', 200);
  return files.map((f) => f.fsPath).filter(isReview).map((f) => path.dirname(f)).sort();
}

async function activate(context) {
  const output = vscode.window.createOutputChannel('Threat Model');
  const settings = vscode.workspace.getConfiguration('threatModel');
  const home = findHome(context.extensionPath, settings.get('home'));
  if (!home) {
    vscode.window.showErrorMessage('Threat Model: framework not found. Set "threatModel.home" to the folder that holds framework/ and data-schema/.');
    return undefined;
  }
  const core = new Core(home, findPython(home, settings.get('pythonPath')));
  const state = { dir: undefined, view: undefined };
  const status = vscode.window.createStatusBarItem(vscode.StatusBarAlignment.Left, 0);
  status.command = 'threatModel.openMap';

  const trees = {};
  const treeViews = {};
  for (const [name, build] of Object.entries(builders)) {
    trees[name] = new Tree(build, state);
    treeViews[name] = vscode.window.createTreeView(`threatModel.${name}`, { treeDataProvider: trees[name], showCollapseAll: name !== 'overview' });
  }

  const handlers = {
    edit: (key) => answer(key),
    select: (id) => { // follow a click on the map, without pulling the side bar open
      const tree = treeViews.components;
      const node = trees.components.find(`node:${id}`) || trees.components.find(`zone:${id}`);
      if (node && tree.visible) tree.reveal(node, { select: true, focus: false, expand: true }).then(undefined, () => {});
    },
  };
  const map = new MapPanel(context, home, state, handlers);
  const tables = new TablePanels(context, state, handlers);

  async function load(dir = state.dir) {
    if (!dir) return;
    const result = await core.run(['view', dir]);
    if (!result.ok) {
      output.appendLine(result.stderr);
      const choice = await vscode.window.showErrorMessage(`Threat Model: ${result.stderr.split('\n').slice(0, 3).join(' ')}`, 'Show details');
      if (choice) output.show();
      return;
    }
    state.dir = dir;
    state.view = JSON.parse(result.stdout);
    Object.values(trees).forEach((tree) => tree.refresh());
    map.update();
    tables.update();
    const { open, conditional } = state.view.summary.status;
    status.text = `$(shield) ${state.view.review.id}: ${open} open · ${conditional} conditional`;
    status.tooltip = `${state.view.review.name}\nClick to open the map`;
    status.show();
    await context.workspaceState.update('review', dir);
  }

  /** Run a command that changes review.json, say what moved, reload. */
  async function change(args) {
    const result = await core.run(args);
    output.appendLine(`> ${args[0]} ${args.slice(2).join(' ')}\n${result.stdout}${result.stderr}`);
    if (!result.ok) {
      vscode.window.showErrorMessage(`Threat Model: ${result.stderr.trim()}`);
      return false;
    }
    const moved = result.stdout.split('\n').filter((line) => line.startsWith('  ')).length;
    vscode.window.setStatusBarMessage(`Threat Model: ${moved} threat(s) changed`, 5000);
    await load();
    return true;
  }

  async function pickQuestion() {
    const picked = await vscode.window.showQuickPick(
      state.view.questions.filter((q) => q.type !== 'design').map((q) => ({ label: q.text, description: q.worst ? `up to ${q.worst}` : '', key: q.id })),
      { placeHolder: 'Which question do you want to answer?', matchOnDescription: true });
    return picked && picked.key;
  }

  /** value and note are asked for unless given (tests give them). */
  async function answer(key, value, note) {
    if (!state.view) return false;
    const id = key || await pickQuestion();
    const fact = id && state.view.editable[id];
    if (!fact) return false;
    let chosen = value;
    let why = note;
    if (chosen === undefined) {
      const current = Array.isArray(fact.value) ? fact.value : [fact.value];
      const picked = await vscode.window.showQuickPick(fact.values.map((v) => ({ label: v, description: current.includes(v) ? 'current' : '' })),
        { title: fact.question, placeHolder: fact.multiple ? 'Choose all that apply' : 'Choose a value', canPickMany: fact.multiple, ignoreFocusOut: true });
      if (!picked || (fact.multiple && !picked.length)) return false;
      chosen = fact.multiple ? picked.map((p) => p.label).join(',') : picked.label;
      why = await vscode.window.showInputBox({ title: fact.question, prompt: 'Who said so, or where is it written? (optional, Enter to skip)', ignoreFocusOut: true });
      if (why === undefined) return false;
    }
    return change(['answer', state.dir, id, chosen, ...(why ? [`--note=${why}`] : [])]);
  }

  async function openSource(node) {
    if (!state.dir) return;
    const document = await vscode.workspace.openTextDocument(path.join(state.dir, 'review.json'));
    const editor = await vscode.window.showTextDocument(document, { preview: true });
    const key = node && node.key;
    if (!key) return;
    const text = document.getText();
    const declared = (id) => text.search(new RegExp(`"id":\\s*"${id.replace(/[^a-z0-9_-]/g, '')}"`));
    const id = key.split('.')[0]; // an object, or a call "origin~target" which has no entry until it is answered
    let at = id.includes('~') ? text.indexOf(`"${id}"`) : declared(id);
    if (at < 0 && id.includes('~')) at = declared(id.split('~')[1]);
    if (at >= 0) {
      const position = document.positionAt(at);
      editor.selection = new vscode.Selection(position, position);
      editor.revealRange(new vscode.Range(position, position), vscode.TextEditorRevealType.InCenter);
    }
  }

  const register = (name, run) => context.subscriptions.push(vscode.commands.registerCommand(`threatModel.${name}`, run));
  register('openMap', () => state.view ? void map.open() : vscode.window.showInformationMessage('Threat Model: no review found in this workspace.'));
  register('openMapWindow', () => state.view && map.detach());
  register('refresh', () => load());
  register('selectReview', async () => {
    const found = await findReviews();
    const picked = await vscode.window.showQuickPick(found.map((dir) => ({ label: path.basename(dir), description: vscode.workspace.asRelativePath(dir), dir })), { placeHolder: 'Review to show' });
    if (picked) await load(picked.dir);
  });
  register('answer', (arg, value, note) => answer(typeof arg === 'string' ? arg : arg && arg.key, value, note));
  register('clearAnswer', (node) => node && change(['clear', state.dir, node.key]));
  register('dismiss', async (node, given) => {
    if (!node) return false;
    const reason = given || await vscode.window.showInputBox({ title: 'Why does this threat not apply?', ignoreFocusOut: true, validateInput: (v) => (v.trim() ? null : 'A reason is required') });
    return reason ? change(['dismiss', state.dir, node.threat, `--reason=${reason}`]) : false;
  });
  register('restore', (node) => node && change(['restore', state.dir, node.threat]));
  register('reveal', (node) => {
    if (!node) return;
    map.show(node.path ? { type: 'path', key: node.path } : { type: 'focus', id: node.target });
  });
  register('openSource', openSource);
  register('openTable', async (section) => {
    const chosen = section || (await vscode.window.showQuickPick(Object.entries(TITLES).map(([key, label]) => ({ label, key })), { placeHolder: 'Table' }) || {}).key;
    if (chosen && TITLES[chosen]) tables.show(chosen);
  });
  Object.keys(TITLES).forEach((section) => register(`table.${section}`, () => tables.show(section)));
  register('openReport', async () => {
    if (!state.dir || !await change(['run', state.dir])) return;
    await vscode.env.openExternal(vscode.Uri.file(path.join(state.dir, 'report.html')));
  });

  // reload when review.json is edited by hand, by the command line or by a model
  const watcher = vscode.workspace.createFileSystemWatcher('**/review.json');
  let timer;
  const changed = (uri) => {
    if (!state.dir || path.dirname(uri.fsPath) !== state.dir) return;
    clearTimeout(timer);
    timer = setTimeout(() => load(), 400);
  };
  watcher.onDidChange(changed);
  watcher.onDidCreate(changed);

  context.subscriptions.push(output, status, watcher, ...Object.values(treeViews),
    vscode.window.registerWebviewPanelSerializer(MapPanel.type, {
      async deserializeWebviewPanel(panel) { await first; map.attach(panel); },
    }));

  const first = (async () => {
    const found = await findReviews();
    const last = context.workspaceState.get('review');
    await load(found.includes(last) ? last : found[0]);
  })();

  return { loaded: () => first, state, trees, map, tables };
}

function deactivate() {}

module.exports = { activate, deactivate };
