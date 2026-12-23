'use strict';
const vscode = require('vscode');
const fs = require('fs');
const path = require('path');
const { Core, findHome, findPython } = require('./lib/core');
const { Tree, builders } = require('./lib/trees');
const { MapPanel, TablePanels, TITLES } = require('./lib/panels');

const GUIDE = 'https://github.com/swiru95/modeller/wiki';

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

const template = (id, name) => ({
  schema_version: '0.1.0',
  review: { id, name, private: false },
  objectives: { business_purpose: 'Describe what the system is for.' },
  boundaries: [{ id: 'internet', type: 'internet', name: 'Internet' }, { id: 'cloud', type: 'account', name: 'Cloud account' }],
  elements: [
    { id: 'user', class: 'actor', name: 'User', boundary: 'internet' },
    { id: 'app', class: 'compute', name: 'Application', boundary: 'cloud' },
    { id: 'db', class: 'data_store', name: 'Database', boundary: 'cloud' },
  ],
  data_assets: [{ id: 'records', name: 'Records' }],
  flows: [
    { id: 'f-user-app', source: 'user', target: 'app', data: ['records'], data_direction: 'both' },
    { id: 'f-app-db', source: 'app', target: 'db', data: ['records'], data_direction: 'both' },
  ],
  relations: [{ type: 'stores', source: 'db', target: 'records' }],
});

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

  // follow a click on the map without pulling a closed view open; catch up when it is opened
  let wanted;
  const follow = () => {
    const tree = treeViews.components;
    const node = wanted && (trees.components.find(`node:${wanted}`) || trees.components.find(`zone:${wanted}`));
    if (node && tree.visible) {
      wanted = undefined;
      tree.reveal(node, { select: true, focus: false, expand: true }).then(undefined, () => {});
    }
  };
  context.subscriptions.push(treeViews.components.onDidChangeVisibility(follow));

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
    const { open, conditional, assumed } = state.view.summary.status;
    const { confirmed_critical: sure, possible_critical: maybe, settle } = state.view.summary.headline;
    status.text = `$(shield) ${state.view.review.id}: ${sure} confirmed · ${maybe} possible Critical`;
    status.tooltip = [state.view.review.name, `Threats: ${open} open · ${conditional} conditional · ${assumed} assumed`,
      settle ? `${settle} answers settle the possible Criticals` : 'No answer is waiting to settle a Critical', 'Click to open the map'].join('\n');
    status.show();
    await context.workspaceState.update('review', dir);
  }

  /** Run a command that changes review.json, say what moved, reload. */
  async function change(command, ...args) {
    const result = await core.run([command, state.dir, ...args]);
    output.appendLine(`> ${command} ${args.join(' ')}\n${result.stdout}${result.stderr}`);
    if (!result.ok) {
      vscode.window.showErrorMessage(`Threat Model: ${result.stderr.trim()}`);
      map.send({ type: 'failed' });
      return false;
    }
    const moved = result.stdout.split('\n').filter((line) => line.startsWith('  ')).length;
    vscode.window.setStatusBarMessage(`Threat Model: ${moved} threat(s) changed`, 5000);
    await load();
    return true;
  }

  const known = (key) => !!(state.view && state.view.editable[key]);

  /** Store an answer that is already chosen (from the map, or a test). */
  function record(key, value, note, also = []) {
    if (!known(key)) return false;
    return change('answer', key, value, ...(note ? [`--note=${note}`] : []), ...also.filter(known).flatMap((k) => ['--also', k]));
  }
  const waiting = (key, note) => known(key) && change('answer', key, '--waiting', ...(note ? [`--note=${note}`] : []));
  const notApplicable = (key, reason) => known(key) && reason && change('answer', key, `--not-applicable=${reason}`);

  async function pickQuestion() {
    const picked = await vscode.window.showQuickPick(
      state.view.questions.filter((q) => q.type !== 'design').map((q) => ({ label: q.text, description: q.tier === 1 ? 'decides the Criticals' : q.worst ? `could be ${q.worst}` : '', key: q.id })),
      { placeHolder: 'Which question do you want to answer?', matchOnDescription: true });
    return picked && picked.key;
  }

  /** Ask for a value. "Don't know yet" comes first, so pressing Enter records nothing risky. */
  async function answer(key, value, note) {
    if (!state.view) return false;
    const id = key || await pickQuestion();
    if (!id || !known(id)) return false;
    if (value !== undefined) return record(id, value, note);
    const fact = state.view.editable[id];
    const current = Array.isArray(fact.value) ? fact.value : [fact.value];
    const effect = { safe: 'closes the threat', 'leaves a threat open': 'leaves a threat open' };
    const choices = fact.options.map((o) => ({ label: o.label, description: current.includes(o.value) ? 'current' : '', detail: effect[o.note], value: o.value, picked: current.includes(o.value) }));
    const objective = id.startsWith('objectives.'); // these always need a value
    const extra = fact.multiple || objective ? [] : [{ label: "$(watch) Don't know yet", description: `mark as asked: ${fact.ask}`, special: 'waiting' }];
    const last = fact.multiple || objective ? [] : [{ label: "$(circle-slash) Doesn't apply…", special: 'na' }];
    const picked = await vscode.window.showQuickPick([...extra, ...choices, ...last],
      { title: fact.question, placeHolder: fact.multiple ? 'Choose all that apply' : fact.why, canPickMany: fact.multiple, ignoreFocusOut: true });
    if (!picked || (fact.multiple && !picked.length)) return false;
    if (picked.special === 'na') {
      const reason = await vscode.window.showInputBox({ title: fact.question, prompt: 'Why does it not apply?', ignoreFocusOut: true, validateInput: (v) => (v.trim() ? null : 'A reason is required') });
      return reason ? notApplicable(id, reason) : false;
    }
    // Escape here skips the note; the chosen value is kept. Objectives are stored without one.
    const why = objective ? undefined : await vscode.window.showInputBox({ title: fact.question, prompt: 'Who said so, or where is it written? (optional)', ignoreFocusOut: true });
    if (picked.special === 'waiting') return waiting(id, why);
    const similar = ((state.view.questions.find((q) => q.id === id) || {}).similar || []).filter(known);
    let also = [];
    if (similar.length) {
      const scope = await vscode.window.showQuickPick([{ label: 'Only this one', all: false }, { label: `Also the ${similar.length} similar`, detail: similar.map((k) => state.view.editable[k].question).join(' · '), all: true }],
        { title: fact.question, ignoreFocusOut: true });
      also = scope && scope.all ? similar : []; // Escape means: only this one
    }
    return record(id, fact.multiple ? picked.map((p) => p.value).join(',') : picked.value, why, also);
  }

  async function resolveDesign(node, given) {
    if (!node) return false;
    const note = given || await vscode.window.showInputBox({ title: node.question || node.label, prompt: 'What is the answer, or what was decided?', ignoreFocusOut: true, validateInput: (v) => (v.trim() ? null : 'A note is required') });
    return note ? change('resolve', node.key, `--note=${note}`) : false;
  }

  async function dismiss(threatId, given) {
    const reason = given || await vscode.window.showInputBox({ title: 'Why does this threat not apply?', ignoreFocusOut: true, validateInput: (v) => (v.trim() ? null : 'A reason is required') });
    return reason ? change('dismiss', threatId, `--reason=${reason}`) : false;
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

  const handlers = {
    edit: (key) => answer(key),
    answer: (key, value, note, also) => record(key, value, note, also),
    waiting,
    notApplicable,
    dismiss: (id) => dismiss(id),
    restore: (id) => change('restore', id),
    resolve: (id, note) => resolveDesign({ key: id, label: (state.view.questions.find((q) => q.id === id) || {}).text }, note),
    reopen: (id) => change('reopen', id),
    show: (id) => map.show({ type: 'focus', id: state.view.owner[id] || id }),
    select: (id) => { wanted = id; follow(); },
  };
  const map = new MapPanel(context, home, state, handlers);
  const tables = new TablePanels(context, state, handlers);

  const register = (name, run) => context.subscriptions.push(vscode.commands.registerCommand(`threatModel.${name}`, run));
  register('openMap', () => (state.view ? void map.open() : vscode.window.showInformationMessage('Threat Model: no review found in this workspace.')));
  register('openMapWindow', () => state.view && map.detach());
  register('interview', () => state.view && map.show({ type: 'interview' }));
  register('refresh', () => load());
  register('selectReview', async () => {
    const found = await findReviews();
    const picked = await vscode.window.showQuickPick(found.map((dir) => ({ label: path.basename(dir), description: vscode.workspace.asRelativePath(dir), dir })), { placeHolder: 'Review to show' });
    if (picked) await load(picked.dir);
  });
  register('openExample', async () => { await load(path.join(home, 'reviews', 'reference-aws')); map.open(); });
  register('createReview', async (given) => {
    const root = vscode.workspace.workspaceFolders && vscode.workspace.workspaceFolders[0].uri.fsPath;
    if (!root) return vscode.window.showInformationMessage('Threat Model: open a folder first.');
    const name = given || await vscode.window.showInputBox({ title: 'Name of the system to review', validateInput: (v) => (/[a-z0-9]/i.test(v) ? null : 'Give it a name') });
    if (!name) return undefined;
    const id = name.toLowerCase().replace(/[^a-z0-9]+/g, '-').replace(/^-+|-+$/g, '');
    const dir = path.join(root, 'reviews', id);
    if (fs.existsSync(path.join(dir, 'review.json'))) return vscode.window.showErrorMessage(`Threat Model: ${id} already exists.`);
    fs.mkdirSync(dir, { recursive: true });
    fs.writeFileSync(path.join(dir, 'review.json'), `${JSON.stringify(template(id, name), null, 2)}\n`);
    await load(dir);
    await openSource();
    return map.open(true);
  });
  register('openGuide', () => vscode.env.openExternal(vscode.Uri.parse(GUIDE)));
  register('answer', (arg, value, note) => answer(typeof arg === 'string' ? arg : arg && arg.key, value, note));
  register('clearAnswer', (node) => node && change('clear', node.key));
  register('resolve', resolveDesign);
  register('reopen', (node) => node && change('reopen', node.key));
  register('dismiss', (node, given) => node && dismiss(node.threat, given));
  register('restore', (node) => node && change('restore', node.threat));
  register('reveal', (node) => {
    if (node) map.show(node.path ? { type: 'path', key: node.path } : { type: 'focus', id: node.target });
  });
  register('openSource', openSource);
  register('copyQuestions', async (team) => {
    if (!state.view) return false;
    const open = state.view.questions.filter((q) => !q.waiting);
    const teams = [...new Set(open.map((q) => q.ask))].sort();
    const chosen = team || await vscode.window.showQuickPick(teams, { placeHolder: 'Questions for which team?' });
    if (!chosen) return false;
    const list = open.filter((q) => q.ask === chosen).map((q, i) => `${i + 1}. ${q.text}\n   ${q.why}`);
    await vscode.env.clipboard.writeText(`## ${state.view.review.name}: questions for the ${chosen}\n\n${list.join('\n')}\n`);
    vscode.window.showInformationMessage(`Threat Model: ${list.length} questions for the ${chosen} copied.`);
    return true;
  });
  register('openTable', async (section) => {
    const chosen = section || (await vscode.window.showQuickPick(Object.entries(TITLES).map(([key, label]) => ({ label, key })), { placeHolder: 'Table' }) || {}).key;
    if (chosen && TITLES[chosen]) tables.show(chosen);
  });
  Object.keys(TITLES).forEach((section) => register(`table.${section}`, () => tables.show(section)));
  register('openReport', async () => {
    if (!state.dir || !await change('run')) return;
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
    // the first time in a workspace, show the map without being asked
    if (state.view && !context.workspaceState.get('mapShown')) {
      await context.workspaceState.update('mapShown', true);
      map.open(true);
    }
  })();

  return { loaded: () => first, state, trees, map, tables };
}

function deactivate() {}

module.exports = { activate, deactivate };
