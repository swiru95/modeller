'use strict';
// Runs inside VS Code (see run.py): activation, the side bar, the map, editing and the detached window.
const assert = require('assert');
const fs = require('fs');
const path = require('path');
const vscode = require('vscode');

const sleep = (ms) => new Promise((done) => setTimeout(done, ms));
const until = async (what, check, ms = 20000) => {
  for (const end = Date.now() + ms; Date.now() < end; await sleep(100)) if (check()) return;
  throw new Error(`timed out waiting for ${what}`);
};
const step = (text) => fs.appendFileSync(process.env.TM_LOG, `${text}\n`);

/** Hand over to a driver outside VS Code (screenshots, mouse) and wait until it is done. */
async function pause(name) {
  const dir = process.env.TM_PAUSE;
  if (!dir) return;
  fs.writeFileSync(path.join(dir, `${name}.ready`), '');
  await until(`driver at ${name}`, () => fs.existsSync(path.join(dir, `${name}.done`)), 90000);
}

async function check() {
  const extension = vscode.extensions.all.find((e) => e.packageJSON.name === 'threat-model');
  const api = await extension.activate();
  await api.loaded();
  const { state, trees, map } = api;
  assert.strictEqual(state.view.review.id, 'reference-aws');
  step('activated and loaded the review');

  for (const [name, tree] of Object.entries(trees)) assert.ok(tree.getChildren().length, `${name} view is empty`);
  assert.ok(trees.components.find('node:order-api'), 'Order API is in the component tree');
  step(`side bar: ${Object.keys(trees).join(', ')}`);

  const commands = await vscode.commands.getCommands(true);
  for (const c of extension.packageJSON.contributes.commands) assert.ok(commands.includes(c.command), `${c.command} is not registered`);
  step('every contributed command is registered');

  await vscode.commands.executeCommand('workbench.view.extension.threatModel');
  await vscode.commands.executeCommand('threatModel.openMap');
  await map.whenReady();
  step('map tab loaded its data');

  await vscode.workspace.getConfiguration('threatModel').update('reviewer', 'Test Reviewer', vscode.ConfigurationTarget.Global);
  const threat = () => state.view.threats.find((t) => t.id === 'spoof-external:customer~order-api');
  assert.strictEqual(threat().status, 'conditional');
  assert.ok(await vscode.commands.executeCommand('threatModel.answer', 'customer~order-api.authentication', 'none', 'extension test'));
  assert.strictEqual(threat().status, 'open');
  assert.ok(await vscode.commands.executeCommand('threatModel.clearAnswer', { key: 'customer~order-api.authentication' }));
  assert.strictEqual(threat().status, 'conditional');
  assert.ok(await vscode.commands.executeCommand('threatModel.dismiss', { threat: 'queue-block:sqs' }, 'extension test'));
  assert.ok(state.view.threats.some((t) => t.id === 'queue-block:sqs' && t.status === 'dismissed'));
  assert.ok(await vscode.commands.executeCommand('threatModel.restore', { threat: 'queue-block:sqs' }));
  step('answer, clear, dismiss and restore update the results');

  assert.ok(await vscode.commands.executeCommand('threatModel.resolve', { key: 'design:admin-path', label: 'x' }, 'break-glass role with MFA'));
  assert.ok(state.view.resolved.some((q) => q.id === 'design:admin-path'));
  assert.ok(await vscode.commands.executeCommand('threatModel.reopen', { key: 'design:admin-path' }));
  assert.ok(await vscode.commands.executeCommand('threatModel.copyQuestions', 'platform team'));
  assert.ok((await vscode.env.clipboard.readText()).includes('questions for the platform team'));
  step('design questions resolve and reopen; questions for a team copy to the clipboard');

  for (const [key, id] of [['rds.backup', 'rds'], ['customer~order-api.authentication', 'order-api']]) {
    await vscode.commands.executeCommand('threatModel.openSource', { key });
    const editor = vscode.window.activeTextEditor;
    assert.ok(editor.document.lineAt(editor.selection.active.line).text.includes(`"${id}"`), `openSource ${key}`);
  }
  step('open in review.json lands on the object');

  // the process: decide, verify, take a proposal through, record a change
  const flood = () => state.view.threats.find((t) => t.id === 'flood:order-api');
  assert.ok(await vscode.commands.executeCommand('threatModel.acceptRisk', { threat: 'flood:order-api' }, 'lab', new Date(Date.now() + 90 * 86400000).toISOString().slice(0, 10)));
  assert.strictEqual(flood().state, 'accepted');
  assert.ok(await vscode.commands.executeCommand('threatModel.restore', { threat: 'flood:order-api' }));
  assert.ok(await vscode.commands.executeCommand('threatModel.answer', 'customer~order-api.authentication', 'none', 'extension test'));
  assert.ok(await vscode.commands.executeCommand('threatModel.planMitigation', { threat: threat().id }, { owner: 'api', due: new Date(Date.now() + 30 * 86400000).toISOString().slice(0, 10), check: '401 without a token' }));
  assert.strictEqual(threat().state, 'planned');
  assert.ok(await vscode.commands.executeCommand('threatModel.markDone', { threat: threat().id }));
  assert.strictEqual(threat().state, 'covered');
  const artifact = path.join(state.dir, 'api.tf');
  fs.writeFileSync(artifact, 'authorizer = jwt\n');
  assert.ok(await vscode.commands.executeCommand('threatModel.verifyControl', { threat: threat().id }, artifact));
  assert.strictEqual(threat().state, 'verified');
  assert.strictEqual(state.view.threats.find((t) => t.id === threat().id).decision.by, 'Test Reviewer');
  step('accept, plan, done and verify move a threat through its states');

  // a reply as a model would give it, filed the way the extension files one
  assert.ok(state.view.models.some((m) => m.name === 'opus' && !m.selfHosted), 'models are offered');
  const reply = path.join(state.dir, 'reply.json');
  fs.writeFileSync(reply, JSON.stringify({ threats: [{ target: 'order-api', title: 'Price is taken from the client', stride: ['T'], severity: 3, rationale: 'orders' }] }));
  require('child_process').execFileSync(process.env.TM_PYTHON, ['-I', process.env.TM_CLI, 'ai-ingest', state.dir, 'threats', reply, '--model', 'test model']);
  await until('the proposal to show', () => state.view.process.proposals.length === 1);
  assert.ok(trees.process.find('p-1'), 'the proposal is in the process view');
  assert.ok(await vscode.commands.executeCommand('threatModel.keepProposal', { proposal: 'p-1' }));
  assert.ok(state.view.threats.some((t) => t.id === 'proposed:p-1' && t.state === 'conditional'));
  await vscode.commands.executeCommand('threatModel.table.process');
  step('a proposal waits, is kept, and becomes a threat');
  assert.deepStrictEqual([...new Set(state.view.parts.map((p) => p.kind))], ['element', 'boundary', 'data', 'flow']);

  // the AI step as the extension runs it: ask the model aside, then file what it returns
  const before_ai = state.view.process.proposals.length;
  assert.ok(state.view.models.some((m) => m.name === process.env.TM_AI_MODEL), 'the test model is offered');
  assert.ok(await vscode.commands.executeCommand('threatModel.runAI', 'challenge', process.env.TM_AI_MODEL));
  assert.ok(state.view.process.proposals.length > before_ai, 'findings were filed');
  assert.ok(state.view.process.proposals.slice(before_ai).every((p) => p.state === 'proposed' && p.source === 'ai'));
  step(`run AI step: ${state.view.process.proposals.length - before_ai} finding(s) from ${process.env.TM_AI_MODEL} wait for a person`);

  await vscode.commands.executeCommand('threatModel.reveal', { target: 'order-api' });
  await pause('docked');

  await vscode.commands.executeCommand('threatModel.table.threats');
  await vscode.commands.executeCommand('threatModel.table.questions');
  await sleep(1500);
  await pause('tables');

  await vscode.commands.executeCommand('threatModel.interview');
  await pause('interview');

  const before = map.loads;
  await vscode.commands.executeCommand('threatModel.openMapWindow');
  await until('the map to load in its new window', () => map.loads > before && map.ready);
  step('map moved to its own window and loaded again');
  await sleep(1500);
  await pause('detached');

  const example = state.dir;
  await vscode.commands.executeCommand('threatModel.createReview', 'My new system', true);
  assert.strictEqual(state.view.review.id, 'my-new-system');
  assert.ok(state.dir.includes(path.join('reviews', 'private', 'my-new-system')), 'a private review lives in reviews/private');
  assert.strictEqual(JSON.parse(fs.readFileSync(path.join(state.dir, 'review.json'), 'utf8')).review.private, true);
  assert.strictEqual(fs.readFileSync(path.join(state.dir, '..', '.gitignore'), 'utf8'), '*\n');
  assert.ok(state.view.models.filter((m) => m.kind === 'claude').every((m) => m.refused), 'hosted models are refused for it');
  assert.ok(state.view.threats.length && state.view.questions.length);
  assert.notStrictEqual(state.dir, example);
  step('a new review can be created and analysed');
}

exports.run = async () => {
  try {
    await check();
    step('PASSED');
  } catch (error) {
    step(`FAILED: ${error.stack || error}`);
    throw error;
  }
};
