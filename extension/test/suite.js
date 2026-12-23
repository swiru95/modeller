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
  await vscode.commands.executeCommand('threatModel.createReview', 'My new system');
  assert.strictEqual(state.view.review.id, 'my-new-system');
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
