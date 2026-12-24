'use strict';
// Finds the Python framework and runs its command line. No shell: every argument is passed as is.
const cp = require('child_process');
const fs = require('fs');
const path = require('path');

/** The setting, the folder next to the extension (development), or the one recorded when the .vsix was built. */
function findHome(extensionPath, setting) {
  let built = '';
  try { built = require(path.join(extensionPath, 'home.json')).home; } catch (e) { /* not a packaged build */ }
  const sibling = path.resolve(fs.realpathSync(extensionPath), '..');
  return [setting, sibling, built].find((dir) => dir && fs.existsSync(path.join(dir, 'framework', 'tm.py')));
}

function findPython(home, setting) {
  if (setting) return setting;
  const venv = path.join(home, 'data-schema', '.venv', process.platform === 'win32' ? 'Scripts/python.exe' : 'bin/python');
  return fs.existsSync(venv) ? venv : 'python3';
}

class Core {
  constructor(home, python, models) {
    const env = models ? { ...process.env, TM_MODELS: models } : process.env;
    Object.assign(this, { home, python, env, queue: Promise.resolve() });
  }

  start(args, timeout) {
    return new Promise((resolve) => {
      cp.execFile(this.python, ['-I', path.join(this.home, 'framework', 'tm.py'), ...args],
        { cwd: this.home, env: this.env, maxBuffer: 64 * 1024 * 1024, timeout },
        (error, stdout, stderr) => resolve({ ok: !error, stdout, stderr: stderr || (error ? error.message : '') }));
    });
  }

  /** One command at a time, so two writes to review.json never overlap. */
  run(args) {
    const next = this.queue.then(() => this.start(args, 60000));
    this.queue = next;
    return next;
  }

  /** For a model call that only writes its reply to a file: it must not hold up everything else for minutes. */
  runAside(args) {
    return this.start(args, 16 * 60000);
  }
}

module.exports = { Core, findHome, findPython };
