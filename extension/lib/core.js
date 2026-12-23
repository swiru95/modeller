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
  constructor(home, python) {
    Object.assign(this, { home, python, queue: Promise.resolve() });
  }

  /** One command at a time, so two writes to review.json never overlap. */
  run(args) {
    const next = this.queue.then(() => new Promise((resolve) => {
      cp.execFile(this.python, ['-I', path.join(this.home, 'framework', 'tm.py'), ...args],
        { cwd: this.home, maxBuffer: 64 * 1024 * 1024, timeout: 60000 },
        (error, stdout, stderr) => resolve({ ok: !error, stdout, stderr: stderr || (error ? error.message : '') }));
    }));
    this.queue = next;
    return next;
  }
}

module.exports = { Core, findHome, findPython };
