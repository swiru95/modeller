"""Run the extension tests in a separate, throwaway VS Code instance (a window appears briefly).

    python3 extension/test/run.py [--workdir DIR] [--vscode PATH] [--debug-port N] [--models FILE --model NAME]
Your settings, extensions and reviews are not touched: it works on a copy of the example review.
The AI step uses a stand-in model; --models and --model run it on a real one, which then sees the example.
"""
import argparse
import json
import os
import pathlib
import shutil
import subprocess
import sys
import tempfile

ROOT = pathlib.Path(__file__).resolve().parents[2]

parser = argparse.ArgumentParser()
parser.add_argument("--workdir")
parser.add_argument("--vscode", default="/Applications/Visual Studio Code.app/Contents/MacOS/Code")
parser.add_argument("--debug-port", type=int)
parser.add_argument("--models", help="a models file")
parser.add_argument("--model", help="the model in it to run the AI step on")
args = parser.parse_args()
if bool(args.models) != bool(args.model):
    parser.error("--models and --model go together")

work = pathlib.Path(args.workdir or tempfile.mkdtemp(prefix="tm-", dir="/tmp"))
project = work / "ws" / "reviews" / "reference-aws"
project.mkdir(parents=True, exist_ok=True)
shutil.copy(ROOT / "reviews" / "reference-aws" / "review.json", project)
(project / "layout.json").unlink(missing_ok=True)
log = work / "test.log"
log.write_text("")

# started from inside VS Code, these would make the new process join the running one
env = {k: v for k, v in os.environ.items() if not k.startswith(("VSCODE_", "ELECTRON_"))}
env["TM_LOG"] = str(log)
env["TM_CLI"] = str(ROOT / "framework" / "tm.py")
env["TM_PYTHON"] = str(ROOT / "data-schema" / ".venv" / "bin" / "python")
if args.model:
    env["TM_MODELS"], env["TM_AI_MODEL"] = str(pathlib.Path(args.models).resolve()), args.model
else:       # a program that prints one finding, so the whole route runs without any model
    stand_in = work / "stand_in.py"
    reply = {"findings": [{"about": "rds", "concern": "Backups are not discussed", "rationale": "no facts"}]}
    stand_in.write_text(f"import sys\nsys.stdin.read()\nprint({json.dumps(json.dumps(reply))})\n")
    (work / "models.json").write_text(json.dumps({"models": {"stand-in": {
        "kind": "command", "argv": [env["TM_PYTHON"], str(stand_in)], "self_hosted": True}}}))
    env["TM_MODELS"], env["TM_AI_MODEL"] = str(work / "models.json"), "stand-in"
if args.debug_port:
    env["TM_PAUSE"] = str(work)
command = [args.vscode, f"--user-data-dir={work / 'u'}", f"--extensions-dir={work / 'e'}",
           f"--extensionDevelopmentPath={ROOT / 'extension'}", f"--extensionTestsPath={ROOT / 'extension' / 'test' / 'suite.js'}",
           "--disable-workspace-trust", "--skip-welcome", "--skip-release-notes", "--disable-telemetry", "--disable-updates"]
if args.debug_port:
    command.append(f"--remote-debugging-port={args.debug_port}")
code = subprocess.run([*command, str(work / "ws")], env=env, stdout=(work / "vscode.out").open("w"),
                      stderr=subprocess.STDOUT, timeout=1500 if args.model else 420).returncode
print(log.read_text() or (work / "vscode.out").read_text()[-3000:])
sys.exit(code)
