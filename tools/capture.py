"""Regenerate docs/img from live runs."""
import subprocess, sys
from pathlib import Path
ROOT = Path(__file__).resolve().parents[1]
IMG = ROOT / "docs" / "img"; IMG.mkdir(parents=True, exist_ok=True)
sys.path.insert(0, str(Path(__file__).resolve().parent))
from termshot import render  # noqa: E402
T = "hemanth@soc: ~/IR-2026-0417"

def run(c):
    return subprocess.run([sys.executable, *c], cwd=ROOT, capture_output=True, text=True).stdout

render(run(["tools/triage.py", "evidence/phish-invoice-overdue.eml", "--org", "harbourline.ie"]),
       IMG / "01-triage-phish.png", T)
render(run(["tools/triage.py", "evidence/benign-invoice-legitimate.eml", "--org", "harbourline.ie"]),
       IMG / "02-triage-benign.png", T)
out = run(["-m", "pytest", "tests", "-q", "--no-header", "-p", "no:cacheprovider"])
render("\x1b[90m$\x1b[0m \x1b[1;36mpytest\x1b[0m tests -q\n" + out.strip(), IMG / "03-tests.png", T)
for f in sorted(IMG.glob("*.png")):
    print("wrote", f.relative_to(ROOT))
