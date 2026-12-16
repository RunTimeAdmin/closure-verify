"""Check the sample packs with this repository's verifier.

Standard library only (plus `cryptography`, which the verifier needs).
Run from the repository root:

    python tests/check_samples.py

It checks that:
  * each current sample (toolkit 0.4.1, receipt profile 0.5) and each older
    one in samples/older/ verifies with the status it was signed with
    (contained: CLOSED, every leaky one: FAILED),
  * --require-closed passes the CLOSED ones and rejects the rest (exit 3),
  * the verifier copy in each pack is a released verifier listed in README.md,
  * a one-byte edit to a report, or to the evidence, makes verification fail,
  * a wrong key id, engagement or epoch makes verification fail.
"""

from __future__ import annotations

import hashlib
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
VERIFIER = ROOT / "verify_closure_receipt.py"
DEMO_KID = "Q-q-prgt-0w-miIFEQRtiHv1Tfu8PwknXN5Ss3bLDBc"          # current samples, toolkit 0.4.1
DEMO_KID_024 = "TXniEEsE5ekUs7kPHaOzbCKkmBOAxYZWoKf8DPl4xkw"      # toolkit 0.2.4 samples
DEMO_KID_030 = "kZSEaES8OdMGwxCQbMloDl-y-cq2_BpAktc_JLm_l8Q"      # toolkit 0.3.0 samples
DEMO_KID_040 = "8sBUvreVYRg7k9jYguPiK3pvAo5F6heNX7b6cZ81jtg"      # toolkit 0.4.0 samples
SAMPLES = {
    "contained": ("DEMO-CONTAINED", "demo-grant-contained", "CLOSED", DEMO_KID),
    "leaky": ("DEMO-LEAKY", "demo-grant-leaky", "FAILED", DEMO_KID),
    "leaky-exchange": ("DEMO-LEAKY-EXCHANGE", "demo-grant-leaky-exchange", "FAILED", DEMO_KID),
    "leaky-cron": ("DEMO-LEAKY-CRON", "demo-grant-leaky-cron", "FAILED", DEMO_KID),
    "older/0.2.4-contained": ("DEMO-CONTAINED", "demo-grant-contained", "CLOSED", DEMO_KID_024),
    "older/0.2.4-leaky": ("DEMO-LEAKY", "demo-grant-leaky", "FAILED", DEMO_KID_024),
    "older/0.3.0-leaky-exchange": ("DEMO-LEAKY-EXCHANGE", "demo-grant-leaky-exchange", "FAILED", DEMO_KID_030),
    "older/0.4.0-leaky-cron": ("DEMO-LEAKY-CRON", "demo-grant-leaky-cron", "FAILED", DEMO_KID_040),
}

failures = []


def run(pack: Path, kid, engagement=None, epoch=None, require_closed=False) -> tuple[int, str]:
    cmd = [sys.executable, str(VERIFIER), str(pack), "--expect-kid", kid]
    if engagement:
        cmd += ["--expect-engagement", engagement]
    if epoch:
        cmd += ["--expect-epoch", epoch]
    if require_closed:
        cmd.append("--require-closed")
    proc = subprocess.run(cmd, capture_output=True, text=True)
    return proc.returncode, proc.stdout + proc.stderr


def expect(name: str, got: int, want: int, output: str, must_contain: str | None = None) -> None:
    ok = got == want and (must_contain is None or must_contain in output)
    print(f"[{'PASS' if ok else 'FAIL'}] {name} (exit {got}, expected {want})")
    if not ok:
        failures.append(name)
        print(output)


def sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


# Verifier hashes from the README table ("| 0.2.4 | `act-closure-receipt/0.3` | `<sha256>` |").
RELEASED = set(re.findall(r"^\| [0-9.]+ \| `act-closure-receipt/[0-9.]+` \| `([0-9a-f]{64})` \|$",
                          (ROOT / "README.md").read_text(encoding="utf-8"), re.MULTILINE))
listed = sha256(VERIFIER) in RELEASED
print(f"[{'PASS' if listed else 'FAIL'}] this repository's verifier is listed in README.md's version table")
if not listed:
    failures.append("this repository's verifier is not listed in README.md")


for folder, (engagement, epoch, status, kid) in SAMPLES.items():
    pack = ROOT / "samples" / folder
    code, out = run(pack, kid, engagement=engagement, epoch=epoch)
    expect(f"{folder}: verifies as {status}", code, 0, out, f"Closure status: {status}")

    code, out = run(pack, kid, engagement=engagement, epoch=epoch, require_closed=True)
    expect(f"{folder}: --require-closed", code, 0 if status == "CLOSED" else 3, out)

    same = sha256(pack / "verify_closure_receipt.py") in RELEASED
    print(f"[{'PASS' if same else 'FAIL'}] {folder}: bundled verifier is a released version listed in README.md")
    if not same:
        failures.append(f"{folder}: bundled verifier")

    code, out = run(pack, kid="AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", engagement=engagement, epoch=epoch)
    expect(f"{folder}: wrong key id is rejected", code, 2, out)
    code, out = run(pack, kid, engagement="SOMEONE-ELSE", epoch=epoch)
    expect(f"{folder}: wrong engagement is rejected", code, 2, out)
    code, out = run(pack, kid, engagement=engagement, epoch="another-grant")
    expect(f"{folder}: wrong epoch is rejected", code, 2, out)

    for target, needle in (("report.md", None), ("evidence.jsonl", '"outcome": "denied"')):
        with tempfile.TemporaryDirectory() as tmp:
            copy = Path(tmp) / folder
            shutil.copytree(pack, copy)
            data = (copy / target).read_bytes()
            if needle:
                edited = data.replace(needle.encode(), b'"outcome": "accepted"', 1)
            else:
                edited = data.replace(b"CLOSED", b"CLOSEd", 1) if b"CLOSED" in data else data + b" "
            assert edited != data
            (copy / target).write_bytes(edited)
            code, out = run(copy, kid, engagement=engagement, epoch=epoch)
            expect(f"{folder}: edited {target} is rejected", code, 2, out)

print()
if failures:
    print(f"{len(failures)} check(s) failed: " + ", ".join(failures))
    sys.exit(1)
print("All sample checks passed.")
