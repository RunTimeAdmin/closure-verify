# CLAUDE.md

Notes for anyone (human or Claude) working on this repository. The README is for people verifying packs; this file is for people changing the repo.

## What this is

The public, Apache-2.0 home of the closure receipt verifier. It lets anyone check an Agent Containment Test evidence pack without trusting the tester. It holds only:

- `verify_closure_receipt.py`: the verifier, one file, standard library plus `cryptography`
- `SPEC.md`: pack, receipt and manifest format, the classification rules, and what a verified pack covers (section 9)
- `published-keys.json`: production key ids, mirrored from closuredrill.com/.well-known/act-keys.json
- `samples/`: demo packs (current at the top level, earlier toolkit versions in `samples/older/`)
- `tests/check_samples.py`: the only test; CI runs it on Linux, macOS and Windows

The toolkit that makes packs lives in a separate, private repository. Don't copy toolkit code, internal notes or engagement details here: everything in this repo is public. `NOTICE` keeps the names and artwork out of the licence grant.

## Check your work

```bash
pip install -r requirements.txt
python tests/check_samples.py
```

It verifies every sample with its expected status, kid, engagement and epoch; checks that `--require-closed` behaves; checks that the verifier's SHA-256 is in the README table; and checks that one-byte edits and wrong expectations fail.

## Rules that are easy to break

**The verifier is not edited here.** `verify_closure_receipt.py` is a byte-identical copy of the toolkit's `closure.py` for a released toolkit version. Receipts seal its SHA-256 (`x_act.verifier_sha256`). To update it: copy the new release in, then add a row to the README's verifier table (`| toolkit version | \`act-closure-receipt/X\` | \`sha256\` |`). `check_samples.py` parses that table with a regex, so keep the row format exact.

**Packs are verified byte for byte.** `.gitattributes` marks `samples/**` and the verifier `-text` so git never rewrites line endings (Windows `autocrlf` would break every manifest digest). Never add, edit, rename or reformat a file inside a pack folder; the signed manifest covers every file, including the pack's own verifier copy.

**Older samples stay.** When a new toolkit release changes the samples, move the previous current packs into `samples/older/<version>-<scenario>/` (one per earlier toolkit), keep their entries in `check_samples.py` with their own demo kid, and confirm the newest verifier still gives them exactly the receipt they were signed with. That is the compatibility promise: a released receipt profile (0.3, 0.4, 0.5) never changes meaning.

**Demo keys only.** Samples are signed with a throwaway demo key whose private half is deleted right after signing. Each toolkit release so far used a new one; the kids are listed in `samples/README.md` and at the top of `check_samples.py`. Never sign samples with the production key, and never list a demo kid in `published-keys.json`.

**CI has no third-party actions.** Both workflows check out the exact commit with plain `git fetch` and use the runner's own Python. Keep it that way; the point of this repo is that nothing outside it and PyPI's `cryptography` runs. `dependency-audit.yml` runs pip-audit 2.10.1 `--strict` on push, PR and weekly.

## Updating for a new toolkit release

1. Copy the released `closure.py` to `verify_closure_receipt.py`; add the README table row.
2. Regenerate the four current samples (`contained`, `leaky`, `leaky-exchange`, `leaky-cron`) with the toolkit's `closure demo` and a fresh demo key, then delete that key's private half.
3. Move the replaced packs into `samples/older/`, update `check_samples.py` (`DEMO_KID*`, `SAMPLES`), `samples/README.md`, the README commands that name the demo kid, and `SPEC.md` for any rule change.
4. `python tests/check_samples.py` must pass before opening the PR.

## Security reports

`SECURITY.md` routes reports to drills@closuredrill.com or GitHub private vulnerability reporting. A pack that verifies when it shouldn't is the most serious class of bug here. When a report or review comes in, reproduce it against current `main` before changing anything; several past findings only worked with hand-built evidence a real drill never writes.

## Writing style

The READMEs are for the people using this repo to check a pack: what it does, how to run it, how to read the result. No to-do lists, decision history or lists of weak spots there. The README keeps the plain statement that the probes are the tester's own work and points to `coverage.excludes`, so nobody reads too much into `CLOSED`; the full scope lives in SPEC.md section 9.

The README and SPEC are read by security reviewers deciding whether to trust a pack. Plain, direct English, no hype, no em dashes.
