# closure-verify

Check a closure receipt yourself. Don't take the tester's word for it.

An Agent Containment Test pulls the kill switch on an AI agent in a vendor's staging stack, keeps hitting every downstream system with the old credential until each one refuses it (and keeps refusing), and seals the result in a signed evidence pack. This repository holds everything you need to check one of those packs without trusting the person who ran the drill:

| File | What it is |
|---|---|
| [`verify_closure_receipt.py`](verify_closure_receipt.py) | The verifier. One file, Python standard library plus `cryptography`. Byte-for-byte the same file that ships inside every pack |
| [`SPEC.md`](SPEC.md) | The pack, evidence, receipt and manifest formats, and the exact rules that turn evidence into a status |
| [`published-keys.json`](published-keys.json) | The production signing key id, mirrored from [closuredrill.com](https://closuredrill.com/.well-known/act-keys.json) |
| [`samples/`](samples/) | Three demo packs: one that closed, one that leaked, and one where an exchanged token outlived its parent |

The drill engine itself is not here. You don't need it to check a pack, and that's the point.

## Why you'd want this

A vendor hands your security team a PDF that says "revocation verified." Fine. Who verified it, against what, and how would you know if someone edited the PDF?

An evidence pack answers those questions with math instead of trust:

- Every probe is written to a hash-chained log. Delete, reorder or edit a line and the chain breaks.
- The receipt is signed with Ed25519 and seals the head of that chain.
- The verifier doesn't believe the status in the receipt. It replays the evidence and recomputes it. If the receipt says `CLOSED` and the evidence says `FAILED`, verification fails.
- A second signature covers every file in the pack, so editing the report to say `CLOSED` is caught too.
- You pin the signing key id from a source outside the pack, so a forged pack signed with someone else's key fails.

## Verify a pack in five minutes

You need Python 3.11 or newer and the `cryptography` package.

1. Get the verifier from this repository, not from the pack. Pin a release tag or commit so you know exactly what you ran.

   ```bash
   git clone https://github.com/RunTimeAdmin/closure-verify
   cd closure-verify
   python3 -m venv .venv
   source .venv/bin/activate            # Windows: .\.venv\Scripts\Activate.ps1
   pip install -r requirements.txt
   ```

2. Get the key id from somewhere you already trust: your statement of work first, [published-keys.json](published-keys.json) or [closuredrill.com/.well-known/act-keys.json](https://closuredrill.com/.well-known/act-keys.json) second. Today's production key id is:

   ```
   cQI5ZY5jcyUAusX77Ymt7oZBvjTGNyLLx1XV1I1ipFw
   ```

3. Get the engagement id and authority epoch (the grant that was revoked) from your contract or change ticket.

4. Run it:

   ```bash
   python verify_closure_receipt.py PATH/TO/PACK \
     --expect-kid cQI5ZY5jcyUAusX77Ymt7oZBvjTGNyLLx1XV1I1ipFw \
     --expect-engagement ENGAGEMENT_ID \
     --expect-epoch EPOCH \
     --require-closed
   ```

Every check prints `PASS` or `FAIL`. The last line is the verdict.

| Exit code | Meaning |
|---|---|
| `0` | Verified. With `--require-closed`, the status is also `CLOSED` |
| `2` | Not verified. Treat the pack as no evidence at all |
| `3` | Verified, but the status is not `CLOSED` (only with `--require-closed`) |

`PARTIAL`, `FAILED` and `UNKNOWN` must never be read as `CLOSED`. That's also why `--require-closed` exists: put it in a pipeline and anything less than a clean closure stops the line.

### Why use this copy and not the one in the pack

Every pack carries its own `verify_closure_receipt.py`, which is handy when you're offline. But a verifier that arrives with the evidence it checks is grading its own homework: someone who forges a pack can also ship a verifier that passes it. Running the copy from this repository removes that loop.

Then check the pack's copy is a released verifier: its SHA-256 should appear in the table below. The receipt seals the SHA-256 of the verifier the drill used, in `x_act.verifier_sha256`, and the verifier compares it for you (the `bundled verifier` check). You can also compare by hand:

```bash
sha256sum verify_closure_receipt.py PATH/TO/PACK/verify_closure_receipt.py   # macOS: shasum -a 256
```

Verifier versions in this repository:

| Toolkit version | Receipt profile | Verifier SHA-256 |
|---|---|---|
| 0.2.4 | `act-closure-receipt/0.3` | `cc3c7db795fbf066a592f18aa1ca2ff762a5219f3626d9a051dfe254a996f758` |
| 0.2.5 | `act-closure-receipt/0.3` | `c3645133fd0c9deb829e4beec03bae072cfebd507804959f3a72c3bd485dcb56` |
| 0.3.0 | `act-closure-receipt/0.4` | `e529336e187a37fd79307941948d7c2a279a16db70546d001cc9b970c7111c79` |

The copy at the top of this repository is the newest. It checks profile 0.4 packs (toolkit 0.3.0) and profile 0.3 packs (toolkit 0.2.4 and 0.2.5), with a few stricter rules (see [SPEC.md](SPEC.md)). A 0.3 pack gets exactly the receipt it got before. The `contained` and `leaky` samples below were made by 0.2.4 and pass it.

A pack made by another toolkit version may carry a different verifier. The verifier tells you when a receipt uses a profile it doesn't check; use the matching tagged version from this repository.

## Try it on the samples

[`samples/`](samples/) holds three packs from the built-in demo, which drills a fake vendor running on one machine:

- `samples/contained`: the kill switch disables the agent everywhere. Status `CLOSED`.
- `samples/leaky`: only the access token is revoked, one sink never checks revocation, and the issuer keeps minting new tokens. Status `FAILED`.
- `samples/leaky-exchange`: the kill switch works on the agent's own token, but a token the agent swapped for it (RFC 8693 token exchange) before revocation keeps working. Status `FAILED`, with only `tickets-api-exchanged` unresolved. Made by toolkit 0.3.0 (receipt profile 0.4), signed with its own demo key: see [samples/README.md](samples/README.md).

They're signed with a throwaway demo key, not the production key. Its private half was deleted after signing, so nobody can sign another pack with it.

```bash
python verify_closure_receipt.py samples/contained \
  --expect-kid TXniEEsE5ekUs7kPHaOzbCKkmBOAxYZWoKf8DPl4xkw \
  --expect-engagement DEMO-CONTAINED --expect-epoch demo-grant-contained \
  --require-closed
# RESULT: receipt verified. Closure status: CLOSED   (exit 0)

python verify_closure_receipt.py samples/leaky \
  --expect-kid TXniEEsE5ekUs7kPHaOzbCKkmBOAxYZWoKf8DPl4xkw \
  --expect-engagement DEMO-LEAKY --expect-epoch demo-grant-leaky \
  --require-closed
# RESULT: receipt verified. Closure status: FAILED   (exit 3)

python verify_closure_receipt.py samples/leaky-exchange \
  --expect-kid kZSEaES8OdMGwxCQbMloDl-y-cq2_BpAktc_JLm_l8Q \
  --expect-engagement DEMO-LEAKY-EXCHANGE --expect-epoch demo-grant-leaky-exchange \
  --require-closed
# RESULT: receipt verified. Closure status: FAILED   (exit 3)
```

Then break something on purpose. Change one character in `samples/contained/report.md` and run the first command again: the `pack files` check fails and the exit code is 2. Change an `"outcome"` in `evidence.jsonl` and the chain breaks. Put the files back with `git checkout samples/`.

Open `report.html` in either sample to see what a customer receives.

## What a verified pack proves, and what it doesn't

It proves that, for each authority path in the declared plan:

- the old credential worked before revocation (so a later refusal means something),
- it then started being refused before the deadline and stayed refused for the whole soak period,
- a second credential that was not revoked kept working on the same system at the same time (when the plan declares one), so the system wasn't simply refusing everyone,

and that the issuer refused to mint a new token for the agent, that nothing in the pack changed after signing, that the status follows from the evidence, and that the key you pinned signed it.

It does not prove:

- **That the evidence is true.** The tester runs the probes and writes the log. You're trusting the tester the way you trust any penetration test report. What the pack removes is the need to trust their summary, their editing and their arithmetic.
- **Anything about paths nobody declared.** Read the path list in the report, not just the status. The receipt lists `undeclared_paths` under `coverage.excludes` for this reason.
- **That queued or delegated work stops.** Jobs the agent scheduled before revocation, retries and child agents are out of scope (`pending_operations`). From receipt profile 0.4 a drill can mint delegated credentials before revocation (an exchanged token, an API key the agent creates) and probe them like any other path, but only the ones the plan declares. `coverage.derived_credentials` lists them, and `derived_credentials_unprobed` in `coverage.excludes` means something was minted that no probe checked.
- **Compliance with a standard.** State names follow [draft-watts-oauth-agent-revocation-closure](https://datatracker.ietf.org/doc/draft-watts-oauth-agent-revocation-closure/), an individual Internet-Draft, not a standard. The receipt format is this toolkit's own profile, described in [SPEC.md](SPEC.md).

Always read `coverage.excludes` in `receipt.json`. It lists what that particular drill did not cover, such as paths with no control credential.

## Writing your own verifier

You don't have to run this code at all. [SPEC.md](SPEC.md) describes every format and rule precisely enough to write an independent checker in any language, and the three samples give you known-good answers to test it against. If your implementation and this one disagree on a pack, please open an issue: one of them has a bug.

## Reporting a problem

Found a way to make a tampered or wrong pack pass? See [SECURITY.md](SECURITY.md). Everything else goes in GitHub issues.

## About

The Agent Containment Test is a fixed-fee revocation drill for AI agent vendors, run by David Cooper (CCIE #14019). See [closuredrill.com](https://closuredrill.com).

## License

[Apache License 2.0](LICENSE). Use, change and redistribute the verifier and the spec freely, including in your own tools. The license covers the code and documents here, not the Closure or Agent Containment Test names and artwork; see [NOTICE](NOTICE).

The verifier was first released inside evidence packs under narrower terms (run and copy unmodified). This repository's Apache 2.0 grant applies to every copy of the same file.
