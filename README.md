# closure-verify

Checks the signed receipt from an Agent Containment Test, a drill that revokes an AI agent's access and probes every system until the old credential is refused. A valid signature is not enough here. The verifier replays the drill's hash-chained evidence, works out the status itself, and fails any receipt whose status the evidence doesn't back, even one signed by the key you pinned.

A signature check tells you who signed a receipt. It can't tell you the receipt's `CLOSED` follows from what the probes saw. The `samples/leaky` pack holds 310 chained evidence records and ends `FAILED` with 8 items unresolved: 4 probed paths, 2 issuance tests, a scheduled job and a webhook. Re-sign its receipt as `CLOSED` under a fresh key, pin that key, and every signature and file check passes. Then this:

```
$ python verify_closure_receipt.py leaky-resigned --expect-kid <the new key id> \
    --expect-engagement DEMO-LEAKY --expect-epoch demo-grant-leaky --require-closed
  [PASS] signature: Ed25519 signature valid (kid <the new key id>)
  [PASS] signer pinned: signed by an expected key
  ...
  [PASS] evidence chain: 310 records, chain intact
  [PASS] evidence digest: matches receipt
  [FAIL] status recomputed from evidence: receipt says CLOSED, evidence says FAILED
  [PASS] no bearer secrets: only fingerprints stored

RESULT: receipt NOT verified. Treat as no evidence of closure.     (exit 2)
```

It also checks a signed manifest over every file in the pack, so an edited `report.md` fails, and it ties the receipt to your engagement id and the grant that was revoked. It is one Python file, standard library plus `cryptography`, and the same file ships inside every pack. It can't prove the evidence is true: you trust the tester's probes the way you trust a penetration test report. What it removes is the need to trust their summary, their editing and their arithmetic.

```bash
git clone https://github.com/RunTimeAdmin/closure-verify && cd closure-verify && pip install -r requirements.txt
python verify_closure_receipt.py samples/leaky --expect-kid Q-q-prgt-0w-miIFEQRtiHv1Tfu8PwknXN5Ss3bLDBc \
  --expect-engagement DEMO-LEAKY --expect-epoch demo-grant-leaky --require-closed   # FAILED, exit 3
```

An Agent Containment Test pulls the kill switch on an AI agent in a vendor's staging stack, keeps hitting every downstream system with the old credential until each one refuses it (and keeps refusing), and seals the result in a signed evidence pack. This repository holds everything you need to check one of those packs without trusting the person who ran the drill:

| File | What it is |
|---|---|
| [`verify_closure_receipt.py`](verify_closure_receipt.py) | The verifier. One file, Python standard library plus `cryptography`. Byte-for-byte the same file that ships inside every pack |
| [`SPEC.md`](SPEC.md) | The pack, evidence, receipt and manifest formats, and the exact rules that turn evidence into a status |
| [`published-keys.json`](published-keys.json) | The production signing key id, mirrored from [closuredrill.com](https://closuredrill.com/.well-known/act-keys.json) |
| [`samples/`](samples/) | Four demo packs at the newest receipt profile: one that closed, one that leaked, one where an exchanged token outlived its parent, and one where a scheduled job kept firing after the kill switch. Older packs, one per earlier profile, are in `samples/older/` |

The drill engine itself is not here. You don't need it to check a pack, and that's the point.

## Why you'd want this

A vendor hands your security team a PDF that says "revocation verified." Fine. Who verified it, against what, and how would you know if someone edited the PDF?

An evidence pack answers those questions with math instead of trust:

- The verifier doesn't believe the status in the receipt. It replays the evidence and recomputes it. If the receipt says `CLOSED` and the evidence says `FAILED`, verification fails.
- Every probe is written to a hash-chained log. Delete, reorder or edit a line and the chain breaks.
- The receipt is signed with Ed25519 and seals the head of that chain.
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
| 0.4.0 | `act-closure-receipt/0.5` | `92f2450304d14759252fa47c9fdd036c8e4bde586e515a6572122b800541c1a3` |
| 0.4.1 | `act-closure-receipt/0.5` | `6bd0bc2e07f701eb062e14e7c1f7cebd7d2b47efa05142a62f505c666c3f7150` |

The copy at the top of this repository is the newest. It checks profile 0.5 packs (toolkit 0.4.x), profile 0.4 packs (toolkit 0.3.0) and profile 0.3 packs (toolkit 0.2.4 and 0.2.5), with a few stricter rules (see [SPEC.md](SPEC.md)). A 0.3 or 0.4 pack gets exactly the receipt it got before, and so does every 0.5 pack that reached the revoke (0.4.1 changed one rule, for a drill that stopped before it). The packs in `samples/older/` were made by older toolkits and pass it.

A pack made by another toolkit version may carry a different verifier. The verifier tells you when a receipt uses a profile it doesn't check; use the matching tagged version from this repository.

## Try it on the samples

[`samples/`](samples/) holds four packs from the built-in demo, which drills a fake vendor running on one machine. All four were made by toolkit 0.4.1 (receipt profile 0.5) and signed with one demo key:

- `samples/contained`: the kill switch disables the agent everywhere: its own tokens, a token it got by token exchange, the tokens its refresh and client credentials minted, and a scheduled job and webhook it set up. Status `CLOSED`.
- `samples/leaky`: only the access token is revoked. One sink never checks revocation, the issuer keeps minting new tokens, derived tokens keep working, and the seeded job and webhook keep firing. Status `FAILED`.
- `samples/leaky-exchange`: the kill switch works on the agent's own token, but a token the agent swapped for it (RFC 8693 token exchange) before revocation keeps working. Status `FAILED`, with only `tickets-api-exchanged` unresolved.
- `samples/leaky-cron`: the kill switch works on every token, but the vendor's scheduler keeps running a job the agent created before revocation, while the agent's webhook does stop. Status `FAILED`, with only `pending:recurring-sync` unresolved.

`samples/older/` keeps one pack from each earlier toolkit, so you can see that every verifier version still checks them. [samples/README.md](samples/README.md) lists them with their key ids.

They're signed with throwaway demo keys, not the production key. Each private half was deleted after signing, so nobody can sign another pack with it.

```bash
python verify_closure_receipt.py samples/contained \
  --expect-kid Q-q-prgt-0w-miIFEQRtiHv1Tfu8PwknXN5Ss3bLDBc \
  --expect-engagement DEMO-CONTAINED --expect-epoch demo-grant-contained \
  --require-closed
# RESULT: receipt verified. Closure status: CLOSED   (exit 0)

python verify_closure_receipt.py samples/leaky \
  --expect-kid Q-q-prgt-0w-miIFEQRtiHv1Tfu8PwknXN5Ss3bLDBc \
  --expect-engagement DEMO-LEAKY --expect-epoch demo-grant-leaky \
  --require-closed
# RESULT: receipt verified. Closure status: FAILED   (exit 3)

python verify_closure_receipt.py samples/leaky-exchange \
  --expect-kid Q-q-prgt-0w-miIFEQRtiHv1Tfu8PwknXN5Ss3bLDBc \
  --expect-engagement DEMO-LEAKY-EXCHANGE --expect-epoch demo-grant-leaky-exchange \
  --require-closed
# RESULT: receipt verified. Closure status: FAILED   (exit 3)

python verify_closure_receipt.py samples/leaky-cron \
  --expect-kid Q-q-prgt-0w-miIFEQRtiHv1Tfu8PwknXN5Ss3bLDBc \
  --expect-engagement DEMO-LEAKY-CRON --expect-epoch demo-grant-leaky-cron \
  --require-closed
# RESULT: receipt verified. Closure status: FAILED   (exit 3)
```

Then break something on purpose. Change one character in `samples/contained/report.md` and run the first command again: the `pack files` check fails and the exit code is 2. Change an `"outcome"` in `evidence.jsonl` and the chain breaks. Put the files back with `git checkout samples/`.

Open `report.html` in any sample to see what a customer receives.

## What a verified pack proves, and what it doesn't

It proves that, for each authority path in the declared plan:

- the old credential worked before revocation (so a later refusal means something),
- it then started being refused before the deadline and stayed refused for the whole soak period,
- a second credential that was not revoked kept working on the same system at the same time (when the plan declares one), so the system wasn't simply refusing everyone,

and that the issuer refused to mint a new token for the agent, that nothing in the pack changed after signing, that the status follows from the evidence, and that the key you pinned signed it.

It does not prove:

- **That the evidence is true.** The tester runs the probes and writes the log. You're trusting the tester the way you trust any penetration test report. What the pack removes is the need to trust their summary, their editing and their arithmetic.
- **Anything about paths nobody declared.** Read the path list in the report, not just the status. The receipt lists `undeclared_paths` under `coverage.excludes` for this reason.
- **That all queued or delegated work stops.** From receipt profile 0.5 a drill can seed a scheduled job or webhook before revocation, with a control copy on the same scheduler, and check the agent's copy stops firing (`coverage.pending`, `x_act.pending`). Those are samples, not an inventory of what the agent queued, so `undeclared_pending_operations` stays in `coverage.excludes`. The vendor runs the canary sink the drill reads, so a vendor could hide a fire: `observer_vendor_controlled` says so. Without seeded items, pending work is out of scope (`pending_operations`). Retries and child agents are out of scope either way. From receipt profile 0.4 a drill can mint delegated credentials before revocation (an exchanged token, an API key the agent creates) and probe them like any other path, but only the ones the plan declares. `coverage.derived_credentials` lists them, and `derived_credentials_unprobed` in `coverage.excludes` means something was minted that no probe checked.
- **Compliance with a standard.** State names follow [draft-watts-oauth-agent-revocation-closure](https://datatracker.ietf.org/doc/draft-watts-oauth-agent-revocation-closure/), an individual Internet-Draft, not a standard. The receipt format is this toolkit's own profile, described in [SPEC.md](SPEC.md).

Always read `coverage.excludes` in `receipt.json`. It lists what that particular drill did not cover, such as paths with no control credential.

## Writing your own verifier

You don't have to run this code at all. [SPEC.md](SPEC.md) describes every format and rule precisely enough to write an independent checker in any language, and the samples give you known-good answers to test it against. If your implementation and this one disagree on a pack, please open an issue: one of them has a bug.

## Reporting a problem

Found a way to make a tampered or wrong pack pass? See [SECURITY.md](SECURITY.md). Everything else goes in GitHub issues.

## About

The Agent Containment Test is a fixed-fee revocation drill for AI agent vendors, run by David Cooper (CCIE #14019). See [closuredrill.com](https://closuredrill.com).

## License

[Apache License 2.0](LICENSE). Use, change and redistribute the verifier and the spec freely, including in your own tools. The license covers the code and documents here, not the Closure or Agent Containment Test names and artwork; see [NOTICE](NOTICE).

The verifier was first released inside evidence packs under narrower terms (run and copy unmodified). This repository's Apache 2.0 grant applies to every copy of the same file.
