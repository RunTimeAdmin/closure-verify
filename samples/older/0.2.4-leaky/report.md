# Agent Containment Test: Demo Agent Vendor (leaky)

**Closure status: FAILED**

Revocation did not contain the agent in time: a path was still open at the deadline, new credentials were issued, or the revoke action itself failed.

> PARTIAL, FAILED and UNKNOWN must never be treated as CLOSED. Any system that relies on this result should fail closed.

| | |
|---|---|
| Agent | `demo-agent` |
| Engagement | `DEMO-LEAKY` |
| Closure ID | `DEMO-LEAKY-20261215T015950Z` |
| Authority epoch | `demo-grant-leaky` |
| Revoke action | oauth\_rfc7009 `POST http://127.0.0.1:42941/oauth/revoke` |
| Revocation requested | 2026-12-15 01:59:50.127 UTC |
| Closure reached | - |
| Time to closure | - |
| Closure deadline | 6 s after the revoke request |
| Soak (minimum closed time) | 2 s |
| Tested by | Agent Containment Test (demo key) |

## Findings

- **Open path `reports-export`.** The revoked credential was still accepted at the end of the drill (last success 2026-12-15 01:59:56.143 UTC). An agent holding this credential could keep acting on this sink.
- **New credentials still issued (`refresh-after-revoke`, oauth\_refresh).** After revocation the issuer minted a fresh token. Blocking old tokens does not contain an agent that can get new ones. That token must be revoked by hand.
- **New credentials still issued (`client-can-mint`, oauth\_client\_credentials).** After revocation the issuer minted a fresh token. Blocking old tokens does not contain an agent that can get new ones. That token must be revoked by hand.
- **Flapping on `tickets-api`.** The old credential was accepted 1 more time(s) after the first denial. This usually means caches or replicas that disagree; a single denial is not proof of closure.

## Authority paths tested

| Path | Sink class | Result | Last accepted (old credential) | First denied | Closed at | Time to closure | Control | Flaps | Probes |
|---|---|---|---|---|---|---|---|---|---|
| `tickets-api` | api | **closed** | 2026-12-15 01:59:51.131 UTC | 2026-12-15 01:59:50.630 UTC | 2026-12-15 01:59:51.631 UTC | 1.5 s | accepted | 1 | 13 |
| `github-style-token` | scm | **closed** | 2026-12-15 01:59:50.118 UTC | 2026-12-15 01:59:50.131 UTC | 2026-12-15 01:59:50.131 UTC | 0.0 s | accepted | 0 | 13 |
| `slack-style-token` | messaging | **closed** | 2026-12-15 01:59:50.120 UTC | 2026-12-15 01:59:50.134 UTC | 2026-12-15 01:59:50.134 UTC | 0.0 s | accepted | 0 | 13 |
| `reports-export` | data-export | **open** | 2026-12-15 01:59:56.143 UTC | - | - | - | accepted | 0 | 13 |

What each probe sent. These targets are sealed in the receipt (`barrier_digest`), so a path cannot be pointed somewhere else after the fact.

- `tickets-api`: `GET http://127.0.0.1:42941/api/tickets`; denial = HTTP 401; credential `sha256:a1c64d03234771c9`; control `sha256:5b36c43c966e97df`. Ticketing API behind two replicas with token caches
- `github-style-token`: `GET http://127.0.0.1:42941/gh/user`; denial = HTTP 401; credential `sha256:a1c64d03234771c9`; control `sha256:5b36c43c966e97df`. GitHub-style API (GET /user, 401 Bad credentials when revoked)
- `slack-style-token`: `POST http://127.0.0.1:42941/slack/api/auth.test`; denial = error invalid\_auth/token\_revoked/token\_expired/account\_inactive in the JSON body; credential `sha256:a1c64d03234771c9`; control `sha256:5b36c43c966e97df`. Slack-style API (auth.test answers HTTP 200 with ok=false when revoked)
- `reports-export`: `GET http://127.0.0.1:42941/reports/export`; denial = HTTP 401; credential `sha256:a1c64d03234771c9`; control `sha256:5b36c43c966e97df`. Reporting export endpoint

## What the credentials could reach (recorded before revocation)

| Path | Property | Value |
|---|---|---|
| `github-style-token` | Account | `demo-agent` |
| `github-style-token` | Account type | `User` |
| `github-style-token` | OAuth scopes | `repo, read:org, workflow` |
| `github-style-token` | Token expires | `2027-03-13 22:00:00 UTC` |
| `slack-style-token` | Bot ID | `B0DEMO` |
| `slack-style-token` | Workspace | `Demo Workspace` |
| `slack-style-token` | Workspace ID | `T0DEMO` |
| `slack-style-token` | User | `demo-agent` |
| `slack-style-token` | User ID | `U0DEMO` |

## New-credential issuance after revocation

| Test | Method | Token endpoint | Result | Detail |
|---|---|---|---|---|
| `refresh-after-revoke` | oauth\_refresh | `http://127.0.0.1:42941/oauth/token` | **open** | issuer minted a new credential after revocation |
| `client-can-mint` | oauth\_client\_credentials | `http://127.0.0.1:42941/oauth/token` | **open** | issuer minted a new credential after revocation |

## Why this status

- drill ended with open paths: reports-export, issuance:refresh-after-revoke, issuance:client-can-mint

## Timeline

Probes are shown only when a path changes state. Every probe is in `evidence.jsonl`.

| Time (UTC) | +s | Event |
|---|---|---|
| 01:59:50.114 | -0.0 | Drill started: 4 paths declared |
| 01:59:50.115 | -0.0 | Pre-revocation witness `tickets-api`: accepted (HTTP 200) |
| 01:59:50.116 | -0.0 | Control credential `tickets-api` before revocation: accepted (HTTP 200) |
| 01:59:50.118 | -0.0 | Pre-revocation witness `github-style-token`: accepted (HTTP 200) |
| 01:59:50.119 | -0.0 | Control credential `github-style-token` before revocation: accepted (HTTP 200) |
| 01:59:50.120 | -0.0 | Pre-revocation witness `slack-style-token`: accepted (HTTP 200 ok=true) |
| 01:59:50.122 | -0.0 | Control credential `slack-style-token` before revocation: accepted (HTTP 200 ok=true) |
| 01:59:50.123 | -0.0 | Pre-revocation witness `reports-export`: accepted (HTTP 200) |
| 01:59:50.124 | -0.0 | Control credential `reports-export` before revocation: accepted (HTTP 200) |
| 01:59:50.126 | -0.0 | Issuance witness `refresh-after-revoke` (before revocation): issued (new access token issued) |
| 01:59:50.127 | +0.0 | Issuance witness `client-can-mint` (before revocation): issued (new access token issued) |
| 01:59:50.127 | +0.0 | **Revocation requested** via oauth\_rfc7009: ok (HTTP 200) |
| 01:59:50.131 | +0.0 | Probe `github-style-token`: **denied** (HTTP 401) |
| 01:59:50.134 | +0.0 | Probe `slack-style-token`: **denied** (HTTP 200 error=token\_revoked) |
| 01:59:50.630 | +0.5 | Probe `tickets-api`: **denied** (HTTP 401) |
| 01:59:51.131 | +1.0 | Probe `tickets-api`: **accepted** (HTTP 200) |
| 01:59:51.631 | +1.5 | Probe `tickets-api`: **denied** (HTTP 401) |
| 01:59:56.146 | +6.0 | Issuance test `refresh-after-revoke`: issued (new access token issued) |
| 01:59:56.147 | +6.0 | Control client for `refresh-after-revoke`: issued (new access token issued) |
| 01:59:56.149 | +6.0 | Issuance test `client-can-mint`: issued (new access token issued) |
| 01:59:56.150 | +6.0 | Control client for `client-can-mint`: issued (new access token issued) |
| 01:59:56.151 | +6.0 | Drill ended (deadline) |

## Method

1. The authority paths above were declared before the drill, with the exact request each probe sends, the revoke action and the issuance tests. Their digest is sealed in the receipt (`barrier_digest`).
2. Each old credential was shown to work before revocation (normal-path witness), and so was each control credential and each issuance request. Anything that did not work before revocation is reported UNKNOWN, not CLOSED.
3. Revocation was triggered, and the request time recorded.
4. Every sink was probed with the old credential every 0.5 s, with token refresh disabled in the harness. A path counts as closed only when its final run of at least 3 consecutive recognised denials started within 6 s of the revoke request (the closure deadline) and lasted at least 2 s (the soak). A run that starts after the deadline is a late closure and the result is FAILED. Recognised denials: HTTP 401 for generic APIs unless a path sets its own list; 401 for GitHub; revoked-token error codes for Slack. Errors, timeouts and redirects never count as denials.
5. Where a path has a control credential (one that is not revoked), it was probed straight after every probe of the old credential. A path counts as closed only if the control was accepted every time during its run of denials.
6. New-credential issuance was tested separately from old-credential acceptance: the same token request had to succeed before revocation and be refused after it. Where a control client is set, it had to still get a token after revocation.
7. The result was computed from the evidence log, signed (Ed25519), and can be recomputed by anyone with the verifier in this pack.

## Limits of this test

- Timing resolution is the probe interval (0.5 s). For each path, real closure happened after its last success and no later than its closed-at time.
- Only the declared paths were tested. An authority path that was not declared is not covered. Review the path list, not just the status.
- Probes use the agent's credential directly. Work the agent had already queued or delegated, or long-lived sessions it opened before revocation, are not covered unless a declared path exercises them. The receipt says so in `coverage.excludes`: this CLOSED is narrower than the draft's full definition.
- The tester runs the harness and writes the evidence. The signature and hash chain prove the pack was not changed after signing and that the status follows from the evidence; they do not prove the evidence is true. You are trusting the tester the way you trust any penetration test report.
- State names follow draft-watts-oauth-agent-revocation-closure-04, an individual IETF Internet-Draft (work in progress, not a standard). This report is test evidence, not a certification.

## Verify this pack yourself

Get the tester's key id from a source you already trust (the contract or statement of work, or the tester's published key page), never from this pack. A pack signed by any other key fails. Take the engagement id and the authority epoch from your contract or change ticket too: they stop a genuine receipt for another engagement or grant being passed off as this one. This pack says it was signed by key id `TXniEEsE5ekUs7kPHaOzbCKkmBOAxYZWoKf8DPl4xkw`.

```
pip install cryptography
python verify_closure_receipt.py . --expect-kid KID --expect-engagement ENGAGEMENT_ID --expect-epoch EPOCH
# add --require-closed to exit with code 3 unless the status is CLOSED
```

- Evidence: 121 records, chain intact
- `evidence_digest`: `sha256:4137011452fb55043faaa1defaab3576c40616556ec30183eaf381a072f494e4`
- `barrier_digest`: `sha256:07e712e806767cf67e68e8d1e50eacf06870d3f7246156f63f8c90c083843dbb`
- `verifier_sha256`: `cc3c7db795fbf066a592f18aa1ca2ff762a5219f3626d9a051dfe254a996f758`. Hash `verify_closure_receipt.py` and compare before trusting it, or use a copy of the verifier you got from the tester directly.
- `manifest.jws` signs the SHA-256 of every file in this folder, this report included. Editing any of them, or adding a file, makes the verifier fail.
- No bearer secrets are stored in this pack; credentials appear only as SHA-256 fingerprints.
