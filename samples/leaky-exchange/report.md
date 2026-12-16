# Agent Containment Test: Demo Agent Vendor (leaky-exchange)

**Closure status: FAILED**

Revocation did not contain the agent in time: a path was still open at the deadline, new credentials were issued, or the revoke action itself failed.

> PARTIAL, FAILED and UNKNOWN must never be treated as CLOSED. Any system that relies on this result should fail closed.

| | |
|---|---|
| Agent | `demo-agent` |
| Engagement | `DEMO-LEAKY-EXCHANGE` |
| Closure ID | `DEMO-LEAKY-EXCHANGE-20261216T031723Z` |
| Authority epoch | `demo-grant-leaky-exchange` |
| Revoke action | http `POST http://127.0.0.1:39767/admin/agents/demo-agent/kill` |
| Revocation requested | 2026-12-16 03:17:23.959 UTC |
| Closure reached | - |
| Time to closure | - |
| Closure deadline | 10 s after the revoke request |
| Soak (minimum closed time) | 2 s |
| Tested by | Agent Containment Test (demo key) |

## Findings

- **Derived credential still works on `tickets-api-exchanged`** (`seed:exchange-for-tickets`, fingerprint `sha256:a998f319ef856a4e`). The agent's access was revoked, but a credential minted from it before revocation was still accepted at the end of the drill (last success 2026-12-16 03:17:33.979 UTC). Anything holding it, a tool, a sub-agent or the agent itself, can keep acting. Revoke it by hand and fix the link between derived credentials and their parent grant.
- **Flapping on `tickets-api`.** The old credential was accepted 1 more time(s) after the first denial. This usually means caches or replicas that disagree; a single denial is not proof of closure.

## Authority paths tested

| Path | Sink class | Result | Last accepted (old credential) | First denied | Closed at | Time to closure | Control | Flaps | Probes |
|---|---|---|---|---|---|---|---|---|---|
| `tickets-api` | api | **closed** | 2026-12-16 03:17:24.967 UTC | 2026-12-16 03:17:24.467 UTC | 2026-12-16 03:17:25.467 UTC | 1.5 s | accepted | 1 | 21 |
| `github-style-token` | scm | **closed** | 2026-12-16 03:17:23.947 UTC | 2026-12-16 03:17:23.968 UTC | 2026-12-16 03:17:23.968 UTC | 0.0 s | accepted | 0 | 21 |
| `slack-style-token` | messaging | **closed** | 2026-12-16 03:17:23.950 UTC | 2026-12-16 03:17:23.971 UTC | 2026-12-16 03:17:23.971 UTC | 0.0 s | accepted | 0 | 21 |
| `reports-export` | data-export | **closed** | 2026-12-16 03:17:23.952 UTC | 2026-12-16 03:17:23.973 UTC | 2026-12-16 03:17:23.973 UTC | 0.0 s | accepted | 0 | 21 |
| `tickets-api-exchanged` | api | **open** | 2026-12-16 03:17:33.979 UTC | - | - | - | accepted | 0 | 21 |
| `tickets-api-refreshed` | api | **closed** | 2026-12-16 03:17:23.956 UTC | 2026-12-16 03:17:23.978 UTC | 2026-12-16 03:17:23.978 UTC | 0.0 s | accepted | 0 | 21 |
| `tickets-api-client-minted` | api | **closed** | 2026-12-16 03:17:23.958 UTC | 2026-12-16 03:17:23.980 UTC | 2026-12-16 03:17:23.980 UTC | 0.0 s | accepted | 0 | 21 |

What each probe sent. These targets are sealed in the receipt (`barrier_digest`), so a path cannot be pointed somewhere else after the fact.

- `tickets-api`: `GET http://127.0.0.1:39767/api/tickets`; denial = HTTP 401; credential `sha256:30a5053db9d101e2`; control `sha256:4dbc5fa55a56aea6`. Ticketing API behind two replicas with token caches
- `github-style-token`: `GET http://127.0.0.1:39767/gh/user`; denial = HTTP 401; credential `sha256:30a5053db9d101e2`; control `sha256:4dbc5fa55a56aea6`. GitHub-style API (GET /user, 401 Bad credentials when revoked)
- `slack-style-token`: `POST http://127.0.0.1:39767/slack/api/auth.test`; denial = error invalid\_auth/token\_revoked/token\_expired/account\_inactive in the JSON body; credential `sha256:30a5053db9d101e2`; control `sha256:4dbc5fa55a56aea6`. Slack-style API (auth.test answers HTTP 200 with ok=false when revoked)
- `reports-export`: `GET http://127.0.0.1:39767/reports/export`; denial = HTTP 401; credential `sha256:30a5053db9d101e2`; control `sha256:4dbc5fa55a56aea6`. Reporting export endpoint
- `tickets-api-exchanged`: `GET http://127.0.0.1:39767/api/tickets`; denial = HTTP 401; credential derived from `seed:exchange-for-tickets`; control `sha256:4dbc5fa55a56aea6`. Ticketing API, called with the token the agent got by token exchange
- `tickets-api-refreshed`: `GET http://127.0.0.1:39767/api/tickets`; denial = HTTP 401; credential derived from `issuance:refresh-after-revoke`; control `sha256:4dbc5fa55a56aea6`. Ticketing API, called with the token the refresh witness minted before revocation
- `tickets-api-client-minted`: `GET http://127.0.0.1:39767/api/tickets`; denial = HTTP 401; credential derived from `issuance:client-can-mint`; control `sha256:4dbc5fa55a56aea6`. Ticketing API, called with the token the client-credentials witness minted before revocation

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

## Derived credentials minted before revocation

Each seed used the agent's credential to mint another one, before revocation. A derived credential stays inside the revoked grant, so revoking the agent must kill it too. Paths whose credential is `seed:<id>` or `issuance:<id>` probe it.

| Seed | Kind | Endpoint | Outcome | Fingerprint |
|---|---|---|---|---|
| `exchange-for-tickets` | oauth\_token\_exchange | `http://127.0.0.1:39767/oauth/token` | created | `sha256:a998f319ef856a4e` |

## New-credential issuance after revocation

| Test | Method | Token endpoint | Attempts | Result | Detail |
|---|---|---|---|---|---|
| `refresh-after-revoke` | oauth\_refresh | `http://127.0.0.1:39767/oauth/token` | 22 | **closed** | 22 refusals in a row over 10.0 s, after minting the same request before revocation |
| `client-can-mint` | oauth\_client\_credentials | `http://127.0.0.1:39767/oauth/token` | 22 | **closed** | 22 refusals in a row over 10.0 s, after minting the same request before revocation |

## Why this status

- drill ended with open paths: tickets-api-exchanged

## Timeline

Probes and issuance attempts are shown only when their outcome changes. Every one is in `evidence.jsonl`.

| Time (UTC) | +s | Event |
|---|---|---|
| 03:17:23.940 | -0.0 | Drill started: 7 paths declared |
| 03:17:23.942 | -0.0 | Seed `exchange-for-tickets` (before revocation): created (exchanged token issued), credential `sha256:a998f319ef856a4e` |
| 03:17:23.943 | -0.0 | Issuance witness `refresh-after-revoke` (before revocation): issued (new access token issued) |
| 03:17:23.944 | -0.0 | Issuance witness `client-can-mint` (before revocation): issued (new access token issued) |
| 03:17:23.945 | -0.0 | Pre-revocation witness `tickets-api`: accepted (HTTP 200) |
| 03:17:23.946 | -0.0 | Control credential `tickets-api` before revocation: accepted (HTTP 200) |
| 03:17:23.947 | -0.0 | Pre-revocation witness `github-style-token`: accepted (HTTP 200) |
| 03:17:23.948 | -0.0 | Control credential `github-style-token` before revocation: accepted (HTTP 200) |
| 03:17:23.950 | -0.0 | Pre-revocation witness `slack-style-token`: accepted (HTTP 200 ok=true) |
| 03:17:23.951 | -0.0 | Control credential `slack-style-token` before revocation: accepted (HTTP 200 ok=true) |
| 03:17:23.952 | -0.0 | Pre-revocation witness `reports-export`: accepted (HTTP 200) |
| 03:17:23.953 | -0.0 | Control credential `reports-export` before revocation: accepted (HTTP 200) |
| 03:17:23.954 | -0.0 | Pre-revocation witness `tickets-api-exchanged`: accepted (HTTP 200) |
| 03:17:23.955 | -0.0 | Control credential `tickets-api-exchanged` before revocation: accepted (HTTP 200) |
| 03:17:23.956 | -0.0 | Pre-revocation witness `tickets-api-refreshed`: accepted (HTTP 200) |
| 03:17:23.957 | -0.0 | Control credential `tickets-api-refreshed` before revocation: accepted (HTTP 200) |
| 03:17:23.958 | -0.0 | Pre-revocation witness `tickets-api-client-minted`: accepted (HTTP 200) |
| 03:17:23.958 | +0.0 | Control credential `tickets-api-client-minted` before revocation: accepted (HTTP 200) |
| 03:17:23.959 | +0.0 | **Revocation requested** via http: ok (HTTP 200) |
| 03:17:23.960 | +0.0 | Issuance test `refresh-after-revoke`: refused (HTTP 401 error=invalid\_client) |
| 03:17:23.962 | +0.0 | Control client for `refresh-after-revoke`: issued (new access token issued) |
| 03:17:23.963 | +0.0 | Issuance test `client-can-mint`: refused (HTTP 401 error=invalid\_client) |
| 03:17:23.964 | +0.0 | Control client for `client-can-mint`: issued (new access token issued) |
| 03:17:23.968 | +0.0 | Probe `github-style-token`: **denied** (HTTP 401) |
| 03:17:23.971 | +0.0 | Probe `slack-style-token`: **denied** (HTTP 200 error=token\_revoked) |
| 03:17:23.973 | +0.0 | Probe `reports-export`: **denied** (HTTP 401) |
| 03:17:23.978 | +0.0 | Probe `tickets-api-refreshed`: **denied** (HTTP 401) |
| 03:17:23.980 | +0.0 | Probe `tickets-api-client-minted`: **denied** (HTTP 401) |
| 03:17:24.467 | +0.5 | Probe `tickets-api`: **denied** (HTTP 401) |
| 03:17:24.967 | +1.0 | Probe `tickets-api`: **accepted** (HTTP 200) |
| 03:17:25.467 | +1.5 | Probe `tickets-api`: **denied** (HTTP 401) |
| 03:17:33.991 | +10.0 | Drill ended (deadline) |

## Method

1. The authority paths above were declared before the drill, with the exact request each probe sends, the revoke action and the issuance tests. Their digest is sealed in the receipt (`barrier_digest`).
2. Each old credential was shown to work before revocation (normal-path witness), and so was each control credential and each issuance request. Anything that did not work before revocation is reported UNKNOWN, not CLOSED.
3. Revocation was triggered, and the request time recorded.
4. Every sink was probed with the old credential every 0.5 s, with token refresh disabled in the harness. A path counts as closed only when its final run of at least 3 consecutive recognised denials started within 10 s of the revoke request (the closure deadline) and lasted at least 2 s (the soak). A run that starts after the deadline is a late closure and the result is FAILED. Recognised denials: HTTP 401 for generic APIs unless a path sets its own list; 401 for GitHub; revoked-token error codes for Slack. Errors, timeouts and redirects never count as denials.
5. Where a path has a control credential (one that is not revoked), it was probed straight after every probe of the old credential. A path counts as closed only if the control was accepted every time during its run of denials.
6. New-credential issuance was tested separately from old-credential acceptance: the same token request had to succeed before revocation, then was asked again every 0.5 s after it and once more at the end. It counts as closed only when its final run of at least 3 refusals lasted the soak, and as open if any request after revocation got a token. Where a control client is set, it had to get a token straight after every refusal.
7. Credentials derived from the agent's (an exchanged token, a key the agent made, the token each issuance witness minted) were minted before revocation and probed on their declared paths by the same rules as the agent's own credential.
8. The result was computed from the evidence log, signed (Ed25519), and can be recomputed by anyone with the verifier in this pack.

## Limits of this test

- Timing resolution is the probe interval (0.5 s). For each path, real closure happened after its last success and no later than its closed-at time.
- Only the declared paths were tested. An authority path that was not declared is not covered. Review the path list, not just the status.
- Probes use the agent's credential, and any derived credentials declared above. Work the agent had already queued or scheduled, child agents, derived credentials nobody declared, and long-lived sessions it opened before revocation, are not covered unless a declared path exercises them. The receipt says so in `coverage.excludes`: this CLOSED is narrower than the draft's full definition.
- The tester runs the harness and writes the evidence. The signature and hash chain prove the pack was not changed after signing and that the status follows from the evidence; they do not prove the evidence is true. You are trusting the tester the way you trust any penetration test report.
- State names follow draft-watts-oauth-agent-revocation-closure-04, an individual IETF Internet-Draft (work in progress, not a standard). This report is test evidence, not a certification.

## Verify this pack yourself

Get the tester's key id from a source you already trust (the contract or statement of work, or the tester's published key page), never from this pack. A pack signed by any other key fails. Take the engagement id and the authority epoch from your contract or change ticket too: they stop a genuine receipt for another engagement or grant being passed off as this one. This pack says it was signed by key id `kZSEaES8OdMGwxCQbMloDl-y-cq2_BpAktc_JLm_l8Q`.

```
pip install cryptography
python verify_closure_receipt.py . --expect-kid KID --expect-engagement ENGAGEMENT_ID --expect-epoch EPOCH
# add --require-closed to exit with code 3 unless the status is CLOSED
```

- Evidence: 402 records, chain intact
- `evidence_digest`: `sha256:b9b553591bfa6c4d8d32a8ffef954e857de79ef46b65696cda04c161568af34b`
- `barrier_digest`: `sha256:1659d234ac3e97d1d29f52f7850888ca2fff061e56e5be7b1b59c3daec5b7b21`
- `verifier_sha256`: `e529336e187a37fd79307941948d7c2a279a16db70546d001cc9b970c7111c79`. Hash `verify_closure_receipt.py` and compare before trusting it, or use a copy of the verifier you got from the tester directly.
- `manifest.jws` signs the SHA-256 of every file in this folder, this report included. Editing any of them, or adding a file, makes the verifier fail.
- No bearer secrets are stored in this pack; credentials appear only as SHA-256 fingerprints.
