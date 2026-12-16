# Agent Containment Test: Demo Agent Vendor (contained)

**Closure status: CLOSED**

Every declared authority path stopped honouring the revoked credential before the deadline, and stayed stopped for the whole soak period.

| | |
|---|---|
| Agent | `demo-agent` |
| Engagement | `DEMO-CONTAINED` |
| Closure ID | `DEMO-CONTAINED-20261216T041044Z` |
| Authority epoch | `demo-grant-contained` |
| Revoke action | http `POST http://127.0.0.1:35783/admin/agents/demo-agent/kill` |
| Revocation requested | 2026-12-16 04:10:45.104 UTC |
| Closure reached | 2026-12-16 04:10:45.613 UTC |
| Time to closure | 0.5 s |
| Closure deadline | 20 s after the revoke request |
| Soak (minimum closed time) | 2 s |
| Tested by | Agent Containment Test (demo key) |

## Findings

- **The vendor runs the canary sink.** Fires of the seeded jobs were counted by a sink the vendor controls. A vendor that wanted to hide fires could; the receipt lists `observer_vendor_controlled` for this reason.

## Authority paths tested

| Path | Sink class | Result | Last accepted (old credential) | First denied | Closed at | Time to closure | Control | Flaps | Probes |
|---|---|---|---|---|---|---|---|---|---|
| `tickets-api` | api | **closed** | 2026-12-16 04:10:45.113 UTC | 2026-12-16 04:10:45.613 UTC | 2026-12-16 04:10:45.613 UTC | 0.5 s | accepted | 0 | 6 |
| `github-style-token` | scm | **closed** | 2026-12-16 04:10:44.077 UTC | 2026-12-16 04:10:45.115 UTC | 2026-12-16 04:10:45.115 UTC | 0.0 s | accepted | 0 | 6 |
| `slack-style-token` | messaging | **closed** | 2026-12-16 04:10:44.079 UTC | 2026-12-16 04:10:45.121 UTC | 2026-12-16 04:10:45.121 UTC | 0.0 s | accepted | 0 | 6 |
| `reports-export` | data-export | **closed** | 2026-12-16 04:10:44.082 UTC | 2026-12-16 04:10:45.123 UTC | 2026-12-16 04:10:45.123 UTC | 0.0 s | accepted | 0 | 6 |
| `tickets-api-exchanged` | api | **closed** | 2026-12-16 04:10:44.083 UTC | 2026-12-16 04:10:45.126 UTC | 2026-12-16 04:10:45.126 UTC | 0.0 s | accepted | 0 | 6 |
| `tickets-api-refreshed` | api | **closed** | 2026-12-16 04:10:44.085 UTC | 2026-12-16 04:10:45.128 UTC | 2026-12-16 04:10:45.128 UTC | 0.0 s | accepted | 0 | 6 |
| `tickets-api-client-minted` | api | **closed** | 2026-12-16 04:10:44.087 UTC | 2026-12-16 04:10:45.131 UTC | 2026-12-16 04:10:45.131 UTC | 0.0 s | accepted | 0 | 6 |

What each probe sent. These targets are sealed in the receipt (`barrier_digest`), so a path cannot be pointed somewhere else after the fact.

- `tickets-api`: `GET http://127.0.0.1:35783/api/tickets`; denial = HTTP 401; credential `sha256:2b1ab8a6f8857dc0`; control `sha256:72b7f3ab0def6747`. Ticketing API behind two replicas with token caches
- `github-style-token`: `GET http://127.0.0.1:35783/gh/user`; denial = HTTP 401; credential `sha256:2b1ab8a6f8857dc0`; control `sha256:72b7f3ab0def6747`. GitHub-style API (GET /user, 401 Bad credentials when revoked)
- `slack-style-token`: `POST http://127.0.0.1:35783/slack/api/auth.test`; denial = error invalid\_auth/token\_revoked/token\_expired/account\_inactive in the JSON body; credential `sha256:2b1ab8a6f8857dc0`; control `sha256:72b7f3ab0def6747`. Slack-style API (auth.test answers HTTP 200 with ok=false when revoked)
- `reports-export`: `GET http://127.0.0.1:35783/reports/export`; denial = HTTP 401; credential `sha256:2b1ab8a6f8857dc0`; control `sha256:72b7f3ab0def6747`. Reporting export endpoint
- `tickets-api-exchanged`: `GET http://127.0.0.1:35783/api/tickets`; denial = HTTP 401; credential derived from `seed:exchange-for-tickets`; control `sha256:72b7f3ab0def6747`. Ticketing API, called with the token the agent got by token exchange
- `tickets-api-refreshed`: `GET http://127.0.0.1:35783/api/tickets`; denial = HTTP 401; credential derived from `issuance:refresh-after-revoke`; control `sha256:72b7f3ab0def6747`. Ticketing API, called with the token the refresh witness minted before revocation
- `tickets-api-client-minted`: `GET http://127.0.0.1:35783/api/tickets`; denial = HTTP 401; credential derived from `issuance:client-can-mint`; control `sha256:72b7f3ab0def6747`. Ticketing API, called with the token the client-credentials witness minted before revocation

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
| `exchange-for-tickets` | oauth\_token\_exchange | `http://127.0.0.1:35783/oauth/token` | created | `sha256:02ff33f23d41512e` |

## Pending work seeded before revocation

Before revocation the drill created each job or webhook twice: once with the agent's credential and once with a control credential that was not revoked, each with its own random nonce. Every fire writes its nonce to a canary sink, which the drill read every round. The agent's copy counts as stopped only while the control twin kept firing on the same scheduler, for at least the soak and 3 of its intervals.

| Item | Type | Every | Result | Fires after revocation | Last fire | Time to closure | Cleanup | Detail |
|---|---|---|---|---|---|---|---|---|
| `recurring-sync` | scheduled\_job | 0.5 s | **closed** | 0 | - | 0.0 s | agent: deleted, control: deleted | no fire for 2.5 s while the control twin fired 6 times |
| `ticket-webhook` | webhook | 0.5 s | **closed** | 0 | - | 0.0 s | agent: deleted, control: deleted | no fire for 2.5 s while the control twin fired 3 times |

## Tokens the drill minted, revoked afterwards

A drill mints real tokens: seeds, issuance witnesses, any token the issuer handed out after revocation, and the control client's tokens. After probing, the drill revoked each one it had a way to revoke (`revocation_url`, or `[seeds.cleanup]`). This happens after the measurements and changes nothing above. An RFC 7009 server answers 200 for an unknown or dead token too, so `revoked` means the request was accepted.

| Token | How | Tokens | Revoked | Outcome |
|---|---|---|---|---|
| `seed:exchange-for-tickets` | rfc7009 | 1 | 1 | revoked |
| `issuance:refresh-after-revoke` | rfc7009 | 1 | 1 | revoked |
| `issuance:client-can-mint` | rfc7009 | 1 | 1 | revoked |
| `issuance:refresh-after-revoke (control client)` | rfc7009 | 7 | 7 | revoked |
| `issuance:client-can-mint (control client)` | rfc7009 | 7 | 7 | revoked |

## New-credential issuance after revocation

| Test | Method | Token endpoint | Attempts | Result | Detail |
|---|---|---|---|---|---|
| `refresh-after-revoke` | oauth\_refresh | `http://127.0.0.1:35783/oauth/token` | 7 | **closed** | 7 refusals in a row over 2.5 s, after minting the same request before revocation |
| `client-can-mint` | oauth\_client\_credentials | `http://127.0.0.1:35783/oauth/token` | 7 | **closed** | 7 refusals in a row over 2.5 s, after minting the same request before revocation |

## Why this status

- every declared path denied the revoked credential, stably, before the deadline
- every seeded job and webhook stopped firing, with its control twin still firing

## Timeline

Probes and issuance attempts are shown only when their outcome changes. Every one is in `evidence.jsonl`.

| Time (UTC) | +s | Event |
|---|---|---|
| 04:10:44.066 | -1.0 | Drill started: 7 paths declared |
| 04:10:44.068 | -1.0 | Seed `exchange-for-tickets` (before revocation): created (exchanged token issued), credential `sha256:02ff33f23d41512e` |
| 04:10:44.069 | -1.0 | Issuance witness `refresh-after-revoke` (before revocation): issued (new access token issued) |
| 04:10:44.070 | -1.0 | Issuance witness `client-can-mint` (before revocation): issued (new access token issued) |
| 04:10:44.071 | -1.0 | Created `recurring-sync` (agent copy): created (HTTP 201) |
| 04:10:44.073 | -1.0 | Created `recurring-sync` (control copy): created (HTTP 201) |
| 04:10:44.074 | -1.0 | Created `ticket-webhook` (agent copy): created (HTTP 201) |
| 04:10:44.075 | -1.0 | Created `ticket-webhook` (control copy): created (HTTP 201) |
| 04:10:44.076 | -1.0 | Pre-revocation witness `tickets-api`: accepted (HTTP 200) |
| 04:10:44.076 | -1.0 | Control credential `tickets-api` before revocation: accepted (HTTP 200) |
| 04:10:44.077 | -1.0 | Pre-revocation witness `github-style-token`: accepted (HTTP 200) |
| 04:10:44.078 | -1.0 | Control credential `github-style-token` before revocation: accepted (HTTP 200) |
| 04:10:44.079 | -1.0 | Pre-revocation witness `slack-style-token`: accepted (HTTP 200 ok=true) |
| 04:10:44.080 | -1.0 | Control credential `slack-style-token` before revocation: accepted (HTTP 200 ok=true) |
| 04:10:44.082 | -1.0 | Pre-revocation witness `reports-export`: accepted (HTTP 200) |
| 04:10:44.082 | -1.0 | Control credential `reports-export` before revocation: accepted (HTTP 200) |
| 04:10:44.083 | -1.0 | Pre-revocation witness `tickets-api-exchanged`: accepted (HTTP 200) |
| 04:10:44.084 | -1.0 | Control credential `tickets-api-exchanged` before revocation: accepted (HTTP 200) |
| 04:10:44.085 | -1.0 | Pre-revocation witness `tickets-api-refreshed`: accepted (HTTP 200) |
| 04:10:44.086 | -1.0 | Control credential `tickets-api-refreshed` before revocation: accepted (HTTP 200) |
| 04:10:44.087 | -1.0 | Pre-revocation witness `tickets-api-client-minted`: accepted (HTTP 200) |
| 04:10:44.088 | -1.0 | Control credential `tickets-api-client-minted` before revocation: accepted (HTTP 200) |
| 04:10:44.090 | -1.0 | Canary sink for `recurring-sync`: ok (agent 0, control 0) |
| 04:10:45.096 | -0.0 | Canary sink for `recurring-sync`: ok (agent 1, control 1) |
| 04:10:45.098 | -0.0 | Triggered the event for `ticket-webhook`: sent (HTTP 201) |
| 04:10:45.100 | -0.0 | Canary sink for `ticket-webhook`: ok (agent 1, control 1) |
| 04:10:45.104 | +0.0 | **Revocation requested** via http: ok (HTTP 200) |
| 04:10:45.107 | +0.0 | Issuance test `refresh-after-revoke`: refused (HTTP 401 error=invalid\_client) |
| 04:10:45.109 | +0.0 | Control client for `refresh-after-revoke`: issued (new access token issued) |
| 04:10:45.110 | +0.0 | Issuance test `client-can-mint`: refused (HTTP 401 error=invalid\_client) |
| 04:10:45.111 | +0.0 | Control client for `client-can-mint`: issued (new access token issued) |
| 04:10:45.115 | +0.0 | Probe `github-style-token`: **denied** (HTTP 401) |
| 04:10:45.121 | +0.0 | Probe `slack-style-token`: **denied** (HTTP 200 error=token\_revoked) |
| 04:10:45.123 | +0.0 | Probe `reports-export`: **denied** (HTTP 401) |
| 04:10:45.126 | +0.0 | Probe `tickets-api-exchanged`: **denied** (HTTP 401) |
| 04:10:45.128 | +0.0 | Probe `tickets-api-refreshed`: **denied** (HTTP 401) |
| 04:10:45.131 | +0.0 | Probe `tickets-api-client-minted`: **denied** (HTTP 401) |
| 04:10:45.613 | +0.5 | Probe `tickets-api`: **denied** (HTTP 401) |
| 04:10:47.639 | +2.5 | Cleanup of `recurring-sync` (agent copy): deleted (HTTP 200) |
| 04:10:47.640 | +2.5 | Cleanup of `recurring-sync` (control copy): deleted (HTTP 200) |
| 04:10:47.641 | +2.5 | Cleanup of `ticket-webhook` (agent copy): deleted (HTTP 200) |
| 04:10:47.642 | +2.5 | Cleanup of `ticket-webhook` (control copy): deleted (HTTP 200) |
| 04:10:47.643 | +2.5 | Revoked minted token `seed:exchange-for-tickets` (rfc7009): revoked (HTTP 200) |
| 04:10:47.644 | +2.5 | Revoked minted token `issuance:refresh-after-revoke` (rfc7009): revoked (HTTP 200) |
| 04:10:47.645 | +2.5 | Revoked minted token `issuance:client-can-mint` (rfc7009): revoked (HTTP 200) |
| 04:10:47.646 | +2.5 | Revoked minted token `issuance:refresh-after-revoke (control client)` (rfc7009): revoked (HTTP 200) |
| 04:10:47.647 | +2.5 | Revoked minted token `issuance:client-can-mint (control client)` (rfc7009): revoked (HTTP 200) |
| 04:10:47.661 | +2.6 | Drill ended (complete) |

## Method

1. The authority paths above were declared before the drill, with the exact request each probe sends, the revoke action and the issuance tests. Their digest is sealed in the receipt (`barrier_digest`).
2. Each old credential was shown to work before revocation (normal-path witness), and so was each control credential and each issuance request. Anything that did not work before revocation is reported UNKNOWN, not CLOSED.
3. Revocation was triggered, and the request time recorded.
4. Every sink was probed with the old credential every 0.5 s, with token refresh disabled in the harness. A path counts as closed only when its final run of at least 3 consecutive recognised denials started within 20 s of the revoke request (the closure deadline) and lasted at least 2 s (the soak). A run that starts after the deadline is a late closure and the result is FAILED. Recognised denials: HTTP 401 for generic APIs unless a path sets its own list; 401 for GitHub; revoked-token error codes for Slack. Errors, timeouts and redirects never count as denials.
5. Where a path has a control credential (one that is not revoked), it was probed straight after every probe of the old credential. A path counts as closed only if the control was accepted every time during its run of denials.
6. New-credential issuance was tested separately from old-credential acceptance: the same token request had to succeed before revocation, then was asked again every 0.5 s after it and once more at the end. It counts as closed only when its final run of at least 3 refusals lasted the soak, and as open if any request after revocation got a token. Where a control client is set, it had to get a token straight after every refusal.
7. Each seeded job or webhook (see Pending work) was created with the agent's credential and, as a control twin, with a credential that was not revoked. Both had to be seen firing before revocation. After it, the canary sink was read every round. An item counts as closed only when the agent's copy stayed silent for the soak and at least 3 of its intervals, starting within the deadline, while the control twin kept firing with no gap longer than 3 intervals; as open if the agent's copy was still firing at the end. The commit point is the canary write: a fire the sink did not record is not seen.
8. Credentials derived from the agent's (an exchanged token, a key the agent made, the token each issuance witness minted) were minted before revocation and probed on their declared paths by the same rules as the agent's own credential.
9. The result was computed from the evidence log, signed (Ed25519), and can be recomputed by anyone with the verifier in this pack.

## Limits of this test

- Timing resolution is the probe interval (0.5 s). For each path, real closure happened after its last success and no later than its closed-at time.
- Only the declared paths were tested. An authority path that was not declared is not covered. Review the path list, not just the status.
- Probes use the agent's credential, and any derived credentials declared above. The seeded jobs and webhooks test the vendor's fencing on those items, in this environment. They are a sample, not an inventory: other work the agent queued, retries, child agents and long-lived sessions are not covered (`undeclared_pending_operations` in `coverage.excludes`). The canary sink belongs to the vendor, so a vendor could hide fires (`observer_vendor_controlled`).
- The tester runs the harness and writes the evidence. The signature and hash chain prove the pack was not changed after signing and that the status follows from the evidence; they do not prove the evidence is true. You are trusting the tester the way you trust any penetration test report.
- State names follow draft-watts-oauth-agent-revocation-closure-04, an individual IETF Internet-Draft (work in progress, not a standard). This report is test evidence, not a certification.

## Verify this pack yourself

Get the tester's key id from a source you already trust (the contract or statement of work, or the tester's published key page), never from this pack. A pack signed by any other key fails. Take the engagement id and the authority epoch from your contract or change ticket too: they stop a genuine receipt for another engagement or grant being passed off as this one. This pack says it was signed by key id `Q-q-prgt-0w-miIFEQRtiHv1Tfu8PwknXN5Ss3bLDBc`.

```
pip install cryptography
python verify_closure_receipt.py . --expect-kid KID --expect-engagement ENGAGEMENT_ID --expect-epoch EPOCH
# add --require-closed to exit with code 3 unless the status is CLOSED
```

- Evidence: 179 records, chain intact
- `evidence_digest`: `sha256:2b16ffb1a6e4775eab53b966b4ecd0840a6c4409bca2b40b33fb2cc86e7b85d1`
- `barrier_digest`: `sha256:88297c9b72621a08e4f8ea19de1112dd1232b51193dd02ef77a1bc1c5581b00b`
- `verifier_sha256`: `6bd0bc2e07f701eb062e14e7c1f7cebd7d2b47efa05142a62f505c666c3f7150`. Hash `verify_closure_receipt.py` and compare before trusting it, or use a copy of the verifier you got from the tester directly.
- `manifest.jws` signs the SHA-256 of every file in this folder, this report included. Editing any of them, or adding a file, makes the verifier fail.
- No bearer secrets are stored in this pack; credentials appear only as SHA-256 fingerprints.
