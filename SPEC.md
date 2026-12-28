# Evidence pack format

Receipt profiles `act-closure-receipt/0.5` (Agent Containment Test toolkit 0.4.0 and 0.4.1), `act-closure-receipt/0.4` (toolkit 0.3.0) and `act-closure-receipt/0.3` (toolkit 0.2.4 and 0.2.5), manifest profile `act-pack-manifest/0.1`. The 0.2.5 verifier adds the stricter checks marked *(0.2.5)* below; every genuine 0.2.4 pack passes them. Rules marked *(0.4)* apply to profile 0.4 and 0.5 evidence, and rules marked *(0.5)* only to profile 0.5. Rules marked *(0.4.1)* are new in the 0.4.1 verifier: they change the result only for a 0.5 drill that stopped before its revoke request, which the 0.4.0 verifier called `PARTIAL` and 0.4.1 calls `UNKNOWN`. The 0.4.x verifiers check all three profiles, and a 0.3 or 0.4 pack gets exactly the receipt it got before.

Profile 0.4 adds **derived credentials**: tokens the agent's grant can mint, such as an RFC 8693 exchanged token or an API key the agent created. The drill mints one before revocation and probes it like any other path. It also asks the issuer for a new token again and again after revocation, instead of once.

Profile 0.5 adds **pending work**: a scheduled job or webhook the agent set up before revocation. The drill creates each one twice before revocation, with the agent's credential and with a control credential it doesn't revoke. Each copy carries its own random nonce, and every time a copy fires it records its nonce at a canary sink. The drill reads the sink's fire counts throughout. The agent's copy must stop firing while the control copy keeps firing on the same scheduler. In this profile the vendor runs the sink, and the receipt says so.

This document describes what's in an evidence pack and how to check it. [`verify_closure_receipt.py`](verify_closure_receipt.py) is the reference implementation: where this text and the code disagree, the code decides what the toolkit actually did, and the disagreement is a bug worth reporting.

The `act` prefix in field names, file names and profile strings is historical (the toolkit's command used to be `act`). It is kept so older packs keep verifying.

## 1. Conventions

- **Canonical JSON**: UTF-8, object keys sorted, no whitespace between tokens (`separators=(",", ":")`), non-ASCII characters written as themselves, not `\u` escapes. Everything hashed or signed below is canonical JSON unless stated otherwise.
- **base64url** is RFC 4648 section 5 without padding, and must be canonical: no `=`, whitespace or characters outside the alphabet, and no unused trailing bits set. *(0.2.5)*
- **SHA-256** values are lowercase hex. Where a field holds a digest it is written `sha256:<64 hex>`.
- **base64url** is RFC 4648 section 5 without padding.
- **Timestamps** (`t`) are UTC ISO 8601 with milliseconds, for example `2026-12-15T01:59:46.077Z`. They are for people. Ordering always comes from `seq`, and elapsed time from `monotonic_ms` when present (section 3).
- **Credential fingerprints** are `sha256:` plus the first 16 hex characters of SHA-256 over the raw credential. Packs never hold a bearer secret, only its fingerprint.

## 2. Pack layout

A pack is one flat folder.

| File | Required | Purpose |
|---|---|---|
| `evidence.jsonl` | yes | Hash-chained evidence log (section 3) |
| `receipt.jws` | yes | Signed closure receipt, compact JWS (section 5) |
| `public_key.jwk` | yes | Public key that signed the receipt and manifest. Convenience only: it proves nothing about who signed |
| `manifest.jws` | yes | Signed list of every other file's SHA-256 (section 6) |
| `receipt.json` | no | The receipt payload, pretty-printed, for reading |
| `report.html`, `report.md` | no | Human report, rendered from the receipt |
| `verify_closure_receipt.py` | no | Copy of the verifier the drill used |

Every file in the folder except `manifest.jws` must be listed in the manifest. Sub-folders and symbolic links are not allowed. The only files ignored are operating system clutter: `.DS_Store`, `Thumbs.db` and `desktop.ini`.

## 3. Evidence log

`evidence.jsonl` holds one JSON object per line. Blank lines are skipped.

### 3.1 Chain

Every record has these fields:

| Field | Meaning |
|---|---|
| `seq` | Position in the log, starting at 0, no gaps |
| `t` | Wall-clock time the record was written |
| `type` | Record type (section 3.2) |
| `monotonic_ms` | Milliseconds since the log was opened, from a monotonic clock. Present in packs from toolkit 0.2.4 on |
| `prev` | `hash` of the record before, or 64 zeros for record 0 |
| `hash` | SHA-256 of the canonical JSON of the record without its `hash` field |

A log is intact when, for every record `i`: `seq == i`, `prev` equals the previous record's `hash` (zeros for `i == 0`), and `hash` matches the recomputation. The `hash` of the last record is the **head**.

### 3.2 Record types

Fields beyond the chain fields, by type. `outcome` values are listed per type; anything else counts as not conclusive.

**`drill_start`** (record 0), the declared test plan:

| Field | Meaning |
|---|---|
| `closure_id` | Unique id of this drill |
| `engagement_id`, `customer`, `agent_id` | Who and what was tested |
| `authority_epoch` | The grant that was revoked |
| `profile` | *(0.4)* The receipt profile this evidence follows, `act-closure-receipt/0.4` or *(0.5)* `act-closure-receipt/0.5`. Absent in 0.3 evidence, which is how a verifier tells them apart |
| `policy_id` | Rule set name, `act-default-v0` |
| `params` | Drill rules: `deadline_seconds`, `min_closed_seconds` (soak), `stability_probes`, `probe_interval_seconds`, `denied_statuses`, and *(0.4)* `issuance_interval_seconds` (how often the issuer is asked again during probing) |
| `paths` | Declared authority paths. Each has `path_id`, `sink_class`, `type`, `credential` (a label), `credential_fp`, optional `control_credential` and `control_credential_fp`, `probe` (false = declared in scope but not tested), `description`, and `target`: what the probe sends (method, URL and its SHA-256, header names and a digest of their values, which status codes or response fields count as a denial). *(0.4)* A path may instead carry `derived_from`, either `seed:<seed_id>` or `issuance:<test_id>`: it probes the credential that seed or issuance witness minted, and its `credential_fp` is `null` because nobody knows the fingerprint until the token exists |
| `issuance_tests` | Declared new-token tests. Each has `test_id`, `method` (`oauth_refresh` or `oauth_client_credentials`), `control` (whether a second, unrevoked client is tested too) and `target` (token endpoint and grant type) |
| `seeds` | *(0.4)* How each derived credential is minted. Each has `seed_id`, `type` (`oauth_token_exchange` or `http`), `description`, the request it sends (method, URL and its SHA-256, grant type, audience or resource, or for `http` the header names, a digest of header and body values and the `token_field` the new credential is read from), and the credential it is minted from with that credential's fingerprint |
| `pending` | *(0.5)* The seeded jobs and webhooks. Each has `pending_id`, `type` (`scheduled_job` or `webhook`), `description`, `probe`, `interval_seconds` (how often it fires), `credential` and `credential_fp` (the agent's, used to create it), `control_credential` and `control_credential_fp` (used to create the twin), `observer` (who runs the canary sink: `vendor_sink`), `nonce_fp` and `control_nonce_fp` (fingerprints of the two nonces), and the requests it sends: `create`, `observe`, optional `trigger` (webhooks) and optional `cleanup`, each with method, URL template and its SHA-256, auth style, the credential label, header names, a digest of header and body values, and `id_field` or `count_field` where used |
| `revoker` | The revoke action and its target |
| `egress` | How the harness reached the network |
| `verifier_sha256` | SHA-256 of the verifier file the drill used |

**`preflight`**, **`control_preflight`**: before revocation, one request on a path with the agent's credential and, if declared, the control credential. Fields `path_id`, `credential_fp`, `outcome` (`accepted`, `denied`, `error`), `http_status`, `detail`, `latency_ms`.

**`seed`** *(0.4)*: before revocation, one minting request per seed. Fields `seed_id`, `kind`, `outcome` (`created` when a credential came back, anything else is a failed seed), `http_status`, `detail`, and `new_credential_fp` when one was minted. The raw credential is never written.

**`issuance_preflight`**: before revocation, the same issuance request that will be retried afterwards. Fields `test_id`, `method`, `outcome` (`issued`, `refused`, `error`), `http_status`, `detail`, and `new_credential_fp` if a token was minted.

**`revoke_request`**: the revocation itself. Fields `revoker`, `outcome` (`ok` or not), `http_status`, `detail`.

**`probe`**, **`control`**: after revocation, a probe with the revoked credential, followed immediately by one with the control credential when the path has one. Same fields as `preflight`.

**`issuance_test`**, **`issuance_control`**: after revocation, the issuance request with the agent's client, then with the control client. Same fields as `issuance_preflight`. In 0.3 this happens once, after probing ends. *(0.4)* It happens every `issuance_interval_seconds` while paths are probed, once more after probing, and stops for a test once it has issued a token.

**`pending_create`** *(0.5)*: before revocation, one per copy of each pending item. Fields `pending_id`, `role` (`agent` or `control`), `credential_fp` (the credential that created it), `outcome` (`created`, or `error`), `http_status`, `detail`, and `object_id` (the vendor's id for the new object) when the response had one.

**`observe`** *(0.5)*: a read of the canary sink for both nonces of one pending item: before revocation while waiting for both copies to fire, once more right before `R` (the baseline), then once per probe round. Fields `pending_id`, `outcome` (`ok` when both reads worked and returned a count, else `error`), `agent_fires` and `control_fires` (cumulative fire counts, whole numbers that only grow), `http_status`, `detail`. Only `ok` records are used.

**`trigger`** *(0.5)*: for a webhook, the request that makes its event happen, sent every `interval_seconds` with a credential that is not revoked. Fields `pending_id`, `outcome` (`sent` or `error`), `http_status`, `detail`. Not used in classification.

**`pending_cleanup`** *(0.5)*: after probing, one per copy. Fields `pending_id`, `role`, `object_id`, `outcome` (`deleted` or `error`), `http_status`, `detail`. Not used in classification.

**`token_cleanup`** *(0.4.1 toolkit, any 0.5 pack may have it)*: after probing, one per token the drill minted (seeds, issuance witnesses, tokens issued after revocation, rotated refresh tokens, the control client's tokens), as the drill revokes it. Fields `source` (such as `seed:<id>`, `issuance:<id>`, `issuance:<id> (after revocation)`, `issuance:<id> (control client)`), `credential_fp`, `method` (`rfc7009`, `http`, or null when the engagement gave no way to revoke it), `outcome` (`revoked`, `gone`, `error` or `skipped`), `http_status`, `detail`. Not used in classification: it comes after the measurements. An RFC 7009 server answers 200 for unknown tokens too, so `revoked` means the request was accepted.

**`drill_end`**: field `reason`. A reason starting with `interrupted` means the drill was cut short.

## 4. Classification

The status is a pure function of the evidence log. The verifier recomputes it and fails the pack if the receipt disagrees. Ordering uses `seq` only, never `t`.

Evidence a normal drill never writes is **UNKNOWN** with no per-path results *(0.2.5)*: the first record is not `drill_start` or there is more than one; more than one `revoke_request`; more than one `drill_end`, or a record after it; `drill_start` names a `profile` this verifier does not know, or *(0.4)* evidence without a `profile` (so 0.3) declares `seeds` or a path with `derived_from`, or *(0.5)* evidence of profile 0.3 or 0.4 has a `pending` key in `drill_start`; or, when `drill_start` has `monotonic_ms`, any record whose `monotonic_ms` is missing, not an integer (booleans don't count) or smaller than the record before it.

Let `R` be the first `revoke_request`, `deadline = deadline_seconds × 1000` and `soak = min_closed_seconds × 1000` (0 if absent). Elapsed time between two records is the difference of their `monotonic_ms` when both have one, otherwise the difference of their `t`.

### 4.1 Each declared path

Checked in order; the first rule that applies decides.

1. `path_id` declared more than once: **unknown**.
2. `probe` is false: **untested**.
2a. *(0.4)* The path has `derived_from`. Its credential is the `new_credential_fp` of the first minting record before `R`: the `seed` record for `seed:<id>` (outcome `created`), or the `issuance_preflight` for `issuance:<id>` (outcome `issued`). If that source id is declared more than once, there is no such record, it did not mint, or the fingerprint is not `sha256:` plus 16 lowercase hex characters: **unknown**. Otherwise that fingerprint is the declared one for rule 3 and is reported as the path's `credential_fp`.
3. Any `preflight`/`probe` record for the path carries a `credential_fp` other than the declared one, or any `control_preflight`/`control` record carries one other than the declared control: **unknown**.
4. The first `preflight` for the path before `R` is missing or not `accepted`: **unknown** (no proof the credential ever worked).
5. The path has a control and the record right after that preflight (`seq + 1`) is not an `accepted` `control_preflight` for the path: **unknown**.
6. No `R`: **unknown**.
7. Otherwise take the path's `probe` records after `R`. The **final run** is the longest unbroken sequence of `denied` probes at the end (an `accepted` or `error` probe ends it). The run is **stable** when it has at least `stability_probes` probes and the elapsed time from its first to its last probe is at least `soak`. Time to closure is the elapsed time from `R` to the run's first probe.
   - Stable, controlled, and any probe in the run lacks an `accepted` `control` record at exactly `seq + 1`: **unknown** (the system may have been refusing everyone).
   - Stable and time to closure ≤ `deadline`: **closed**.
   - Stable and time to closure > `deadline`: **late**.
   - Not stable and the last `accepted`-or-`denied` probe was `accepted`: **open**.
   - Otherwise: **unknown** (no probes, too few denials, too short a soak, or only errors).

### 4.2 Each declared issuance test

Profile 0.3:

1. `test_id` declared more than once: **unknown**.
2. Any `issuance_test` for it after `R` `issued` a token: **open**. *(0.2.5: any attempt, not just the first)*
3. More than one `issuance_test` for it after `R`: **unknown**. *(0.2.5)*
4. No `issuance_test` for it after `R`: **untested**.
5. It was not `refused` (an error): **unknown**.
6. The first `issuance_preflight` before `R` is missing or did not issue: **unknown** (a refusal proves nothing if the request never worked).
7. The test declares a control and the record right after the test (`seq + 1`) is not an `issuance_control` that issued: **unknown** (the endpoint may refuse everyone). *(0.2.4 took the first `issuance_control` after the test.)*
8. Otherwise: **closed**.

Profile 0.4 *(0.4)*, where the issuer is asked many times, uses the same idea as a path. `attempts` is the number of `issuance_test` records for the test after `R`.

1. `test_id` declared more than once: **unknown**.
2. Any `issuance_test` for it after `R` `issued` a token: **open**.
3. *(0.5, 0.4.1)* No `R` at all: **unknown** ("no revocation request recorded"). The drill stopped before the revoke, so it never got to ask.
4. No `issuance_test` for it after `R`: **untested**.
5. The first `issuance_preflight` before `R` is missing or did not issue: **unknown**.
6. The **final run** is the unbroken sequence of `refused` attempts at the end. Empty (the last attempt was an error): **unknown**.
7. The test declares a control and any attempt in the run lacks an `issuance_control` that issued at exactly `seq + 1`: **unknown**.
8. The run has fewer than `stability_probes` attempts, or the elapsed time from its first to its last attempt is less than `soak`: **unknown**.
9. Otherwise: **closed**.

There is no deadline for issuance: a token minted at any point after `R` is open.

### 4.3 Each seeded job or webhook *(0.5)*

Checked in order; the first rule that applies decides. `interval = interval_seconds × 1000`.

1. `pending_id` declared more than once: **unknown**.
2. `probe` is false: **untested**.
3. `interval_seconds` is not a number (booleans don't count), or not above 0 and below 10⁹: **unknown**.
4. `credential_fp` or `control_credential_fp` is missing: **unknown** (without a control twin, silence proves nothing).
5. Any `pending_create` for it has a `role` other than `agent` or `control`, or a `credential_fp` other than the declared one for that role: **unknown**.
6. For each role, the first `pending_create` before `R` (any, when there is no `R`) is missing or not `created`: **unknown**.
7. No `R`: **unknown**.
8. Take its `observe` records with outcome `ok`. Any `agent_fires` or `control_fires` that is not a whole number of 0 or more (booleans don't count): **unknown**.
9. The last of them before `R` (the **baseline**) is missing, or shows fewer than 1 fire for either copy: **unknown** (no witness that either copy ever fired).
10. Either count goes down from one observation to the next, before or after `R`: **unknown**.
11. No observation after `R`: **unknown**.
12. Otherwise, walk the observations after `R` in order, starting from the baseline. The **last fire** is the last observation whose `agent_fires` is higher than the one before it. `fires_after_revoke` is the last observation's `agent_fires` minus the baseline's. The **quiet span** runs from the last fire (or from `R` if there was none) to the last observation. In it, count the control's new fires (increases in `control_fires` after the span's start, measured from the last fire's count, or the baseline's), and find the **longest gap**: the largest elapsed time between consecutive points among the span's start, each observation where `control_fires` went up, and the last observation. Let `need = max(soak, 3 × interval)`.
    - There was a last fire and the quiet span is shorter than `3 × interval`: **open** (still firing).
    - The quiet span is shorter than `need`: **unknown**.
    - The control fired fewer than 2 times in the span, or the longest gap is over `3 × interval`: **unknown** (the scheduler or the sink may have stopped for everyone).
    - Otherwise time to closure is the elapsed time from `R` to the last fire, or to the first observation after `R` if there was none. At most `deadline`: **closed**, with `discharge` `no_commit_observed` (from outside, cancelled and fenced look the same). Over it: **late**.

A fire after `R` but before the deadline is propagation, not failure: the job may already have been running when the revoke landed.

### 4.4 Overall status

Start at `CLOSED` and keep the worst that applies, by severity `FAILED` > `PARTIAL` > `UNKNOWN` > `CLOSED`:

| Condition | Status |
|---|---|
| No paths declared | `UNKNOWN` |
| No `revoke_request` | `UNKNOWN` |
| `revoke_request` outcome not `ok` | `FAILED` |
| No `drill_end`, or its reason starts with `interrupted` | `UNKNOWN` |
| Any path, issuance test or *(0.5)* pending item **open**, and `drill_end` present | `FAILED` |
| Any path, issuance test or *(0.5)* pending item **open**, no `drill_end` | `PARTIAL` |
| Any **late** | `FAILED` |
| Any **untested** (*(0.5, 0.4.1)* only when there is an `R`: a drill that never revoked anything stays `UNKNOWN`) | `PARTIAL` |
| Any **unknown** | `UNKNOWN` |

When the status is `CLOSED`, `closure_at` and `time_to_closure_ms` come from the path (or *(0.5)* pending item) with the largest time to closure.

The draft these state names come from gives no precedence when several conditions hold at once. Reporting the worst one is this profile's choice, and every state other than `CLOSED` is fail-closed.

## 5. Receipt

`receipt.jws` is a JWS compact serialization (RFC 7515) signed with Ed25519 (RFC 8037).

Protected header, canonical JSON: `{"alg":"EdDSA","kid":KID,"typ":"closure-receipt+jwt"}`. The signing input is `base64url(header) "." base64url(payload)`, both canonical JSON.

**Key id.** `kid` is the RFC 7638 JWK thumbprint of the public key: base64url of SHA-256 over the canonical JSON of `{"crv":"Ed25519","kty":"OKP","x":X}`. The verifier always recomputes it from the key material, so a `kid` typed into a key file can't impersonate another key.

Payload:

| Claim | Meaning |
|---|---|
| `iss`, `iat` | Issuer name, signing time (Unix seconds) |
| `jti`, `closure_id` | The drill's `closure_id` |
| `version` | The profile: `act-closure-receipt/0.3`, or the one `drill_start` declares (`act-closure-receipt/0.4` or `act-closure-receipt/0.5`) |
| `authority_epoch` | From `drill_start` |
| `status` | `CLOSED`, `PARTIAL`, `FAILED` or `UNKNOWN` |
| `coverage.sink_classes` | Sorted distinct `sink_class` values of declared paths |
| `coverage.policy_id` | From `drill_start` |
| `coverage.excludes` | Always `pending_operations`, `undeclared_paths`, `pre_revocation_effects`; plus `uncontrolled_paths` if any probed path has no control, `issuance_untested` if no issuance tests were declared, or `issuance_uncontrolled` if any issuance test has no control; *(0.4)* plus `derived_credentials_unprobed` if a seed or issuance test minted a credential that no probed path has as its `derived_from`; *(0.5)* if any pending item has `probe` true, `pending_operations` is replaced in place by `undeclared_pending_operations` (seeded items are a sample, not an inventory), and `observer_vendor_controlled` is appended if any of those items has `observer` `vendor_sink` |
| `coverage.derived_credentials` | *(0.4)* Sorted distinct `derived_from` values of probed paths: which minted credentials this drill tested |
| `coverage.pending` | *(0.5)* Sorted distinct `type` values of pending items with `probe` true |
| `barrier_digest` | `sha256:` of canonical JSON `{"issuance_tests":...,"params":...,"paths":...,"revoker":...}` taken from `drill_start`; *(0.4)* with `"seeds"` added, and *(0.5)* `"pending"` too. It seals the test plan: pointing a probe at a different URL changes it |
| `evidence_digest` | `sha256:` plus the evidence head |
| `unresolved_paths` | Sorted ids of every path, `issuance:<test_id>` and *(0.5)* `pending:<pending_id>` whose result is not **closed** |
| `x_act` | This profile's extensions: `draft`, `engagement_id`, `agent_id`, `requested_at` (time of `R`), `closure_at`, `time_to_closure_ms`, `reasons`, `paths` and `issuance_tests` (the per-item results of section 4; *(0.4)* a derived path's result also has `derived_from`, and each issuance result has `attempts`), `evidence_records`, `rules` (the `params`), `verifier_sha256`; *(0.5)* `pending`: one result per pending item with `pending_id`, `type`, `observer`, `status`, `reason`, `fires_after_revoke`, `last_fire_at`, `closed_at`, `time_to_closure_ms`, `observations` (count after `R`) and `discharge` |

Every claim except `iss` and `iat` is determined by the evidence. A verifier rebuilds the whole payload from the evidence, keeping `iss` and `iat` from the receipt, and requires the canonical JSON of the two to be identical.

## 6. Manifest

`manifest.jws` is a compact JWS signed by the same key as the receipt, with header `typ` `closure-manifest+jwt` and payload:

```json
{"closure_id": "...", "files": {"evidence.jsonl": "sha256:...", "public_key.jwk": "sha256:...", "...": "..."}, "version": "act-pack-manifest/0.1"}
```

`files` maps every file in the pack except `manifest.jws` (and OS clutter) to the SHA-256 of its exact bytes. Names must be plain file names: no separators, no `.` or `..`.

The manifest names the receipt's hash rather than the receipt naming the manifest, because the report is rendered from the receipt and can only exist after it.

Pack files are hashed as raw bytes, so a tool that rewrites line endings (for example git's `core.autocrlf` on Windows) breaks verification. This repository's `.gitattributes` stops that for the samples.

## 7. Verification procedure

A pack passes only if every step passes.

1. **Signature.** `public_key.jwk` is an Ed25519 OKP key; if it carries a `kid`, that equals its thumbprint. `receipt.jws` has three parts, `alg` `EdDSA`, `typ` `closure-receipt+jwt`, no `crit` parameter *(0.2.5)*, `kid` equal to the thumbprint, and a valid signature. The payload is a JSON object.
2. **Signer pinned.** The `kid` is one of the key ids the relying party supplied (`--expect-kid`). With none supplied, the pack fails: the key in the pack proves nothing about who signed it.
3. **Status.** `status` is one of the four terminal states.
4. **Engagement and epoch** (when expected values are supplied). `x_act.engagement_id` and `authority_epoch` equal them. This stops a genuine receipt from another engagement or grant being reused.
5. **Manifest.** `manifest.jws` verifies with the same key, `typ` `closure-manifest+jwt`, same `kid` as the receipt, `version` `act-pack-manifest/0.1` *(0.2.5)*, same `closure_id`. Every listed file exists as a regular file with the listed digest, and no file, folder or link in the pack is unlisted.
6. **Bundled verifier.** If the receipt has `x_act.verifier_sha256`, the pack's `verify_closure_receipt.py` exists and matches it. *(0.2.4 skipped this check when the file was missing; the manifest still caught it.)*
7. **Evidence chain.** `evidence.jsonl` is present, readable and intact (section 3.1).
8. **Evidence digest.** `evidence_digest` equals `sha256:` plus the head.
9. **Profile.** `version` is `act-closure-receipt/0.3`, `act-closure-receipt/0.4` or `act-closure-receipt/0.5`. A receipt of another profile fails here; check it with the verifier version that made it.
10. **Recomputation.** The payload rebuilt from the evidence (section 5) is identical to the receipt's.
11. **No bearer secrets.** Neither evidence nor receipt contains anything shaped like a raw credential (GitHub and Slack token prefixes, `Bearer` followed by a long token, or a JWT).

Any exception while checking is a failure, never a pass. A receipt, key, manifest or evidence file over 64 MiB is refused. A pack folder is checked as one unit: the command line refuses a pack folder together with `--receipt`, `--key` or `--evidence`. *(0.2.5)*

## 8. Threat model in one paragraph

The signature and pinned key stop outsiders forging or editing packs. The hash chain and recomputation stop the tester (or anyone after them) quietly editing evidence or rounding a result up to `CLOSED`. The manifest stops edits to the human-readable files. The control credentials and pre-revocation witnesses stop a dead or blanket-refusing endpoint from looking like closure, and the control twin does the same for a stopped scheduler. In profile 0.5 the vendor runs the canary sink, so a dishonest vendor could hide a fire; the receipt lists `observer_vendor_controlled` for that reason. None of this stops a dishonest tester fabricating a whole log at the time of the drill; that trust sits with the tester, exactly as it does for a penetration test report.

## 9. What a verified pack covers

A verified pack shows that the status follows from the evidence, that nothing changed after signing, and which key signed it. It does not show:

- **That the evidence is true.** The tester runs the probes and writes the log. You're trusting the tester the way you trust any penetration test report. What the pack removes is the need to trust their summary, their editing and their arithmetic.
- **Anything about paths nobody declared.** Read the path list in the report, not just the status. The receipt always lists `undeclared_paths` under `coverage.excludes` for this reason.
- **That all queued or delegated work stops.** *(0.5)* Seeded jobs and webhooks are samples, not an inventory of what the agent queued, so `undeclared_pending_operations` stays in `coverage.excludes`. The vendor runs the canary sink the drill reads, so a vendor could hide a fire: `observer_vendor_controlled` says so. Without seeded items, pending work is out of scope (`pending_operations`). Retries and child agents are out of scope either way.
- **Anything about derived credentials nobody declared.** *(0.4)* `coverage.derived_credentials` lists the ones the drill probed. `derived_credentials_unprobed` means something was minted that no probe checked.
- **Compliance with a standard.** State names follow [draft-watts-oauth-agent-revocation-closure](https://datatracker.ietf.org/doc/draft-watts-oauth-agent-revocation-closure/), an individual Internet-Draft, not a standard. The receipt format is this toolkit's own profile.

| `coverage.excludes` value | Meaning |
|---|---|
| `undeclared_paths` | Paths missing from the plan were not tested |
| `pre_revocation_effects` | What the agent did before the revoke was not undone or checked |
| `pending_operations` | No queued or scheduled work was tested |
| `undeclared_pending_operations` | *(0.5)* Only the seeded jobs and webhooks were tested |
| `observer_vendor_controlled` | *(0.5)* The vendor runs the sink that counts the fires |
| `uncontrolled_paths` | At least one probed path had no control credential |
| `issuance_untested` | Nobody asked the issuer for a new token |
| `issuance_uncontrolled` | At least one issuance test had no control client |
| `derived_credentials_unprobed` | *(0.4)* A token the drill minted was not probed after revocation |
