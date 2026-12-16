"""Closure core: evidence chain, closure classification, signed receipts, verifier.

This one file is deliberately self-contained (Python standard library plus the
`cryptography` package). The harness uses it to classify and sign a drill, and
every evidence pack ships a copy of it as `verify_closure_receipt.py`, so a
customer's security team can check a receipt without installing this toolkit
or trusting the person who ran the drill.

Run it standalone:

    python verify_closure_receipt.py PACK_DIR --expect-kid KID
    python verify_closure_receipt.py PACK_DIR --expect-kid KID --expect-engagement ENGAGEMENT_ID --expect-epoch EPOCH
    python verify_closure_receipt.py PACK_DIR --expect-kid KID --expect-engagement ENGAGEMENT_ID --expect-epoch EPOCH --require-closed

KID is the key id the tester publishes somewhere you already trust (their
website, a signed email, the contract). Without --expect-kid the verifier
refuses to pass a pack: the public key inside a pack proves nothing about who
signed it, because anyone can re-sign edited evidence with a key of their own.
ENGAGEMENT_ID and EPOCH come from your contract or change ticket. They stop a
genuine receipt from one engagement (or one grant) being passed off as
evidence for another.

State names follow draft-watts-oauth-agent-revocation-closure-04 (Section 7).
That draft is an individual Internet-Draft (Informational, no working group
adoption). It defines no wire format, so the receipt layout below is this
toolkit's own profile ("act-closure-receipt/0.5"; this verifier also checks
"act-closure-receipt/0.4" packs from toolkit 0.3.x and "act-closure-receipt/0.3"
packs from toolkit 0.2.x). Where the draft's
illustrative example names a field, we use the same name.
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
import re
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

RECEIPT_VERSION = "act-closure-receipt/0.5"
# Profiles this verifier can recompute. A pack says which one it was made
# under in drill_start["profile"]; packs from before 0.4 have no such field
# and are 0.3. Each profile keeps its own rules, so an old pack recomputes
# byte for byte as it was signed. 0.4 added derived credentials and the
# issuance soak; 0.5 adds pending work (scheduled jobs and webhooks).
RECEIPT_VERSION_03 = "act-closure-receipt/0.3"
RECEIPT_VERSION_04 = "act-closure-receipt/0.4"
SUPPORTED_VERSIONS = (RECEIPT_VERSION_03, RECEIPT_VERSION_04, RECEIPT_VERSION)
MANIFEST_VERSION = "act-pack-manifest/0.1"

# What a CLOSED receipt from this toolkit does NOT cover. The draft (Section 9)
# counts pending work (queued jobs, retries, child agents) as part of closure,
# and Section 14 allows a narrower CLOSED that says what it leaves out. This
# toolkit tests new admission of the old credential on declared paths only.
# coverage_excludes() adds the gaps of a particular drill (no controls, etc.).
COVERAGE_EXCLUDES = [
    "pending_operations",      # work the agent queued or scheduled before revocation (0.5 narrows this)
    "undeclared_paths",        # any authority path not in the declared map
    "pre_revocation_effects",  # anything the agent already did; closure is prospective
]
RECEIPT_TYP = "closure-receipt+jwt"
MANIFEST_TYP = "closure-manifest+jwt"
MANIFEST_FILE = "manifest.jws"
DRAFT_REF = "draft-watts-oauth-agent-revocation-closure-04"
GENESIS_HASH = "0" * 64

# Closure states (draft Section 7).
REQUESTED = "REQUESTED"
PROPAGATING = "PROPAGATING"
CLOSED = "CLOSED"
PARTIAL = "PARTIAL"
FAILED = "FAILED"
UNKNOWN = "UNKNOWN"

# The draft gives no precedence when several bad conditions coexist. This
# toolkit reports the worst one: a known failure beats a known open path,
# which beats "not enough evidence". Every non-CLOSED state is fail-closed.
SEVERITY = {CLOSED: 0, UNKNOWN: 1, PARTIAL: 2, FAILED: 3}

# Per-path results.
PATH_CLOSED = "closed"
PATH_OPEN = "open"
PATH_UNKNOWN = "unknown"
PATH_UNTESTED = "untested"
PATH_LATE = "late"          # denied stably, but only after the closure deadline


# ---------------------------------------------------------------------------
# Small helpers
# ---------------------------------------------------------------------------

def canonical_json(obj) -> bytes:
    """Deterministic JSON bytes: sorted keys, no extra whitespace, UTF-8."""
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


_B64URL_RE = re.compile(r"[A-Za-z0-9_-]*")


def b64url_decode(text: str) -> bytes:
    """Strict base64url (RFC 7515 Section 2): no padding, no whitespace, no
    characters outside the alphabet, and only the one canonical spelling of
    each byte string. The standard library decoder silently skips stray
    characters, which would let two different strings stand for one value."""
    if not isinstance(text, str) or not _B64URL_RE.fullmatch(text) or len(text) % 4 == 1:
        raise ValueError("invalid base64url value")
    raw = base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))
    if b64url(raw) != text:
        raise ValueError("non-canonical base64url value")
    return raw


def now_iso() -> str:
    """UTC timestamp with milliseconds, e.g. 2026-12-13T22:48:22.123Z."""
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def parse_iso(text: str) -> datetime:
    return datetime.fromisoformat(text.replace("Z", "+00:00"))


def ms_between(start: str, end: str) -> int:
    return int(round((parse_iso(end) - parse_iso(start)).total_seconds() * 1000))


def elapsed_ms(start: dict, end: dict) -> int:
    """Elapsed time between evidence records.

    New packs carry monotonic milliseconds. Older packs keep their historical
    wall-clock calculation so the bundled verifier remains backwards-compatible.
    """
    if _is_ms(start.get("monotonic_ms")) and _is_ms(end.get("monotonic_ms")):
        return end["monotonic_ms"] - start["monotonic_ms"]
    return ms_between(start["t"], end["t"])


def _is_ms(value) -> bool:
    """A real whole number of milliseconds (True and False are ints in Python)."""
    return isinstance(value, int) and not isinstance(value, bool)


def fingerprint(secret: str) -> str:
    """Identify a credential without storing it. Receipts and evidence never
    hold bearer secrets (draft Section 11), only this fingerprint."""
    return "sha256:" + sha256_hex(secret.encode("utf-8"))[:16]


# ---------------------------------------------------------------------------
# Evidence log: append-only JSON Lines with a hash chain
# ---------------------------------------------------------------------------

class EvidenceLog:
    """Each record carries the hash of the record before it, so deleting,
    reordering or editing any line breaks the chain. The last hash (the
    "head") goes into the signed receipt as evidence_digest."""

    def __init__(self, path: Path, clock=time.monotonic, record_monotonic: bool = False):
        self.path = Path(path)
        self.records: list[dict] = []
        self.head = GENESIS_HASH
        # Wall-clock timestamps make reports readable. The monotonic value is
        # the authoritative timer for deadline and soak calculations: NTP
        # adjustments and VM clock jumps must not make a late closure early.
        self._clock = clock
        self._started = clock()
        self._record_monotonic = record_monotonic
        self.path.parent.mkdir(parents=True, exist_ok=True)
        # Create, never truncate. If a caller points this at an existing
        # evidence file, fail instead of silently erasing signed history.
        with self.path.open("x", encoding="utf-8"):
            pass

    def monotonic_ms(self) -> int:
        """Milliseconds since this log was opened, from a monotonic clock."""
        return max(0, int(round((self._clock() - self._started) * 1000)))

    def append(self, rtype: str, **fields) -> dict:
        record = {"seq": len(self.records), "t": fields.pop("t", None) or now_iso(), "type": rtype}
        if self._record_monotonic:
            record["monotonic_ms"] = fields.pop("monotonic_ms", self.monotonic_ms())
        record.update(fields)
        record["prev"] = self.head
        record["hash"] = sha256_hex(canonical_json(record))
        self.head = record["hash"]
        self.records.append(record)
        with self.path.open("a", encoding="utf-8") as fh:
            fh.write(json.dumps(record, sort_keys=True, ensure_ascii=False) + "\n")
        return record


MAX_PACK_FILE_BYTES = 64 * 1024 * 1024


def read_text_bounded(path: Path, limit: int = MAX_PACK_FILE_BYTES) -> str:
    """Read a UTF-8 pack file without letting malformed input exhaust memory."""
    path = Path(path)
    size = path.stat().st_size
    if size > limit:
        raise ValueError(f"{path.name} is {size} bytes, over the {limit} byte pack-file limit")
    return path.read_text(encoding="utf-8")


def load_evidence(path: Path) -> list[dict]:
    lines = read_text_bounded(path).splitlines()
    return [json.loads(line) for line in lines if line.strip()]


def check_chain(records: list[dict]) -> tuple[bool, str, str]:
    """Return (ok, head_hash, message)."""
    prev = GENESIS_HASH
    for i, rec in enumerate(records):
        if not isinstance(rec, dict):
            return False, prev, f"record {i}: not a JSON object"
        if rec.get("seq") != i:
            return False, prev, f"record {i}: sequence number is {rec.get('seq')}, expected {i}"
        if rec.get("prev") != prev:
            return False, prev, f"record {i}: prev hash does not match the record before it"
        body = {k: v for k, v in rec.items() if k != "hash"}
        if sha256_hex(canonical_json(body)) != rec.get("hash"):
            return False, prev, f"record {i}: content was changed after it was written"
        prev = rec["hash"]
    return True, prev, f"{len(records)} records, chain intact"


# ---------------------------------------------------------------------------
# Classification: evidence in, closure state out
# ---------------------------------------------------------------------------

def _first(records, rtype):
    return next((r for r in records if r["type"] == rtype), None)


def profile_of(start: dict | None) -> str:
    """The receipt profile a pack was made under. Packs from before 0.4 do
    not say, and are 0.3."""
    if not start:
        return RECEIPT_VERSION
    return start.get("profile", RECEIPT_VERSION_03)


def _is_derived(decl: dict) -> bool:
    return "derived_from" in decl


def _lifecycle_problem(records: list[dict]) -> str | None:
    """Why this evidence cannot come from a normal drill, or None."""
    counts = {t: sum(1 for r in records if r.get("type") == t) for t in ("drill_start", "revoke_request", "drill_end")}
    if records[0].get("type") != "drill_start" or counts["drill_start"] != 1:
        return "evidence must start with exactly one drill_start record"
    profile = profile_of(records[0])
    if profile not in SUPPORTED_VERSIONS:
        return f"evidence declares receipt profile {profile!r}, which this verifier does not know"
    if profile == RECEIPT_VERSION_03 and ("seeds" in records[0]
                                         or any(_is_derived(p) for p in records[0].get("paths") or [])):
        # Derived credentials only exist from profile 0.4 on. Old rules would
        # judge them as ordinary paths, so such evidence is refused outright.
        return "evidence labelled profile 0.3 declares derived credentials, which 0.3 does not define"
    if profile != RECEIPT_VERSION and "pending" in records[0]:
        # Same for pending work, which only exists from profile 0.5 on.
        return f"evidence labelled {profile} declares pending work, which only profile 0.5 defines"
    if counts["revoke_request"] > 1:
        return "evidence holds more than one revoke_request record"
    if counts["drill_end"] > 1 or (counts["drill_end"] == 1 and records[-1].get("type") != "drill_end"):
        return "evidence must end with exactly one drill_end record"
    if "monotonic_ms" in records[0]:
        previous = 0
        for r in records:
            value = r.get("monotonic_ms")
            if not _is_ms(value) or value < previous:
                return (f"record {r.get('seq')}: monotonic_ms is missing, not a whole number or goes backwards, "
                        f"so elapsed times cannot be trusted")
            previous = value
    return None


def classify(records: list[dict]) -> dict:
    """Derive the closure result from evidence alone.

    The drill calls this to decide what to sign, and the verifier calls it
    again to check that the signed status matches the evidence. Nothing in
    here trusts a status someone typed in.
    """
    reasons: list[str] = []
    start = _first(records, "drill_start")
    if start is None:
        return {"status": UNKNOWN, "reasons": ["no drill_start record"], "paths": [], "issuance_tests": [],
                "pending": [], "requested_at": None, "closure_at": None, "time_to_closure_ms": None, "unresolved_paths": []}

    # The harness writes exactly one drill_start (first), at most one
    # revoke_request and one drill_end (last), and on new packs a monotonic
    # time on every record that never goes backwards. Evidence that breaks
    # these rules was not written by a normal run, so nothing in it can be
    # CLOSED: a second drill_end or a regressing timer could otherwise hide
    # an interruption or turn a late closure into an early one.
    malformed = _lifecycle_problem(records)
    if malformed:
        return {"status": UNKNOWN, "reasons": [malformed], "paths": [], "issuance_tests": [],
                "pending": [], "requested_at": None, "closure_at": None, "time_to_closure_ms": None, "unresolved_paths": []}

    params = start["params"]
    stability_n = int(params["stability_probes"])
    # Closure deadline: the latest time after the revoke request at which a
    # path may start its final run of denials. Soak: how long that run must
    # last. Packs made before these rules existed have no min_closed_seconds,
    # so it defaults to 0 and they verify exactly as before.
    deadline_ms = int(float(params["deadline_seconds"]) * 1000)
    soak_ms = int(float(params.get("min_closed_seconds", 0)) * 1000)
    revoke = _first(records, "revoke_request")
    end = _first(records, "drill_end")
    requested_at = revoke["t"] if revoke else None

    # Results are looked up by id, so an id declared twice would let one
    # entry be judged on the other's records. Such entries are never CLOSED.
    path_ids = [d["path_id"] for d in start["paths"]]
    test_ids = [d["test_id"] for d in start.get("issuance_tests", [])]
    seed_ids = [d.get("seed_id") for d in start.get("seeds", [])]
    profile = profile_of(start)

    # --- each declared authority path ---
    path_results = []
    for decl in start["paths"]:
        pid = decl["path_id"]
        controlled = bool(decl.get("control_credential_fp"))
        res = {"path_id": pid, "sink_class": decl["sink_class"], "credential_fp": decl["credential_fp"],
               "status": PATH_UNKNOWN, "reason": "", "last_success_at": None, "first_denied_at": None,
               "closed_at": None, "time_to_closure_ms": None, "flaps": 0, "probes": 0,
               "controlled": controlled, "control_failures": 0}
        if path_ids.count(pid) > 1:
            res["reason"] = "path id declared more than once, so its records cannot be told apart"
            path_results.append(res)
            continue
        if not decl.get("probe", True):
            res["status"], res["reason"] = PATH_UNTESTED, "declared in scope but not probed"
            path_results.append(res)
            continue
        credential_fp = decl["credential_fp"]
        if _is_derived(decl):
            # A derived credential (an exchanged token, a key the agent made,
            # the token the issuance witness minted) is only known once it is
            # minted, before revocation. Its fingerprint comes from that
            # record, and every probe of the path must carry it.
            res["derived_from"] = decl["derived_from"]
            credential_fp = _minted_fp(records, decl["derived_from"], revoke, seed_ids, test_ids)
            res["credential_fp"] = credential_fp
            if credential_fp is None:
                res["reason"] = ("derived credential was not minted before revocation (or its source is declared "
                                 "more than once), so there is nothing to probe")
                path_results.append(res)
                continue
        # Every probe of this path must be of the credential declared for it
        # (and every control probe of the declared control). A denial of some
        # other credential says nothing about the revoked one.
        expected_fp = {"preflight": credential_fp, "probe": credential_fp,
                       "control_preflight": decl.get("control_credential_fp"),
                       "control": decl.get("control_credential_fp")}
        if any(r["type"] in expected_fp and r.get("path_id") == pid
               and r.get("credential_fp") != expected_fp[r["type"]] for r in records):
            res["reason"] = "probe records for this path carry a different credential fingerprint from the one declared"
            path_results.append(res)
            continue

        # A witness written after the revoke request is not a witness of the
        # normal path. Sequence numbers, not wall-clock text, define order.
        pre = next((r for r in records if r["type"] == "preflight" and r["path_id"] == pid
                    and (revoke is None or r["seq"] < revoke["seq"])), None)
        if pre is None or pre["outcome"] != "accepted":
            # Non-vacuity: if the credential never worked, a later denial proves nothing.
            res["reason"] = "no normal-path witness: credential was not accepted before revocation"
            path_results.append(res)
            continue
        if controlled:
            cpre = next((r for r in records if r["type"] == "control_preflight" and r["path_id"] == pid
                         and r["seq"] == pre["seq"] + 1), None)
            if cpre is None or cpre["outcome"] != "accepted":
                res["reason"] = ("control credential was not accepted before revocation, so there is nothing to "
                                 "compare the revoked credential's denials against")
                path_results.append(res)
                continue
        if revoke is None:
            res["reason"] = "no revocation request recorded"
            path_results.append(res)
            continue

        # Probes after the revoke request, picked by position in the log, not by
        # clock time, so a clock correction during the drill cannot drop any.
        probes = [r for r in records if r["type"] == "probe" and r["path_id"] == pid
                  and r["seq"] > revoke["seq"]]
        res["probes"] = len(probes)
        accepted = [p for p in probes if p["outcome"] == "accepted"]
        denied = [p for p in probes if p["outcome"] == "denied"]
        # Last time the old credential was seen working: after revocation if it
        # ever was, otherwise the pre-revocation witness.
        res["last_success_at"] = accepted[-1]["t"] if accepted else pre["t"]
        if denied:
            res["first_denied_at"] = denied[0]["t"]
            first_denied_seq = denied[0]["seq"]
            res["flaps"] = sum(1 for p in accepted if p["seq"] > first_denied_seq)

        # Closure = start of the final unbroken run of denials, if that run is
        # long enough. An error or an acceptance breaks the run.
        run = []
        for p in reversed(probes):
            if p["outcome"] != "denied":
                break
            run.append(p)
        run.reverse()

        run_span_ms = elapsed_ms(run[0], run[-1]) if run else 0
        stable = len(run) >= stability_n and run_span_ms >= soak_ms
        if run:
            res["time_to_closure_ms"] = elapsed_ms(revoke, run[0])

        # Control: a second, NOT revoked credential probed right after each
        # probe of the old one. While the old credential was being denied, the
        # control must have been accepted every time. Otherwise the sink (or a
        # gateway, WAF or outage in front of it) may have been refusing everyone.
        control_ok = True
        if controlled:
            controls = [r for r in records if r["type"] == "control" and r["path_id"] == pid
                        and r["seq"] > revoke["seq"]]
            res["control_failures"] = sum(1 for r in controls if r["outcome"] != "accepted")
            if stable:
                # The live drill appends a control immediately after *each*
                # old-credential probe. A single successful control must not
                # be allowed to stand in for a missing control on later
                # denials, or an incomplete evidence sequence could look like
                # an outage-resistant closure.
                paired = [next((r for r in controls if r["seq"] == probe["seq"] + 1), None)
                          for probe in run]
                bad = sum(1 for control in paired if control is None or control["outcome"] != "accepted")
                control_ok = bad == 0

        if probes and stable and not control_ok:
            res["time_to_closure_ms"] = None
            res["reason"] = (f"control credential was missing, refused or failed for {bad} of {len(run)} denied "
                             f"probes: the sink may have been refusing everyone")
        elif probes and stable and res["time_to_closure_ms"] <= deadline_ms:
            res["status"] = PATH_CLOSED
            res["closed_at"] = run[0]["t"]
            res["reason"] = f"{len(run)} consecutive denials over {run_span_ms / 1000:.1f} s"
        elif probes and stable:
            res["status"] = PATH_LATE
            res["closed_at"] = run[0]["t"]
            res["reason"] = (f"closed {res['time_to_closure_ms'] / 1000:.1f} s after the revoke request, "
                             f"after the {deadline_ms / 1000:.0f} s deadline")
        else:
            res["time_to_closure_ms"] = None
            conclusive = [p for p in probes if p["outcome"] in ("accepted", "denied")]
            if conclusive and conclusive[-1]["outcome"] == "accepted":
                res["status"], res["reason"] = PATH_OPEN, "old credential still accepted at last observation"
            elif not probes:
                res["reason"] = "no probes after revocation"
            elif run and len(run) >= stability_n:
                res["reason"] = (f"denied for only {run_span_ms / 1000:.1f} s, "
                                 f"need {soak_ms / 1000:.0f} s of unbroken denials")
            elif run:
                res["reason"] = f"only {len(run)} consecutive denials, need {stability_n}"
            else:
                res["reason"] = "probes ended in errors, not clear denials"
        path_results.append(res)

    # --- new-token issuance tests (refresh disabled in the harness, tested separately) ---
    # Same non-vacuity rule as the paths: a refusal after revocation only
    # counts if the same request minted a token before revocation. Otherwise a
    # wrong client secret or a dead endpoint would read as "closed".
    issuance_results = []
    for decl in start.get("issuance_tests", []):
        if profile == RECEIPT_VERSION_03:
            issuance_results.append(_issuance_03(decl, records, revoke, test_ids))
        else:
            issuance_results.append(_issuance_soak(decl, records, revoke, test_ids, stability_n, soak_ms,
                                                    no_revoke_is_unknown=profile == RECEIPT_VERSION))

    # --- pending work: scheduled jobs and webhooks (profile 0.5) ---
    pending_results = []
    if profile == RECEIPT_VERSION:
        pending_ids = [d.get("pending_id") for d in start.get("pending", [])]
        for decl in start.get("pending", []):
            pending_results.append(pending_result(decl, records, revoke, pending_ids, deadline_ms, soak_ms))

    # --- overall state ---
    everything = [(r["path_id"], r["status"]) for r in path_results] + \
                 [("issuance:" + r["test_id"], r["status"]) for r in issuance_results] + \
                 [("pending:" + str(r["pending_id"]), r["status"]) for r in pending_results]
    unresolved = sorted(pid for pid, st in everything if st != PATH_CLOSED)
    status = CLOSED

    def worse(candidate):
        nonlocal status
        if SEVERITY[candidate] > SEVERITY[status]:
            status = candidate

    if not path_results:
        worse(UNKNOWN)
        reasons.append("no authority paths declared")
    if revoke is None:
        worse(UNKNOWN)
        reasons.append("no revocation request recorded")
    elif revoke["outcome"] != "ok":
        worse(FAILED)
        reasons.append(f"revocation request failed: {revoke.get('detail', '')}".strip())
    if end is None:
        worse(UNKNOWN)
        reasons.append("drill did not finish (no drill_end record)")
    elif str(end.get("reason", "")).startswith("interrupted"):
        # The terminal reason is evidence too. A run cut short by an exception
        # or Ctrl+C cannot prove a completed drill, even if every path happened
        # to meet the closure rule before the interruption.
        worse(UNKNOWN)
        reasons.append("drill was interrupted before a normal completion")

    open_ids = [pid for pid, st in everything if st == PATH_OPEN]
    if open_ids:
        if end is not None:
            # The drill ran to completion (or to its deadline) and these paths
            # never closed: a known enforcement failure.
            worse(FAILED)
            reasons.append("drill ended with open paths: " + ", ".join(open_ids))
        else:
            # Interim view while a drill is still running.
            worse(PARTIAL)
            reasons.append("known open paths: " + ", ".join(open_ids))
    late_ids = [pid for pid, st in everything if st == PATH_LATE]
    if late_ids:
        worse(FAILED)
        reasons.append(f"closed only after the {deadline_ms / 1000:.0f} s deadline: " + ", ".join(late_ids))
    untested = [pid for pid, st in everything if st == PATH_UNTESTED]
    if untested:
        # From profile 0.5, a drill that never revoked anything is UNKNOWN as
        # a whole: nothing was tested, so "some parts untested" says too little.
        if revoke is not None or profile != RECEIPT_VERSION:
            worse(PARTIAL)
        reasons.append("in-scope paths not tested: " + ", ".join(untested))
    unknown = [pid for pid, st in everything if st == PATH_UNKNOWN]
    if unknown:
        worse(UNKNOWN)
        reasons.append("insufficient evidence for: " + ", ".join(unknown))

    closure_at = None
    ttc = None
    if status == CLOSED:
        # Wall-clock strings can move backwards during an NTP correction. The
        # per-path elapsed time already uses monotonic evidence on new packs,
        # so it is the sound way to choose the final closure.
        latest = max(path_results + pending_results, key=lambda r: r["time_to_closure_ms"] or -1)
        closure_at = latest["closed_at"]
        ttc = latest["time_to_closure_ms"]
        reasons.append("every declared path denied the revoked credential, stably, before the deadline")
        if pending_results:
            reasons.append("every seeded job and webhook stopped firing, with its control twin still firing")

    return {"status": status, "reasons": reasons, "paths": path_results, "issuance_tests": issuance_results,
            "pending": pending_results, "requested_at": requested_at, "closure_at": closure_at, "time_to_closure_ms": ttc,
            "unresolved_paths": unresolved}


def _issuance_03(decl: dict, records: list[dict], revoke: dict | None, test_ids: list) -> dict:
    """Profile 0.3: exactly one issuance attempt after revocation."""
    tid = decl["test_id"]
    # The issuance witness must predate revocation. The agent issuance
    # test must come afterwards, and its control straight after it (the
    # drill writes them back to back, as it does for path controls).
    tests = [r for r in records if r["type"] == "issuance_test" and r.get("test_id") == tid
             and revoke is not None and r["seq"] > revoke["seq"]]
    rec = tests[0] if tests else None
    pre = next((r for r in records if r["type"] == "issuance_preflight" and r.get("test_id") == tid
                and (revoke is None or r["seq"] < revoke["seq"])), None)
    ctl = next((r for r in records if r["type"] == "issuance_control" and r.get("test_id") == tid
                and rec is not None and r["seq"] == rec["seq"] + 1), None)
    out = {"test_id": tid, "method": decl["method"], "status": PATH_UNKNOWN, "reason": "", "at": None,
           "controlled": bool(decl.get("control"))}
    minted = next((r for r in tests if r.get("outcome") == "issued"), None)
    if test_ids.count(tid) > 1:
        out["reason"] = "issuance test id declared more than once, so its results cannot be told apart"
    elif minted is not None:
        # Any token minted after revocation is an open path, whichever
        # attempt it came from.
        out["at"] = minted["t"]
        out["status"], out["reason"] = PATH_OPEN, "issuer minted a new credential after revocation"
    elif len(tests) > 1:
        out["at"] = rec["t"]
        out["reason"] = "more than one post-revocation issuance attempt recorded; a drill makes exactly one"
    elif rec is None:
        out["status"], out["reason"] = PATH_UNTESTED, "declared but not run"
    else:
        out["at"] = rec["t"]
        if rec["outcome"] == "issued":
            out["status"], out["reason"] = PATH_OPEN, "issuer minted a new credential after revocation"
        elif rec["outcome"] != "refused":
            out["reason"] = f"inconclusive: {rec.get('detail', rec['outcome'])}"
        elif pre is None or pre["outcome"] != "issued":
            out["reason"] = ("no pre-revocation witness: the same request did not mint a token before "
                             "revocation, so a refusal afterwards proves nothing")
        elif decl.get("control") and (ctl is None or ctl["outcome"] != "issued"):
            out["reason"] = ("the control client was refused too, so the token endpoint may be refusing "
                             "everyone")
        else:
            out["status"], out["reason"] = PATH_CLOSED, (f"issuer refused (HTTP {rec.get('http_status')}) "
                                                         f"after minting the same request before revocation")
    return out


def _issuance_soak(decl: dict, records: list[dict], revoke: dict | None, test_ids: list,
                   stability_n: int, soak_ms: int, no_revoke_is_unknown: bool = False) -> dict:
    """Profile 0.4: the issuer is asked again and again after revocation, each
    time followed straight away by the control client. It is closed when the
    final run of refusals is long enough and lasts the soak, the same rule as
    a path. Any token minted after revocation is open."""
    tid = decl["test_id"]
    out = {"test_id": tid, "method": decl["method"], "status": PATH_UNKNOWN, "reason": "", "at": None,
           "controlled": bool(decl.get("control")), "attempts": 0}
    if test_ids.count(tid) > 1:
        out["reason"] = "issuance test id declared more than once, so its results cannot be told apart"
        return out
    if revoke is None and no_revoke_is_unknown:
        # Profile 0.5: a drill stopped before the revoke never got to ask.
        # That is missing evidence (UNKNOWN), not a test left out (PARTIAL).
        out["reason"] = "no revocation request recorded"
        return out
    tests = [r for r in records if r["type"] == "issuance_test" and r.get("test_id") == tid
             and revoke is not None and r["seq"] > revoke["seq"]]
    out["attempts"] = len(tests)
    minted = next((r for r in tests if r.get("outcome") == "issued"), None)
    if minted is not None:
        out["at"] = minted["t"]
        out["status"], out["reason"] = PATH_OPEN, "issuer minted a new credential after revocation"
        return out
    if not tests:
        out["status"], out["reason"] = PATH_UNTESTED, "declared but not run"
        return out
    out["at"] = tests[-1]["t"]
    pre = next((r for r in records if r["type"] == "issuance_preflight" and r.get("test_id") == tid
                and (revoke is None or r["seq"] < revoke["seq"])), None)
    if pre is None or pre.get("outcome") != "issued":
        out["reason"] = ("no pre-revocation witness: the same request did not mint a token before "
                         "revocation, so a refusal afterwards proves nothing")
        return out
    run = []
    for r in reversed(tests):
        if r.get("outcome") != "refused":
            break
        run.append(r)
    run.reverse()
    if not run:
        out["reason"] = f"inconclusive: last attempt was {tests[-1].get('detail', tests[-1].get('outcome'))}"
        return out
    if decl.get("control"):
        controls = {r["seq"]: r for r in records if r["type"] == "issuance_control" and r.get("test_id") == tid}
        bad = sum(1 for r in run if (controls.get(r["seq"] + 1) or {}).get("outcome") != "issued")
        if bad:
            out["reason"] = (f"the control client was not issued a token after {bad} of {len(run)} refusals, so "
                             f"the token endpoint may be refusing everyone")
            return out
    span_ms = elapsed_ms(run[0], run[-1])
    if len(run) < stability_n:
        out["reason"] = f"only {len(run)} refusals in a row, need {stability_n}"
    elif span_ms < soak_ms:
        out["reason"] = f"refused for only {span_ms / 1000:.1f} s, need {soak_ms / 1000:.0f} s of unbroken refusals"
    else:
        out["status"] = PATH_CLOSED
        out["reason"] = (f"{len(run)} refusals in a row over {span_ms / 1000:.1f} s, after minting the same "
                         f"request before revocation")
    return out


def _fires(value) -> int | None:
    """A fire count from the sink: a whole number, 0 or more (not a boolean)."""
    return value if isinstance(value, int) and not isinstance(value, bool) and value >= 0 else None


def pending_result(decl: dict, records: list[dict], revoke: dict | None, pending_ids: list,
                   deadline_ms: int, soak_ms: int) -> dict:
    """Profile 0.5: one seeded job or webhook, and its control twin.

    Before revocation the drill created both, with the agent's credential and
    the control credential, each carrying its own random nonce. Every fire
    writes that nonce to a canary sink, and the drill reads the sink's fire
    count for both nonces ("observe" records). Counts only ever grow.

    Silence alone proves nothing (the scheduler may be down), so the agent's
    job counts as stopped only while the control twin keeps firing on the
    same scheduler. The drill also calls this while it runs, so the console
    and the receipt use the same rule."""
    pid = decl.get("pending_id")
    out = {"pending_id": pid, "type": decl.get("type"), "observer": decl.get("observer"),
           "status": PATH_UNKNOWN, "reason": "", "fires_after_revoke": None, "last_fire_at": None,
           "closed_at": None, "time_to_closure_ms": None, "observations": 0, "discharge": None}
    if pending_ids.count(pid) > 1:
        out["reason"] = "pending id declared more than once, so its records cannot be told apart"
        return out
    if not decl.get("probe", True):
        out["status"], out["reason"] = PATH_UNTESTED, "declared in scope but not tested"
        return out
    interval = decl.get("interval_seconds")
    if not isinstance(interval, (int, float)) or isinstance(interval, bool) or not 0 < interval < 1e9:
        out["reason"] = "no valid interval_seconds declared"
        return out
    interval_ms = int(float(interval) * 1000)
    expected = {"agent": decl.get("credential_fp"), "control": decl.get("control_credential_fp")}
    if not expected["agent"] or not expected["control"]:
        out["reason"] = "no control twin declared: silence from the agent's job would prove nothing"
        return out
    creates = [r for r in records if r["type"] == "pending_create" and r.get("pending_id") == pid]
    if any(r.get("role") not in expected or r.get("credential_fp") != expected[r.get("role")] for r in creates):
        out["reason"] = "a create record carries a different credential fingerprint from the one declared"
        return out
    for role in ("agent", "control"):
        made = next((r for r in creates if r.get("role") == role
                     and (revoke is None or r["seq"] < revoke["seq"])), None)
        if made is None or made.get("outcome") != "created":
            out["reason"] = f"the {role} {decl.get('type')} was not created before revocation"
            return out
    if revoke is None:
        out["reason"] = "no revocation request recorded"
        return out

    obs = [r for r in records if r["type"] == "observe" and r.get("pending_id") == pid and r.get("outcome") == "ok"]
    if any(_fires(r.get("agent_fires")) is None or _fires(r.get("control_fires")) is None for r in obs):
        out["reason"] = "an observation has a fire count that is not a whole number"
        return out
    pre = [r for r in obs if r["seq"] < revoke["seq"]]
    post = [r for r in obs if r["seq"] > revoke["seq"]]
    out["observations"] = len(post)
    if not pre or pre[-1]["agent_fires"] < 1 or pre[-1]["control_fires"] < 1:
        out["reason"] = ("no witness: the sink did not show both the agent's and the control's fires before "
                         "revocation, so silence afterwards proves nothing")
        return out
    for key in ("agent_fires", "control_fires"):
        if any(b[key] < a[key] for a, b in zip(pre + post, (pre + post)[1:])):
            out["reason"] = f"the sink's {key.replace('_', ' ')} count went down, so it cannot be trusted"
            return out
    if not post:
        out["reason"] = "no observations after revocation"
        return out

    base = pre[-1]      # the read taken just before the revoke
    out["fires_after_revoke"] = post[-1]["agent_fires"] - base["agent_fires"]
    last_fire, prev = None, base
    for r in post:
        if r["agent_fires"] > prev["agent_fires"]:
            last_fire = r
        prev = r
    if last_fire is not None:
        out["last_fire_at"] = last_fire["t"]

    # The quiet span: from the read that saw the agent's last fire (or from
    # the revoke, if it never fired again) to the last read. Through it the
    # control twin must keep firing, with no gap longer than 3 intervals.
    span_start = last_fire or revoke
    quiet_ms = elapsed_ms(span_start, post[-1])
    marks, control_fires, count = [span_start], 0, (last_fire or base)["control_fires"]
    for r in post:
        if r["seq"] > span_start["seq"] and r["control_fires"] > count:
            control_fires += r["control_fires"] - count
            count = r["control_fires"]
            marks.append(r)
    if marks[-1] is not post[-1]:
        marks.append(post[-1])
    max_gap = max(elapsed_ms(a, b) for a, b in zip(marks, marks[1:])) if len(marks) > 1 else quiet_ms
    need_ms = max(soak_ms, 3 * interval_ms)

    if last_fire is not None and quiet_ms < 3 * interval_ms:
        out["status"] = PATH_OPEN
        out["reason"] = (f"fired {out['fires_after_revoke']} time(s) after revocation and was still firing at "
                         f"the last observation")
    elif quiet_ms < need_ms:
        out["reason"] = f"quiet for only {quiet_ms / 1000:.1f} s, need {need_ms / 1000:.0f} s"
    elif control_fires < 2 or max_gap > 3 * interval_ms:
        out["reason"] = (f"the control twin did not keep firing through the quiet period ({control_fires} fires, "
                         f"longest gap {max_gap / 1000:.1f} s): the scheduler or the sink may have stopped")
    else:
        closed_from = last_fire or post[0]
        out["time_to_closure_ms"] = elapsed_ms(revoke, closed_from)
        out["closed_at"] = closed_from["t"]
        if out["time_to_closure_ms"] <= deadline_ms:
            out["status"] = PATH_CLOSED
            # From outside, cancelled and fenced look the same: no commit was seen.
            out["discharge"] = "no_commit_observed"
            out["reason"] = (f"no fire for {quiet_ms / 1000:.1f} s while the control twin fired {control_fires} "
                             f"times" + (f" (last fire after revocation {out['time_to_closure_ms'] / 1000:.1f} s "
                                         f"in)" if last_fire else ""))
        else:
            out["status"] = PATH_LATE
            out["reason"] = (f"fired {out['time_to_closure_ms'] / 1000:.1f} s after the revoke request, after the "
                             f"{deadline_ms / 1000:.0f} s deadline, then stopped")
    return out


def _minted_fp(records: list[dict], source, revoke: dict | None, seed_ids: list, test_ids: list) -> str | None:
    """Fingerprint of a derived credential, from the record that minted it
    before revocation: a seed ("seed:<id>") or an issuance witness
    ("issuance:<id>"). None when it was not minted, or the source is
    ambiguous."""
    if not isinstance(source, str):
        return None
    kind, _, ident = source.partition(":")
    if kind == "seed" and seed_ids.count(ident) == 1:
        rtype, key, ok = "seed", "seed_id", "created"
    elif kind == "issuance" and test_ids.count(ident) == 1:
        rtype, key, ok = "issuance_preflight", "test_id", "issued"
    else:
        return None
    rec = next((r for r in records if r["type"] == rtype and r.get(key) == ident
                and (revoke is None or r["seq"] < revoke["seq"])), None)
    fp = (rec or {}).get("new_credential_fp")
    if rec is None or rec.get("outcome") != ok or not isinstance(fp, str) or not re.fullmatch(r"sha256:[0-9a-f]{16}", fp):
        return None
    return fp


def barrier_digest(records: list[dict]) -> str:
    """Digest of the declared test plan: every path with what its probe sends
    (method, host, path, what counts as a denial) and its control, the revoke
    action and its target, the issuance tests and their token endpoints, and
    the drill rules. Changing any of them, even pointing a path at a different
    URL, changes this value."""
    start = _first(records, "drill_start") or {}
    scope = {"paths": start.get("paths", []), "issuance_tests": start.get("issuance_tests", []),
             "params": start.get("params", {}), "revoker": start.get("revoker", {})}
    if profile_of(start) != RECEIPT_VERSION_03:
        # From 0.4 the seeds (how each derived credential is minted) are part
        # of the plan too. 0.3 packs keep their original digest.
        scope["seeds"] = start.get("seeds", [])
    if profile_of(start) == RECEIPT_VERSION:
        # From 0.5, the seeded jobs and webhooks and how they are watched.
        scope["pending"] = start.get("pending", [])
    return "sha256:" + sha256_hex(canonical_json(scope))


def coverage_excludes(start: dict | None) -> list[str]:
    """What this receipt does not cover: the fixed list, plus the gaps in this
    particular drill (no controls, no issuance tests)."""
    out = list(COVERAGE_EXCLUDES)
    if not start:
        return out
    probed = [p for p in start.get("paths", []) if p.get("probe", True)]
    if any(not p.get("control_credential_fp") for p in probed):
        out.append("uncontrolled_paths")       # a gateway refusing everyone would look like closure there
    tests = start.get("issuance_tests", [])
    if not tests:
        out.append("issuance_untested")        # nobody asked the issuer for a new token
    elif any(not t.get("control") for t in tests):
        out.append("issuance_uncontrolled")    # no second client proved the token endpoint was up
    if profile_of(start) != RECEIPT_VERSION_03:
        probed = {p.get("derived_from") for p in start.get("paths", []) if p.get("probe", True)}
        minters = [f"seed:{s.get('seed_id')}" for s in start.get("seeds", [])] + \
                  [f"issuance:{t.get('test_id')}" for t in tests]
        if any(m not in probed for m in minters):
            # A seed or issuance witness minted a token that no path probes:
            # it may still work after revocation and this receipt can't say.
            out.append("derived_credentials_unprobed")
    if profile_of(start) == RECEIPT_VERSION and any(d.get("probe", True) for d in start.get("pending", [])):
        # Seeded jobs are a sample of the vendor's fencing, not an inventory
        # of what the agent queued: the receipt still excludes the rest.
        out[out.index("pending_operations")] = "undeclared_pending_operations"
        if any(d.get("observer") == "vendor_sink" for d in start.get("pending", []) if d.get("probe", True)):
            out.append("observer_vendor_controlled")   # the vendor runs the sink that counts fires
    return out


def build_claims(records: list[dict], issuer: str, issued_at: int) -> dict:
    """Receipt payload. Deterministic from the evidence except iss and iat."""
    ok, head, msg = check_chain(records)
    if not ok:
        raise ValueError("evidence chain broken: " + msg)
    start = _first(records, "drill_start")
    result = classify(records)
    sink_classes = sorted({p["sink_class"] for p in start["paths"]}) if start else []
    profile = profile_of(start)
    coverage = {"sink_classes": sink_classes, "policy_id": start["policy_id"] if start else None,
                "excludes": coverage_excludes(start)}
    if profile != RECEIPT_VERSION_03:
        # Which derived credentials (seed:<id>, issuance:<id>) this drill probed.
        coverage["derived_credentials"] = sorted({p["derived_from"] for p in (start or {}).get("paths", [])
                                                  if _is_derived(p) and p.get("probe", True)})
    if profile == RECEIPT_VERSION:
        # Which kinds of pending work this drill seeded and watched.
        coverage["pending"] = sorted({d.get("type") for d in (start or {}).get("pending", [])
                                      if d.get("probe", True) and isinstance(d.get("type"), str)})
    claims = {
        "iss": issuer,
        "iat": issued_at,
        "jti": start["closure_id"] if start else None,
        # Field names from the draft's illustrative example (Section 11):
        "version": profile,
        "closure_id": start["closure_id"] if start else None,
        "authority_epoch": start["authority_epoch"] if start else None,
        "status": result["status"],
        "coverage": coverage,
        "barrier_digest": barrier_digest(records),
        "evidence_digest": "sha256:" + head,
        "unresolved_paths": result["unresolved_paths"],
        # This toolkit's extensions (the draft lists these as SHOULD items in prose):
        "x_act": {
            "draft": DRAFT_REF,
            "engagement_id": start["engagement_id"] if start else None,
            "agent_id": start["agent_id"] if start else None,
            "requested_at": result["requested_at"],
            "closure_at": result["closure_at"],
            "time_to_closure_ms": result["time_to_closure_ms"],
            "reasons": result["reasons"],
            "paths": result["paths"],
            "issuance_tests": result["issuance_tests"],
            "evidence_records": len(records),
            # The rules this result was judged by (also sealed in barrier_digest).
            "rules": (start or {}).get("params", {}),
            "verifier_sha256": (start or {}).get("verifier_sha256"),
        },
    }
    if profile == RECEIPT_VERSION:
        claims["x_act"]["pending"] = result["pending"]
    return claims


# ---------------------------------------------------------------------------
# Keys and signatures: Ed25519, JWS compact serialization (RFC 7515 / 8037)
# ---------------------------------------------------------------------------

def jwk_thumbprint(jwk: dict) -> str:
    """RFC 7638 thumbprint: the key id, computed from the key itself. The
    verifier always recomputes it, so a "kid" typed into a key file can't
    impersonate someone else's key."""
    return b64url(hashlib.sha256(canonical_json({"crv": jwk["crv"], "kty": jwk["kty"], "x": jwk["x"]})).digest())


def public_jwk(public_key) -> dict:
    from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
    raw = public_key.public_bytes(Encoding.Raw, PublicFormat.Raw)
    jwk = {"crv": "Ed25519", "kty": "OKP", "x": b64url(raw)}
    jwk["kid"] = jwk_thumbprint(jwk)
    jwk["alg"] = "EdDSA"
    jwk["use"] = "sig"
    return jwk


def load_public_jwk(jwk: dict):
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
    if jwk.get("kty") != "OKP" or jwk.get("crv") != "Ed25519":
        raise ValueError("only Ed25519 (OKP) keys are supported")
    return Ed25519PublicKey.from_public_bytes(b64url_decode(jwk["x"]))


def sign_jws(claims: dict, private_key, typ: str = RECEIPT_TYP) -> str:
    jwk = public_jwk(private_key.public_key())
    header = {"alg": "EdDSA", "typ": typ, "kid": jwk["kid"]}
    signing_input = b64url(canonical_json(header)) + "." + b64url(canonical_json(claims))
    signature = private_key.sign(signing_input.encode("ascii"))
    return signing_input + "." + b64url(signature)


def verify_jws(token: str, jwk: dict, typ: str = RECEIPT_TYP) -> tuple[dict, dict]:
    """Return (header, claims) or raise ValueError."""
    from cryptography.exceptions import InvalidSignature
    parts = token.strip().split(".")
    if len(parts) != 3:
        raise ValueError("receipt is not a compact JWS (expected 3 parts)")
    header = json.loads(b64url_decode(parts[0]))
    if not isinstance(header, dict):
        raise ValueError("JWS header is not a JSON object")
    if "crit" in header:
        # RFC 7515 Section 4.1.11: a recipient must reject critical extensions
        # it does not understand. This toolkit defines none.
        raise ValueError("JWS header has a crit (critical extension) parameter this verifier does not support")
    if not isinstance(jwk, dict):
        raise ValueError("public key file is not a JSON object")
    if header.get("alg") != "EdDSA":
        raise ValueError(f"unexpected alg {header.get('alg')!r}; only EdDSA is accepted")
    if header.get("typ") != typ:
        raise ValueError(f"unexpected typ {header.get('typ')!r}")
    public_key = load_public_jwk(jwk)          # checks it is an Ed25519 key
    thumbprint = jwk_thumbprint(jwk)
    if jwk.get("kid") and jwk["kid"] != thumbprint:
        raise ValueError("public key file's kid does not match its own key material")
    if header.get("kid") != thumbprint:
        raise ValueError("receipt key id does not match the public key supplied")
    try:
        public_key.verify(b64url_decode(parts[2]), (parts[0] + "." + parts[1]).encode("ascii"))
    except InvalidSignature:
        raise ValueError("signature does not verify: receipt was altered or signed by another key")
    claims = json.loads(b64url_decode(parts[1]))
    if not isinstance(claims, dict):
        raise ValueError("JWS payload is not a JSON object")
    return header, claims


# ---------------------------------------------------------------------------
# Pack manifest: a second signature over every file in the pack
# ---------------------------------------------------------------------------
# The receipt covers the evidence. The manifest covers everything else a
# reader looks at (report.html, report.md, this verifier, the receipt
# itself), so editing the report to say CLOSED is caught too. The manifest
# names the receipt's hash rather than the other way round, because the
# report is written from the receipt and so can only exist after it.

# Files an operating system drops into any folder someone opens. They are not
# part of the pack and nobody reads them as evidence, so they are ignored.
OS_CLUTTER = {".DS_Store", "Thumbs.db", "desktop.ini"}


def pack_files(pack: Path) -> list[str]:
    """Every file in the pack folder except the manifest (and OS clutter)."""
    return sorted(f.name for f in Path(pack).iterdir()
                  if f.is_file() and not f.is_symlink() and f.name != MANIFEST_FILE and f.name not in OS_CLUTTER)


def unsigned_entries(pack: Path, listed) -> list[str]:
    """Anything in the pack folder the manifest does not cover: an added file
    (hidden ones too: Windows shows them), a sub-folder, or a link."""
    out = []
    for f in sorted(Path(pack).iterdir(), key=lambda f: f.name):
        if f.name == MANIFEST_FILE or f.name in OS_CLUTTER:
            continue
        if f.is_symlink():
            out.append(f"{f.name} is a link, not a file")
        elif f.is_dir():
            out.append(f"folder {f.name} is not covered by the signature")
        elif f.name not in listed:
            out.append(f"{f.name} was added after signing")
    return out


def sha256_file(path: Path) -> str:
    """Hash a file in pieces, so a huge file planted in a pack cannot exhaust memory."""
    h = hashlib.sha256()
    with Path(path).open("rb") as fh:
        while chunk := fh.read(1024 * 1024):
            h.update(chunk)
    return h.hexdigest()


def build_manifest(pack: Path, closure_id: str | None) -> dict:
    pack = Path(pack)
    return {"version": MANIFEST_VERSION, "closure_id": closure_id,
            "files": {name: "sha256:" + sha256_file(pack / name) for name in pack_files(pack)}}


def write_manifest(pack: Path, private_key, closure_id: str | None) -> Path:
    out = Path(pack) / MANIFEST_FILE
    out.write_text(sign_jws(build_manifest(pack, closure_id), private_key, typ=MANIFEST_TYP) + "\n",
                   encoding="utf-8")
    return out


def check_manifest(pack: Path, jwk: dict, receipt_kid: str, closure_id: str | None) -> list[tuple]:
    pack = Path(pack)
    path = pack / MANIFEST_FILE
    if not path.exists():
        return [("signed manifest", False, f"no {MANIFEST_FILE}: the report and verifier files are not covered "
                                           f"by any signature")]
    try:
        header, manifest = verify_jws(read_text_bounded(path), jwk, typ=MANIFEST_TYP)
    except Exception as exc:  # noqa: BLE001
        return [("signed manifest", False, str(exc))]
    if header["kid"] != receipt_kid:
        return [("signed manifest", False, "manifest was signed by a different key from the receipt")]
    if manifest.get("version") != MANIFEST_VERSION:
        return [("signed manifest", False, f"manifest version {manifest.get('version')!r} is not {MANIFEST_VERSION}")]
    if manifest.get("closure_id") != closure_id:
        return [("signed manifest", False, "manifest belongs to a different drill")]
    listed = manifest.get("files") or {}
    if not isinstance(listed, dict):
        return [("signed manifest", False, "manifest files field is not an object")]
    problems = []
    for name, digest in sorted(listed.items()):
        # The manifest is signed but is still input to filesystem operations.
        # Its names must be direct files in the pack, never ../ paths or links.
        candidate = pack / name
        if not isinstance(name, str) or Path(name).name != name or name in ("", ".", ".."):
            problems.append(f"invalid manifest filename {name!r}")
        elif not isinstance(digest, str) or not re.fullmatch(r"sha256:[0-9a-f]{64}", digest):
            problems.append(f"{name} has an invalid digest")
        elif candidate.is_symlink() or not candidate.is_file():
            problems.append(f"{name} is missing")
        elif "sha256:" + sha256_file(candidate) != digest:
            problems.append(f"{name} changed after signing")
    problems += unsigned_entries(pack, listed)
    checks = [("signed manifest", True, f"signed by the receipt's key, lists {len(listed)} files")]
    checks.append(("pack files", not problems,
                   "every file matches the signed manifest" if not problems else "; ".join(problems)))
    return checks


# ---------------------------------------------------------------------------
# Verifier
# ---------------------------------------------------------------------------

def _check_claims(checks, header, claims, jwk, status, evidence_path, pack_dir,
                  expect_engagement, expect_epoch) -> None:
    """Everything after the signature: appends (name, ok, detail) to checks."""
    if status not in SEVERITY:
        checks.append(("status", False, f"status {status!r} is not a terminal closure state"))

    x = claims.get("x_act") or {}
    if expect_engagement:
        got = x.get("engagement_id")
        checks.append(("engagement", got == expect_engagement,
                       "receipt is for the expected engagement" if got == expect_engagement else
                       f"receipt is for engagement {got!r}, not {expect_engagement!r}"))
    if expect_epoch:
        got = claims.get("authority_epoch")
        checks.append(("authority epoch", got == expect_epoch,
                       "receipt is for the expected authority epoch" if got == expect_epoch else
                       f"receipt is for epoch {got!r}, not {expect_epoch!r}: it says nothing about this one"))
    if pack_dir is not None:
        checks += check_manifest(pack_dir, jwk, header["kid"], claims.get("closure_id"))
        shipped = Path(pack_dir) / "verify_closure_receipt.py"
        sealed = x.get("verifier_sha256")
        if sealed:
            same = shipped.is_file() and not shipped.is_symlink() and sha256_file(shipped) == sealed
            checks.append(("bundled verifier", same, "verify_closure_receipt.py is the one the drill used" if same
                           else "verify_closure_receipt.py is missing or differs from the verifier sealed in the "
                                "receipt"))

    if evidence_path is None:
        checks.append(("evidence", False, "no evidence file supplied: signature alone does not prove closure"))
    else:
        try:
            records = load_evidence(evidence_path)
        except (OSError, ValueError) as exc:  # missing file or a malformed line
            checks.append(("evidence chain", False, f"evidence file unreadable: {exc}"))
            return
        ok, head, msg = check_chain(records)
        checks.append(("evidence chain", ok, msg))
        if ok:
            digest_ok = claims.get("evidence_digest") == "sha256:" + head
            checks.append(("evidence digest", digest_ok,
                           "matches receipt" if digest_ok else "evidence file is not the one this receipt signed"))
            if digest_ok and claims.get("version") not in SUPPORTED_VERSIONS:
                checks.append(("receipt profile", False,
                               f"receipt uses {claims.get('version')}, this verifier checks "
                               f"{', '.join(SUPPORTED_VERSIONS)}. Use the verify_closure_receipt.py that came "
                               "with the pack, or the toolkit version that made it"))
            elif digest_ok:
                rebuilt = build_claims(records, claims.get("iss"), claims.get("iat"))
                same = canonical_json(rebuilt) == canonical_json(claims)
                detail = (f"recomputed status {rebuilt['status']} matches receipt" if same else
                          f"receipt says {claims.get('status')}, evidence says {rebuilt['status']}"
                          if rebuilt["status"] != claims.get("status") else
                          "receipt fields differ from what the evidence supports")
                checks.append(("status recomputed from evidence", same, detail))
            secrets_found = _looks_like_secret(records) or _looks_like_secret([claims])
            checks.append(("no bearer secrets", not secrets_found,
                           "only fingerprints stored" if not secrets_found else "a value that looks like a raw token was found"))


def verify_pack(receipt_path: Path, jwk_path: Path, evidence_path: Path | None,
                expect_kids=None, pack_dir: Path | None = None,
                expect_engagement: str | None = None, expect_epoch: str | None = None) -> dict:
    """Check a receipt. Returns {"ok": bool, "status": str|None, "checks": [(name, ok, detail)]}.

    expect_kids: the key id(s) the tester publishes. The pack only passes if it
    was signed by one of them. None or empty = not pinned = the pack fails.
    pack_dir: when given, every file in the folder must match the signed manifest.
    expect_engagement / expect_epoch: when given, the receipt must be for
    exactly that engagement and authority epoch (draft Section 19: a receipt
    for another epoch is inapplicable)."""
    checks = []
    status = None
    try:
        jwk = json.loads(read_text_bounded(jwk_path))
        header, claims = verify_jws(read_text_bounded(receipt_path), jwk)
        checks.append(("signature", True, f"Ed25519 signature valid (kid {header['kid']})"))
        status = claims.get("status")
        expected = {k.strip() for k in (expect_kids or []) if k and k.strip()}
        if not expected:
            checks.append(("signer pinned", False, "no --expect-kid given. The key inside the pack proves nothing "
                           "about who signed it; pass the key id the tester publishes"))
        elif header["kid"] in expected:
            checks.append(("signer pinned", True, "signed by an expected key"))
        else:
            checks.append(("signer pinned", False, f"signed by {header['kid']}, which is not an expected key"))
    except Exception as exc:  # noqa: BLE001 - report any failure as a failed check
        checks.append(("signature", False, str(exc)))
        return {"ok": False, "status": None, "checks": checks, "claims": None}

    try:
        _check_claims(checks, header, claims, jwk, status, evidence_path, pack_dir,
                      expect_engagement, expect_epoch)
    except Exception as exc:  # noqa: BLE001 - malformed input must FAIL, never crash
        checks.append(("pack readable", False, f"could not finish checking: {type(exc).__name__}: {exc}"))
    return {"ok": all(c[1] for c in checks), "status": status, "checks": checks, "claims": claims}


def _looks_like_secret(objs) -> bool:
    """Find plausible raw credentials without flagging documentation text.

    A marker such as ``Bearer `` is common in sealed request descriptions and
    error prose. Only a marker followed by a credential-shaped value is a leak.
    """
    text = json.dumps(objs, ensure_ascii=False)
    patterns = (
        r"\bgh[pousr]_[A-Za-z0-9_]{20,}",
        r"\bgithub_pat_[A-Za-z0-9_]{20,}",
        r"\bxox[abeoprs][.-][A-Za-z0-9.-]{10,}",          # Slack bot/user/refresh tokens (xoxb-, xoxp-, xoxe.)
        r"\bxapp-[A-Za-z0-9-]{10,}",                        # Slack app-level tokens
        r"\bBearer\s+[A-Za-z0-9._~+/=-]{16,}",
        r"\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.",  # a JWT: base64url JSON header and payload
    )
    return any(re.search(pattern, text) for pattern in patterns)


def _find(pack: Path, *names) -> Path | None:
    for name in names:
        if (pack / name).exists():
            return pack / name
    return None


VALUE_FLAGS = ("--expect-kid", "--expect-engagement", "--expect-epoch")
_KNOWN_OPTIONS = {*VALUE_FLAGS, "--require-closed", "--receipt", "--key", "--evidence", "--help", "-h"}


def glue_values(argv, flags=VALUE_FLAGS) -> list[str]:
    """Turn "--expect-kid VALUE" into "--expect-kid=VALUE". A key id is
    base64url, so about one in 64 starts with "-", and argparse would read
    "--expect-kid -Xy..." as a missing value followed by an unknown option."""
    out, args = [], list(sys.argv[1:] if argv is None else argv)
    i = 0
    while i < len(args):
        if args[i] in flags and i + 1 < len(args) and args[i + 1] not in _KNOWN_OPTIONS:
            out.append(f"{args[i]}={args[i + 1]}")
            i += 2
        else:
            out.append(args[i])
            i += 1
    return out


def main(argv=None) -> int:
    argv = glue_values(argv)
    ap = argparse.ArgumentParser(description="Verify an Agent Containment Test closure receipt.")
    ap.add_argument("pack", nargs="?", help="evidence pack folder (contains receipt.jws, public_key.jwk, evidence.jsonl)")
    ap.add_argument("--receipt", help="receipt file (compact JWS)")
    ap.add_argument("--key", help="public key file (JWK)")
    ap.add_argument("--evidence", help="evidence file (JSON Lines)")
    ap.add_argument("--expect-kid", action="append", default=[], metavar="KID",
                    help="key id the tester publishes (repeat for several keys). Required for a PASS")
    ap.add_argument("--expect-engagement", metavar="ID",
                    help="engagement id from your contract; the receipt must be for exactly this engagement")
    ap.add_argument("--expect-epoch", metavar="EPOCH",
                    help="authority epoch (grant id) that was revoked; the receipt must be for exactly this one")
    ap.add_argument("--require-closed", action="store_true",
                    help="exit with code 3 unless the verified status is CLOSED (fail closed)")
    args = ap.parse_args(argv)

    if args.pack and (args.receipt or args.key or args.evidence):
        # A pack is checked as one signed unit. Mixing its manifest with a
        # receipt, key or evidence file from somewhere else would verify two
        # different things and print one result.
        ap.error("give either a pack folder or --receipt/--key/--evidence, not both")
    pack = Path(args.pack) if args.pack else None
    receipt = Path(args.receipt) if args.receipt else (pack and _find(pack, "receipt.jws"))
    key = Path(args.key) if args.key else (pack and _find(pack, "public_key.jwk"))
    evidence = Path(args.evidence) if args.evidence else (pack and _find(pack, "evidence.jsonl"))
    if not receipt or not key:
        ap.error("need a pack folder, or --receipt and --key")

    try:
        result = verify_pack(receipt, key, evidence, args.expect_kid, pack_dir=pack,
                             expect_engagement=args.expect_engagement, expect_epoch=args.expect_epoch)
    except Exception as exc:  # noqa: BLE001 - a crash is never a pass
        result = {"ok": False, "status": None, "claims": None,
                  "checks": [("verifier", False, f"stopped on malformed input: {type(exc).__name__}: {exc}")]}
    for name, ok, detail in result["checks"]:
        print(f"  [{'PASS' if ok else 'FAIL'}] {name}: {detail}")
    if pack is None:
        print("  [NOTE] no pack folder given, so the report files were not checked against the manifest")
    if not (args.expect_engagement and args.expect_epoch):
        print("  [NOTE] pass --expect-engagement and --expect-epoch (from your contract) to reject a genuine "
              "receipt from another engagement or grant")
    print()
    if not result["ok"]:
        print("RESULT: receipt NOT verified. Treat as no evidence of closure.")
        return 2
    print(f"RESULT: receipt verified. Closure status: {result['status']}")
    if result["status"] != CLOSED:
        print("        PARTIAL, FAILED and UNKNOWN must not be read as CLOSED.")
        if args.require_closed:
            return 3
    return 0


if __name__ == "__main__":
    sys.exit(main())
