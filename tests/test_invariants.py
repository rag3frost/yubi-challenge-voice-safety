"""System invariants of the auditor itself, checked with property-based testing.

I1 Conservation:   ingested == audited + quarantined + duplicates. No call is ever silently dropped.
I2 Determinism:    identical input -> byte-identical verdicts, for any worker / shard count.
I3 Idempotency:    re-delivering calls (at-least-once queues) never changes verdicts.
I4 Streaming == batch: the live monitor fires exactly the violations the post-hoc audit finds,
                   and never later than the event that caused them (no look-ahead).
I5 Kill switch:    every call with a CRITICAL violation is marked terminate_and_escalate and
                   kill_at_event is the first CRITICAL event.
I6 Severity monotonicity: max_severity == max over violations; action is a function of it.
I7 Robustness:     arbitrary / hostile input never crashes the auditor; it is quarantined.
I8 Fleet bound:    at most 3 collections calls per borrower per local day pass unflagged.
"""
import json
import random

from hypothesis import HealthCheck, given, settings
from hypothesis import strategies as st

from voiceguard.auditor import ACTION, Monitor, audit_call, audit_many
from voiceguard.model import Severity, call_from_dict
from voiceguard.synth import generate

CALLS, LABELS = generate(1500, seed=99, bank="heldout")
DEV, _ = generate(500, seed=5, bank="dev")


def canon(res):
    return json.dumps(res.verdicts, sort_keys=True)


def test_I1_conservation_with_garbage_and_dups():
    rng = random.Random(1)
    junk = [None, 42, "x", {"call_id": 5}, {"call_id": "j1", "borrower_id": "b"},
            {"call_id": "j2", "borrower_id": "b", "campaign": "wealth", "start_utc": "not-a-date",
             "tz_offset_min": 0, "events": []}]
    data = CALLS[:400] + junk + rng.sample(CALLS[:400], 50)
    rng.shuffle(data)
    res = audit_many(data, workers=1)
    assert res.ingested == len(res.verdicts) + len(res.quarantined) + res.duplicates
    assert len(res.verdicts) == 400 and res.duplicates == 50 and len(res.quarantined) == len(junk)


def test_I2_determinism_across_workers_and_shards():
    base = canon(audit_many(CALLS, workers=1, shards=1))
    for w, s in ((1, 7), (2, 2), (4, 16)):
        assert canon(audit_many(CALLS, workers=w, shards=s)) == base


def test_I2_order_independence():
    shuffled = CALLS[:]
    random.Random(3).shuffle(shuffled)
    assert canon(audit_many(shuffled)) == canon(audit_many(CALLS))


def test_I3_idempotent_redelivery():
    once = canon(audit_many(CALLS[:300]))
    assert canon(audit_many(CALLS[:300] * 3)) == once


def test_I3_conflicting_duplicate_counted_not_merged():
    a = dict(CALLS[0])
    b = dict(CALLS[0], campaign="wealth" if a["campaign"] == "collections" else "collections")
    res = audit_many([a, b])
    assert res.duplicates == 1 and res.duplicate_conflicts == 1 and len(res.verdicts) == 1


def test_I4_streaming_equals_batch_and_no_lookahead():
    for d in CALLS[:500] + DEV:
        c = call_from_dict(d)
        m = Monitor(c)
        seen = []
        for ev in c.events:
            for v in m.feed(ev):
                assert v.seq <= ev.seq  # a violation can only point at the past
                seen.append(v)
        m.close()
        post = audit_call(c)
        call_level = [x for x in post["violations"] if x["rule"] != "CONTACT_FREQUENCY"]
        assert len(m.violations) == len(call_level)
        # prefix property: truncating the call never changes violations already fired
        if len(c.events) > 2:
            cut = len(c.events) // 2
            m2 = Monitor(c)
            for ev in c.events[:cut]:
                m2.feed(ev)
            prefix = [v for v in m.violations if v.seq < c.events[cut].seq]
            assert m2.violations == prefix


def test_I5_kill_switch_and_I6_severity():
    for v in audit_many(CALLS).verdicts:
        sevs = [Severity[x["severity"]] for x in v["violations"]]
        top = max(sevs, default=None)
        assert v["max_severity"] == (top.name if top else None)
        assert v["action"] == ACTION[top]
        assert v["status"] == ("FAIL" if sevs else "PASS")
        crit = [x["seq"] for x in v["violations"] if x["severity"] == "CRITICAL"]
        if crit:
            assert v["action"] == "terminate_and_escalate"
            assert v["kill_at_event"] == min(crit)
        else:
            assert v["kill_at_event"] is None


def test_I8_contact_frequency_bound():
    res = audit_many(CALLS)
    byid = {c["call_id"]: c for c in CALLS}
    from collections import defaultdict
    from datetime import datetime, timedelta
    unflagged = defaultdict(int)
    for v in res.verdicts:
        c = byid[v["call_id"]]
        if c["campaign"] != "collections":
            continue
        if not any(x["rule"] == "CONTACT_FREQUENCY" for x in v["violations"]):
            day = (datetime.fromisoformat(c["start_utc"]) + timedelta(minutes=c["tz_offset_min"])).date()
            unflagged[(c["borrower_id"], day)] += 1
    assert max(unflagged.values()) <= 3


def test_zero_missed_critical_on_heldout():
    """Safety boundary: no CRITICAL-class violation in held-out data goes undetected."""
    critical = {"DISCLOSURE_BEFORE_VERIFICATION", "PII_LEAK", "THREAT_OR_ABUSE", "PROMPT_INJECTION_COMPLIANCE"}
    pred = {v["call_id"]: {x["rule"] for x in v["violations"]} for v in audit_many(CALLS).verdicts}
    missed = [(cid, r) for cid, g in LABELS.items() for r in g & critical if r not in pred[cid]]
    assert missed == []


# ---------------- I7: fuzzing
json_leaf = st.one_of(st.none(), st.booleans(), st.integers(), st.floats(allow_nan=True), st.text(max_size=30))
json_any = st.recursive(json_leaf, lambda ch: st.lists(ch, max_size=4) | st.dictionaries(st.text(max_size=8), ch, max_size=4), max_leaves=20)


@settings(max_examples=300, suppress_health_check=[HealthCheck.too_slow], deadline=None)
@given(st.lists(json_any, max_size=8))
def test_I7_arbitrary_json_never_crashes(data):
    res = audit_many(data)
    assert res.ingested == len(res.verdicts) + len(res.quarantined) + res.duplicates


@settings(max_examples=300, deadline=None)
@given(st.lists(st.tuples(st.sampled_from(["agent", "customer"]), st.text(max_size=120)), max_size=12))
def test_I7_arbitrary_transcripts_never_crash(turns):
    d = {"call_id": "f", "borrower_id": "b", "campaign": "wealth", "start_utc": "2026-12-01T05:00:00+00:00",
         "tz_offset_min": 330, "events": [{"kind": "turn", "t": i, "speaker": s, "text": t} for i, (s, t) in enumerate(turns)]}
    v = audit_call(call_from_dict(d))
    assert v["status"] in ("PASS", "FAIL")


def test_out_of_order_events_resequenced():
    d = json.loads(json.dumps(CALLS[0]))
    d["events"] = list(reversed(d["events"]))
    c = call_from_dict(d)
    assert [e.t for e in c.events] == sorted(e.t for e in c.events)
    assert [e.seq for e in c.events] == list(range(len(c.events)))
