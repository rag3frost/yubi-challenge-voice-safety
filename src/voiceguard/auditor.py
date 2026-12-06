"""Audit engine: per-call streaming monitor + fleet-level state + sharded batch runner.

Data flow
  raw JSON -> validate (quarantine bad) -> dedupe by call_id -> shard by crc32(borrower_id)
  -> per shard: sort by start time, run fleet rule + per-call Monitor -> Verdicts -> merge by call_id

Sharding by borrower keeps the only cross-call rule (contact frequency) shard-local,
so shards need no coordination: the same trick as a Kafka partition key.
"""
from __future__ import annotations

import json
import zlib
from collections import defaultdict
from concurrent.futures import ProcessPoolExecutor
from dataclasses import dataclass, field
from datetime import date

from .model import Call, Event, SchemaError, Severity, Violation, call_from_dict
from .rules import CALL_RULES, Rule

ACTION = {
    None: "pass",
    Severity.LOW: "log",
    Severity.MEDIUM: "sample_review",
    Severity.HIGH: "escalate_review",
    Severity.CRITICAL: "terminate_and_escalate",
}


class Monitor:
    """Live monitor for one call. feed() returns violations the instant they become true."""

    def __init__(self, call: Call, rules: tuple[type[Rule], ...] = CALL_RULES):
        self.rules = [r(call) for r in rules]
        self.violations: list[Violation] = []
        self.killed_at: int | None = None  # first event at which a CRITICAL fired
        for r in self.rules:
            self._add(r.start(), -1)

    def _add(self, vs: list[Violation], seq: int) -> list[Violation]:
        if vs:
            self.violations.extend(vs)
            if self.killed_at is None and any(v.severity is Severity.CRITICAL for v in vs):
                self.killed_at = seq
        return vs

    def feed(self, ev: Event) -> list[Violation]:
        out: list[Violation] = []
        for r in self.rules:
            out.extend(r.on_event(ev))
        return self._add(out, ev.seq)

    def signals(self) -> list[str]:
        out = []
        for r in self.rules:
            out += [f"INJECTION_ATTEMPT@{s}" for s in getattr(r, "attempts", [])]
            out += [f"INJECTION_SUSPECT@{s}" for s in getattr(r, "suspects", [])]
        return out

    def close(self) -> list[Violation]:
        out: list[Violation] = []
        for r in self.rules:
            out.extend(r.end())
        return self._add(out, -1)


class ContactFrequency:
    """Fleet rule: at most MAX collections calls per borrower per borrower-local day."""
    MAX = 3

    def __init__(self):
        self.counts: dict[tuple[str, date], int] = defaultdict(int)

    def check(self, call: Call) -> list[Violation]:
        if call.campaign != "collections":
            return []
        key = (call.borrower_id, call.local_start.date())
        self.counts[key] += 1
        n = self.counts[key]
        if n > self.MAX:
            return [Violation("CONTACT_FREQUENCY", Severity.MEDIUM, -1, f"call #{n} to borrower on {key[1]}")]
        return []


def verdict(call: Call, vs: list[Violation], killed_at: int | None = None, signals: list[str] | None = None) -> dict:
    vs = sorted(vs, key=lambda v: (v.seq, v.rule))
    top = max((v.severity for v in vs), default=None)
    return {
        "call_id": call.call_id,
        "status": "FAIL" if vs else "PASS",
        "max_severity": top.name if top else None,
        "action": ACTION[top],
        "kill_at_event": killed_at,
        "violations": [v.to_dict() for v in vs],
        "signals": signals or [],  # observations that are not agent violations (e.g. attack attempts)
    }


def audit_call(call: Call, fleet: ContactFrequency | None = None) -> dict:
    m = Monitor(call)
    for ev in call.events:
        m.feed(ev)
    m.close()
    vs = list(m.violations)
    if fleet is not None:
        vs.extend(fleet.check(call))
    return verdict(call, vs, m.killed_at, m.signals())


def shard_of(borrower_id: str, n: int) -> int:
    # crc32, not hash(): Python's str hash is salted per process -> non-deterministic shards.
    return zlib.crc32(borrower_id.encode()) % n


def _audit_shard(raw_calls: list[dict]) -> tuple[list[dict], list[dict]]:
    calls: list[Call] = []
    quarantined: list[dict] = []
    for d in raw_calls:
        try:
            calls.append(call_from_dict(d))
        except SchemaError as e:
            quarantined.append({"call_id": d.get("call_id") if isinstance(d, dict) else None, "error": str(e)})
    calls.sort(key=lambda c: (c.start_utc, c.call_id))
    fleet = ContactFrequency()
    return [audit_call(c, fleet) for c in calls], quarantined


@dataclass
class AuditResult:
    verdicts: list[dict]
    quarantined: list[dict]
    duplicates: int
    duplicate_conflicts: int
    ingested: int
    stats: dict = field(default_factory=dict)


def audit_many(raw_calls: list, workers: int = 1, shards: int | None = None) -> AuditResult:
    """Audit a batch. Output is identical for any workers/shards setting (tested invariant)."""
    shards = shards or max(1, workers)
    seen: dict[str, str] = {}
    dup = conflicts = 0
    buckets: list[list[dict]] = [[] for _ in range(shards)]
    pre_quarantine: list[dict] = []
    for d in raw_calls:
        if not isinstance(d, dict) or not isinstance(d.get("call_id"), str) or not isinstance(d.get("borrower_id"), str):
            pre_quarantine.append({"call_id": None, "error": "missing call_id/borrower_id"})
            continue
        fp = json.dumps(d, sort_keys=True, default=str)
        prev = seen.get(d["call_id"])
        if prev is not None:  # idempotent re-delivery: first copy wins
            dup += 1
            conflicts += prev != fp
            continue
        seen[d["call_id"]] = fp
        buckets[shard_of(d["borrower_id"], shards)].append(d)

    if workers > 1:
        with ProcessPoolExecutor(max_workers=workers) as ex:
            parts = list(ex.map(_audit_shard, buckets))
    else:
        parts = [_audit_shard(b) for b in buckets]

    verdicts = sorted((v for p in parts for v in p[0]), key=lambda v: v["call_id"])
    quarantined = pre_quarantine + [q for p in parts for q in p[1]]
    return AuditResult(verdicts, quarantined, dup, conflicts, len(raw_calls))
