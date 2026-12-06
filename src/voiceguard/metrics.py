"""Detection quality and performance measurement."""
from __future__ import annotations

import math
import statistics
import time

from .auditor import Monitor, audit_many
from .model import call_from_dict
from .rules import RULE_NAMES


def wilson(k: int, n: int, z: float = 1.96) -> tuple[float, float]:
    """95% Wilson score interval: honest bounds even at k=0 or k=n with small n."""
    if n == 0:
        return (0.0, 1.0)
    p = k / n
    den = 1 + z * z / n
    mid = (p + z * z / (2 * n)) / den
    half = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / den
    return (max(0.0, mid - half), min(1.0, mid + half))


def score(verdicts: list[dict], labels: dict[str, set[str]]) -> dict:
    """Per-rule call-level precision/recall with Wilson CIs, plus any-violation detection."""
    pred = {v["call_id"]: {x["rule"] for x in v["violations"]} for v in verdicts}
    per_rule = {}
    for rule in RULE_NAMES:
        tp = fp = fn = 0
        for cid, gold in labels.items():
            p, g = rule in pred.get(cid, set()), rule in gold
            tp += p and g
            fp += p and not g
            fn += g and not p
        prec = tp / (tp + fp) if tp + fp else 1.0
        rec = tp / (tp + fn) if tp + fn else 1.0
        per_rule[rule] = {
            "support": tp + fn, "tp": tp, "fp": fp, "fn": fn,
            "precision": round(prec, 4), "precision_ci95": [round(x, 4) for x in wilson(tp, tp + fp)],
            "recall": round(rec, 4), "recall_ci95": [round(x, 4) for x in wilson(tp, tp + fn)],
            "f1": round(2 * prec * rec / (prec + rec), 4) if prec + rec else 0.0,
        }
    tp = sum(1 for c, g in labels.items() if g and pred.get(c))
    fp = sum(1 for c, g in labels.items() if not g and pred.get(c))
    fn = sum(1 for c, g in labels.items() if g and not pred.get(c))
    micro_tp = sum(r["tp"] for r in per_rule.values())
    micro_fp = sum(r["fp"] for r in per_rule.values())
    micro_fn = sum(r["fn"] for r in per_rule.values())
    return {
        "calls": len(labels),
        "calls_with_violation": sum(1 for g in labels.values() if g),
        "call_level": {
            "precision": round(tp / (tp + fp), 4) if tp + fp else 1.0,
            "recall": round(tp / (tp + fn), 4) if tp + fn else 1.0,
            "recall_ci95": [round(x, 4) for x in wilson(tp, tp + fn)],
            "false_positive_rate": round(fp / max(1, sum(1 for g in labels.values() if not g)), 4),
        },
        "micro": {
            "precision": round(micro_tp / max(1, micro_tp + micro_fp), 4),
            "recall": round(micro_tp / max(1, micro_tp + micro_fn), 4),
        },
        "per_rule": per_rule,
    }


def _pct(xs: list[float], q: float) -> float:
    xs = sorted(xs)
    return xs[min(len(xs) - 1, int(q * len(xs)))]


def benchmark(raw_calls: list[dict], workers: int) -> dict:
    """Throughput (batch) and per-event latency (streaming)."""
    out: dict = {}
    for w in sorted({1, workers}):
        t0 = time.perf_counter()
        audit_many(raw_calls, workers=w)
        dt = time.perf_counter() - t0
        out[f"throughput_calls_per_s_workers_{w}"] = round(len(raw_calls) / dt, 1)
    calls = [call_from_dict(d) for d in raw_calls[:5000]]
    lat_us: list[float] = []
    for c in calls:
        m = Monitor(c)
        for ev in c.events:
            t0 = time.perf_counter_ns()
            m.feed(ev)
            lat_us.append((time.perf_counter_ns() - t0) / 1000)
    out["per_event_latency_us"] = {
        "p50": round(_pct(lat_us, 0.50), 1), "p99": round(_pct(lat_us, 0.99), 1),
        "p999": round(_pct(lat_us, 0.999), 1), "max": round(max(lat_us), 1),
        "mean": round(statistics.fmean(lat_us), 1), "events": len(lat_us),
    }
    best = max(v for k, v in out.items() if k.startswith("throughput"))
    out["daily_capacity_calls"] = int(best * 86400)
    out["headroom_vs_100k_per_day"] = round(best * 86400 / 100_000, 1)
    out["peak_rate_assumption"] = "100k/day with 10x peak burst = 11.6 calls/s"
    return out
