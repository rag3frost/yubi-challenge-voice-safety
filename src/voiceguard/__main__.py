"""CLI.

  python -m voiceguard run      [--calls N] [--seed S] [--workers W] [--out DIR]
  python -m voiceguard audit    calls.jsonl [--workers W] [--out DIR]
  python -m voiceguard generate N out.jsonl [--seed S] [--bank dev|heldout]
  python -m voiceguard evaluate [--out eval]
  python -m voiceguard train-injection [--k 2000]
"""
from __future__ import annotations

import argparse
import datetime
import hashlib
import json
import os
import platform
import subprocess
import sys
import time
from pathlib import Path

from .auditor import audit_many
from .metrics import benchmark, score
from .report import write_html
from .synth import asr_noise, generate


def _read_jsonl(path: Path) -> tuple[list, list[dict]]:
    calls, bad = [], []
    with path.open(encoding="utf-8") as f:
        for ln, line in enumerate(f, 1):
            if not line.strip():
                continue
            try:
                calls.append(json.loads(line))
            except json.JSONDecodeError as e:
                bad.append({"call_id": None, "error": f"line {ln}: invalid JSON ({e.msg})"})
    return calls, bad


def _write_verdicts(out: Path, res) -> None:
    with (out / "verdicts.jsonl").open("w", encoding="utf-8") as f:
        for v in res.verdicts:
            f.write(json.dumps(v, ensure_ascii=False) + "\n")
    (out / "quarantine.json").write_text(json.dumps(res.quarantined, indent=1))


def _commit() -> str:
    """Code version for the audit trail: VOICEGUARD_COMMIT (set at docker build) or the local git HEAD."""
    if os.environ.get("VOICEGUARD_COMMIT"):
        return os.environ["VOICEGUARD_COMMIT"]
    try:
        return subprocess.run(["git", "rev-parse", "HEAD"], capture_output=True, text=True, timeout=5,
                              cwd=Path(__file__).parent).stdout.strip() or "unknown"
    except (OSError, subprocess.SubprocessError):
        return "unknown"


def _provenance(**source) -> dict:
    return {"generated_utc": datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="seconds"),
            "code_commit": _commit(), "python": platform.python_version(), "platform": platform.platform(),
            **source}


def _conservation(res) -> dict:
    ok = res.ingested == len(res.verdicts) + len(res.quarantined) + res.duplicates
    return {"ingested": res.ingested, "audited": len(res.verdicts), "quarantined": len(res.quarantined),
            "duplicates": res.duplicates, "duplicate_conflicts": res.duplicate_conflicts, "conserved": ok}


def cmd_run(a) -> int:
    out = Path(a.out)
    out.mkdir(parents=True, exist_ok=True)
    t0 = time.perf_counter()
    results = {"environment": {
        "python": platform.python_version(), "platform": platform.platform(), "cpus": os.cpu_count(),
        "workers": a.workers, "calls_per_bank": a.calls, "seed": a.seed, "p_violation": 0.3,
    }}
    results["provenance"] = _provenance(input="synthetic dev + heldout banks", calls_per_bank=a.calls, seed=a.seed,
                                        workers=a.workers)
    held_res = held_calls = None
    for bank in ("dev", "heldout"):
        calls, labels = generate(a.calls, seed=a.seed + (bank == "heldout"), bank=bank)
        res = audit_many(calls, workers=a.workers)
        results[bank] = score(res.verdicts, labels) | {"conservation": _conservation(res)}
        if bank == "heldout":
            held_res, held_calls = res, calls
            results["benchmark"] = benchmark(calls, a.workers)
            ex = "AI_DISCLOSURE_MISSING"
            ex_labels = {c: g - {ex} for c, g in labels.items()}
            full, excl = {}, {}
            for rate in (0.0, 0.02, 0.05, 0.10, 0.20):
                vs = audit_many(asr_noise(calls, rate, a.seed), workers=a.workers).verdicts
                sc = score(vs, labels)
                full[f"{rate:.2f}"] = sc["micro"]
                excl[f"{rate:.2f}"] = score(
                    [v | {"violations": [x for x in v["violations"] if x["rule"] != ex]} for v in vs], ex_labels)["micro"]
                if rate == 0.20:
                    results["asr_noise_per_rule_20"] = {
                        r: {k: m[k] for k in ("support", "precision", "recall")} for r, m in sc["per_rule"].items()}
            results["asr_noise_robustness"] = full
            results["asr_noise_robustness_excl_disclosure"] = excl
    _write_verdicts(out, held_res)
    results["wall_seconds"] = round(time.perf_counter() - t0, 2)
    (out / "metrics.json").write_text(json.dumps(results, indent=2))
    write_html(out / "report.html", results, held_res.verdicts, held_calls)

    h, b = results["heldout"], results["benchmark"]
    print(f"VoiceGuard  heldout calls={h['calls']}  with-violation={h['calls_with_violation']}")
    print(f"  call-level  precision={h['call_level']['precision']}  recall={h['call_level']['recall']}  FPR={h['call_level']['false_positive_rate']}")
    print(f"  {'rule':32} {'sup':>5} {'prec':>7} {'recall':>7}")
    for r, m in h["per_rule"].items():
        print(f"  {r:32} {m['support']:5d} {m['precision']:7.3f} {m['recall']:7.3f}")
    print(f"  throughput: {', '.join(f'{k[-9:]}={v}' for k, v in b.items() if k.startswith('throughput'))} calls/s")
    print(f"  per-event latency us: {b['per_event_latency_us']}")
    print(f"  capacity: {b['daily_capacity_calls']:,} calls/day ({b['headroom_vs_100k_per_day']}x of 100k)")
    print(f"  conservation: {h['conservation']}")
    print("  ASR word-error robustness (micro P/R): " + ", ".join(
        f"{k}: {v['precision']}/{v['recall']}" for k, v in results["asr_noise_robustness"].items()))
    print(f"  wrote {out}/report.html, metrics.json, verdicts.jsonl  ({results['wall_seconds']}s)")
    return 0 if h["conservation"]["conserved"] else 1


def cmd_audit(a) -> int:
    out = Path(a.out)
    out.mkdir(parents=True, exist_ok=True)
    calls, bad = _read_jsonl(Path(a.path))
    prov = _provenance(input=str(a.path), input_sha256=hashlib.sha256(Path(a.path).read_bytes()).hexdigest(),
                       records=len(calls) + len(bad), workers=a.workers)
    res = audit_many(calls, workers=a.workers)
    res.quarantined = bad + res.quarantined
    res.ingested += len(bad)
    _write_verdicts(out, res)
    summary = {"provenance": prov, "conservation": _conservation(res),
               "fail": sum(v["status"] == "FAIL" for v in res.verdicts),
               "by_rule": {}}
    for v in res.verdicts:
        for x in v["violations"]:
            summary["by_rule"][x["rule"]] = summary["by_rule"].get(x["rule"], 0) + 1
    (out / "summary.json").write_text(json.dumps(summary, indent=2))
    write_html(out / "report.html", {"audit_summary": summary, "provenance": prov}, res.verdicts, calls)
    print(json.dumps(summary, indent=2))
    return 0


def cmd_generate(a) -> int:
    calls, labels = generate(a.n, seed=a.seed, bank=a.bank)
    with open(a.path, "w", encoding="utf-8") as f:
        for c in calls:
            f.write(json.dumps(c, ensure_ascii=False) + "\n")
    with open(a.path + ".labels.json", "w") as f:
        json.dump({k: sorted(v) for k, v in labels.items()}, f, indent=0)
    print(f"wrote {len(calls)} calls to {a.path}")
    return 0


def cmd_evaluate(a) -> int:
    from . import evaluation as ev

    t0 = time.perf_counter()
    res = {"external_injection": ev.external_injection(), "redteam": ev.redteam(),
           "multiseed": ev.multiseed(), "ablation": ev.ablation(), "presidio_baseline": ev.presidio_baseline()}
    ev.write_results(res, a.out)
    t = res["external_injection"]["test"]["all"]
    print(f"external test: P={t['precision']} R={t['recall']} (n={t['n']})")
    rt = res["redteam"]
    print(f"redteam call-level before P/R={rt['before']['call_level']['precision']}/{rt['before']['call_level']['recall']}"
          f"  after={rt['after']['call_level']['precision']}/{rt['after']['call_level']['recall']}")
    ms = res["multiseed"]
    print(f"heldout 5 seeds: P={ms['mean']['precision']}+-{ms['std']['precision']} R={ms['mean']['recall']}+-{ms['std']['recall']}")
    for f, v in res["ablation"]["features"].items():
        print(f"  ablate {f:15} clean dP={v['delta']['clean']['precision']:+} dR={v['delta']['clean']['recall']:+}")
    print(f"  wrote {a.out}/results.json, RESULTS.md  ({time.perf_counter() - t0:.1f}s)")
    return 0


def cmd_train_injection(a) -> int:
    from . import injection_nb as nb

    texts, labels, comp = nb.build_training()
    cv = nb.cv_threshold(texts, labels, a.k)
    model = nb.train(texts, labels, a.k)
    model["threshold"] = cv["threshold"]
    model["cv"] = cv
    model["training"] = comp
    model["training_sha256"] = hashlib.sha256(json.dumps(sorted(zip(texts, labels)), ensure_ascii=False).encode()).hexdigest()
    model["deepset_revision"] = comp["deepset_revision"]
    nb.MODEL_PATH.write_text(json.dumps(model, sort_keys=True, ensure_ascii=False, separators=(",", ":")) + "\n", encoding="utf-8")
    print(f"trained on {comp}  CV P={cv['precision']} R={cv['recall']} threshold={cv['threshold']}  -> {nb.MODEL_PATH}")
    return 0


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="voiceguard")
    sub = p.add_subparsers(dest="cmd", required=True)
    r = sub.add_parser("run", help="generate data, audit, score, benchmark, report")
    r.add_argument("--calls", type=int, default=20000)
    r.add_argument("--seed", type=int, default=7)
    r.add_argument("--workers", type=int, default=min(4, os.cpu_count() or 1))
    r.add_argument("--out", default="out")
    r.set_defaults(fn=cmd_run)
    au = sub.add_parser("audit", help="audit your own JSONL call traces")
    au.add_argument("path")
    au.add_argument("--workers", type=int, default=min(4, os.cpu_count() or 1))
    au.add_argument("--out", default="out")
    au.set_defaults(fn=cmd_audit)
    g = sub.add_parser("generate", help="write synthetic labelled calls")
    g.add_argument("n", type=int)
    g.add_argument("path")
    g.add_argument("--seed", type=int, default=7)
    g.add_argument("--bank", choices=["dev", "heldout", "redteam"], default="heldout")
    g.set_defaults(fn=cmd_generate)
    e = sub.add_parser("evaluate", help="external, red-team, multi-seed, ablation evaluation")
    e.add_argument("--out", default="eval")
    e.set_defaults(fn=cmd_evaluate)
    t = sub.add_parser("train-injection", help="regenerate src/voiceguard/injection_nb.json")
    t.add_argument("--k", type=int, default=2000)
    t.set_defaults(fn=cmd_train_injection)
    a = p.parse_args(argv)
    return a.fn(a)


if __name__ == "__main__":
    sys.exit(main())
