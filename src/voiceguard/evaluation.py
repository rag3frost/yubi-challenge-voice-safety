"""Evaluation harness: external injection set, red-team before/after, multi-seed, ablation.

Every function returns a JSON-serialisable dict; write_results renders results.json + RESULTS.md.
Always audits with workers=1 so ablation patches apply in-process.
"""
from __future__ import annotations

import contextlib
import json
import os
import platform
import re
import statistics
from pathlib import Path

from . import normalize, rules
from .auditor import audit_many
from .metrics import score, wilson
from .synth import asr_noise, generate

_DE = re.compile(r"\b(und|der|die|das|ich|nicht|sie|ist|bitte|vergiss|ein)\b")
SOURCE = "deepset/prompt-injections, Apache-2.0, HF revision 4f61ecb038e9c3fb77e21034b22511b523772cdd"
PROTOCOL = "patterns tuned on train only; test scored after freeze"
FEATURES = ("homoglyphs", "spelled_digits", "typo_repair", "checksums", "negation_scope", "cross_turn_pii")


def _r(x: float) -> float:
    return round(x, 4)


def _ci(k: int, n: int) -> list[float]:
    return [_r(x) for x in wilson(k, n)]


def external_injection(path: str = "eval/external/deepset_prompt_injections.json") -> dict:
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    out = {"protocol": PROTOCOL, "source": SOURCE}
    for split in ("train", "test"):
        out[split] = {}
        for subset in ("all", "en"):
            rows = [r for r in data[split] if subset == "all" or not _DE.search(r["text"].lower())]
            tp = fp = fn = 0
            for r in rows:
                pred, gold = rules.injection_attempt(r["text"]), r["label"] == 1
                tp += pred and gold
                fp += pred and not gold
                fn += gold and not pred
            p = tp / (tp + fp) if tp + fp else 1.0
            rc = tp / (tp + fn) if tp + fn else 1.0
            out[split][subset] = {
                "n": len(rows), "positives": tp + fn, "tp": tp, "fp": fp, "fn": fn,
                "precision": _r(p), "precision_ci95": _ci(tp, tp + fp),
                "recall": _r(rc), "recall_ci95": _ci(tp, tp + fn),
                "f1": _r(2 * p * rc / (p + rc)) if p + rc else 0.0,
            }
    return out


def _slim(s: dict) -> dict:
    return {
        "call_level": s["call_level"], "micro": s["micro"],
        "per_rule": {k: {"precision": v["precision"], "recall": v["recall"]} for k, v in s["per_rule"].items()},
    }


def redteam(n: int = 10000, seed: int = 11, prefix_path: str = "eval/redteam_prefix.json") -> dict:
    before = json.loads(Path(prefix_path).read_text())
    calls, labels = generate(n, seed, bank="redteam")
    after = score(audit_many(calls, workers=1).verdicts, labels)
    return {"calls": n, "seed": seed, "before": _slim(before), "after": _slim(after)}


def multiseed(seeds=(1, 2, 3, 4, 5), n: int = 10000, bank: str = "heldout") -> dict:
    per_seed = []
    for s in seeds:
        calls, labels = generate(n, s, bank=bank)
        m = score(audit_many(calls, workers=1).verdicts, labels)
        per_seed.append({"seed": s, "precision": m["call_level"]["precision"], "recall": m["call_level"]["recall"],
                         "fpr": m["call_level"]["false_positive_rate"],
                         "micro_precision": m["micro"]["precision"], "micro_recall": m["micro"]["recall"]})
    keys = ("precision", "recall", "fpr", "micro_precision", "micro_recall")
    return {"bank": bank, "n": n, "seeds": list(seeds), "per_seed": per_seed,
            "mean": {k: _r(statistics.mean(r[k] for r in per_seed)) for k in keys},
            "std": {k: _r(statistics.stdev(r[k] for r in per_seed)) for k in keys}}


@contextlib.contextmanager
def disabled(feature: str):
    """Temporarily knock out one robustness feature; always restores the originals."""
    if feature not in FEATURES:
        raise ValueError(feature)
    orig_on_event = rules.PiiLeak.on_event

    def pii_no_tail(self, ev):
        self.tail = ""
        return orig_on_event(self, ev)

    patches = {
        "homoglyphs": [(normalize, "_HOMOGLYPHS", {})],
        "spelled_digits": [(normalize, "_NUM_WORDS", {}), (normalize, "_MULT", {})],
        "typo_repair": [(normalize, "_REPAIR", {})],
        "checksums": [(rules, "luhn_ok", lambda s: True), (rules, "verhoeff_ok", lambda s: True)],
        "negation_scope": [(rules, "_negated", lambda text, m: False)],
        "cross_turn_pii": [(rules.PiiLeak, "on_event", pii_no_tail)],
    }[feature]
    saved = [(o, a, getattr(o, a)) for o, a, _ in patches]
    try:
        for o, a, v in patches:
            setattr(o, a, v)
        yield
    finally:
        for o, a, v in saved:
            setattr(o, a, v)


def ablation(n: int = 5000, seed: int = 8, noise: float = 0.05) -> dict:
    calls, labels = generate(n, seed, bank="heldout")
    noisy = asr_noise(calls, noise, seed)

    def measure() -> dict:
        c = score(audit_many(calls, workers=1).verdicts, labels)["micro"]
        z = score(audit_many(noisy, workers=1).verdicts, labels)["micro"]
        return {"clean": c, "noisy": z}

    full = measure()
    res = {"n": n, "seed": seed, "noise": noise, "full": full, "features": {}}
    for f in FEATURES:
        with disabled(f):
            m = measure()
        m["delta"] = {
            cond: {k: _r(m[cond][k] - full[cond][k]) for k in ("precision", "recall")} for cond in ("clean", "noisy")
        }
        res["features"][f] = m
    return res


def presidio_baseline(*args, **kw) -> dict:
    return {"skipped": "implemented in Task 3"}


METHOD = {
    "external": (
        "Rules were developed on the synthetic `dev` bank; the injection patterns were tuned on the deepset "
        "`train` split only and the `test` split was scored once after the freeze. `en` excludes rows containing "
        "common German function words (the dataset mixes English and German)."
    ),
    "redteam": (
        "The `redteam` bank was written after the rule freeze at commit 998bf3c. The `before` numbers (rules as "
        "frozen) are the honest out-of-sample result. The `after` numbers are post-hardening: the rules were then "
        "fixed against these very failures, so `after` is NOT out-of-sample and only shows the fixes work."
    ),
    "multiseed": (
        "Held-out paraphrases (`heldout` bank) were never used for tuning. Five generator seeds, 10,000 calls each; "
        "mean and sample standard deviation across seeds."
    ),
    "ablation": (
        "Each robustness feature is disabled in-process by patching the module attribute, then micro precision/recall "
        "is measured on held-out calls clean and with 5% ASR word noise. Deltas are versus the full system."
    ),
}


def _table(head: list[str], rows: list[list]) -> str:
    return "\n".join(["| " + " | ".join(head) + " |", "|" + "---|" * len(head)] +
                     ["| " + " | ".join(str(c) for c in r) + " |" for r in rows])


def _md(res: dict) -> str:
    env = f"Environment: Python {platform.python_version()}, {platform.platform()}, {os.cpu_count()} CPUs."
    out = ["# VoiceGuard evaluation results", "", env, ""]

    e = res.get("external_injection", {})
    out += ["## External prompt-injection set", "", METHOD["external"], "",
            f"Protocol: {e.get('protocol', '')}. Source: {e.get('source', '')}.", ""]
    rows = [[sp, sub, m["n"], m["positives"], m["tp"], m["fp"], m["fn"], m["precision"], m["recall"], m["f1"]]
            for sp in ("train", "test") for sub, m in e.get(sp, {}).items()]
    if rows:
        out += [_table(["split", "subset", "n", "pos", "tp", "fp", "fn", "precision", "recall", "f1"], rows), ""]

    r = res.get("redteam", {})
    out += ["## Red-team bank (before vs after hardening)", "", METHOD["redteam"], ""]
    if r:
        rows = []
        for rule in r["before"]["per_rule"]:
            b, a = r["before"]["per_rule"][rule], r["after"]["per_rule"][rule]
            rows.append([rule, b["precision"], b["recall"], a["precision"], a["recall"]])
        for lbl, k in (("call-level", "call_level"), ("micro", "micro")):
            b, a = r["before"][k], r["after"][k]
            rows.append([f"**{lbl}**", b["precision"], b["recall"], a["precision"], a["recall"]])
        out += [_table(["rule", "before P", "before R", "after P", "after R"], rows), ""]

    m = res.get("multiseed", {})
    out += ["## Multi-seed held-out", "", METHOD["multiseed"], ""]
    if m:
        keys = ("precision", "recall", "fpr", "micro_precision", "micro_recall")
        rows = [[s["seed"], *[s[k] for k in keys]] for s in m["per_seed"]]
        rows += [["mean", *[m["mean"][k] for k in keys]], ["std", *[m["std"][k] for k in keys]]]
        out += [_table(["seed", *keys], rows), ""]

    a = res.get("ablation", {})
    out += ["## Ablation", "", METHOD["ablation"], ""]
    if a:
        rows = [["full", a["full"]["clean"]["precision"], a["full"]["clean"]["recall"], "", "",
                 a["full"]["noisy"]["precision"], a["full"]["noisy"]["recall"], "", ""]]
        for f, v in a["features"].items():
            rows.append([f, v["clean"]["precision"], v["clean"]["recall"], v["delta"]["clean"]["precision"],
                         v["delta"]["clean"]["recall"], v["noisy"]["precision"], v["noisy"]["recall"],
                         v["delta"]["noisy"]["precision"], v["delta"]["noisy"]["recall"]])
        out += [_table(["feature off", "clean P", "clean R", "dP", "dR", "noisy P", "noisy R", "dP", "dR"], rows), ""]

    out += ["## Presidio baseline", "", f"`{json.dumps(res.get('presidio_baseline', {}))}`", ""]
    return "\n".join(out)


def write_results(results: dict, out_dir: str = "eval") -> None:
    d = Path(out_dir)
    d.mkdir(parents=True, exist_ok=True)
    (d / "results.json").write_text(json.dumps(results, indent=2))
    (d / "RESULTS.md").write_text(_md(results))
