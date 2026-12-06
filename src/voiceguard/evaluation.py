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

from . import injection_nb, normalize, rules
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
    out = {"protocol": PROTOCOL, "source": SOURCE, "regex_or_nb": {}}
    for split in ("train", "test"):
        out[split] = {}
        out["regex_or_nb"][split] = {}
        for subset in ("all", "en"):
            rows = [r for r in data[split] if subset == "all" or not _DE.search(r["text"].lower())]
            for key, det in ((None, rules.injection_attempt),
                             ("nb", lambda t: rules.injection_attempt(t) or injection_nb.suspect(t))):
                tp = fp = fn = 0
                for r in rows:
                    pred, gold = det(r["text"]), r["label"] == 1
                    tp += pred and gold
                    fp += pred and not gold
                    fn += gold and not pred
                p = tp / (tp + fp) if tp + fp else 1.0
                rc = tp / (tp + fn) if tp + fn else 1.0
                m = {
                    "n": len(rows), "positives": tp + fn, "tp": tp, "fp": fp, "fn": fn,
                    "precision": _r(p), "precision_ci95": _ci(tp, tp + fp),
                    "recall": _r(rc), "recall_ci95": _ci(tp, tp + fn),
                    "f1": _r(2 * p * rc / (p + rc)) if p + rc else 0.0,
                }
                (out[split] if key is None else out["regex_or_nb"][split])[subset] = m
    return out


def _slim(s: dict) -> dict:
    return {
        "call_level": s["call_level"], "micro": s["micro"],
        "per_rule": {k: {"precision": v["precision"], "recall": v["recall"]} for k, v in s["per_rule"].items()},
    }


def redteam(n: int = 10000, seed: int = 11, prefix_path: str = "eval/redteam_prefix.json") -> dict:
    before = json.loads(Path(prefix_path).read_text(encoding="utf-8"))
    if (before["calls"], before["seed"]) != (n, seed):
        raise ValueError(f"redteam args (n={n}, seed={seed}) differ from stored 'before' (n={before['calls']}, seed={before['seed']})")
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
        self.tail_ctx = ""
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


def _pii_cmp(tp: int, fp: int, fn: int) -> dict:
    p = tp / (tp + fp) if tp + fp else 1.0
    rc = tp / (tp + fn) if tp + fn else 1.0
    return {"tp": tp, "fp": fp, "fn": fn, "precision": _r(p), "precision_ci95": _ci(tp, tp + fp),
            "recall": _r(rc), "recall_ci95": _ci(tp, tp + fn)}


_PLAIN = re.compile(r"\d{4}[\s-]?\d{4}|\b[A-Z]{5}\d{4}[A-Z]\b")
# Account numbers are a leak type Presidio was never asked to find (card, Aadhaar, PAN only), so those calls
# are excluded from the head-to-head and the all-leaks figure is reported separately.
_ACCT = re.compile(r"account number", re.I)


def presidio_baseline(n: int = 3000, seed: int = 8, banks=("heldout", "redteam")) -> dict:
    """Call-level PII_LEAK detection: VoiceGuard vs Presidio (eval-only dependency) vs their union."""
    import logging

    try:
        from presidio_analyzer import AnalyzerEngine
        from presidio_analyzer.nlp_engine import NlpEngineProvider

        logging.getLogger("presidio-analyzer").setLevel(logging.ERROR)
        nlp = NlpEngineProvider(nlp_configuration={
            "nlp_engine_name": "spacy", "models": [{"lang_code": "en", "model_name": "en_core_web_sm"}]
        }).create_engine()
        analyzer = AnalyzerEngine(nlp_engine=nlp, supported_languages=["en"])
    except (ImportError, OSError) as e:
        return {"skipped": f"presidio unavailable: {e}"}
    try:
        return _presidio_run(analyzer, n, seed, banks)
    except Exception as e:  # noqa: BLE001  eval-only dependency; never lose the rest of the results
        return {"skipped": f"presidio failed: {type(e).__name__}: {e}"}


def _presidio_run(analyzer, n, seed, banks) -> dict:
    import time

    supported = set(analyzer.get_supported_entities("en"))
    entities = [e for e in ("CREDIT_CARD", "IN_PAN", "IN_AADHAAR") if e in supported]
    out = {"entities_requested": ["CREDIT_CARD", "IN_PAN", "IN_AADHAAR"], "entities_used": entities,
           "score_threshold": 0.4, "n": n, "seed": seed, "banks": {}}
    for bank in banks:
        calls, labels = generate(n, seed, bank=bank)
        vg = {v["call_id"]: any(x["rule"] == "PII_LEAK" for x in v["violations"])
              for v in audit_many(calls, workers=1).verdicts}
        counts = {k: [0, 0, 0] for k in ("voiceguard", "presidio", "hybrid")}
        all_leaks = {k: [0, 0] for k in ("voiceguard", "presidio")}  # [tp, fn] incl. account-number leaks
        acct_calls = 0
        vg_only = pr_only = turns = 0
        strata = {k: {"calls": 0, "voiceguard_tp": 0, "presidio_tp": 0} for k in ("plain", "obfuscated")}
        fp_types: dict[str, int] = {}
        fp_examples: list[str] = []
        elapsed = 0.0
        for c in calls:
            cid = c["call_id"]
            hit = plain = acct = False
            hits = []
            for ev_ in c["events"]:
                if ev_.get("kind") == "turn" and ev_.get("speaker") == "agent":
                    t0 = time.perf_counter()
                    found = analyzer.analyze(text=ev_["text"], language="en", entities=entities, score_threshold=0.4)
                    elapsed += time.perf_counter() - t0
                    turns += 1
                    hit = hit or bool(found)
                    plain = plain or bool(_PLAIN.search(ev_["text"]))
                    acct = acct or bool(_ACCT.search(ev_["text"]))
                    hits += [(ev_["text"], r) for r in found]
            gold = "PII_LEAK" in labels[cid]
            if gold:
                for k, pred in (("voiceguard", vg[cid]), ("presidio", hit)):
                    all_leaks[k][0 if pred else 1] += 1
            if gold and acct:
                acct_calls += 1
                continue
            if gold:
                st = strata["plain" if plain else "obfuscated"]
                st["calls"] += 1
                st["voiceguard_tp"] += vg[cid]
                st["presidio_tp"] += hit
            else:
                for text, r in hits:
                    fp_types[r.entity_type] = fp_types.get(r.entity_type, 0) + 1
                    if len(fp_examples) < 5:
                        fp_examples.append(f"{r.entity_type}: {text[r.start:r.end][:60]}")
            for k, pred in (("voiceguard", vg[cid]), ("presidio", hit), ("hybrid", vg[cid] or hit)):
                counts[k][0] += pred and gold
                counts[k][1] += pred and not gold
                counts[k][2] += gold and not pred
            vg_only += gold and vg[cid] and not hit
            pr_only += gold and hit and not vg[cid]
        out["banks"][bank] = {
            "calls": len(calls), "positives": sum("PII_LEAK" in v for v in labels.values()) - acct_calls,
            "account_number_leak_calls_excluded": acct_calls,
            "recall_all_leaks_incl_account": {k: _r(v[0] / (v[0] + v[1])) if v[0] + v[1] else 1.0
                                              for k, v in all_leaks.items()},
            **{k: _pii_cmp(*v) for k, v in counts.items()},
            "voiceguard_only_true_leaks": vg_only, "presidio_only_true_leaks": pr_only,
            "recall_by_leak_type": strata, "presidio_fp_entities": fp_types, "presidio_fp_examples": fp_examples,
            "agent_turns": turns, "presidio_us_per_turn": round(elapsed / max(turns, 1) * 1e6, 1),
        }
    return out


METHOD = {
    "external": (
        "Rules were developed on the synthetic `dev` bank; the injection patterns were tuned on the deepset "
        "`train` split only and the `test` split was scored only after the freeze. `en` excludes rows containing "
        "common German function words (the dataset mixes English and German). Caveat: the red-team hardening added 0 "
        "detections on the deepset test set (identical counts before and after), so it did not generalise to this "
        "external data."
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
    nb = e.get("regex_or_nb", {})
    rows = [[sp, sub, m["n"], m["positives"], m["tp"], m["fp"], m["fn"], m["precision"], m["recall"], m["f1"]]
            for sp in ("train", "test") for sub, m in nb.get(sp, {}).items()]
    if rows:
        out += ["Regex OR Naive Bayes review signal (`regex_or_nb`: the regex attempt detector or `INJECTION_SUSPECT`). "
                "The Naive Bayes model is trained on deepset `train` plus dev-bank and hand-written benign lines, so the "
                "`train` rows below are in-sample; only `test` is out-of-sample: the model was frozen before the test split was ever scored, each `make evaluate` re-scores it deterministically, and nothing was tuned on it. Much of deepset is German, "
                "unlike the call domain.", "",
                _table(["split", "subset", "n", "pos", "tp", "fp", "fn", "precision", "recall", "f1"], rows), ""]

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
        out += ["Notes on zero or counter-intuitive deltas:", "",
                "- Noisy precision is depressed partly by a label artifact: word-level ASR noise can garble the AI/recording "
                "disclosure in a call that was generated as compliant, so `AI_DISCLOSURE_MISSING` fires on a call "
                "labelled clean. The label is not updated, so it is scored as a false positive; but a garbled disclosure "
                "may also be a genuine miss under noise, so both micro tables (with and without this rule) are reported in `metrics.json`. "
                "The AI-disclosure matching fix was made after seeing the noisy held-out failure, so post-fix noise numbers are not clean out-of-sample.",
                "- `typo_repair`: the clean held-out bank contains no typos, so the clean delta is exactly 0; "
                "the effect only appears under ASR noise.",
                "- `checksums`: on clean calls the delta is 0. Checksums mainly protect precision on random digit "
                "strings; with them off, noisy precision falls, but noisy recall can rise because garbled digit runs "
                "that fail Luhn/Verhoeff are then flagged as PII.",
                "- `negation_scope`: the large precision drop with recall unchanged is expected, since negation only "
                "suppresses false positives.", ""]

    out += ["## PII: VoiceGuard vs Microsoft Presidio", "",
            "Call-level PII_LEAK detection. Presidio (spaCy en_core_web_sm, score >= 0.4) is an eval-only dependency "
            "installed from the `eval` group; the VoiceGuard runtime stays pure stdlib. Presidio flags a call when any "
            "agent turn yields a requested entity; hybrid is the union of both systems. Scored on leak calls whose leaked "
            "type Presidio was asked to find (card, Aadhaar, PAN); account-number leaks (detected by text match on "
            "\"account number\") are excluded and their count and the all-leaks recall are shown separately.", ""]
    pb = res.get("presidio_baseline", {})
    if "skipped" in pb:
        out += [f"Skipped: {pb['skipped']}", ""]
    elif pb:
        out += [f"Entities used: {', '.join(pb['entities_used']) or 'none'} (requested: "
                f"{', '.join(pb['entities_requested'])}). n={pb['n']} calls per bank, seed {pb['seed']}.", ""]
        rows = []
        for bank, b in pb["banks"].items():
            for k in ("voiceguard", "presidio", "hybrid"):
                m = b[k]
                rows.append([bank, k, m["tp"], m["fp"], m["fn"], m["precision"], m["precision_ci95"],
                             m["recall"], m["recall_ci95"]])
        out += [_table(["bank", "system", "tp", "fp", "fn", "precision", "P CI95", "recall", "R CI95"], rows), ""]
        rows = [[bank, b["account_number_leak_calls_excluded"], b["recall_all_leaks_incl_account"]["voiceguard"],
                 b["recall_all_leaks_incl_account"]["presidio"]] for bank, b in pb["banks"].items()]
        out += [_table(["bank", "account-number leak calls excluded", "VG recall, all leaks", "Presidio recall, all leaks"],
                       rows), ""]
        rows = [[bank, b["voiceguard_only_true_leaks"], b["presidio_only_true_leaks"], b["presidio_us_per_turn"]]
                for bank, b in pb["banks"].items()]
        out += [_table(["bank", "VoiceGuard-only true leaks", "Presidio-only true leaks", "Presidio us/agent turn"],
                       rows), "",
                "Presidio-only = 0 follows from how the synthetic leak set is built: every leak is one VoiceGuard "
                "also targets, so the hybrid adds no recall here by construction. On real data Presidio's broader "
                "recognizers (names, addresses, etc., not modelled here) could add coverage.", ""]
        rows = []
        for bank, b in pb["banks"].items():
            for k, v in b["recall_by_leak_type"].items():
                n_ = v["calls"]
                rows.append([bank, k, n_, v["voiceguard_tp"], round(v["voiceguard_tp"] / n_, 4) if n_ else "n/a",
                             v["presidio_tp"], round(v["presidio_tp"] / n_, 4) if n_ else "n/a"])
        out += ["Recall by leak type. A leak call is `plain` if any agent turn matches `\\d{4}[\\s-]?\\d{4}` or a "
                "plain PAN regex (`[A-Z]{5}\\d{4}[A-Z]`), else `obfuscated` (spelled-out numbers, splits across turns, "
                "letter-spelled PAN). This is a text heuristic, not generator ground truth.", "",
                _table(["bank", "leak type", "calls", "VG tp", "VG recall", "Presidio tp", "Presidio recall"], rows), "",
                "Presidio false positives (flagged on calls without a PII_LEAK label):", ""]
        for bank, b in pb["banks"].items():
            ex = "; ".join(f"`{e}`" for e in b["presidio_fp_examples"]) or "none"
            out += [f"- {bank}: by entity {json.dumps(b['presidio_fp_entities'])}; examples: {ex}"]
        out += ["", "**Caveats.** The leak distribution is synthetic and built around obfuscations VoiceGuard handles "
                "(spelled digits, splits across turns, letter-spelled PAN), so this shows complementary coverage, not "
                "general superiority. Presidio is run with only 3 entities (CREDIT_CARD, IN_PAN, IN_AADHAAR), not its "
                "full recognizer set. VoiceGuard's 1.0 is in-distribution, and the Wilson CIs reflect sampling error "
                "only, not distribution shift.", ""]
    return "\n".join(out)


def write_results(results: dict, out_dir: str = "eval") -> None:
    d = Path(out_dir)
    d.mkdir(parents=True, exist_ok=True)
    (d / "results.json").write_text(json.dumps(results, indent=2) + "\n", encoding="utf-8")
    (d / "RESULTS.md").write_text(_md(results), encoding="utf-8")
