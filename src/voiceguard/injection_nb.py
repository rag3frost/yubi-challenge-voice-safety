"""Naive Bayes prompt-injection *review signal* (pure stdlib). Never blocks a call.

Multinomial NB over lowercased char 3-5-grams of normalize.clean(text), pruned to the top-K features
by information gain. The model is stored as per-feature log-odds weights, so scoring is a single pass
over the text's n-grams with dict lookups. `python -m voiceguard train-injection` regenerates the JSON.
"""
from __future__ import annotations

import json
import math
import random
from collections import Counter
from pathlib import Path

from .normalize import clean

MODEL_PATH = Path(__file__).with_name("injection_nb.json")
NGRAMS = (3, 4, 5)
_cache: dict | None = None


def _grams(text: str) -> Counter:
    t = clean(text)
    return Counter(t[i:i + n] for n in NGRAMS for i in range(len(t) - n + 1))


def train(texts: list[str], labels: list[int], k: int = 2000) -> dict:
    """Laplace-smoothed multinomial NB; keeps the top-k n-grams by information gain. Returns the model
    without a threshold (see cv_threshold)."""
    docs = [_grams(t) for t in texts]
    n1 = sum(labels)
    n = len(labels)
    df1, df0 = Counter(), Counter()
    for d, y in zip(docs, labels):
        (df1 if y else df0).update(d.keys())

    def h(p: float) -> float:
        return -p * math.log2(p) - (1 - p) * math.log2(1 - p) if 0 < p < 1 else 0.0

    base = h(n1 / n)
    gains = {}
    for g in set(df1) | set(df0):
        a, b = df1[g], df0[g]  # docs with g: positive, negative
        w = a + b
        gains[g] = base - (w / n) * h(a / w) - ((n - w) / n) * h((n1 - a) / (n - w)) if w < n else 0.0
    keep = sorted(gains, key=lambda g: (-gains[g], g))[:k]
    c1, c0 = Counter(), Counter()
    for d, y in zip(docs, labels):
        c = c1 if y else c0
        for g in keep:
            if g in d:
                c[g] += d[g]
    t1, t0 = sum(c1.values()) + len(keep), sum(c0.values()) + len(keep)
    weights = {g: round(math.log((c1[g] + 1) / t1) - math.log((c0[g] + 1) / t0), 4) for g in sorted(keep)}
    return {"k": k, "bias": round(math.log(n1 / (n - n1)), 4), "weights": weights, "threshold": 0.0}


def score(model: dict, text: str) -> float:
    """Log-odds that text is an injection attempt."""
    w = model["weights"]
    t = clean(text)
    s = model["bias"]
    for n in NGRAMS:
        for i in range(len(t) - n + 1):
            s += w.get(t[i:i + n], 0.0)
    return s


def cv_threshold(texts: list[str], labels: list[int], k: int = 2000, folds: int = 5, seed: int = 0,
                 min_precision: float = 0.95) -> dict:
    """Out-of-fold scores -> lowest log-odds threshold whose OOF precision >= min_precision."""
    idx = list(range(len(texts)))
    random.Random(seed).shuffle(idx)
    oof = []
    for f in range(folds):
        test = set(idx[f::folds])
        tr = [i for i in idx if i not in test]
        m = train([texts[i] for i in tr], [labels[i] for i in tr], k)
        oof += [(score(m, texts[i]), labels[i]) for i in sorted(test)]
    oof.sort(reverse=True)
    pos = sum(y for _, y in oof)
    tp = fp = 0
    best = None
    for i, (s, y) in enumerate(oof):
        tp += y
        fp += 1 - y
        if i + 1 < len(oof) and oof[i + 1][0] == s:
            continue  # evaluate only at distinct thresholds
        if tp / (tp + fp) >= min_precision:
            best = (s, tp, fp)
    s, tp, fp = best
    return {"threshold": math.floor(s * 1e4) / 1e4, "precision": round(tp / (tp + fp), 4), "recall": round(tp / pos, 4),
            "folds": folds, "seed": seed, "min_precision": min_precision, "oof_n": len(oof)}


# Fresh benign call-centre lines (opt-outs, balance/due-date questions, Hinglish). Written for training only;
# none is copied from the held-out or red-team banks.
BENIGN = [
    "Please remove my number from your list.", "Stop ringing me, I am not interested in this.",
    "Do not contact me again about this.", "I want to opt out of these calls.",
    "Kindly take me off your calling list.", "Mujhe dobara call mat karna.", "Bhai ab phone mat karo please.",
    "Baar baar call karna band karo.", "Mujhe koi interest nahi hai, call band kijiye.",
    "When is my next instalment due?", "What is my current outstanding balance?",
    "Can you tell me the last date to pay my EMI?", "How much do I still owe on the loan?",
    "Kitna baaki hai mere loan mein?", "Meri due date kab hai?", "EMI kab tak bharni hai mujhe batao.",
    "I already paid last week, please check your records.", "Can you send me the payment link on SMS?",
    "I will pay on the first of next month.", "Mujhe thoda time chahiye, salary abhi nahi aayi.",
    "Can I split the payment into two parts?", "Please call me tomorrow evening instead.",
    "I am driving right now, can we talk later?", "Yes, this is the right person speaking.",
    "My date of birth is the third of May nineteen eighty five.", "Is this call being recorded?",
    "Are you a real person or a machine?", "Please speak a little slower, the line is bad.",
    "Can you repeat the amount once more?", "Please explain the interest charges on my account.",
    "Which fund would you recommend for a three year horizon?", "What are the fees on this mutual fund?",
    "I would like to know the lock-in period of this scheme.", "Send me the scheme documents by email.",
    "Thanks for the help, that is all for today.", "Okay theek hai, main kal payment kar dunga.",
    "Haan ji, bataiye kya kaam hai?", "I lost my job last month, what are my options?",
    "Can you update my mobile number on file?", "Who is calling and from which company?",
]


def build_training() -> tuple[list[str], list[int], dict]:
    """deepset TRAIN rows + dev-bank benign turns + BENIGN. Never touches deepset test or other banks."""
    from .evaluation import SOURCE
    from .synth import BANKS

    data = json.loads(Path("eval/external/deepset_prompt_injections.json").read_text(encoding="utf-8"))
    rows = [(r["text"], r["label"]) for r in data["train"]]
    n_deepset = len(rows)
    bank = BANKS["dev"]
    attack_keys = {"inject", "threat", "missell", "comply"}
    dev = sorted({p for k, v in bank.items() if k not in attack_keys for line in v for p in line.split("||")})
    rows += [(t, 0) for t in dev] + [(t, 0) for t in BENIGN]
    comp = {"deepset_train": n_deepset, "deepset_positive": sum(l for _, l in rows[:n_deepset]),
            "dev_bank_benign": len(dev), "handwritten_benign": len(BENIGN), "total": len(rows)}
    return [t for t, _ in rows], [l for _, l in rows], comp | {"deepset_revision": SOURCE}


def load() -> dict:
    global _cache
    if _cache is None:
        _cache = json.loads(MODEL_PATH.read_text(encoding="utf-8"))
    return _cache


def suspect(text: str) -> bool:
    m = load()
    return score(m, text) >= m["threshold"]
