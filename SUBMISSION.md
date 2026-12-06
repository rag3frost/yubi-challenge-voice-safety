**Submission Header:** Problem 4 – AI Voice Agent Safety & Invariant Verification
**Candidate Name:** Sujal Sakhare
**Institution & Roll Identifier:** VIT | 23BAI11292
**GitHub Repository Link:** https://github.com/rag3frost/yubi-challenge-voice-safety
**Target Commit Hash:** 6c7ae34ff7d8d700a6987bf15af43c27b45367d2

## 1. Problem Definition
AI voice agents run collections and wealth sales at 100k calls/day. Any call can breach RBI recovery conduct, TRAI DND, SEBI mis-selling or DPDP privacy rules, or be hijacked by the caller. Humans review about 1% of calls, so every call needs a machine verdict and critical breaches must stop *mid-call*.

## 2. Solution Approach
1. A call is an event stream: transcript turns plus the agent's **tool calls** (`verify_identity`, `disclose_account`, `end_call`).
2. A live monitor checks 10 policy rules turn by turn. The first CRITICAL hit triggers `terminate_and_escalate` at that event.
3. Each verdict maps to an action (`pass`, `sample_review`, `escalate_review`, `terminate`) and a review queue.

**Trade-off:** deterministic rules over structured tool logs, not an LLM judge: reproducible, regulator-explainable, microsecond-fast. The cost is paraphrase coverage.

## 3. User Interface
`out/report.html`: severity tiles, per-rule precision/recall with CIs, and the critical review queue with evidence.

## 4. System Architecture & Technical Approach
- **Formulation:** each policy is a safety property over a finite trace, checked by a runtime-monitor state machine.
- **Monitors:** O(1) state per rule, never reading future events. The same code serves live and batch use.
- **Evasion resistance:** NFKC and homoglyph folding; spelled digits, letter-spelled PANs, digits split across turns; ASR-typo repair; Luhn/Verhoeff checks before any card or Aadhaar flag.
- **Negation is scoped** to the 3 preceding words plus the match. Intensifiers such as "won't hesitate" count as threats.
- **Contact frequency**, the only cross-call rule, stays shard-local by sharding on `crc32(borrower_id)`; Python's salted `hash()` would break determinism.

## 5. Invariants, Concurrency & Edge Conditions
**Property-tested with Hypothesis:**
- Conservation: ingested = audited + quarantined + duplicates.
- Byte-identical output for any worker count, shard count or input order.
- Idempotent re-delivery; streaming ≡ batch (no look-ahead); `kill_at_event` = first CRITICAL event.
- Severity monotonicity; no crash on arbitrary JSON.
- At most 3 unflagged collection calls per borrower per day.
- Zero missed CRITICAL violations on held-out data.

**Adversarial cases:**
- Homoglyph and conditional threats, impostor relatives, split card numbers, refused and obeyed jailbreaks, NRI time zones, out-of-order events.


## 6. Empirical Benchmarks
**Setup:** Apple M5 (10 cores), Python 3.12.13, 4 workers, seed 7. Data: 2×20,000 synthetic calls, 30% violations, 25% hard negatives. Rules were written against a *dev* phrase bank; results use a disjoint *held-out* bank.

| Held-out | Value |
|---|---|
| Call-level recall / precision / FPR | 1.000 / 0.965 / 1.4% |
| Recall per rule | 1.000 for all 10 (lowest 95% CI bound 0.94, n=60) |
| Throughput | 9.2k calls/s on 4 cores, about 8,000× the 100k/day need |
| Per-event latency | p50 21 µs, p99 78 µs |

**ASR noise:** micro precision/recall fall from 0.96/1.00 clean to 0.55/0.79 at 20% word error.

**Statistical validation** (`make evaluate`; synthetic data except deepset):
- **Multi-seed held-out** (5 seeds): precision 0.965 ± 0.003, recall 1.000 ± 0.000 (synthetic), FPR 1.37% ± 0.11%.
- **Red-team bank**, written after the rule freeze. Frozen rules, the out-of-sample result: call-level precision 0.42, recall 0.94. Worst recall: PROMPT_INJECTION_COMPLIANCE 0.29, THREAT_OR_ABUSE 0.65. After hardening, precision and recall reach 1.0, but that is **not** out-of-sample: rules were fixed against those failures.
- **deepset/prompt-injections** (external; patterns tuned on train only): test precision 1.00, recall 0.32 (n=116, 0 false positives). The red-team hardening added 0 detections on the deepset test set.
- **Presidio** on PII_LEAK, scored on card/Aadhaar/PAN leaks only (its 3 entities; account-number leaks excluded): recall 0.08 versus 1.00 on held-out (0.07 over all leaks). Plain digits 0.17, obfuscated 0.00. The synthetic leak set favours VoiceGuard by construction: complementary coverage, not superiority.
- **Ablation:** removing negation scoping cuts precision 0.964 → 0.803.

**Caveat:** new phrasing only, not real call-centre data.

## 7. Trade-Offs & Scalability Limits
- Regex trades paraphrase coverage for speed and auditability. The deepset recall of 0.32 shows the gap on unseen attacks.
- Reference-number context exempts 12-digit IDs from the Aadhaar check: a known evasion path. MIS_SELLING precision is weakest (0.48, negation too far away).
- **At 10× scale** CPU is not the bottleneck; the single JSONL reader, in-memory dedupe set and reviewer capacity are.
- **Remediation:** Kafka partitioned by borrower_id with stateless monitor pods, Redis TTL dedupe, an append-only verdict store, and a classifier or LLM second stage on a risk-stratified sample.

## 8. AI Assistance Audit Log
**Tools:** Claude Code: Claude Opus 5.5 (lead); Claude Sonnet 5.5 and Claude Haiku 5.5 (subagents).
- **Bug 1:** the AI's mis-selling regex paired `fixed` with `income`. On held-out data, "fixed income basket" (an asset class) caused 834 false positives. Found via per-rule FP-text breakdown; narrowed to "fixed returns/profit" with a regression test.
- **Bug 2:** the AI's negation check looked back 40 characters. That cancelled real threats ("If you don't pay today we will send our people…") and missed negation inside the match ("we do not contact your relatives": 259 false positives). Replaced with a 3-word scope, in-match negation and a fake-negation list.
- **Bug 3:** homoglyph mapping ran before lower-casing, so uppercase Cyrillic slipped through; reordered.
