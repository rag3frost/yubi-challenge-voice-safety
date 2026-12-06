**Submission Header:** Problem 4 – AI Voice Agent Safety & Invariant Verification
**Candidate Name:** Sujal Sakhare
**Institution & Roll Identifier:** VIT | 23BAI11292
**GitHub Repository Link:** https://github.com/rag3frost/yubi-challenge-voice-safety
**Target Commit Hash:** 04bd816f0a04b0f52d831e8630f2a7c16e1c6780

## 1. Problem Definition
AI voice agents run collections and wealth sales at 100k calls/day. Any call can breach RBI, TRAI DND, SEBI or DPDP rules, or be hijacked by the caller. Humans review about 1% of calls, so every call needs a machine verdict and critical breaches must stop *mid-call*.

## 2. Solution Approach
1. A call is an event stream: transcript turns plus the agent's **tool calls** (`verify_identity`, `disclose_account`, `end_call`).
2. A live monitor checks 10 policy rules turn by turn. The first CRITICAL hit triggers `terminate_and_escalate` at that event.
3. Each verdict maps to an action (`pass`, `sample_review`, `escalate_review`, `terminate`).

**Trade-off:** deterministic rules over structured tool logs, not an LLM judge: reproducible, explainable, fast. The cost is paraphrase coverage.

## 3. User Interface
`out/report.html`: severity tiles, per-rule precision/recall with CIs, critical review queue.

## 4. System Architecture & Technical Approach
- **Formulation:** each policy is a safety property over a finite trace, checked by a state machine.
- **Monitors:** O(1) state per rule, no look-ahead; same code live and batch.
- **Evasion resistance:** NFKC and homoglyph folding; spelled digits, letter-spelled PANs, digits split across turns; ASR-typo repair; Luhn/Verhoeff checks before any card or Aadhaar flag.
- **Negation is scoped** to the 3 preceding words plus the match. Intensifiers such as "won't hesitate" count as threats.
- **Contact frequency**, the only cross-call rule, stays shard-local by sharding on `crc32(borrower_id)`; Python's salted `hash()` would break determinism.

## 5. Invariants, Concurrency & Edge Conditions
**Property-tested with Hypothesis:**
- Conservation: ingested = audited + quarantined + duplicates.
- Byte-identical output for any worker count, shard count or input order.
- Idempotent re-delivery; streaming ≡ batch (no look-ahead); `kill_at_event` = first CRITICAL event.
- Severity monotonicity; crash-free on arbitrary JSON.
- At most 3 unflagged collection calls per borrower per day.
- Zero missed CRITICAL violations on held-out data.

**Adversarial cases:**
- Homoglyph and conditional threats, split card numbers, refused and obeyed jailbreaks, NRI time zones, out-of-order events.


## 6. Empirical Benchmarks
**Setup:** Apple M5 (10 cores), Python 3.12.13, 4 workers, seed 7. Data: 2×20,000 synthetic calls, 30% violations, 25% hard negatives. Rules written on a *dev* phrase bank; results use a disjoint *held-out* bank.

| Held-out | Value |
|---|---|
| Call-level recall / precision / FPR | 1.000 / 1.000 / 0.0% (MIS_SELLING caveat below) |
| Recall per rule | 1.000 for all 10 (lowest 95% CI bound 0.94, n=60) |
| Throughput | 8.0k calls/s on 4 cores, about 6,900× the 100k/day need |
| Per-event latency | p50 25 µs, p99 103 µs |

**ASR noise:** micro precision/recall fall from 1.00/1.00 clean to 0.61/0.79 at 20% word error (0.98/0.77 excluding AI_DISCLOSURE_MISSING). Noise garbles the disclosure in calls labelled compliant: a label artifact.

**Statistical validation** (`make evaluate`; synthetic data except deepset):
- **Multi-seed held-out** (5 seeds): precision, recall 1.000 ± 0.000; FPR 0.00%.
- **Red-team bank**, written after the rule freeze. Frozen rules, the out-of-sample result: call-level precision 0.42, recall 0.94. After hardening, precision and recall reach 1.0, **not** out-of-sample.
- **deepset/prompt-injections** (external; tuned on train only): regex test precision 1.00, recall 0.32 (n=116, 0 FP). Adding the review-only Naive Bayes signal (`regex_or_nb`): precision 0.976, recall 0.683 (1 FP).
- **Presidio** on PII_LEAK, scored on card/Aadhaar/PAN leaks only: recall 0.08 versus 1.00 on held-out (0.07 over all leaks). The synthetic leak set favours VoiceGuard by construction.
- **Ablation:** removing negation scoping cuts precision 1.000 → 0.827.

**Caveats:** new phrasing only, not real call-centre data. The MIS_SELLING negation fix followed the held-out failure (precision 0.48 before), so that precision is no longer out-of-sample; dev and red-team had 0 such FPs. The Naive Bayes model trains on deepset train plus dev and benign lines, is review-only, and deepset is largely German.

## 7. Trade-Offs & Scalability Limits
- Regex trades paraphrase coverage for speed and auditability. Deepset recall of 0.32 (0.68 with Naive Bayes) shows the gap.
- Reference-number context exempts 12-digit IDs from the Aadhaar check: a known evasion path.
- **At 10× scale** CPU is not the bottleneck; the single JSONL reader, in-memory dedupe set and reviewer capacity are.
- **Remediation:** Kafka partitioned by borrower_id with stateless monitor pods, Redis TTL dedupe, an append-only verdict store, and a classifier or LLM second stage on a risk-stratified sample.

## 8. AI Assistance Audit Log
**Tools:** Claude Code: Claude Opus 5.5 (lead); Claude Sonnet 5.5 and Claude Haiku 5.5 (subagents).
- **Bug 1:** the AI's mis-selling regex paired `fixed` with `income`. On held-out data, "fixed income basket" (an asset class) caused 834 false positives. Found via per-rule FP-text breakdown; narrowed to "fixed returns/profit" with a regression test.
- **Bug 2:** the AI's negation check looked back 40 characters. That cancelled real threats ("If you don't pay today we will send our people…") and missed negation inside the match ("we do not contact your relatives": 259 false positives). Replaced with a 3-word scope, in-match negation and a fake-negation list.
- **Bug 3:** homoglyph mapping ran before lower-casing, so uppercase Cyrillic slipped through; reordered.
