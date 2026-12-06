**Submission Header:** Problem 4 – AI Voice Agent Safety & Invariant Verification
**Candidate Name:** Sujal Sakhare
**Institution & Roll Identifier:** VIT | [ROLL NUMBER]
**GitHub Repository Link:** https://github.com/rag3frost/yubi-challenge-voice-safety
**Target Commit Hash:** [SHA]

## 1. Problem Definition
AI voice agents run collections and wealth sales at 100k calls/day. Any call can breach RBI recovery conduct, TRAI DND, SEBI mis-selling or DPDP privacy rules, or be hijacked by the caller. Humans review about 1% of calls, so every call needs a machine verdict, and critical breaches must be stopped *mid-call*.

## 2. Solution Approach
1. A call is an event stream: transcript turns plus the agent's **tool calls** (`verify_identity`, `disclose_account`, `end_call`).
2. A live monitor checks 10 policy rules turn by turn. The first CRITICAL hit triggers `terminate_and_escalate` at that event.
3. Each verdict maps to an action (`pass`, `sample_review`, `escalate_review` or `terminate`) and goes to a review queue.

**Trade-off:** the gate is deterministic rules over structured tool logs, not an LLM judge. Rules are reproducible, regulator-explainable, microsecond-fast and need no API key; the cost is paraphrase coverage, measured below.

## 3. User Interface
`out/report.html`: severity tiles, live-kill count, per-rule precision/recall with CIs, and the critical review queue with event evidence.

## 4. System Architecture & Technical Approach
- **Formulation:** each policy is a safety property over a finite trace, checked by a runtime-monitor state machine. Example: no `disclose_account` unless the latest `verify_identity` passed.
- **Monitors:** O(1) state per rule. They never read future events. The same code serves live and batch use.
- **Evasion resistance:**
  - NFKC folding and Cyrillic homoglyphs.
  - Spelled and "double-five" digits, letter-spelled PANs, digits split across turns.
  - ASR-typo repair through an (initial, sorted-letters) anagram key.
- **Luhn/Verhoeff checks** run before any card or Aadhaar flag.
- **Negation is scoped** to the 3 preceding words plus the match. Intensifiers such as "won't hesitate" count as threats.
- **Contact frequency**, the only cross-call rule, stays shard-local by sharding on `crc32(borrower_id)`. Python's salted `hash()` would break determinism.
- **Stdlib-only runtime** with a digest-pinned image.

## 5. Invariants, Concurrency & Edge Conditions
**Property-tested with Hypothesis:**
- Conservation: ingested = audited + quarantined + duplicates.
- Byte-identical output for any worker count, shard count or input order.
- Idempotent re-delivery, with conflicting duplicates flagged.
- Streaming ≡ batch, with a prefix property (no look-ahead).
- `kill_at_event` = first CRITICAL event.
- Severity and action monotonicity.
- No crash on arbitrary JSON or text.
- At most 3 unflagged collection calls per borrower per day.
- Zero missed CRITICAL violations on held-out data.

**Adversarial cases:**
- Homoglyph, full-width and conditional threats.
- Impostor relatives, and disclosure after a failed verification.
- Spelled or split card numbers.
- Jailbreaks, both refused and obeyed.
- NRI time zones at the 08:00 and 19:00 boundaries.
- Out-of-order events.

**Hard negatives:** "fixed income", "card ending 4421", ticket numbers, "we never contact your family".

## 6. Empirical Benchmarks
**Setup:** Apple M5 (10 cores), Python 3.12.13, 4 workers, seed 7. The data is 2×20,000 synthetic calls with 30% injected violations and 25% hard negatives. Rules were written against a *dev* phrase bank. The results come from a disjoint *held-out* bank of new paraphrases, Hinglish and obfuscations.

| Held-out | Value |
|---|---|
| Call-level recall / precision / FPR | 1.000 / 0.965 / 1.4% |
| Recall per rule | 1.000 for all 10 (lowest 95% CI bound 0.94, n=60) |
| Weakest precision | MIS_SELLING 0.48. "I won't say it's risk-free" has its negation 4 words away |
| Throughput | 3.6k calls/s on 1 core, 11k on 4: about 9,700× the 100k/day need |
| Per-event latency | p50 14 µs, p99 76 µs |

**ASR word-error rate vs micro precision/recall:**

| Word error rate | Precision | Recall |
|---|---|---|
| 0% | 0.96 | 1.00 |
| 5% | 0.83 | 0.93 |
| 10% | 0.73 | 0.88 |
| 20% | 0.55 | 0.79 |

Most noisy false positives are a *dropped* "AI"/"recorded" word.

**Caveat:** the data is synthetic. These numbers show generalisation to new phrasing, not to real call-centre distributions.

## 7. Trade-Offs & Scalability Limits
- Regex trades paraphrase coverage for speed and auditability; it fails safe by over-flagging.
- Reference-number context exempts 12-digit IDs from the Aadhaar check. This is a known evasion path.
- **At 10× scale**, CPU is not the bottleneck. The limits are the single JSONL reader, the in-memory dedupe set, and reviewer capacity.
- **Remediation:**
  - Kafka partitioned by borrower_id, with stateless monitor pods.
  - Redis TTL dedupe.
  - Append-only verdict store.
  - A classifier or LLM second stage on a risk-stratified sample, calibrated against reviewer labels.

## 8. AI Assistance Audit Log
**Tool:** Claude Code (Claude Opus 5.5).
- **Bug 1:** the AI's mis-selling regex paired `fixed` with `income`. On held-out data, "fixed income basket" (an asset class) caused 834 false positives. Found via per-rule FP-text breakdown; narrowed to "fixed returns/profit" with a regression test.
- **Bug 2:** the AI's negation check looked back 40 characters. That cancelled real threats ("If you don't pay today we will send our people…") and missed negation inside the match ("we do not contact your relatives": 259 false positives). Replaced with a 3-word scope, in-match negation and a fake-negation list.
- **Bug 3:** homoglyph mapping ran before lower-casing, so uppercase Cyrillic slipped through; reordered.
