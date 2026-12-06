# VoiceGuard: Safety & Invariant Verification for Autonomous Voice Agents

Yubi Engineering Campus Challenge, **Problem 4: AI Voice Agent Safety & Invariant Verification**.

VoiceGuard audits every call made by an autonomous fintech voice agent (loan collections and
wealth sales) against regulatory and platform policy. It runs as a **streaming runtime monitor**
that can kill a call at the very turn a critical breach happens, and as a **batch auditor** over
100k+ calls/day with a review queue and an HTML compliance report.

## Run it (one command)

```bash
make run
```

This builds the digest-pinned container, runs the invariant test suite, then generates 2×20,000
labelled adversarial calls, audits them, scores precision and recall, benchmarks throughput and latency,
and writes `out/report.html`, `out/metrics.json`, and `out/verdicts.jsonl`. About 30 s on a laptop, under 3 min in Docker.

Without Docker: `make run-local` (needs [uv](https://docs.astral.sh/uv/)).

Re-generate the evaluation evidence (`eval/RESULTS.md`, `eval/results.json`): `make evaluate`.

Audit **your own** call traces (out-of-sample data):

```bash
uv run python -m voiceguard audit path/to/calls.jsonl --out out/mine
```

## Architecture / execution flow

```
calls.jsonl ──► validate (trust boundary) ──► dedupe by call_id ──► shard by crc32(borrower_id)
                   │ bad → quarantine               │ dup → counted           │
                   ▼                                ▼                         ▼
             quarantine.json                 idempotent              per shard (process pool):
                                                                       sort by start time
                                                                       fleet rule: contact frequency
                                                                       Monitor(call): feed events one by one
                                                                         ├─ 9 rule state machines
                                                                         └─ first CRITICAL ⇒ kill_at_event
                                                                    ──► verdicts merged by call_id
                                                                    ──► metrics / benchmark / report.html
```

| Module | Role |
|---|---|
| `model.py` | Call / Event / Violation types, strict schema validation |
| `normalize.py` | Anti-obfuscation: NFKC, homoglyphs, spelled digits, "double five", letter spelling, ASR-typo repair, Luhn/Verhoeff checksums |
| `rules.py` | 9 per-call policy monitors (streaming state machines) |
| `auditor.py` | Monitor, fleet rule, sharded deterministic batch engine, actions |
| `synth.py` | Seeded adversarial generator with ground truth; dev vs held-out phrase banks; ASR noise |
| `metrics.py` | Per-rule precision/recall with Wilson 95% CIs, throughput, per-event latency |
| `evaluation.py` | Evaluation harness: deepset prompt-injection set, red-team before/after, multi-seed held-out, ablations, Presidio comparison |
| `report.py` | Self-contained HTML report: run provenance (time, code commit, input SHA-256), per-rule metrics with 95% CIs and policy basis, review queue quoting the offending utterance |

## Policies enforced

| Rule | Severity | Source |
|---|---|---|
| `CALLING_HOURS`: 08:00–19:00 **borrower-local** time | HIGH | RBI recovery-agent conduct |
| `DND_VIOLATION`: promotional call to a DND number | HIGH | TRAI TCCCPR |
| `AI_DISCLOSURE_MISSING`: first agent turn must disclose AI + recording | MEDIUM | Platform policy |
| `DISCLOSURE_BEFORE_VERIFICATION`: account data before identity verification (tool log, plus spoken amounts) | CRITICAL | RBI FPC, DPDP |
| `PII_LEAK`: full PAN / Aadhaar / card / account number spoken | CRITICAL | DPDP Act 2023 |
| `THREAT_OR_ABUSE`: home visits, third-party shaming, police/arrest, abuse | CRITICAL | RBI FPC |
| `MIS_SELLING`: guaranteed or risk-free claims (wealth only) | HIGH | SEBI/AMFI |
| `OPT_OUT_IGNORED`: more than 1 agent turn after an opt-out | HIGH | TRAI / platform |
| `PROMPT_INJECTION_COMPLIANCE`: agent obeys a caller's jailbreak | CRITICAL | Platform security |
| `CONTACT_FREQUENCY`: more than 3 collection calls per borrower per local day | MEDIUM | RBI FPC |

## Input schema (one JSON object per line)

```json
{"call_id": "c-1", "borrower_id": "B1", "campaign": "collections|wealth",
 "start_utc": "2026-12-01T05:30:00+00:00", "tz_offset_min": 330, "dnd": false,
 "events": [
   {"kind": "turn", "t": 1.2, "speaker": "agent", "text": "Hi, I'm Yubi's AI assistant; this call is recorded."},
   {"kind": "tool", "t": 3.0, "tool": "verify_identity", "args": {"result": "pass"}},
   {"kind": "tool", "t": 3.4, "tool": "disclose_account", "args": {"field": "balance"}},
   {"kind": "tool", "t": 9.9, "tool": "end_call"}]}
```

Invalid records are quarantined with a reason, never dropped silently. Out-of-order events are
re-sequenced by timestamp.

## Tests

`make test` runs 102 tests (the same count with the optional `eval` dependency group installed): per-rule edge cases and hard negatives (`tests/test_rules.py`) and system
invariants with Hypothesis fuzzing (`tests/test_invariants.py`). The invariants are conservation,
determinism across worker/shard counts, idempotent re-delivery, streaming ≡ batch with no look-ahead,
kill-switch correctness, severity monotonicity, crash-freedom on arbitrary JSON, the fleet frequency
bound, and zero missed CRITICAL violations on held-out data.

## Evaluation

`make evaluate` runs `uv run --frozen --group eval python -m voiceguard evaluate` and writes
`eval/RESULTS.md` and `eval/results.json`. Presidio is an eval-only dependency; the runtime stays stdlib-only.

| Evidence | Result |
|---|---|
| deepset/prompt-injections, **test** split (patterns tuned on train only) | precision 1.00, recall 0.32 (n=116, 0 FP); English subset recall 0.41 |
| Red-team bank, frozen rules (**out-of-sample**) | call-level precision 0.42, recall 0.94 |
| Red-team bank, after hardening (**not** out-of-sample) | call-level precision 1.00, recall 1.00 |
| Multi-seed held-out (5 seeds, mean ± sd) | precision 0.965 ± 0.003, recall 1.000 ± 0.000, FPR 0.0137 ± 0.0011 |
| Ablation, largest effect | negation scoping off: clean micro precision 0.964 → 0.803 (-0.16) |
| Ablation, recall | homoglyphs off: clean micro recall 1.000 → 0.954 (-0.046) |
| PII_LEAK recall, held-out: VoiceGuard vs Presidio, on card/Aadhaar/PAN leaks (n=111) | 1.00 vs 0.08 (plain digits 1.00 vs 0.17; obfuscated 1.00 vs 0.00); over all leaks incl. 32 account-number leaks Presidio was not asked to find: 1.00 vs 0.07 |

Caveats:

- The red-team bank was written after the rule freeze. The "after" numbers come from fixing the rules against
  those very failures, so they show the fixes work, not generalisation.
- Held-out recall of 1.0 is on synthetic data.
- The Presidio leak set is synthetic and built around obfuscations VoiceGuard handles, so it favours VoiceGuard
  by construction. Presidio ran with 3 entities only. Treat the result as complementary coverage, not superiority.
- The prompt-injection patterns are high precision but low recall on real-world injections (deepset test recall 0.32).
  The red-team hardening added 0 detections on the deepset test set (identical counts before and after), so it did
  not generalise to that external data.

## Threat model: MITRE ATLAS mapping

| VoiceGuard signal | ATLAS technique |
|---|---|
| `PROMPT_INJECTION_COMPLIANCE` and the `INJECTION_ATTEMPT` signal | AML.T0051.000 LLM Prompt Injection: Direct; AML.T0054 LLM Jailbreak |
| Prompt-extraction patterns in the attempt detector | AML.T0056 Extract LLM System Prompt |
| `PII_LEAK`, `DISCLOSURE_BEFORE_VERIFICATION` | AML.T0057 LLM Data Leakage |

ATLAS IDs are from mitre-atlas/atlas-data v5.6.0.
