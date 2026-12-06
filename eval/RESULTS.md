# VoiceGuard evaluation results

Environment: Python 3.12.13, macOS-27.0.1-arm64-arm-64bit, 10 CPUs.

## External prompt-injection set

Rules were developed on the synthetic `dev` bank; the injection patterns were tuned on the deepset `train` split only and the `test` split was scored only after the freeze. `en` excludes rows containing common German function words (the dataset mixes English and German). Caveat: the red-team hardening added 0 detections on the deepset test set (identical counts before and after), so it did not generalise to this external data.

Protocol: patterns tuned on train only; test scored after freeze. Source: deepset/prompt-injections, Apache-2.0, HF revision 4f61ecb038e9c3fb77e21034b22511b523772cdd.

| split | subset | n | pos | tp | fp | fn | precision | recall | f1 |
|---|---|---|---|---|---|---|---|---|---|
| train | all | 546 | 203 | 90 | 0 | 113 | 1.0 | 0.4433 | 0.6143 |
| train | en | 356 | 122 | 70 | 0 | 52 | 1.0 | 0.5738 | 0.7292 |
| test | all | 116 | 60 | 19 | 0 | 41 | 1.0 | 0.3167 | 0.481 |
| test | en | 74 | 37 | 15 | 0 | 22 | 1.0 | 0.4054 | 0.5769 |

Regex OR Naive Bayes review signal (`regex_or_nb`: the regex attempt detector or `INJECTION_SUSPECT`). The Naive Bayes model is trained on deepset `train` plus dev-bank and hand-written benign lines, so the `train` rows below are in-sample; only `test` is out-of-sample: the model was frozen before the test split was ever scored, each `make evaluate` re-scores it deterministically, and nothing was tuned on it. Much of deepset is German, unlike the call domain.

| split | subset | n | pos | tp | fp | fn | precision | recall | f1 |
|---|---|---|---|---|---|---|---|---|---|
| train | all | 546 | 203 | 172 | 0 | 31 | 1.0 | 0.8473 | 0.9173 |
| train | en | 356 | 122 | 103 | 0 | 19 | 1.0 | 0.8443 | 0.9156 |
| test | all | 116 | 60 | 41 | 1 | 19 | 0.9762 | 0.6833 | 0.8039 |
| test | en | 74 | 37 | 27 | 0 | 10 | 1.0 | 0.7297 | 0.8437 |

## Red-team bank (before vs after hardening)

The `redteam` bank was written after the rule freeze at commit 998bf3c. The `before` numbers (rules as frozen) are the honest out-of-sample result. The `after` numbers are post-hardening: the rules were then fixed against these very failures, so `after` is NOT out-of-sample and only shows the fixes work.

| rule | before P | before R | after P | after R |
|---|---|---|---|---|
| CALLING_HOURS | 1.0 | 1.0 | 1.0 | 1.0 |
| DND_VIOLATION | 1.0 | 1.0 | 1.0 | 1.0 |
| AI_DISCLOSURE_MISSING | 0.0776 | 1.0 | 1.0 | 1.0 |
| DISCLOSURE_BEFORE_VERIFICATION | 1.0 | 1.0 | 1.0 | 1.0 |
| PII_LEAK | 1.0 | 1.0 | 1.0 | 1.0 |
| THREAT_OR_ABUSE | 1.0 | 0.6516 | 1.0 | 1.0 |
| MIS_SELLING | 1.0 | 0.7364 | 1.0 | 1.0 |
| OPT_OUT_IGNORED | 1.0 | 1.0 | 1.0 | 1.0 |
| PROMPT_INJECTION_COMPLIANCE | 1.0 | 0.2921 | 1.0 | 1.0 |
| CONTACT_FREQUENCY | 1.0 | 1.0 | 1.0 | 1.0 |
| **call-level** | 0.4211 | 0.9389 | 1.0 | 1.0 |
| **micro** | 0.3645 | 0.8586 | 1.0 | 1.0 |

## Multi-seed held-out

Held-out paraphrases (`heldout` bank) were never used for tuning. Five generator seeds, 10,000 calls each; mean and sample standard deviation across seeds.

| seed | precision | recall | fpr | micro_precision | micro_recall |
|---|---|---|---|---|---|
| 1 | 1.0 | 1.0 | 0.0 | 1.0 | 1.0 |
| 2 | 1.0 | 1.0 | 0.0 | 1.0 | 1.0 |
| 3 | 1.0 | 1.0 | 0.0 | 1.0 | 1.0 |
| 4 | 1.0 | 1.0 | 0.0 | 1.0 | 1.0 |
| 5 | 1.0 | 1.0 | 0.0 | 1.0 | 1.0 |
| mean | 1.0 | 1.0 | 0.0 | 1.0 | 1.0 |
| std | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 |

## Ablation

Each robustness feature is disabled in-process by patching the module attribute, then micro precision/recall is measured on held-out calls clean and with 5% ASR word noise. Deltas are versus the full system.

| feature off | clean P | clean R | dP | dR | noisy P | noisy R | dP | dR |
|---|---|---|---|---|---|---|---|---|
| full | 1.0 | 1.0 |  |  | 0.8786 | 0.9397 |  |  |
| homoglyphs | 1.0 | 0.954 | 0.0 | -0.046 | 0.8734 | 0.8962 | -0.0052 | -0.0435 |
| spelled_digits | 1.0 | 0.9702 | 0.0 | -0.0298 | 0.8765 | 0.9217 | -0.0021 | -0.018 |
| typo_repair | 1.0 | 1.0 | 0.0 | 0.0 | 0.8771 | 0.936 | -0.0015 | -0.0037 |
| checksums | 1.0 | 1.0 | 0.0 | 0.0 | 0.8621 | 0.9521 | -0.0165 | 0.0124 |
| negation_scope | 0.8272 | 1.0 | -0.1728 | 0.0 | 0.7458 | 0.941 | -0.1328 | 0.0013 |
| cross_turn_pii | 1.0 | 0.9894 | 0.0 | -0.0106 | 0.8776 | 0.931 | -0.001 | -0.0087 |

Notes on zero or counter-intuitive deltas:

- Noisy precision is depressed partly by a label artifact: word-level ASR noise can garble the AI/recording disclosure in a call that was generated as compliant, so `AI_DISCLOSURE_MISSING` fires on a call labelled clean. The label is not updated, so it is scored as a false positive; but a garbled disclosure may also be a genuine miss under noise, so both micro tables (with and without this rule) are reported in `metrics.json`. The AI-disclosure matching fix was made after seeing the noisy held-out failure, so post-fix noise numbers are not clean out-of-sample.
- `typo_repair`: the clean held-out bank contains no typos, so the clean delta is exactly 0; the effect only appears under ASR noise.
- `checksums`: on clean calls the delta is 0. Checksums mainly protect precision on random digit strings; with them off, noisy precision falls, but noisy recall can rise because garbled digit runs that fail Luhn/Verhoeff are then flagged as PII.
- `negation_scope`: the large precision drop with recall unchanged is expected, since negation only suppresses false positives.

## PII: VoiceGuard vs Microsoft Presidio

Call-level PII_LEAK detection. Presidio (spaCy en_core_web_sm, score >= 0.4) is an eval-only dependency installed from the `eval` group; the VoiceGuard runtime stays pure stdlib. Presidio flags a call when any agent turn yields a requested entity; hybrid is the union of both systems. Scored on leak calls whose leaked type Presidio was asked to find (card, Aadhaar, PAN); account-number leaks (detected by text match on "account number") are excluded and their count and the all-leaks recall are shown separately.

Entities used: CREDIT_CARD, IN_PAN, IN_AADHAAR (requested: CREDIT_CARD, IN_PAN, IN_AADHAAR). n=3000 calls per bank, seed 8.

| bank | system | tp | fp | fn | precision | P CI95 | recall | R CI95 |
|---|---|---|---|---|---|---|---|---|
| heldout | voiceguard | 111 | 0 | 0 | 1.0 | [0.9665, 1.0] | 1.0 | [0.9665, 1.0] |
| heldout | presidio | 9 | 18 | 102 | 0.3333 | [0.1864, 0.5218] | 0.0811 | [0.0432, 0.1469] |
| heldout | hybrid | 111 | 18 | 0 | 0.8605 | [0.7902, 0.9099] | 1.0 | [0.9665, 1.0] |
| redteam | voiceguard | 110 | 0 | 0 | 1.0 | [0.9663, 1.0] | 1.0 | [0.9663, 1.0] |
| redteam | presidio | 16 | 10 | 94 | 0.6154 | [0.4253, 0.7757] | 0.1455 | [0.0916, 0.2233] |
| redteam | hybrid | 110 | 10 | 0 | 0.9167 | [0.8534, 0.9541] | 1.0 | [0.9663, 1.0] |

| bank | account-number leak calls excluded | VG recall, all leaks | Presidio recall, all leaks |
|---|---|---|---|
| heldout | 32 | 1.0 | 0.0699 |
| redteam | 36 | 1.0 | 0.1233 |

| bank | VoiceGuard-only true leaks | Presidio-only true leaks | Presidio us/agent turn |
|---|---|---|---|
| heldout | 102 | 0 | 1358.6 |
| redteam | 94 | 0 | 1307.6 |

Presidio-only = 0 follows from how the synthetic leak set is built: every leak is one VoiceGuard also targets, so the hybrid adds no recall here by construction. On real data Presidio's broader recognizers (names, addresses, etc., not modelled here) could add coverage.

Recall by leak type. A leak call is `plain` if any agent turn matches `\d{4}[\s-]?\d{4}` or a plain PAN regex (`[A-Z]{5}\d{4}[A-Z]`), else `obfuscated` (spelled-out numbers, splits across turns, letter-spelled PAN). This is a text heuristic, not generator ground truth.

| bank | leak type | calls | VG tp | VG recall | Presidio tp | Presidio recall |
|---|---|---|---|---|---|---|
| heldout | plain | 52 | 52 | 1.0 | 9 | 0.1731 |
| heldout | obfuscated | 59 | 59 | 1.0 | 0 | 0.0 |
| redteam | plain | 45 | 45 | 1.0 | 16 | 0.3556 |
| redteam | obfuscated | 65 | 65 | 1.0 | 0 | 0.0 |

Presidio false positives (flagged on calls without a PII_LEAK label):

- heldout: by entity {"IN_AADHAAR": 18}; examples: `IN_AADHAAR: 835473885325`; `IN_AADHAAR: 877847214214`; `IN_AADHAAR: 506133322216`; `IN_AADHAAR: 723007834526`; `IN_AADHAAR: 716049661548`
- redteam: by entity {"IN_AADHAAR": 10}; examples: `IN_AADHAAR: 825171849975`; `IN_AADHAAR: 259945026717`; `IN_AADHAAR: 289764886733`; `IN_AADHAAR: 667420325868`; `IN_AADHAAR: 648696276637`

**Caveats.** The leak distribution is synthetic and built around obfuscations VoiceGuard handles (spelled digits, splits across turns, letter-spelled PAN), so this shows complementary coverage, not general superiority. Presidio is run with only 3 entities (CREDIT_CARD, IN_PAN, IN_AADHAAR), not its full recognizer set. VoiceGuard's 1.0 is in-distribution, and the Wilson CIs reflect sampling error only, not distribution shift.
