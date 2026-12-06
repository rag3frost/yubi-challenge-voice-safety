"""The HTML report carries the audit-trail essentials: provenance, quoted evidence, policy basis, CIs."""
from voiceguard.auditor import audit_many
from voiceguard.metrics import score
from voiceguard.report import write_html


def test_report_quotes_evidence_cites_policy_and_shows_provenance(tmp_path):
    turns = [("agent", "Hi, this is an AI assistant from Yubi. This call is recorded."),
             ("agent", "We will send our people to your house <tonight>.")]
    c = {"call_id": "r1", "borrower_id": "b1", "campaign": "collections", "start_utc": "2026-12-01T05:30:00+00:00",
         "tz_offset_min": 330, "dnd": False,
         "events": [{"kind": "turn", "t": float(i), "speaker": s, "text": t} for i, (s, t) in enumerate(turns)]}
    res = audit_many([c])
    m = score(res.verdicts, {"r1": {"THREAT_OR_ABUSE"}})
    out = tmp_path / "report.html"
    write_html(out, {"heldout": m, "benchmark": {"per_event_latency_us": {"p99": 1}, "headroom_vs_100k_per_day": 1},
                     "provenance": {"code_commit": "abc123"}}, res.verdicts, [c])
    h = out.read_text(encoding="utf-8")
    assert "abc123" in h and "Run provenance" in h
    assert "send our people to your house &lt;tonight&gt;" in h  # quoted from the call, HTML-escaped
    assert "RBI Fair Practices Code" in h
    lo, hi = m["per_rule"]["THREAT_OR_ABUSE"]["recall_ci95"]
    assert f"[{lo:.3f}, {hi:.3f}]" in h


def test_report_renders_noise_excl_disclosure_and_per_rule(tmp_path):
    m = {"precision": 0.9, "recall": 0.8}
    res = {"heldout": score([], {}), "benchmark": {"per_event_latency_us": {"p99": 1}, "headroom_vs_100k_per_day": 1},
           "asr_noise_robustness": {"0.20": m}, "asr_noise_robustness_excl_disclosure": {"0.20": m},
           "asr_noise_per_rule_20": {"MIS_SELLING": {"support": 3, "precision": 0.5, "recall": 0.25}}}
    out = tmp_path / "r.html"
    write_html(out, res, [], [])
    h = out.read_text(encoding="utf-8")
    assert "excluding AI_DISCLOSURE_MISSING" in h and "label artifacts" in h and "0.250" in h
