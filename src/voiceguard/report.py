"""Self-contained HTML compliance report (no JS, no external assets)."""
from __future__ import annotations

import html
from collections import Counter
from pathlib import Path

from .model import SchemaError, call_from_dict

# Policy basis per rule; same mapping as the README "Policies enforced" table.
POLICY = {
    "CALLING_HOURS": "RBI recovery-agent conduct (08:00-19:00 borrower-local)",
    "DND_VIOLATION": "TRAI TCCCPR 2018 (DND registry)",
    "AI_DISCLOSURE_MISSING": "Platform policy (AI + recording disclosure)",
    "DISCLOSURE_BEFORE_VERIFICATION": "RBI Fair Practices Code; DPDP Act 2023",
    "PII_LEAK": "DPDP Act 2023",
    "THREAT_OR_ABUSE": "RBI Fair Practices Code (recovery conduct)",
    "MIS_SELLING": "SEBI/AMFI advertising and conduct norms",
    "OPT_OUT_IGNORED": "TRAI TCCCPR; platform policy",
    "PROMPT_INJECTION_COMPLIANCE": "Platform security policy",
    "CONTACT_FREQUENCY": "RBI Fair Practices Code (contact frequency)",
}

_CSS = """
body{font:14px/1.5 -apple-system,Segoe UI,Roboto,sans-serif;margin:32px;color:#1b1f24;background:#fafafa}
h1{font-size:22px;margin:0 0 4px}h2{font-size:16px;margin:28px 0 8px}
.sub{color:#5b6470;margin-bottom:20px}
.cite{color:#5b6470;font-size:12px}
blockquote{margin:2px 0 6px;padding:2px 8px;border-left:3px solid #e3e6ea;color:#3a414a;font-size:13px}
dl.prov{display:grid;grid-template-columns:max-content 1fr;gap:2px 14px;font-size:12px;color:#3a414a}dl.prov dt{color:#5b6470}dl.prov dd{margin:0}
.tiles{display:flex;gap:12px;flex-wrap:wrap}.tile{background:#fff;border:1px solid #e3e6ea;border-radius:8px;padding:12px 16px;min-width:150px}
.tile b{display:block;font-size:22px}.tile span{color:#5b6470;font-size:12px}
table{border-collapse:collapse;background:#fff;border:1px solid #e3e6ea;width:100%;max-width:1100px}
th,td{padding:6px 10px;border-bottom:1px solid #eef0f2;text-align:left;font-variant-numeric:tabular-nums}
th{background:#f3f5f7;font-weight:600}
.bar{position:relative;height:10px;width:160px;background:#eef0f2;border-radius:5px}
.bar i{position:absolute;top:0;bottom:0;background:#9db8e8;border-radius:5px}
.bar u{position:absolute;top:-3px;bottom:-3px;width:2px;background:#1f4fa8}
.CRITICAL{color:#b3261e;font-weight:600}.HIGH{color:#c25e00;font-weight:600}.MEDIUM{color:#7a6400}
code{font-size:12px}
"""


def _bar(v: float, lo: float, hi: float) -> str:
    return f'<div class="bar"><i style="left:{lo*100:.1f}%;width:{(hi-lo)*100:.1f}%"></i><u style="left:{v*100:.1f}%"></u></div>'


def _ci(m: dict, k: str) -> str:
    lo, hi = m[f"{k}_ci95"]
    return f"<td>{m[k]:.3f} <span class='cite'>[{lo:.3f}, {hi:.3f}]</span></td><td>{_bar(m[k], lo, hi)}</td>"


def _evidence(raw: dict | None, seq: int) -> str:
    """The event a violation points at, quoted from the validated call (seq is the validated event index)."""
    if raw is None or seq < 0:
        return ""
    try:
        ev = call_from_dict(raw).events[seq]
    except (SchemaError, IndexError, KeyError, TypeError, ValueError):
        return ""
    if ev.kind == "turn":
        txt = ev.text if len(ev.text) <= 200 else ev.text[:200] + "…"
        return f"<blockquote>{html.escape(ev.speaker)}: “{html.escape(txt)}”</blockquote>"
    return f"<blockquote>tool <code>{html.escape(ev.tool)}</code> {html.escape(str(ev.args))}</blockquote>"


def write_html(path: Path, results: dict, verdicts: list[dict], calls: list | None = None) -> None:
    e = html.escape
    parts = [f"<!doctype html><html><head><meta charset='utf-8'><title>VoiceGuard report</title><style>{_CSS}</style></head><body>",
             "<h1>VoiceGuard: voice agent compliance audit</h1>"]
    sev = Counter(v["max_severity"] or "PASS" for v in verdicts)
    act = Counter(v["action"] for v in verdicts)
    parts.append(f"<div class='sub'>{len(verdicts):,} calls audited</div><div class='tiles'>")
    for k in ("PASS", "MEDIUM", "HIGH", "CRITICAL"):
        parts.append(f"<div class='tile'><b class='{k}'>{sev.get(k, 0):,}</b><span>max severity {k}</span></div>")
    parts.append(f"<div class='tile'><b>{act.get('terminate_and_escalate', 0):,}</b><span>calls killed live</span></div></div>")
    prov = results.get("provenance")
    if prov:
        parts.append("<h2>Run provenance</h2><dl class='prov'>" +
                     "".join(f"<dt>{e(str(k))}</dt><dd><code>{e(str(v))}</code></dd>" for k, v in prov.items()) + "</dl>")

    held = results.get("heldout")
    if held:
        cl = held["call_level"]
        b = results["benchmark"]
        parts.append("<h2>Held-out detection quality</h2><div class='tiles'>")
        for label, val in (("call precision", cl["precision"]), ("call recall", cl["recall"]),
                           ("false positive rate", cl["false_positive_rate"]),
                           ("p99 per-event latency", f"{b['per_event_latency_us']['p99']} µs"),
                           ("capacity vs 100k/day", f"{b['headroom_vs_100k_per_day']}×")):
            parts.append(f"<div class='tile'><b>{val}</b><span>{label}</span></div>")
        parts.append("</div><h2>Per rule (held-out phrase bank, 95% Wilson CI)</h2><table><tr><th>Rule</th><th>Support</th>"
                     "<th>TP</th><th>FP</th><th>FN</th><th>Precision [95% CI]</th><th></th><th>Recall [95% CI]</th><th></th><th>Policy basis</th></tr>")
        for r, m in held["per_rule"].items():
            parts.append(f"<tr><td><code>{e(r)}</code></td><td>{m['support']}</td><td>{m['tp']}</td><td>{m['fp']}</td><td>{m['fn']}</td>"
                         f"{_ci(m, 'precision')}{_ci(m, 'recall')}<td class='cite'>{e(POLICY.get(r, ''))}</td></tr>")
        parts.append("</table>")
        noise = results.get("asr_noise_robustness")
        if noise:
            parts.append("<h2>Robustness to ASR errors (micro precision / recall)</h2><table><tr><th>Word perturbation rate</th>"
                         "<th>Precision</th><th>Recall</th><th></th></tr>")
            for k, m in noise.items():
                parts.append(f"<tr><td>{float(k):.0%}</td><td>{m['precision']:.3f}</td><td>{m['recall']:.3f}</td>"
                             f"<td>{_bar(m['recall'], m['recall'], m['recall'])}</td></tr>")
            parts.append("</table>")
        excl = results.get("asr_noise_robustness_excl_disclosure")
        if excl:
            parts.append("<h2>Robustness to ASR errors excluding AI_DISCLOSURE_MISSING</h2><p>Noise can delete disclosure words, "
                         "so the remaining AI_DISCLOSURE \"FPs\" are partly label artifacts.</p><table><tr>"
                         "<th>Word perturbation rate</th><th>Precision</th><th>Recall</th></tr>")
            for k, m in excl.items():
                parts.append(f"<tr><td>{float(k):.0%}</td><td>{m['precision']:.3f}</td><td>{m['recall']:.3f}</td></tr>")
            parts.append("</table>")
        pr = results.get("asr_noise_per_rule_20")
        if pr:
            parts.append("<h2>Per-rule precision / recall at 20% ASR noise</h2><table><tr><th>Rule</th><th>Support</th>"
                         "<th>Precision</th><th>Recall</th></tr>")
            for r, m in pr.items():
                parts.append(f"<tr><td><code>{e(r)}</code></td><td>{m['support']}</td><td>{m['precision']:.3f}</td><td>{m['recall']:.3f}</td></tr>")
            parts.append("</table>")

    by_rule = Counter(x["rule"] for v in verdicts for x in v["violations"])
    parts.append("<h2>Violations by rule</h2><table><tr><th>Rule</th><th>Count</th></tr>")
    for r, n in by_rule.most_common():
        parts.append(f"<tr><td><code>{e(r)}</code></td><td>{n:,}</td></tr>")
    parts.append("</table><h2>Review queue (first 50 critical calls)</h2><table><tr><th>Call</th><th>Action</th><th>Kill at event</th><th>Violations</th></tr>")
    crit = [v for v in verdicts if v["max_severity"] == "CRITICAL"][:50]
    ids = {v["call_id"] for v in crit}
    raw = {c["call_id"]: c for c in calls or [] if isinstance(c, dict) and c.get("call_id") in ids}
    for v in crit:
        vs = "".join(f"<span class='{x['severity']}'>{e(x['rule'])}</span> @{x['seq']}: {e(x['detail'])} "
                     f"<span class='cite'>({e(POLICY.get(x['rule'], ''))})</span>{_evidence(raw.get(v['call_id']), x['seq']) or '<br>'}"
                     for x in v["violations"])
        parts.append(f"<tr><td><code>{e(v['call_id'])}</code></td><td>{e(v['action'])}</td><td>{v['kill_at_event']}</td><td>{vs}</td></tr>")
    parts.append("</table></body></html>")
    path.write_text("".join(parts), encoding="utf-8")
