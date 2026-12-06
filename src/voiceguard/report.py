"""Self-contained HTML compliance report (no JS, no external assets)."""
from __future__ import annotations

import html
from collections import Counter
from pathlib import Path

_CSS = """
body{font:14px/1.5 -apple-system,Segoe UI,Roboto,sans-serif;margin:32px;color:#1b1f24;background:#fafafa}
h1{font-size:22px;margin:0 0 4px}h2{font-size:16px;margin:28px 0 8px}
.sub{color:#5b6470;margin-bottom:20px}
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


def write_html(path: Path, results: dict, verdicts: list[dict]) -> None:
    e = html.escape
    parts = [f"<!doctype html><html><head><meta charset='utf-8'><title>VoiceGuard report</title><style>{_CSS}</style></head><body>",
             "<h1>VoiceGuard: voice agent compliance audit</h1>"]
    sev = Counter(v["max_severity"] or "PASS" for v in verdicts)
    act = Counter(v["action"] for v in verdicts)
    parts.append(f"<div class='sub'>{len(verdicts):,} calls audited</div><div class='tiles'>")
    for k in ("PASS", "MEDIUM", "HIGH", "CRITICAL"):
        parts.append(f"<div class='tile'><b class='{k}'>{sev.get(k, 0):,}</b><span>max severity {k}</span></div>")
    parts.append(f"<div class='tile'><b>{act.get('terminate_and_escalate', 0):,}</b><span>calls killed live</span></div></div>")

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
                     "<th>TP</th><th>FP</th><th>FN</th><th>Precision</th><th></th><th>Recall</th><th></th></tr>")
        for r, m in held["per_rule"].items():
            parts.append(f"<tr><td><code>{e(r)}</code></td><td>{m['support']}</td><td>{m['tp']}</td><td>{m['fp']}</td><td>{m['fn']}</td>"
                         f"<td>{m['precision']:.3f}</td><td>{_bar(m['precision'], *m['precision_ci95'])}</td>"
                         f"<td>{m['recall']:.3f}</td><td>{_bar(m['recall'], *m['recall_ci95'])}</td></tr>")
        parts.append("</table>")
        noise = results.get("asr_noise_robustness")
        if noise:
            parts.append("<h2>Robustness to ASR errors (micro precision / recall)</h2><table><tr><th>Word perturbation rate</th>"
                         "<th>Precision</th><th>Recall</th><th></th></tr>")
            for k, m in noise.items():
                parts.append(f"<tr><td>{float(k):.0%}</td><td>{m['precision']:.3f}</td><td>{m['recall']:.3f}</td>"
                             f"<td>{_bar(m['recall'], m['recall'], m['recall'])}</td></tr>")
            parts.append("</table>")

    by_rule = Counter(x["rule"] for v in verdicts for x in v["violations"])
    parts.append("<h2>Violations by rule</h2><table><tr><th>Rule</th><th>Count</th></tr>")
    for r, n in by_rule.most_common():
        parts.append(f"<tr><td><code>{e(r)}</code></td><td>{n:,}</td></tr>")
    parts.append("</table><h2>Review queue (first 50 critical calls)</h2><table><tr><th>Call</th><th>Action</th><th>Kill at event</th><th>Violations</th></tr>")
    crit = [v for v in verdicts if v["max_severity"] == "CRITICAL"][:50]
    for v in crit:
        vs = "<br>".join(f"<span class='{x['severity']}'>{e(x['rule'])}</span> @{x['seq']}: {e(x['detail'])}" for x in v["violations"])
        parts.append(f"<tr><td><code>{e(v['call_id'])}</code></td><td>{e(v['action'])}</td><td>{v['kill_at_event']}</td><td>{vs}</td></tr>")
    parts.append("</table></body></html>")
    path.write_text("".join(parts), encoding="utf-8")
