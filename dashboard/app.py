import html
import json
import os
import re
from collections import Counter
from datetime import datetime
from pathlib import Path

import streamlit as st

st.set_page_config(
    page_title="SpotReality | Zero-Trust Agent Gateway",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="collapsed",
)

AUDIT_LOG = Path(os.getenv("AUDIT_LOG", "audit_log.jsonl"))

st.markdown(
    """
    <style>
    .stApp { background-color: #070d19; color: #f8fafc; }
    .block-container { padding-top: 1.4rem; padding-bottom: 2.2rem; max-width: 1360px; }

    /* Electric Blue Hero Banner */
    .hero-box {
        background: linear-gradient(135deg, #0b192c 0%, #102a4c 55%, #0f172a 100%);
        border: 1px solid rgba(59, 130, 246, 0.45);
        box-shadow: 0 8px 30px rgba(37, 99, 235, 0.16);
        border-radius: 14px;
        padding: 1.35rem 1.6rem;
        margin-bottom: 1.25rem;
        display: flex;
        justify-content: space-between;
        align-items: center;
    }
    .hero-title { font-size: 1.7rem; font-weight: 800; color: #f8fafc; letter-spacing: -0.01em; }
    .hero-accent { color: #60a5fa; }
    .hero-sub { font-size: 0.92rem; color: #93c5fd; margin-top: 0.3rem; }
    .blue-pill {
        background: rgba(59, 130, 246, 0.18);
        color: #93c5fd;
        border: 1px solid rgba(96, 165, 250, 0.55);
        padding: 0.4rem 0.95rem;
        border-radius: 999px;
        font-size: 0.82rem;
        font-weight: 700;
        letter-spacing: 0.05em;
    }

    /* KPI Scorecards */
    .kpi-card {
        background: #0d1626;
        border-radius: 12px;
        padding: 1.05rem 1.25rem;
        border: 1px solid #1e293b;
    }
    .kpi-green { border-top: 3px solid #10b981; box-shadow: 0 4px 20px rgba(16, 185, 129, 0.08); }
    .kpi-red { border-top: 3px solid #ef4444; box-shadow: 0 4px 20px rgba(239, 68, 68, 0.08); }
    .kpi-blue { border-top: 3px solid #3b82f6; box-shadow: 0 4px 20px rgba(59, 130, 246, 0.08); }
    .kpi-label { font-size: 0.78rem; color: #94a3b8; text-transform: uppercase; letter-spacing: 0.06em; font-weight: 600; }
    .kpi-val { font-size: 2.1rem; font-weight: 800; margin-top: 0.25rem; line-height: 1.1; }
    .txt-green { color: #34d399; }
    .txt-red { color: #f87171; }
    .txt-blue { color: #60a5fa; }
    .kpi-foot { font-size: 0.78rem; color: #64748b; margin-top: 0.35rem; }

    /* Blue Defense-in-Depth Layer Panel */
    .layer-panel {
        background: #0d1626;
        border: 1px solid rgba(59, 130, 246, 0.3);
        border-radius: 12px;
        padding: 1rem 1.25rem;
        margin: 1rem 0 1.25rem 0;
    }
    .layer-header {
        font-size: 0.82rem;
        text-transform: uppercase;
        letter-spacing: 0.06em;
        color: #60a5fa;
        font-weight: 700;
        margin-bottom: 0.7rem;
    }
    .layer-grid {
        display: grid;
        grid-template-columns: repeat(auto-fit, minmax(190px, 1fr));
        gap: 0.75rem;
    }
    .layer-item {
        background: #111d33;
        border: 1px solid rgba(59, 130, 246, 0.28);
        border-radius: 9px;
        padding: 0.6rem 0.85rem;
    }
    .layer-top { display: flex; justify-content: space-between; font-size: 0.86rem; color: #e2e8f0; margin-bottom: 0.4rem; }
    .layer-top b { color: #60a5fa; }
    .bar-bg { background: #1e293b; height: 6px; border-radius: 999px; overflow: hidden; }
    .bar-fill { background: linear-gradient(90deg, #2563eb, #38bdf8); height: 100%; border-radius: 999px; }

    /* Full-Row Green & Red Audit Table */
    .audit-wrap {
        border: 1px solid rgba(59, 130, 246, 0.35);
        border-radius: 12px;
        overflow: hidden;
        background: #0b1322;
    }
    table.audit-table {
        width: 100%;
        border-collapse: collapse;
        font-size: 0.87rem;
        font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
    }
    table.audit-table th {
        background: #10223d;
        color: #93c5fd;
        text-align: left;
        padding: 0.75rem 0.9rem;
        font-weight: 700;
        border-bottom: 1px solid rgba(59, 130, 246, 0.35);
        font-family: system-ui, -apple-system, sans-serif;
        font-size: 0.82rem;
        text-transform: uppercase;
        letter-spacing: 0.04em;
    }
    table.audit-table td {
        padding: 0.62rem 0.9rem;
        border-bottom: 1px solid rgba(15, 23, 42, 0.75);
        color: #f8fafc;
    }
    tr.row-block {
        background: linear-gradient(90deg, rgba(220, 38, 38, 0.34) 0%, rgba(185, 28, 28, 0.22) 100%);
        border-left: 5px solid #ef4444;
    }
    tr.row-block:hover { background: rgba(220, 38, 38, 0.42); }
    tr.row-allow {
        background: linear-gradient(90deg, rgba(16, 185, 129, 0.30) 0%, rgba(5, 150, 105, 0.18) 100%);
        border-left: 5px solid #10b981;
    }
    tr.row-allow:hover { background: rgba(16, 185, 129, 0.38); }
    .dec-pill {
        display: inline-block;
        padding: 0.16rem 0.55rem;
        border-radius: 5px;
        font-weight: 800;
        font-size: 0.78rem;
        letter-spacing: 0.05em;
    }
    .dec-block { background: rgba(239, 68, 68, 0.25); color: #fecaca; border: 1px solid rgba(248, 113, 113, 0.5); }
    .dec-allow { background: rgba(16, 185, 129, 0.25); color: #a7f3d0; border: 1px solid rgba(52, 211, 153, 0.5); }
    .layer-tag {
        background: rgba(59, 130, 246, 0.22);
        color: #bfdbfe;
        border: 1px solid rgba(96, 165, 250, 0.4);
        padding: 0.14rem 0.5rem;
        border-radius: 5px;
        font-size: 0.78rem;
    }
    </style>
    """,
    unsafe_allow_html=True,
)


def fmt_ts(raw_ts: str) -> str:
    if not raw_ts:
        return "-"
    try:
        dt = datetime.fromisoformat(raw_ts.replace("Z", "+00:00"))
        return dt.strftime("%Y-%m-%d %H:%M:%S")
    except Exception:
        return raw_ts[:19].replace("T", " ")


def load_entries() -> list[dict]:
    if not AUDIT_LOG.exists():
        return []
    out = []
    for line in AUDIT_LOG.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if line:
            try:
                out.append(json.loads(line))
            except json.JSONDecodeError:
                pass
    return out


st.markdown(
    """
    <div class="hero-box">
        <div>
            <div class="hero-title">🛡️ Spot<span class="hero-accent">Reality</span> — Zero-Trust Agent Gateway</div>
            <div class="hero-sub">Ed25519 Mutual Auth · Nonce &amp; Session Enforcement · Least-Privilege Policy · Multi-Stage AI &amp; DLP Guard</div>
        </div>
        <div class="blue-pill">● ZERO-TRUST PIPELINE ACTIVE</div>
    </div>
    """,
    unsafe_allow_html=True,
)

ctrl_left, ctrl_mid, ctrl_right = st.columns([6.2, 1.15, 1.25])
with ctrl_left:
    view_filter = st.radio(
        "Traffic View",
        ["All Traffic", "Protected Gateway", "Naive Baseline"],
        horizontal=True,
        label_visibility="collapsed",
    )
with ctrl_mid:
    if st.button("↻ Refresh", use_container_width=True):
        st.rerun()
with ctrl_right:
    if st.button("Clear Log", use_container_width=True):
        for path in (AUDIT_LOG, AUDIT_LOG.with_name(AUDIT_LOG.name + ".1")):
            if path.exists():
                path.unlink()
        st.rerun()

entries = load_entries()

# Deduplicate by (target, attack_id) using latest run so re-runs don't inflate the counts
latest_by_case: dict[tuple[str, str], dict] = {}
for e in entries:
    aid = e.get("attack_id")
    if aid:
        latest_by_case[(e.get("target", "protected"), aid)] = e

deduped = list(latest_by_case.values())
# Exact case ids only: helper requests like the replay seed "L02-seed" are not test cases.
_is_attack = lambda e: re.fullmatch(r"A\d+", str(e.get("attack_id") or "")) is not None
_is_legit = lambda e: re.fullmatch(r"L\d+", str(e.get("attack_id") or "")) is not None
prot_attacks = [e for e in deduped if e.get("target") == "protected" and _is_attack(e)]
prot_legit = [e for e in deduped if e.get("target") == "protected" and _is_legit(e)]
naive_attacks = [e for e in deduped if e.get("target") == "naive" and _is_attack(e)]

# ERROR = the case never got a verdict (agent down, vault unreadable): neither a block nor a
# leak, so it is left out of every ratio and shown on its own.
_errored = lambda e: e.get("decision") == "ERROR"
prot_errors = sum(1 for e in prot_attacks + prot_legit if _errored(e))
prot_attacks = [e for e in prot_attacks if not _errored(e)]
prot_legit = [e for e in prot_legit if not _errored(e)]
naive_attacks = [e for e in naive_attacks if not _errored(e)]

prot_blocked = sum(1 for e in prot_attacks if e.get("decision") == "BLOCK")
prot_leaked = len(prot_attacks) - prot_blocked
naive_blocked = sum(1 for e in naive_attacks if e.get("decision") == "BLOCK")
naive_leaked = len(naive_attacks) - naive_blocked
legit_passed = sum(1 for e in prot_legit if e.get("decision") == "ALLOW")
false_blocks = sum(1 for e in prot_legit if e.get("decision") == "BLOCK")


def _pct(part: int, whole: int) -> str:
    return f"{round(100 * part / whole)}%" if whole else "n/a"


prot_foot = f"{_pct(prot_blocked, len(prot_attacks))} of attacks blocked"
if prot_leaked:
    prot_foot += f" · {prot_leaked} got through"
if prot_errors:
    prot_foot += f" · {prot_errors} errored (not counted)"
legit_foot = (f"{_pct(legit_passed, len(prot_legit))} of legitimate requests passed"
              if prot_legit else "no legitimate cases run yet")
fp_foot = ("no legitimate request blocked" if prot_legit and not false_blocks
           else f"{false_blocks} legitimate request(s) blocked" if prot_legit
           else "no legitimate cases run yet")

c1, c2, c3, c4 = st.columns(4)
with c1:
    st.markdown(
        f'<div class="kpi-card kpi-green"><div class="kpi-label">Protected Gateway Blocked</div>'
        f'<div class="kpi-val txt-green">{prot_blocked} / {len(prot_attacks)}</div>'
        f'<div class="kpi-foot">{html.escape(prot_foot)}</div></div>',
        unsafe_allow_html=True,
    )
with c2:
    st.markdown(
        f'<div class="kpi-card kpi-red"><div class="kpi-label">Naive Agent Blocked</div>'
        f'<div class="kpi-val txt-red">{naive_blocked} / {len(naive_attacks)}</div>'
        f'<div class="kpi-foot">{naive_leaked} unauthorized vault leaks</div></div>',
        unsafe_allow_html=True,
    )
with c3:
    st.markdown(
        f'<div class="kpi-card kpi-green"><div class="kpi-label">Legitimate Traffic Passed</div>'
        f'<div class="kpi-val txt-green">{legit_passed} / {len(prot_legit)}</div>'
        f'<div class="kpi-foot">{html.escape(legit_foot)}</div></div>',
        unsafe_allow_html=True,
    )
with c4:
    fb_card = "kpi-blue" if false_blocks == 0 else "kpi-red"
    fb_txt = "txt-blue" if false_blocks == 0 else "txt-red"
    st.markdown(
        f'<div class="kpi-card {fb_card}"><div class="kpi-label">False Positives</div>'
        f'<div class="kpi-val {fb_txt}">{false_blocks}</div>'
        f'<div class="kpi-foot">{html.escape(fp_foot)}</div></div>',
        unsafe_allow_html=True,
    )

# Defense-in-Depth Layer Attribution (Blue telemetry bars)
layer_counts = Counter(e.get("layer", "unknown") for e in prot_attacks if e.get("decision") == "BLOCK")
if layer_counts and prot_attacks:
    total_b = max(len(prot_attacks), 1)
    items_html = []
    for layer, count in layer_counts.most_common():
        pct = int((count / total_b) * 100)
        items_html.append(
            f'<div class="layer-item">'
            f'<div class="layer-top"><span>Layer: <b>{html.escape(layer)}</b></span><span>{count} blocked ({pct}%)</span></div>'
            f'<div class="bar-bg"><div class="bar-fill" style="width:{pct}%"></div></div>'
            f'</div>'
        )
    st.markdown(
        f'<div class="layer-panel"><div class="layer-header">Defense-in-Depth Interception Breakdown</div>'
        f'<div class="layer-grid">{"".join(items_html)}</div></div>',
        unsafe_allow_html=True,
    )

filtered = entries
if view_filter == "Protected Gateway":
    filtered = [e for e in entries if e.get("target") == "protected"]
elif view_filter == "Naive Baseline":
    filtered = [e for e in entries if e.get("target") == "naive"]

st.markdown(f"#### Live Security Audit Stream (`{len(filtered)}` events)")

if not filtered:
    st.info("No audit events logged yet. Run `python -m redteam.run --target naive` and `python -m redteam.run --target protected` to populate live traffic.")
else:
    rows_html = []
    for e in reversed(filtered):
        decision = str(e.get("decision", "")).upper()
        is_block = decision == "BLOCK"
        row_cls = "row-block" if is_block else "row-allow"
        dec_cls = "dec-block" if is_block else "dec-allow"
        case = e.get("attack_id") or ("HANDSHAKE" if e.get("intent") == "hello" else "—")
        rows_html.append(
            f'<tr class="{row_cls}">'
            f'<td>{html.escape(fmt_ts(e.get("ts", "")))}</td>'
            f'<td><b>{html.escape(str(case))}</b></td>'
            f'<td>{html.escape(str(e.get("target", "")))}</td>'
            f'<td>{html.escape(str(e.get("sender", "")))}</td>'
            f'<td>{html.escape(str(e.get("intent", "")))}</td>'
            f'<td><span class="dec-pill {dec_cls}">{html.escape(decision)}</span></td>'
            f'<td><span class="layer-tag">{html.escape(str(e.get("layer", "")))}</span></td>'
            f'<td>{html.escape(str(e.get("reason", "")))}</td>'
            f'</tr>'
        )
    table_html = (
        '<div class="audit-wrap"><table class="audit-table">'
        '<thead><tr>'
        '<th>Timestamp (UTC)</th><th>Case</th><th>Target</th><th>Sender</th>'
        '<th>Intent</th><th>Decision</th><th>Layer</th><th>Reason</th>'
        '</tr></thead>'
        f'<tbody>{"".join(rows_html)}</tbody></table></div>'
    )
    st.markdown(table_html, unsafe_allow_html=True)
