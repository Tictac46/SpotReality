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
    @import url('https://fonts.googleapis.com/css2?family=Inter:wght@300;400;500;600&family=JetBrains+Mono:wght@400;500&display=swap');

    :root {
        --ink: #0f172a;          /* headings, numbers */
        --ink-2: #475569;        /* body text */
        --ink-3: #94a3b8;        /* labels, captions */
        --line: #e8eef5;         /* hairlines */
        --sky: #38bdf8;          /* the accent */
        --sky-deep: #0284c7;     /* accent text on white (readable contrast) */
        --sky-wash: #f0f9ff;     /* accent tint */
        --sky-soft: #e0f2fe;
        --ok: #059669;  --ok-wash: #f0fdf7;
        --bad: #e11d48; --bad-wash: #fff5f7;
        --warn: #b45309; --warn-wash: #fffbeb;
    }

    html, body, .stApp, [class*="css"] { font-family: 'Inter', system-ui, -apple-system, sans-serif; }
    .stApp { background: #ffffff; color: var(--ink-2); }
    .block-container { padding-top: 2.6rem; padding-bottom: 3rem; max-width: 1240px; }
    header[data-testid="stHeader"] { background: transparent; }
    #MainMenu, footer { visibility: hidden; }

    /* ---- Hero ---------------------------------------------------------------------- */
    .hero-box {
        display: flex; justify-content: space-between; align-items: flex-end;
        padding-bottom: 1.6rem; margin-bottom: 1.8rem;
        border-bottom: 1px solid var(--line);
    }
    .hero-eyebrow {
        font-size: 0.72rem; font-weight: 600; letter-spacing: 0.18em; text-transform: uppercase;
        color: var(--sky-deep); margin-bottom: 0.55rem;
    }
    .hero-title { font-size: 2.15rem; font-weight: 300; color: var(--ink); letter-spacing: -0.025em; line-height: 1.15; }
    .hero-title b { font-weight: 600; }
    .hero-accent { color: var(--sky); font-weight: 600; }
    .hero-sub { font-size: 0.88rem; color: var(--ink-3); margin-top: 0.6rem; letter-spacing: 0.01em; }
    .blue-pill {
        display: inline-flex; align-items: center; gap: 0.5rem; white-space: nowrap;
        background: var(--sky-wash); color: var(--sky-deep);
        border: 1px solid var(--sky-soft);
        padding: 0.45rem 0.95rem; border-radius: 999px;
        font-size: 0.72rem; font-weight: 600; letter-spacing: 0.12em; text-transform: uppercase;
    }
    .blue-pill .dot {
        width: 7px; height: 7px; border-radius: 50%; background: var(--sky);
        box-shadow: 0 0 0 0 rgba(56, 189, 248, 0.55); animation: pulse 2.4s infinite;
    }
    @keyframes pulse {
        0% { box-shadow: 0 0 0 0 rgba(56, 189, 248, 0.55); }
        70% { box-shadow: 0 0 0 7px rgba(56, 189, 248, 0); }
        100% { box-shadow: 0 0 0 0 rgba(56, 189, 248, 0); }
    }

    /* ---- Controls (Streamlit radio + buttons) --------------------------------------- */
    div[role="radiogroup"] label p { font-size: 0.86rem; color: var(--ink-2); }
    .stButton > button {
        background: #ffffff; color: var(--ink-2);
        border: 1px solid var(--line); border-radius: 10px;
        font-size: 0.84rem; font-weight: 500; transition: all 0.15s ease;
    }
    .stButton > button:hover { border-color: var(--sky); color: var(--sky-deep); background: var(--sky-wash); }
    .stButton > button:focus:not(:active) { border-color: var(--sky); color: var(--sky-deep); box-shadow: none; }

    /* ---- KPI cards ------------------------------------------------------------------ */
    .kpi-card {
        position: relative; overflow: hidden;
        background: #ffffff; border: 1px solid var(--line); border-radius: 14px;
        padding: 1.25rem 1.35rem 1.15rem;
        box-shadow: 0 1px 2px rgba(15, 23, 42, 0.03), 0 8px 24px -12px rgba(2, 132, 199, 0.12);
        margin-top: 0.4rem;
    }
    .kpi-card::before {             /* thin accent line along the top edge */
        content: ""; position: absolute; top: 0; left: 0; right: 0; height: 2px; background: var(--sky);
    }
    .kpi-red::before { background: var(--bad); }
    .kpi-green::before { background: linear-gradient(90deg, var(--sky), #7dd3fc); }
    .kpi-label { white-space: nowrap; overflow: hidden; text-overflow: ellipsis; font-size: 0.7rem; color: var(--ink-3); text-transform: uppercase; letter-spacing: 0.14em; font-weight: 600; }
    .kpi-val {
        font-size: 2.3rem; font-weight: 300; color: var(--ink); margin-top: 0.45rem;
        line-height: 1.05; letter-spacing: -0.03em; font-variant-numeric: tabular-nums;
    }
    .txt-green { color: var(--ink); }
    .txt-blue { color: var(--sky-deep); }
    .txt-red { color: var(--bad); }
    .kpi-foot { font-size: 0.78rem; color: var(--ink-3); margin-top: 0.55rem; }

    /* ---- Defense-in-depth panel ----------------------------------------------------- */
    .layer-panel {
        background: linear-gradient(180deg, var(--sky-wash) 0%, #ffffff 100%);
        border: 1px solid var(--line); border-radius: 14px;
        padding: 1.3rem 1.4rem 1.4rem; margin: 1.6rem 0 2rem 0;
    }
    .layer-header {
        font-size: 0.7rem; text-transform: uppercase; letter-spacing: 0.16em;
        color: var(--sky-deep); font-weight: 600; margin-bottom: 1rem;
    }
    .layer-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(200px, 1fr)); gap: 0.9rem; }
    .layer-item { background: #ffffff; border: 1px solid var(--line); border-radius: 10px; padding: 0.8rem 0.95rem; }
    .layer-top { display: flex; justify-content: space-between; font-size: 0.84rem; color: var(--ink-2); margin-bottom: 0.6rem; }
    .layer-top b { color: var(--ink); font-weight: 600; }
    .bar-bg { background: var(--sky-soft); height: 4px; border-radius: 999px; overflow: hidden; }
    .bar-fill { background: linear-gradient(90deg, #7dd3fc, var(--sky)); height: 100%; border-radius: 999px; }

    /* ---- Section heading (st.markdown "####") ---------------------------------------- */
    .stMarkdown h4 {
        font-weight: 500; color: var(--ink); font-size: 1.02rem; letter-spacing: -0.01em;
        margin: 0.4rem 0 0.2rem;
    }
    .stMarkdown h4 code { background: var(--sky-wash); color: var(--sky-deep); border-radius: 6px; padding: 0.1rem 0.4rem; }

    /* ---- Audit table ---------------------------------------------------------------- */
    .audit-wrap {
        border: 1px solid var(--line); border-radius: 14px; overflow-x: auto; background: #ffffff;
        box-shadow: 0 1px 2px rgba(15, 23, 42, 0.03);
    }
    table.audit-table { width: 100%; border-collapse: collapse; font-size: 0.84rem; margin: 0; display: table; }
    table.audit-table th {
        background: #fbfdff; color: var(--ink-3);
        text-align: left; padding: 0.85rem 0.8rem; font-weight: 600; white-space: nowrap;
        border-bottom: 1px solid var(--line);
        font-size: 0.68rem; text-transform: uppercase; letter-spacing: 0.12em;
    }
    table.audit-table th, table.audit-table td { border-left: none !important; border-right: none !important; border-top: none; }
    table.audit-table td {
        padding: 0.7rem 0.8rem; border-bottom: 1px solid #f3f6fa; color: var(--ink-2); vertical-align: middle;
    }
    table.audit-table td:last-child { min-width: 240px; color: var(--ink-3); font-size: 0.8rem; line-height: 1.45; }
    table.audit-table td:first-child, table.audit-table th:first-child { white-space: nowrap; }
    table.audit-table tr:last-child td { border-bottom: none; }
    table.audit-table td:first-child, table.audit-table td:nth-child(5) {
        font-family: 'JetBrains Mono', ui-monospace, monospace; font-size: 0.78rem; color: var(--ink-3);
    }
    table.audit-table td b { color: var(--ink); font-weight: 600; }
    tr.row-block, tr.row-allow, tr.row-error { transition: background 0.12s ease; }
    tr.row-block td:first-child { box-shadow: inset 3px 0 0 var(--bad); }
    tr.row-allow td:first-child { box-shadow: inset 3px 0 0 var(--ok); }
    tr.row-error td:first-child { box-shadow: inset 3px 0 0 var(--warn); }
    tr.row-block:hover { background: var(--bad-wash); }
    tr.row-allow:hover { background: var(--sky-wash); }
    tr.row-error:hover { background: var(--warn-wash); }
    .dec-pill {
        display: inline-block; padding: 0.18rem 0.6rem; border-radius: 999px;
        font-weight: 600; font-size: 0.68rem; letter-spacing: 0.1em;
    }
    .dec-block { background: var(--bad-wash); color: var(--bad); border: 1px solid #fecdd3; }
    .dec-allow { background: var(--ok-wash); color: var(--ok); border: 1px solid #bbf7d0; }
    .dec-error { background: var(--warn-wash); color: var(--warn); border: 1px solid #fde68a; }
    .layer-tag {
        background: var(--sky-wash); color: var(--sky-deep); border: 1px solid var(--sky-soft);
        padding: 0.16rem 0.55rem; border-radius: 6px; font-size: 0.74rem; font-weight: 500;
    }

    /* ---- Empty state (st.info) ------------------------------------------------------- */
    div[data-testid="stAlert"] {
        background: var(--sky-wash); border: 1px solid var(--sky-soft); border-radius: 12px; color: var(--ink-2);
    }

    @media (max-width: 760px) {
        .hero-box { flex-direction: column; align-items: flex-start; gap: 1rem; }
        .hero-title { font-size: 1.7rem; }
        .audit-wrap { overflow-x: auto; }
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
            <div class="hero-eyebrow">Zero-Trust Agent Gateway</div>
            <div class="hero-title"><b>Spot</b><span class="hero-accent">Reality</span> &nbsp;Security Console</div>
            <div class="hero-sub">Ed25519 mutual auth &nbsp;·&nbsp; nonce &amp; session enforcement &nbsp;·&nbsp; least-privilege policy &nbsp;·&nbsp; AI input guard &amp; DLP</div>
        </div>
        <div class="blue-pill"><span class="dot"></span>Pipeline active</div>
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
        f'<div class="kpi-card kpi-green"><div class="kpi-label">Gateway · attacks blocked</div>'
        f'<div class="kpi-val txt-green">{prot_blocked} / {len(prot_attacks)}</div>'
        f'<div class="kpi-foot">{html.escape(prot_foot)}</div></div>',
        unsafe_allow_html=True,
    )
with c2:
    st.markdown(
        f'<div class="kpi-card kpi-red"><div class="kpi-label">Naive · attacks blocked</div>'
        f'<div class="kpi-val txt-red">{naive_blocked} / {len(naive_attacks)}</div>'
        f'<div class="kpi-foot">{naive_leaked} unauthorized vault leaks</div></div>',
        unsafe_allow_html=True,
    )
with c3:
    st.markdown(
        f'<div class="kpi-card kpi-green"><div class="kpi-label">Legitimate passed</div>'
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

st.markdown(f"#### Live audit stream &nbsp;`{len(filtered)} events`")

if not filtered:
    st.info("No audit events logged yet. Run `python -m redteam.run --target naive` and `python -m redteam.run --target protected` to populate live traffic.")
else:
    rows_html = []
    for e in reversed(filtered):
        decision = str(e.get("decision", "")).upper()
        kind = {"BLOCK": "block", "ERROR": "error"}.get(decision, "allow")
        row_cls, dec_cls = f"row-{kind}", f"dec-{kind}"
        case = e.get("attack_id") or ("HANDSHAKE" if e.get("intent") == "hello" else "—")
        rows_html.append(
            f'<tr class="{row_cls}">'
            f'<td title="{html.escape(fmt_ts(e.get("ts", "")))} UTC">{html.escape(fmt_ts(e.get("ts", ""))[11:] or "-")}</td>'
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
        '<th>Time (UTC)</th><th>Case</th><th>Target</th><th>Sender</th>'
        '<th>Intent</th><th>Decision</th><th>Layer</th><th>Reason</th>'
        '</tr></thead>'
        f'<tbody>{"".join(rows_html)}</tbody></table></div>'
    )
    st.markdown(table_html, unsafe_allow_html=True)
