import html
import json
import os
import re
from collections import Counter
from datetime import datetime
from pathlib import Path

import streamlit as st

from theme import apply_theme

# page config: set once by dashboard/app.py (the router)

AUDIT_LOG = Path(os.getenv("AUDIT_LOG", "audit_log.jsonl"))

apply_theme()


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
            <div class="hero-title"><b>Team</b> <span class="hero-accent">Talos</span> &nbsp;Security Console</div>
            <div class="hero-sub">Ed25519 mutual auth &nbsp;·&nbsp; nonce &amp; session enforcement &nbsp;·&nbsp; least-privilege policy &nbsp;·&nbsp; AI input guard &amp; DLP</div>
        </div>
        <div class="blue-pill"><span class="dot"></span>Pipeline active</div>
    </div>
    """,
    unsafe_allow_html=True,
)

_go1, _go2, _ = st.columns([1.3, 1.1, 5])
_go1.page_link(st.session_state["_pages"]["landing"], label="Home: choose what to protect  →")
_go2.page_link(st.session_state["_pages"]["lab"], label="Open the attack lab  →")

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
