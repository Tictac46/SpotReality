"""Shared look for every dashboard page: white background, light-blue accents.

Streamlit's own theme (colours, fonts) is in .streamlit/config.toml; this adds the custom
components. Call apply_theme() once per page, right after st.set_page_config().
"""
import streamlit as st

THEME_CSS = """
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
"""


def apply_theme(extra_css: str = "") -> None:
    st.markdown(f"<style>{THEME_CSS}\n{extra_css}</style>", unsafe_allow_html=True)
