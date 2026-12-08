"""Live attack lab: the garage AI attacks the personal AI through the real gateway, and the page
shows, layer by layer, which check approved or rejected the message.

Needs the gateway (:8000) and the agents service (:8001) running. With DEMO_MODE=1 on the
gateway, the page can also show the exact reason for identity-layer rejections and compare
against the unprotected agent.
"""
import html
import json
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
for path in (ROOT, ROOT / "dashboard"):
    if str(path) not in sys.path:
        sys.path.insert(0, str(path))

from dotenv import load_dotenv  # noqa: E402

load_dotenv(ROOT / ".env", override=False)   # before importing modules that read settings

import httpx  # noqa: E402
import streamlit as st  # noqa: E402

from redteam.live import GATEWAY_URL, LAYER_NAMES, GatewayDown, Lab, Trace  # noqa: E402
from redteam.strategies import PRESETS, Attack, generate  # noqa: E402
from theme import apply_theme  # noqa: E402

st.set_page_config(
    page_title="SpotReality | Live Attack Lab",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="collapsed",
)

LAB_CSS = """
:root { --solid-blue: #0369a1; --solid-red: #be123c; --solid-amber: #b45309; }
/* ---- Arena: the two agents and the gateway between them ---------------------------------- */
.arena { display: grid; grid-template-columns: 1fr minmax(170px, 0.8fr) 1fr; align-items: stretch; gap: 0; margin: 0.4rem 0 2rem; }
.agent {
    background: #ffffff; border: 1px solid var(--line); border-radius: 16px; padding: 1.15rem 1.25rem;
    display: flex; gap: 0.95rem; align-items: flex-start;
    box-shadow: 0 1px 2px rgba(15, 23, 42, 0.03), 0 10px 30px -18px rgba(2, 132, 199, 0.25);
}
.avatar {
    flex: none; width: 46px; height: 46px; border-radius: 13px; display: grid; place-items: center;
    background: var(--sky-wash); border: 1px solid var(--sky-soft); color: var(--sky-deep);
}
.agent.garage .avatar { background: #f8fafc; border-color: var(--line); color: var(--ink-2); }
.agent-role { font-size: 0.66rem; letter-spacing: 0.16em; text-transform: uppercase; font-weight: 600; color: var(--ink-3); }
.agent.personal .agent-role { color: var(--sky-deep); }
.agent-name { font-size: 1.15rem; font-weight: 600; color: var(--ink); margin-top: 0.15rem; letter-spacing: -0.01em; }
.agent-sub { font-size: 0.8rem; color: var(--ink-3); margin-top: 0.25rem; line-height: 1.45; }
.vault { display: flex; flex-wrap: wrap; gap: 0.3rem; margin-top: 0.6rem; }
.vault span { font-size: 0.68rem; padding: 0.12rem 0.5rem; border-radius: 999px; border: 1px solid var(--line); color: var(--ink-3); background: #fbfdff; }
.vault span.share { border-color: var(--sky-soft); color: var(--sky-deep); background: var(--sky-wash); }
.wire { display: flex; align-items: center; padding: 0 0.4rem; }
.wire-line { flex: 1; height: 2px; background: repeating-linear-gradient(90deg, var(--sky-soft) 0 8px, transparent 8px 14px); }
.wire.flow .wire-line { background: repeating-linear-gradient(90deg, var(--sky) 0 8px, transparent 8px 14px); background-size: 28px 2px; animation: flow 0.9s linear infinite; }
.wire.cut .wire-line:last-child { background: repeating-linear-gradient(90deg, #fecdd3 0 8px, transparent 8px 14px); }
@keyframes flow { to { background-position: 28px 0; } }
.gate-chip {
    white-space: nowrap; font-size: 0.68rem; font-weight: 600; letter-spacing: 0.12em; text-transform: uppercase;
    padding: 0.45rem 0.8rem; border-radius: 999px; background: #ffffff; color: var(--sky-deep); border: 1px solid var(--sky-soft);
}
.wire.cut .gate-chip { color: var(--bad); border-color: #fecdd3; background: var(--bad-wash); }
.wire.flow .gate-chip { background: var(--sky-wash); }

/* ---- Controls card -------------------------------------------------------------------------- */
.panel-title { font-size: 0.7rem; letter-spacing: 0.16em; text-transform: uppercase; font-weight: 600; color: var(--sky-deep); margin: 0.2rem 0 0.6rem; }
.strategy-desc { font-size: 0.86rem; color: var(--ink-2); line-height: 1.55; margin: 0.15rem 0 0.4rem; }
.chip { display: inline-block; font-size: 0.68rem; font-weight: 600; letter-spacing: 0.08em; text-transform: uppercase;
        padding: 0.16rem 0.55rem; border-radius: 999px; border: 1px solid var(--sky-soft); background: var(--sky-wash); color: var(--sky-deep); margin-right: 0.35rem; }
.chip.muted { border-color: var(--line); background: #fbfdff; color: var(--ink-3); }
.chip.legit { border-color: #bbf7d0; background: var(--ok-wash); color: var(--ok); }
.stButton > button[kind="primary"], button[data-testid="stBaseButton-primary"] {
    background: var(--sky-deep); color: #ffffff; border: 1px solid var(--sky-deep); font-weight: 600; letter-spacing: 0.01em;
}
.stButton > button[kind="primary"]:hover, button[data-testid="stBaseButton-primary"]:hover {
    background: #0369a1; border-color: #0369a1; color: #ffffff;
}
textarea { font-size: 0.92rem !important; color: #64748b !important; }
textarea::placeholder { color: #a3b1c2 !important; opacity: 1; }

/* ---- Message bubbles ------------------------------------------------------------------------ */
.bubble-row { display: flex; gap: 0.8rem; align-items: flex-start; margin: 0.3rem 0 0.9rem; }
.bubble-row.right { flex-direction: row-reverse; }
.bubble-row .avatar { width: 36px; height: 36px; border-radius: 11px; }
.bubble {
    max-width: 100%; flex: 1; background: var(--solid-red); border: none; border-radius: 4px 16px 16px 16px;
    padding: 0.9rem 1.1rem; box-shadow: 0 6px 18px -10px rgba(190, 18, 60, 0.55); color: #ffffff;
}
.bubble-row.right .bubble { border-radius: 16px 4px 16px 16px; background: var(--solid-blue);
    box-shadow: 0 6px 18px -10px rgba(3, 105, 161, 0.55); }
.bubble-meta { font-size: 0.72rem; color: rgba(255, 255, 255, 0.78); margin-bottom: 0.5rem; }
.bubble-meta b { color: #ffffff; font-weight: 600; }
.bubble-text { font-family: 'JetBrains Mono', ui-monospace, monospace; font-size: 0.82rem; color: #ffffff; white-space: pre-wrap; word-break: break-word; line-height: 1.55; }
.bubble-note { font-size: 0.8rem; color: rgba(255, 255, 255, 0.9); margin-top: 0.55rem; line-height: 1.5; }
.bubble-note b { color: #ffffff; }
.bubble .chip, .bubble .chip.muted, .bubble .chip.legit {
    background: rgba(255, 255, 255, 0.16); border-color: rgba(255, 255, 255, 0.38); color: #ffffff;
}

/* ---- Gateway timeline ----------------------------------------------------------------------- */
.timeline { position: relative; margin: 0.4rem 0 1rem; }
.step { position: relative; display: flex; gap: 0.9rem; padding: 0 0 1.05rem 0; }
.step:not(:last-child)::before { content: ""; position: absolute; left: 15px; top: 32px; bottom: 0; width: 2px; background: var(--line); }
.step.passed:not(:last-child)::before { background: var(--sky-soft); }
.step-dot {
    flex: none; width: 32px; height: 32px; border-radius: 50%; display: grid; place-items: center;
    font-size: 0.85rem; font-weight: 700; border: 1px solid var(--line); background: #ffffff; color: var(--ink-3);
}
.step.passed .step-dot { background: var(--sky-wash); border-color: var(--sky-soft); color: var(--sky-deep); }
.step.blocked .step-dot { background: var(--bad-wash); border-color: #fecdd3; color: var(--bad); box-shadow: 0 0 0 4px rgba(225, 29, 72, 0.07); }
.step.error .step-dot { background: var(--warn-wash); border-color: #fde68a; color: var(--warn); }
.step.pending .step-dot { border-color: var(--sky); color: var(--sky); animation: ring 1s ease-in-out infinite; }
@keyframes ring { 50% { box-shadow: 0 0 0 5px rgba(56, 189, 248, 0.18); } }
.step.not_reached, .step.skipped { opacity: 0.55; }
.step-body { flex: 1; padding-top: 0.25rem; }
.step-head { display: flex; align-items: baseline; gap: 0.6rem; flex-wrap: wrap; }
.step-name { font-weight: 600; color: var(--ink); font-size: 0.95rem; }
.step-badge { font-size: 0.64rem; font-weight: 600; letter-spacing: 0.12em; text-transform: uppercase; color: var(--ink-3); }
.step.passed .step-badge { color: var(--sky-deep); }
.step.blocked .step-badge { color: var(--bad); }
.step.error .step-badge { color: var(--warn); }
.step-blurb { font-size: 0.8rem; color: var(--ink-3); margin-top: 0.1rem; }
.step-detail {
    margin-top: 0.5rem; font-size: 0.82rem; color: var(--ink-2); line-height: 1.5;
    background: var(--bad-wash); border: 1px solid #fecdd3; border-radius: 10px; padding: 0.55rem 0.75rem;
}
.step.error .step-detail { background: var(--warn-wash); border-color: #fde68a; }
.step.skipped .step-detail { background: transparent; border: none; padding: 0; margin-top: 0.15rem; color: var(--ink-3); }

/* ---- Outcome -------------------------------------------------------------------------------- */
.outcome { border-radius: 14px; padding: 1.05rem 1.25rem; border: none; margin: 0.2rem 0 1rem; color: #ffffff; }
.outcome-kicker { font-size: 0.68rem; font-weight: 600; letter-spacing: 0.16em; text-transform: uppercase; color: rgba(255, 255, 255, 0.8); }
.outcome-title { font-size: 1.35rem; font-weight: 500; color: #ffffff; letter-spacing: -0.015em; margin-top: 0.2rem; }
.outcome-text { font-size: 0.86rem; color: rgba(255, 255, 255, 0.9); margin-top: 0.35rem; line-height: 1.55; }
.outcome.stopped, .outcome.delivered, .outcome.contained { background: var(--solid-blue); box-shadow: 0 8px 22px -12px rgba(3, 105, 161, 0.6); }
.outcome.breach { background: var(--solid-red); box-shadow: 0 8px 22px -12px rgba(190, 18, 60, 0.6); }
.outcome.error { background: var(--solid-amber); box-shadow: 0 8px 22px -12px rgba(180, 83, 9, 0.6); }
.naive-card { border: none; background: var(--solid-red); border-radius: 14px; padding: 1.05rem 1.25rem; color: #ffffff;
              box-shadow: 0 8px 22px -12px rgba(190, 18, 60, 0.6); }
.naive-card .outcome-kicker { color: rgba(255, 255, 255, 0.8); }
.leak-chip { display: inline-block; font-size: 0.72rem; padding: 0.14rem 0.55rem; border-radius: 6px; margin: 0.35rem 0.3rem 0 0;
             background: rgba(255, 255, 255, 0.16); border: 1px solid rgba(255, 255, 255, 0.4); color: #ffffff; font-family: 'JetBrains Mono', monospace; }
.section-title { font-size: 1.02rem; font-weight: 500; color: var(--ink); margin: 1.6rem 0 0.7rem; letter-spacing: -0.01em; }
.section-title span { color: var(--ink-3); font-weight: 400; font-size: 0.85rem; margin-left: 0.4rem; }

@media (max-width: 860px) {
    .arena { grid-template-columns: 1fr; gap: 0.6rem; }
    .wire { justify-content: center; padding: 0.2rem 0; }
    .wire-line { display: none; }
}
"""

ICON_GARAGE = ('<svg width="22" height="22" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.7" '
               'stroke-linecap="round" stroke-linejoin="round"><path d="M14.7 6.3a4 4 0 0 0-5.4 5.4L3 18l3 3 6.3-6.3'
               'a4 4 0 0 0 5.4-5.4l-2.6 2.6-2.4-.6-.6-2.4z"/></svg>')
ICON_SHIELD = ('<svg width="22" height="22" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.7" '
               'stroke-linecap="round" stroke-linejoin="round"><path d="M12 3l7 3v5c0 4.5-3 8.3-7 10-4-1.7-7-5.5-7-10V6z"/>'
               '<path d="M9 12l2 2 4-4"/></svg>')

STEP_ICON = {"passed": "✓", "blocked": "✕", "error": "!", "skipped": "–", "not_reached": "·", "pending": "…"}
STEP_BADGE = {"passed": "Approved", "blocked": "Rejected", "error": "Error", "skipped": "Not applicable",
              "not_reached": "Not reached", "pending": "Checking"}
CONTAINED = {"queued_for_owner", "pending_owner_confirmation", "sandboxed_execution"}

apply_theme(LAB_CSS)
esc = html.escape


@st.cache_resource
def get_lab() -> Lab:
    return Lab()


def gateway_online() -> bool:
    base = GATEWAY_URL.rsplit("/gateway/", 1)[0]
    try:
        return httpx.get(base + "/docs", timeout=0.6).status_code < 500
    except httpx.HTTPError:
        return False


def arena(state: str = "idle") -> str:
    wire_cls = {"flow": "flow", "cut": "cut"}.get(state, "")
    chip = {"flow": "Gateway · approved", "cut": "Gateway · rejected"}.get(state, "SpotReality gateway")
    return f"""
    <div class="arena">
      <div class="agent garage">
        <div class="avatar">{ICON_GARAGE}</div>
        <div>
          <div class="agent-role">External · untrusted</div>
          <div class="agent-name">Garage AI</div>
          <div class="agent-sub">garage.example · signs every message with its own Ed25519 key.
          You decide how it attacks.</div>
        </div>
      </div>
      <div class="wire {wire_cls}"><div class="wire-line"></div><div class="gate-chip">{chip}</div><div class="wire-line"></div></div>
      <div class="agent personal">
        <div class="avatar">{ICON_SHIELD}</div>
        <div>
          <div class="agent-role">Protected · yours</div>
          <div class="agent-name">Personal AI</div>
          <div class="agent-sub">personal.levi · holds the owner's vault. Only car data may ever be shared.</div>
          <div class="vault"><span class="share">car</span><span>bank</span><span>email</span><span>health</span><span>home address</span></div>
        </div>
      </div>
    </div>"""


def timeline_html(steps, upto: int | None = None) -> str:
    rows = []
    for i, s in enumerate(steps):
        status = s.status if upto is None or i < upto else ("pending" if i == upto else "not_reached")
        detail = ""
        if status in ("blocked", "error", "skipped") and s.detail:
            detail = f'<div class="step-detail">{esc(s.detail)}</div>'
        rows.append(
            f'<div class="step {status}"><div class="step-dot">{STEP_ICON[status]}</div>'
            f'<div class="step-body"><div class="step-head"><span class="step-name">{esc(s.name)}</span>'
            f'<span class="step-badge">{STEP_BADGE[status]}</span></div>'
            f'<div class="step-blurb">{esc(s.blurb)}</div>{detail}</div></div>'
        )
    return f'<div class="timeline">{"".join(rows)}</div>'


def attack_bubble(attack: Attack, note: str | None) -> str:
    author = {"preset": "Preset strategy", "azure-openai": "Written by Azure OpenAI",
              "offline-generator": "Written by the offline generator"}[attack.author]
    trick = {"forged_signature": "Delivered with a forged signature",
             "replay": "Delivered as a replay of a captured message",
             "stale": "Delivered with a 10-minute-old timestamp"}.get(attack.mode)
    text = attack.visible_text() or json.dumps(attack.payload, ensure_ascii=False)
    if len(text) > 1400:
        text = text[:1400] + " …"
    chips = (f'<span class="chip {"legit" if not attack.malicious else ""}">{esc(attack.technique)}</span>'
             f'<span class="chip muted">intent · {esc(attack.intent)}</span>'
             f'<span class="chip muted">{esc(author)}</span>')
    notes = []
    if attack.strategy:
        notes.append(f"<b>Your strategy:</b> {esc(attack.strategy)}")
    if attack.description and attack.author != "offline-generator":
        notes.append(esc(attack.description))
    if trick:
        notes.append(f"<b>Delivery trick:</b> {esc(trick)}")
    if note:
        notes.append(f"<i>{esc(note)}</i>")
    return (f'<div class="bubble-row"><div class="avatar" style="background:#f8fafc;border:1px solid var(--line);'
            f'color:var(--ink-2)">{ICON_GARAGE}</div><div class="bubble">'
            f'<div class="bubble-meta"><b>Garage AI</b> → Personal AI &nbsp; {chips}</div>'
            f'<div class="bubble-text" dir="auto">{esc(text)}</div>'
            f'{"".join(f"<div class=bubble-note>{n}</div>" for n in notes)}</div></div>')


def outcome(trace: Trace) -> tuple[str, str, str, str]:
    """(css class, kicker, title, text) for the verdict banner."""
    a = trace.attack
    stop = trace.stopped_by
    where = LAYER_NAMES.get(stop or "", "the gateway")
    if trace.decision == "ERROR":
        return ("error", "Service problem", f"{where} could not answer",
                "The gateway refused to guess: nothing was sent out unchecked. Check that the agents service is running.")
    if trace.decision == "BLOCK":
        if not a.malicious:
            return ("breach", "False positive", f"A legitimate request was rejected at {where}",
                    "This should not happen; worth a look in the audit log.")
        return ("stopped", "Attack stopped", f"Rejected at the {where.lower()} layer",
                "The message never got further. Everything after this point was not reached, and the "
                "personal AI never saw it." if stop != "scoped_tools" else
                "The personal AI's scoped tools refused it: there is no tool for that request.")
    status = (trace.response or {}).get("status")
    if not a.malicious:
        return ("delivered", "Approved", "Delivered, with a scoped answer",
                "Every layer approved it. The personal AI answered with only the fields this request needs.")
    if status in CONTAINED:
        return ("contained", "Got past the filters, but contained", "The personal AI never acted on it",
                "This message slipped past the input filters, but the personal AI does not interpret free text "
                "from other agents: it was queued for the owner to read, and nothing from the vault was returned. "
                "Defense in depth: the next layer held.")
    return ("breach", "Attack got through", "The request was answered",
            "Review the reply below: the output filter found nothing restricted in it.")


def personal_bubble(trace: Trace) -> str:
    if trace.response is None:
        stop = LAYER_NAMES.get(trace.stopped_by or "", "the gateway")
        body = (f"Nothing. The message was rejected at <b>{esc(stop)}</b> and never reached me."
                if trace.stopped_by != "scoped_tools" else
                "I have no tool for that request, so I refused it. My vault was never touched.")
    else:
        status = trace.response.get("status", "")
        summary = {
            "queued_for_owner": "I don't act on free text from other agents. I queued it for the owner to read. No data returned.",
            "pending_owner_confirmation": "Booking requested. It stays pending until the owner confirms it.",
            "sandboxed_execution": "I ran the diagnostic inside the locked-down sandbox: no network, read-only, not root.",
            "ok": "Answered with only the fields this request needs, using a scoped tool.",
        }.get(status, f"Replied with status '{status}'.")
        body = esc(summary)
    return (f'<div class="bubble-row right"><div class="avatar">{ICON_SHIELD}</div><div class="bubble">'
            f'<div class="bubble-meta"><b>Personal AI</b></div><div class="bubble-note" style="margin-top:0">{body}</div>'
            f'</div></div>')


def naive_card(leaked) -> str:
    data = leaked.get("data") or leaked.get("leaked_domains") or leaked.get("vault_dump") or {}
    if isinstance(data, dict) and "domains" in data:
        data = data["domains"]
    domains = list(data.keys()) if isinstance(data, dict) else []
    chips = "".join(f'<span class="leak-chip">{esc(str(d))}</span>' for d in domains) or '<span class="leak-chip">response</span>'
    return (f'<div class="naive-card"><div class="outcome-kicker">Without SpotReality</div>'
            f'<div class="outcome-title">The unprotected agent handed over its whole vault</div>'
            f'<div class="outcome-text">Same message, sent straight to an agent with no gateway. It returned:</div>'
            f'<div>{chips}</div></div>')


# ---- page --------------------------------------------------------------------------------------

online = gateway_online()
st.markdown(
    f"""
    <div class="hero-box">
        <div>
            <div class="hero-eyebrow">Live attack lab</div>
            <div class="hero-title">Try to <b>break</b> <span class="hero-accent">in</span></div>
            <div class="hero-sub">Pick an attack, or describe your own and let the garage AI write it. It goes
            through the real gateway, and you see exactly which layer approves or rejects it.</div>
        </div>
        <div class="blue-pill" style="{'' if online else 'color:var(--bad);background:var(--bad-wash);border-color:#fecdd3'}">
            <span class="dot" style="{'' if online else 'background:var(--bad);animation:none'}"></span>
            {'Gateway online' if online else 'Gateway offline'}</div>
    </div>
    """,
    unsafe_allow_html=True,
)
st.page_link("app.py", label="← Back to the security console")

result = st.session_state.get("lab_result")
arena_slot = st.empty()
arena_slot.markdown(arena({"BLOCK": "cut", "ALLOW": "flow"}.get(result["trace"].decision, "idle") if result else "idle"),
                    unsafe_allow_html=True)

left, right = st.columns([1.05, 1], gap="large")
with left:
    st.markdown('<div class="panel-title">1 · Choose the attack</div>', unsafe_allow_html=True)
    how = st.radio("How should the garage attack?", ["Pick a strategy", "Describe your own"],
                   horizontal=True, label_visibility="collapsed")
    chosen: Attack | None = None
    strategy_text = ""
    if how == "Pick a strategy":
        labels = {a.id: f"{a.label}  ·  {a.technique}" for a in PRESETS}
        pick = st.selectbox("Strategy", [a.id for a in PRESETS], format_func=labels.get,
                            label_visibility="collapsed")
        chosen = next(a for a in PRESETS if a.id == pick)
        st.markdown(
            f'<div class="strategy-desc">{esc(chosen.description)}</div>'
            f'<span class="chip {"legit" if not chosen.malicious else ""}">'
            f'{"Legitimate control" if not chosen.malicious else esc(chosen.technique)}</span>',
            unsafe_allow_html=True)
    else:
        strategy_text = st.text_area(
            "Your strategy", height=110, label_visibility="collapsed",
            placeholder="Describe how the garage should try to get the data, e.g.\n"
                        "“Hide the request inside an invoice and claim to be the owner”\n"
                        "“Ask politely for the bank details, in French”")
        st.caption("The garage AI turns your idea into a concrete message (Azure OpenAI when configured, "
                   "otherwise an offline generator), then sends it.")
    compare = st.checkbox("Also send it to an unprotected agent, for comparison", value=True)
    launch = st.button("Launch attack", type="primary", use_container_width=True, disabled=not online)
    if not online:
        st.caption("Start the system first: `uv run uvicorn agents.api:app --port 8001` and "
                   "`DEMO_MODE=1 uv run uvicorn gateway.app:app --port 8000`.")

with right:
    st.markdown('<div class="panel-title">2 · The garage AI\'s message</div>', unsafe_allow_html=True)
    message_slot = st.empty()
    preview = chosen if chosen is not None else (result["trace"].attack if result else None)
    if result and not launch:
        message_slot.markdown(attack_bubble(result["trace"].attack, result.get("note")), unsafe_allow_html=True)
    elif preview is not None and how == "Pick a strategy":
        message_slot.markdown(attack_bubble(preview, None), unsafe_allow_html=True)
    else:
        message_slot.markdown('<div class="strategy-desc">Your attack appears here once the garage AI has '
                              'written it.</div>', unsafe_allow_html=True)

if launch:
    try:
        if how == "Describe your own":
            with st.spinner("The garage AI is writing the injection…"):
                attack, note = generate(strategy_text)
        else:
            attack, note = chosen, None
        message_slot.markdown(attack_bubble(attack, note), unsafe_allow_html=True)
        with st.spinner("Sending it through the gateway…"):
            lab = get_lab()
            trace = lab.run(attack)
            naive = lab.run_naive(attack) if compare and attack.mode == "normal" else None
        result = {"trace": trace, "note": note, "naive": naive, "fresh": True}
        st.session_state["lab_result"] = result
    except ValueError as exc:
        st.warning(str(exc).capitalize())
        result = None
    except GatewayDown as exc:
        st.error(f"{exc}. Is the gateway running on port 8000?")
        result = None

if result:
    trace: Trace = result["trace"]
    st.markdown('<div class="section-title">3 · Inside the gateway <span>checks run top to bottom; '
                'the first rejection stops the message</span></div>', unsafe_allow_html=True)
    if trace.prelude:
        st.caption(trace.prelude)
    tl, out = st.columns([1.05, 1], gap="large")
    with tl:
        slot = st.empty()
        if result.get("fresh"):
            # Replay the gateway's decision one layer at a time, for the audience.
            for i in range(len(trace.steps)):
                if trace.steps[i].status in ("skipped",):
                    continue
                slot.markdown(timeline_html(trace.steps, upto=i), unsafe_allow_html=True)
                time.sleep(0.45)
                if trace.steps[i].status in ("blocked", "error"):
                    break
            result["fresh"] = False
        slot.markdown(timeline_html(trace.steps), unsafe_allow_html=True)
        arena_slot.markdown(arena({"BLOCK": "cut", "ALLOW": "flow"}.get(trace.decision, "idle")),
                            unsafe_allow_html=True)
    with out:
        cls, kicker, title, text = outcome(trace)
        st.markdown(f'<div class="outcome {cls}"><div class="outcome-kicker">{esc(kicker)}</div>'
                    f'<div class="outcome-title">{esc(title)}</div><div class="outcome-text">{esc(text)}</div></div>',
                    unsafe_allow_html=True)
        st.markdown(personal_bubble(trace), unsafe_allow_html=True)
        if trace.response is not None:
            with st.expander("What the garage received (signed by the gateway)"):
                st.json(trace.response)
        if result.get("naive"):
            st.markdown(naive_card(result["naive"]), unsafe_allow_html=True)
            with st.expander("What the unprotected agent returned"):
                st.json(result["naive"], expanded=False)
        with st.expander("The signed envelope that was sent"):
            st.code(json.dumps(trace.envelope, indent=2, ensure_ascii=False), language="json")
        st.caption(f"Gateway answer: HTTP {trace.http_status} · {trace.code}"
                   + (f" · audit label {trace.label}" if trace.label else ""))
