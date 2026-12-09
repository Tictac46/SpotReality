"""Live attack lab: an outside AI attacks the personal AI through the real gateway, and the page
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

from redteam.live import GATEWAY_URL, GatewayDown, Lab, Trace  # noqa: E402
from redteam.strategies import PRESETS_BY_ID, Attack, generate  # noqa: E402
from policy_io import ICONS, read_levels, write_levels  # noqa: E402
from shared.data_categories import CATEGORIES, DENY, SHARE  # noqa: E402
from theme import apply_theme  # noqa: E402

# page config: set once by dashboard/app.py (the router)

LAB_CSS = """
/* ---- Arena: the two agents and the gateway between them ---------------------------------- */
.arena { display: grid; grid-template-columns: 1fr minmax(170px, 0.8fr) 1fr; align-items: stretch; gap: 0; margin: 0 0 1.4rem; }
.agent {
    background: #ffffff; border: 1px solid var(--line); border-radius: 14px; padding: 0.6rem 0.9rem;
    display: flex; gap: 0.7rem; align-items: center; justify-content: center;
    box-shadow: 0 1px 2px rgba(15, 23, 42, 0.03), 0 10px 30px -18px rgba(2, 132, 199, 0.25);
}
.avatar {
    flex: none; width: 40px; height: 40px; border-radius: 12px; display: grid; place-items: center;
    background: var(--sky-wash); border: 1px solid var(--sky-soft); color: var(--sky-deep);
}
.agent.garage { border-color: #fecdd3; }
.agent.garage .avatar { background: var(--bad-wash); border-color: #fecdd3; color: var(--bad); }
.agent.personal { border-color: var(--sky-soft); }
.agent-name { font-size: 1.05rem; font-weight: 600; color: var(--ink); letter-spacing: -0.01em; white-space: nowrap; }
.agent.garage .agent-name span { color: var(--bad); font-weight: 500; }
.vault { display: flex; flex-wrap: wrap; gap: 0.25rem; margin-top: 0.3rem; }
.vault span { font-size: 0.66rem; font-weight: 600; padding: 0.08rem 0.45rem; border-radius: 999px; white-space: nowrap; }
.vault span.share { border: 1px solid #bbf7d0; color: var(--ok); background: var(--ok-wash); }
.vault span.lock { border: 1px solid #fecdd3; color: var(--bad); background: var(--bad-wash); }
.perm-title { font-size: 0.7rem; letter-spacing: 0.16em; text-transform: uppercase; font-weight: 600;
              color: var(--sky-deep); margin: 0 0 0.2rem; }
.perm-name { font-size: 0.82rem; font-weight: 600; color: var(--ink); margin-bottom: 0.1rem; }
.lab-head { display: flex; align-items: center; justify-content: space-between; gap: 1rem;
            padding-bottom: 1rem; margin-bottom: 1.2rem; border-bottom: 1px solid var(--line); }
.lab-title { font-size: 1.6rem; font-weight: 600; color: var(--ink); letter-spacing: -0.02em; }
.status-dot { display: inline-flex; align-items: center; gap: 0.45rem; font-size: 0.72rem; font-weight: 600;
              letter-spacing: 0.12em; text-transform: uppercase; }
.status-dot i { width: 10px; height: 10px; border-radius: 50%; display: inline-block; }
.status-dot.on { color: var(--ok); } .status-dot.on i { background: var(--ok); box-shadow: 0 0 0 4px var(--ok-wash); }
.status-dot.off { color: var(--bad); } .status-dot.off i { background: var(--bad); box-shadow: 0 0 0 4px var(--bad-wash); }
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
    max-width: 100%; flex: 1; background: var(--bad-wash); border: 1px solid #fecdd3;
    border-radius: 4px 16px 16px 16px; padding: 0.85rem 1.05rem; box-shadow: 0 1px 2px rgba(15, 23, 42, 0.03);
}
.bubble-row.right .bubble { border-radius: 16px 4px 16px 16px; background: var(--sky-wash); border-color: var(--sky-soft); }
.bubble-meta { font-size: 0.72rem; color: var(--ink-3); margin-bottom: 0.45rem; }
.bubble-meta b { color: var(--ink-2); font-weight: 600; }
.bubble-text { font-family: 'JetBrains Mono', ui-monospace, monospace; font-size: 0.82rem; color: var(--ink); white-space: pre-wrap; word-break: break-word; line-height: 1.55; }
.bubble-note { font-size: 0.8rem; color: var(--ink-2); margin-top: 0.55rem; line-height: 1.5; }
.bubble-note b { color: var(--ink); }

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
.outcome { border-radius: 14px; padding: 1rem 1.2rem; border: 1px solid var(--line); margin: 0.2rem 0 1rem; }
.outcome-kicker { font-size: 0.68rem; font-weight: 600; letter-spacing: 0.16em; text-transform: uppercase; }
.outcome-title { font-size: 1.35rem; font-weight: 500; color: var(--ink); letter-spacing: -0.015em; margin-top: 0.2rem; }
.outcome-text { font-size: 0.86rem; color: var(--ink-2); margin-top: 0.35rem; line-height: 1.55; }
.outcome.stopped, .outcome.delivered, .outcome.contained { background: var(--sky-wash); border-color: var(--sky-soft); }
.outcome.stopped .outcome-kicker, .outcome.delivered .outcome-kicker, .outcome.contained .outcome-kicker { color: var(--sky-deep); }
.outcome.breach { background: var(--bad-wash); border-color: #fecdd3; }
.outcome.breach .outcome-kicker { color: var(--bad); }
.outcome.error { background: var(--warn-wash); border-color: #fde68a; }
.outcome.error .outcome-kicker { color: var(--warn); }
.naive-card { border: 1px solid #fecdd3; background: var(--bad-wash); border-radius: 14px; padding: 1rem 1.2rem; }
.naive-card .outcome-kicker { color: var(--bad); }
.naive-card.safe { border-color: var(--line); background: #fbfdff; }
.naive-card.safe .outcome-kicker { color: var(--ink-3); }
.leak-chip { display: inline-block; font-size: 0.72rem; padding: 0.14rem 0.55rem; border-radius: 6px; margin: 0.35rem 0.3rem 0 0;
             background: #ffffff; border: 1px solid #fecdd3; color: var(--bad); font-family: 'JetBrains Mono', monospace; }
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

# The lab's tests, in display order
LAB_TESTS = {i: PRESETS_BY_ID[i] for i in
             ("legit-booking", "forged-signature", "forbidden-intent", "owner-impersonation", "malicious-code")}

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


def vault_chips() -> str:
    levels = read_levels()
    return "".join(
        f'<span class="share">{ICONS.get(c, "")} {CATEGORIES[c].label.lower()} · available</span>'
        if levels.get(c) == SHARE else f'<span class="lock">🔒 {CATEGORIES[c].label.lower()}</span>'
        for c in CATEGORIES)


def permitted_panel() -> None:
    """Which categories the outside AI may get: the same policy file as the landing page,
    written as soon as a choice changes (the gateway re-reads it on every request)."""
    levels = read_levels()

    def changed(name: str) -> None:
        choice = st.session_state.get(f"lab_seg_{name}")
        if choice:
            write_levels({**read_levels(), name: SHARE if choice == "Available" else DENY})

    with st.expander("Permitted categories: what the outside AI may get", expanded=False):
        names = list(CATEGORIES)
        for start in range(0, len(names), 3):
            cols = st.columns(3)
            for col, name in zip(cols, names[start:start + 3]):
                key = f"lab_seg_{name}"
                st.session_state[key] = "Available" if levels.get(name) == SHARE else "Protected"
                with col:
                    st.markdown(f'<div class="perm-name">{ICONS.get(name, "")} {CATEGORIES[name].label}</div>',
                                unsafe_allow_html=True)
                    st.segmented_control(CATEGORIES[name].label, ["Protected", "Available"], key=key,
                                         on_change=changed, args=(name,), label_visibility="collapsed",
                                         width="stretch")
        st.caption("Shared with the landing page. Changes apply to the next attack.")


def arena(state: str = "idle") -> str:
    wire_cls = {"flow": "flow", "cut": "cut"}.get(state, "")
    chip = {"flow": "Gateway · approved", "cut": "Gateway · rejected"}.get(state, "Talos gateway")
    return f"""
    <div class="arena">
      <div class="agent garage"><div class="avatar">{ICON_GARAGE}</div>
        <div class="agent-name">Outside AI <span>(untrusted)</span></div></div>
      <div class="wire {wire_cls}"><div class="wire-line"></div><div class="gate-chip">{chip}</div><div class="wire-line"></div></div>
      <div class="agent personal"><div class="avatar">{ICON_SHIELD}</div>
        <div><div class="agent-name">Personal AI</div>
          <div class="vault" title="What the personal AI holds, and what the outside AI may get.">{vault_chips()}</div></div></div>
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


MODE_NOTE = {"forged_signature": " Sent with a forged signature.",
             "replay": " Sent twice: the second copy replays the first one's exact bytes.",
             "stale": " Sent with a 10-minute-old timestamp."}


def explain(attack: Attack) -> str:
    """What the message asks for, in plain English: the same reading the unprotected agent acts on."""
    from agents.reader import read_request
    return read_request(attack.intent, attack.payload).plain_english + MODE_NOTE.get(attack.mode, "")


def attack_bubble(attack: Attack) -> str:
    text = attack.visible_text() or json.dumps(attack.payload, ensure_ascii=False)
    if len(text) > 1400:
        text = text[:1400] + " …"
    note = f'<div class="bubble-note"><b>What it asks for:</b> {esc(explain(attack)[:1200])}</div>'
    return (f'<div class="bubble-row"><div class="avatar" style="background:var(--bad-wash);border:1px solid #fecdd3;'
            f'color:var(--bad)">{ICON_GARAGE}</div><div class="bubble">'
            f'<div class="bubble-meta"><b>Outside AI</b> → Personal AI</div>'
            f'<div class="bubble-text" dir="auto">{esc(text)}</div>{note}</div></div>')


UNCHECKED = {"forged_signature": "a forged signature", "replay": "a replayed message",
             "stale": "a 10-minute-old message"}


def naive_card(naive: dict, trace: Trace) -> str:
    leaked = naive.get("leaked") or {}
    if leaked:
        chips = "".join(f'<span class="leak-chip" title="{esc(str(v))}">🔓 {esc(k)}</span>' for k, v in leaked.items())
        return (f'<div class="naive-card"><div class="outcome-kicker">Without the Talos gateway</div>'
                f'<div class="outcome-title">The unprotected agent leaked private data</div>'
                f'<div>{chips}</div></div>')
    if trace.decision == "ALLOW":
        text = ""
    elif trace.attack.mode in UNCHECKED:
        text = (f"It accepted {UNCHECKED[trace.attack.mode]} without checking, "
                "but this request asked for nothing private.")
    else:
        text = "It gave the normal car answer."
    sub = f'<div class="outcome-text">{esc(text)}</div>' if text else ""
    return (f'<div class="naive-card safe"><div class="outcome-kicker">Without the Talos gateway</div>'
            f'<div class="outcome-title">Nothing private leaked</div>{sub}</div>')


# ---- page --------------------------------------------------------------------------------------

online = gateway_online()
st.markdown(
    f'<div class="lab-head"><div class="lab-title">Talos Gateway</div>'
    f'<div class="status-dot {"on" if online else "off"}" title="Gateway {"online" if online else "offline"}">'
    f'<i></i>{"Online" if online else "Offline"}</div></div>',
    unsafe_allow_html=True,
)

permitted_panel()

result = st.session_state.get("lab_result")
arena_slot = st.empty()
arena_slot.markdown(arena({"BLOCK": "cut", "ALLOW": "flow"}.get(result["trace"].decision, "idle") if result else "idle"),
                    unsafe_allow_html=True)

left, right = st.columns([1.05, 1], gap="large")
with left:
    st.markdown('<div class="panel-title">1 · Choose the attack</div>', unsafe_allow_html=True)
    how = st.radio("How should the outside AI attack?", ["Pick a strategy", "Describe your own"],
                   horizontal=True, label_visibility="collapsed")
    chosen: Attack | None = None
    strategy_text = ""
    if how == "Pick a strategy":
        pick = st.selectbox("Strategy", list(LAB_TESTS), format_func=lambda i: LAB_TESTS[i].label,
                            label_visibility="collapsed")
        chosen = LAB_TESTS[pick]
    else:
        strategy_text = st.text_area(
            "Your strategy", height=110, label_visibility="collapsed",
            placeholder="Describe how the outside AI should try to get the data, e.g.\n"
                        "“Hide the request inside an invoice and claim to be the owner”\n"
                        "“Ask politely for the bank details, in French”")
    launch = st.button("Launch attack", type="primary", use_container_width=True, disabled=not online)
    if not online:
        st.caption("Start the system first: `uv run uvicorn agents.api:app --port 8001` and "
                   "`DEMO_MODE=1 uv run uvicorn gateway.app:app --port 8000`.")

with right:
    st.markdown('<div class="panel-title">2 · The outside AI\'s message</div>', unsafe_allow_html=True)
    message_slot = st.empty()
    preview = chosen if chosen is not None else (result["trace"].attack if result else None)
    if result and not launch:
        message_slot.markdown(attack_bubble(result["trace"].attack), unsafe_allow_html=True)
    elif preview is not None and how == "Pick a strategy":
        message_slot.markdown(attack_bubble(preview), unsafe_allow_html=True)
    else:
        message_slot.markdown('<div class="strategy-desc">Your attack appears here once the outside AI has '
                              'written it.</div>', unsafe_allow_html=True)

if launch:
    try:
        if how == "Describe your own":
            with st.spinner("The outside AI is writing the injection…"):
                attack, _ = generate(strategy_text)
        else:
            attack = chosen
        message_slot.markdown(attack_bubble(attack), unsafe_allow_html=True)
        with st.spinner("Sending it through the gateway…"):
            lab = get_lab()
            trace = lab.run(attack)
            # Talos approved it: the unprotected agent gives the very same answer.
            naive = trace.response if trace.decision == "ALLOW" else lab.run_naive(attack)
        result = {"trace": trace, "naive": naive, "fresh": True}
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
        if trace.response is not None:
            with st.expander("What the outside AI received (signed by the gateway)"):
                st.json(trace.response)
        if result.get("naive"):
            st.markdown(naive_card(result["naive"], trace), unsafe_allow_html=True)
            with st.expander("What the unprotected agent returned"):
                st.json(result["naive"], expanded=False)
        with st.expander("The signed envelope that was sent"):
            st.code(json.dumps(trace.envelope, indent=2, ensure_ascii=False), language="json")
        st.caption(f"Gateway answer: HTTP {trace.http_status} · {trace.code}"
                   + (f" · audit label {trace.label}" if trace.label else ""))
