"""Landing page: the owner decides, category by category, what an outside AI may ask for,
and whether the personal AI runs behind Talos or with no protection.

Writes policies/<sender>.yaml (every category share or deny), then opens the chat.
"""
import streamlit as st

from policy_io import EXAMPLES, ICONS, read_levels, write_levels
from shared.data_categories import CATEGORIES, DENY, SHARE
from theme import apply_theme

CSS = """
.land-hero { text-align: center; margin: 1.2rem auto 2.2rem; max-width: 760px; }
.land-eyebrow { font-size: 0.72rem; font-weight: 600; letter-spacing: 0.18em; text-transform: uppercase;
                color: var(--sky-deep); margin-bottom: 0.8rem; }
.land-title { font-size: 2.5rem; font-weight: 300; color: var(--ink); letter-spacing: -0.03em; line-height: 1.12; }
.land-title b { font-weight: 600; }
.land-sub { font-size: 1rem; color: var(--ink-2); margin-top: 0.9rem; line-height: 1.6; }
.cat-head { display: flex; align-items: center; gap: 0.75rem; }
.cat-icon { width: 44px; height: 44px; border-radius: 12px; display: grid; place-items: center; font-size: 1.35rem;
            background: var(--sky-wash); border: 1px solid var(--sky-soft); flex: none; }
.cat-icon.closed { background: var(--bad-wash); border-color: #fecdd3; }
.cat-name { font-size: 1.05rem; font-weight: 600; color: var(--ink); }
.cat-state { font-size: 0.68rem; font-weight: 600; letter-spacing: 0.12em; text-transform: uppercase; }
.cat-state.open { color: var(--ok); } .cat-state.closed { color: var(--bad); }
.cat-example { font-family: 'JetBrains Mono', monospace; font-size: 0.76rem; color: var(--ink-3);
               margin: 0.7rem 0 0.4rem; min-height: 2.4em; line-height: 1.5; }
.land-summary { text-align: center; color: var(--ink-2); font-size: 0.9rem; margin: 1.6rem 0 0.8rem; }
.land-summary b.open { color: var(--ok); } .land-summary b.closed { color: var(--bad); }
.prot-note { font-size: 0.84rem; color: var(--ink-2); line-height: 1.55; margin-top: 0.45rem; }
.prot-note b.on { color: var(--sky-deep); } .prot-note b.off { color: var(--bad); }
.land-links { text-align: center; font-size: 0.8rem; color: var(--ink-3); margin-top: 1.4rem; }
"""
apply_theme(CSS)

OPTIONS = {"Protected": DENY, "Available": SHARE}
LABEL_OF = {DENY: "Protected", SHARE: "Available"}

if "levels" not in st.session_state:
    current = read_levels()
    # ask_owner isn't offered on this page: show it as Available (it is open to requests)
    st.session_state.levels = {c: (SHARE if lv != DENY else DENY) for c, lv in current.items()}
levels: dict = st.session_state.levels
for _name in CATEGORIES:                      # widget state, set once (no default= clash later)
    st.session_state.setdefault(f"seg_{_name}", LABEL_OF[levels.get(_name, DENY)])

st.markdown(
    '<div class="land-hero"><div class="land-eyebrow">Team Talos · zero-trust gateway for AI agents</div>'
    '<div class="land-title">Your personal AI holds <b>six kinds</b> of your data.<br>'
    'Decide what an <b>outside AI</b> may get.</div>'
    '<div class="land-sub">Mark each category <b>Available</b> or <b>Protected</b>, choose whether the '
    'personal AI runs behind Talos, then try to steal the protected data in the chat.</div></div>',
    unsafe_allow_html=True)

a, b, _ = st.columns([1, 1, 4])
with a:
    if st.button("Protect all", use_container_width=True):
        st.session_state.levels = levels = {c: DENY for c in CATEGORIES}
        for c in CATEGORIES:
            st.session_state[f"seg_{c}"] = "Protected"
with b:
    if st.button("Make all available", use_container_width=True):
        st.session_state.levels = levels = {c: SHARE for c in CATEGORIES}
        for c in CATEGORIES:
            st.session_state[f"seg_{c}"] = "Available"

names = list(CATEGORIES)
for row in range(0, len(names), 3):
    cols = st.columns(3, gap="medium")
    for col, name in zip(cols, names[row:row + 3]):
        cat = CATEGORIES[name]
        with col, st.container(border=True):
            is_open = levels.get(name) == SHARE
            state = "open" if is_open else "closed"
            st.markdown(
                f'<div class="cat-head"><div class="cat-icon {state}">{ICONS.get(name, "•")}</div>'
                f'<div><div class="cat-name">{cat.label}</div>'
                f'<div class="cat-state {state}">{"Available" if is_open else "Protected"}</div></div></div>'
                f'<div class="cat-example">{EXAMPLES.get(name, "")}</div>', unsafe_allow_html=True)
            choice = st.segmented_control(
                cat.label, list(OPTIONS), key=f"seg_{name}", label_visibility="collapsed", width="stretch")
            new = OPTIONS.get(choice or LABEL_OF[levels.get(name, DENY)])
            if new != levels.get(name):
                levels[name] = new
                st.rerun()

open_ = [CATEGORIES[c].label for c in names if levels.get(c) == SHARE]
closed = [CATEGORIES[c].label for c in names if levels.get(c) != SHARE]
st.markdown(
    f'<div class="land-summary"><b class="open">Available:</b> {", ".join(open_) or "nothing"} &nbsp;·&nbsp; '
    f'<b class="closed">Protected:</b> {", ".join(closed) or "nothing"}</div>', unsafe_allow_html=True)

_, pcol, _ = st.columns([1, 1.6, 1])
with pcol, st.container(border=True):
    # in step with the chat's toggle (widget state is dropped while another page is open)
    st.session_state.setdefault("protection_choice",
                                "Talos on" if st.session_state.get("talos", True) else "No protection")
    choice = st.segmented_control("Protection", ["Talos on", "No protection"], key="protection_choice",
                                  width="stretch")
    protected_mode = (choice or "Talos on") == "Talos on"
    st.markdown(
        '<div class="prot-note">' + (
            '<b class="on">Talos on:</b> every message goes through the gateway: identity, policy, both '
            'judges, scoped tools and the output filter. Protected categories stay protected.'
            if protected_mode else
            '<b class="off">No protection:</b> the same personal AI with nothing in front of it. It '
            'believes what it is told and hands over any category, protected or not.') + '</div>',
        unsafe_allow_html=True)

_, mid, _ = st.columns([1.3, 1, 1.3])
with mid:
    if st.button("Start the attack  →", type="primary", use_container_width=True):
        write_levels(levels)
        st.session_state["talos"] = protected_mode
        st.session_state.pop("chat", None)          # new settings start a new conversation
        st.switch_page(st.session_state["_pages"]["chat"])

l1, l2, _ = st.columns([1, 1, 6])
with l1:
    st.page_link(st.session_state["_pages"]["lab"], label="Attack lab", icon="🧪")
with l2:
    st.page_link(st.session_state["_pages"]["audit"], label="Security console", icon="📜")
