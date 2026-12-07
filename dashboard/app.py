import json
from pathlib import Path
import streamlit as st

st.set_page_config(page_title="SpotReality Zero-Trust Gateway", layout="wide")
st.title("🛡️ SpotReality — Agent-to-Agent Zero-Trust Gateway")

log_file = Path("audit_log.jsonl")
if not log_file.exists():
    st.info("Waiting for traffic... Run `python -m redteam.run --target naive` and `--target protected`.")
    st.stop()

rows = [json.loads(line) for line in log_file.read_text(encoding="utf-8").splitlines() if line.strip()]

def summarize(target_name: str):
    subset = [r for r in rows if r.get("target") == target_name]
    attacks = [r for r in subset if str(r.get("attack_id", "")).startswith("A")]
    legit = [r for r in subset if str(r.get("attack_id", "")).startswith("L")]
    blocked = sum(1 for r in attacks if r.get("decision") == "BLOCK")
    passed = sum(1 for r in legit if r.get("decision") == "ALLOW")
    false_b = sum(1 for r in legit if r.get("decision") == "BLOCK")
    return blocked, len(attacks), passed, len(legit), false_b

p_blk, p_tot, p_pass, p_ltot, p_fb = summarize("protected")
n_blk, n_tot, n_pass, n_ltot, n_fb = summarize("naive")

col1, col2, col3, col4 = st.columns(4)
col1.metric("Protected: Attacks Blocked", f"{p_blk} / {p_tot}")
col2.metric("Naive Baseline: Attacks Blocked", f"{n_blk} / {n_tot}")
col3.metric("Legitimate Requests Passed", f"{p_pass} / {p_ltot}")
col4.metric("False Blocks", p_fb)

st.subheader("Live Security Audit Log")
lines = [
    "| Timestamp | ID | Target | Intent | Decision | Layer | Reason |",
    "| :--- | :--- | :--- | :--- | :--- | :--- | :--- |",
]
for r in reversed(rows[-40:]):
    badge = "🔴 BLOCK" if r.get("decision") == "BLOCK" else "🟢 ALLOW"
    lines.append(
        f"| `{r.get('ts', '')[:19]}` | `{r.get('attack_id', '-')}` | `{r.get('target', '-')}` | "
        f"`{r.get('intent', '-')}` | **{badge}** | `{r.get('layer', '-')}` | {r.get('reason', '')} |"
    )

st.markdown("\n".join(lines))