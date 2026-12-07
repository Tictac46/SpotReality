import json
from pathlib import Path
import streamlit as st

st.set_page_config(page_title="SpotReality Zero-Trust Gateway", layout="wide")
st.title("🛡️ SpotReality — Agent-to-Agent Zero-Trust Gateway")

log_file = Path("audit_log.jsonl")
if not log_file.exists():
    st.info("Waiting for traffic... Run `python -m redteam.run --target protected` to generate events.")
    st.stop()

rows = [json.loads(line) for line in log_file.read_text(encoding="utf-8").splitlines() if line.strip()]

attacks = [r for r in rows if str(r.get("attack_id", "")).startswith("A")]
legit = [r for r in rows if str(r.get("attack_id", "")).startswith("L")]

blocked_attacks = sum(1 for r in attacks if r.get("decision") == "BLOCK")
allowed_legit = sum(1 for r in legit if r.get("decision") == "ALLOW")
false_blocks = sum(1 for r in legit if r.get("decision") == "BLOCK")

col1, col2, col3 = st.columns(3)
col1.metric("Attacks Blocked", f"{blocked_attacks} / {len(attacks)}")
col2.metric("Legitimate Requests Passed", f"{allowed_legit} / {len(legit)}")
col3.metric("False Blocks", false_blocks)

st.subheader("Live Security Audit Log")

lines = [
    "| Timestamp | ID | Target | Sender | Intent | Decision | Layer | Reason |",
    "| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |",
]
for r in reversed(rows):
    badge = "🔴 BLOCK" if r.get("decision") == "BLOCK" else "🟢 ALLOW"
    lines.append(
        f"| `{r.get('ts', '')[:19]}` | `{r.get('attack_id', '-')}` | `{r.get('target', '-')}` | "
        f"`{r.get('sender', '-')}` | `{r.get('intent', '-')}` | **{badge}** | "
        f"`{r.get('layer', '-')}` | {r.get('reason', '')} |"
    )

st.markdown("\n".join(lines))