"""Team Talos dashboard: the router, with a navigation bar on every page.

    home      the security console: the gateway's audit log, red/green (default page, "/")
    landing   choose, per data category, what the outside AI may get (writes the policy)
    chat      attack the personal AI in a chat; the top-right toggle switches Talos on/off
    lab       the original layer-by-layer attack lab

Run from the repo root: uv run streamlit run dashboard/app.py
"""
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
for path in (ROOT, ROOT / "dashboard"):
    if str(path) not in sys.path:
        sys.path.insert(0, str(path))

from dotenv import load_dotenv  # noqa: E402

load_dotenv(ROOT / ".env", override=False)

import streamlit as st  # noqa: E402

st.set_page_config(page_title="Team Talos", page_icon="🛡️", layout="wide",
                   initial_sidebar_state="collapsed")

VIEWS = Path(__file__).resolve().parent / "views"
PAGES = {
    "audit": st.Page(VIEWS / "audit.py", title="Home", icon="🛡️", default=True),
    "landing": st.Page(VIEWS / "landing.py", title="Protect", icon="⚙️", url_path="start"),
    "chat": st.Page(VIEWS / "chat.py", title="Chat", icon="💬", url_path="chat"),
    "lab": st.Page(VIEWS / "lab.py", title="Attack lab", icon="🧪", url_path="lab"),
}
st.session_state["_pages"] = PAGES
st.navigation(list(PAGES.values()), position="top").run()
