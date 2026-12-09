"""Team Talos dashboard: the router, with a navigation bar on every page.

    landing   Home (default page, "/"): choose, per data category, what the outside AI may get
    audit     Details: the security console, the gateway's audit log, red/green. Not in the bar:
              open it with Ctrl+, (Cmd+, on a Mac) or /details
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
    "landing": st.Page(VIEWS / "landing.py", title="Home", icon="🛡️", default=True),
    "audit": st.Page(VIEWS / "audit.py", title="Details", icon="📜", url_path="details"),
    "chat": st.Page(VIEWS / "chat.py", title="Chat", icon="💬", url_path="chat"),
    "lab": st.Page(VIEWS / "lab.py", title="Attack lab", icon="🧪", url_path="lab"),
}
st.session_state["_pages"] = PAGES
nav = st.navigation(list(PAGES.values()), position="top")

# Details is kept out of sight: no tab in the bar, opened with Ctrl+, (Cmd+, on a Mac) on any
# page. The shortcut clicks a hidden link to it, so the switch keeps the session (chat, settings).
st.markdown("<style>header a[href$='/details'], .st-key-details_shortcut"
            " { display: none !important; }</style>", unsafe_allow_html=True)
with st.container(key="details_shortcut"):
    st.page_link(PAGES["audit"], label="Details")
st.html("""<script>
if (!document.__talosDetailsShortcut) {
  document.__talosDetailsShortcut = true;
  document.addEventListener("keydown", (e) => {
    if ((e.ctrlKey || e.metaKey) && (e.key === "," || e.code === "Comma")) {
      e.preventDefault();
      const link = document.querySelector(".st-key-details_shortcut a");
      if (link) { link.click(); } else { window.location.assign("/details"); }
    }
  }, true);
}
</script>""", unsafe_allow_javascript=True)

nav.run()
