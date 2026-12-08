import os
import tempfile

# Tests get their own protocol state (nonces, sessions), never the repo's .state/ database.
os.environ["PROTOCOL_STATE_DB"] = os.path.join(tempfile.mkdtemp(prefix="talos-"), "protocol.sqlite3")
