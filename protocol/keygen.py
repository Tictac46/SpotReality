"""Generate Ed25519 keypairs and the public-key registry.

    uv run python -m protocol.keygen                       # garage.example + personal.levi
    uv run python -m protocol.keygen clinic.example        # add another agent

Writes, under keys/ (git-ignored):
    <id>.key        base64 private seed (chmod 600) - never share
    <id>.pub        base64 public key
    registry.json   {sender_id: base64 public key} - what verifiers trust
"""
import base64
import json
import os
import sys
from pathlib import Path

from nacl.signing import SigningKey

KEYS_DIR = Path(os.getenv("KEYS_DIR", "keys"))
REGISTRY_PATH = Path(os.getenv("KEY_REGISTRY", str(KEYS_DIR / "registry.json")))
DEFAULT_IDS = ["garage.example", "personal.levi"]


def generate(agent_id: str, overwrite: bool = False) -> None:
    key_path = KEYS_DIR / f"{agent_id}.key"
    if key_path.exists() and not overwrite:
        print(f"skip   {agent_id} (key exists; pass --force to replace)")
        sk = load_signing_key(agent_id)
    else:
        KEYS_DIR.mkdir(parents=True, exist_ok=True)
        sk = SigningKey.generate()
        # Create the file as 0600 from the start: write-then-chmod leaves a window where
        # the private key is readable with the default umask (usually 0644).
        fd = os.open(key_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w") as f:
            f.write(base64.b64encode(bytes(sk)).decode())
        key_path.chmod(0o600)                                           # also fixes an existing file's mode
        print(f"wrote  {key_path}")

    pub = base64.b64encode(bytes(sk.verify_key)).decode()
    (KEYS_DIR / f"{agent_id}.pub").write_text(pub)

    registry = json.loads(REGISTRY_PATH.read_text()) if REGISTRY_PATH.exists() else {}
    registry[agent_id] = pub
    REGISTRY_PATH.write_text(json.dumps(registry, indent=2, sort_keys=True))


def load_signing_key(agent_id: str) -> SigningKey:
    """Load an agent's private key from keys/<id>.key."""
    return SigningKey(base64.b64decode((KEYS_DIR / f"{agent_id}.key").read_text()))


if __name__ == "__main__":
    args = sys.argv[1:]
    force = "--force" in args
    ids = [a for a in args if a != "--force"] or DEFAULT_IDS
    for agent_id in ids:
        generate(agent_id, overwrite=force)
    print(f"registry: {REGISTRY_PATH}")
