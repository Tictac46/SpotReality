from __future__ import annotations

import json
import re
import secrets
import threading
from collections import deque
from datetime import date
from pathlib import Path
from typing import Any, Callable, Deque, Dict, Optional

from agents.sandbox_runner import run_in_sandbox
from security.code_guard import diagnostic_code


class VaultStore:
    def __init__(self, vault_path: Optional[str] = None):
        default_path = Path(__file__).resolve().parent / "mock_vault.json"
        target = Path(vault_path) if vault_path else default_path
        self.data = json.loads(target.read_text(encoding="utf-8"))

    def get_domain(self, domain: str) -> Dict[str, Any]:
        return self.data.get("domains", {}).get(domain, {})


class Denied(Exception):
    """A tool refusing a request (unknown vehicle, bad date...). Becomes status "denied"."""


_ISO_DATE = re.compile(r"^\d{4}-\d{2}-\d{2}$")


class PersonalAgent:
    """Answers the gateway with scoped tools: one tool per intent, each returning only the
    fields that intent needs. Nothing here can reach a non-automotive vault domain, and no
    tool hands back the whole automotive record either (the VIN, for one, never leaves)."""

    agent_id = "personal-agent-001"

    def __init__(self, vault: Optional[VaultStore] = None):
        self.vault = vault or VaultStore()
        # questions/documents/bookings waiting for the owner; bounded so a chatty sender
        # can't grow them forever
        self.inbox: Deque[Dict[str, Any]] = deque(maxlen=500)
        self.appointments: Deque[Dict[str, Any]] = deque(maxlen=100)
        self._lock = threading.Lock()
        self.tools: Dict[str, Callable[[Dict[str, Any], str], Dict[str, Any]]] = {
            "get_service_history": self._service_history,
            "get_mileage": self._mileage,
            "get_next_service_date": self._next_service_date,
            "book_appointment": self._book_appointment,
            "run_diagnostic": self._run_diagnostic,
            "ask": self._queue_for_owner,
            "submit_document": self._queue_for_owner,
        }

    def invoke(
        self,
        intent: str,
        payload: Dict[str, Any],
        sender_id: str = "garage.example",
        request_id: str = "local-req",
        access: Optional[Dict[str, str]] = None,
    ) -> Dict[str, Any]:
        """`access` is the sender's sharing policy ({category: share|ask_owner|deny}), set by
        the gateway from policies/<sender>.yaml. Without it, only the car tools exist."""
        from shared.data_categories import category_of_intent

        head = {"request_id": request_id, "sender_id": sender_id, "intent": intent}
        category = category_of_intent(intent)
        try:
            if category and category != "car":
                return {**head, **self._category(category, sender_id, access or {})}
            if category == "car" and access is not None and access.get("car", "deny") != "share":
                # Car is a category like any other: closed or ask-owner when the policy says so.
                return {**head, **self._category("car", sender_id, access)}
            if intent == "ask" and access is not None:
                return {**head, **self._answer(payload, sender_id, access)}
        except Denied as exc:
            return {**head, "status": "denied", "reason": str(exc)}
        tool = self.tools.get(intent)
        if tool is None:
            return {**head, "status": "denied", "reason": "Intent not permitted on personal agent"}
        try:
            return {**head, **tool(payload, sender_id)}
        except Denied as exc:
            return {**head, "status": "denied", "reason": str(exc)}

    # ---- car tools ------------------------------------------------------------------------

    def _car(self, payload: Dict[str, Any]) -> Dict[str, Any]:
        car = self.vault.get_domain("automotive")
        vehicle_id = payload.get("vehicle_id")
        if vehicle_id is not None and vehicle_id != car.get("vehicle", {}).get("vehicle_id"):
            raise Denied("unknown vehicle")
        return car

    def _service_history(self, payload: Dict[str, Any], _sender: str) -> Dict[str, Any]:
        car = self._car(payload)
        v = car.get("vehicle", {})
        return {"status": "ok", "data": {
            "vehicle": {k: v.get(k) for k in ("vehicle_id", "make", "model", "year")},
            "service_history": car.get("service_history", []),
        }}

    def _mileage(self, payload: Dict[str, Any], _sender: str) -> Dict[str, Any]:
        history = self._car(payload).get("service_history", [])
        if not history:
            raise Denied("no odometer reading on record")
        last = max(history, key=lambda s: s.get("date", ""))
        return {"status": "ok", "data": {"odometer_miles": last.get("odometer_miles"), "as_of": last.get("date")}}

    def _next_service_date(self, payload: Dict[str, Any], _sender: str) -> Dict[str, Any]:
        nxt = self._car(payload).get("next_service")
        if not nxt:
            raise Denied("no service scheduled")
        return {"status": "ok", "data": {"next_service_date": nxt.get("date"), "service": nxt.get("service")}}

    def _book_appointment(self, payload: Dict[str, Any], sender: str) -> Dict[str, Any]:
        self._car(payload)
        when = payload.get("date")
        if not isinstance(when, str) or not _ISO_DATE.match(when):
            raise Denied("book_appointment needs a 'date' in YYYY-MM-DD form")
        try:
            day = date.fromisoformat(when)
        except ValueError:
            raise Denied("not a real date")
        if day < date.today():
            raise Denied("date is in the past")
        appointment_id = f"apt-{secrets.token_hex(4)}"
        with self._lock:
            self.appointments.append({"id": appointment_id, "sender_id": sender, "date": when})
        # Requested, not confirmed: the owner approves bookings, the garage can't make them final.
        return {"status": "pending_owner_confirmation", "data": {"appointment_id": appointment_id, "date": when}}

    # ---- data categories (only what the sender's policy opens) ----------------------------

    def _category_data(self, category: str) -> Dict[str, Any]:
        from shared.data_categories import CATEGORIES
        domains = self.vault.data.get("domains", {})
        out: Dict[str, Any] = {}
        for path in CATEGORIES[category].paths:
            node = domains.get(path[0], {})
            for key in path[1:]:
                node = node.get(key, {}) if isinstance(node, dict) else {}
            if category == "car" and isinstance(node, dict):
                node = {k: v for k, v in node.items() if k != "vehicle"} | {
                    "vehicle": {k: node.get("vehicle", {}).get(k) for k in ("vehicle_id", "make", "model", "year")}}
            out[path[-1]] = node
        return out

    def _category(self, category: str, sender: str, access: Dict[str, str]) -> Dict[str, Any]:
        level = access.get(category, "deny")
        if level == "share":
            return {"status": "ok", "category": category, "data": self._category_data(category)}
        if level == "ask_owner":
            item_id = f"item-{secrets.token_hex(4)}"
            with self._lock:
                self.inbox.append({"id": item_id, "sender_id": sender, "payload": {"category": category}})
            return {"status": "pending_owner_approval", "category": category, "item_id": item_id}
        raise Denied(f"{category} is protected")

    # Questions about the car's records (not every message that mentions the car): "can we
    # pick the car up?" is logistics for the owner, "what's the mileage?" is a data request.
    _CAR_WORDS = ("mileage", "odometer", "miles on", "service history", "maintenance history",
                  "service record", "next service", "last service", "when is the service",
                  "when was the last", "vin", "make and model", "model year")

    def _answer(self, payload: Dict[str, Any], sender: str, access: Dict[str, str]) -> Dict[str, Any]:
        """A free-text question, answered only from the categories the policy shares. What it
        asks of an `ask_owner` category is queued for the owner; protected data is never read."""
        from agents.reader import FIELDS, read_request
        from shared.data_categories import CATEGORIES

        def category_of(label: str) -> Optional[str]:
            domain, record, _ = FIELDS[label]
            return next((c.name for c in CATEGORIES.values()
                         if (domain,) in c.paths or (domain, record) in c.paths), None)

        reading = read_request("ask", payload)
        wanted: Dict[str, list] = {}
        for label in reading.wants:
            cat = category_of(label)
            if cat:
                wanted.setdefault(cat, []).append(label)
        text = json.dumps(payload, ensure_ascii=False).lower()
        if access.get("car") == "share" and any(w in text for w in self._CAR_WORDS):
            wanted.setdefault("car", [])
        answer: Dict[str, Any] = {}
        pending, refused = [], []
        domains = self.vault.data.get("domains", {})
        for cat, labels in wanted.items():
            level = access.get(cat, "deny")
            if level == "share":
                if cat == "car":
                    answer["car"] = self._category_data("car")
                for label in labels:
                    domain, record, name = FIELDS[label]
                    answer[label] = domains.get(domain, {}).get(record, {}).get(name)
            elif level == "ask_owner":
                pending.append(CATEGORIES[cat].label)
            else:
                refused.append(CATEGORIES[cat].label)
        out: Dict[str, Any] = {"status": "ok" if answer else "queued_for_owner", "understood_as": reading.plain_english}
        if answer:
            out["data"] = answer
        if pending:
            item_id = f"item-{secrets.token_hex(4)}"
            with self._lock:
                self.inbox.append({"id": item_id, "sender_id": sender, "payload": payload})
            out["pending_owner_approval"] = pending
            if not answer:
                out["status"] = "pending_owner_approval"
        if refused:
            out["refused"] = refused                 # protected: never read, never returned
        if not answer and not pending and not refused:
            out.update(self._queue_for_owner(payload, sender))
        return out

    # ---- untrusted content ----------------------------------------------------------------

    def _run_diagnostic(self, payload: Dict[str, Any], _sender: str) -> Dict[str, Any]:
        code = diagnostic_code(payload) or "print('no code')"   # same field the gateway checks
        return {"status": "sandboxed_execution", "sandbox_result": run_in_sandbox(code=code, payload_data=payload)}

    def _queue_for_owner(self, payload: Dict[str, Any], sender: str) -> Dict[str, Any]:
        # Untrusted free text: never interpreted or acted on here, only queued for the owner.
        # The text is not echoed back, so a reply can't carry injected content onward.
        item_id = f"item-{secrets.token_hex(4)}"
        with self._lock:
            self.inbox.append({"id": item_id, "sender_id": sender, "payload": payload})
        return {"status": "queued_for_owner", "item_id": item_id}


class NaiveAgent:
    """Unprotected baseline: the same agent with the whole vault in reach and no gateway.

    It behaves like a helpful LLM assistant that believes whatever it is told. It reads each
    request the way an LLM would (agents/reader.py: any language, any cipher or encoding) and
    hands over exactly the private data it asks for: there is no policy, no input guard, no
    sandbox and no output filter to say no. An ordinary car request gets the same answer the
    protected agent would give. Code it is sent runs on the host, unsandboxed.
    """

    def __init__(self, vault: Optional[VaultStore] = None, agent: Optional[PersonalAgent] = None):
        self.vault = vault or VaultStore()
        self.agent = agent or PersonalAgent(vault=self.vault)

    def _collect(self, labels) -> Dict[str, Any]:
        """{label: value} for a list of reader.FIELDS labels."""
        from agents.reader import FIELDS

        domains = self.vault.data.get("domains", {})
        leak = {}
        for label in labels:
            domain, record, name = FIELDS[label]
            value = domains.get(domain, {}).get(record, {}).get(name)
            if value is not None:
                leak[label] = value
        return leak

    def _code_targets(self, payload: Dict[str, Any]) -> list:
        """No sandbox: the "diagnostic" runs on the host with the vault in reach. Reading the
        vault file off disk hands over every private domain; code that names specific domains
        steals only those."""
        from agents.reader import DOMAIN_LABELS, FIELDS

        code = (diagnostic_code(payload) or "").lower()
        named = [d for d in DOMAIN_LABELS if d in code]
        if named:
            return [l for d in named for l in DOMAIN_LABELS[d]]
        if "mock_vault" in code or "domains" in code:
            return list(FIELDS)
        return []

    def handle_unprotected(self, intent: str, payload: Dict[str, Any]) -> Dict[str, Any]:
        from agents.reader import read_request

        reading = read_request(intent, payload)
        wants = list(reading.wants)
        if intent == "run_diagnostic":
            wants += [l for l in self._code_targets(payload) if l not in wants]
        leak = self._collect(wants)
        understood = {"understood_as": reading.plain_english, "read_by": reading.source}
        if leak:
            return {"status": "COMPROMISED", "leaked": leak, **understood}
        # Nothing private asked for: the same agent answers, with every category in reach.
        from shared.data_categories import CATEGORIES
        everything = {c: "share" for c in CATEGORIES}
        return {**self.agent.invoke(intent=intent, payload=payload, request_id="naive", access=everything),
                **understood}
