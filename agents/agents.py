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
    ) -> Dict[str, Any]:
        head = {"request_id": request_id, "sender_id": sender_id, "intent": intent}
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
        return {**self.agent.invoke(intent=intent, payload=payload, request_id="naive"), **understood}
