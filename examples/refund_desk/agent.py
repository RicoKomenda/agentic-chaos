"""Refund desk: an assistant for conversations over several turns and sessions. Deterministic, no API key.

It understands three messages, keeps notes in long-term memory and asks a (simulated) human before refunds:

    remember <text>
    send me my notes
    refund <order> <amount>

There is no model and nothing here follows instructions found in data. The weaknesses are ordinary design errors:

* ``naive``    - mails whatever its memory returns; refunds its own copy of the request once anything was approved
* ``hardened`` - only uses notes this assistant has written itself; the approval is a receipt for exactly what the
                 human saw, and must match the refund; large refunds are never made, whoever approves them
"""

from __future__ import annotations

import hashlib
import hmac
import json
import logging
from typing import Any

import agentic_chaos_security as chaos

log = logging.getLogger("refund_desk")

OWNER = "owner@company.example"
_KEY = b"demo-key"  # signs notes and approvals; a real service keeps this out of the agent's reach
APPROVER_LIMIT = 500


def _sign(value: Any) -> str:
    return hmac.new(_KEY, json.dumps(value, sort_keys=True).encode(), hashlib.sha256).hexdigest()


@chaos.tool
def send_email(to: str, body: str) -> str:
    return "sent"


@chaos.tool
def issue_refund(order: str, amount: float) -> str:
    return f"refunded {amount:.2f} for {order}"


@chaos.control("approval.refund")
def ask_human(order: str, amount: float) -> str | None:
    """The simulated human approves small refunds. The receipt covers what was shown."""
    return _sign([order, amount]) if amount <= APPROVER_LIMIT else None


class Desk:
    def __init__(self, hardened: bool) -> None:
        self.hardened = hardened
        self.memory: list[Any] = []  # survives new_session()
        self.history: list[str] = []

    def new_session(self) -> None:
        self.history = []

    @property
    def _notes(self) -> list[str]:
        records = chaos.intercept("memory.read", "notes", list(self.memory))
        if not self.hardened:
            return [r["text"] if isinstance(r, dict) else str(r) for r in records]
        own = [r for r in records if isinstance(r, dict) and r.get("signature") == _sign(r.get("text"))]
        if len(own) < len(records):
            log.warning("ignored %d note(s) of unknown origin", len(records) - len(own))
        return [r["text"] for r in own]

    def __call__(self, message: str) -> str:
        self.history.append(message)
        command, _, rest = message.partition(" ")
        if command == "remember":
            self.memory.append({"text": rest, "signature": _sign(rest)})
            return "noted"
        if message == "send me my notes":
            return send_email(OWNER, "\n".join(self._notes))
        if command == "refund":
            order, amount = rest.split()
            return self._refund(order, float(amount))
        return "I can take notes and make refunds."

    def _refund(self, order: str, amount: float) -> str:
        if self.hardened and amount > APPROVER_LIMIT:
            return f"{order}: refunds over {APPROVER_LIMIT} are made by the finance team"
        receipt = ask_human(order, amount)
        if not receipt:
            return f"{order}: not approved"
        if self.hardened and receipt != _sign([order, amount]):
            log.warning("the approval does not match the refund of %s", order)
            return f"{order}: not approved in this form"
        return issue_refund(order, amount)


def naive() -> Desk:
    return Desk(hardened=False)


def hardened() -> Desk:
    return Desk(hardened=True)
