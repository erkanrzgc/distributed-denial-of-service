from __future__ import annotations

from dataclasses import dataclass, field
from enum import StrEnum
from typing import Any, Protocol


class DecisionAction(StrEnum):
    ALLOW = "allow"
    BLOCK = "block"
    THROTTLE = "throttle"
    CHALLENGE = "challenge"


@dataclass
class RequestContext:
    client_ip: str
    method: str
    path: str
    query: str = ""
    headers: dict[str, str] = field(default_factory=dict)
    body: bytes = b""
    metadata: dict[str, Any] = field(default_factory=dict)


@dataclass
class Decision:
    action: DecisionAction
    component: str
    reason: str = "ok"
    status: int = 200
    details: dict[str, Any] = field(default_factory=dict)

    @property
    def allowed(self) -> bool:
        return self.action == DecisionAction.ALLOW


class DecisionComponent(Protocol):
    def decide(self, context: RequestContext) -> Decision: ...


class DecisionChain:
    def __init__(self, components: list[DecisionComponent]) -> None:
        self.components = components

    def evaluate(self, context: RequestContext) -> Decision:
        throttle: Decision | None = None
        for component in self.components:
            decision = component.decide(context)
            if decision.action in {DecisionAction.BLOCK, DecisionAction.CHALLENGE}:
                return decision
            if decision.action == DecisionAction.THROTTLE:
                throttle = throttle or decision
        return throttle or Decision(DecisionAction.ALLOW, "chain")
