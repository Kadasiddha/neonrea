"""Evidence store. Every stored item is redacted and carries scope and timestamps."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from datetime import datetime
from typing import Any

from .redact import redact

CONFIDENCE_LEVELS = ("observed", "inferred", "unknown")


@dataclass
class Evidence:
    id: str
    target: str
    observation_type: str
    observed_at: str
    source_timestamp: str | None
    summary: str
    reference: str
    data: dict[str, Any]
    confidence: str
    limitations: list[str]
    source: str
    permissions_scope: str
    redactions: list[str] = field(default_factory=list)


class EvidenceStore:
    def __init__(self, permissions_scope: str, observed_at: datetime):
        self.permissions_scope = permissions_scope
        self.observed_at = observed_at.isoformat()
        self.items: list[Evidence] = []
        self.denials: list[dict[str, str]] = []

    def add(
        self,
        *,
        target: str,
        observation_type: str,
        summary: str,
        reference: str,
        data: dict[str, Any] | None = None,
        source: str,
        source_timestamp: datetime | None = None,
        limitations: list[str] | None = None,
        confidence: str = "observed",
    ) -> str:
        if confidence not in CONFIDENCE_LEVELS:
            raise ValueError(f"invalid confidence: {confidence}")
        payload, kinds = redact(
            {"summary": summary, "reference": reference, "target": target, "data": data or {}}
        )
        evidence_id = f"E{len(self.items) + 1:04d}"
        self.items.append(
            Evidence(
                id=evidence_id,
                target=payload["target"],
                observation_type=observation_type,
                observed_at=self.observed_at,
                source_timestamp=source_timestamp.isoformat() if source_timestamp else None,
                summary=payload["summary"],
                reference=payload["reference"],
                data=payload["data"],
                confidence=confidence,
                limitations=list(limitations or []),
                source=source,
                permissions_scope=self.permissions_scope,
                redactions=sorted(kinds),
            )
        )
        return evidence_id

    def deny(self, target: str, reason: str) -> None:
        """Record a denied observation. Only the target and the reason are kept, never content."""
        safe_target, _ = redact(target)
        self.denials.append({"target": safe_target, "reason": reason, "at": self.observed_at})

    def ids(self) -> set[str]:
        return {e.id for e in self.items}

    def to_list(self) -> list[dict[str, Any]]:
        return [asdict(e) for e in self.items]
