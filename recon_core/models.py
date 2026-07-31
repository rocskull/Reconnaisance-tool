"""Shared data models used by posture checks and report writers."""

from __future__ import annotations

from dataclasses import asdict, dataclass


@dataclass(frozen=True)
class Assessment:
    """A normalized security posture observation.

    ``status`` uses the same vocabulary across native checks and imported tool
    findings: PASS, FAIL, WARNING, or NOT_APPLICABLE.
    """

    check_id: str
    title: str
    category: str
    severity: str
    status: str
    target: str
    expected: str
    actual: str
    evidence: str
    remediation: str
    source: str = "native"

    def to_dict(self) -> dict[str, str]:
        """Return a JSON/CSV-friendly representation."""

        return asdict(self)
