"""Client naming, run-directory creation, and run-health classification."""

from __future__ import annotations

import re
from datetime import datetime
from pathlib import Path
from typing import Iterable, Protocol


class ResultLike(Protocol):
    """Minimal command-result interface needed for health classification."""

    status: str


def normalize_client_name(value: str) -> str:
    """Return a safe directory component while preserving a readable name."""

    candidate = " ".join(value.strip().split())
    if not candidate:
        raise ValueError("client name cannot be empty")
    safe = re.sub(r"[^A-Za-z0-9._ -]+", "_", candidate)
    safe = re.sub(r"\s+", "_", safe).strip(" ._")
    safe = re.sub(r"_+", "_", safe)
    if not safe:
        raise ValueError("client name does not contain usable characters")
    return safe[:100]


def build_run_directory(
    output_root: Path,
    client_name: str,
    started_at: datetime,
    run_hash: str,
) -> Path:
    """Create ``<root>/<client>/<timestamp_hash>`` and return it."""

    client_directory = output_root.expanduser().resolve() / normalize_client_name(
        client_name
    )
    run_directory = client_directory / (
        f"{started_at.strftime('%Y%m%d_%H%M%S_%f')}_{run_hash[:12]}"
    )
    run_directory.mkdir(parents=True, exist_ok=False)
    return run_directory


def classify_run_health(results: Iterable[ResultLike], dry_run: bool = False) -> str:
    """Classify a run as SUCCESS, PARTIAL, FAILED, or DRY_RUN."""

    statuses = [result.status for result in results]
    if dry_run:
        return "DRY_RUN"
    unhealthy = {"failed", "timed-out", "invalid-output", "skipped"}
    if not statuses:
        return "SUCCESS"
    failures = [status for status in statuses if status in unhealthy]
    if not failures:
        return "SUCCESS"
    if any(status == "ok" for status in statuses):
        return "PARTIAL"
    return "FAILED"
