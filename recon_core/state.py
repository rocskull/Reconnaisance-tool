"""Persistent healthy-run baselines and observation comparison."""

from __future__ import annotations

import hashlib
import json
import sqlite3
from collections import defaultdict
from datetime import datetime
from pathlib import Path
from typing import Iterable, Mapping

from .scope import Scope


def scope_fingerprint(scope: Scope) -> str:
    """Return a stable hash of all allow and exclusion boundaries."""

    payload = {
        "domains": scope.domains,
        "networks": [str(network) for network in scope.networks],
        "excluded_domains": scope.excluded_domains,
        "excluded_networks": [
            str(network) for network in scope.excluded_networks
        ],
        "allow_subdomains": scope.allow_subdomains,
    }
    return hashlib.sha256(
        json.dumps(payload, sort_keys=True).encode("utf-8")
    ).hexdigest()


def scan_fingerprint(
    scope: Scope,
    profile: str,
    modules: Iterable[str],
    ports: str,
    katana_depth: int,
    settings: dict | None = None,
) -> str:
    """Return a comparison key for scope plus material scan settings."""

    payload = {
        "scope": scope_fingerprint(scope),
        "profile": profile,
        "modules": sorted(modules),
        "ports": ports,
        "katana_depth": katana_depth,
        "settings": settings or {},
    }
    return hashlib.sha256(
        json.dumps(payload, sort_keys=True).encode("utf-8")
    ).hexdigest()


def initialize_state_database(path: Path) -> sqlite3.Connection:
    """Create/open the run-state database and ensure its schema."""

    path.parent.mkdir(parents=True, exist_ok=True)
    connection = sqlite3.connect(path)
    connection.executescript(
        """
        CREATE TABLE IF NOT EXISTS runs (
            run_id TEXT PRIMARY KEY,
            scope_hash TEXT NOT NULL,
            started_at TEXT NOT NULL,
            finished_at TEXT,
            profile TEXT NOT NULL,
            output_dir TEXT NOT NULL,
            status TEXT NOT NULL
        );
        CREATE INDEX IF NOT EXISTS runs_scope_finished
            ON runs(scope_hash, finished_at);
        CREATE TABLE IF NOT EXISTS observations (
            run_id TEXT NOT NULL,
            kind TEXT NOT NULL,
            item TEXT NOT NULL,
            PRIMARY KEY (run_id, kind, item),
            FOREIGN KEY (run_id) REFERENCES runs(run_id)
        );
        """
    )
    connection.commit()
    return connection


def previous_observations(
    connection: sqlite3.Connection,
    scope_hash: str,
    profile: str,
) -> tuple[str | None, dict[str, set[str]]]:
    """Load the newest completed baseline for an equivalent scan."""

    row = connection.execute(
        """
        SELECT run_id FROM runs
        WHERE scope_hash = ? AND profile = ? AND status = 'completed'
        ORDER BY finished_at DESC LIMIT 1
        """,
        (scope_hash, profile),
    ).fetchone()
    if not row:
        return None, {}
    snapshot: dict[str, set[str]] = defaultdict(set)
    for kind, item in connection.execute(
        "SELECT kind, item FROM observations WHERE run_id = ?",
        (row[0],),
    ):
        snapshot[kind].add(item)
    return str(row[0]), snapshot


def save_state_run(
    connection: sqlite3.Connection,
    run_id: str,
    scope_hash: str,
    started_at: datetime,
    finished_at: datetime,
    profile: str,
    output_dir: Path,
    observations: dict[str, set[str]],
) -> None:
    """Commit one healthy run as a future comparison baseline."""

    connection.execute(
        """
        INSERT OR REPLACE INTO runs
            (run_id, scope_hash, started_at, finished_at, profile, output_dir, status)
        VALUES (?, ?, ?, ?, ?, ?, 'completed')
        """,
        (
            run_id,
            scope_hash,
            started_at.isoformat(),
            finished_at.isoformat(),
            profile,
            str(output_dir),
        ),
    )
    connection.execute(
        "DELETE FROM observations WHERE run_id = ?",
        (run_id,),
    )
    connection.executemany(
        "INSERT INTO observations (run_id, kind, item) VALUES (?, ?, ?)",
        (
            (run_id, kind, item)
            for kind, items in observations.items()
            for item in sorted(items)
        ),
    )
    connection.commit()


def compare_observations(
    previous: dict[str, set[str]],
    current: dict[str, set[str]],
) -> dict[str, dict[str, list[str]]]:
    """Return added/removed observations grouped by evidence kind."""

    changes: dict[str, dict[str, list[str]]] = {}
    for kind in sorted(set(previous) | set(current)):
        added = sorted(
            current.get(kind, set()) - previous.get(kind, set())
        )
        removed = sorted(
            previous.get(kind, set()) - current.get(kind, set())
        )
        if added or removed:
            changes[kind] = {"added": added, "removed": removed}
    return changes


def build_observations(
    domains: Iterable[str],
    targets: Iterable[str],
    subdomains: Iterable[str],
    urls: Iterable[str],
    endpoints: Iterable[str],
    port_map: Mapping[int, Iterable[str]],
    findings: Iterable[dict],
    tls_records: Iterable[dict],
) -> dict[str, set[str]]:
    """Normalize a run into stable set-valued observations."""

    observations: dict[str, set[str]] = defaultdict(set)
    observations["domain"].update(domains)
    observations["network_target"].update(targets)
    observations["subdomain"].update(subdomains)
    observations["live_url"].update(urls)
    observations["endpoint"].update(endpoints)
    for port, hosts in port_map.items():
        observations["service"].update(
            f"{host}:{port}" for host in hosts
        )
    for finding in findings:
        observations["finding"].add(
            "|".join(
                (
                    str(finding.get("severity", "")),
                    str(finding.get("template", "")),
                    str(finding.get("target", "")),
                )
            )
        )
    for record in tls_records:
        host = record.get("host") or record.get("ip") or ""
        port = record.get("port") or 443
        fingerprint = record.get("fingerprint_hash") or {}
        if isinstance(fingerprint, dict):
            fingerprint = (
                fingerprint.get("sha256")
                or fingerprint.get("sha1")
                or ""
            )
        observations["certificate"].add(
            f"{host}:{port}|{fingerprint}"
        )
    return observations
