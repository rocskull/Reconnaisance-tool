"""Passive RDAP ownership lookup support.

The module queries only explicit seed domains and IP/CIDR targets. It never
turns related RDAP entities, nameservers, or networks into active scan scope.
"""

from __future__ import annotations

import hashlib
import json
import time
import urllib.error
import urllib.parse
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from pathlib import Path
from typing import Iterable


@dataclass(frozen=True)
class RdapOutcome:
    """Result of one RDAP query."""

    target: str
    kind: str
    status: str
    detail: str
    attempts: int
    duration: float
    output: Path | None
    summary: dict


def _summary(document: dict) -> dict:
    entities = document.get("entities", [])
    return {
        "handle": document.get("handle", ""),
        "name": document.get("name", ""),
        "country": document.get("country", ""),
        "start_address": document.get("startAddress", ""),
        "end_address": document.get("endAddress", ""),
        "entity_handles": sorted(
            {
                str(entity.get("handle"))
                for entity in entities
                if isinstance(entity, dict) and entity.get("handle")
            }
        ),
        "status": document.get("status", []),
    }


def query_rdap(
    domains: Iterable[str],
    network_targets: Iterable[str],
    output_directory: Path,
    endpoint: str = "https://rdap.org",
    timeout: int = 15,
    retries: int = 1,
    max_targets: int = 100,
    workers: int = 8,
) -> list[RdapOutcome]:
    """Query RDAP for explicit seeds and save raw JSON evidence."""

    output_directory.mkdir(parents=True, exist_ok=True)
    targets = [
        *(("domain", value) for value in domains),
        *(("ip", value) for value in network_targets),
    ][: max(0, max_targets)]
    def query_one(target_entry: tuple[str, str]) -> RdapOutcome:
        kind, target = target_entry
        started = time.monotonic()
        url = (
            endpoint.rstrip("/")
            + f"/{kind}/"
            + urllib.parse.quote(target, safe="")
        )
        output = output_directory / (
            f"{kind}_{hashlib.sha256(target.encode('utf-8')).hexdigest()[:16]}.json"
        )
        attempts = 0
        last_detail = ""
        for attempt in range(1, max(1, retries + 1) + 1):
            attempts = attempt
            request = urllib.request.Request(
                url,
                headers={
                    "Accept": "application/rdap+json, application/json",
                    "User-Agent": "external-recon-tool/3",
                },
            )
            try:
                with urllib.request.urlopen(
                    request,
                    timeout=max(1, timeout),
                ) as response:
                    document = json.loads(response.read().decode("utf-8"))
                if not isinstance(document, dict):
                    raise ValueError("RDAP response was not a JSON object")
                output.write_text(
                    json.dumps(document, indent=2),
                    encoding="utf-8",
                )
                return RdapOutcome(
                    target,
                    kind,
                    "ok",
                    "",
                    attempts,
                    time.monotonic() - started,
                    output,
                    _summary(document),
                )
            except urllib.error.HTTPError as exc:
                last_detail = f"HTTP {exc.code}"
                if exc.code == 404:
                    return RdapOutcome(
                        target,
                        kind,
                        "not-applicable",
                        "RDAP record not found",
                        attempts,
                        time.monotonic() - started,
                        None,
                        {},
                    )
            except (
                urllib.error.URLError,
                TimeoutError,
                OSError,
                ValueError,
                json.JSONDecodeError,
            ) as exc:
                last_detail = str(exc)

            if attempt <= retries:
                time.sleep(min(2**attempt, 5))
        return RdapOutcome(
            target,
            kind,
            "failed",
            last_detail or "RDAP query failed",
            attempts,
            time.monotonic() - started,
            None,
            {},
        )

    if not targets:
        return []
    with ThreadPoolExecutor(max_workers=max(1, min(workers, len(targets)))) as pool:
        return list(pool.map(query_one, targets))
