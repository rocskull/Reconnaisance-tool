"""Parsers that normalize third-party scanner reports.

Every adapter emits the small finding schema consumed by the report layer:
``severity``, ``name``, ``template``, ``target``, and ``source``.  Keeping tool
formats here prevents scanner-specific JSON details from spreading through the
orchestrator.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Iterable


def _load_json(path: Path):
    try:
        return json.loads(path.read_text(encoding="utf-8", errors="replace"))
    except (OSError, json.JSONDecodeError):
        return None


def _severity(value: object) -> str:
    text = str(value or "unknown").strip().lower()
    for severity in ("critical", "high", "medium", "low", "info"):
        if severity in text:
            return severity
    if text in {"ok", "pass", "passed"}:
        return "info"
    return "unknown"


def parse_zap_reports(paths: Iterable[Path]) -> list[dict]:
    """Normalize OWASP ZAP baseline alerts."""

    findings: list[dict] = []
    for path in paths:
        document = _load_json(path)
        if not isinstance(document, dict):
            continue
        sites = document.get("site", [])
        if isinstance(sites, dict):
            sites = [sites]
        for site in sites if isinstance(sites, list) else []:
            if not isinstance(site, dict):
                continue
            alerts = site.get("alerts", [])
            if isinstance(alerts, dict):
                alerts = [alerts]
            for alert in alerts if isinstance(alerts, list) else []:
                if not isinstance(alert, dict):
                    continue
                instances = alert.get("instances", [])
                instance = (
                    instances[0]
                    if isinstance(instances, list) and instances
                    and isinstance(instances[0], dict)
                    else {}
                )
                findings.append(
                    {
                        "severity": _severity(
                            alert.get("riskdesc") or alert.get("risk")
                        ),
                        "name": str(alert.get("alert") or "ZAP alert"),
                        "template": str(
                            alert.get("pluginid") or alert.get("alertRef") or ""
                        ),
                        "target": str(
                            instance.get("uri")
                            or site.get("@name")
                            or site.get("name")
                            or ""
                        ),
                        "source": "owasp-zap",
                    }
                )
    return findings


def parse_gitleaks_reports(paths: Iterable[Path]) -> list[dict]:
    """Normalize redacted Gitleaks findings."""

    findings: list[dict] = []
    for path in paths:
        document = _load_json(path)
        if not isinstance(document, list):
            continue
        for item in document:
            if not isinstance(item, dict):
                continue
            location = str(item.get("File") or item.get("file") or "")
            line = item.get("StartLine") or item.get("startLine")
            if line:
                location = f"{location}:{line}"
            findings.append(
                {
                    "severity": "high",
                    "name": str(
                        item.get("Description")
                        or item.get("description")
                        or "Potential secret"
                    ),
                    "template": str(
                        item.get("RuleID") or item.get("ruleID") or "gitleaks"
                    ),
                    "target": location,
                    "source": "gitleaks",
                }
            )
    return findings


def _walk_testssl(value, target: str = ""):
    if isinstance(value, list):
        for item in value:
            yield from _walk_testssl(item, target)
        return
    if not isinstance(value, dict):
        return
    inherited_target = str(
        value.get("targetHost")
        or value.get("target")
        or value.get("ip")
        or target
    )
    if "id" in value and ("finding" in value or "severity" in value):
        yield value, inherited_target
    for child in value.values():
        if isinstance(child, (dict, list)):
            yield from _walk_testssl(child, inherited_target)


def parse_testssl_reports(paths: Iterable[Path]) -> list[dict]:
    """Normalize non-passing testssl.sh observations."""

    findings: list[dict] = []
    ignored = {"ok", "pass", "passed", "info"}
    for path in paths:
        document = _load_json(path)
        if document is None:
            continue
        for item, target in _walk_testssl(document):
            severity_text = str(item.get("severity") or "unknown")
            if severity_text.strip().lower() in ignored:
                continue
            findings.append(
                {
                    "severity": _severity(severity_text),
                    "name": str(item.get("finding") or item.get("id")),
                    "template": str(item.get("id") or "testssl"),
                    "target": target,
                    "source": "testssl.sh",
                }
            )
    return findings
