"""Consolidated JSON, CSV, and SARIF report serialization."""

from __future__ import annotations

import csv
import json
from dataclasses import asdict, is_dataclass
from pathlib import Path
from typing import Iterable

from .models import Assessment


def _jsonable(value):
    if is_dataclass(value):
        return asdict(value)
    if isinstance(value, Path):
        return str(value)
    if isinstance(value, set):
        return sorted(value)
    if isinstance(value, tuple):
        return list(value)
    raise TypeError(f"cannot serialize {type(value).__name__}")


def _nuclei_rows(findings: Iterable[dict]) -> list[dict[str, str]]:
    rows = []
    for finding in findings:
        rows.append(
            {
                "record_type": "finding",
                "check_id": str(finding.get("template", "")),
                "title": str(finding.get("name", "")),
                "category": "Vulnerability",
                "severity": str(finding.get("severity", "unknown")),
                "status": "FAIL",
                "target": str(finding.get("target", "")),
                "expected": "No validated security finding",
                "actual": "Scanner rule matched",
                "evidence": str(finding.get("target", "")),
                "remediation": "Validate the finding, then apply the vendor or application-specific remediation.",
                "source": str(finding.get("source", "nuclei")),
            }
        )
    return rows


def _assessment_rows(assessments: Iterable[Assessment]) -> list[dict[str, str]]:
    return [
        {"record_type": "posture", **assessment.to_dict()}
        for assessment in assessments
    ]


def _sarif_level(severity: str) -> str:
    return {
        "critical": "error",
        "high": "error",
        "medium": "warning",
        "low": "note",
        "info": "note",
    }.get(severity.lower(), "warning")


def write_consolidated_reports(
    output_directory: Path,
    payload: dict,
    findings: Iterable[dict],
    assessments: Iterable[Assessment],
) -> dict[str, Path]:
    """Write aggregate JSON, CSV, and SARIF reports and return their paths."""

    output_directory.mkdir(parents=True, exist_ok=True)
    findings = list(findings)
    assessments = list(assessments)
    payload = dict(payload)
    payload["findings"] = findings
    payload["posture_assessments"] = [item.to_dict() for item in assessments]

    json_path = output_directory / "report.json"
    json_path.write_text(
        json.dumps(payload, indent=2, default=_jsonable),
        encoding="utf-8",
    )

    rows = [*_nuclei_rows(findings), *_assessment_rows(assessments)]
    csv_path = output_directory / "report.csv"
    columns = (
        "record_type",
        "check_id",
        "title",
        "category",
        "severity",
        "status",
        "target",
        "expected",
        "actual",
        "evidence",
        "remediation",
        "source",
    )
    with csv_path.open("w", encoding="utf-8-sig", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=columns, extrasaction="ignore")
        writer.writeheader()
        writer.writerows(rows)

    sarif_results = []
    rules: dict[str, dict] = {}
    for row in rows:
        if row["status"] not in {"FAIL", "WARNING"}:
            continue
        rule_id = row["check_id"] or row["title"] or "RECON-FINDING"
        rules.setdefault(
            rule_id,
            {
                "id": rule_id,
                "name": row["title"] or rule_id,
                "shortDescription": {"text": row["title"] or rule_id},
                "help": {
                    "text": row["remediation"],
                    "markdown": row["remediation"],
                },
                "properties": {
                    "category": row["category"],
                    "severity": row["severity"],
                    "source": row["source"],
                },
            },
        )
        sarif_results.append(
            {
                "ruleId": rule_id,
                "level": _sarif_level(row["severity"]),
                "message": {
                    "text": f"{row['title']}: {row['actual']}. {row['remediation']}"
                },
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": row["target"] or "recon://scope"}
                        }
                    }
                ],
                "properties": {
                    "status": row["status"],
                    "evidence": row["evidence"],
                    "source": row["source"],
                },
            }
        )

    sarif = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "External Recon Tool",
                        "rules": list(rules.values()),
                    }
                },
                "results": sarif_results,
            }
        ],
    }
    sarif_path = output_directory / "report.sarif"
    sarif_path.write_text(json.dumps(sarif, indent=2), encoding="utf-8")
    return {"JSON report": json_path, "CSV report": csv_path, "SARIF report": sarif_path}
