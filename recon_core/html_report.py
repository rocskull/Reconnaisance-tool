"""Self-contained HTML report renderer for reconnaissance runs."""

from __future__ import annotations

import html
import os
import urllib.parse
from collections import Counter
from datetime import datetime
from pathlib import Path
from typing import Iterable, Mapping

from .execution import CommandResult


SEVERITIES = ("critical", "high", "medium", "low", "info", "unknown")


def relative_link(path: Path, report_dir: Path) -> str:
    """Return a URL-encoded relative artifact link."""

    try:
        value = path.relative_to(report_dir).as_posix()
    except ValueError:
        value = os.path.relpath(path, report_dir).replace("\\", "/")
    return urllib.parse.quote(value, safe="/")


def render_report(
    report_path: Path,
    started_at: datetime,
    finished_at: datetime,
    profile: str,
    modules: Iterable[str],
    inputs: dict[str, int],
    live_records: Iterable[dict],
    port_map: Mapping[int, Iterable[str]],
    severity_counts: Counter,
    findings: Iterable[dict],
    dns_records: Iterable[dict],
    endpoints: Iterable[str],
    tls_records: Iterable[dict],
    changes: dict[str, dict[str, list[str]]],
    previous_run: str | None,
    command_results: Iterable[CommandResult],
    artifacts: dict[str, Path],
    client_name: str = "",
    run_health: str = "SUCCESS",
    posture_assessments: Iterable[object] = (),
) -> None:
    """Render the complete navigable HTML report."""

    live_records = list(live_records)
    findings = list(findings)
    dns_records = list(dns_records)
    endpoints = list(endpoints)
    tls_records = list(tls_records)
    command_results = list(command_results)
    total_services = sum(len(tuple(hosts)) for hosts in port_map.values())
    successful = sum(result.status == "ok" for result in command_results)
    failed = sum(result.status == "failed" for result in command_results)
    skipped = sum(result.status == "skipped" for result in command_results)
    timed_out = sum(
        result.status == "timed-out" for result in command_results
    )
    invalid_output = sum(
        result.status == "invalid-output" for result in command_results
    )
    not_applicable = sum(
        result.status == "not-applicable" for result in command_results
    )

    status_rows = []
    for result in sorted(command_results, key=lambda item: item.name):
        css_class = {
            "ok": "ok",
            "failed": "bad",
            "timed-out": "bad",
            "invalid-output": "bad",
            "skipped": "warn",
            "dry-run": "muted",
            "not-applicable": "muted",
        }.get(result.status, "muted")
        status_rows.append(
            "<tr>"
            f"<td>{html.escape(result.name)}</td>"
            f"<td class='{css_class}'>{html.escape(result.status)}</td>"
            f"<td>{result.duration:.1f}s</td>"
            f"<td>{html.escape(result.detail)}</td>"
            "</tr>"
        )

    posture_rows = []
    posture_counts: Counter = Counter()
    for assessment in posture_assessments:
        status = str(getattr(assessment, "status", "WARNING"))
        posture_counts[status] += 1
        css_class = {
            "PASS": "ok",
            "FAIL": "bad",
            "WARNING": "warn",
            "NOT_APPLICABLE": "muted",
        }.get(status, "muted")
        posture_rows.append(
            "<tr>"
            f"<td>{html.escape(str(getattr(assessment, 'check_id', '')))}</td>"
            f"<td>{html.escape(str(getattr(assessment, 'title', '')))}</td>"
            f"<td>{html.escape(str(getattr(assessment, 'category', '')))}</td>"
            f"<td>{html.escape(str(getattr(assessment, 'severity', '')))}</td>"
            f"<td class='{css_class}'>{html.escape(status)}</td>"
            f"<td class='target'>{html.escape(str(getattr(assessment, 'target', '')))}</td>"
            f"<td>{html.escape(str(getattr(assessment, 'expected', '')))}</td>"
            f"<td>{html.escape(str(getattr(assessment, 'actual', '')))}</td>"
            f"<td>{html.escape(str(getattr(assessment, 'evidence', '')))}</td>"
            f"<td>{html.escape(str(getattr(assessment, 'remediation', '')))}</td>"
            "</tr>"
        )

    finding_rows = []
    severity_order = {
        name: index for index, name in enumerate(SEVERITIES)
    }
    sorted_findings = sorted(
        findings,
        key=lambda item: severity_order.get(
            item["severity"],
            len(SEVERITIES),
        ),
    )
    for finding in sorted_findings[:1000]:
        severity = html.escape(finding["severity"])
        finding_rows.append(
            "<tr>"
            f"<td><span class='pill sev-{severity}'>{severity}</span></td>"
            f"<td>{html.escape(str(finding['name']))}</td>"
            f"<td>{html.escape(str(finding['template']))}</td>"
            f"<td>{html.escape(str(finding.get('source', 'nuclei')))}</td>"
            f"<td class='target'>{html.escape(str(finding['target']))}</td>"
            "</tr>"
        )

    port_rows = []
    for port in sorted(port_map):
        hosts = sorted(port_map[port])
        preview = ", ".join(hosts[:8])
        if len(hosts) > 8:
            preview += f" ... +{len(hosts) - 8}"
        port_rows.append(
            f"<tr><td>{port}</td><td>{len(hosts)}</td>"
            f"<td class='target'>{html.escape(preview)}</td></tr>"
        )

    live_rows = []
    for record in live_records[:1000]:
        technologies = record.get("tech") or []
        status_code = record.get(
            "status_code",
            record.get("status-code", ""),
        )
        if isinstance(technologies, list):
            technologies = ", ".join(
                str(item) for item in technologies
            )
        live_rows.append(
            "<tr>"
            f"<td class='target'>{html.escape(str(record.get('url', '')))}</td>"
            f"<td>{html.escape(str(status_code))}</td>"
            f"<td>{html.escape(str(record.get('title', '')))}</td>"
            f"<td>{html.escape(str(technologies))}</td>"
            "</tr>"
        )

    tls_rows = []
    for record in tls_records[:1000]:
        host = record.get("host") or record.get("ip") or ""
        port = record.get("port") or 443
        expires = record.get("not_after") or ""
        flags = ", ".join(
            label
            for key, label in (
                ("self_signed", "self-signed"),
                ("mismatched", "name mismatch"),
                ("untrusted", "untrusted"),
                ("revoked", "revoked"),
            )
            if record.get(key)
        )
        tls_rows.append(
            "<tr>"
            f"<td class='target'>{html.escape(str(host))}:"
            f"{html.escape(str(port))}</td>"
            f"<td>{html.escape(str(record.get('tls_version', '')))}</td>"
            f"<td>{html.escape(str(record.get('cipher', '')))}</td>"
            f"<td>{html.escape(str(expires))}</td>"
            f"<td>{html.escape(flags)}</td>"
            "</tr>"
        )

    change_rows = []
    for kind, delta in changes.items():
        for state, css_class in (
            ("added", "ok"),
            ("removed", "warn"),
        ):
            for item in delta[state][:500]:
                change_rows.append(
                    "<tr>"
                    f"<td>{html.escape(kind)}</td>"
                    f"<td class='{css_class}'>{state}</td>"
                    f"<td class='target'>{html.escape(item)}</td>"
                    "</tr>"
                )

    artifact_links = []
    for label, path in artifacts.items():
        if path.exists():
            artifact_links.append(
                f"<a href='{relative_link(path, report_path.parent)}'>"
                f"{html.escape(label)}</a>"
            )

    severity_cards = "".join(
        "<div class='metric'>"
        f"<span>{html.escape(severity.title())}</span>"
        f"<strong class='sev-{html.escape(severity)}'>"
        f"{severity_counts[severity]}</strong>"
        "</div>"
        for severity in SEVERITIES[:-1]
    )

    document = f"""<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>External Reconnaissance Report</title>
  <style>
    :root {{ color-scheme: dark; --bg:#07111f; --panel:#0d1b2a; --line:#21344a;
      --text:#e8f0f7; --muted:#91a4b7; --cyan:#36d6df; --red:#ff5d73;
      --orange:#ffad42; --yellow:#f4d35e; --green:#58d68d; }}
    * {{ box-sizing:border-box; }}
    body {{ margin:0; font-family:Inter,Segoe UI,Arial,sans-serif; background:var(--bg);
      color:var(--text); line-height:1.45; }}
    main {{ max-width:1200px; margin:auto; padding:36px 24px 80px; }}
    h1 {{ margin:0 0 8px; font-size:2.2rem; }}
    h2 {{ margin:34px 0 12px; font-size:1.25rem; }}
    .subtitle,.muted {{ color:var(--muted); }}
    .grid {{ display:grid; grid-template-columns:repeat(auto-fit,minmax(145px,1fr));
      gap:12px; margin-top:24px; }}
    .metric,.panel {{ background:var(--panel); border:1px solid var(--line);
      border-radius:10px; padding:16px; }}
    .metric span {{ display:block; color:var(--muted); font-size:.8rem;
      text-transform:uppercase; letter-spacing:.08em; }}
    .metric strong {{ display:block; font-size:1.8rem; margin-top:4px; }}
    .panel {{ overflow:auto; }}
    table {{ width:100%; border-collapse:collapse; font-size:.9rem; }}
    th,td {{ text-align:left; border-bottom:1px solid var(--line); padding:10px 8px;
      vertical-align:top; }}
    th {{ color:var(--muted); font-size:.75rem; text-transform:uppercase; }}
    .target {{ font-family:Consolas,monospace; font-size:.82rem; word-break:break-all; }}
    a {{ color:var(--cyan); margin-right:18px; }}
    .pill {{ display:inline-block; border:1px solid currentColor; border-radius:999px;
      padding:2px 8px; font-size:.75rem; }}
    .sev-critical,.bad {{ color:var(--red); }} .sev-high {{ color:#ff7a59; }}
    .sev-medium,.warn {{ color:var(--orange); }} .sev-low {{ color:var(--yellow); }}
    .sev-info,.ok {{ color:var(--green); }} .muted {{ color:var(--muted); }}
    footer {{ color:var(--muted); margin-top:40px; font-size:.8rem; }}
  </style>
</head>
<body><main>
  <h1>External Reconnaissance Report</h1>
  <div class="subtitle">Client: {html.escape(client_name or "Not specified")} &middot;
    Profile: {html.escape(profile)} &middot;
    Run health: {html.escape(run_health)} &middot;
    Started {started_at.isoformat(sep=" ", timespec="seconds")} &middot;
    Completed {finished_at.isoformat(sep=" ", timespec="seconds")} &middot;
    Duration {(finished_at - started_at).total_seconds():.0f}s</div>
  <p class="muted">Enabled modules: {html.escape(", ".join(sorted(modules)))}</p>

  <div class="grid">
    <div class="metric"><span>Seed domains</span><strong>{inputs["domains"]}</strong></div>
    <div class="metric"><span>Seed IPs/CIDRs</span><strong>{inputs["targets"]}</strong></div>
    <div class="metric"><span>Discovered subdomains</span><strong>{inputs["subdomains"]}</strong></div>
    <div class="metric"><span>Resolved IP addresses</span><strong>{inputs.get("resolved_ips", 0)}</strong></div>
    <div class="metric"><span>IPs missing from CIDR</span><strong>{inputs.get("missing_ips", 0)}</strong></div>
    <div class="metric"><span>Derived IP targets</span><strong>{inputs.get("derived_ips", 0)}</strong></div>
    <div class="metric"><span>Live web services</span><strong>{inputs["live_urls"]}</strong></div>
    <div class="metric"><span>Open services</span><strong>{total_services}</strong></div>
    <div class="metric"><span>DNS records</span><strong>{len(dns_records)}</strong></div>
    <div class="metric"><span>Web endpoints</span><strong>{len(endpoints)}</strong></div>
    <div class="metric"><span>TLS services</span><strong>{len(tls_records)}</strong></div>
  </div>

  <h2>Changes since previous run</h2>
  <p class="muted">{f"Compared with {html.escape(previous_run)}." if previous_run else "No previous completed run exists for this exact scope."}</p>
  <div class="panel"><table><thead><tr><th>Type</th><th>Change</th><th>Item</th></tr></thead>
    <tbody>{"".join(change_rows) or '<tr><td colspan="3" class="muted">No changes recorded.</td></tr>'}</tbody>
  </table></div>

  <h2>Security findings</h2>
  <div class="grid">{severity_cards}</div>
  <div class="panel"><table><thead><tr><th>Severity</th><th>Name</th>
    <th>Rule / Template</th><th>Source</th><th>Target</th></tr></thead>
    <tbody>{"".join(finding_rows) or '<tr><td colspan="5" class="muted">No findings recorded.</td></tr>'}</tbody>
  </table></div>

  <h2>Native posture assessments</h2>
  <p class="muted">{posture_counts["PASS"]} pass &middot;
    {posture_counts["FAIL"]} fail &middot;
    {posture_counts["WARNING"]} warning &middot;
    {posture_counts["NOT_APPLICABLE"]} not applicable</p>
  <div class="panel"><table><thead><tr><th>ID</th><th>Check</th><th>Category</th>
    <th>Severity</th><th>Status</th><th>Target</th><th>Expected</th><th>Actual</th>
    <th>Evidence</th><th>Remediation</th></tr></thead>
    <tbody>{"".join(posture_rows) or '<tr><td colspan="10" class="muted">No posture evidence was available.</td></tr>'}</tbody>
  </table></div>

  <h2>Open ports</h2>
  <div class="panel"><table><thead><tr><th>Port</th><th>Hosts</th><th>Preview</th></tr></thead>
    <tbody>{"".join(port_rows) or '<tr><td colspan="3" class="muted">No open ports recorded.</td></tr>'}</tbody>
  </table></div>

  <h2>Live HTTP services</h2>
  <div class="panel"><table><thead><tr><th>URL</th><th>Status</th><th>Title</th><th>Technology</th></tr></thead>
    <tbody>{"".join(live_rows) or '<tr><td colspan="4" class="muted">No live services recorded.</td></tr>'}</tbody>
  </table></div>

  <h2>TLS and certificate inventory</h2>
  <div class="panel"><table><thead><tr><th>Target</th><th>TLS</th><th>Cipher</th>
    <th>Expires</th><th>Flags</th></tr></thead>
    <tbody>{"".join(tls_rows) or '<tr><td colspan="5" class="muted">No TLS records captured.</td></tr>'}</tbody>
  </table></div>

  <h2>Pipeline status</h2>
  <p class="muted">{successful} successful &middot; {failed} failed &middot;
    {timed_out} timed out &middot; {invalid_output} invalid output &middot;
    {skipped} skipped &middot; {not_applicable} not applicable</p>
  <div class="panel"><table><thead><tr><th>Task</th><th>Status</th><th>Time</th><th>Detail</th></tr></thead>
    <tbody>{"".join(status_rows)}</tbody>
  </table></div>

  <h2>Artifacts</h2>
  <div class="panel">{"".join(artifact_links) or '<span class="muted">No artifacts generated.</span>'}</div>
  <footer>Generated by recon_automation.py. Validate every automated finding manually.</footer>
</main></body></html>"""
    report_path.write_text(document, encoding="utf-8")
