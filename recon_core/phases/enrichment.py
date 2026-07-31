"""Phase 4: service, crawl, WAF, and TLS enrichment."""

from __future__ import annotations

import re
import urllib.parse
from collections import defaultdict
from dataclasses import dataclass
from pathlib import Path

from ..artifacts import (
    build_tls_targets,
    build_web_targets,
    collect_plain_urls,
    extract_tls_names,
    merge_httpx_outputs,
    parse_dnsx,
    parse_katana,
    parse_tlsx,
    safe_name,
    unique,
    write_lines,
)
from ..context import RunContext
from ..execution import (
    CommandResult,
    CommandTask,
    console,
    not_applicable_result,
    run_parallel,
)
from .discovery import DiscoveryOutput
from .dns import DnsOutput
from .enumeration import EnumerationOutput


@dataclass(frozen=True)
class EnrichmentOutput:
    """Artifacts and normalized data produced by enrichment."""

    results: tuple[CommandResult, ...]
    validated_subdomains: tuple[str, ...]
    all_targets: tuple[str, ...]
    live_urls: tuple[str, ...]
    live_records: tuple[dict, ...]
    web_targets: tuple[str, ...]
    web_targets_file: Path
    tls_targets: tuple[str, ...]
    tls_records: tuple[dict, ...]
    tlsx_json: Path
    certificate_names: tuple[str, ...]
    certificate_names_file: Path
    katana_endpoints: tuple[str, ...]
    endpoints: tuple[str, ...]
    endpoints_file: Path


def run_enrichment_phase(
    context: RunContext,
    enumeration: EnumerationOutput,
    dns: DnsOutput,
    discovery: DiscoveryOutput,
) -> EnrichmentOutput:
    """Enrich approved services without expanding beyond authorized scope."""

    args = context.args
    dirs = context.dirs
    modules = context.modules
    results: list[CommandResult] = []
    live_urls = list(discovery.live_urls)
    live_records = list(discovery.live_records)
    validated_subdomains = list(dns.validated_subdomains)
    all_targets = list(dns.all_targets)
    tasks: list[CommandTask] = []

    if "nmap" in modules:
        by_host: dict[str, list[int]] = defaultdict(list)
        for port, hosts in discovery.port_map.items():
            for host in hosts:
                if context.scope.host_allowed(host):
                    by_host[host].append(port)
        for host, ports in by_host.items():
            output_base = dirs["nmap"] / safe_name(host)
            command = [
                "nmap",
                "-Pn",
                "-n",
                "-sV",
                "--version-light",
                "-p",
                ",".join(str(port) for port in sorted(ports)),
            ]
            if context.nmap_default_scripts:
                command.append("-sC")
            command.extend(["-oA", str(output_base), host])
            tasks.append(
                CommandTask(
                    f"nmap service enrichment:{host}",
                    command,
                    log_file=dirs["logs"] / f"nmap_{safe_name(host)}.log",
                    expected_outputs=tuple(
                        output_base.with_suffix(suffix)
                        for suffix in (".nmap", ".xml", ".gnmap")
                    ),
                )
            )
        if not by_host:
            results.append(
                not_applicable_result(
                    "nmap service enrichment",
                    "nmap",
                    "no scope-approved open ports were discovered",
                )
            )

    katana_json = dirs["katana"] / "endpoints.jsonl"
    if "katana" in modules and live_urls and context.katana_depth > 0:
        scope_file = dirs["katana"] / "scope_regex.txt"
        patterns = [
            rf"^https?://(?:[^/?#]+\.)?{re.escape(domain)}"
            rf"(?::\d+)?(?:[/?#]|$)"
            for domain in context.scope.domains
        ]
        for url in live_urls:
            parsed = urllib.parse.urlsplit(url)
            if parsed.hostname and context.scope.ip_allowed(parsed.hostname):
                patterns.append(
                    rf"^https?://\[?{re.escape(parsed.hostname)}\]?"
                    rf"(?::\d+)?(?:[/?#]|$)"
                )
        write_lines(scope_file, patterns)
        command = [
            "katana",
            "-list",
            str(discovery.alive_urls_file),
            "-depth",
            str(max(1, context.katana_depth)),
            "-js-crawl",
            "-known-files",
            "all",
            "-crawl-scope",
            str(scope_file),
            "-concurrency",
            str(max(1, args.katana_concurrency)),
            "-parallelism",
            str(max(1, min(args.katana_concurrency, 10))),
            "-rate-limit",
            str(max(1, args.katana_rate)),
            "-json",
            "-silent",
            "-no-color",
            "-disable-update-check",
            "-output",
            str(katana_json),
        ]
        if args.katana_headless:
            command.extend(["-headless", "-xhr-extraction"])
        tasks.append(
            CommandTask(
                "katana scoped web crawl",
                command,
                log_file=dirs["logs"] / "katana.log",
                expected_outputs=(katana_json,),
            )
        )
    elif "katana" in modules:
        results.append(
            not_applicable_result(
                "katana scoped web crawl",
                "katana",
                "no live web targets were discovered or crawl depth is zero",
            )
        )

    tls_targets = build_tls_targets(discovery.port_map, live_urls)
    tlsx_targets_file = dirs["tlsx"] / "targets.txt"
    write_lines(tlsx_targets_file, tls_targets)
    tlsx_json = dirs["tlsx"] / "inventory.jsonl"
    if "tlsx" in modules and tlsx_targets_file.stat().st_size:
        tasks.append(
            CommandTask(
                "tlsx certificate and TLS inventory",
                [
                    "tlsx",
                    "-list",
                    str(tlsx_targets_file),
                    "-json",
                    "-silent",
                    "-no-color",
                    "-concurrency",
                    str(max(1, args.tlsx_concurrency)),
                    "-disable-update-check",
                    "-output",
                    str(tlsx_json),
                ],
                log_file=dirs["logs"] / "tlsx.log",
                expected_outputs=(tlsx_json,),
            )
        )
    elif "tlsx" in modules:
        results.append(
            not_applicable_result(
                "tlsx certificate and TLS inventory",
                "tlsx",
                "no TLS services were discovered",
            )
        )

    if "wafw00f" in modules:
        for index, url in enumerate(
            live_urls[: max(0, args.waf_max_targets)],
            start=1,
        ):
            tasks.append(
                CommandTask(
                    f"wafw00f:{url}",
                    ["wafw00f", url],
                    stdout_file=(
                        dirs["wafw00f"]
                        / f"{index:04d}_{safe_name(url)}.txt"
                    ),
                    log_file=dirs["logs"] / f"wafw00f_{index:04d}.log",
                )
            )
        if not live_urls:
            results.append(
                not_applicable_result(
                    "wafw00f detection",
                    "wafw00f",
                    "no live web targets were discovered",
                )
            )

    console(f"[+] Phase 4: running {len(tasks)} enrichment tasks")
    results.extend(
        run_parallel(
            tasks,
            max(1, min(context.workers, args.nmap_workers)),
            context.dry_run,
        )
    )

    tls_records = parse_tlsx(tlsx_json, context.scope)
    certificate_names = extract_tls_names(tls_records, context.scope)
    new_certificate_names = sorted(
        set(certificate_names) - set(dns.validated_domains)
    )
    certificate_names_file = dirs["tlsx"] / "certificate_names.txt"
    write_lines(certificate_names_file, certificate_names)
    certificate_httpx_json = dirs["httpx"] / "certificate_names.jsonl"

    if new_certificate_names:
        candidates_file = dirs["tlsx"] / "new_certificate_names.txt"
        write_lines(candidates_file, new_certificate_names)
        certificate_validated = new_certificate_names
        if "dnsx" in modules:
            certificate_dns_json = (
                dirs["tlsx"] / "certificate_names_dns.jsonl"
            )
            task = CommandTask(
                "dnsx certificate SAN validation",
                [
                    "dnsx",
                    "-list",
                    str(candidates_file),
                    "-auto-wildcard",
                    "-json",
                    "-omit-raw",
                    "-silent",
                    "-disable-update-check",
                    "-output",
                    str(certificate_dns_json),
                ],
                log_file=dirs["logs"] / "dnsx_certificate_names.log",
                expected_outputs=(certificate_dns_json,),
            )
            dns_results = run_parallel([task], 1, context.dry_run)
            results.extend(dns_results)
            parsed_names, _ = parse_dnsx(
                certificate_dns_json,
                context.scope,
            )
            if dns_results[0].status == "ok":
                certificate_validated = parsed_names

        validated_subdomains = sorted(
            (set(validated_subdomains) | set(certificate_validated))
            - set(context.domains)
        )
        write_lines(
            dirs["subdomains"] / "validated_subdomains.txt",
            validated_subdomains,
        )
        all_targets = unique(
            [*context.targets, *context.domains, *validated_subdomains]
        )
        write_lines(dns.all_targets_file, all_targets)

        if "httpx" in modules and certificate_validated:
            input_file = dirs["httpx"] / "certificate_names.txt"
            write_lines(input_file, certificate_validated)
            task = CommandTask(
                "httpx certificate SAN probing",
                [
                    args.httpx_command,
                    "-list",
                    str(input_file),
                    "-silent",
                    "-json",
                    "-include-response-header",
                    "-no-color",
                    "-ports",
                    args.httpx_web_ports,
                    "-threads",
                    str(max(1, args.httpx_threads)),
                    "-status-code",
                    "-title",
                    "-tech-detect",
                    "-ip",
                    "-disable-update-check",
                    "-output",
                    str(certificate_httpx_json),
                ],
                log_file=dirs["logs"] / "httpx_certificate_names.log",
                expected_outputs=(certificate_httpx_json,),
            )
            results.extend(run_parallel([task], 1, context.dry_run))
            live_urls, live_records = merge_httpx_outputs(
                (
                    discovery.httpx_json,
                    discovery.service_httpx_json,
                    certificate_httpx_json,
                ),
                context.scope,
            )
            write_lines(discovery.alive_urls_file, live_urls)

    web_targets = build_web_targets(discovery.port_map, live_urls)
    write_lines(discovery.web_targets_file, web_targets)
    katana_endpoints, _ = parse_katana(katana_json, context.scope)
    historical_urls = collect_plain_urls(
        enumeration.gau_sources,
        context.scope,
    )
    endpoints = unique([*live_urls, *historical_urls, *katana_endpoints])
    endpoints_file = dirs["katana"] / "all_endpoints.txt"
    write_lines(endpoints_file, endpoints)

    return EnrichmentOutput(
        tuple(results),
        tuple(validated_subdomains),
        tuple(all_targets),
        tuple(live_urls),
        tuple(live_records),
        tuple(web_targets),
        discovery.web_targets_file,
        tuple(tls_targets),
        tuple(tls_records),
        tlsx_json,
        tuple(certificate_names),
        certificate_names_file,
        tuple(katana_endpoints),
        tuple(endpoints),
        endpoints_file,
    )
