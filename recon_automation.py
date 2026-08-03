#!/usr/bin/env python3
"""CLI orchestrator for authorized external reconnaissance.

Execution logic lives in ``recon_core.phases``.  This entry point validates
authorization inputs, creates an immutable context, sequences the phases, and
finalizes reports and healthy-run state.
"""

from __future__ import annotations

import json
import subprocess  # Re-exported for compatibility with existing test harnesses.
import sys
import uuid
from datetime import datetime
from pathlib import Path
from typing import Sequence

from tool_installer import (
    augment_process_path,
    preflight_and_optionally_install,
    resolved_tool_command,
)
from recon_core import (
    build_posture_assessments,
    build_run_directory,
    classify_run_health,
    normalize_client_name,
    parse_gitleaks_reports,
    parse_testssl_reports,
    parse_zap_reports,
    query_rdap,
    write_consolidated_reports,
)
from recon_core.alerts import post_json, send_alerts
from recon_core.artifacts import (
    TLS_PORTS,
    WEB_PORTS,
    build_host_port_targets,
    build_tls_targets,
    build_web_targets,
    collect_plain_urls,
    collect_subdomains,
    concatenate_files,
    extract_tls_names,
    filter_scoped_port_map,
    find_eyewitness_report,
    host_for_url,
    is_network,
    merge_httpx_outputs,
    naabu_port_arguments,
    parse_dnsx,
    parse_httpx,
    parse_katana,
    parse_naabu,
    parse_nuclei,
    parse_tlsx,
    read_jsonl,
    read_targets,
    safe_name,
    split_host_port,
    unique,
    write_lines,
    write_port_outputs,
)
from recon_core.cli import (
    BALANCED_MODULES,
    DEFAULT_REQUIREMENTS_FILE,
    MODULE_NAMES,
    PASSIVE_MODULES,
    PROFILES,
    ScanProfile,
    build_parser,
    load_module_names,
    require_client_name,
    require_input_path,
    require_output_root,
    resolve_modules,
)
from recon_core.context import RunContext
from recon_core.execution import (
    CommandResult,
    CommandTask,
    command_available,
    configure_execution,
    console,
    display_command,
    not_applicable_result,
    run_parallel,
)
from recon_core.execution import run_task as _core_run_task
from recon_core.html_report import relative_link, render_report
from recon_core.phases import (
    authorize_resolved_ip_targets,
    run_discovery_phase,
    run_dns_phase,
    run_derived_target_enumeration,
    run_enrichment_phase,
    run_enumeration_phase,
    run_validation_phase,
)
from recon_core.scope import (
    Scope,
    apply_network_exclusions,
    build_scope,
    filter_scoped_domains,
    normalize_domain,
    parse_network,
    validate_network_sizes,
)
from recon_core.state import (
    build_observations,
    compare_observations,
    initialize_state_database,
    previous_observations,
    save_state_run,
    scan_fingerprint,
    scope_fingerprint,
)
from recon_core.tooling import VERSION_FLAGS, collect_tool_manifest


DEFAULT_TASK_TIMEOUT = 900
DEFAULT_TASK_RETRIES = 0
SEVERITIES = ("critical", "high", "medium", "low", "info", "unknown")

ARTIFACT_DIRECTORIES = (
    "sslscan",
    "dns",
    "cloud",
    "harvester",
    "subdomains",
    "amass",
    "asnmap",
    "uncover",
    "gau",
    "dnsx",
    "puredns",
    "rdap",
    "email",
    "httpx",
    "naabu",
    "nmap",
    "ports",
    "katana",
    "tlsx",
    "testssl",
    "wafw00f",
    "zap",
    "ffuf",
    "nuclei",
    "takeover",
    "secrets",
    "gitleaks",
    "eyewitness",
    "manifests",
    "logs",
)


def run_task(
    task: CommandTask,
    dry_run: bool = False,
    printer=console,
) -> CommandResult:
    """Compatibility wrapper around the shared task runner.

    Passing this module's availability function preserves the historical
    extension/mocking surface while all production phases use the core runner.
    """

    return _core_run_task(
        task,
        dry_run,
        printer,
        availability_check=command_available,
    )


def _load_authorized_scope(args) -> tuple[
    str,
    Path,
    list[str],
    list[str],
    Scope,
]:
    """Resolve interactive inputs and enforce explicit scope exclusions."""

    client_name = require_client_name(args.client_name)
    output_root = require_output_root(args.output_dir)
    domain_file = require_input_path(
        args.domain_file,
        "Enter path to Domain file: ",
    )
    raw_targets: list[str] = []
    if args.cidr_file is not None:
        cidr_file = require_input_path(
            args.cidr_file,
            "Enter path to CIDR/IP file: ",
        )
        raw_targets = read_targets(cidr_file)
    domains = unique(
        normalize_domain(value) for value in read_targets(domain_file)
    )
    if not raw_targets and not domains:
        raise ValueError("Both input files are empty.")
    if not raw_targets:
        console(
            "[!] Domain-only mode: resolved A/AAAA addresses will be "
            "inventoried and require explicit authorization before they "
            "become direct IP scan targets."
        )

    exclusions: list[str] = []
    if args.exclude_file:
        exclusions = read_targets(args.exclude_file.expanduser().resolve())
    scope = build_scope(domains, raw_targets, exclusions)
    targets = apply_network_exclusions(
        raw_targets,
        scope.excluded_networks,
    )
    domains = [
        domain
        for domain in domains
        if not any(
            domain == blocked or domain.endswith(f".{blocked}")
            for blocked in scope.excluded_domains
        )
    ]
    invalid_targets = [
        value for value in raw_targets if not parse_network(value)
    ]
    if invalid_targets:
        raise ValueError(
            "CIDR/IP input contains invalid network targets: "
            + ", ".join(invalid_targets[:10])
        )
    network_errors = validate_network_sizes(
        targets,
        max(1, args.max_cidr_hosts),
        args.allow_large_cidr,
    )
    if network_errors:
        raise ValueError(
            "Scope safety check refused oversized network input: "
            + "; ".join(network_errors)
            + ". Use --allow-large-cidr only when the complete range "
            "is authorized."
        )
    if not targets and not domains:
        raise ValueError("Scope exclusions removed every input target.")
    return client_name, output_root, domains, targets, scope


def _resolve_profile(args) -> tuple[
    ScanProfile,
    frozenset[str],
    str,
    int,
    int,
    int,
    bool,
]:
    """Resolve profile settings and explicit CLI overrides."""

    profile = PROFILES[args.profile]
    disabled_modules = list(args.disable_module)
    if args.no_eyewitness:
        disabled_modules.append("eyewitness")
    if args.no_nuclei:
        disabled_modules.extend(("nuclei", "takeover"))
    modules = resolve_modules(
        profile,
        args.enable_module,
        disabled_modules,
    )
    naabu_ports = args.ports or profile.ports
    naabu_rate = args.naabu_rate or profile.naabu_rate
    nuclei_rate = args.nuclei_rate or profile.nuclei_rate
    katana_depth = (
        args.katana_depth
        if args.katana_depth is not None
        else profile.katana_depth
    )
    nmap_default_scripts = profile.nmap_default_scripts
    if args.nmap_scripts:
        nmap_default_scripts = args.nmap_scripts == "default"
    return (
        profile,
        modules,
        naabu_ports,
        naabu_rate,
        nuclei_rate,
        katana_depth,
        nmap_default_scripts,
    )


def _confirmed(answer: str) -> bool:
    """Return whether an interactive authorization answer is affirmative."""

    return answer.strip().lower() in {"y", "yes"}


def resolve_discovered_subdomain_policy(
    args,
    context: RunContext,
    enumeration,
    *,
    input_function=None,
    interactive: bool | None = None,
) -> str:
    """Resolve whether discovered names may enter DNS and active phases."""

    requested = args.discovered_subdomains
    if requested != "ask":
        return requested
    discovered = sorted(
        set(enumeration.subdomains) - set(context.domains)
    )
    if not discovered:
        console(
            "[i] No additional subdomains were discovered; exact domain-file "
            "scope remains active."
        )
        return "report-only"
    if args.dry_run:
        console(
            "[i] Dry run: discovered subdomains default to report-only. "
            "Use --discovered-subdomains scan to preview their inclusion."
        )
        return "report-only"
    if interactive is None:
        interactive = sys.stdin.isatty()
    if not interactive:
        console(
            f"[i] Noninteractive run: {len(discovered)} discovered "
            "subdomain(s) remain report-only. Use --discovered-subdomains "
            "scan to authorize DNS mapping and active hostname scans."
        )
        return "report-only"
    input_function = input_function or input
    console(
        f"[?] Passive enumeration found {len(discovered)} additional "
        "in-scope subdomain(s)."
    )
    answer = input_function(
        "Resolve/map them and include them in active hostname scans? "
        "Hostname scans connect to their resolved infrastructure. [y/N]: "
    )
    return "scan" if _confirmed(answer) else "report-only"


def resolve_resolved_ip_policy(
    args,
    context: RunContext,
    dns,
    *,
    input_function=None,
    interactive: bool | None = None,
) -> str:
    """Resolve consent for direct scanning of DNS-derived IP literals."""

    requested = args.resolved_ip_targets
    if requested != "ask":
        return requested
    candidates = (
        dns.missing_ip_addresses
        if context.scope.networks
        else dns.eligible_ip_addresses
    )
    if not candidates:
        return "report-only"
    if args.dry_run:
        console(
            "[i] Dry run: DNS-derived IPs default to report-only. Use "
            "--resolved-ip-targets scan to preview direct-IP inclusion."
        )
        return "report-only"
    if interactive is None:
        interactive = sys.stdin.isatty()
    if not interactive:
        console(
            f"[i] Noninteractive run: {len(candidates)} DNS-derived IP "
            "address(es) remain report-only. Use --resolved-ip-targets "
            "scan to authorize direct IP scans."
        )
        return "report-only"
    input_function = input_function or input
    source_description = (
        "not present in the supplied IP/CIDR list"
        if context.scope.networks
        else "derived while no IP/CIDR list was supplied"
    )
    console(
        f"[?] DNS mapping found {len(candidates)} eligible IP address(es) "
        f"{source_description}."
    )
    answer = input_function(
        "Add these IP literals to downstream ASN/SSL/port/service scans? "
        "[y/N]: "
    )
    return "scan" if _confirmed(answer) else "report-only"


def _prepare_tools(args, modules: frozenset[str]) -> str:
    """Run dependency preflight and resolve configurable executables."""

    requirements_file = args.requirements_file.expanduser().resolve()
    augment_process_path()
    if not args.skip_tool_check:
        command_overrides = {}
        if args.httpx_command != "httpx":
            command_overrides["httpx"] = args.httpx_command
        if args.eyewitness_command != "eyewitness":
            command_overrides["eyewitness"] = args.eyewitness_command
        if args.testssl_command != "testssl.sh":
            command_overrides["testssl"] = args.testssl_command
        if args.zap_command != "zap-baseline.py":
            command_overrides["zap"] = args.zap_command
        preflight_and_optionally_install(
            requirements_file,
            modules=(
                None if args.tool_check_scope == "all" else modules
            ),
            install_requested=args.install_missing and not args.dry_run,
            prompt_allowed=(
                not args.no_install_prompt
                and not args.dry_run
                and sys.stdin.isatty()
            ),
            dry_run=args.dry_run,
            overrides=command_overrides,
            printer=console,
        )

    cloud_enum_command = "cloud_enum"
    if not args.skip_tool_check:
        if args.httpx_command == "httpx":
            args.httpx_command = resolved_tool_command(
                requirements_file,
                "httpx",
                "__projectdiscovery_httpx_not_installed__",
            )
        if args.eyewitness_command == "eyewitness":
            args.eyewitness_command = resolved_tool_command(
                requirements_file,
                "eyewitness",
                "eyewitness",
            )
        if args.testssl_command == "testssl.sh":
            args.testssl_command = resolved_tool_command(
                requirements_file,
                "testssl",
                "testssl.sh",
            )
        if args.zap_command == "zap-baseline.py":
            args.zap_command = resolved_tool_command(
                requirements_file,
                "zap",
                "zap-baseline.py",
            )
        cloud_enum_command = resolved_tool_command(
            requirements_file,
            "cloud_enum",
            "cloud_enum",
        )
    return cloud_enum_command


def _scan_settings(
    args,
    client_name: str,
    nmap_default_scripts: bool,
    subdomain_policy: str | None = None,
    resolved_ip_policy: str | None = None,
) -> dict:
    """Return settings that materially affect state comparison."""

    return {
        "client": client_name,
        "httpx_web_ports": args.httpx_web_ports,
        "nmap_default_scripts": nmap_default_scripts,
        "katana_headless": args.katana_headless,
        "nuclei_severity": args.severity,
        "nuclei_templates": sorted(args.nuclei_template),
        "nuclei_exclude_tags": (
            ""
            if args.allow_intrusive_nuclei
            else args.nuclei_exclude_tags
        ),
        "allow_intrusive_nuclei": args.allow_intrusive_nuclei,
        "max_nuclei_targets": args.max_nuclei_targets,
        "ffuf_wordlist": str(args.ffuf_wordlist or ""),
        "ffuf_max_hosts": args.ffuf_max_hosts,
        "dkim_selectors": sorted(args.dkim_selector),
        "task_timeout": DEFAULT_TASK_TIMEOUT,
        "task_retries": DEFAULT_TASK_RETRIES,
        "waf_max_targets": args.waf_max_targets,
        "testssl_max_targets": args.testssl_max_targets,
        "zap_max_targets": args.zap_max_targets,
        "zap_minutes": args.zap_minutes,
        "puredns_resolvers": str(args.puredns_resolvers or ""),
        "puredns_trusted_resolvers": str(
            args.puredns_trusted_resolvers or ""
        ),
        "local_repo_file": str(args.local_repo_file or ""),
        "rdap_endpoint": args.rdap_endpoint,
        "rdap_max_targets": args.rdap_max_targets,
        "rdap_timeout": args.rdap_timeout,
        "discovered_subdomains": (
            subdomain_policy or args.discovered_subdomains
        ),
        "resolved_ip_targets": (
            resolved_ip_policy or args.resolved_ip_targets
        ),
    }


def _create_run_directories(base_dir: Path) -> dict[str, Path]:
    """Create the stable raw-evidence directory contract."""

    dirs = {
        name: base_dir / name for name in ARTIFACT_DIRECTORIES
    }
    for directory in dirs.values():
        directory.mkdir(parents=True, exist_ok=True)
    return dirs


def main(argv: Sequence[str] | None = None) -> int:
    """Run one authorized assessment and return a health-based exit code."""

    global DEFAULT_TASK_RETRIES, DEFAULT_TASK_TIMEOUT

    args = build_parser().parse_args(argv)
    DEFAULT_TASK_TIMEOUT = max(1, args.task_timeout)
    DEFAULT_TASK_RETRIES = max(0, args.task_retries)
    configure_execution(
        DEFAULT_TASK_TIMEOUT,
        DEFAULT_TASK_RETRIES,
    )
    try:
        (
            client_name,
            output_root,
            domains,
            targets,
            scope,
        ) = _load_authorized_scope(args)
    except (EOFError, FileNotFoundError, OSError, ValueError) as exc:
        console(f"[-] {exc}")
        return 2

    (
        profile,
        modules,
        naabu_ports,
        naabu_rate,
        nuclei_rate,
        katana_depth,
        nmap_default_scripts,
    ) = _resolve_profile(args)
    if not scope.networks and domains and "dnsx" not in modules:
        modules = frozenset({*modules, "dnsx"})
        console(
            "[i] Domain-only mode enabled dnsx to build the required "
            "subdomain-to-IP inventory."
        )
    try:
        cloud_enum_command = _prepare_tools(args, modules)
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        console(f"[-] Unable to run tool preflight: {exc}")
        console(
            "[i] Use --skip-tool-check only if dependencies are "
            "managed separately."
        )
        return 2

    started_at = datetime.now().astimezone()
    timestamp = started_at.strftime("%Y%m%d_%H%M%S_%f")
    state_fingerprint = scan_fingerprint(
        scope,
        profile.name,
        modules,
        naabu_ports,
        katana_depth,
        _scan_settings(args, client_name, nmap_default_scripts),
    )
    run_nonce = uuid.uuid4().hex[:8]
    run_id = f"{timestamp}_{state_fingerprint[:12]}_{run_nonce}"
    try:
        base_dir = build_run_directory(
            output_root,
            client_name,
            started_at,
            state_fingerprint,
        )
        dirs = _create_run_directories(base_dir)
    except OSError as exc:
        console(f"[-] Unable to create run directory: {exc}")
        return 2

    client_manifest = {
        "client_name": client_name,
        "client_directory": normalize_client_name(client_name),
        "run_id": run_id,
        "started_at": started_at.isoformat(),
        "scope_fingerprint": state_fingerprint,
    }
    client_manifest_file = dirs["manifests"] / "client.json"
    client_manifest_file.write_text(
        json.dumps(client_manifest, indent=2),
        encoding="utf-8",
    )
    console(
        "[+] Authorized-use reminder: scan only assets you have "
        "permission to test."
    )
    console(f"[+] Output directory: {base_dir}")
    console(
        f"[+] Profile: {profile.name}; modules: "
        f"{', '.join(sorted(modules))}"
    )
    if not args.dry_run:
        send_alerts(
            f"Recon started ({profile.name}): {len(domains)} domains, "
            f"{len(targets)} IP/CIDR targets.",
            args.slack_webhook,
            args.telegram_bot_token,
            args.telegram_chat_id,
        )

    context = RunContext.create(
        args=args,
        scope=scope,
        profile_name=profile.name,
        modules=modules,
        domains=domains,
        targets=targets,
        dirs=dirs,
        cloud_enum_command=cloud_enum_command,
        naabu_ports=naabu_ports,
        naabu_rate=naabu_rate,
        nuclei_rate=nuclei_rate,
        katana_depth=katana_depth,
        nmap_default_scripts=nmap_default_scripts,
        task_retries=DEFAULT_TASK_RETRIES,
    )
    enumeration = run_enumeration_phase(context)
    subdomain_policy = resolve_discovered_subdomain_policy(
        args,
        context,
        enumeration,
    )
    dns_context = context.with_subdomain_authorization(
        subdomain_policy == "scan"
    )
    dns = run_dns_phase(dns_context, enumeration)
    resolved_ip_policy = resolve_resolved_ip_policy(
        args,
        dns_context,
        dns,
    )
    dns = authorize_resolved_ip_targets(
        dns_context,
        dns,
        resolved_ip_policy == "scan",
    )
    active_context = dns_context.with_active_targets(
        list(dns.active_network_targets)
    )
    state_fingerprint = scan_fingerprint(
        dns_context.scope,
        profile.name,
        modules,
        naabu_ports,
        katana_depth,
        _scan_settings(
            args,
            client_name,
            nmap_default_scripts,
            subdomain_policy,
            resolved_ip_policy,
        ),
    )
    run_id = f"{timestamp}_{state_fingerprint[:12]}_{run_nonce}"
    authorization_manifest_file = (
        dirs["manifests"] / "scope_authorization.json"
    )
    authorization_manifest_file.write_text(
        json.dumps(
            {
                "requested_discovered_subdomains": (
                    args.discovered_subdomains
                ),
                "effective_discovered_subdomains": subdomain_policy,
                "discovered_subdomain_count": len(
                    set(enumeration.subdomains) - set(context.domains)
                ),
                "requested_resolved_ip_targets": (
                    args.resolved_ip_targets
                ),
                "effective_resolved_ip_targets": resolved_ip_policy,
                "resolved_ip_candidate_count": (
                    len(dns.missing_ip_addresses)
                    if dns_context.scope.networks
                    else len(dns.eligible_ip_addresses)
                ),
                "promoted_ip_targets": list(dns.derived_ip_targets),
            },
            indent=2,
        ),
        encoding="utf-8",
    )
    client_manifest.update(
        {
            "run_id": run_id,
            "scope_fingerprint": state_fingerprint,
            "discovered_subdomains": subdomain_policy,
            "resolved_ip_targets": resolved_ip_policy,
        }
    )
    client_manifest_file.write_text(
        json.dumps(client_manifest, indent=2),
        encoding="utf-8",
    )
    derived_enumeration_results = run_derived_target_enumeration(
        active_context,
        list(dns.derived_ip_targets),
        enumeration,
    )
    discovery = run_discovery_phase(active_context, dns)
    enrichment = run_enrichment_phase(
        active_context,
        enumeration,
        dns,
        discovery,
    )
    validation = run_validation_phase(
        active_context,
        enrichment,
    )
    results = [
        *enumeration.results,
        *dns.results,
        *derived_enumeration_results,
        *discovery.results,
        *enrichment.results,
        *validation.results,
    ]

    finished_at = datetime.now().astimezone()
    tool_manifest_file = dirs["manifests"] / "tools.json"
    tool_manifest = collect_tool_manifest(
        results,
        tool_manifest_file,
        args.dry_run,
    )
    run_health = classify_run_health(results, args.dry_run)
    email_records = read_jsonl(dns.email_dns_json)
    posture_enabled: set[str] = set()
    if not args.dry_run:
        if "dnsx" in modules and any(
            result.name == "dnsx record enrichment"
            and result.status == "ok"
            for result in results
        ):
            posture_enabled.add("dns")
        if "email" in modules and any(
            result.name.startswith("email DNS posture")
            and result.status == "ok"
            for result in results
        ):
            posture_enabled.add("email")
        if "httpx" in modules and enrichment.live_records:
            posture_enabled.add("web")
        if "tlsx" in modules and enrichment.tls_records:
            posture_enabled.add("tls")
    posture_assessments = build_posture_assessments(
        domains,
        dns.dns_records,
        email_records,
        enrichment.live_records,
        enrichment.tls_records,
        args.dkim_selector,
        posture_enabled,
    )

    observations = build_observations(
        domains,
        active_context.targets,
        enrichment.validated_subdomains,
        enrichment.live_urls,
        enrichment.endpoints,
        discovery.port_map,
        validation.findings,
        enrichment.tls_records,
    )
    previous_run = None
    changes: dict[str, dict[str, list[str]]] = {}
    if not args.no_state and run_health == "SUCCESS":
        connection = initialize_state_database(
            args.state_db.expanduser().resolve()
        )
        try:
            previous_run, previous_snapshot = previous_observations(
                connection,
                state_fingerprint,
                profile.name,
            )
            if previous_run:
                changes = compare_observations(
                    previous_snapshot,
                    observations,
                )
            save_state_run(
                connection,
                run_id,
                state_fingerprint,
                started_at,
                finished_at,
                profile.name,
                base_dir,
                observations,
            )
        finally:
            connection.close()
    elif not args.no_state and not args.dry_run:
        console(
            f"[!] Run health is {run_health}; state was not compared "
            "or saved to avoid false change/removal alerts."
        )

    report_path = base_dir / "report.html"
    artifacts = {
        "All targets": dns.all_targets_file,
        "All subdomains": enumeration.all_subdomains_file,
        "ASN and ownership mapping": enumeration.asnmap_combined,
        "Passive internet intelligence": enumeration.uncover_combined,
        "Validated subdomains": (
            dirs["subdomains"] / "validated_subdomains.txt"
        ),
        "DNS records": dns.dns_records_json,
        "Subdomain to IP mapping": dns.domain_ip_mapping_file,
        "Scope authorization decisions": authorization_manifest_file,
        "Resolved IP addresses": dns.resolved_ip_file,
        "IPs missing from supplied CIDR": dns.missing_ip_file,
        "RDAP ownership evidence": dirs["rdap"],
        "PureDNS validation": dns.puredns_output,
        "Email DNS posture": dns.email_dns_json,
        "Live URLs": discovery.alive_urls_file,
        "Naabu JSONL": discovery.naabu_json,
        "Open ports": discovery.open_ports_file,
        "Web endpoints": enrichment.endpoints_file,
        "TLS inventory": enrichment.tlsx_json,
        "testssl.sh results": dirs["testssl"],
        "Certificate SAN names": enrichment.certificate_names_file,
        "Nuclei JSONL": validation.nuclei_json,
        "Takeover JSONL": validation.takeover_json,
        "ZAP baseline results": dirs["zap"],
        "Gitleaks results": dirs["gitleaks"],
        "Tool manifest": tool_manifest_file,
    }
    if validation.eyewitness_html:
        artifacts["EyeWitness report"] = validation.eyewitness_html

    payload = {
        "schema_version": 1,
        "tool": "External Recon Tool",
        "client": {
            "name": client_name,
            "directory_name": normalize_client_name(client_name),
        },
        "run": {
            "id": run_id,
            "health": run_health,
            "started_at": started_at.isoformat(),
            "finished_at": finished_at.isoformat(),
            "duration_seconds": round(
                (finished_at - started_at).total_seconds(),
                3,
            ),
            "output_directory": str(base_dir),
            "dry_run": args.dry_run,
        },
        "configuration": {
            "profile": profile.name,
            "modules": sorted(modules),
            "ports": naabu_ports,
            "task_timeout_seconds": DEFAULT_TASK_TIMEOUT,
            "task_retries": DEFAULT_TASK_RETRIES,
            "katana_depth": katana_depth,
            "nuclei_severity": args.severity,
            "nuclei_templates": sorted(args.nuclei_template),
            "nuclei_exclude_tags": (
                ""
                if args.allow_intrusive_nuclei
                else args.nuclei_exclude_tags
            ),
            "rdap_endpoint": (
                args.rdap_endpoint if "rdap" in modules else ""
            ),
            "rdap_max_targets": args.rdap_max_targets,
            "rdap_timeout_seconds": args.rdap_timeout,
            "discovered_subdomains": subdomain_policy,
            "resolved_ip_targets": resolved_ip_policy,
        },
        "scope": {
            "domains": list(active_context.scope.domains),
            "allow_discovered_subdomains": (
                active_context.scope.allow_subdomains
            ),
            "networks": [
                str(network) for network in scope.networks
            ],
            "effective_active_networks": [
                str(network)
                for network in active_context.scope.networks
            ],
            "excluded_domains": list(scope.excluded_domains),
            "excluded_networks": [
                str(network) for network in scope.excluded_networks
            ],
            "fingerprint": state_fingerprint,
            "rejected_services": list(discovery.rejected_services),
            "domain_ip_mapping": {
                domain: list(addresses)
                for domain, addresses in dns.domain_ip_mapping.items()
            },
            "resolved_ip_addresses": list(
                dns.resolved_ip_addresses
            ),
            "missing_ip_addresses": list(
                dns.missing_ip_addresses
            ),
            "derived_ip_targets": list(dns.derived_ip_targets),
        },
        "summary": {
            "seed_domains": len(domains),
            "seed_targets": len(targets),
            "resolved_ip_addresses": len(
                dns.resolved_ip_addresses
            ),
            "missing_ip_addresses": len(
                dns.missing_ip_addresses
            ),
            "derived_ip_targets": len(dns.derived_ip_targets),
            "validated_subdomains": len(
                enrichment.validated_subdomains
            ),
            "live_urls": len(enrichment.live_urls),
            "open_services": sum(
                len(hosts)
                for hosts in discovery.port_map.values()
            ),
            "endpoints": len(enrichment.endpoints),
            "tls_services": len(enrichment.tls_records),
            "security_findings": len(validation.findings),
            "rdap_records": len(enumeration.rdap_summaries),
        },
        "open_services": {
            str(port): sorted(hosts)
            for port, hosts in sorted(discovery.port_map.items())
        },
        "rdap": list(enumeration.rdap_summaries),
        "commands": [
            {
                "name": result.name,
                "module": result.module,
                "command": result.command,
                "returncode": result.returncode,
                "duration_seconds": round(result.duration, 3),
                "status": result.status,
                "detail": result.detail,
                "attempts": result.attempts,
            }
            for result in results
        ],
        "tool_manifest": tool_manifest,
        "previous_run": previous_run,
        "changes": changes,
    }
    report_artifacts = write_consolidated_reports(
        base_dir,
        payload,
        validation.findings,
        posture_assessments,
    )
    artifacts.update(report_artifacts)
    client_manifest.update(
        {
            "finished_at": finished_at.isoformat(),
            "run_health": run_health,
            "report": str(report_path),
        }
    )
    client_manifest_file.write_text(
        json.dumps(client_manifest, indent=2),
        encoding="utf-8",
    )
    render_report(
        report_path,
        started_at,
        finished_at,
        profile.name,
        modules,
        {
            "domains": len(domains),
            "targets": len(targets),
            "subdomains": len(enumeration.subdomains),
            "resolved_ips": len(dns.resolved_ip_addresses),
            "missing_ips": len(dns.missing_ip_addresses),
            "derived_ips": len(dns.derived_ip_targets),
            "live_urls": len(enrichment.live_urls),
        },
        enrichment.live_records,
        discovery.port_map,
        validation.severity_counts,
        validation.findings,
        dns.dns_records,
        enrichment.endpoints,
        enrichment.tls_records,
        changes,
        previous_run,
        results,
        artifacts,
        client_name,
        run_health,
        posture_assessments,
    )

    failed = sum(
        result.status in {
            "failed",
            "timed-out",
            "invalid-output",
        }
        for result in results
    )
    skipped = sum(
        result.status == "skipped" for result in results
    )
    alert_message = (
        f"Recon completed with {run_health} health ({profile.name}) in "
        f"{(finished_at - started_at).total_seconds():.0f}s. "
        f"Targets: {len(enrichment.all_targets)}, live URLs: "
        f"{len(enrichment.live_urls)}, open services: "
        f"{sum(len(hosts) for hosts in discovery.port_map.values())}, "
        "Nuclei critical/high: "
        f"{validation.severity_counts['critical']}/"
        f"{validation.severity_counts['high']}, "
        f"new change groups: {len(changes)}, "
        f"failed/skipped tasks: {failed}/{skipped}. "
        f"Report: {report_path}"
    )
    if not args.dry_run:
        send_alerts(
            alert_message,
            args.slack_webhook,
            args.telegram_bot_token,
            args.telegram_chat_id,
        )
    console("\n[+] Recon automation completed.")
    console(f"[+] Run health: {run_health}")
    console(f"[+] HTML report: {report_path}")
    console(f"[+] JSON report: {report_artifacts['JSON report']}")
    console(f"[+] CSV report: {report_artifacts['CSV report']}")
    console(f"[+] SARIF report: {report_artifacts['SARIF report']}")
    if skipped:
        console(
            f"[!] {skipped} task(s) were skipped because commands "
            "were unavailable."
        )
    if failed:
        console(
            f"[!] {failed} task(s) failed; inspect {dirs['logs']}."
        )
    if run_health == "PARTIAL":
        return 3
    if run_health == "FAILED":
        return 4
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
