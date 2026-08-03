"""Phase 2: DNS validation, record enrichment, and email DNS evidence."""

from __future__ import annotations

from dataclasses import dataclass, replace
from pathlib import Path
from types import MappingProxyType
from typing import Mapping

from ..artifacts import (
    extract_domain_ip_mapping,
    parse_dnsx,
    read_targets,
    unique,
    write_domain_ip_inventory,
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
from ..scope import filter_scoped_domains
from .enumeration import EnumerationOutput


@dataclass(frozen=True)
class DnsOutput:
    """Artifacts and normalized data produced by DNS processing."""

    results: tuple[CommandResult, ...]
    dns_records: tuple[dict, ...]
    validated_domains: tuple[str, ...]
    validated_subdomains: tuple[str, ...]
    all_targets: tuple[str, ...]
    all_targets_file: Path
    dns_records_json: Path
    email_dns_json: Path
    puredns_output: Path
    domain_ip_mapping: Mapping[str, tuple[str, ...]]
    resolved_ip_addresses: tuple[str, ...]
    eligible_ip_addresses: tuple[str, ...]
    missing_ip_addresses: tuple[str, ...]
    active_network_targets: tuple[str, ...]
    derived_ip_targets: tuple[str, ...]
    domain_ip_mapping_file: Path
    resolved_ip_file: Path
    missing_ip_file: Path


def run_dns_phase(
    context: RunContext,
    enumeration: EnumerationOutput,
) -> DnsOutput:
    """Validate discovered names and collect DNS/email posture evidence."""

    console("[+] Phase 2: DNS validation and record enrichment")
    args = context.args
    dirs = context.dirs
    modules = context.modules
    results: list[CommandResult] = []
    discovered_candidates = (
        enumeration.subdomains
        if context.scope.allow_subdomains
        else ()
    )
    dns_candidates = unique(
        [*context.domains, *discovered_candidates]
    )
    dns_candidates_file = dirs["dnsx"] / "candidates.txt"
    write_lines(dns_candidates_file, dns_candidates)
    puredns_output = dirs["puredns"] / "validated_domains.txt"

    if "puredns" in modules and dns_candidates:
        command = [
            "puredns",
            "resolve",
            str(dns_candidates_file),
            "--write",
            str(puredns_output),
            "-q",
        ]
        if args.puredns_resolvers:
            command.extend(
                [
                    "--resolvers",
                    str(args.puredns_resolvers.expanduser().resolve()),
                ]
            )
        if args.puredns_trusted_resolvers:
            command.extend(
                [
                    "--resolvers-trusted",
                    str(
                        args.puredns_trusted_resolvers.expanduser().resolve()
                    ),
                ]
            )
        puredns_results = run_parallel(
            [
                CommandTask(
                    "PureDNS wildcard and poisoned-response validation",
                    command,
                    log_file=dirs["logs"] / "puredns.log",
                    expected_outputs=(puredns_output,),
                    module="puredns",
                )
            ],
            1,
            context.dry_run,
        )
        results.extend(puredns_results)
        if puredns_results[0].status == "ok":
            dns_candidates = filter_scoped_domains(
                read_targets(puredns_output),
                context.scope,
            )
            write_lines(dns_candidates_file, dns_candidates)
        elif not context.dry_run:
            console(
                "[!] PureDNS validation failed; dnsx will validate the "
                "original scope-filtered candidates."
            )
    elif "puredns" in modules:
        results.append(
            not_applicable_result(
                "PureDNS wildcard and poisoned-response validation",
                "puredns",
                "no domain candidates were available",
            )
        )

    dns_validation_json = dirs["dnsx"] / "validated.jsonl"
    dns_records_json = dirs["dnsx"] / "records.jsonl"
    validation_dns_records: list[dict] = []
    dns_records: list[dict] = []
    validated_domains = (
        dns_candidates
        if "dnsx" not in modules
        else list(context.domains)
    )
    if "dnsx" in modules and dns_candidates:
        validation_task = CommandTask(
            "dnsx resolution and wildcard filtering",
            [
                "dnsx",
                "-list",
                str(dns_candidates_file),
                "-auto-wildcard",
                "-json",
                "-omit-raw",
                "-silent",
                "-disable-update-check",
                "-output",
                str(dns_validation_json),
            ],
            log_file=dirs["logs"] / "dnsx_validation.log",
            expected_outputs=(dns_validation_json,),
        )
        validation_results = run_parallel(
            [validation_task],
            1,
            context.dry_run,
        )
        results.extend(validation_results)
        parsed_domains, validation_dns_records = parse_dnsx(
            dns_validation_json,
            context.scope,
        )
        if validation_results[0].status == "ok":
            validated_domains = parsed_domains
        else:
            console(
                "[!] dnsx validation failed; fail-closed mode retains only "
                "explicitly authorized seed domains."
            )

        resolved_file = dirs["dnsx"] / "resolved_hosts.txt"
        write_lines(resolved_file, validated_domains)
        if validated_domains:
            records_task = CommandTask(
                "dnsx record enrichment",
                [
                    "dnsx",
                    "-list",
                    str(resolved_file),
                    "-a",
                    "-aaaa",
                    "-cname",
                    "-ns",
                    "-mx",
                    "-txt",
                    "-soa",
                    "-caa",
                    "-json",
                    "-omit-raw",
                    "-silent",
                    "-disable-update-check",
                    "-output",
                    str(dns_records_json),
                ],
                log_file=dirs["logs"] / "dnsx_records.log",
                expected_outputs=(dns_records_json,),
            )
            results.extend(
                run_parallel([records_task], 1, context.dry_run)
            )
            _, dns_records = parse_dnsx(
                dns_records_json,
                context.scope,
            )
    else:
        write_lines(
            dirs["dnsx"] / "resolved_hosts.txt",
            validated_domains,
        )
        if "dnsx" in modules:
            results.append(
                not_applicable_result(
                    "dnsx resolution and enrichment",
                    "dnsx",
                    "no domain candidates were available",
                )
            )

    email_dns_json = dirs["email"] / "dns_posture.jsonl"
    if "email" in modules and context.domains:
        email_names: list[str] = []
        for domain in context.domains:
            email_names.extend(
                (
                    domain,
                    f"_dmarc.{domain}",
                    f"_mta-sts.{domain}",
                    f"_smtp._tls.{domain}",
                    f"default._bimi.{domain}",
                )
            )
            email_names.extend(
                f"{selector}._domainkey.{domain}"
                for selector in args.dkim_selector
            )
        email_input = dirs["email"] / "dns_names.txt"
        write_lines(email_input, email_names)
        email_task = CommandTask(
            "email DNS posture (MX/SPF/DMARC/MTA-STS/TLS-RPT/DKIM)",
            [
                "dnsx",
                "-list",
                str(email_input),
                "-mx",
                "-txt",
                "-cname",
                "-json",
                "-omit-raw",
                "-silent",
                "-disable-update-check",
                "-output",
                str(email_dns_json),
            ],
            log_file=dirs["logs"] / "email_dns.log",
            expected_outputs=(email_dns_json,),
        )
        results.extend(run_parallel([email_task], 1, context.dry_run))
    elif "email" in modules:
        results.append(
            not_applicable_result(
                "email DNS posture",
                "email",
                "no authorized domain roots were supplied",
            )
        )

    validated_subdomains = sorted(
        set(validated_domains) - set(context.domains)
    )
    write_lines(
        dirs["subdomains"] / "validated_subdomains.txt",
        validated_subdomains,
    )
    domain_ip_mapping = extract_domain_ip_mapping(
        [*validation_dns_records, *dns_records],
        context.scope,
    )
    ip_inventory = write_domain_ip_inventory(
        domain_ip_mapping,
        context.scope,
        dirs["dnsx"],
    )
    derived_ip_targets: list[str] = []
    active_network_targets = list(context.targets)
    if context.scope.networks:
        if ip_inventory.missing_addresses:
            console(
                f"[!] {len(ip_inventory.missing_addresses)} resolved IP "
                "address(es) are absent from the supplied CIDR scope and "
                "require separate authorization before direct IP scans; "
                f"evidence: {ip_inventory.missing_file}"
            )
    elif ip_inventory.eligible_addresses:
        if not context.dry_run:
            console(
                f"[i] DNS produced {len(ip_inventory.eligible_addresses)} "
                "eligible IP address(es); authorization is required before "
                "they become direct IP scan targets."
            )

    all_targets = unique(
        [
            *active_network_targets,
            *context.domains,
            *validated_subdomains,
        ]
    )
    all_targets_file = dirs["dnsx"].parent / "all_targets.txt"
    write_lines(all_targets_file, all_targets)
    console(
        f"[+] Combined {len(all_targets)} targets "
        f"({len(enumeration.subdomains)} discovered, "
        f"{len(validated_subdomains)} DNS validated)"
    )

    return DnsOutput(
        tuple(results),
        tuple(dns_records),
        tuple(validated_domains),
        tuple(validated_subdomains),
        tuple(all_targets),
        all_targets_file,
        dns_records_json,
        email_dns_json,
        puredns_output,
        MappingProxyType(dict(domain_ip_mapping)),
        ip_inventory.resolved_addresses,
        ip_inventory.eligible_addresses,
        ip_inventory.missing_addresses,
        tuple(active_network_targets),
        tuple(derived_ip_targets),
        ip_inventory.mapping_file,
        ip_inventory.resolved_file,
        ip_inventory.missing_file,
    )


def authorize_resolved_ip_targets(
    context: RunContext,
    dns: DnsOutput,
    include_unlisted: bool,
) -> DnsOutput:
    """Apply explicit consent to DNS-derived direct-IP targets.

    Resolved addresses already represented by an authorized CIDR need no
    promotion. Addresses absent from the supplied list, or all eligible
    addresses in domain-only mode, are promoted only after opt-in.
    """

    candidates = (
        list(dns.missing_ip_addresses)
        if context.scope.networks
        else list(dns.eligible_ip_addresses)
    )
    derived = candidates if include_unlisted else []
    active_network_targets = unique([*context.targets, *derived])
    all_targets = unique(
        [
            *active_network_targets,
            *context.domains,
            *dns.validated_subdomains,
        ]
    )
    write_lines(dns.all_targets_file, all_targets)
    write_domain_ip_inventory(
        dict(dns.domain_ip_mapping),
        context.scope,
        context.dirs["dnsx"],
        promoted_addresses=derived,
    )
    if derived:
        console(
            f"[+] Promoted {len(derived)} explicitly authorized "
            "DNS-derived IP address(es) into downstream direct-IP scans."
        )
    elif candidates:
        console(
            f"[i] Kept {len(candidates)} DNS-derived IP address(es) as "
            "report evidence only; they were not added as direct IP targets."
        )
    return replace(
        dns,
        all_targets=tuple(all_targets),
        active_network_targets=tuple(active_network_targets),
        derived_ip_targets=tuple(derived),
    )
