"""Phase 1: passive enumeration and explicit-seed ownership evidence."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

from ..artifacts import (
    collect_subdomains,
    concatenate_files,
    is_network,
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
from ..rdap import query_rdap
from ..scope import filter_scoped_domains


@dataclass(frozen=True)
class EnumerationOutput:
    """Artifacts and normalized data produced by enumeration."""

    results: tuple[CommandResult, ...]
    subdomains: tuple[str, ...]
    subdomain_sources: tuple[Path, ...]
    gau_sources: tuple[Path, ...]
    all_subdomains_file: Path
    asnmap_combined: Path
    uncover_combined: Path
    rdap_summaries: tuple[dict, ...]


def _build_network_target_tasks(
    context: RunContext,
    targets: tuple[str, ...] | list[str],
) -> list[CommandTask]:
    """Build enumeration tasks that accept IP or CIDR targets."""

    dirs = context.dirs
    modules = context.modules
    tasks: list[CommandTask] = []
    if "sslscan" in modules:
        for target in targets:
            if is_network(target):
                console(
                    f"[!] sslscan skipped for network range {target}; "
                    "provide individual hosts for SSL."
                )
                continue
            filename = safe_name(target)
            tasks.append(
                CommandTask(
                    f"sslscan:{target}",
                    ["sslscan", target],
                    stdout_file=dirs["sslscan"] / f"{filename}.txt",
                    log_file=dirs["logs"] / f"sslscan_{filename}.log",
                )
            )

    for target in targets:
        filename = safe_name(target)
        if "asnmap" in modules:
            tasks.append(
                CommandTask(
                    f"asnmap:{target}",
                    ["asnmap", "-ip", target, "-json", "-silent"],
                    stdout_file=(
                        dirs["asnmap"] / f"network_{filename}.jsonl"
                    ),
                    log_file=(
                        dirs["logs"] / f"asnmap_network_{filename}.log"
                    ),
                )
            )
        if "uncover" in modules:
            tasks.append(
                CommandTask(
                    f"uncover:{target}",
                    ["uncover", "-query", target, "-json", "-silent"],
                    stdout_file=(
                        dirs["uncover"] / f"network_{filename}.jsonl"
                    ),
                    log_file=(
                        dirs["logs"] / f"uncover_network_{filename}.log"
                    ),
                )
            )
    return tasks


def _run_rdap(context: RunContext) -> tuple[list[CommandResult], list[dict]]:
    results: list[CommandResult] = []
    summaries: list[dict] = []
    if "rdap" not in context.modules:
        return results, summaries
    if context.dry_run:
        return [
            CommandResult(
                "native RDAP ownership lookups",
                [],
                0,
                0.0,
                "dry-run",
                module="rdap",
            )
        ], summaries

    outcomes = query_rdap(
        context.domains,
        context.targets,
        context.dirs["rdap"],
        endpoint=context.args.rdap_endpoint,
        timeout=max(1, context.args.rdap_timeout),
        retries=context.task_retries,
        max_targets=max(0, context.args.rdap_max_targets),
        workers=max(1, min(context.workers, 8)),
    )
    for outcome in outcomes:
        results.append(
            CommandResult(
                f"RDAP {outcome.kind}:{outcome.target}",
                [],
                0 if outcome.status in {"ok", "not-applicable"} else 1,
                outcome.duration,
                outcome.status,
                outcome.detail,
                "rdap",
                outcome.attempts,
            )
        )
        if outcome.summary:
            summaries.append(
                {
                    "target": outcome.target,
                    "kind": outcome.kind,
                    **outcome.summary,
                }
            )
    if not outcomes:
        results.append(
            not_applicable_result(
                "native RDAP ownership lookups",
                "rdap",
                "no explicit seed targets were selected",
            )
        )
    return results, summaries


def run_enumeration_phase(context: RunContext) -> EnumerationOutput:
    """Run passive/source enumeration and scope-filter its domain output."""

    dirs = context.dirs
    modules = context.modules
    results, rdap_summaries = _run_rdap(context)
    tasks: list[CommandTask] = []
    subdomain_sources: list[Path] = []
    gau_sources: list[Path] = []

    for domain in context.domains:
        filename = safe_name(domain)
        if "subfinder" in modules:
            output = dirs["subdomains"] / f"{filename}.subfinder.txt"
            subdomain_sources.append(output)
            tasks.append(
                CommandTask(
                    f"subfinder:{domain}",
                    ["subfinder", "-d", domain, "-silent"],
                    stdout_file=output,
                    log_file=dirs["logs"] / f"subfinder_{filename}.log",
                )
            )
        if "assetfinder" in modules:
            output = dirs["subdomains"] / f"{filename}.assetfinder.txt"
            subdomain_sources.append(output)
            tasks.append(
                CommandTask(
                    f"assetfinder:{domain}",
                    ["assetfinder", "--subs-only", domain],
                    stdout_file=output,
                    log_file=dirs["logs"] / f"assetfinder_{filename}.log",
                )
            )
        if "amass" in modules:
            output = dirs["amass"] / f"{filename}.txt"
            subdomain_sources.append(output)
            command = ["amass", "enum", "-rigid", "-d", domain]
            command.append(
                "-active" if context.profile_name == "deep" else "-passive"
            )
            tasks.append(
                CommandTask(
                    f"amass:{domain}",
                    command,
                    stdout_file=output,
                    log_file=dirs["logs"] / f"amass_{filename}.log",
                )
            )
        if "asnmap" in modules:
            tasks.append(
                CommandTask(
                    f"asnmap:{domain}",
                    ["asnmap", "-domain", domain, "-json", "-silent"],
                    stdout_file=dirs["asnmap"] / f"domain_{filename}.jsonl",
                    log_file=dirs["logs"] / f"asnmap_domain_{filename}.log",
                )
            )
        if "uncover" in modules:
            tasks.append(
                CommandTask(
                    f"uncover:{domain}",
                    ["uncover", "-query", domain, "-json", "-silent"],
                    stdout_file=dirs["uncover"] / f"domain_{filename}.jsonl",
                    log_file=dirs["logs"] / f"uncover_domain_{filename}.log",
                )
            )
        if "dnsrecon" in modules:
            tasks.append(
                CommandTask(
                    f"dnsrecon:{domain}",
                    ["dnsrecon", "-d", domain],
                    stdout_file=dirs["dns"] / f"{filename}.txt",
                    log_file=dirs["logs"] / f"dnsrecon_{filename}.log",
                )
            )
        if "harvester" in modules:
            tasks.append(
                CommandTask(
                    f"theHarvester:{domain}",
                    ["theHarvester", "-d", domain, "-b", "all"],
                    stdout_file=dirs["harvester"] / f"{filename}.txt",
                    log_file=dirs["logs"] / f"harvester_{filename}.log",
                )
            )
        if "cloud" in modules:
            tasks.append(
                CommandTask(
                    f"cloud_enum:{domain}",
                    [context.cloud_enum_command, "-k", domain],
                    stdout_file=dirs["cloud"] / f"{filename}.txt",
                    log_file=dirs["logs"] / f"cloud_{filename}.log",
                )
            )
        if "gau" in modules:
            output = dirs["gau"] / f"{filename}.txt"
            gau_sources.append(output)
            tasks.append(
                CommandTask(
                    f"gau:{domain}",
                    ["gau", "--subs", domain],
                    stdout_file=output,
                    log_file=dirs["logs"] / f"gau_{filename}.log",
                )
            )

    tasks.extend(
        _build_network_target_tasks(context, context.targets)
    )

    console(f"[+] Phase 1: running {len(tasks)} enumeration tasks")
    results.extend(
        run_parallel(tasks, context.workers, context.dry_run)
    )
    asnmap_combined = dirs["asnmap"] / "all_results.jsonl"
    uncover_combined = dirs["uncover"] / "all_results.jsonl"
    if "asnmap" in modules:
        concatenate_files(dirs["asnmap"].glob("*.jsonl"), asnmap_combined)
    if "uncover" in modules:
        concatenate_files(dirs["uncover"].glob("*.jsonl"), uncover_combined)

    all_subdomains_file = dirs["subdomains"] / "all_subdomains.txt"
    subdomains = filter_scoped_domains(
        collect_subdomains(subdomain_sources, all_subdomains_file),
        context.scope,
    )
    write_lines(all_subdomains_file, subdomains)

    if "alterx" in modules and subdomains:
        alterx_input = dirs["subdomains"] / "alterx_input.txt"
        alterx_output = dirs["subdomains"] / "alterx_candidates.txt"
        write_lines(
            alterx_input,
            unique([*context.domains, *subdomains]),
        )
        task = CommandTask(
            "alterx target-aware permutations",
            [
                "alterx",
                "-list",
                str(alterx_input),
                "-silent",
                "-o",
                str(alterx_output),
            ],
            log_file=dirs["logs"] / "alterx.log",
            expected_outputs=(alterx_output,),
        )
        results.extend(run_parallel([task], 1, context.dry_run))
        permutations = filter_scoped_domains(
            collect_subdomains([alterx_output], alterx_output),
            context.scope,
        )
        subdomains = sorted(set(subdomains) | set(permutations))
        write_lines(all_subdomains_file, subdomains)

    return EnumerationOutput(
        tuple(results),
        tuple(subdomains),
        tuple(subdomain_sources),
        tuple(gau_sources),
        all_subdomains_file,
        asnmap_combined,
        uncover_combined,
        tuple(rdap_summaries),
    )


def run_derived_target_enumeration(
    context: RunContext,
    targets: tuple[str, ...] | list[str],
    enumeration: EnumerationOutput,
) -> tuple[CommandResult, ...]:
    """Run IP-aware enumeration tools for domain-derived addresses.

    RDAP is intentionally excluded because its ownership lookups remain
    limited to explicit seed targets.
    """

    if not targets:
        return ()
    tasks = _build_network_target_tasks(context, targets)
    console(
        f"[+] Phase 2b: running {len(tasks)} IP-aware task(s) against "
        f"{len(targets)} domain-derived address(es)"
    )
    results = run_parallel(
        tasks,
        context.workers,
        context.dry_run,
    )
    if "asnmap" in context.modules:
        concatenate_files(
            context.dirs["asnmap"].glob("*.jsonl"),
            enumeration.asnmap_combined,
        )
    if "uncover" in context.modules:
        concatenate_files(
            context.dirs["uncover"].glob("*.jsonl"),
            enumeration.uncover_combined,
        )
    return tuple(results)
