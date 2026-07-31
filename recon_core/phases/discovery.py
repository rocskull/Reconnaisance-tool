"""Phase 3: port discovery and live web-service identification."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from types import MappingProxyType
from typing import Mapping

from ..artifacts import (
    build_host_port_targets,
    build_web_targets,
    filter_scoped_port_map,
    merge_httpx_outputs,
    naabu_port_arguments,
    parse_naabu,
    write_lines,
    write_port_outputs,
)
from ..context import RunContext
from ..execution import CommandResult, CommandTask, console, run_parallel
from .dns import DnsOutput


@dataclass(frozen=True)
class DiscoveryOutput:
    """Artifacts and normalized data produced by service discovery."""

    results: tuple[CommandResult, ...]
    live_urls: tuple[str, ...]
    live_records: tuple[dict, ...]
    port_map: Mapping[int, frozenset[str]]
    rejected_services: tuple[str, ...]
    httpx_json: Path
    service_httpx_json: Path
    naabu_json: Path
    open_ports_file: Path
    alive_urls_file: Path
    web_targets: tuple[str, ...]
    web_targets_file: Path


def run_discovery_phase(
    context: RunContext,
    dns: DnsOutput,
) -> DiscoveryOutput:
    """Discover open ports, identify HTTP services, and enforce scope."""

    args = context.args
    dirs = context.dirs
    modules = context.modules
    results: list[CommandResult] = []
    httpx_json = dirs["httpx"] / "initial.jsonl"
    naabu_json = dirs["naabu"] / "results.jsonl"
    tasks: list[CommandTask] = []

    if "httpx" in modules and dns.all_targets:
        tasks.append(
            CommandTask(
                "httpx initial alive-host filtering",
                [
                    args.httpx_command,
                    "-list",
                    str(dns.all_targets_file),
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
                    str(httpx_json),
                ],
                log_file=dirs["logs"] / "httpx_initial.log",
                expected_outputs=(httpx_json,),
            )
        )
    if "naabu" in modules and dns.all_targets:
        tasks.append(
            CommandTask(
                "naabu port discovery",
                [
                    "naabu",
                    "-list",
                    str(dns.all_targets_file),
                    "-silent",
                    "-json",
                    *naabu_port_arguments(context.naabu_ports),
                    "-c",
                    str(max(1, args.naabu_threads)),
                    "-rate",
                    str(max(1, context.naabu_rate)),
                    "-disable-update-check",
                    "-output",
                    str(naabu_json),
                ],
                log_file=dirs["logs"] / "naabu.log",
                expected_outputs=(naabu_json,),
            )
        )

    console(f"[+] Phase 3: running {len(tasks)} discovery tasks")
    results.extend(run_parallel(tasks, 2, context.dry_run))

    raw_port_map = parse_naabu(naabu_json)
    port_map, rejected_services = filter_scoped_port_map(
        raw_port_map,
        context.scope,
    )
    if rejected_services:
        rejected_file = dirs["ports"] / "rejected_out_of_scope.txt"
        write_lines(rejected_file, rejected_services)
        console(
            f"[!] Scope guard rejected {len(rejected_services)} Naabu "
            f"service(s); evidence: {rejected_file}"
        )

    open_ports_file = write_port_outputs(port_map, dirs["ports"])
    naabu_http_input = dirs["httpx"] / "naabu_services.txt"
    write_lines(naabu_http_input, build_host_port_targets(port_map))
    service_httpx_json = dirs["httpx"] / "services.jsonl"
    if "httpx" in modules and port_map:
        task = CommandTask(
            "httpx web detection on discovered ports",
            [
                args.httpx_command,
                "-list",
                str(naabu_http_input),
                "-silent",
                "-json",
                "-include-response-header",
                "-no-color",
                "-threads",
                str(max(1, args.httpx_threads)),
                "-status-code",
                "-title",
                "-tech-detect",
                "-ip",
                "-disable-update-check",
                "-output",
                str(service_httpx_json),
            ],
            log_file=dirs["logs"] / "httpx_services.log",
            expected_outputs=(service_httpx_json,),
        )
        results.extend(run_parallel([task], 1, context.dry_run))

    live_urls, live_records = merge_httpx_outputs(
        (httpx_json, service_httpx_json),
        context.scope,
    )
    alive_urls_file = dirs["httpx"] / "alive_urls.txt"
    write_lines(alive_urls_file, live_urls)
    web_targets = build_web_targets(port_map, live_urls)
    web_targets_file = dirs["eyewitness"] / "targets.txt"
    write_lines(web_targets_file, web_targets)
    frozen_port_map = MappingProxyType(
        {port: frozenset(hosts) for port, hosts in port_map.items()}
    )

    return DiscoveryOutput(
        tuple(results),
        tuple(live_urls),
        tuple(live_records),
        frozen_port_map,
        tuple(rejected_services),
        httpx_json,
        service_httpx_json,
        naabu_json,
        open_ports_file,
        alive_urls_file,
        tuple(web_targets),
        web_targets_file,
    )
