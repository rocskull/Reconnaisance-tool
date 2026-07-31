"""Phase 5: vulnerability validation and authorized content checks."""

from __future__ import annotations

import urllib.parse
from collections import Counter
from dataclasses import dataclass
from pathlib import Path

from ..adapters import (
    parse_gitleaks_reports,
    parse_testssl_reports,
    parse_zap_reports,
)
from ..artifacts import (
    find_eyewitness_report,
    parse_nuclei,
    read_targets,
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
from .enrichment import EnrichmentOutput


@dataclass(frozen=True)
class ValidationOutput:
    """Artifacts and normalized findings produced by validation."""

    results: tuple[CommandResult, ...]
    severity_counts: Counter
    findings: tuple[dict, ...]
    nuclei_json: Path
    takeover_json: Path
    eyewitness_html: Path | None
    eyewitness_report_dir: Path


def run_validation_phase(
    context: RunContext,
    enrichment: EnrichmentOutput,
) -> ValidationOutput:
    """Run bounded validation tools against phase-approved targets."""

    args = context.args
    dirs = context.dirs
    modules = context.modules
    results: list[CommandResult] = []
    nuclei_targets = unique(
        [*enrichment.live_urls, *enrichment.katana_endpoints]
    )[: max(1, args.max_nuclei_targets)]
    nuclei_targets_file = dirs["nuclei"] / "targets.txt"
    write_lines(nuclei_targets_file, nuclei_targets)
    nuclei_json = dirs["nuclei"] / "findings.jsonl"
    takeover_json = dirs["takeover"] / "findings.jsonl"
    tasks: list[CommandTask] = []

    if "testssl" in modules:
        for index, target in enumerate(
            enrichment.tls_targets[: max(0, args.testssl_max_targets)],
            start=1,
        ):
            output = dirs["testssl"] / f"{index:04d}_{safe_name(target)}.json"
            tasks.append(
                CommandTask(
                    f"testssl.sh TLS assessment:{target}",
                    [
                        args.testssl_command,
                        "--quiet",
                        "--warnings",
                        "batch",
                        "--jsonfile-pretty",
                        str(output),
                        target,
                    ],
                    log_file=dirs["logs"] / f"testssl_{index:04d}.log",
                    expected_outputs=(output,),
                    module="testssl",
                )
            )
        if not enrichment.tls_targets:
            results.append(
                not_applicable_result(
                    "testssl.sh TLS assessment",
                    "testssl",
                    "no TLS services were discovered",
                )
            )

    if "zap" in modules:
        origins = unique(
            f"{parsed.scheme}://{parsed.netloc}"
            for parsed in (
                urllib.parse.urlsplit(url)
                for url in enrichment.live_urls
            )
            if parsed.scheme in {"http", "https"} and parsed.netloc
        )
        for index, origin in enumerate(
            origins[: max(0, args.zap_max_targets)],
            start=1,
        ):
            json_output = dirs["zap"] / f"{index:04d}_{safe_name(origin)}.json"
            html_output = dirs["zap"] / f"{index:04d}_{safe_name(origin)}.html"
            tasks.append(
                CommandTask(
                    f"ZAP passive baseline:{origin}",
                    [
                        args.zap_command,
                        "-t",
                        origin,
                        "-m",
                        str(max(1, args.zap_minutes)),
                        "-J",
                        str(json_output),
                        "-r",
                        str(html_output),
                        "-I",
                    ],
                    log_file=dirs["logs"] / f"zap_{index:04d}.log",
                    expected_outputs=(json_output, html_output),
                    module="zap",
                    success_returncodes=(0, 1, 2),
                )
            )
        if not origins:
            results.append(
                not_applicable_result(
                    "ZAP passive baseline",
                    "zap",
                    "no live web origins were discovered",
                )
            )

    if "nuclei" in modules and nuclei_targets:
        command = [
            "nuclei",
            "-list",
            str(nuclei_targets_file),
            "-jsonl",
            "-silent",
            "-no-color",
            "-omit-raw",
            "-disable-update-check",
            "-severity",
            args.severity,
            "-c",
            str(max(1, args.nuclei_concurrency)),
            "-rate-limit",
            str(max(1, context.nuclei_rate)),
            "-output",
            str(nuclei_json),
        ]
        for template in args.nuclei_template:
            command.extend(["-templates", template])
        if args.nuclei_exclude_tags and not args.allow_intrusive_nuclei:
            command.extend(
                ["-exclude-tags", args.nuclei_exclude_tags]
            )
        tasks.append(
            CommandTask(
                "nuclei vulnerability scan",
                command,
                log_file=dirs["logs"] / "nuclei.log",
                expected_outputs=(nuclei_json,),
            )
        )
    elif "nuclei" in modules:
        console("[!] Nuclei skipped because no live web targets were found.")
        results.append(
            not_applicable_result(
                "nuclei vulnerability scan",
                "nuclei",
                "no live web targets were discovered",
            )
        )

    if "takeover" in modules and enrichment.validated_subdomains:
        takeover_input = dirs["takeover"] / "targets.txt"
        write_lines(takeover_input, enrichment.validated_subdomains)
        tasks.append(
            CommandTask(
                "nuclei subdomain takeover checks",
                [
                    "nuclei",
                    "-list",
                    str(takeover_input),
                    "-tags",
                    "takeover",
                    "-jsonl",
                    "-silent",
                    "-no-color",
                    "-omit-raw",
                    "-disable-update-check",
                    "-rate-limit",
                    str(max(1, context.nuclei_rate // 2)),
                    "-output",
                    str(takeover_json),
                ],
                log_file=dirs["logs"] / "takeover.log",
                expected_outputs=(takeover_json,),
            )
        )
    elif "takeover" in modules:
        results.append(
            not_applicable_result(
                "nuclei subdomain takeover checks",
                "takeover",
                "no validated subdomains were discovered",
            )
        )

    eyewitness_report_dir = dirs["eyewitness"] / "report"
    if "eyewitness" in modules and enrichment.web_targets:
        tasks.append(
            CommandTask(
                "EyeWitness screenshots",
                [
                    args.eyewitness_command,
                    "--web",
                    "-f",
                    str(enrichment.web_targets_file),
                    "-d",
                    str(eyewitness_report_dir),
                    "--no-prompt",
                ],
                log_file=dirs["logs"] / "eyewitness.log",
            )
        )
    elif "eyewitness" in modules:
        console(
            "[!] EyeWitness skipped because no live web targets were found."
        )
        results.append(
            not_applicable_result(
                "EyeWitness screenshots",
                "eyewitness",
                "no live web targets were discovered",
            )
        )

    if "ffuf" in modules:
        if args.ffuf_wordlist and args.ffuf_wordlist.expanduser().is_file():
            origins: list[str] = []
            for url in enrichment.live_urls:
                parsed = urllib.parse.urlsplit(url)
                origin = f"{parsed.scheme}://{parsed.netloc}"
                if origin not in origins:
                    origins.append(origin)
            for index, origin in enumerate(
                origins[: args.ffuf_max_hosts],
                start=1,
            ):
                output = (
                    dirs["ffuf"] / f"{index:04d}_{safe_name(origin)}.json"
                )
                tasks.append(
                    CommandTask(
                        f"ffuf content discovery:{origin}",
                        [
                            "ffuf",
                            "-w",
                            str(
                                args.ffuf_wordlist.expanduser().resolve()
                            ),
                            "-u",
                            f"{origin.rstrip('/')}/FUZZ",
                            "-json",
                            "-noninteractive",
                            "-rate",
                            str(max(1, args.ffuf_rate)),
                            "-o",
                            str(output),
                        ],
                        log_file=dirs["logs"] / f"ffuf_{index:04d}.log",
                        expected_outputs=(output,),
                    )
                )
        else:
            console(
                "[!] ffuf enabled but --ffuf-wordlist was not provided "
                "or is invalid."
            )
            results.append(
                CommandResult(
                    "ffuf content discovery",
                    ["ffuf"],
                    2,
                    0.0,
                    "skipped",
                    "--ffuf-wordlist was not provided or is invalid",
                    "ffuf",
                )
            )

    if "secrets" in modules:
        if args.repo_file and args.repo_file.expanduser().is_file():
            for index, repository in enumerate(
                read_targets(args.repo_file.expanduser().resolve()),
                start=1,
            ):
                tasks.append(
                    CommandTask(
                        f"trufflehog authorized repository scan:{repository}",
                        [
                            "trufflehog",
                            "git",
                            "--no-verification",
                            "--json",
                            repository,
                        ],
                        stdout_file=(
                            dirs["secrets"]
                            / f"repository_{index:04d}.jsonl"
                        ),
                        log_file=(
                            dirs["logs"] / f"trufflehog_{index:04d}.log"
                        ),
                    )
                )
        else:
            console("[!] secrets module enabled but --repo-file was not provided.")
            results.append(
                CommandResult(
                    "trufflehog authorized repository scan",
                    ["trufflehog"],
                    2,
                    0.0,
                    "skipped",
                    "--repo-file was not provided or is invalid",
                    "secrets",
                )
            )

    if "gitleaks" in modules:
        if (
            args.local_repo_file
            and args.local_repo_file.expanduser().is_file()
        ):
            for index, repository in enumerate(
                read_targets(args.local_repo_file.expanduser().resolve()),
                start=1,
            ):
                repository_path = Path(repository).expanduser().resolve()
                if not repository_path.is_dir():
                    results.append(
                        CommandResult(
                            f"gitleaks local repository scan:{repository}",
                            ["gitleaks", "git", repository],
                            2,
                            0.0,
                            "skipped",
                            "local repository directory not found: "
                            f"{repository_path}",
                            "gitleaks",
                        )
                    )
                    continue
                output = (
                    dirs["gitleaks"] / f"repository_{index:04d}.json"
                )
                tasks.append(
                    CommandTask(
                        "gitleaks local repository scan:"
                        f"{repository_path}",
                        [
                            "gitleaks",
                            "git",
                            "--redact=100",
                            "--no-banner",
                            "--report-format",
                            "json",
                            "--report-path",
                            str(output),
                            str(repository_path),
                        ],
                        log_file=(
                            dirs["logs"] / f"gitleaks_{index:04d}.log"
                        ),
                        expected_outputs=(output,),
                        module="gitleaks",
                        success_returncodes=(0, 1),
                    )
                )
        else:
            results.append(
                CommandResult(
                    "gitleaks local repository scan",
                    ["gitleaks", "git"],
                    2,
                    0.0,
                    "skipped",
                    "--local-repo-file was not provided or is invalid",
                    "gitleaks",
                )
            )
            console(
                "[!] gitleaks enabled but --local-repo-file was not "
                "provided or is invalid."
            )

    console(f"[+] Phase 5: running {len(tasks)} validation tasks")
    results.extend(
        run_parallel(
            tasks,
            max(1, min(context.workers, 6)),
            context.dry_run,
        )
    )

    severity_counts, findings = parse_nuclei(nuclei_json)
    takeover_counts, takeover_findings = parse_nuclei(takeover_json)
    severity_counts.update(takeover_counts)
    findings.extend(takeover_findings)
    additional_findings = [
        *parse_testssl_reports(dirs["testssl"].glob("*.json")),
        *parse_zap_reports(dirs["zap"].glob("*.json")),
        *parse_gitleaks_reports(dirs["gitleaks"].glob("*.json")),
    ]
    findings.extend(additional_findings)
    severity_counts.update(
        str(finding.get("severity", "unknown")).lower()
        for finding in additional_findings
    )
    eyewitness_html = find_eyewitness_report(eyewitness_report_dir)

    return ValidationOutput(
        tuple(results),
        severity_counts,
        tuple(findings),
        nuclei_json,
        takeover_json,
        eyewitness_html,
        eyewitness_report_dir,
    )
