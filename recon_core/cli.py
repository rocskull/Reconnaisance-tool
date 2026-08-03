"""Command-line definitions and interactive input validation."""

from __future__ import annotations

import argparse
import json
import os
from dataclasses import dataclass
from pathlib import Path
from typing import Iterable

from .run_management import normalize_client_name


DEFAULT_REQUIREMENTS_FILE = (
    Path(__file__).resolve().parents[1] / "requirements-tools.json"
)


def load_module_names(
    path: Path = DEFAULT_REQUIREMENTS_FILE,
) -> frozenset[str]:
    """Load supported module names from the external-tool manifest."""

    document = json.loads(path.read_text(encoding="utf-8"))
    external_modules = {
        str(module)
        for tool in document.get("tools", [])
        for module in tool.get("modules", [])
    }
    return frozenset(
        external_modules
        | {
            str(module)
            for module in document.get("native_modules", [])
        }
    )


MODULE_NAMES = load_module_names()


@dataclass(frozen=True)
class ScanProfile:
    """Traffic/runtime defaults and module selection for one profile."""

    name: str
    modules: frozenset[str]
    ports: str
    katana_depth: int
    naabu_rate: int
    nuclei_rate: int
    nmap_default_scripts: bool


PASSIVE_MODULES = frozenset(
    {
        "subfinder",
        "assetfinder",
        "amass",
        "asnmap",
        "harvester",
        "gau",
    }
)
BALANCED_MODULES = PASSIVE_MODULES | frozenset(
    {
        "cloud",
        "dnsrecon",
        "sslscan",
        "dnsx",
        "email",
        "httpx",
        "naabu",
        "nmap",
        "katana",
        "tlsx",
        "wafw00f",
        "nuclei",
        "eyewitness",
    }
)
PROFILES = {
    "passive": ScanProfile(
        "passive",
        PASSIVE_MODULES,
        "top-100",
        0,
        250,
        25,
        False,
    ),
    "balanced": ScanProfile(
        "balanced",
        BALANCED_MODULES,
        "top-1000",
        2,
        1000,
        100,
        False,
    ),
    "deep": ScanProfile(
        "deep",
        BALANCED_MODULES
        | frozenset({"alterx", "ffuf", "takeover"}),
        "-",
        4,
        1500,
        150,
        True,
    ),
}


def resolve_modules(
    profile: ScanProfile,
    enabled: Iterable[str],
    disabled: Iterable[str],
) -> frozenset[str]:
    """Apply explicit module overrides to a profile."""

    modules = set(profile.modules)
    modules.update(enabled)
    modules.difference_update(disabled)
    return frozenset(modules)


def build_parser() -> argparse.ArgumentParser:
    """Build the stable public command-line interface."""

    parser = argparse.ArgumentParser(
        description="Parallel external reconnaissance orchestrator.",
        formatter_class=argparse.ArgumentDefaultsHelpFormatter,
    )
    parser.add_argument(
        "--client-name",
        help="Client/organization name; prompted when omitted",
    )
    parser.add_argument(
        "--cidr-file",
        type=Path,
        help=(
            "Optional file containing IPs and CIDRs; when omitted, "
            "authorized domain A/AAAA results become downstream IP targets"
        ),
    )
    parser.add_argument(
        "--domain-file",
        type=Path,
        help="File containing root domains and/or exact subdomains",
    )
    parser.add_argument(
        "--discovered-subdomains",
        choices=("ask", "scan", "report-only"),
        default="ask",
        help=(
            "Whether passively discovered subdomains may be DNS-mapped "
            "and passed to active scanners; noninteractive 'ask' runs "
            "fail closed to report-only"
        ),
    )
    parser.add_argument(
        "--resolved-ip-targets",
        choices=("ask", "scan", "report-only"),
        default="ask",
        help=(
            "Whether resolved IPs absent from the supplied IP/CIDR list "
            "may become direct scan targets; noninteractive 'ask' runs "
            "fail closed to report-only"
        ),
    )
    parser.add_argument(
        "--output-dir",
        type=Path,
        help=(
            "Output root. Each run is written below "
            "<root>/<client>/<timestamp_hash>/; prompted when omitted"
        ),
    )
    parser.add_argument(
        "--profile",
        choices=sorted(PROFILES),
        default="balanced",
        help="Passive, normal, or explicitly deep assessment profile",
    )
    parser.add_argument(
        "--enable-module",
        action="append",
        choices=sorted(MODULE_NAMES),
        default=[],
        help=(
            "Enable a module in addition to the selected profile "
            "(repeatable)"
        ),
    )
    parser.add_argument(
        "--disable-module",
        action="append",
        choices=sorted(MODULE_NAMES),
        default=[],
        help="Disable a profile module (repeatable)",
    )
    parser.add_argument(
        "--exclude-file",
        type=Path,
        help="Out-of-scope domains/IPs/CIDRs",
    )
    parser.add_argument("--max-cidr-hosts", type=int, default=65536)
    parser.add_argument(
        "--allow-large-cidr",
        action="store_true",
        help="Allow input networks larger than --max-cidr-hosts",
    )
    parser.add_argument(
        "--state-db",
        type=Path,
        default=Path("recon_state.sqlite3"),
        help="Persistent run history used for change detection",
    )
    parser.add_argument("--no-state", action="store_true")
    parser.add_argument(
        "--workers",
        type=int,
        default=12,
        help="Parallel external tasks",
    )
    parser.add_argument(
        "--task-timeout",
        type=int,
        default=900,
        help="Default per-command timeout in seconds",
    )
    parser.add_argument(
        "--task-retries",
        type=int,
        default=1,
        help="Retries for failed, timed-out, or invalid-output commands",
    )
    parser.add_argument(
        "--httpx-command",
        default="httpx",
        help=(
            "ProjectDiscovery httpx executable "
            "(use httpx-toolkit on some systems)"
        ),
    )
    parser.add_argument("--httpx-threads", type=int, default=50)
    parser.add_argument(
        "--httpx-web-ports",
        default="http:80,https:443,https:8443",
        help="Initial HTTP ports and schemes",
    )
    parser.add_argument(
        "--puredns-resolvers",
        type=Path,
        help="Optional curated resolver file used by PureDNS",
    )
    parser.add_argument(
        "--puredns-trusted-resolvers",
        type=Path,
        help="Optional trusted resolver file used by PureDNS",
    )
    parser.add_argument(
        "--rdap-endpoint",
        default="https://rdap.org",
        help="RDAP bootstrap/proxy endpoint",
    )
    parser.add_argument("--rdap-max-targets", type=int, default=100)
    parser.add_argument("--rdap-timeout", type=int, default=15)
    parser.add_argument("--naabu-threads", type=int, default=25)
    parser.add_argument("--naabu-rate", type=int)
    parser.add_argument(
        "--ports",
        default=None,
        help="Naabu ports: '-', 'top-1000', or '80,443,8080'",
    )
    parser.add_argument("--nmap-workers", type=int, default=4)
    parser.add_argument(
        "--nmap-scripts",
        choices=("none", "default"),
        help="Override the profile's targeted Nmap script setting",
    )
    parser.add_argument("--katana-depth", type=int)
    parser.add_argument("--katana-concurrency", type=int, default=10)
    parser.add_argument("--katana-rate", type=int, default=100)
    parser.add_argument("--katana-headless", action="store_true")
    parser.add_argument("--tlsx-concurrency", type=int, default=100)
    parser.add_argument("--testssl-command", default="testssl.sh")
    parser.add_argument("--testssl-max-targets", type=int, default=20)
    parser.add_argument("--waf-max-targets", type=int, default=100)
    parser.add_argument("--ffuf-wordlist", type=Path)
    parser.add_argument("--ffuf-max-hosts", type=int, default=20)
    parser.add_argument("--ffuf-rate", type=int, default=50)
    parser.add_argument(
        "--repo-file",
        type=Path,
        help="Authorized Git repository URLs",
    )
    parser.add_argument(
        "--local-repo-file",
        type=Path,
        help="Authorized local repository paths for Gitleaks",
    )
    parser.add_argument(
        "--dkim-selector",
        action="append",
        default=[],
        help="DKIM selector to query (repeatable)",
    )
    parser.add_argument("--nuclei-concurrency", type=int, default=25)
    parser.add_argument("--nuclei-rate", type=int)
    parser.add_argument("--max-nuclei-targets", type=int, default=5000)
    parser.add_argument(
        "--nuclei-exclude-tags",
        default="dos,fuzz",
        help="Nuclei template tags excluded from automatic scans",
    )
    parser.add_argument(
        "--allow-intrusive-nuclei",
        action="store_true",
        help=(
            "Do not apply --nuclei-exclude-tags; "
            "requires explicit authorization"
        ),
    )
    parser.add_argument(
        "--severity",
        default="low,medium,high,critical",
        help="Nuclei severities",
    )
    parser.add_argument(
        "--nuclei-template",
        action="append",
        default=[],
        help="Nuclei template or directory (repeatable)",
    )
    parser.add_argument(
        "--eyewitness-command",
        default="eyewitness",
        help="EyeWitness executable name/path",
    )
    parser.add_argument("--zap-command", default="zap-baseline.py")
    parser.add_argument("--zap-max-targets", type=int, default=10)
    parser.add_argument("--zap-minutes", type=int, default=1)
    parser.add_argument(
        "--slack-webhook",
        default=os.getenv("SLACK_WEBHOOK_URL"),
        help="Slack incoming webhook (or SLACK_WEBHOOK_URL)",
    )
    parser.add_argument(
        "--telegram-bot-token",
        default=os.getenv("TELEGRAM_BOT_TOKEN"),
        help="Telegram bot token (or TELEGRAM_BOT_TOKEN)",
    )
    parser.add_argument(
        "--telegram-chat-id",
        default=os.getenv("TELEGRAM_CHAT_ID"),
        help="Telegram chat ID (or TELEGRAM_CHAT_ID)",
    )
    parser.add_argument("--no-eyewitness", action="store_true")
    parser.add_argument("--no-nuclei", action="store_true")
    parser.add_argument(
        "--requirements-file",
        type=Path,
        default=DEFAULT_REQUIREMENTS_FILE,
        help="Machine-readable external tool requirements manifest",
    )
    parser.add_argument(
        "--tool-check-scope",
        choices=("all", "enabled"),
        default="enabled",
        help="Check the complete suite or only enabled modules",
    )
    parser.add_argument(
        "--install-missing",
        action="store_true",
        help="Install missing tools without interactive confirmation",
    )
    parser.add_argument(
        "--no-install-prompt",
        action="store_true",
        help="Report missing tools without offering installation",
    )
    parser.add_argument(
        "--skip-tool-check",
        action="store_true",
        help="Skip external tool preflight (not recommended)",
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Print commands without executing",
    )
    return parser


def require_input_path(path: Path | None, prompt: str) -> Path:
    """Resolve a required input file, prompting when omitted."""

    if path is None:
        path = Path(input(prompt).strip().strip('"'))
    path = path.expanduser().resolve()
    if not path.is_file():
        raise FileNotFoundError(f"input file not found: {path}")
    return path


def require_client_name(value: str | None) -> str:
    """Prompt for and validate the client name used in reports and paths."""

    if value is None:
        value = input("Enter client name: ")
    value = " ".join(value.strip().split())
    normalize_client_name(value)
    return value


def require_output_root(path: Path | None) -> Path:
    """Prompt for an output root when omitted."""

    if path is None:
        default = (Path.cwd() / "recon_outputs").resolve()
        response = input(
            f"Enter output root directory [{default}]: "
        ).strip().strip('"')
        path = Path(response) if response else default
    path = path.expanduser().resolve()
    path.mkdir(parents=True, exist_ok=True)
    return path
