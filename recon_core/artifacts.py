"""Artifact I/O, scanner-output parsing, and target-building helpers."""

from __future__ import annotations

import csv
import ipaddress
import json
import re
import urllib.parse
from collections import Counter, defaultdict
from dataclasses import dataclass
from pathlib import Path
from typing import Iterable

from .scope import Scope, normalize_domain


WEB_PORTS = {80: "http", 443: "https", 8443: "https"}
TLS_PORTS = {
    443,
    465,
    563,
    636,
    853,
    989,
    990,
    992,
    993,
    994,
    995,
    8443,
    9443,
}


@dataclass(frozen=True)
class DomainIpInventory:
    """Files and normalized address sets from DNS/CIDR reconciliation."""

    mapping_file: Path
    resolved_file: Path
    missing_file: Path
    resolved_addresses: tuple[str, ...]
    eligible_addresses: tuple[str, ...]
    missing_addresses: tuple[str, ...]


def unique(values: Iterable[str]) -> list[str]:
    """Return stripped non-empty strings in first-seen order."""

    return list(dict.fromkeys(value.strip() for value in values if value.strip()))


def read_targets(path: Path) -> list[str]:
    """Read a target file, ignoring blank lines and full-line comments."""

    values: list[str] = []
    for raw_line in path.read_text(
        encoding="utf-8-sig",
        errors="replace",
    ).splitlines():
        line = raw_line.strip()
        if line and not line.startswith("#"):
            values.append(line)
    return unique(values)


def safe_name(value: str) -> str:
    """Convert an arbitrary target into a bounded artifact filename."""

    cleaned = re.sub(r"[^A-Za-z0-9._-]+", "_", value).strip("._")
    return cleaned[:150] or "target"


def is_network(value: str) -> bool:
    """Return whether a value was supplied as a CIDR/network."""

    try:
        ipaddress.ip_network(value, strict=False)
        return "/" in value
    except ValueError:
        return False


def write_lines(path: Path, values: Iterable[str]) -> None:
    """Write unique values as UTF-8 lines."""

    path.parent.mkdir(parents=True, exist_ok=True)
    normalized = unique(values)
    path.write_text(
        "".join(f"{value}\n" for value in normalized),
        encoding="utf-8",
    )


def concatenate_files(paths: Iterable[Path], destination: Path) -> None:
    """Concatenate existing text files into one normalized artifact."""

    destination.parent.mkdir(parents=True, exist_ok=True)
    with destination.open("w", encoding="utf-8") as output:
        for path in paths:
            if not path.exists() or path.resolve() == destination.resolve():
                continue
            content = path.read_text(encoding="utf-8", errors="replace")
            output.write(content)
            if content and not content.endswith("\n"):
                output.write("\n")


def collect_subdomains(
    source_files: Iterable[Path],
    destination: Path,
) -> list[str]:
    """Collect simple domain lines from passive enumeration artifacts."""

    subdomains: set[str] = set()
    for path in source_files:
        if not path.exists():
            continue
        for line in path.read_text(
            encoding="utf-8",
            errors="replace",
        ).splitlines():
            candidate = line.strip().lower().rstrip(".")
            if candidate and " " not in candidate and "." in candidate:
                subdomains.add(candidate)
    ordered = sorted(subdomains)
    write_lines(destination, ordered)
    return ordered


def collect_plain_urls(
    source_files: Iterable[Path],
    scope: Scope,
) -> list[str]:
    """Collect HTTP(S) URLs that remain inside authorization scope."""

    urls: list[str] = []
    for path in source_files:
        if not path.exists():
            continue
        for line in path.read_text(
            encoding="utf-8",
            errors="replace",
        ).splitlines():
            candidate = line.strip()
            if candidate.startswith(
                ("http://", "https://")
            ) and scope.url_allowed(candidate):
                urls.append(candidate)
    return unique(urls)


def read_jsonl(path: Path) -> list[dict]:
    """Read valid JSON objects from a JSON Lines artifact."""

    records: list[dict] = []
    if not path.exists():
        return records
    for raw_line in path.read_text(
        encoding="utf-8",
        errors="replace",
    ).splitlines():
        try:
            record = json.loads(raw_line)
        except json.JSONDecodeError:
            continue
        if isinstance(record, dict):
            records.append(record)
    return records


def parse_dnsx(path: Path, scope: Scope) -> tuple[list[str], list[dict]]:
    """Parse dnsx JSONL and return authorized names plus raw records."""

    records = read_jsonl(path)
    hosts: list[str] = []
    for record in records:
        candidate = (
            record.get("host")
            or record.get("input")
            or record.get("name")
        )
        if candidate and scope.domain_allowed(str(candidate)):
            hosts.append(normalize_domain(str(candidate)))
    return sorted(set(hosts)), records


def _canonical_ip(value: object) -> str | None:
    """Return a canonical IP literal or ``None`` for non-address values."""

    try:
        return str(ipaddress.ip_address(str(value).strip().strip("[]")))
    except ValueError:
        return None


def _dns_record_ips(record: dict) -> set[str]:
    """Extract only A/AAAA answer addresses from one dnsx-style record."""

    addresses: set[str] = set()
    for key in ("a", "aaaa", "ip", "ips"):
        value = record.get(key)
        values = value if isinstance(value, (list, tuple, set)) else (value,)
        for item in values:
            if address := _canonical_ip(item):
                addresses.add(address)

    answers = record.get("answers")
    if isinstance(answers, dict):
        answers = [answers]
    if isinstance(answers, list):
        for answer in answers:
            if not isinstance(answer, dict):
                continue
            record_type = str(
                answer.get("type") or answer.get("record_type") or ""
            ).upper()
            if record_type not in {"A", "AAAA"}:
                continue
            value = (
                answer.get("data")
                or answer.get("value")
                or answer.get("address")
            )
            if address := _canonical_ip(value):
                addresses.add(address)
    return addresses


def extract_domain_ip_mapping(
    records: Iterable[dict],
    scope: Scope,
) -> dict[str, tuple[str, ...]]:
    """Map authorized DNS names to canonical A/AAAA addresses."""

    mapping: dict[str, set[str]] = defaultdict(set)
    for record in records:
        candidate = (
            record.get("host")
            or record.get("input")
            or record.get("name")
        )
        if not candidate:
            continue
        domain = normalize_domain(str(candidate))
        if not scope.domain_allowed(domain):
            continue
        mapping[domain].update(_dns_record_ips(record))

    def address_key(value: str) -> tuple[int, int]:
        address = ipaddress.ip_address(value)
        return address.version, int(address)

    return {
        domain: tuple(sorted(addresses, key=address_key))
        for domain, addresses in sorted(mapping.items())
        if addresses
    }


def write_domain_ip_inventory(
    mapping: dict[str, tuple[str, ...]],
    scope: Scope,
    directory: Path,
    promoted_addresses: Iterable[str] = (),
) -> DomainIpInventory:
    """Write DNS/IP mapping, resolved-IP, and missing-from-CIDR artifacts.

    The complete DNS address list remains evidence. ``eligible_addresses``
    removes explicit exclusions and represents candidates that may feed
    downstream targeting only after consent. ``missing_addresses`` is
    populated only when CIDRs were given.
    """

    directory.mkdir(parents=True, exist_ok=True)
    mapping_file = directory / "subdomain_ip_mapping.csv"
    resolved_file = directory / "resolved_ip_addresses.txt"
    missing_file = directory / "missing_ips_from_cidr.txt"
    def address_key(value: str) -> tuple[int, int]:
        address = ipaddress.ip_address(value)
        return address.version, int(address)

    promoted = set(promoted_addresses)
    resolved_addresses = sorted(
        {
            address
            for addresses in mapping.values()
            for address in addresses
        },
        key=address_key,
    )
    eligible_addresses: list[str] = []
    missing_addresses: list[str] = []
    rows: list[tuple[str, str, str, str]] = []
    for domain, addresses in mapping.items():
        for address_text in addresses:
            address = ipaddress.ip_address(address_text)
            excluded = any(
                address in network
                for network in scope.excluded_networks
                if network.version == address.version
            )
            matching_network = next(
                (
                    str(network)
                    for network in scope.networks
                    if network.version == address.version
                    and address in network
                ),
                "",
            )
            if excluded:
                status = "EXCLUDED"
            elif matching_network:
                status = "IN_CIDR_SCOPE"
                eligible_addresses.append(address_text)
            elif scope.networks:
                status = (
                    "USER_AUTHORIZED_ACTIVE_TARGET"
                    if address_text in promoted
                    else "MISSING_FROM_CIDR"
                )
                eligible_addresses.append(address_text)
                missing_addresses.append(address_text)
            else:
                status = (
                    "DERIVED_ACTIVE_TARGET"
                    if address_text in promoted
                    else "DERIVED_CANDIDATE"
                )
                eligible_addresses.append(address_text)
            rows.append(
                (domain, address_text, matching_network, status)
            )

    eligible_addresses = sorted(
        set(eligible_addresses),
        key=address_key,
    )
    missing_addresses = sorted(
        set(missing_addresses),
        key=address_key,
    )
    with mapping_file.open(
        "w",
        encoding="utf-8",
        newline="",
    ) as handle:
        writer = csv.writer(handle)
        writer.writerow(("Subdomain", "IPAddress", "MatchedCIDR", "Status"))
        writer.writerows(rows)
    write_lines(resolved_file, resolved_addresses)
    write_lines(missing_file, missing_addresses)
    return DomainIpInventory(
        mapping_file,
        resolved_file,
        missing_file,
        tuple(resolved_addresses),
        tuple(eligible_addresses),
        tuple(missing_addresses),
    )


def parse_httpx(path: Path) -> tuple[list[str], list[dict]]:
    """Parse ProjectDiscovery httpx JSONL or legacy URL lines."""

    urls: list[str] = []
    records: list[dict] = []
    if not path.exists():
        return urls, records
    for raw_line in path.read_text(
        encoding="utf-8",
        errors="replace",
    ).splitlines():
        line = raw_line.strip()
        if not line:
            continue
        try:
            record = json.loads(line)
        except json.JSONDecodeError:
            if line.startswith(("http://", "https://")):
                urls.append(line)
            continue
        url = record.get("url") or record.get("input")
        if isinstance(url, str) and url.startswith(("http://", "https://")):
            urls.append(url)
            records.append(record)
    return unique(urls), records


def parse_katana(path: Path, scope: Scope) -> tuple[list[str], list[dict]]:
    """Parse Katana JSONL and retain only authorized endpoints."""

    records = read_jsonl(path)
    endpoints: list[str] = []
    for record in records:
        request = (
            record.get("request")
            if isinstance(record.get("request"), dict)
            else {}
        )
        candidates = (
            record.get("url"),
            record.get("endpoint"),
            request.get("url"),
            request.get("endpoint"),
        )
        for candidate in candidates:
            if (
                isinstance(candidate, str)
                and candidate.startswith(("http://", "https://"))
                and scope.url_allowed(candidate)
            ):
                endpoints.append(candidate)
                break
    return unique(endpoints), records


def parse_tlsx(path: Path, scope: Scope) -> list[dict]:
    """Parse TLSx JSONL and retain authorized services."""

    records = []
    for record in read_jsonl(path):
        host = str(record.get("host") or record.get("ip") or "")
        if host and scope.host_allowed(host):
            records.append(record)
    return records


def extract_tls_names(
    records: Iterable[dict],
    scope: Scope,
) -> list[str]:
    """Extract scope-approved certificate common/SAN domain names."""

    names: set[str] = set()
    for record in records:
        candidates = (
            record.get("subject_an")
            or record.get("subject_alt_names")
            or []
        )
        if isinstance(candidates, str):
            candidates = [candidates]
        common_name = record.get("subject_cn")
        if common_name:
            candidates = [*candidates, common_name]
        for candidate in candidates:
            domain = normalize_domain(str(candidate).removeprefix("*."))
            if scope.domain_allowed(domain):
                names.add(domain)
    return sorted(names)


def split_host_port(value: str) -> tuple[str, int] | None:
    """Parse host:port including bracketed IPv6."""

    value = value.strip()
    if not value:
        return None
    if value.startswith("[") and "]:" in value:
        host, port = value[1:].rsplit("]:", 1)
    elif ":" in value:
        host, port = value.rsplit(":", 1)
    else:
        return None
    try:
        return host, int(port)
    except ValueError:
        return None


def parse_naabu(path: Path) -> dict[int, set[str]]:
    """Parse Naabu JSONL and legacy host:port output."""

    port_map: dict[int, set[str]] = defaultdict(set)
    if not path.exists():
        return port_map
    for raw_line in path.read_text(
        encoding="utf-8",
        errors="replace",
    ).splitlines():
        line = raw_line.strip()
        if not line:
            continue
        host = None
        port = None
        try:
            record = json.loads(line)
            host = record.get("host") or record.get("ip")
            port = record.get("port")
        except json.JSONDecodeError:
            parsed = split_host_port(line)
            if parsed:
                host, port = parsed
        try:
            port_number = int(port)
        except (TypeError, ValueError):
            continue
        if host:
            port_map[port_number].add(str(host))
    return port_map


def filter_scoped_port_map(
    port_map: dict[int, set[str]],
    scope: Scope,
) -> tuple[dict[int, set[str]], list[str]]:
    """Remove Naabu-derived services that are not explicitly authorized."""

    filtered: dict[int, set[str]] = defaultdict(set)
    rejected: list[str] = []
    for port, hosts in port_map.items():
        for host in hosts:
            if scope.host_allowed(host):
                filtered[port].add(host)
            else:
                rejected.append(f"{host}:{port}")
    return filtered, sorted(set(rejected))


def host_for_url(host: str) -> str:
    """Bracket IPv6 hosts for URL/host:port inputs."""

    if ":" in host and not host.startswith("["):
        return f"[{host}]"
    return host


def write_port_outputs(
    port_map: dict[int, set[str]],
    ports_dir: Path,
) -> Path:
    """Write port summary and one host file per port."""

    ports_dir.mkdir(parents=True, exist_ok=True)
    summary = ports_dir / "open_ports.txt"
    lines: list[str] = []
    for port in sorted(port_map):
        hosts = sorted(port_map[port])
        lines.append(f"Port {port} ({len(hosts)} hosts):")
        lines.extend(f"  {host}" for host in hosts)
        lines.append("")
        write_lines(ports_dir / f"{port}.txt", hosts)
    summary.write_text("\n".join(lines), encoding="utf-8")
    return summary


def build_host_port_targets(port_map: dict[int, set[str]]) -> list[str]:
    """Create host:port inputs from a port map."""

    targets = []
    for port in sorted(port_map):
        for host in sorted(port_map[port]):
            targets.append(f"{host_for_url(host)}:{port}")
    return targets


def build_tls_targets(
    port_map: dict[int, set[str]],
    live_urls: Iterable[str],
) -> list[str]:
    """Create likely TLS service inputs from ports and HTTPS URLs."""

    targets: list[str] = []
    for port, hosts in port_map.items():
        if port in TLS_PORTS:
            targets.extend(
                f"{host_for_url(host)}:{port}" for host in sorted(hosts)
            )
    for url in live_urls:
        try:
            parsed = urllib.parse.urlsplit(url)
            if parsed.scheme != "https" or not parsed.hostname:
                continue
            port = parsed.port or 443
            targets.append(f"{host_for_url(parsed.hostname)}:{port}")
        except ValueError:
            continue
    return unique(targets)


def merge_httpx_outputs(
    paths: Iterable[Path],
    scope: Scope,
) -> tuple[list[str], list[dict]]:
    """Merge and scope-filter multiple httpx passes."""

    urls: list[str] = []
    records_by_url: dict[str, dict] = {}
    for path in paths:
        parsed_urls, parsed_records = parse_httpx(path)
        urls.extend(url for url in parsed_urls if scope.url_allowed(url))
        for record in parsed_records:
            url = record.get("url")
            if isinstance(url, str) and scope.url_allowed(url):
                records_by_url[url] = record
    return unique(urls), list(records_by_url.values())


def build_web_targets(
    port_map: dict[int, set[str]],
    live_urls: Iterable[str],
) -> list[str]:
    """Build screenshot/web targets including nonstandard live URLs."""

    targets: list[str] = []
    for port, scheme in WEB_PORTS.items():
        for host in sorted(port_map.get(port, set())):
            formatted = host_for_url(host)
            default_port = (scheme == "http" and port == 80) or (
                scheme == "https" and port == 443
            )
            suffix = "" if default_port else f":{port}"
            targets.append(f"{scheme}://{formatted}{suffix}")
    for url in live_urls:
        try:
            parsed = urllib.parse.urlsplit(url)
        except ValueError:
            continue
        if parsed.scheme in {"http", "https"} and parsed.hostname:
            targets.append(url)
    return unique(targets)


def naabu_port_arguments(value: str) -> list[str]:
    """Translate friendly port-profile values to Naabu arguments."""

    normalized = value.strip().lower()
    if normalized in {"top-100", "100"}:
        return ["-top-ports", "100"]
    if normalized in {"top-1000", "1000"}:
        return ["-top-ports", "1000"]
    if normalized in {"full", "all", "-"}:
        return ["-p", "-"]
    return ["-p", value]


def parse_nuclei(path: Path) -> tuple[Counter, list[dict]]:
    """Normalize Nuclei JSONL findings."""

    counts: Counter = Counter()
    findings: list[dict] = []
    if not path.exists():
        return counts, findings
    for raw_line in path.read_text(
        encoding="utf-8",
        errors="replace",
    ).splitlines():
        try:
            record = json.loads(raw_line)
        except json.JSONDecodeError:
            continue
        info = (
            record.get("info")
            if isinstance(record.get("info"), dict)
            else {}
        )
        severity = str(info.get("severity", "unknown")).lower()
        counts[severity] += 1
        findings.append(
            {
                "severity": severity,
                "name": (
                    info.get("name")
                    or record.get("template-id")
                    or "Unnamed finding"
                ),
                "template": record.get("template-id", ""),
                "target": (
                    record.get("matched-at") or record.get("host") or ""
                ),
                "source": "nuclei",
            }
        )
    return counts, findings


def find_eyewitness_report(directory: Path) -> Path | None:
    """Find EyeWitness's generated HTML report if present."""

    candidates = list(directory.glob("**/report.html"))
    return candidates[0] if candidates else None
