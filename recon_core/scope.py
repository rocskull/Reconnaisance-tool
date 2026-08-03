"""Authorization scope models and filtering helpers."""

from __future__ import annotations

import ipaddress
import urllib.parse
from dataclasses import dataclass
from typing import Iterable


def _unique(values: Iterable[str]) -> list[str]:
    return list(dict.fromkeys(value for value in values if value))


@dataclass(frozen=True)
class Scope:
    """Immutable active-scan authorization boundary."""

    domains: tuple[str, ...]
    networks: tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, ...]
    excluded_domains: tuple[str, ...] = ()
    excluded_networks: tuple[
        ipaddress.IPv4Network | ipaddress.IPv6Network,
        ...,
    ] = ()
    allow_subdomains: bool = True

    def domain_allowed(self, value: str) -> bool:
        host = value.strip().lower().rstrip(".")
        if not host or any(
            host == blocked or host.endswith(f".{blocked}")
            for blocked in self.excluded_domains
        ):
            return False
        if self.allow_subdomains:
            return any(
                host == domain or host.endswith(f".{domain}")
                for domain in self.domains
            )
        return host in self.domains

    def ip_allowed(self, value: str) -> bool:
        try:
            address = ipaddress.ip_address(value.strip("[]"))
        except ValueError:
            return False
        if any(address in network for network in self.excluded_networks):
            return False
        return any(address in network for network in self.networks)

    def host_allowed(self, value: str) -> bool:
        return self.ip_allowed(value) or self.domain_allowed(value)

    def url_allowed(self, value: str) -> bool:
        try:
            host = urllib.parse.urlsplit(value).hostname
        except ValueError:
            return False
        return bool(host and self.host_allowed(host))


def normalize_domain(value: str) -> str:
    """Normalize a domain or URL input to a lowercase host name."""

    candidate = value.strip().lower().rstrip(".")
    if "://" in candidate:
        candidate = urllib.parse.urlsplit(candidate).hostname or ""
    return candidate


def parse_network(value: str):
    """Parse an IPv4/IPv6 address or network, returning ``None`` on failure."""

    try:
        return ipaddress.ip_network(value.strip(), strict=False)
    except ValueError:
        return None


def build_scope(
    domains: Iterable[str],
    targets: Iterable[str],
    exclusions: Iterable[str] = (),
    *,
    allow_subdomains: bool = True,
) -> Scope:
    """Build a normalized immutable authorization scope."""

    scope_domains = tuple(
        sorted(
            {
                normalize_domain(value)
                for value in domains
                if normalize_domain(value)
            }
        )
    )
    networks = [
        network
        for target in targets
        if (network := parse_network(target))
    ]
    excluded_domains: set[str] = set()
    excluded_networks = []
    for value in exclusions:
        network = parse_network(value)
        if network:
            excluded_networks.append(network)
        else:
            domain = normalize_domain(value)
            if domain:
                excluded_domains.add(domain)
    return Scope(
        scope_domains,
        tuple(networks),
        tuple(sorted(excluded_domains)),
        tuple(excluded_networks),
        allow_subdomains,
    )


def validate_network_sizes(
    targets: Iterable[str],
    max_hosts: int,
    allow_large: bool,
) -> list[str]:
    """Return scope-size errors for ranges above the configured safety limit."""

    errors = []
    total_addresses = 0
    for target in targets:
        network = parse_network(target)
        if network:
            total_addresses += network.num_addresses
            if network.num_addresses > max_hosts and not allow_large:
                errors.append(
                    f"{target} contains {network.num_addresses:,} addresses "
                    f"(per-range limit: {max_hosts:,})"
                )
    if total_addresses > max_hosts and not allow_large:
        errors.append(
            f"combined network scope contains {total_addresses:,} addresses "
            f"(total limit: {max_hosts:,})"
        )
    return errors


def apply_network_exclusions(
    targets: Iterable[str],
    exclusions: Iterable[ipaddress.IPv4Network | ipaddress.IPv6Network],
) -> list[str]:
    """Subtract excluded networks from seed networks."""

    output = []
    for value in targets:
        network = parse_network(value)
        if not network:
            continue
        pieces = [network]
        for excluded in exclusions:
            if network.version != excluded.version:
                continue
            next_pieces = []
            for piece in pieces:
                if not piece.overlaps(excluded):
                    next_pieces.append(piece)
                elif piece.subnet_of(excluded):
                    continue
                elif excluded.subnet_of(piece):
                    next_pieces.extend(piece.address_exclude(excluded))
            pieces = next_pieces
        for piece in pieces:
            if piece.prefixlen == piece.max_prefixlen and "/" not in value:
                output.append(str(piece.network_address))
            else:
                output.append(str(piece))
    return _unique(output)


def filter_scoped_domains(
    values: Iterable[str],
    scope: Scope,
) -> list[str]:
    """Return only normalized domains authorized by ``scope``."""

    return sorted(
        {
            domain
            for value in values
            if (domain := normalize_domain(value))
            and scope.domain_allowed(domain)
        }
    )
