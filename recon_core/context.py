"""Immutable orchestration context shared by execution phases."""

from __future__ import annotations

from dataclasses import dataclass, replace
from pathlib import Path
from types import MappingProxyType
from typing import Any, Mapping

from .scope import Scope, parse_network


def _freeze_value(value: Any) -> Any:
    """Recursively freeze common mutable CLI value containers."""

    if isinstance(value, dict):
        return MappingProxyType(
            {key: _freeze_value(item) for key, item in value.items()}
        )
    if isinstance(value, (list, tuple)):
        return tuple(_freeze_value(item) for item in value)
    if isinstance(value, (set, frozenset)):
        return frozenset(_freeze_value(item) for item in value)
    return value


class FrozenNamespace:
    """Read-only attribute view over parsed command-line values."""

    __slots__ = ("_values",)

    def __init__(self, source: Any) -> None:
        object.__setattr__(
            self,
            "_values",
            MappingProxyType(
                {
                    key: _freeze_value(value)
                    for key, value in vars(source).items()
                }
            ),
        )

    def __getattr__(self, name: str) -> Any:
        try:
            return self._values[name]
        except KeyError as exc:
            raise AttributeError(name) from exc

    def __setattr__(self, name: str, value: Any) -> None:
        raise AttributeError("RunContext arguments are immutable")


@dataclass(frozen=True)
class RunContext:
    """Stable inputs and configuration shared by all scan phases."""

    args: Any
    scope: Scope
    profile_name: str
    modules: frozenset[str]
    domains: tuple[str, ...]
    targets: tuple[str, ...]
    dirs: Mapping[str, Path]
    dry_run: bool
    workers: int
    cloud_enum_command: str
    naabu_ports: str
    naabu_rate: int
    nuclei_rate: int
    katana_depth: int
    nmap_default_scripts: bool
    task_retries: int

    def with_active_targets(
        self,
        targets: list[str] | tuple[str, ...],
    ) -> "RunContext":
        """Return a new context whose IP scope matches downstream targets."""

        networks = tuple(
            network
            for value in targets
            if (network := parse_network(value)) is not None
        )
        active_scope = Scope(
            domains=self.scope.domains,
            networks=networks,
            excluded_domains=self.scope.excluded_domains,
            excluded_networks=self.scope.excluded_networks,
            allow_subdomains=self.scope.allow_subdomains,
        )
        return replace(
            self,
            targets=tuple(targets),
            scope=active_scope,
        )

    def with_subdomain_authorization(
        self,
        allow_subdomains: bool,
    ) -> "RunContext":
        """Return a context with broad or exact domain-name scope."""

        active_scope = Scope(
            domains=self.scope.domains,
            networks=self.scope.networks,
            excluded_domains=self.scope.excluded_domains,
            excluded_networks=self.scope.excluded_networks,
            allow_subdomains=allow_subdomains,
        )
        return replace(self, scope=active_scope)

    @classmethod
    def create(
        cls,
        *,
        args: Any,
        scope: Scope,
        profile_name: str,
        modules: frozenset[str],
        domains: list[str],
        targets: list[str],
        dirs: dict[str, Path],
        cloud_enum_command: str,
        naabu_ports: str,
        naabu_rate: int,
        nuclei_rate: int,
        katana_depth: int,
        nmap_default_scripts: bool,
        task_retries: int,
    ) -> "RunContext":
        """Freeze mutable CLI/startup values at the phase boundary."""

        return cls(
            args=FrozenNamespace(args),
            scope=scope,
            profile_name=profile_name,
            modules=modules,
            domains=tuple(domains),
            targets=tuple(targets),
            dirs=MappingProxyType(dict(dirs)),
            dry_run=bool(args.dry_run),
            workers=max(1, int(args.workers)),
            cloud_enum_command=cloud_enum_command,
            naabu_ports=naabu_ports,
            naabu_rate=naabu_rate,
            nuclei_rate=nuclei_rate,
            katana_depth=katana_depth,
            nmap_default_scripts=nmap_default_scripts,
            task_retries=task_retries,
        )
