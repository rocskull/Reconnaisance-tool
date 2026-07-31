"""Reusable building blocks for the external reconnaissance framework.

The command-line entry point intentionally keeps orchestration separate from
scope enforcement, posture evaluation, report serialization, and run
management.  New integrations should be added to this package rather than
expanding ``recon_automation.py`` with unrelated helper functions.
"""

from .models import Assessment
from .context import RunContext
from .execution import CommandResult, CommandTask
from .phases import (
    DiscoveryOutput,
    DnsOutput,
    EnrichmentOutput,
    EnumerationOutput,
    ValidationOutput,
    run_discovery_phase,
    run_dns_phase,
    run_derived_target_enumeration,
    run_enrichment_phase,
    run_enumeration_phase,
    run_validation_phase,
)
from .scope import Scope
from .adapters import (
    parse_gitleaks_reports,
    parse_testssl_reports,
    parse_zap_reports,
)
from .posture import build_posture_assessments
from .reporting import write_consolidated_reports
from .rdap import RdapOutcome, query_rdap
from .run_management import (
    build_run_directory,
    classify_run_health,
    normalize_client_name,
)

__all__ = [
    "Assessment",
    "CommandResult",
    "CommandTask",
    "DiscoveryOutput",
    "DnsOutput",
    "EnrichmentOutput",
    "EnumerationOutput",
    "RunContext",
    "Scope",
    "ValidationOutput",
    "build_posture_assessments",
    "build_run_directory",
    "classify_run_health",
    "normalize_client_name",
    "parse_gitleaks_reports",
    "parse_testssl_reports",
    "parse_zap_reports",
    "query_rdap",
    "RdapOutcome",
    "run_discovery_phase",
    "run_dns_phase",
    "run_derived_target_enumeration",
    "run_enrichment_phase",
    "run_enumeration_phase",
    "run_validation_phase",
    "write_consolidated_reports",
]
