# Architecture and Extension Guide

## Design goals

The framework keeps authorization boundaries, execution health, evidence, and
reporting independent from any one scanner. The external-tool manifest is the
source of truth for supported module names, dependency checks, and installation
recipes.

```text
CLI and authorization inputs
          │
          ▼
 central Scope object ───────────────┐
          │                          │
          ▼                          ▼
 phase task builders          every parsed result
          │                          │
          └──────► task runner ◄─────┘
                       │
                       ▼
             normalized evidence
                       │
             ┌─────────┴─────────┐
             ▼                   ▼
       state comparison     report serializers
       (healthy only)       HTML/JSON/CSV/SARIF
```

## Safety invariants

- Domain-file entries may be root domains or exact subdomains. Passively
  discovered names enter DNS and active hostname phases only after explicit
  interactive consent or `--discovered-subdomains scan`; otherwise the active
  domain scope matches exact file entries.
- DNS-derived IP literals absent from the supplied IP/CIDR list enter direct-IP
  scanning only after separate interactive consent or
  `--resolved-ip-targets scan`. This also applies to every derived address when
  no IP/CIDR list is supplied.
- Noninteractive `ask` decisions fail closed to report-only, and both decisions
  are recorded in `manifests/scope_authorization.json`.
- Passive ownership and internet-intelligence results are evidence only.
- Every discovered domain, URL, endpoint, certificate name, and Naabu service
  is scope-checked before it can feed another active tool.
- Domain-derived IP promotion occurs only at the authorized DNS-to-discovery
  boundary and creates a new immutable `RunContext`; the original seed scope is
  retained in reports for auditability.
- A failed DNS validation stage retains only explicit domain-file names for
  the next active phase.
- Tasks delete their declared output files before execution/retry.
- A task that exits zero without creating its declared outputs is
  `invalid-output`.
- Partial, failed, and dry runs do not become state-comparison baselines.
- Repository secret checks never verify discovered credentials.
- Intrusive Nuclei tags and optional noisy modules require explicit CLI
  enablement.

## Package responsibilities

- `recon_automation.py`: authorization inputs, immutable context construction,
  phase sequencing, and final report/state coordination.
- `recon_core/cli.py`: profiles, module overrides, argument definitions, and
  interactive input validation.
- `recon_core/context.py`: immutable configuration passed across phase
  boundaries.
- `recon_core/execution.py`: bounded command execution, retries, stale-output
  cleanup, and normalized task results.
- `recon_core/scope.py`: the central allow/exclusion boundary used by every
  phase.
- `recon_core/artifacts.py`: scope-aware parsing and artifact helpers shared
  between phases.
- `recon_core/phases/`: enumeration, DNS, discovery, enrichment, and
  validation command construction and execution.
- `recon_core/run_management.py`: safe client directory names, unique
  timestamp/hash run directories, and aggregate health classification.
- `recon_core/posture.py`: explainable native assessments over already
  collected DNS, HTTP, and TLS records. It sends no traffic.
- `recon_core/adapters.py`: third-party JSON normalization. Scanner-specific
  field names must not leak into reporting code.
- `recon_core/rdap.py`: bounded passive ownership lookups for explicit seeds.
- `recon_core/reporting.py`: stable JSON, CSV, and SARIF output schemas.
- `recon_core/html_report.py`: the self-contained human-readable HTML report.
- `recon_core/state.py`: healthy-run baselines and change comparison.
- `recon_core/tooling.py`: executable/version inventory.
- `recon_core/alerts.py`: optional completion notifications.
- `recon_core/models.py`: shared normalized assessment models.
- `requirements-tools.json`: tool/module catalog and platform install recipes.
- `tool_installer.py`: dependency preflight and approved installers.

## Adding or updating a tool

1. Add or update the entry in `requirements-tools.json`. Module choices are
   loaded from this manifest; do not add another hard-coded module list.
2. Keep new modules out of default profiles unless their traffic and runtime are
   appropriate for that profile.
3. Build a `CommandTask` with a module name, timeout when the global default is
   unsuitable, declared outputs, and nonzero success codes when the scanner
   uses them to mean “findings present.”
4. Feed only values accepted by `Scope.domain_allowed`, `Scope.ip_allowed`,
   `Scope.host_allowed`, or `Scope.url_allowed`.
5. Add a parser in `recon_core/adapters.py` that emits:

   ```json
   {
     "severity": "high",
     "name": "Finding title",
     "template": "stable-rule-id",
     "target": "authorized target",
     "source": "tool-name"
   }
   ```

6. Add unit fixtures for successful, malformed, empty, and out-of-scope output.
7. Include the raw evidence directory in the artifact map and document the
   module's authorization/noise implications.

## Report compatibility

`report.json` contains a `schema_version`. Additive fields are safe within a
schema version. Rename/removal/type changes require incrementing it.

`report.csv` deliberately uses one normalized row shape for scanner findings
and native posture checks. `report.sarif` includes only `FAIL` and `WARNING`
rows.

Tool raw output remains authoritative evidence. Normalized findings are a
portable index, not a replacement for validation.

## Execution phase contract

The phase split is implemented as:

```text
recon_core/phases/enumeration.py
recon_core/phases/dns.py
recon_core/phases/discovery.py
recon_core/phases/enrichment.py
recon_core/phases/validation.py
recon_core/html_report.py
```

Each phase accepts the immutable `RunContext` plus typed outputs from the
phases it depends on, and returns a frozen output dataclass. Scanner commands
must be constructed only inside the appropriate phase module. The entry point
contains no `CommandTask` construction.

```text
RunContext
    |
    +--> EnumerationOutput
              |
              +--> DnsOutput
                       |
                       +--> DiscoveryOutput
                                |
                                +--> EnrichmentOutput
                                         |
                                         +--> ValidationOutput
```

Avoid a generic plug-in hook that can bypass scope checks. Use narrow adapter
contracts with explicit input types (`domains`, `urls`, `services`, or
`repositories`) and mandatory scope filtering. Architecture regression tests
verify phase ownership, order, and the absence of task construction in
`recon_automation.main`.

## Dependency/version policy

- Prefer release tags over moving branches for Go/source installs.
- Record the exact executable path and reported version on every run.
- Treat a tool upgrade as an adapter change: verify flags and output fixtures
  before changing the tested version.
- Keep a known-good manifest in source control and review automated dependency
  updates rather than silently updating assessment infrastructure in
  production.
- ProjectDiscovery tools installed through PDTM should be promoted through a
  staging assessment before the production tool cache is updated.
