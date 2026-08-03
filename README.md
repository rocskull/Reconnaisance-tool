# External Recon Tool

A profile-driven orchestration tool for authorized external reconnaissance and
attack-surface assessment.

The pipeline can combine:

- Passive discovery: Subfinder, Assetfinder, Amass, ASNMap, theHarvester, GAU
- DNS and scope validation: dnsx, dnsrecon, AlterX
- Optional high-volume DNS validation: PureDNS with trusted resolver support
- Optional passive RDAP ownership data for explicit seed assets
- Cloud and TLS discovery: cloud_enum, sslscan, TLSx, optional testssl.sh
- Active service discovery: httpx, Naabu, targeted Nmap
- Web inventory: Katana, WAFW00F, EyeWitness, optional OWASP ZAP Baseline
- Validation: Nuclei, takeover templates, optional ffuf content discovery
- Authorized repository secret scanning: TruffleHog without credential
  verification and Gitleaks for explicitly supplied local repositories
- Native DNS, email, HTTP-header, and TLS posture assessments
- Persistent SQLite history, run-to-run change detection, HTML/JSON/CSV/SARIF
  reporting, and Slack/Telegram alerts

Only scan assets you own or are explicitly authorized to assess.

## Scan profiles

### Passive

```bash
python recon_automation.py --profile passive \
  --cidr-file targets.txt --domain-file domains.txt
```

Uses passive enumeration and historical sources. It does not run httpx, Naabu,
Nmap, crawling, Nuclei, or screenshots.

ASNMap output is evidence only: newly observed ownership ranges are not
automatically added to active scope. `uncover` is available as an explicit
passive-intelligence module because many of its engines require separately
configured API credentials:

```bash
python recon_automation.py --profile passive --enable-module uncover ...
```

### Balanced

```bash
python recon_automation.py --profile balanced --client-name "Example Corp" \
  --cidr-file targets.txt --domain-file domains.txt \
  --output-dir ./recon-results
```

This is the default. It validates DNS, probes common web ports, scans Naabu's
top 1,000 ports, performs targeted Nmap version detection, crawls to depth two,
collects TLS and WAF information, runs rate-limited Nuclei checks, and captures
EyeWitness screenshots.

Nmap is deliberately used only after Naabu and only against confirmed open
ports. Default NSE scripts are not enabled in this profile.

### Deep

```bash
python recon_automation.py --profile deep \
  --cidr-file targets.txt --domain-file domains.txt \
  --ffuf-wordlist /path/to/wordlist.txt
```

Adds AlterX permutations, all-port Naabu scanning, Nmap default scripts,
depth-four crawling, Nuclei takeover templates, and optional ffuf content
discovery. This profile is noisy and requires explicit authorization.

Deep enables every Balanced module plus AlterX, ffuf, and takeover checks. It
does **not** automatically enable `uncover` or repository secret scanning;
those require `--enable-module uncover` or `--enable-module secrets`.
Conditional modules also run only when they have input: ffuf requires
`--ffuf-wordlist`, Nmap requires Naabu-confirmed open ports, and
Nuclei/EyeWitness require discovered web targets. The startup check may inspect
all installed tools, but checking a tool does not execute its scan module.

DoS- and fuzz-tagged Nuclei templates remain excluded unless
`--allow-intrusive-nuclei` is explicitly supplied.

## Scope controls

The domain file accepts any mixture of root domains and exact subdomains:

```text
example.com
portal.customer.example
api.customer.example
```

Passive enumeration may find additional names below each supplied entry. After
enumeration, the interactive workflow asks whether those discovered names may
be DNS-mapped and passed to active hostname scanners. Answering `no` keeps the
complete discovered list as report evidence but changes the active domain
boundary to exact entries from the domain file. Therefore, if the file contains
only `portal.customer.example`, names such as
`dev.portal.customer.example` will not reach DNS validation or active scans.

Hostname scanning necessarily connects to the infrastructure returned by DNS.
The prompt states this before consent is accepted.

After approved-name DNS validation, the framework creates a domain-to-A/AAAA
mapping and compares every address with the supplied IP/CIDR list. A second
prompt asks whether addresses absent from that list may be added as explicit IP
literals to downstream ASN, SSL, port, service, and validation scans.
Answering `no` keeps them in the report and
`dnsx/missing_ips_from_cidr.txt`, but does not add them as direct IP targets.

When `--cidr-file` is omitted, the second prompt applies to all eligible
non-excluded addresses derived from the approved DNS names. They are promoted
only after an affirmative answer:

```bash
python recon_automation.py \
  --domain-file domains.txt \
  --client-name "Example Corp" \
  --output-dir ./recon-results
```

For unattended runs, both decisions must be explicit:

```bash
# Scan discovered names and directly scan derived/unlisted IP addresses
python recon_automation.py \
  --discovered-subdomains scan \
  --resolved-ip-targets scan \
  --domain-file domains.txt ...

# Keep discoveries and unlisted IPs as evidence; scan exact file entries only
python recon_automation.py \
  --discovered-subdomains report-only \
  --resolved-ip-targets report-only \
  --domain-file domains.txt ...
```

The default for both options is `ask`. Noninteractive and dry-run executions
fail closed to `report-only`; they never infer authorization.

DNS resolution does not prove ownership of shared hosting or CDN
infrastructure. Use domain-only mode only when the written authorization
explicitly permits testing the resolved infrastructure. IP/CIDR exclusions
still take precedence and can never become derived active targets.

Provide exclusions one per line:

```text
third-party.example.com
192.0.2.64/27
```

```bash
python recon_automation.py \
  --cidr-file targets.txt \
  --domain-file domains.txt \
  --exclude-file exclusions.txt
```

Excluded CIDRs are subtracted before tools receive their target lists.
Discovered URLs are scope-checked, and Katana receives explicit crawl-scope
regular expressions. Naabu results are checked again by the central scope
guard before they can reach httpx, Nmap, TLS, WAF, screenshot, or validation
tasks. Rejected services are retained as evidence in
`ports/rejected_out_of_scope.txt` and are never scanned downstream.

Networks containing more than 65,536 total addresses are rejected by default.
Change the threshold with `--max-cidr-hosts`. Use `--allow-large-cidr` only
when the complete range is explicitly authorized.

## Module overrides

Profile modules can be changed without editing the script:

```bash
python recon_automation.py --profile balanced \
  --enable-module alterx \
  --enable-module takeover \
  --disable-module wafw00f \
  --cidr-file targets.txt --domain-file domains.txt
```

Run `python recon_automation.py --help` for the complete module list.

Useful overrides include:

```bash
# Full TCP discovery without enabling every deep-profile module
python recon_automation.py --ports - ...

# Explicit port list
python recon_automation.py --ports 80,443,8080,8443 ...

# Enable Nmap default scripts after Naabu discovery
python recon_automation.py --nmap-scripts default ...

# Use the Kali package name when "httpx" refers to the Python HTTP client
python recon_automation.py --httpx-command httpx-toolkit ...

# Enable headless/XHR crawling
python recon_automation.py --katana-headless ...
```

## DNS and email posture

The DNS pipeline is:

```text
passive names -> optional AlterX -> dnsx wildcard filtering
              -> validated subdomains -> active scanners
```

dnsx also records A, AAAA, CNAME, NS, MX, TXT, SOA, and CAA data. Email checks
query MX, SPF, DMARC, MTA-STS, and TLS-RPT names. DKIM selectors are
organization-specific and must be supplied explicitly:

```bash
python recon_automation.py ... \
  --dkim-selector google \
  --dkim-selector selector1
```

Enable PureDNS as an additional wildcard and DNS-poisoning validation stage:

```bash
python recon_automation.py ... --enable-module puredns \
  --puredns-resolvers resolvers.txt \
  --puredns-trusted-resolvers trusted-resolvers.txt
```

PureDNS is never a scope-expansion mechanism. Its output is scope-filtered
again, and dnsx remains the structured record source.

RDAP ownership lookups are passive and operate only on explicit seed domains
and IP/CIDR entries:

```bash
python recon_automation.py ... --enable-module rdap \
  --rdap-max-targets 100
```

Related networks, entities, and nameservers returned by RDAP remain evidence
only and never expand active scan scope.

## Web and vulnerability processing

Naabu results are fed back into httpx, allowing web services on nonstandard
open ports to enter the web inventory. Katana endpoints are scope-filtered and
fed into Nuclei up to `--max-nuclei-targets`.

TLSx certificate SANs are filtered against authorized domain scope, validated
with dnsx, and given one additional httpx pass. Newly confirmed certificate
names enter the report and Nuclei target set without expanding the authorized
root scope.

The default Nuclei exclusions are:

```text
dos,fuzz
```

Override them with `--nuclei-exclude-tags`, or remove them only with the
explicit `--allow-intrusive-nuclei` option.

Takeover findings are candidates requiring manual confirmation. The script
never attempts to register or claim a dangling resource.

Optional deeper, non-default validation can be enabled without changing the
orchestrator:

```bash
# Dedicated TLS configuration checks
python recon_automation.py ... --enable-module testssl \
  --testssl-max-targets 20

# Time-limited passive web scan; no ZAP active attacks
python recon_automation.py ... --enable-module zap \
  --zap-max-targets 10 --zap-minutes 1
```

testssl.sh and ZAP findings are normalized into the consolidated reports. Raw
tool reports remain under `testssl/` and `zap/`.

ffuf runs only when its module is enabled and a wordlist is supplied. It is
limited to 20 unique web origins by default:

```bash
python recon_automation.py --profile deep \
  --ffuf-wordlist /usr/share/seclists/Discovery/Web-Content/raft-small-words.txt \
  --ffuf-max-hosts 10 ...
```

## Repository secret scanning

This module is never enabled by a default profile. Supply a file containing
explicitly authorized Git repository URLs:

```bash
python recon_automation.py --profile balanced \
  --enable-module secrets \
  --repo-file authorized_repositories.txt ...
```

TruffleHog runs with `--no-verification`, preventing the automation from testing
whether discovered credentials work. Treat and store its raw results as
sensitive data.

Gitleaks is available for local repositories that are already present on the
assessment host:

```bash
python recon_automation.py ... --enable-module gitleaks \
  --local-repo-file authorized_local_repositories.txt
```

Gitleaks output is fully redacted. Its normal “findings present” exit code is
treated as a successful scan, not as a tool failure.

## Persistent history and diffs

By default, healthy completed runs are stored in `recon_state.sqlite3`. Runs are
compared only when both their scan profile and their domain, network, and
exclusion scopes match exactly. Effective module selection, port selection, and
crawl depth are included in the comparison signature, so incompatible runs do
not create misleading removal alerts.
The report highlights added and removed:

- Domains and subdomains
- Live URLs and discovered endpoints
- Services and ports
- Nuclei findings
- TLS certificates

Use a different database with `--state-db`, or disable persistence with
`--no-state`. Dry runs and partial/failed runs never modify or compare state,
which prevents a failed tool from creating false “removed asset” alerts.

Run health is one of `SUCCESS`, `PARTIAL`, `FAILED`, or `DRY_RUN`. The process
returns 0 for success/dry-run, 3 for partial, 4 for failed, and 2 for invalid
input or setup errors. Individual command statuses distinguish failures,
timeouts, invalid/missing output, unavailable commands, and not-applicable
conditional modules.

## Alerts

Environment variables are preferred so secrets do not enter shell history:

```bash
export SLACK_WEBHOOK_URL="https://hooks.slack.com/services/..."
export TELEGRAM_BOT_TOKEN="123456:..."
export TELEGRAM_CHAT_ID="-100123456789"
```

PowerShell:

```powershell
$env:SLACK_WEBHOOK_URL = "https://hooks.slack.com/services/..."
$env:TELEGRAM_BOT_TOKEN = "123456:..."
$env:TELEGRAM_CHAT_ID = "-100123456789"
```

Alerts are sent at start and completion. Dry runs do not send alerts.

## Output

The script prompts for a client name whenever `--client-name` is omitted. It
also prompts for the output root when `--output-dir` is omitted, defaulting to
`./recon_outputs`. Each run is isolated in:

```text
<output-root>/
└── <sanitized-client-name>/
    └── <timestamp>_<scope-and-configuration-hash>/
```

Important artifacts include:

- `report.html` - interactive consolidated report
- `report.json` - full run metadata, task health, findings, and assessments
- `report.csv` - flat findings/posture export
- `report.sarif` - CI/code-scanning compatible findings
- `all_targets.txt` - final active-scan input
- `subdomains/validated_subdomains.txt`
- `dnsx/subdomain_ip_mapping.csv` - domain/IP mapping with CIDR match status
- `dnsx/resolved_ip_addresses.txt` - complete canonical A/AAAA inventory
- `dnsx/missing_ips_from_cidr.txt` - resolved IPs outside supplied CIDRs
- `dnsx/records.jsonl` and `email/dns_posture.jsonl`
- `httpx/alive_urls.txt`
- `naabu/results.jsonl`
- `ports/open_ports.txt` and one file per open port
- `nmap/` - targeted service/version output in normal, grepable, and XML forms
- `katana/all_endpoints.txt`
- `tlsx/inventory.jsonl`
- `nuclei/findings.jsonl` and `takeover/findings.jsonl`
- `testssl/`, `zap/`, and `gitleaks/` for optional raw scanner evidence
- `eyewitness/report/`
- `manifests/client.json`
- `manifests/scope_authorization.json` - requested/effective subdomain and
  DNS-derived IP decisions
- `manifests/tools.json`
- `logs/`

All automated findings require manual validation.

## Dependencies

Python 3.10+ is required to run the orchestrator. The script itself uses only
the Python standard library, so there is no Python `requirements.txt`.
The complete external-tool requirement list, module mappings, dependencies,
official project links, and Windows/Kali installation recipes are maintained
in [`requirements-tools.json`](requirements-tools.json).

The manifest is also the single source of truth for valid module names. It
covers:

```text
subfinder assetfinder amass asnmap uncover dnsrecon theHarvester cloud_enum
sslscan gau alterx dnsx puredns rdap httpx naabu nmap katana tlsx testssl
wafw00f zap ffuf nuclei eyewitness trufflehog gitleaks
```

### Automatic tool preflight

Every normal run checks tools required by the effective profile and explicitly
enabled modules. Use `--tool-check-scope all` to audit the complete suite. If
required commands are missing and the terminal is interactive, the script asks:

```text
Install all N missing tools and their dependencies? [y/N]:
```

Nothing is installed unless the answer is `yes`/`y` or
`--install-missing` was explicitly supplied. Declining does not abort the
assessment: unavailable modules are reported and skipped while independent
modules continue. The installer verifies command availability again after it
finishes.

```bash
# Interactive: report missing tools and ask before installing
python recon_automation.py \
  --cidr-file targets.txt --domain-file domains.txt

# Noninteractive/CI installation
python recon_automation.py --install-missing --no-install-prompt \
  --cidr-file targets.txt --domain-file domains.txt

# Check the complete optional and profile tool suite
python recon_automation.py --tool-check-scope all \
  --cidr-file targets.txt --domain-file domains.txt

# Report missing tools without offering installation
python recon_automation.py --no-install-prompt \
  --cidr-file targets.txt --domain-file domains.txt
```

`--dry-run` always disables installation and never displays the installation
prompt. `--skip-tool-check` is available for externally managed environments.

### Windows installation behavior

Run from an Administrator PowerShell when installing the full suite. The
installer uses:

- ProjectDiscovery Tool Manager (PDTM) for ProjectDiscovery binaries
- `winget` for Go, Git, Python 3.12 when required by theHarvester, and Nmap
- `pipx` for isolated Python applications
- Official GitHub sources/releases for EyeWitness and SSLScan
- Tagged Go releases for Assetfinder, Amass, GAU, ffuf, PureDNS, Gitleaks, and
  TruffleHog

Managed binaries and cloned tools are stored below:

```text
%LOCALAPPDATA%\ReconAutomation\
```

Nmap's installer supplies Npcap. EyeWitness's official setup installs its
browser/runtime dependencies. The theHarvester installation also downloads its
Playwright Chromium browser.

testssl.sh requires WSL2/MSYS2/Cygwin on Windows, and ZAP Baseline requires an
official ZAP installation or container. The preflight reports these as manual
dependencies instead of downloading an unverified wrapper.

If Kali's `httpx` command points to the unrelated Python HTTP client, the
preflight rejects it and accepts `httpx-toolkit` or a PDTM-installed
ProjectDiscovery binary instead. A custom executable can be supplied with
`--httpx-command`.

### Kali/Debian installation behavior

Run from a sudo-capable account. The installer groups system packages into
`apt-get` operations, uses PDTM for ProjectDiscovery tools, Go for Go-based
tools, `pipx` for isolated Python applications, and EyeWitness's official setup
script for its browser/runtime dependencies.

Managed source trees and non-system binaries are stored below:

```text
~/.local/share/recon-automation/
```

Set `RECON_AUTOMATION_HOME` to place managed tools elsewhere on either
platform. Internet access is required, package repositories must be available,
and some passive sources still require their own API keys.

Preview orchestration without running external tools, writing state, or sending
alerts:

```bash
python recon_automation.py --dry-run --client-name "Example Corp" \
  --cidr-file targets.txt --domain-file domains.txt
```

## Reliability and maintainability

Every external command has a configurable timeout and retry budget:

```bash
python recon_automation.py ... --task-timeout 900 --task-retries 1
```

Before a retry or execution, the runner removes that task's prior declared
outputs. A zero exit code is not accepted when a declared output file was not
created. Tool versions and resolved executable paths are recorded in
`manifests/tools.json`.

The implementation is split by responsibility:

```text
recon_automation.py              thin CLI/phase orchestrator
recon_core/cli.py                arguments, profiles, and input validation
recon_core/context.py            immutable phase configuration
recon_core/execution.py          bounded task execution and retries
recon_core/scope.py              centralized authorization boundary
recon_core/artifacts.py          shared scope-aware artifact parsing
recon_core/phases/enumeration.py passive/source enumeration
recon_core/phases/dns.py         DNS validation and email evidence
recon_core/phases/discovery.py   ports and live web-service discovery
recon_core/phases/enrichment.py  Nmap, crawl, WAF, and TLS enrichment
recon_core/phases/validation.py  vulnerability and content validation
recon_core/html_report.py        human-readable HTML rendering
recon_core/posture.py            native DNS/email/web/TLS checks
recon_core/adapters.py           third-party finding normalization
recon_core/reporting.py          JSON/CSV/SARIF serialization
recon_core/state.py              healthy-run baselines and comparisons
requirements-tools.json         module catalog and install recipes
```

See [`ARCHITECTURE.md`](ARCHITECTURE.md) for the extension contract and the
typed phase boundaries.

Run tests:

```bash
python -m unittest discover -s tests -v
```
