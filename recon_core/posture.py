"""Native DNS, email, web-header, and TLS posture evaluations.

These checks consume structured records already produced by dnsx, httpx, and
TLSx.  They do not send additional network traffic.  Their purpose is to turn
raw inventory into explainable PASS/FAIL/WARNING observations.
"""

from __future__ import annotations

import re
from datetime import datetime, timezone
from email.utils import parsedate_to_datetime
from typing import Iterable
from urllib.parse import urlsplit

from .models import Assessment


def _values(record: dict, *keys: str) -> list[str]:
    output: list[str] = []
    for key in keys:
        value = record.get(key)
        if value is None:
            continue
        if isinstance(value, dict):
            output.extend(str(item) for item in value.values())
        elif isinstance(value, (list, tuple, set)):
            output.extend(str(item) for item in value)
        else:
            output.append(str(value))
    return output


def _record_host(record: dict) -> str:
    return str(record.get("host") or record.get("input") or record.get("name") or "").lower().rstrip(".")


def _dns_index(records: Iterable[dict]) -> dict[str, list[dict]]:
    index: dict[str, list[dict]] = {}
    for record in records:
        host = _record_host(record)
        if host:
            index.setdefault(host, []).append(record)
    return index


def _txt(index: dict[str, list[dict]], host: str) -> list[str]:
    values: list[str] = []
    for record in index.get(host.lower().rstrip("."), []):
        values.extend(_values(record, "txt", "txts", "all"))
    return values


def _assessment(
    check_id: str,
    title: str,
    category: str,
    severity: str,
    status: str,
    target: str,
    expected: str,
    actual: str,
    evidence: str,
    remediation: str,
    source: str = "native",
) -> Assessment:
    return Assessment(
        check_id,
        title,
        category,
        severity,
        status,
        target,
        expected,
        actual,
        evidence,
        remediation,
        source,
    )


def evaluate_email_posture(
    domains: Iterable[str],
    records: Iterable[dict],
    dkim_selectors: Iterable[str] = (),
) -> list[Assessment]:
    """Evaluate SPF, DMARC, MTA-STS, TLS-RPT, BIMI, and explicit DKIM names."""

    index = _dns_index(records)
    assessments: list[Assessment] = []
    selectors = sorted(set(selector.strip() for selector in dkim_selectors if selector.strip()))

    for domain in sorted(set(domains)):
        mx: list[str] = []
        for record in index.get(domain, []):
            mx.extend(_values(record, "mx"))
        assessments.append(
            _assessment(
                "EMAIL-MX-001",
                "Mail exchanger configuration",
                "Email",
                "medium",
                "PASS" if mx else "WARNING",
                domain,
                "Intentional MX records, or a documented null MX for a non-mail domain",
                "; ".join(mx) if mx else "No MX record captured",
                "; ".join(mx) or "No MX evidence",
                "Publish valid MX records, or publish a null MX if the domain never receives mail."
                if not mx
                else "No remediation required.",
            )
        )

        root_txt = _txt(index, domain)
        spf = [value for value in root_txt if "v=spf1" in value.lower()]
        if not spf:
            assessments.append(
                _assessment(
                    "EMAIL-SPF-001",
                    "SPF record is published",
                    "Email",
                    "high",
                    "FAIL",
                    domain,
                    "Exactly one v=spf1 TXT record",
                    "No SPF record found",
                    "; ".join(root_txt) or "No TXT evidence",
                    "Publish a single SPF record and keep DNS-triggering mechanisms within the ten-lookup limit.",
                )
            )
        elif len(spf) > 1:
            assessments.append(
                _assessment(
                    "EMAIL-SPF-001",
                    "SPF record is published",
                    "Email",
                    "high",
                    "FAIL",
                    domain,
                    "Exactly one v=spf1 TXT record",
                    f"{len(spf)} SPF records",
                    "; ".join(spf),
                    "Merge the policies into one SPF record.",
                )
            )
        else:
            lookup_terms = re.findall(
                r"(?i)(?:^|\s)(?:[+?~-]?)(include:|a(?=[:/\s]|$)|mx(?=[:/\s]|$)|exists:|redirect=)",
                spf[0],
            )
            status = "WARNING" if len(lookup_terms) > 10 else "PASS"
            assessments.append(
                _assessment(
                    "EMAIL-SPF-001",
                    "SPF record is published",
                    "Email",
                    "medium",
                    status,
                    domain,
                    "One SPF record with no more than ten DNS-triggering mechanisms",
                    f"One record; approximately {len(lookup_terms)} lookup mechanisms",
                    spf[0],
                    "Flatten or simplify SPF includes after verifying the complete recursive lookup count."
                    if status == "WARNING"
                    else "No remediation required.",
                )
            )

        dmarc_name = f"_dmarc.{domain}"
        dmarc = [value for value in _txt(index, dmarc_name) if "v=dmarc1" in value.lower()]
        if not dmarc:
            assessments.append(
                _assessment(
                    "EMAIL-DMARC-001",
                    "DMARC enforcement policy",
                    "Email",
                    "high",
                    "FAIL",
                    domain,
                    "DMARC record with p=quarantine or p=reject",
                    "No DMARC record found",
                    "No v=DMARC1 TXT evidence",
                    "Publish DMARC, validate legitimate senders, then progress to p=quarantine or p=reject.",
                )
            )
        else:
            policy = re.search(r"(?i)(?:^|;)\s*p\s*=\s*([^;\s]+)", dmarc[0])
            policy_value = policy.group(1).lower() if policy else "missing"
            percentage = re.search(
                r"(?i)(?:^|;)\s*pct\s*=\s*(\d+)",
                dmarc[0],
            )
            percentage_value = (
                int(percentage.group(1)) if percentage else 100
            )
            status = (
                "PASS"
                if policy_value in {"quarantine", "reject"}
                and percentage_value == 100
                else "WARNING"
            )
            assessments.append(
                _assessment(
                    "EMAIL-DMARC-001",
                    "DMARC enforcement policy",
                    "Email",
                    "high",
                    status,
                    domain,
                    "p=quarantine or p=reject",
                    f"p={policy_value}; pct={percentage_value}",
                    dmarc[0],
                    "Move from monitoring to quarantine/reject after reviewing aggregate reports."
                    if status == "WARNING"
                    else "No remediation required.",
                )
            )

        for check_id, label, name, prefix, severity, remediation in (
            (
                "EMAIL-MTASTS-001",
                "MTA-STS DNS policy identifier",
                f"_mta-sts.{domain}",
                "v=stsv1",
                "medium",
                "Publish an MTA-STS TXT identifier and a valid HTTPS policy.",
            ),
            (
                "EMAIL-TLSRPT-001",
                "SMTP TLS reporting",
                f"_smtp._tls.{domain}",
                "v=tlsrptv1",
                "low",
                "Publish a TLS-RPT record with a monitored rua destination.",
            ),
        ):
            matches = [value for value in _txt(index, name) if prefix in value.lower()]
            assessments.append(
                _assessment(
                    check_id,
                    label,
                    "Email",
                    severity,
                    "PASS" if matches else "WARNING",
                    domain,
                    f"A valid {prefix} TXT record",
                    matches[0] if matches else "Not found",
                    "; ".join(matches) or "No matching TXT evidence",
                    "No remediation required." if matches else remediation,
                )
            )

        bimi = [
            value
            for value in _txt(index, f"default._bimi.{domain}")
            if "v=bimi1" in value.lower()
        ]
        assessments.append(
            _assessment(
                "EMAIL-BIMI-001",
                "BIMI record",
                "Email",
                "info",
                "PASS" if bimi else "NOT_APPLICABLE",
                domain,
                "Optional v=BIMI1 record",
                bimi[0] if bimi else "Not published",
                "; ".join(bimi) or "BIMI is optional",
                "Consider BIMI after DMARC enforcement is established." if not bimi else "No remediation required.",
            )
        )

        for selector in selectors:
            name = f"{selector}._domainkey.{domain}"
            values = _txt(index, name)
            assessments.append(
                _assessment(
                    "EMAIL-DKIM-001",
                    f"DKIM selector {selector}",
                    "Email",
                    "medium",
                    "PASS" if values else "FAIL",
                    domain,
                    f"TXT record at {name}",
                    values[0] if values else "Not found",
                    "; ".join(values) or "No TXT evidence",
                    "Publish the selector's DKIM public key or remove the selector from the expected configuration.",
                )
            )

    return assessments


def _headers(record: dict) -> dict[str, str]:
    header_value = (
        record.get("header")
        or record.get("headers")
        or record.get("response_header")
        or record.get("response-headers")
        or {}
    )
    if isinstance(header_value, dict):
        return {str(key).lower(): str(value) for key, value in header_value.items()}
    output: dict[str, str] = {}
    if isinstance(header_value, str):
        for line in header_value.splitlines():
            if ":" in line:
                key, value = line.split(":", 1)
                output[key.strip().lower()] = value.strip()
    return output


def evaluate_web_posture(records: Iterable[dict]) -> list[Assessment]:
    """Evaluate common HTTP response-header and cookie controls."""

    assessments: list[Assessment] = []
    for record in records:
        url = str(record.get("url") or "")
        if not url:
            continue
        headers = _headers(record)
        parsed = urlsplit(url)
        checks = (
            ("WEB-CSP-001", "Content Security Policy", "content-security-policy", "medium"),
            ("WEB-NOSNIFF-001", "MIME sniffing protection", "x-content-type-options", "low"),
            ("WEB-REFERRER-001", "Referrer policy", "referrer-policy", "low"),
            ("WEB-PERMISSIONS-001", "Permissions policy", "permissions-policy", "low"),
        )
        for check_id, title, header, severity in checks:
            actual = headers.get(header)
            assessments.append(
                _assessment(
                    check_id,
                    title,
                    "Web headers",
                    severity,
                    "PASS" if actual else "WARNING",
                    url,
                    f"{header} response header",
                    actual or "Missing",
                    actual or "Header not present in captured response",
                    "Define and test an application-appropriate response-header policy."
                    if not actual
                    else "No remediation required.",
                    "httpx",
                )
            )

        csp = headers.get("content-security-policy", "")
        frame_control = headers.get("x-frame-options", "")
        has_frame_ancestors = "frame-ancestors" in csp.lower()
        assessments.append(
            _assessment(
                "WEB-FRAME-001",
                "Clickjacking protection",
                "Web headers",
                "medium",
                "PASS" if frame_control or has_frame_ancestors else "WARNING",
                url,
                "X-Frame-Options or a CSP frame-ancestors directive",
                frame_control
                or ("CSP frame-ancestors" if has_frame_ancestors else "Missing"),
                frame_control or csp or "No frame-control evidence",
                "Define an appropriate CSP frame-ancestors policy; retain X-Frame-Options for legacy clients."
                if not frame_control and not has_frame_ancestors
                else "No remediation required.",
                "httpx",
            )
        )

        cookies = headers.get("set-cookie", "")
        cookie_flags = cookies.lower()
        missing_cookie_flags = [
            flag
            for flag in ("secure", "httponly", "samesite")
            if flag not in cookie_flags
        ]
        cookie_status = (
            "NOT_APPLICABLE"
            if not cookies
            else ("WARNING" if missing_cookie_flags else "PASS")
        )
        assessments.append(
            _assessment(
                "WEB-COOKIE-001",
                "Session cookie security attributes",
                "Web headers",
                "medium",
                cookie_status,
                url,
                "Relevant cookies use Secure, HttpOnly, and SameSite",
                (
                    "No Set-Cookie header"
                    if not cookies
                    else (
                        f"Missing: {', '.join(missing_cookie_flags)}"
                        if missing_cookie_flags
                        else "Flags present"
                    )
                ),
                cookies or "No cookie evidence",
                "Apply Secure, HttpOnly, and an application-appropriate SameSite attribute to session cookies."
                if missing_cookie_flags
                else "No remediation required.",
                "httpx",
            )
        )

        hsts = headers.get("strict-transport-security")
        hsts_status = (
            "NOT_APPLICABLE"
            if parsed.scheme != "https"
            else ("PASS" if hsts else "FAIL")
        )
        assessments.append(
            _assessment(
                "WEB-HSTS-001",
                "HTTP Strict Transport Security",
                "Web headers",
                "medium",
                hsts_status,
                url,
                "Strict-Transport-Security on HTTPS responses",
                hsts or ("HTTP service" if parsed.scheme != "https" else "Missing"),
                hsts or "Header not present",
                "Add HSTS after confirming the site and required subdomains are HTTPS-only."
                if hsts_status == "FAIL"
                else "No remediation required.",
                "httpx",
            )
        )

        cors = headers.get("access-control-allow-origin", "")
        credentials = headers.get("access-control-allow-credentials", "").lower()
        unsafe_cors = cors.strip() == "*" and credentials == "true"
        assessments.append(
            _assessment(
                "WEB-CORS-001",
                "CORS wildcard with credentials",
                "Web headers",
                "high",
                "FAIL" if unsafe_cors else "PASS",
                url,
                "Do not combine wildcard origins with credentialed requests",
                f"origin={cors or 'not set'}; credentials={credentials or 'not set'}",
                f"Access-Control-Allow-Origin: {cors}; Access-Control-Allow-Credentials: {credentials}",
                "Use an explicit allowlist and validate the Origin header."
                if unsafe_cors
                else "No remediation required.",
                "httpx",
            )
        )
    return assessments


def _parse_expiry(value: object) -> datetime | None:
    if value is None:
        return None
    text = str(value).strip()
    if not text:
        return None
    try:
        parsed = datetime.fromisoformat(text.replace("Z", "+00:00"))
    except ValueError:
        try:
            parsed = parsedate_to_datetime(text)
        except (TypeError, ValueError, OverflowError):
            return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc)


def evaluate_tls_posture(records: Iterable[dict]) -> list[Assessment]:
    """Evaluate certificate trust, expiry, protocol, and obvious weak ciphers."""

    assessments: list[Assessment] = []
    now = datetime.now(timezone.utc)
    for record in records:
        host = str(record.get("host") or record.get("ip") or "")
        port = str(record.get("port") or 443)
        target = f"{host}:{port}"
        flags = [
            name
            for key, name in (
                ("self_signed", "self-signed"),
                ("mismatched", "name mismatch"),
                ("untrusted", "untrusted"),
                ("revoked", "revoked"),
            )
            if record.get(key)
        ]
        assessments.append(
            _assessment(
                "TLS-TRUST-001",
                "Certificate trust and identity",
                "TLS",
                "high",
                "FAIL" if flags else "PASS",
                target,
                "Trusted, non-revoked certificate matching the service name",
                ", ".join(flags) or "No trust flags reported",
                str(record.get("subject_cn") or record.get("subject_dn") or record),
                "Replace the certificate and correct the served chain/name configuration."
                if flags
                else "No remediation required.",
                "tlsx",
            )
        )

        expires = _parse_expiry(record.get("not_after") or record.get("not-after"))
        if not expires:
            expiry_status = "WARNING"
            actual = "Expiry could not be parsed"
        else:
            days = int((expires - now).total_seconds() // 86400)
            expiry_status = "FAIL" if days < 0 else ("WARNING" if days < 30 else "PASS")
            actual = f"{expires.isoformat()} ({days} days)"
        assessments.append(
            _assessment(
                "TLS-EXPIRY-001",
                "Certificate expiry",
                "TLS",
                "high",
                expiry_status,
                target,
                "Certificate valid for at least 30 more days",
                actual,
                str(record.get("not_after") or ""),
                "Renew and deploy the certificate before expiry."
                if expiry_status in {"FAIL", "WARNING"}
                else "No remediation required.",
                "tlsx",
            )
        )

        version = str(record.get("tls_version") or record.get("version") or "")
        weak_version = version.lower() in {"ssl3", "sslv3", "tls1.0", "tlsv1.0", "tls1.1", "tlsv1.1"}
        cipher = str(record.get("cipher") or record.get("cipher_suite") or "")
        weak_cipher = bool(re.search(r"(?i)(RC4|3DES|DES|NULL|EXPORT|MD5)", cipher))
        assessments.append(
            _assessment(
                "TLS-PROTOCOL-001",
                "TLS protocol and cipher",
                "TLS",
                "high",
                "FAIL" if weak_version or weak_cipher else ("WARNING" if not version else "PASS"),
                target,
                "TLS 1.2+ without obsolete cipher suites",
                f"{version or 'unknown'} / {cipher or 'unknown'}",
                f"version={version}; cipher={cipher}",
                "Disable SSLv3/TLS 1.0/TLS 1.1 and obsolete cipher suites."
                if weak_version or weak_cipher
                else "Confirm protocol support with a dedicated TLS scanner."
                if not version
                else "No remediation required.",
                "tlsx",
            )
        )
    return assessments


def evaluate_dns_posture(domains: Iterable[str], records: Iterable[dict]) -> list[Assessment]:
    """Evaluate CAA presence using captured DNS records."""

    index = _dns_index(records)
    assessments: list[Assessment] = []
    for domain in sorted(set(domains)):
        caa: list[str] = []
        for record in index.get(domain, []):
            caa.extend(_values(record, "caa"))
        assessments.append(
            _assessment(
                "DNS-CAA-001",
                "Certificate Authority Authorization",
                "DNS",
                "low",
                "PASS" if caa else "WARNING",
                domain,
                "One or more intentional CAA records",
                "; ".join(caa) if caa else "No CAA record captured",
                "; ".join(caa) or "No CAA evidence",
                "Publish restrictive CAA issue/issuewild directives after confirming certificate providers."
                if not caa
                else "No remediation required.",
                "dnsx",
            )
        )
    return assessments


def build_posture_assessments(
    domains: Iterable[str],
    dns_records: Iterable[dict],
    email_records: Iterable[dict],
    live_records: Iterable[dict],
    tls_records: Iterable[dict],
    dkim_selectors: Iterable[str] = (),
    enabled: Iterable[str] = ("dns", "email", "web", "tls"),
) -> list[Assessment]:
    """Build enabled native assessments from existing tool evidence."""

    enabled = set(enabled)
    assessments: list[Assessment] = []
    if "dns" in enabled:
        assessments.extend(evaluate_dns_posture(domains, dns_records))
    if "email" in enabled:
        assessments.extend(
            evaluate_email_posture(domains, email_records, dkim_selectors)
        )
    if "web" in enabled:
        assessments.extend(evaluate_web_posture(live_records))
    if "tls" in enabled:
        assessments.extend(evaluate_tls_posture(tls_records))
    return assessments
