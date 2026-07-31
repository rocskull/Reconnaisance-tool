import csv
import json
import tempfile
import unittest
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from unittest import mock

from recon_core import (
    build_posture_assessments,
    build_run_directory,
    classify_run_health,
    normalize_client_name,
    parse_gitleaks_reports,
    parse_testssl_reports,
    parse_zap_reports,
    query_rdap,
    write_consolidated_reports,
)
from recon_core.artifacts import (
    extract_domain_ip_mapping,
    write_domain_ip_inventory,
)
from recon_core.scope import build_scope


@dataclass
class Result:
    status: str


class ReconCoreTests(unittest.TestCase):
    def test_domain_ip_inventory_reconciles_cidr_and_exclusions(self):
        scope = build_scope(
            ["example.com"],
            ["192.0.2.0/30"],
            ["2001:db8::2"],
        )
        records = [
            {
                "host": "app.example.com",
                "a": ["192.0.2.1", "198.51.100.7"],
                "aaaa": ["2001:db8::1", "2001:db8::2"],
            },
            {
                "host": "api.example.com",
                "answers": [
                    {"type": "A", "data": "192.0.2.2"},
                    {"type": "CNAME", "data": "edge.example.net"},
                ],
            },
            {
                "host": "outside.example.net",
                "a": ["203.0.113.10"],
            },
        ]
        mapping = extract_domain_ip_mapping(records, scope)

        with tempfile.TemporaryDirectory() as temporary_directory:
            inventory = write_domain_ip_inventory(
                mapping,
                scope,
                Path(temporary_directory),
            )
            with inventory.mapping_file.open(
                encoding="utf-8",
                newline="",
            ) as handle:
                rows = list(csv.DictReader(handle))

        self.assertEqual(
            mapping["api.example.com"],
            ("192.0.2.2",),
        )
        self.assertNotIn("outside.example.net", mapping)
        self.assertEqual(
            set(inventory.missing_addresses),
            {"198.51.100.7", "2001:db8::1"},
        )
        self.assertIn("2001:db8::2", inventory.resolved_addresses)
        self.assertNotIn("2001:db8::2", inventory.eligible_addresses)
        statuses = {
            (row["Subdomain"], row["IPAddress"]): row["Status"]
            for row in rows
        }
        self.assertEqual(
            statuses[("app.example.com", "192.0.2.1")],
            "IN_CIDR_SCOPE",
        )
        self.assertEqual(
            statuses[("app.example.com", "2001:db8::2")],
            "EXCLUDED",
        )

    def test_domain_only_inventory_creates_derived_targets(self):
        scope = build_scope(
            ["example.com"],
            [],
            ["198.51.100.9"],
        )
        mapping = extract_domain_ip_mapping(
            [
                {
                    "host": "app.example.com",
                    "a": ["192.0.2.25", "198.51.100.9"],
                }
            ],
            scope,
        )
        with tempfile.TemporaryDirectory() as temporary_directory:
            inventory = write_domain_ip_inventory(
                mapping,
                scope,
                Path(temporary_directory),
            )

        self.assertEqual(
            inventory.eligible_addresses,
            ("192.0.2.25",),
        )
        self.assertEqual(inventory.missing_addresses, ())

    def test_client_name_and_run_directory_are_safe_and_unique(self):
        self.assertEqual(normalize_client_name("  ACME / North  "), "ACME_North")
        with tempfile.TemporaryDirectory() as temporary_directory:
            run_directory = build_run_directory(
                Path(temporary_directory),
                "ACME / North",
                datetime(2026, 7, 31, 12, 0, tzinfo=timezone.utc),
                "abcdef0123456789",
            )

            self.assertEqual(run_directory.parent.name, "ACME_North")
            self.assertRegex(
                run_directory.name,
                r"^20260731_120000_000000_abcdef012345$",
            )

    def test_health_classification(self):
        self.assertEqual(classify_run_health([Result("ok")]), "SUCCESS")
        self.assertEqual(
            classify_run_health([Result("ok"), Result("timed-out")]),
            "PARTIAL",
        )
        self.assertEqual(classify_run_health([Result("skipped")]), "FAILED")
        self.assertEqual(classify_run_health([], dry_run=True), "DRY_RUN")

    def test_posture_checks_and_machine_readable_reports(self):
        email_records = [
            {"host": "example.com", "txt": ["v=spf1 -all"]},
            {"host": "_dmarc.example.com", "txt": ["v=DMARC1; p=reject"]},
            {"host": "_mta-sts.example.com", "txt": ["v=STSv1; id=1"]},
            {
                "host": "_smtp._tls.example.com",
                "txt": ["v=TLSRPTv1; rua=mailto:tls@example.com"],
            },
        ]
        live_records = [
            {
                "url": "https://app.example.com",
                "header": {
                    "Strict-Transport-Security": "max-age=31536000",
                    "Content-Security-Policy": "default-src 'self'",
                    "X-Content-Type-Options": "nosniff",
                    "Referrer-Policy": "same-origin",
                    "Permissions-Policy": "geolocation=()",
                },
            }
        ]
        assessments = build_posture_assessments(
            ["example.com"],
            [{"host": "example.com", "caa": ["0 issue letsencrypt.org"]}],
            email_records,
            live_records,
            [],
            enabled={"dns", "email", "web"},
        )
        statuses = {item.check_id: item.status for item in assessments}
        self.assertEqual(statuses["DNS-CAA-001"], "PASS")
        self.assertEqual(statuses["EMAIL-DMARC-001"], "PASS")
        self.assertEqual(statuses["WEB-HSTS-001"], "PASS")

        with tempfile.TemporaryDirectory() as temporary_directory:
            paths = write_consolidated_reports(
                Path(temporary_directory),
                {"schema_version": 1, "run": {"health": "SUCCESS"}},
                [],
                assessments,
            )
            report = json.loads(
                paths["JSON report"].read_text(encoding="utf-8")
            )
            with paths["CSV report"].open(encoding="utf-8-sig", newline="") as handle:
                rows = list(csv.DictReader(handle))

            self.assertEqual(report["run"]["health"], "SUCCESS")
            self.assertEqual(len(rows), len(assessments))
            self.assertTrue(paths["SARIF report"].is_file())

    def test_external_report_adapters_normalize_findings(self):
        with tempfile.TemporaryDirectory() as temporary_directory:
            root = Path(temporary_directory)
            zap = root / "zap.json"
            gitleaks = root / "gitleaks.json"
            testssl = root / "testssl.json"
            zap.write_text(
                json.dumps(
                    {
                        "site": [
                            {
                                "@name": "https://app.example.com",
                                "alerts": [
                                    {
                                        "pluginid": "10020",
                                        "alert": "Header missing",
                                        "riskdesc": "Medium (Medium)",
                                        "instances": [
                                            {"uri": "https://app.example.com/"}
                                        ],
                                    }
                                ],
                            }
                        ]
                    }
                ),
                encoding="utf-8",
            )
            gitleaks.write_text(
                json.dumps(
                    [
                        {
                            "RuleID": "example-token",
                            "Description": "Example token",
                            "File": "config.txt",
                            "StartLine": 7,
                        }
                    ]
                ),
                encoding="utf-8",
            )
            testssl.write_text(
                json.dumps(
                    {
                        "scanResult": [
                            {
                                "targetHost": "app.example.com/192.0.2.2",
                                "findings": [
                                    {
                                        "id": "TLS1",
                                        "severity": "HIGH",
                                        "finding": "TLS 1.0 offered",
                                    }
                                ],
                            }
                        ]
                    }
                ),
                encoding="utf-8",
            )

            findings = [
                *parse_zap_reports([zap]),
                *parse_gitleaks_reports([gitleaks]),
                *parse_testssl_reports([testssl]),
            ]

        self.assertEqual(
            {finding["source"] for finding in findings},
            {"owasp-zap", "gitleaks", "testssl.sh"},
        )
        self.assertTrue(all(finding["severity"] in {"high", "medium"} for finding in findings))

    def test_rdap_queries_only_supplied_seeds_and_writes_evidence(self):
        response = mock.MagicMock()
        response.__enter__.return_value.read.return_value = json.dumps(
            {
                "handle": "NET-192-0-2-0-1",
                "name": "TEST-NET-1",
                "country": "US",
                "entities": [{"handle": "EXAMPLE"}],
            }
        ).encode("utf-8")
        with tempfile.TemporaryDirectory() as temporary_directory:
            with mock.patch(
                "recon_core.rdap.urllib.request.urlopen",
                return_value=response,
            ) as urlopen:
                outcomes = query_rdap(
                    ["example.com"],
                    ["192.0.2.0/24"],
                    Path(temporary_directory),
                    retries=0,
                    workers=2,
                )

            outputs_exist = all(
                outcome.output and outcome.output.is_file()
                for outcome in outcomes
            )

        self.assertEqual(len(outcomes), 2)
        self.assertEqual(urlopen.call_count, 2)
        self.assertTrue(outputs_exist)
        self.assertTrue(all(outcome.status == "ok" for outcome in outcomes))


if __name__ == "__main__":
    unittest.main()
