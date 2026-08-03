import json
import tempfile
import unittest
from datetime import datetime, timezone
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

import recon_automation as recon


class ReconAutomationTests(unittest.TestCase):
    def test_scope_filters_domains_urls_and_network_exclusions(self):
        scope = recon.build_scope(
            ["example.com"],
            ["192.0.2.0/29"],
            ["blocked.example.com", "192.0.2.4/30"],
        )
        self.assertTrue(scope.domain_allowed("api.example.com"))
        self.assertFalse(scope.domain_allowed("blocked.example.com"))
        self.assertFalse(scope.domain_allowed("example.com.evil.test"))
        self.assertTrue(scope.url_allowed("https://api.example.com/path"))
        self.assertFalse(scope.url_allowed("https://example.net/path"))
        self.assertTrue(scope.ip_allowed("192.0.2.2"))
        self.assertFalse(scope.ip_allowed("192.0.2.6"))

        targets = recon.apply_network_exclusions(
            ["192.0.2.0/29"], scope.excluded_networks
        )
        self.assertEqual(targets, ["192.0.2.0/30"])

    def test_exact_scope_accepts_seed_subdomains_without_their_children(self):
        scope = recon.build_scope(
            ["portal.example.com", "api.example.com"],
            [],
            allow_subdomains=False,
        )

        self.assertTrue(scope.domain_allowed("portal.example.com"))
        self.assertTrue(scope.domain_allowed("api.example.com"))
        self.assertFalse(scope.domain_allowed("dev.portal.example.com"))
        self.assertFalse(scope.domain_allowed("www.example.com"))

    def test_discovered_subdomain_prompt_controls_active_scope(self):
        args = SimpleNamespace(
            discovered_subdomains="ask",
            dry_run=False,
        )
        context = SimpleNamespace(domains=("example.com",))
        enumeration = SimpleNamespace(
            subdomains=("app.example.com", "api.example.com"),
        )

        approved = recon.resolve_discovered_subdomain_policy(
            args,
            context,
            enumeration,
            input_function=lambda _: "yes",
            interactive=True,
        )
        declined = recon.resolve_discovered_subdomain_policy(
            args,
            context,
            enumeration,
            input_function=lambda _: "no",
            interactive=True,
        )

        self.assertEqual(approved, "scan")
        self.assertEqual(declined, "report-only")

    def test_unlisted_resolved_ip_prompt_controls_direct_ip_scans(self):
        args = SimpleNamespace(
            resolved_ip_targets="ask",
            dry_run=False,
        )
        context = SimpleNamespace(
            scope=recon.build_scope(
                ["example.com"],
                ["192.0.2.0/24"],
            )
        )
        dns = SimpleNamespace(
            missing_ip_addresses=("198.51.100.25",),
            eligible_ip_addresses=("198.51.100.25",),
        )

        approved = recon.resolve_resolved_ip_policy(
            args,
            context,
            dns,
            input_function=lambda _: "y",
            interactive=True,
        )
        declined = recon.resolve_resolved_ip_policy(
            args,
            context,
            dns,
            input_function=lambda _: "",
            interactive=True,
        )

        self.assertEqual(approved, "scan")
        self.assertEqual(declined, "report-only")

    def test_profiles_and_module_overrides(self):
        passive = recon.PROFILES["passive"]
        balanced = recon.PROFILES["balanced"]
        deep = recon.PROFILES["deep"]
        self.assertNotIn("naabu", passive.modules)
        self.assertIn("naabu", balanced.modules)
        self.assertIn("alterx", deep.modules)
        modules = recon.resolve_modules(balanced, ["takeover"], ["eyewitness"])
        self.assertIn("takeover", modules)
        self.assertNotIn("eyewitness", modules)

    def test_client_and_output_root_are_prompted_when_omitted(self):
        with tempfile.TemporaryDirectory() as temporary_directory:
            with mock.patch(
                "builtins.input",
                side_effect=["Example Client", temporary_directory],
            ):
                client = recon.require_client_name(None)
                output_root = recon.require_output_root(None)

        self.assertEqual(client, "Example Client")
        self.assertEqual(output_root, Path(temporary_directory).resolve())

    def test_naabu_port_arguments(self):
        self.assertEqual(recon.naabu_port_arguments("-"), ["-p", "-"])
        self.assertEqual(
            recon.naabu_port_arguments("top-1000"), ["-top-ports", "1000"]
        )
        self.assertEqual(
            recon.naabu_port_arguments("80,443"), ["-p", "80,443"]
        )

    def test_parse_naabu_json_and_text(self):
        with tempfile.TemporaryDirectory() as temporary_directory:
            path = Path(temporary_directory) / "naabu.jsonl"
            path.write_text(
                "\n".join(
                    [
                        json.dumps({"host": "app.example.com", "ip": "192.0.2.1", "port": 443}),
                        json.dumps({"ip": "192.0.2.2", "port": 80}),
                        "legacy.example.com:8443",
                    ]
                ),
                encoding="utf-8",
            )
            port_map = recon.parse_naabu(path)

        self.assertEqual(port_map[443], {"app.example.com"})
        self.assertEqual(port_map[80], {"192.0.2.2"})
        self.assertEqual(port_map[8443], {"legacy.example.com"})

    def test_naabu_results_are_scope_filtered_before_downstream_use(self):
        scope = recon.build_scope(["example.com"], ["192.0.2.0/29"])
        filtered, rejected = recon.filter_scoped_port_map(
            {
                443: {"app.example.com", "outside.example.net"},
                8080: {"192.0.2.2", "198.51.100.10"},
            },
            scope,
        )

        self.assertEqual(filtered[443], {"app.example.com"})
        self.assertEqual(filtered[8080], {"192.0.2.2"})
        self.assertEqual(
            rejected,
            ["198.51.100.10:8080", "outside.example.net:443"],
        )

    def test_parse_httpx_and_build_web_targets(self):
        with tempfile.TemporaryDirectory() as temporary_directory:
            path = Path(temporary_directory) / "httpx.jsonl"
            path.write_text(
                json.dumps(
                    {
                        "url": "https://app.example.com",
                        "status-code": 200,
                        "title": "Example",
                    }
                ),
                encoding="utf-8",
            )
            urls, records = recon.parse_httpx(path)

        targets = recon.build_web_targets(
            {80: {"192.0.2.10"}, 8443: {"app.example.com"}}, urls
        )
        self.assertEqual(len(records), 1)
        self.assertIn("https://app.example.com", targets)
        self.assertIn("http://192.0.2.10", targets)
        self.assertIn("https://app.example.com:8443", targets)
        self.assertIn(
            "https://api.example.com:9443",
            recon.build_web_targets({}, ["https://api.example.com:9443"]),
        )

    def test_run_task_removes_stale_output_and_reports_missing_command(self):
        with tempfile.TemporaryDirectory() as temporary_directory:
            output = Path(temporary_directory) / "stale.json"
            output.write_text('{"stale": true}', encoding="utf-8")
            result = recon.run_task(
                recon.CommandTask(
                    "missing",
                    ["recon_command_that_does_not_exist"],
                    expected_outputs=(output,),
                )
            )
            output_exists = output.exists()

        self.assertEqual(result.status, "skipped")
        self.assertFalse(output_exists)

    def test_run_task_timeout_is_distinct_from_process_failure(self):
        task = recon.CommandTask(
            "timeout",
            ["available-command"],
            timeout=1,
        )
        with (
            mock.patch.object(recon, "command_available", return_value=True),
            mock.patch.object(
                recon.subprocess,
                "run",
                side_effect=recon.subprocess.TimeoutExpired(
                    task.command,
                    timeout=1,
                ),
            ),
        ):
            result = recon.run_task(task)

        self.assertEqual(result.status, "timed-out")

    def test_tls_san_names_are_scope_filtered(self):
        scope = recon.build_scope(["example.com"], [])
        names = recon.extract_tls_names(
            [
                {
                    "subject_cn": "www.example.com",
                    "subject_an": [
                        "*.api.example.com",
                        "outside.example.net",
                    ],
                }
            ],
            scope,
        )
        self.assertEqual(names, ["api.example.com", "www.example.com"])

    def test_parse_nuclei(self):
        with tempfile.TemporaryDirectory() as temporary_directory:
            path = Path(temporary_directory) / "nuclei.jsonl"
            path.write_text(
                json.dumps(
                    {
                        "template-id": "example-template",
                        "matched-at": "https://app.example.com",
                        "info": {"name": "Example finding", "severity": "high"},
                    }
                ),
                encoding="utf-8",
            )
            counts, findings = recon.parse_nuclei(path)

        self.assertEqual(counts["high"], 1)
        self.assertEqual(findings[0]["template"], "example-template")

    def test_state_database_and_change_detection(self):
        with tempfile.TemporaryDirectory() as temporary_directory:
            database = Path(temporary_directory) / "state.sqlite3"
            connection = recon.initialize_state_database(database)
            started = datetime(2026, 1, 1, tzinfo=timezone.utc)
            try:
                recon.save_state_run(
                    connection,
                    "run-1",
                    "scope-a",
                    started,
                    started,
                    "balanced",
                    Path(temporary_directory),
                    {"service": {"one.example:443"}, "domain": {"example.com"}},
                )
                run_id, previous = recon.previous_observations(
                    connection, "scope-a", "balanced"
                )
            finally:
                connection.close()

            changes = recon.compare_observations(
                previous,
                {
                    "service": {"one.example:443", "two.example:8443"},
                    "domain": {"example.com"},
                },
            )

        self.assertEqual(run_id, "run-1")
        self.assertEqual(changes["service"]["added"], ["two.example:8443"])
        self.assertEqual(changes["service"]["removed"], [])

    def test_end_to_end_dry_run_generates_report(self):
        with tempfile.TemporaryDirectory() as temporary_directory:
            root = Path(temporary_directory)
            targets = root / "targets.txt"
            domains = root / "domains.txt"
            output = root / "output"
            targets.write_text("192.0.2.10\n192.0.2.0/30\n", encoding="utf-8")
            domains.write_text(
                "portal.example.com\napi.example.com\n",
                encoding="utf-8",
            )

            returncode = recon.main(
                [
                    "--cidr-file",
                    str(targets),
                    "--domain-file",
                    str(domains),
                    "--output-dir",
                    str(output),
                    "--client-name",
                    "Example Client",
                    "--dry-run",
                ]
            )

            self.assertEqual(returncode, 0)
            client_directory = output / "Example_Client"
            run_directories = list(client_directory.iterdir())
            self.assertEqual(len(run_directories), 1)
            run_directory = run_directories[0]
            self.assertTrue((run_directory / "report.html").is_file())
            self.assertTrue((run_directory / "report.json").is_file())
            self.assertTrue((run_directory / "report.csv").is_file())
            self.assertTrue((run_directory / "report.sarif").is_file())
            self.assertIn(
                "External Reconnaissance Report",
                (run_directory / "report.html").read_text(encoding="utf-8"),
            )
            self.assertIn(
                "Changes since previous run",
                (run_directory / "report.html").read_text(encoding="utf-8"),
            )
            report = json.loads(
                (run_directory / "report.json").read_text(encoding="utf-8")
            )
            self.assertEqual(report["client"]["name"], "Example Client")
            self.assertEqual(report["run"]["health"], "DRY_RUN")

    def test_domain_only_dry_run_creates_ip_inventory_artifacts(self):
        with tempfile.TemporaryDirectory() as temporary_directory:
            root = Path(temporary_directory)
            domains = root / "domains.txt"
            output = root / "output"
            domains.write_text(
                "portal.example.com\napi.example.com\n",
                encoding="utf-8",
            )

            returncode = recon.main(
                [
                    "--domain-file",
                    str(domains),
                    "--output-dir",
                    str(output),
                    "--client-name",
                    "Domain Only",
                    "--dry-run",
                ]
            )

            self.assertEqual(returncode, 0)
            run_directory = next(
                (output / "Domain_Only").iterdir()
            )
            self.assertTrue(
                (
                    run_directory
                    / "dnsx"
                    / "subdomain_ip_mapping.csv"
                ).is_file()
            )
            self.assertTrue(
                (
                    run_directory
                    / "dnsx"
                    / "resolved_ip_addresses.txt"
                ).is_file()
            )
            self.assertTrue(
                (
                    run_directory
                    / "dnsx"
                    / "missing_ips_from_cidr.txt"
                ).is_file()
            )
            report = json.loads(
                (run_directory / "report.json").read_text(
                    encoding="utf-8"
                )
            )
            self.assertEqual(report["summary"]["seed_targets"], 0)
            self.assertEqual(
                report["scope"]["domains"],
                ["api.example.com", "portal.example.com"],
            )
            self.assertEqual(
                report["scope"]["derived_ip_targets"],
                [],
            )


if __name__ == "__main__":
    unittest.main()
