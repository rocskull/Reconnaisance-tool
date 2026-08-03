import inspect
import json
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

import recon_automation
from recon_core.context import FrozenNamespace, RunContext
from recon_core.execution import CommandResult
from recon_core.phases import (
    EnumerationOutput,
    authorize_resolved_ip_targets,
    run_discovery_phase,
    run_dns_phase,
    run_enrichment_phase,
    run_enumeration_phase,
    run_validation_phase,
)
from recon_core.scope import build_scope


class PhaseArchitectureTests(unittest.TestCase):
    def test_each_execution_phase_has_its_own_module(self):
        expected_modules = {
            run_enumeration_phase: "recon_core.phases.enumeration",
            run_dns_phase: "recon_core.phases.dns",
            run_discovery_phase: "recon_core.phases.discovery",
            run_enrichment_phase: "recon_core.phases.enrichment",
            run_validation_phase: "recon_core.phases.validation",
        }

        for phase, module_name in expected_modules.items():
            with self.subTest(phase=phase.__name__):
                self.assertEqual(phase.__module__, module_name)

    def test_orchestrator_sequences_phases_without_building_tasks(self):
        source = inspect.getsource(recon_automation.main)
        phase_calls = [
            "run_enumeration_phase(",
            "run_dns_phase(",
            "run_discovery_phase(",
            "run_enrichment_phase(",
            "run_validation_phase(",
        ]

        positions = [source.index(call) for call in phase_calls]
        self.assertEqual(positions, sorted(positions))
        self.assertNotIn("CommandTask(", source)

    def test_run_context_is_immutable(self):
        self.assertTrue(
            getattr(RunContext, "__dataclass_params__").frozen
        )
        arguments = FrozenNamespace(
            SimpleNamespace(modules=["dnsx"], options={"rate": 10})
        )
        self.assertEqual(arguments.modules, ("dnsx",))
        with self.assertRaises(AttributeError):
            arguments.modules = ()

    def test_context_can_promote_domain_derived_ip_targets(self):
        context = RunContext.create(
            args=SimpleNamespace(dry_run=True, workers=1),
            scope=build_scope(["example.com"], []),
            profile_name="balanced",
            modules=frozenset({"dnsx"}),
            domains=["example.com"],
            targets=[],
            dirs={},
            cloud_enum_command="cloud_enum",
            naabu_ports="top-100",
            naabu_rate=100,
            nuclei_rate=10,
            katana_depth=1,
            nmap_default_scripts=False,
            task_retries=0,
        )

        promoted = context.with_active_targets(["192.0.2.25"])

        self.assertFalse(context.scope.ip_allowed("192.0.2.25"))
        self.assertTrue(promoted.scope.ip_allowed("192.0.2.25"))
        self.assertEqual(promoted.targets, ("192.0.2.25",))

    def test_dns_phase_requires_consent_for_ip_missing_from_supplied_list(self):
        with tempfile.TemporaryDirectory() as temporary_directory:
            root = Path(temporary_directory)
            dirs = {
                name: root / name
                for name in ("dnsx", "puredns", "logs", "email", "subdomains")
            }
            for directory in dirs.values():
                directory.mkdir(parents=True)
            context = RunContext.create(
                args=SimpleNamespace(
                    dry_run=False,
                    workers=1,
                    puredns_resolvers=None,
                    puredns_trusted_resolvers=None,
                    dkim_selector=[],
                ),
                scope=build_scope(
                    ["example.com"],
                    ["192.0.2.0/30"],
                ),
                profile_name="balanced",
                modules=frozenset({"dnsx"}),
                domains=["example.com"],
                targets=["192.0.2.0/30"],
                dirs=dirs,
                cloud_enum_command="cloud_enum",
                naabu_ports="top-100",
                naabu_rate=100,
                nuclei_rate=10,
                katana_depth=1,
                nmap_default_scripts=False,
                task_retries=0,
            )
            enumeration = EnumerationOutput(
                (),
                ("app.example.com",),
                (),
                (),
                root / "all_subdomains.txt",
                root / "asnmap.jsonl",
                root / "uncover.jsonl",
                (),
            )

            def fake_parallel(tasks, workers, dry_run):
                results = []
                for task in tasks:
                    if task.expected_outputs:
                        task.expected_outputs[0].write_text(
                            json.dumps(
                                {
                                    "host": "app.example.com",
                                    "a": ["198.51.100.25"],
                                }
                            )
                            + "\n",
                            encoding="utf-8",
                        )
                    results.append(
                        CommandResult(
                            task.name,
                            task.command,
                            0,
                            0.0,
                            "ok",
                        )
                    )
                return results

            with mock.patch(
                "recon_core.phases.dns.run_parallel",
                side_effect=fake_parallel,
            ):
                output = run_dns_phase(context, enumeration)
            authorized = authorize_resolved_ip_targets(
                context,
                output,
                True,
            )
            mapping_text = output.domain_ip_mapping_file.read_text(
                encoding="utf-8"
            )

        self.assertEqual(output.derived_ip_targets, ())
        self.assertNotIn("198.51.100.25", output.all_targets)
        self.assertEqual(
            output.missing_ip_addresses,
            ("198.51.100.25",),
        )
        self.assertEqual(
            authorized.derived_ip_targets,
            ("198.51.100.25",),
        )
        self.assertIn("198.51.100.25", authorized.all_targets)
        self.assertIn("USER_AUTHORIZED_ACTIVE_TARGET", mapping_text)
        self.assertEqual(
            output.domain_ip_mapping["app.example.com"],
            ("198.51.100.25",),
        )


if __name__ == "__main__":
    unittest.main()
