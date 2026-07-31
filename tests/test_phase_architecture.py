import inspect
import unittest
from types import SimpleNamespace

import recon_automation
from recon_core.context import FrozenNamespace, RunContext
from recon_core.phases import (
    run_discovery_phase,
    run_dns_phase,
    run_enrichment_phase,
    run_enumeration_phase,
    run_validation_phase,
)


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


if __name__ == "__main__":
    unittest.main()
