import json
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import recon_automation as recon
import tool_installer


PROJECT_ROOT = Path(__file__).resolve().parents[1]
MANIFEST = PROJECT_ROOT / "requirements-tools.json"


class ToolInstallerTests(unittest.TestCase):
    def test_manifest_covers_every_recon_module(self):
        requirements = tool_installer.load_requirements(MANIFEST)
        covered_modules = {
            module
            for requirement in requirements
            for module in requirement.modules
        }
        manifest_document = json.loads(
            MANIFEST.read_text(encoding="utf-8")
        )
        covered_modules.update(manifest_document.get("native_modules", []))

        self.assertEqual(len(requirements), 26)
        self.assertEqual(recon.MODULE_NAMES - covered_modules, set())

    def test_manifest_uses_supported_install_methods_on_both_platforms(self):
        requirements = tool_installer.load_requirements(MANIFEST)
        supported = {
            "apt",
            "eyewitness_setup",
            "github_release_zip",
            "go",
            "manual",
            "pdtm",
            "pipx",
            "winget",
        }

        for requirement in requirements:
            for platform_key in ("windows", "kali"):
                with self.subTest(tool=requirement.id, platform=platform_key):
                    recipe = requirement.install[platform_key]
                    self.assertIn(recipe["method"], supported)

    def test_enabled_scope_selects_only_required_tools(self):
        requirements = tool_installer.load_requirements(MANIFEST)
        selected = tool_installer.select_requirements(
            requirements,
            {"httpx", "email", "takeover"},
        )

        self.assertEqual(
            {requirement.id for requirement in selected},
            {"dnsx", "httpx", "nuclei"},
        )

    def test_install_prompt_is_explicit_and_defaults_to_no(self):
        requirement = tool_installer.load_requirements(MANIFEST)[0]
        missing = tool_installer.ToolStatus(
            requirement=requirement,
            installed=False,
            command=None,
            path=None,
        )

        self.assertTrue(
            tool_installer.ask_to_install([missing], lambda _: "yes")
        )
        self.assertFalse(
            tool_installer.ask_to_install([missing], lambda _: "")
        )

    def test_dry_run_never_prompts_or_installs(self):
        with tempfile.TemporaryDirectory() as temporary_directory:
            manifest = Path(temporary_directory) / "requirements.json"
            manifest.write_text(
                """{
  "schema_version": 1,
  "tools": [{
    "id": "missing",
    "name": "Missing test tool",
    "commands": ["recon_test_tool_that_does_not_exist"],
    "modules": ["httpx"],
    "dependencies": [],
    "homepage": "https://example.invalid",
    "install": {
      "windows": {"method": "winget", "package": "Example.Missing"},
      "kali": {"method": "apt", "package": "example-missing"}
    }
  }]
}""",
                encoding="utf-8",
            )
            messages = []

            outcome = tool_installer.preflight_and_optionally_install(
                manifest,
                modules=None,
                install_requested=True,
                prompt_allowed=True,
                dry_run=True,
                printer=messages.append,
                input_function=mock.Mock(
                    side_effect=AssertionError("dry-run prompted for installation")
                ),
            )

        self.assertFalse(outcome.attempted)
        self.assertEqual(len(outcome.missing), 1)
        self.assertTrue(any("Dry run" in message for message in messages))

    def test_absolute_tool_paths_are_accepted(self):
        with tempfile.TemporaryDirectory() as temporary_directory:
            executable = Path(temporary_directory) / "example-tool"
            executable.touch()
            requirement = tool_installer.ToolRequirement(
                id="example",
                name="Example",
                commands=(str(executable),),
                modules=("httpx",),
                dependencies=(),
                homepage="",
                install={},
            )

            command, path = tool_installer.locate_requirement(requirement)

        self.assertEqual(command, str(executable))
        self.assertEqual(path, str(executable.resolve()))


if __name__ == "__main__":
    unittest.main()
