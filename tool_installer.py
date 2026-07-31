"""Cross-platform dependency preflight and installer for recon_automation.py.

Installation is always opt-in. This module executes only the small set of
installer methods declared in requirements-tools.json.
"""

from __future__ import annotations

import json
import os
import platform
import re
import shutil
import site
import subprocess
import sys
import urllib.error
import urllib.request
import zipfile
from dataclasses import dataclass
from pathlib import Path
from typing import Callable, Iterable


PrintFunction = Callable[[str], None]


@dataclass(frozen=True)
class ToolRequirement:
    id: str
    name: str
    commands: tuple[str, ...]
    modules: tuple[str, ...]
    dependencies: tuple[str, ...]
    homepage: str
    install: dict


@dataclass(frozen=True)
class ToolStatus:
    requirement: ToolRequirement
    installed: bool
    command: str | None
    path: str | None
    detail: str = ""


@dataclass(frozen=True)
class InstallOutcome:
    attempted: bool
    platform: str
    before: tuple[ToolStatus, ...]
    after: tuple[ToolStatus, ...]
    errors: tuple[str, ...]

    @property
    def missing(self) -> tuple[ToolStatus, ...]:
        return tuple(status for status in self.after if not status.installed)


def load_requirements(path: Path) -> list[ToolRequirement]:
    data = json.loads(path.read_text(encoding="utf-8"))
    if data.get("schema_version") != 1 or not isinstance(data.get("tools"), list):
        raise ValueError(f"unsupported tool requirements manifest: {path}")

    requirements = []
    seen_ids: set[str] = set()
    for item in data["tools"]:
        required_keys = {"id", "name", "commands", "modules", "install"}
        if not required_keys.issubset(item):
            missing = ", ".join(sorted(required_keys - set(item)))
            raise ValueError(f"tool manifest entry is missing {missing}")
        identifier = str(item["id"])
        if identifier in seen_ids:
            raise ValueError(f"duplicate tool manifest id: {identifier}")
        seen_ids.add(identifier)
        requirements.append(
            ToolRequirement(
                id=identifier,
                name=str(item["name"]),
                commands=tuple(str(value) for value in item["commands"]),
                modules=tuple(str(value) for value in item["modules"]),
                dependencies=tuple(str(value) for value in item.get("dependencies", [])),
                homepage=str(item.get("homepage", "")),
                install=dict(item["install"]),
            )
        )
    return requirements


def detect_platform() -> tuple[str, str]:
    system = platform.system().lower()
    if system == "windows":
        return "windows", f"Windows {platform.release()}"
    if system == "linux":
        release_data = {}
        os_release = Path("/etc/os-release")
        if os_release.exists():
            for line in os_release.read_text(
                encoding="utf-8", errors="replace"
            ).splitlines():
                if "=" in line:
                    key, value = line.split("=", 1)
                    release_data[key] = value.strip().strip('"')
        identifier = release_data.get("ID", "linux").lower()
        related = release_data.get("ID_LIKE", "").lower().split()
        label = release_data.get("PRETTY_NAME", platform.platform())
        if identifier == "kali" or identifier == "debian" or "debian" in related:
            return "kali", label
        return "linux", label
    return system, platform.platform()


def application_home() -> Path:
    override = os.getenv("RECON_AUTOMATION_HOME")
    if override:
        return Path(override).expanduser().resolve()
    if platform.system().lower() == "windows":
        base = os.getenv("LOCALAPPDATA")
        if base:
            return (Path(base) / "ReconAutomation").resolve()
    return (Path.home() / ".local" / "share" / "recon-automation").resolve()


def managed_bin_directory() -> Path:
    return application_home() / "bin"


def managed_tools_directory() -> Path:
    return application_home() / "tools"


def candidate_binary_directories() -> list[Path]:
    home = Path.home()
    candidates = [
        managed_bin_directory(),
        home / ".pdtm" / "go" / "bin",
        home / "go" / "bin",
        home / ".local" / "bin",
        Path(site.getuserbase()) / "Scripts",
        Path(site.getuserbase()) / "bin",
    ]
    if platform.system().lower() == "windows":
        for environment_name, suffix in (
            ("ProgramFiles", ("Go", "bin")),
            ("ProgramFiles", ("Nmap",)),
            ("ProgramFiles(x86)", ("Nmap",)),
            ("ProgramFiles", ("Git", "cmd")),
        ):
            root = os.getenv(environment_name)
            if root:
                candidates.append(Path(root).joinpath(*suffix))
        app_data = os.getenv("APPDATA")
        if app_data:
            python_root = Path(app_data) / "Python"
            if python_root.exists():
                candidates.extend(python_root.glob("Python*/Scripts"))
    return list(dict.fromkeys(path.resolve() for path in candidates))


def augment_process_path() -> None:
    existing = os.environ.get("PATH", "")
    current_parts = [part for part in existing.split(os.pathsep) if part]
    candidates = [
        str(path)
        for path in candidate_binary_directories()
        if path.exists() and str(path) not in current_parts
    ]
    if candidates:
        os.environ["PATH"] = os.pathsep.join([*candidates, *current_parts])


def _path_candidates(command: str) -> Iterable[Path]:
    command_path = Path(command).expanduser()
    if command_path.is_absolute() or command_path.parent != Path("."):
        yield command_path
        return

    extensions = [""]
    if platform.system().lower() == "windows":
        extensions = [
            extension.lower()
            for extension in os.environ.get("PATHEXT", ".EXE;.CMD;.BAT").split(";")
        ]
        if Path(command).suffix:
            extensions = [""]
    for directory in candidate_binary_directories():
        for extension in extensions:
            yield directory / f"{command}{extension}"


def locate_command(command: str) -> str | None:
    found = shutil.which(command)
    if found:
        return str(Path(found).resolve())
    for candidate in _path_candidates(command):
        if candidate.is_file():
            return str(candidate.resolve())
    return None


def _is_expected_httpx(path: str) -> bool:
    try:
        completed = subprocess.run(
            [path, "-version"],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            timeout=5,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired):
        return False
    output = completed.stdout.lower()
    return "projectdiscovery" in output or "current version" in output


def locate_requirement(requirement: ToolRequirement) -> tuple[str | None, str | None]:
    for command in requirement.commands:
        path = locate_command(command)
        if not path:
            continue
        if requirement.id == "httpx" and not _is_expected_httpx(path):
            continue
        return command, path
    return None, None


def select_requirements(
    requirements: Iterable[ToolRequirement],
    modules: Iterable[str] | None,
) -> list[ToolRequirement]:
    if modules is None:
        return list(requirements)
    enabled = set(modules)
    return [
        requirement
        for requirement in requirements
        if enabled.intersection(requirement.modules)
    ]


def check_requirements(
    requirements: Iterable[ToolRequirement],
    modules: Iterable[str] | None = None,
    overrides: dict[str, str] | None = None,
) -> list[ToolStatus]:
    augment_process_path()
    overrides = overrides or {}
    statuses = []
    for requirement in select_requirements(requirements, modules):
        override = overrides.get(requirement.id)
        if override:
            path = locate_command(override)
            if requirement.id == "httpx" and path and not _is_expected_httpx(path):
                path = None
            command = override if path else None
        else:
            command, path = locate_requirement(requirement)
        detail = ""
        if requirement.id == "httpx" and not path and locate_command("httpx"):
            detail = "an unrelated httpx CLI was found; ProjectDiscovery httpx is required"
        statuses.append(
            ToolStatus(
                requirement=requirement,
                installed=bool(path),
                command=command,
                path=path,
                detail=detail,
            )
        )
    return statuses


def print_preflight(
    statuses: Iterable[ToolStatus],
    platform_label: str,
    printer: PrintFunction = print,
) -> None:
    statuses = list(statuses)
    installed = [status for status in statuses if status.installed]
    missing = [status for status in statuses if not status.installed]
    printer(
        f"[+] Tool preflight on {platform_label}: "
        f"{len(installed)}/{len(statuses)} installed"
    )
    for status in missing:
        dependencies = ", ".join(status.requirement.dependencies) or "none"
        detail = f" ({status.detail})" if status.detail else ""
        printer(
            f"[!] Missing {status.requirement.name} "
            f"[{', '.join(status.requirement.commands)}]; "
            f"dependencies: {dependencies}{detail}"
        )


def ask_to_install(
    missing: Iterable[ToolStatus],
    input_function: Callable[[str], str] = input,
) -> bool:
    missing = list(missing)
    if not missing:
        return False
    answer = input_function(
        f"Install all {len(missing)} missing tools and their dependencies? [y/N]: "
    )
    return answer.strip().lower() in {"y", "yes"}


class ToolInstaller:
    def __init__(
        self,
        platform_key: str,
        printer: PrintFunction = print,
        command_runner: Callable[..., subprocess.CompletedProcess] = subprocess.run,
    ) -> None:
        self.platform_key = platform_key
        self.printer = printer
        self.command_runner = command_runner
        self.bin_dir = managed_bin_directory()
        self.tools_dir = managed_tools_directory()
        self.bin_dir.mkdir(parents=True, exist_ok=True)
        self.tools_dir.mkdir(parents=True, exist_ok=True)
        augment_process_path()
        self.errors: list[str] = []
        self._apt_updated = False

    def run(
        self,
        command: list[str],
        *,
        cwd: Path | None = None,
        env: dict[str, str] | None = None,
    ) -> bool:
        self.printer(f"[+] Installing: {subprocess.list2cmdline(command)}")
        try:
            completed = self.command_runner(
                command,
                cwd=str(cwd) if cwd else None,
                env=env,
                check=False,
            )
        except OSError as exc:
            self.errors.append(f"{command[0]}: {exc}")
            return False
        if completed.returncode != 0:
            self.errors.append(
                f"{subprocess.list2cmdline(command)} exited with "
                f"{completed.returncode}"
            )
            return False
        augment_process_path()
        return True

    def elevated(self, command: list[str]) -> list[str]:
        if self.platform_key != "kali":
            return command
        geteuid = getattr(os, "geteuid", None)
        if geteuid and geteuid() == 0:
            return command
        sudo = locate_command("sudo")
        return ["sudo", *command] if sudo else command

    def apt_install(self, packages: Iterable[str]) -> bool:
        packages = sorted(set(packages))
        if not packages:
            return True
        if not locate_command("apt-get"):
            self.errors.append("apt-get is unavailable; Kali/Debian installer required")
            return False
        if not self._apt_updated:
            if not self.run(self.elevated(["apt-get", "update"])):
                return False
            self._apt_updated = True
        return self.run(
            self.elevated(["apt-get", "install", "-y", *packages])
        )

    def winget_install(self, package: str) -> bool:
        if not locate_command("winget"):
            self.errors.append(
                f"winget is unavailable; install App Installer, then {package}"
            )
            return False
        return self.run(
            [
                "winget",
                "install",
                "--id",
                package,
                "--exact",
                "--accept-package-agreements",
                "--accept-source-agreements",
            ]
        )

    def ensure_git(self) -> bool:
        if locate_command("git"):
            return True
        if self.platform_key == "kali":
            return self.apt_install(["git"])
        if self.platform_key == "windows":
            result = self.winget_install("Git.Git")
            augment_process_path()
            return result and bool(locate_command("git"))
        self.errors.append("automatic Git installation supports Windows and Kali only")
        return False

    def ensure_go(self) -> bool:
        if locate_command("go"):
            return True
        if self.platform_key == "kali":
            return self.apt_install(["golang-go"])
        if self.platform_key == "windows":
            result = self.winget_install("GoLang.Go")
            augment_process_path()
            return result and bool(locate_command("go"))
        self.errors.append("automatic Go installation supports Windows and Kali only")
        return False

    def ensure_pipx(self) -> bool:
        try:
            completed = self.command_runner(
                [sys.executable, "-m", "pipx", "--version"],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                check=False,
            )
            if completed.returncode == 0:
                return True
        except OSError:
            pass

        if self.platform_key == "kali":
            if not self.apt_install(["pipx"]):
                return False
        elif self.platform_key == "windows":
            if not self.run(
                [sys.executable, "-m", "pip", "install", "--user", "pipx"]
            ):
                return False
        else:
            self.errors.append("automatic pipx installation supports Windows and Kali only")
            return False
        return self.run([sys.executable, "-m", "pipx", "ensurepath"])

    def install_pdtm(self, packages: Iterable[str]) -> bool:
        packages = sorted(set(packages))
        if not packages:
            return True
        if not self.ensure_go():
            return False
        environment = os.environ.copy()
        environment["GOBIN"] = str(self.bin_dir)
        pdtm_path = locate_command("pdtm")
        if not pdtm_path:
            if not self.run(
                [
                    "go",
                    "install",
                    "-v",
                    "github.com/projectdiscovery/pdtm/cmd/pdtm@latest",
                ],
                env=environment,
            ):
                return False
            pdtm_path = locate_command("pdtm")
        if not pdtm_path:
            self.errors.append("PDTM installation completed but pdtm was not found")
            return False
        return self.run(
            [
                pdtm_path,
                "-binary-path",
                str(self.bin_dir),
                "-install",
                ",".join(packages),
                "-disable-update-check",
            ]
        )

    def install_go_package(self, package: str, extra_env: dict | None = None) -> bool:
        if not self.ensure_go():
            return False
        environment = os.environ.copy()
        environment["GOBIN"] = str(self.bin_dir)
        environment.update({str(key): str(value) for key, value in (extra_env or {}).items()})
        return self.run(["go", "install", "-v", package], env=environment)

    def find_python(self, minimum: tuple[int, int]) -> str | None:
        probe = (
            "import json,sys;"
            "print(json.dumps([sys.executable,sys.version_info.major,"
            "sys.version_info.minor]))"
        )
        candidates: list[list[str]] = [[sys.executable]]
        for command in (f"python{minimum[0]}.{minimum[1]}", "python3", "python"):
            path = locate_command(command)
            if path:
                candidates.append([path])
        if self.platform_key == "windows":
            launcher = locate_command("py")
            if launcher:
                candidates.append(
                    [launcher, f"-{minimum[0]}.{minimum[1]}"]
                )
            local_app_data = os.getenv("LOCALAPPDATA")
            if local_app_data:
                python_root = Path(local_app_data) / "Programs" / "Python"
                candidates.extend(
                    [str(path)]
                    for path in python_root.glob("Python*/python.exe")
                )

        for command in candidates:
            try:
                completed = self.command_runner(
                    [*command, "-c", probe],
                    stdin=subprocess.DEVNULL,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.DEVNULL,
                    text=True,
                    check=False,
                )
                if completed.returncode != 0:
                    continue
                executable, major, minor = json.loads(completed.stdout.strip())
                if (int(major), int(minor)) >= minimum:
                    return str(Path(executable).resolve())
            except (OSError, ValueError, json.JSONDecodeError, TypeError):
                continue
        return None

    def ensure_python(self, minimum_text: str) -> str | None:
        match = re.fullmatch(r"(\d+)\.(\d+)", minimum_text.strip())
        if not match:
            self.errors.append(f"invalid Python version requirement: {minimum_text}")
            return None
        minimum = (int(match.group(1)), int(match.group(2)))
        executable = self.find_python(minimum)
        if executable:
            return executable
        if self.platform_key == "windows":
            package = f"Python.Python.{minimum[0]}.{minimum[1]}"
            if self.winget_install(package):
                executable = self.find_python(minimum)
        elif self.platform_key == "kali":
            package = f"python{minimum[0]}.{minimum[1]}"
            if self.apt_install([package, f"{package}-venv"]):
                executable = self.find_python(minimum)
        if not executable:
            self.errors.append(
                f"Python {minimum_text}+ is required but was not found after installation"
            )
        return executable

    def install_pipx_package(
        self,
        package: str,
        python_minimum: str | None = None,
    ) -> bool:
        if package.startswith("git+") and not self.ensure_git():
            return False
        if not self.ensure_pipx():
            return False
        command = [sys.executable, "-m", "pipx", "install"]
        if python_minimum:
            python_executable = self.ensure_python(python_minimum)
            if not python_executable:
                return False
            command.extend(["--python", python_executable])
        command.append(package)
        return self.run(command)

    def install_playwright_browser(self, environment: str, browser: str) -> bool:
        try:
            completed = self.command_runner(
                [
                    sys.executable,
                    "-m",
                    "pipx",
                    "environment",
                    "--value",
                    "PIPX_LOCAL_VENVS",
                ],
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.DEVNULL,
                text=True,
                check=False,
            )
        except OSError as exc:
            self.errors.append(f"pipx environment lookup failed: {exc}")
            return False
        if completed.returncode != 0 or not completed.stdout.strip():
            self.errors.append("pipx did not report its virtual environment directory")
            return False
        environment_root = Path(completed.stdout.strip()) / environment.lower()
        python_path = (
            environment_root / "Scripts" / "python.exe"
            if self.platform_key == "windows"
            else environment_root / "bin" / "python"
        )
        if not python_path.is_file():
            self.errors.append(
                f"pipx environment Python was not found: {python_path}"
            )
            return False
        return self.run(
            [str(python_path), "-m", "playwright", "install", browser]
        )

    def install_github_release_zip(self, recipe: dict, tool_id: str) -> bool:
        repository = str(recipe.get("repository", ""))
        pattern = str(recipe.get("asset_regex", ""))
        if not repository or not pattern:
            self.errors.append(f"{tool_id}: incomplete GitHub release recipe")
            return False
        api_url = f"https://api.github.com/repos/{repository}/releases/latest"
        request = urllib.request.Request(
            api_url,
            headers={
                "Accept": "application/vnd.github+json",
                "User-Agent": "recon-automation-installer/1",
            },
        )
        try:
            with urllib.request.urlopen(request, timeout=30) as response:
                release = json.load(response)
            asset = next(
                (
                    item
                    for item in release.get("assets", [])
                    if re.search(pattern, str(item.get("name", "")))
                ),
                None,
            )
            if not asset:
                self.errors.append(
                    f"{tool_id}: no release asset matched {pattern!r}"
                )
                return False
            download_url = asset["browser_download_url"]
            archive = self.tools_dir / f"{tool_id}.zip"
            self.printer(f"[+] Downloading official {repository} release: {asset['name']}")
            download_request = urllib.request.Request(
                download_url,
                headers={"User-Agent": "recon-automation-installer/1"},
            )
            with urllib.request.urlopen(download_request, timeout=120) as response:
                archive.write_bytes(response.read())
            destination = self.tools_dir / tool_id
            destination.mkdir(parents=True, exist_ok=True)
            with zipfile.ZipFile(archive) as bundle:
                bundle.extractall(destination)
            executable = next(destination.rglob(f"{tool_id}.exe"), None)
            if not executable:
                self.errors.append(
                    f"{tool_id}: release extracted but {tool_id}.exe was not found"
                )
                return False
            shutil.copy2(executable, self.bin_dir / executable.name)
            return True
        except (
            urllib.error.URLError,
            TimeoutError,
            OSError,
            ValueError,
            zipfile.BadZipFile,
        ) as exc:
            self.errors.append(f"{tool_id}: release installation failed: {exc}")
            return False

    def install_eyewitness(self, repository: str) -> bool:
        if not self.ensure_git():
            return False
        destination = self.tools_dir / "EyeWitness"
        if not destination.exists():
            if not self.run(["git", "clone", "--depth", "1", repository, str(destination)]):
                return False
        setup_dir = destination / "setup"
        if self.platform_key == "windows":
            setup_script = setup_dir / "setup.ps1"
            if not setup_script.is_file():
                self.errors.append(f"EyeWitness setup script not found: {setup_script}")
                return False
            if not self.run(
                [
                    "powershell.exe",
                    "-NoProfile",
                    "-ExecutionPolicy",
                    "Bypass",
                    "-File",
                    str(setup_script),
                ],
                cwd=setup_dir,
            ):
                return False
            python_path = destination / "eyewitness-venv" / "Scripts" / "python.exe"
            script_path = destination / "Python" / "EyeWitness.py"
            wrapper = self.bin_dir / "eyewitness.cmd"
            wrapper.write_text(
                f'@echo off\r\n"{python_path}" "{script_path}" %*\r\n',
                encoding="utf-8",
            )
        else:
            setup_script = setup_dir / "setup.sh"
            if not setup_script.is_file():
                self.errors.append(f"EyeWitness setup script not found: {setup_script}")
                return False
            if not self.run(
                self.elevated(["bash", str(setup_script)]),
                cwd=setup_dir,
            ):
                return False
            python_path = destination / "eyewitness-venv" / "bin" / "python"
            script_path = destination / "Python" / "EyeWitness.py"
            wrapper = self.bin_dir / "eyewitness"
            wrapper.write_text(
                f'#!/bin/sh\nexec "{python_path}" "{script_path}" "$@"\n',
                encoding="utf-8",
            )
            wrapper.chmod(0o755)
        augment_process_path()
        return bool(locate_command("eyewitness"))

    def install(self, missing: Iterable[ToolStatus]) -> None:
        missing = list(missing)
        recipes: list[tuple[ToolStatus, dict]] = []
        for status in missing:
            recipe = status.requirement.install.get(self.platform_key)
            if not isinstance(recipe, dict):
                self.errors.append(
                    f"{status.requirement.name}: no supported installer for "
                    f"{self.platform_key}"
                )
                continue
            recipes.append((status, recipe))

        apt_packages = [
            str(recipe["package"])
            for _, recipe in recipes
            if recipe.get("method") == "apt"
        ]
        self.apt_install(apt_packages)

        pdtm_packages = [
            str(recipe["package"])
            for _, recipe in recipes
            if recipe.get("method") == "pdtm"
        ]
        self.install_pdtm(pdtm_packages)

        for status, recipe in recipes:
            method = recipe.get("method")
            if method in {"apt", "pdtm"}:
                continue
            if method == "winget":
                self.winget_install(str(recipe["package"]))
            elif method == "go":
                self.install_go_package(
                    str(recipe["package"]), dict(recipe.get("env", {}))
                )
            elif method == "pipx":
                installed = self.install_pipx_package(
                    str(recipe["package"]),
                    (
                        str(recipe["python_minimum"])
                        if recipe.get("python_minimum")
                        else None
                    ),
                )
                if installed and recipe.get("playwright_browser"):
                    self.install_playwright_browser(
                        status.requirement.id,
                        str(recipe["playwright_browser"]),
                    )
            elif method == "github_release_zip":
                self.install_github_release_zip(recipe, status.requirement.id)
            elif method == "eyewitness_setup":
                self.install_eyewitness(str(recipe["repository"]))
            elif method == "manual":
                self.errors.append(
                    f"{status.requirement.name}: manual installation required. "
                    f"{recipe.get('instructions', status.requirement.homepage)}"
                )
            else:
                self.errors.append(
                    f"{status.requirement.name}: unsupported installer method {method!r}"
                )


def preflight_and_optionally_install(
    manifest_path: Path,
    *,
    modules: Iterable[str] | None,
    install_requested: bool,
    prompt_allowed: bool,
    dry_run: bool,
    overrides: dict[str, str] | None = None,
    printer: PrintFunction = print,
    input_function: Callable[[str], str] = input,
) -> InstallOutcome:
    requirements = load_requirements(manifest_path)
    platform_key, platform_label = detect_platform()
    before = tuple(check_requirements(requirements, modules, overrides))
    print_preflight(before, platform_label, printer)
    missing_before = tuple(status for status in before if not status.installed)
    if not missing_before:
        return InstallOutcome(False, platform_key, before, before, ())

    should_install = False
    if dry_run:
        printer("[i] Dry run: dependency installation is disabled.")
    elif install_requested:
        should_install = True
    elif prompt_allowed:
        should_install = ask_to_install(missing_before, input_function)
    else:
        printer("[i] Non-interactive run: missing tools were not installed.")

    errors: tuple[str, ...] = ()
    if should_install:
        if platform_key not in {"windows", "kali"}:
            printer(
                f"[!] Automatic installation supports Windows and Kali/Debian; "
                f"detected {platform_label}."
            )
        else:
            installer = ToolInstaller(platform_key, printer)
            installer.install(missing_before)
            errors = tuple(installer.errors)
            for error in errors:
                printer(f"[!] Installer: {error}")

    after = tuple(check_requirements(requirements, modules, overrides))
    if should_install:
        installed_count = sum(status.installed for status in after)
        printer(
            f"[+] Post-install verification: {installed_count}/{len(after)} installed"
        )
        for status in after:
            if not status.installed:
                printer(
                    f"[!] Still missing {status.requirement.name}; see "
                    f"{status.requirement.homepage}"
                )
    return InstallOutcome(should_install, platform_key, before, after, errors)


def resolved_tool_command(
    manifest_path: Path,
    tool_id: str,
    fallback: str,
) -> str:
    requirements = load_requirements(manifest_path)
    requirement = next(
        (item for item in requirements if item.id == tool_id),
        None,
    )
    if not requirement:
        return fallback
    _, path = locate_requirement(requirement)
    return path or fallback
