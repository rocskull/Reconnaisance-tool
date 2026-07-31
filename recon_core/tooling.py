"""External tool inventory and version capture."""

from __future__ import annotations

import json
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Iterable

from .execution import CommandResult, command_available


VERSION_FLAGS = {
    "subfinder": ["-version"],
    "amass": ["-version"],
    "asnmap": ["-version"],
    "uncover": ["-version"],
    "gau": ["--version"],
    "alterx": ["-version"],
    "dnsx": ["-version"],
    "puredns": ["--version"],
    "httpx": ["-version"],
    "naabu": ["-version"],
    "nmap": ["--version"],
    "katana": ["-version"],
    "tlsx": ["-version"],
    "testssl": ["--version"],
    "testssl.sh": ["--version"],
    "wafw00f": ["--version"],
    "ffuf": ["-V"],
    "nuclei": ["-version"],
    "zap-baseline": ["--help"],
    "gitleaks": ["version"],
}


def collect_tool_manifest(
    results: Iterable[CommandResult],
    destination: Path,
    dry_run: bool,
) -> dict[str, dict]:
    """Write executable locations and best-effort version strings."""

    executables = sorted(
        {result.command[0] for result in results if result.command}
    )
    manifest: dict[str, dict] = {
        "python": {
            "path": sys.executable,
            "version": sys.version.split()[0],
        }
    }
    for executable in executables:
        executable_path = Path(executable).expanduser()
        path = (
            str(executable_path.resolve())
            if command_available(executable)
            and (
                executable_path.is_absolute()
                or executable_path.parent != Path(".")
            )
            else shutil.which(executable)
        )
        entry = {"path": path, "available": bool(path), "version": ""}
        version_flags = VERSION_FLAGS.get(executable_path.stem.lower())
        if path and not dry_run and version_flags:
            try:
                completed = subprocess.run(
                    [executable, *version_flags],
                    stdin=subprocess.DEVNULL,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.STDOUT,
                    text=True,
                    timeout=5,
                    check=False,
                )
                entry["version"] = next(
                    (
                        line.strip()
                        for line in completed.stdout.splitlines()
                        if line.strip()
                    ),
                    "",
                )[:500]
            except (OSError, subprocess.TimeoutExpired):
                pass
        manifest[executable] = entry
    destination.write_text(
        json.dumps(manifest, indent=2),
        encoding="utf-8",
    )
    return manifest
