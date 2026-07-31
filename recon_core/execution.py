"""External command task models and resilient parallel execution."""

from __future__ import annotations

import os
import shutil
import subprocess
import threading
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass
from pathlib import Path
from typing import Callable, Iterable, Sequence


ConsoleFunction = Callable[[str], None]
AvailabilityFunction = Callable[[str], bool]
_PRINT_LOCK = threading.Lock()
_DEFAULT_TIMEOUT = 900
_DEFAULT_RETRIES = 0


def console(message: str) -> None:
    """Print one complete status line safely from parallel workers."""

    with _PRINT_LOCK:
        print(message, flush=True)


def configure_execution(timeout: int, retries: int) -> None:
    """Set process-wide defaults used by tasks without explicit overrides."""

    global _DEFAULT_RETRIES, _DEFAULT_TIMEOUT
    _DEFAULT_TIMEOUT = max(1, timeout)
    _DEFAULT_RETRIES = max(0, retries)


@dataclass(frozen=True)
class CommandTask:
    """One bounded external command and its declared output contract."""

    name: str
    command: list[str]
    stdout_file: Path | None = None
    log_file: Path | None = None
    expected_outputs: tuple[Path, ...] = ()
    module: str = ""
    timeout: int | None = None
    retries: int | None = None
    success_returncodes: tuple[int, ...] = (0,)
    active: bool = True


@dataclass
class CommandResult:
    """Normalized execution status for reporting and run-health decisions."""

    name: str
    command: list[str]
    returncode: int
    duration: float
    status: str
    detail: str = ""
    module: str = ""
    attempts: int = 1

    def __post_init__(self) -> None:
        if not self.module and self.command:
            self.module = Path(self.command[0]).stem.lower()


def command_available(command: str) -> bool:
    """Return whether a command name or explicit path can be executed."""

    command_path = Path(command).expanduser()
    if command_path.is_absolute() or command_path.parent != Path("."):
        return command_path.is_file()
    return shutil.which(command) is not None


def display_command(command: Sequence[str]) -> str:
    """Render a command for logs without executing shell interpolation."""

    return subprocess.list2cmdline(list(command))


def unique_paths(values: Iterable[Path]) -> list[Path]:
    """Deduplicate paths without requiring them to exist."""

    output: list[Path] = []
    seen: set[str] = set()
    for value in values:
        key = os.path.normcase(str(value.expanduser().absolute()))
        if key not in seen:
            seen.add(key)
            output.append(value)
    return output


def run_task(
    task: CommandTask,
    dry_run: bool = False,
    printer: ConsoleFunction = console,
    availability_check: AvailabilityFunction | None = None,
) -> CommandResult:
    """Execute a task with stale-output cleanup, retries, and validation."""

    started = time.monotonic()
    printer(f"[+] {task.name}: {display_command(task.command)}")

    if dry_run:
        if task.stdout_file:
            task.stdout_file.parent.mkdir(parents=True, exist_ok=True)
            task.stdout_file.touch()
        for output in task.expected_outputs:
            output.parent.mkdir(parents=True, exist_ok=True)
            output.touch()
        return CommandResult(
            task.name,
            task.command,
            0,
            0.0,
            "dry-run",
            module=task.module,
        )

    output_paths = unique_paths(
        [
            *(task.expected_outputs or ()),
            *([task.stdout_file] if task.stdout_file else []),
        ]
    )
    for output in output_paths:
        try:
            if output.is_file() or output.is_symlink():
                output.unlink()
        except OSError as exc:
            detail = f"unable to clear stale output {output}: {exc}"
            printer(f"[!] {task.name} failed ({detail})")
            return CommandResult(
                task.name,
                task.command,
                1,
                time.monotonic() - started,
                "failed",
                detail,
                task.module,
            )

    executable = task.command[0]
    check_available = availability_check or command_available
    if not check_available(executable):
        detail = f"command not found: {executable}"
        printer(f"[!] {task.name} skipped ({detail})")
        return CommandResult(
            task.name,
            task.command,
            127,
            time.monotonic() - started,
            "skipped",
            detail,
            task.module,
        )

    timeout = task.timeout if task.timeout is not None else _DEFAULT_TIMEOUT
    retries = task.retries if task.retries is not None else _DEFAULT_RETRIES
    total_attempts = max(1, retries + 1)
    last_returncode = 1
    last_detail = ""
    last_status = "failed"
    for attempt in range(1, total_attempts + 1):
        if attempt > 1:
            printer(f"[i] {task.name}: retry {attempt}/{total_attempts}")
            for output in output_paths:
                try:
                    if output.is_file() or output.is_symlink():
                        output.unlink()
                except OSError:
                    pass

        stdout_handle = None
        log_handle = None
        try:
            if task.stdout_file:
                task.stdout_file.parent.mkdir(parents=True, exist_ok=True)
                stdout_handle = task.stdout_file.open(
                    "w",
                    encoding="utf-8",
                    errors="replace",
                )
            if task.log_file:
                task.log_file.parent.mkdir(parents=True, exist_ok=True)
                log_handle = task.log_file.open(
                    "w" if attempt == 1 else "a",
                    encoding="utf-8",
                    errors="replace",
                )

            completed = subprocess.run(
                task.command,
                stdin=subprocess.DEVNULL,
                stdout=stdout_handle or log_handle or subprocess.DEVNULL,
                stderr=log_handle or subprocess.DEVNULL,
                check=False,
                text=True,
                timeout=max(1, timeout),
            )
            last_returncode = completed.returncode
            if completed.returncode not in task.success_returncodes:
                last_status = "failed"
                last_detail = f"exit code {completed.returncode}"
            else:
                missing_outputs = [
                    str(path)
                    for path in task.expected_outputs
                    if not path.exists()
                ]
                if missing_outputs:
                    last_status = "invalid-output"
                    last_returncode = 1
                    last_detail = "expected output not created: " + ", ".join(
                        missing_outputs
                    )
                else:
                    return CommandResult(
                        task.name,
                        task.command,
                        completed.returncode,
                        time.monotonic() - started,
                        "ok",
                        "",
                        task.module,
                        attempt,
                    )
        except subprocess.TimeoutExpired:
            last_returncode = 124
            last_status = "timed-out"
            last_detail = f"exceeded {max(1, timeout)} second timeout"
        except OSError as exc:
            last_returncode = 1
            last_status = "failed"
            last_detail = str(exc)
        finally:
            if stdout_handle:
                stdout_handle.close()
            if log_handle:
                log_handle.close()

        if attempt < total_attempts:
            time.sleep(min(2**attempt, 10))

    duration = time.monotonic() - started
    printer(f"[!] {task.name} {last_status}: {last_detail}")
    return CommandResult(
        task.name,
        task.command,
        last_returncode,
        duration,
        last_status,
        last_detail,
        task.module,
        total_attempts,
    )


def run_parallel(
    tasks: Sequence[CommandTask],
    workers: int,
    dry_run: bool,
    printer: ConsoleFunction = console,
) -> list[CommandResult]:
    """Run independent command tasks concurrently."""

    if not tasks:
        return []
    results: list[CommandResult] = []
    with ThreadPoolExecutor(max_workers=max(1, workers)) as pool:
        futures = {
            pool.submit(run_task, task, dry_run, printer): task for task in tasks
        }
        for future in as_completed(futures):
            results.append(future.result())
    return results


def not_applicable_result(
    name: str,
    module: str,
    detail: str,
) -> CommandResult:
    """Create a visible result for a conditional module with no usable input."""

    return CommandResult(
        name,
        [],
        0,
        0.0,
        "not-applicable",
        detail,
        module,
    )
