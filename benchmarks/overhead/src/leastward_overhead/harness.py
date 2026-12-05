"""Timing harness and run metadata of the overhead benchmarks.

Intention:
    Time one function the same way for every measure, with a warm-up,
    repeated runs and robust statistics, and describe the machine and the
    versions a run was made on, so results can be published and compared.

Implementation details:
    - `measure` times a function, `get_metadata` describes the run; the
      settings (`FULL_SETTINGS`, `QUICK_SETTINGS`) say how each function is
      timed.

Usage tips:
    from leastward_overhead.harness import FULL_SETTINGS, measure
    stats = measure(lambda: sum(range(100)), FULL_SETTINGS)
    stats["median_us"]
"""

import importlib.metadata
import os
import platform
import statistics
import subprocess
import timeit
import tomllib
from dataclasses import asdict, dataclass
from datetime import UTC, datetime
from pathlib import Path

# the Cargo lock of the repository, which pins the core's biscuit-auth
CARGO_LOCK_PATH = Path(__file__).resolve().parents[4] / "Cargo.lock"


@dataclass(frozen=True)
class Settings:
    """How each function is timed.

    Attributes:
        repeat (int): Timed runs per measure.
        min_time (float): Least duration of one run, in seconds, when the
            loop count is calibrated.
        number (int | None): Fixed loop count; None calibrates it.
    """

    repeat: int
    min_time: float
    number: int | None = None


FULL_SETTINGS = Settings(repeat=11, min_time=0.05)
# fixed loop count and no calibration, for the smoke run of the tests
QUICK_SETTINGS = Settings(repeat=3, min_time=0.0, number=2)


def _calibrate(timer, min_time):
    """Return the smallest loop count of 1, 2, 5, 10, 20, ... lasting min_time."""
    multiplier = 1
    while True:
        for factor in (1, 2, 5):
            number = factor * multiplier
            if timer.timeit(number) >= min_time:
                return number
        multiplier *= 10


def measure(function, settings):
    """Time function and return its statistics, in microseconds per call.

    The loop count is calibrated first (1, 2, 5, 10, 20, ... calls until
    one run lasts `min_time`), which also warms the function up, unless the
    settings fix it; one more run is discarded; then `repeat` runs are
    timed with `timeit.Timer` (garbage collector off during a run, timeit's
    default). Each run's time is divided by its loop count. Reported: the
    median, first and third quartiles (`statistics.quantiles`, inclusive
    method), min and max, with the loop count and the number of runs.
    """
    timer = timeit.Timer(function)
    if settings.number is None:
        number = _calibrate(timer, settings.min_time)
    else:
        number = settings.number
    # warm-up run, discarded
    timer.timeit(number)

    time_list = [run_time / number * 1e6 for run_time in timer.repeat(settings.repeat, number)]
    quartile_list = statistics.quantiles(time_list, n=4, method="inclusive")
    return {
        "median_us": statistics.median(time_list),
        "q1_us": quartile_list[0],
        "q3_us": quartile_list[2],
        "min_us": min(time_list),
        "max_us": max(time_list),
        "number": number,
        "repeat": settings.repeat,
    }


def _get_cpu_model():
    """Return the CPU model name."""
    try:
        for line in Path("/proc/cpuinfo").read_text().splitlines():
            if line.startswith("model name"):
                return line.split(":", 1)[1].strip()
    except OSError:
        pass
    return platform.processor() or platform.machine()


def _get_memory_bytes():
    """Return the physical memory in bytes, or None."""
    try:
        return os.sysconf("SC_PAGE_SIZE") * os.sysconf("SC_PHYS_PAGES")
    except (ValueError, OSError, AttributeError):
        return None


def _get_governor():
    """Return the CPU frequency governor of the first CPU, or None."""
    try:
        return Path("/sys/devices/system/cpu/cpu0/cpufreq/scaling_governor").read_text().strip()
    except OSError:
        return None


def _get_biscuit_rust_version():
    """Return the biscuit-auth version of the repository's Cargo lock, or None."""
    try:
        package_list = tomllib.loads(CARGO_LOCK_PATH.read_text())["package"]
    except (OSError, tomllib.TOMLDecodeError, KeyError):
        return None
    return next((package["version"] for package in package_list
                 if package["name"] == "biscuit-auth"), None)


def _get_git_state():
    """Return (commit, whether the tree had changes) of the repository, or (None, None)."""
    directory = Path(__file__).resolve().parent
    try:
        commit = subprocess.run(["git", "rev-parse", "HEAD"], cwd=directory, check=True,
                                capture_output=True, text=True).stdout.strip()
        status = subprocess.run(["git", "status", "--porcelain", "--untracked-files=no"],
                                cwd=directory, check=True, capture_output=True,
                                text=True).stdout
    except (OSError, subprocess.CalledProcessError):
        return None, None
    return commit, bool(status.strip())


def get_metadata(machine_name, settings):
    """Return the description of the machine, the versions and the settings.

    CPU model (`/proc/cpuinfo`, else `platform`), logical CPUs, memory, CPU
    frequency governor when Linux exposes it, OS and kernel, Python and
    leastward versions, the biscuit-rust version the core is built on (read
    from the repository's `Cargo.lock`, None when it is not found), the
    repository's git commit and whether the tree had changes, the date, and
    the harness settings.
    """
    commit, is_dirty = _get_git_state()
    return {
        "machine": {
            "name": machine_name,
            "cpu": _get_cpu_model(),
            "logical_cpus": os.cpu_count(),
            "memory_bytes": _get_memory_bytes(),
            "cpu_governor": _get_governor(),
        },
        "os": {
            "platform": platform.platform(),
            "system": platform.system(),
            "release": platform.release(),
        },
        "python": {
            "implementation": platform.python_implementation(),
            "version": platform.python_version(),
        },
        "versions": {
            "leastward": importlib.metadata.version("leastward"),
            "biscuit_rust": _get_biscuit_rust_version(),
        },
        "git": {"commit": commit, "dirty": is_dirty},
        "date": datetime.now(UTC).isoformat(timespec="seconds"),
        "settings": asdict(settings),
    }
