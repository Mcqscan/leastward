"""Background CPU load and run metadata of the load tests.

Intention:
    Load the host on demand, without external tools, and describe the
    machine, the CPU limits and the versions a run was made on, so results
    can be compared.

Implementation details:
    - `burners` loads the host, `get_metadata` describes the run; both use
      the standard library only.

Usage tips:
    with burners(4):
        ...   # four cores busy
    get_metadata("laptop", {"threads": [1, 2]})
"""

import importlib.metadata
import multiprocessing
import os
import platform
import subprocess
from contextlib import contextmanager
from datetime import UTC, datetime
from pathlib import Path

REPOSITORY_PATH = Path(__file__).resolve().parents[4]


def _burn(stop_event):
    while not stop_event.is_set():
        for _ in range(100_000):
            pass


@contextmanager
def burners(count):
    """Run `count` busy processes for the duration of the block.

    Each process spins in a loop until the block exits; with as many
    burners as logical CPUs, every authorization competes for a core.
    """
    stop_event = multiprocessing.Event()
    process_list = [multiprocessing.Process(target=_burn, args=(stop_event,), daemon=True)
                    for _ in range(count)]
    for process in process_list:
        process.start()
    try:
        yield
    finally:
        stop_event.set()
        for process in process_list:
            process.join()


def _read(path):
    try:
        return Path(path).read_text().strip()
    except OSError:
        return None


def _get_cpu_model():
    text = _read("/proc/cpuinfo") or ""
    for line in text.splitlines():
        if line.startswith("model name"):
            return line.split(":", 1)[1].strip()

    return platform.processor() or platform.machine()


def get_cgroup_cpu_max(pid=None):
    """Return the `cpu.max` of a process's cgroup (`"max 100000"`: no quota)."""
    text = _read(f"/proc/{pid or 'self'}/cgroup") or ""
    for line in text.splitlines():
        if line.startswith("0::"):
            return _read(f"/sys/fs/cgroup{line[3:]}/cpu.max")

    return None


def _get_git_state():
    def git(*argument_list):
        return subprocess.run(["git", "-C", str(REPOSITORY_PATH), *argument_list],
                              capture_output=True, text=True, check=False).stdout.strip()

    return {"commit": git("rev-parse", "HEAD") or None,
            "dirty": bool(git("status", "--porcelain"))}


def get_metadata(machine_name, settings_dict):
    """Return the description of a run: machine, limits, versions, settings.

    CPU model (`/proc/cpuinfo`, else `platform`), logical CPUs and the CPUs
    this process may run on (`sched_getaffinity`), the quota of its cgroup
    (`cpu.max`, cgroup v2), the frequency governor, OS, Python and
    leastward versions, the repository's commit and whether its tree had
    changes, the date, and the caller's settings.
    """
    return {
        "machine": machine_name,
        "cpu_model": _get_cpu_model(),
        "logical_cpus": os.cpu_count(),
        "allowed_cpus": len(os.sched_getaffinity(0)),
        "cgroup_cpu_max": get_cgroup_cpu_max(),
        "governor": _read("/sys/devices/system/cpu/cpu0/cpufreq/scaling_governor"),
        "os": platform.platform(),
        "python": platform.python_version(),
        "leastward": importlib.metadata.version("leastward"),
        "git": _get_git_state(),
        "date": datetime.now(UTC).isoformat(timespec="seconds"),
        "settings": settings_dict,
    }
