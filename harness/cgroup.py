import os
import shlex
import shutil
import signal
import subprocess
import time
from typing import Dict, Optional, Tuple

CGROUP_BASE = "/sys/fs/cgroup"


def ensure_controllers() -> None:
    subtree_ctrl = os.path.join(CGROUP_BASE, "cgroup.subtree_control")
    with open(subtree_ctrl, "r") as f:
        current = f.read()
    needed = []
    if "memory" not in current:
        needed.append("+memory")
    if "cpu" not in current:
        needed.append("+cpu")
    if needed:
        with open(subtree_ctrl, "w") as f:
            f.write(" ".join(needed))


def cg_path(name: str) -> str:
    return os.path.join(CGROUP_BASE, name)


def setup_cgroup(name: str, mem_max: Optional[str] = None, mem_high: Optional[str] = None) -> str:
    path = cg_path(name)
    os.makedirs(path, exist_ok=True)
    if mem_max is not None:
        with open(os.path.join(path, "memory.max"), "w") as f:
            f.write(str(mem_max))
    if mem_high is not None:
        with open(os.path.join(path, "memory.high"), "w") as f:
            f.write(str(mem_high))
    return path


def teardown_cgroup(name: str) -> None:
    path = cg_path(name)
    if not os.path.exists(path):
        return

    # 1. Always unfreeze first so kernel can deliver SIGKILL to stalled tasks
    freeze_file = os.path.join(path, "cgroup.freeze")
    if os.path.exists(freeze_file):
        try:
            with open(freeze_file, "w") as f:
                f.write("0")
        except OSError:
            pass

    # 2. Terminate all remaining PIDs inside cgroup.procs
    procs_file = os.path.join(path, "cgroup.procs")
    if os.path.exists(procs_file):
        try:
            with open(procs_file, "r") as f:
                pids = [int(line.strip()) for line in f if line.strip().isdigit()]
            for pid in pids:
                try:
                    os.kill(pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
        except OSError:
            pass

    time.sleep(0.05)
    shutil.rmtree(path, ignore_errors=True)


def spawn_in_cgroup(name: str, python_code: str, env: Optional[Dict[str, str]] = None) -> subprocess.Popen:
    path = cg_path(name)
    cmd = f"echo $$ > {path}/cgroup.procs && exec python3 -c {shlex.quote(python_code)}"
    merged_env = os.environ.copy()
    if env:
        merged_env.update(env)
    return subprocess.Popen(
        ["bash", "-c", cmd],
        env=merged_env,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )


def read_metric(name: str, filename: str) -> str:
    path = CGROUP_BASE if name == "" else cg_path(name)
    try:
        with open(os.path.join(path, filename), "r") as f:
            return f.read().strip()
    except OSError:
        return "N/A"


def read_int_metric(name: str, filename: str, default: int = -1) -> int:
    val = read_metric(name, filename)
    return int(val) if val.isdigit() else default


def read_oom_kills(name: str) -> int:
    raw = read_metric(name, "memory.events")
    for line in raw.splitlines():
        parts = line.split()
        if len(parts) == 2 and parts[0] == "oom_kill":
            return int(parts[1])
    return 0


def read_psi(name: str, filename: str = "memory.pressure") -> Tuple[float, float]:
    """Returns (some_avg10, full_avg10) for a cgroup name (or '' for host root)."""
    raw = read_metric(name, filename)
    some_10, full_10 = 0.0, 0.0
    for line in raw.splitlines():
        parts = line.split()
        if not parts:
            continue
        target = parts[0]
        for tok in parts[1:]:
            if tok.startswith("avg10="):
                val = float(tok.split("=")[1])
                if target == "some":
                    some_10 = val
                elif target == "full":
                    full_10 = val
    return some_10, full_10


def get_host_mem_stats() -> Tuple[int, int, float]:
    """Returns (MemAvailable_bytes, MemTotal_bytes, free_pct)."""
    info: Dict[str, int] = {}
    with open("/proc/meminfo", "r") as f:
        for line in f:
            parts = line.split()
            if len(parts) >= 2:
                info[parts[0].rstrip(":")] = int(parts[1]) * 1024
    total = info.get("MemTotal", 1)
    avail = info.get("MemAvailable", total)
    return avail, total, (avail / total) * 100.0