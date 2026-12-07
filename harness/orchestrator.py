#!/usr/bin/env python3
import argparse
import json
import os
import signal
import subprocess
import tempfile
import threading
import time
from typing import Any, Dict, List, Optional, Tuple

from harness.cgroup import (
    ensure_controllers,
    setup_cgroup,
    spawn_in_cgroup,
    teardown_cgroup,
)
from harness.metrics import RunCollector, print_comparison
from harness.scenarios import ALL_SCENARIO_NAMES, ScenarioSpec, get_scenario
from harness.workloads import build_workload, ephemeral_worker


class DaemonManager:
    """Explicitly verifies or manages the sentinel daemon lifecycle for a benchmark pass."""

    def __init__(self, binary_path: str, log_path: str = "/tmp/sentinel_daemon.log"):
        self.binary_path = binary_path
        self.log_path = log_path
        self.managed_proc: Optional[subprocess.Popen] = None
        self._log_file = None

    def is_running(self) -> bool:
        res = subprocess.run(["pgrep", "-x", "sentinel"], capture_output=True)
        return res.returncode == 0

    def prepare(self, want_active: bool) -> bool:
        running = self.is_running()
        if not want_active:
            if running:
                raise RuntimeError(
                    "Sentinel daemon is currently running externally. Stop it (`sudo pkill -x sentinel`) "
                    "before running a Daemon OFF baseline pass."
                )
            return False

        if running:
            return True

        if not os.path.exists(self.binary_path):
            raise FileNotFoundError(f"Sentinel binary missing at {self.binary_path}")

        self._log_file = open(self.log_path, "w")
        self.managed_proc = subprocess.Popen(
            [self.binary_path],
            stdout=self._log_file,
            stderr=subprocess.STDOUT,
        )
        # Wait up to 2s to verify the process stays alive and attaches eBPF probes
        time.sleep(1.2)
        if self.managed_proc.poll() is not None or not self.is_running():
            raise RuntimeError(f"Sentinel failed to start cleanly; inspect {self.log_path}")
        return True

    def cleanup(self) -> None:
        if self.managed_proc is not None:
            if self.managed_proc.poll() is None:
                self.managed_proc.send_signal(signal.SIGINT)
                try:
                    self.managed_proc.wait(timeout=3)
                except subprocess.TimeoutExpired:
                    self.managed_proc.kill()
            self.managed_proc = None
        if self._log_file is not None:
            self._log_file.close()
            self._log_file = None


class AsyncChurnWorker:
    """Spawns and tears down ephemeral tenant cgroups asynchronously without blocking the 1s clock."""

    def __init__(self, slots: int = 4, cadence_sec: float = 0.45):
        self.slots = slots
        self.cadence_sec = cadence_sec
        self._stop = threading.Event()
        self._thread = threading.Thread(target=self._run, daemon=True)

    def start(self) -> None:
        self._thread.start()

    def stop(self) -> None:
        self._stop.set()
        self._thread.join(timeout=3.0)
        for i in range(self.slots):
            teardown_cgroup(f"tenant_ephemeral_{i}")

    def _run(self) -> None:
        idx = 0
        while not self._stop.is_set():
            cg_name = f"tenant_ephemeral_{idx % self.slots}"
            idx += 1
            teardown_cgroup(cg_name)
            setup_cgroup(cg_name, mem_max="64M")
            proc = spawn_in_cgroup(cg_name, ephemeral_worker(alloc_mb=16, hold_sec=0.25))
            proc.wait()
            teardown_cgroup(cg_name)
            self._stop.wait(self.cadence_sec)


def execute_scenario(spec: ScenarioSpec, want_daemon: bool, binary_path: str) -> Dict[str, Any]:
    ensure_controllers()
    for cg in spec.cgroups:
        teardown_cgroup(cg.name)

    daemon_mgr = DaemonManager(binary_path=binary_path)
    daemon_active = daemon_mgr.prepare(want_active=want_daemon)

    victim_fd, victim_out = tempfile.mkstemp(prefix="sentinel_victim_", suffix=".json")
    os.close(victim_fd)

    active_workers: List[Tuple[str, Dict[str, Any], subprocess.Popen]] = []
    churner: Optional[AsyncChurnWorker] = None
    collector = RunCollector(
        scenario_name=spec.name,
        daemon_active=daemon_active,
        primary_cgroup=spec.primary_cgroup,
        tracked_names=spec.tracked_cgroups,
    )

    try:
        for cg in spec.cgroups:
            setup_cgroup(cg.name, mem_max=cg.mem_max, mem_high=cg.mem_high)

        # Allow Sentinel's 2.0s SyncTenantRegistry() ticker to whitelist newly created cgroups
        time.sleep(2.2)

        if spec.enable_async_churn:
            churner = AsyncChurnWorker(slots=4, cadence_sec=0.45)
            churner.start()

        phase_map = {p.start_sec: p for p in spec.phases}
        current_phase = "init"

        print(f"\n=== Scenario: {spec.name} | Verified Daemon Active: {daemon_active} ({spec.duration_sec}s) ===")

        for sec in range(0, spec.duration_sec):
            if sec in phase_map:
                phase = phase_map[sec]
                current_phase = phase.name

                # Stop roles scheduled to terminate in this phase
                if phase.stops:
                    remaining = []
                    for role, wspec, proc in active_workers:
                        if role in phase.stops:
                            if proc.poll() is None:
                                proc.terminate()
                                try:
                                    proc.wait(timeout=2)
                                except subprocess.TimeoutExpired:
                                    proc.kill()
                        else:
                            remaining.append((role, wspec, proc))
                    active_workers = remaining

                # Spawn workers scheduled to start in this phase
                for wspec in phase.spawns:
                    env = {"VICTIM_OUT": victim_out} if wspec["kind"] == "latency_probe" else None
                    proc = spawn_in_cgroup(wspec["cgroup"], build_workload(wspec), env=env)
                    active_workers.append((wspec["role"], wspec, proc))

            time.sleep(1.0)

            # Respawn OOM-killed workers if configured for this scenario
            for idx, (role, wspec, proc) in enumerate(active_workers):
                if role in spec.respawn_roles and proc.poll() is not None:
                    collector.respawns += 1
                    new_proc = spawn_in_cgroup(wspec["cgroup"], build_workload(wspec))
                    active_workers[idx] = (role, wspec, new_proc)

            collector.record_tick(sec + 1, current_phase)

        # Stop victim gracefully first so it writes latency JSON before cgroup teardown
        for role, _, proc in active_workers:
            if role == "victim" and proc.poll() is None:
                proc.terminate()
                try:
                    proc.wait(timeout=3)
                except subprocess.TimeoutExpired:
                    proc.kill()

        return collector.finalize(victim_out_path=victim_out, expect_recovery=spec.expect_recovery)

    finally:
        if churner is not None:
            churner.stop()
        for _, _, proc in active_workers:
            if proc.poll() is None:
                proc.terminate()
                try:
                    proc.wait(timeout=2)
                except subprocess.TimeoutExpired:
                    proc.kill()
        for cg in spec.cgroups:
            teardown_cgroup(cg.name)
        daemon_mgr.cleanup()
        if os.path.exists(victim_out):
            os.remove(victim_out)


def main() -> None:
    parser = argparse.ArgumentParser(description="Sentinel Modular Chaos & Validation Orchestrator")
    parser.add_argument(
        "--scenario",
        choices=ALL_SCENARIO_NAMES + ["all"],
        default="noisy_neighbor",
        help="Scenario configuration to run",
    )
    parser.add_argument(
        "--mode",
        choices=["off", "on", "compare"],
        default="compare",
        help="Execute baseline (off), guarded (on), or verified A/B pair (compare)",
    )
    parser.add_argument("--bin", default="./bin/sentinel", help="Path to compiled sentinel binary")
    parser.add_argument("--out", default="", help="Optional JSON file path to persist benchmark results")
    args = parser.parse_args()

    if os.geteuid() != 0:
        raise PermissionError("orchestrator.py must be run as root (sudo).")

    names = ALL_SCENARIO_NAMES if args.scenario == "all" else [args.scenario]
    all_results: List[Dict[str, Any]] = []

    for name in names:
        spec = get_scenario(name)
        if args.mode == "compare":
            off_res = execute_scenario(spec, want_daemon=False, binary_path=args.bin)
            time.sleep(2.5)  # Allow host PSI avg10 to cool down between passes
            on_res = execute_scenario(spec, want_daemon=True, binary_path=args.bin)
            print_comparison(off_res, on_res)
            all_results.extend([off_res, on_res])
        else:
            res = execute_scenario(spec, want_daemon=(args.mode == "on"), binary_path=args.bin)
            print(json.dumps(res, indent=2))
            all_results.append(res)

    if args.out:
        with open(args.out, "w") as f:
            json.dump(all_results, f, indent=2)
        print(f"[+] Saved {len(all_results)} benchmark record(s) to {args.out}")


if __name__ == "__main__":
    main()