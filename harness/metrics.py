import json
import math
import os
from dataclasses import dataclass, field
from typing import Any, Dict, List
from .cgroup import get_host_mem_stats, read_int_metric, read_metric, read_oom_kills, read_psi


def percentile(sorted_vals: List[float], pct: float) -> float:
    if not sorted_vals:
        return 0.0
    k = (len(sorted_vals) - 1) * (pct / 100.0)
    f = math.floor(k)
    c = math.ceil(k)
    if f == c:
        return sorted_vals[int(k)]
    return sorted_vals[f] * (c - k) + sorted_vals[c] * (k - f)


@dataclass
class CgroupTracker:
    name: str
    initial_rss_bytes: int = 0
    peak_rss_bytes: int = 0
    final_rss_bytes: int = 0
    last_high: str = "max"
    last_freeze: str = "0"
    high_changes: int = 0
    freeze_flips: int = 0
    max_psi_some: float = 0.0
    max_psi_full: float = 0.0
    final_high: str = "max"
    final_freeze: str = "0"
    oom_kills: int = 0

    def sample(self, is_first: bool = False) -> Dict[str, Any]:
        rss = read_int_metric(self.name, "memory.current", default=0)
        high = read_metric(self.name, "memory.high")
        freeze = read_metric(self.name, "cgroup.freeze")
        some_10, full_10 = read_psi(self.name, "memory.pressure")

        if is_first:
            self.initial_rss_bytes = rss
            self.last_high = high
            self.last_freeze = freeze
        else:
            if high != "N/A" and high != self.last_high:
                self.high_changes += 1
                self.last_high = high
            if freeze != "N/A" and freeze != self.last_freeze:
                self.freeze_flips += 1
                self.last_freeze = freeze

        self.peak_rss_bytes = max(self.peak_rss_bytes, rss)
        self.final_rss_bytes = rss
        self.max_psi_some = max(self.max_psi_some, some_10)
        self.max_psi_full = max(self.max_psi_full, full_10)
        self.final_high = high
        self.final_freeze = freeze
        self.oom_kills = read_oom_kills(self.name)

        return {
            "rss_mb": round(rss / (1024 * 1024), 1),
            "high": high,
            "freeze": freeze,
            "psi_some": some_10,
            "psi_full": full_10,
        }


@dataclass
class RunCollector:
    scenario_name: str
    daemon_active: bool
    primary_cgroup: str
    tracked_names: List[str]
    trackers: Dict[str, CgroupTracker] = field(init=False)
    respawns: int = 0
    min_host_free_pct: float = 100.0
    max_host_psi_some: float = 0.0
    tick_count: int = 0

    def __post_init__(self) -> None:
        self.trackers = {name: CgroupTracker(name=name) for name in self.tracked_names}

    def record_tick(self, sec: int, phase_name: str) -> None:
        is_first = self.tick_count == 0
        self.tick_count += 1

        snapshots: Dict[str, Dict[str, Any]] = {}
        for name, tracker in self.trackers.items():
            snapshots[name] = tracker.sample(is_first=is_first)

        _, _, host_free_pct = get_host_mem_stats()
        host_some, _ = read_psi("", "memory.pressure")
        self.min_host_free_pct = min(self.min_host_free_pct, host_free_pct)
        self.max_host_psi_some = max(self.max_host_psi_some, host_some)

        prim = snapshots[self.primary_cgroup]
        high_str = f"{int(prim['high'])/(1024*1024):.1f}M" if str(prim["high"]).isdigit() else prim["high"]
        extra_parts = []
        for name, snap in snapshots.items():
            if name != self.primary_cgroup:
                short = name.replace("tenant_", "")
                extra_parts.append(f"{short}={snap['rss_mb']}M")
        extra_str = (" | " + " ".join(extra_parts)) if extra_parts else ""

        print(
            f"[T+{sec:02d}s|{phase_name:<18}] {self.primary_cgroup.replace('tenant_', '')}: "
            f"RSS={prim['rss_mb']:5.1f}M high={high_str:<7} frz={prim['freeze']} "
            f"PSI={prim['psi_some']:4.2f}% | hostFree={host_free_pct:4.1f}% hostPSI={host_some:4.2f}%{extra_str}"
        )

    def finalize(self, victim_out_path: str, expect_recovery: bool) -> Dict[str, Any]:
        latencies: List[float] = []
        if os.path.exists(victim_out_path):
            try:
                with open(victim_out_path, "r") as f:
                    latencies = sorted(json.load(f))
            except (OSError, json.JSONDecodeError):
                pass

        prim = self.trackers[self.primary_cgroup]
        recovered = (prim.final_freeze in ("0", "N/A")) and (
            not expect_recovery or prim.final_high in ("max", "N/A")
        )

        per_cgroup = {}
        for name, tr in self.trackers.items():
            per_cgroup[name] = {
                "peak_rss_mb": round(tr.peak_rss_bytes / (1024 * 1024), 1),
                "final_rss_mb": round(tr.final_rss_bytes / (1024 * 1024), 1),
                "high_changes": tr.high_changes,
                "freeze_flips": tr.freeze_flips,
                "max_psi_some": round(tr.max_psi_some, 2),
                "max_psi_full": round(tr.max_psi_full, 2),
                "oom_kills": tr.oom_kills,
                "final_high": tr.final_high,
                "final_freeze": tr.final_freeze,
            }

        return {
            "scenario": self.scenario_name,
            "daemon_active": self.daemon_active,
            "victim_samples": len(latencies),
            "victim_p50_ms": round(percentile(latencies, 50), 2),
            "victim_p95_ms": round(percentile(latencies, 95), 2),
            "victim_p99_ms": round(percentile(latencies, 99), 2),
            "victim_max_ms": round(latencies[-1], 2) if latencies else 0.0,
            "primary_oom_kills": prim.oom_kills,
            "respawns": self.respawns,
            "high_changes": prim.high_changes,
            "freeze_flips": prim.freeze_flips,
            "min_host_free_pct": round(self.min_host_free_pct, 1),
            "max_host_psi_some": round(self.max_host_psi_some, 2),
            "recovered": recovered,
            "cgroups": per_cgroup,
        }


def print_comparison(off_res: Dict[str, Any], on_res: Dict[str, Any]) -> None:
    if off_res["daemon_active"] or not on_res["daemon_active"]:
        raise RuntimeError(
            f"Invalid comparison pair: off.daemon_active={off_res['daemon_active']}, "
            f"on.daemon_active={on_res['daemon_active']}"
        )

    print("\n" + "=" * 80)
    print(f"VERIFIED A/B BENCHMARK: {off_res['scenario'].upper()} (Target Victim Loop = 15.0 ms)")
    print("=" * 80)
    rows = [
        ("Daemon Verified Active",  str(off_res["daemon_active"]),       str(on_res["daemon_active"])),
        ("Victim p50 Latency (ms)", f"{off_res['victim_p50_ms']}",       f"{on_res['victim_p50_ms']}"),
        ("Victim p95 Latency (ms)", f"{off_res['victim_p95_ms']}",       f"{on_res['victim_p95_ms']}"),
        ("Victim p99 Latency (ms)", f"{off_res['victim_p99_ms']}",       f"{on_res['victim_p99_ms']}"),
        ("Victim Max Spike (ms)",   f"{off_res['victim_max_ms']}",       f"{on_res['victim_max_ms']}"),
        ("Primary OOM Kills",       f"{off_res['primary_oom_kills']}",   f"{on_res['primary_oom_kills']}"),
        ("Worker Respawns",         f"{off_res['respawns']}",            f"{on_res['respawns']}"),
        ("memory.high Changes",     f"{off_res['high_changes']}",        f"{on_res['high_changes']}"),
        ("cgroup.freeze Flips",     f"{off_res['freeze_flips']}",        f"{on_res['freeze_flips']}"),
        ("Min Host Free RAM (%)",   f"{off_res['min_host_free_pct']}%",  f"{on_res['min_host_free_pct']}%"),
        ("Max Host PSI Some (%)",   f"{off_res['max_host_psi_some']}%",  f"{on_res['max_host_psi_some']}%"),
        ("Post-Storm Recovered",    f"{off_res['recovered']}",           f"{on_res['recovered']}"),
    ]
    if "tenant_idle_cache" in off_res["cgroups"]:
        rows.append((
            "Idle Tenant Final RSS",
            f"{off_res['cgroups']['tenant_idle_cache']['final_rss_mb']}M",
            f"{on_res['cgroups']['tenant_idle_cache']['final_rss_mb']}M",
        ))

    print(f"{'Metric':<28} | {'Daemon OFF':<21} | {'Daemon ON':<21}")
    print("-" * 80)
    for label, v_off, v_on in rows:
        print(f"{label:<28} | {v_off:<21} | {v_on:<21}")
    print("=" * 80 + "\n")