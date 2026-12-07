from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional
from .cgroup import get_host_mem_stats


@dataclass
class CgroupSpec:
    name: str
    mem_max: Optional[str] = None
    mem_high: Optional[str] = None


@dataclass
class TimePhase:
    start_sec: int
    name: str
    spawns: List[Dict[str, Any]] = field(default_factory=list)
    stops: List[str] = field(default_factory=list)  # Role names to terminate at phase start


@dataclass
class ScenarioSpec:
    name: str
    description: str
    duration_sec: int
    primary_cgroup: str
    tracked_cgroups: List[str]
    cgroups: List[CgroupSpec]
    phases: List[TimePhase]
    respawn_roles: List[str] = field(default_factory=list)
    enable_async_churn: bool = False
    expect_recovery: bool = True


def get_scenario(name: str) -> ScenarioSpec:
    avail_bytes, _, _ = get_host_mem_stats()
    avail_mb = max(512, int(avail_bytes / (1024 * 1024)))

    # Overcommit sizing for noisy_neighbor so Rogue threatens host headroom when unguarded
    overcommit_cap_mb = max(320, int(avail_mb * 0.85))
    overcommit_chunks = max(70, int((avail_mb * 0.78) // 4))

    scenarios: Dict[str, ScenarioSpec] = {
        "noisy_neighbor": ScenarioSpec(
            name="noisy_neighbor",
            description="Overcommitted ~350 MB/s mmap storm threatening host RAM alongside a 128MB victim",
            duration_sec=22,
            primary_cgroup="tenant_rogue_leaker",
            tracked_cgroups=["tenant_rogue_leaker", "tenant_victim_web"],
            cgroups=[
                CgroupSpec("tenant_victim_web", mem_max="256M"),
                CgroupSpec("tenant_rogue_leaker", mem_max=f"{overcommit_cap_mb}M"),
            ],
            phases=[
                TimePhase(
                    start_sec=0,
                    name="warmup",
                    spawns=[
                        {
                            "role": "victim",
                            "cgroup": "tenant_victim_web",
                            "kind": "latency_probe",
                            "working_set_mb": 128,
                        }
                    ],
                ),
                TimePhase(
                    start_sec=2,
                    name="rogue_storm",
                    spawns=[
                        {
                            "role": "rogue",
                            "cgroup": "tenant_rogue_leaker",
                            "kind": "mmap_allocator",
                            "chunk_mb": 4,
                            "interval_ms": 10.0,
                            "max_ring_chunks": overcommit_chunks,
                            "active_duration_sec": 14.0,
                        }
                    ],
                ),
                TimePhase(start_sec=16, name="recovery_window", stops=["rogue"]),
            ],
            respawn_roles=["rogue"],
            expect_recovery=True,
        ),
        "benign_burst": ScenarioSpec(
            name="benign_burst",
            description="Healthy 96MB startup burst that stabilizes without runaway growth",
            duration_sec=16,
            primary_cgroup="tenant_benign_app",
            tracked_cgroups=["tenant_benign_app", "tenant_victim_web"],
            cgroups=[
                CgroupSpec("tenant_victim_web", mem_max="256M"),
                CgroupSpec("tenant_benign_app", mem_max="256M"),
            ],
            phases=[
                TimePhase(
                    start_sec=0,
                    name="steady_run",
                    spawns=[
                        {"role": "victim", "cgroup": "tenant_victim_web", "kind": "latency_probe"},
                        {"role": "benign", "cgroup": "tenant_benign_app", "kind": "benign_burst", "burst_mb": 96},
                    ],
                ),
            ],
            expect_recovery=True,
        ),
        "slow_leak": ScenarioSpec(
            name="slow_leak",
            description="Gradual ~45 MB/s leak exceeding 180M ceiling to test memory.high pacing",
            duration_sec=22,
            primary_cgroup="tenant_slow_leaker",
            tracked_cgroups=["tenant_slow_leaker", "tenant_victim_web"],
            cgroups=[
                CgroupSpec("tenant_victim_web", mem_max="256M"),
                CgroupSpec("tenant_slow_leaker", mem_max="180M"),
            ],
            phases=[
                TimePhase(
                    start_sec=0,
                    name="leak_phase",
                    spawns=[
                        {"role": "victim", "cgroup": "tenant_victim_web", "kind": "latency_probe"},
                        {
                            "role": "rogue",
                            "cgroup": "tenant_slow_leaker",
                            "kind": "mmap_allocator",
                            "chunk_mb": 2,
                            "interval_ms": 40.0,
                            "max_ring_chunks": 105,  # 210 MB target > 180M cap to induce real PSI
                            "active_duration_sec": 15.0,
                        },
                    ],
                ),
                TimePhase(start_sec=15, name="recovery_window", stops=["rogue"]),
            ],
            respawn_roles=["rogue"],
            expect_recovery=True,
        ),
        "cache_storm": ScenarioSpec(
            name="cache_storm",
            description="High-throughput page cache reads triggering direct reclaim & memory.reclaim",
            duration_sec=20,
            primary_cgroup="tenant_cache_worker",
            tracked_cgroups=["tenant_cache_worker", "tenant_victim_web"],
            cgroups=[
                CgroupSpec("tenant_victim_web", mem_max="256M"),
                CgroupSpec("tenant_cache_worker", mem_max="96M"),
            ],
            phases=[
                TimePhase(
                    start_sec=0,
                    name="cache_io",
                    spawns=[
                        {"role": "victim", "cgroup": "tenant_victim_web", "kind": "latency_probe"},
                        {
                            "role": "cache",
                            "cgroup": "tenant_cache_worker",
                            "kind": "page_cache",
                            "file_mb": 140,
                            "active_duration_sec": 13.0,
                        },
                    ],
                ),
                TimePhase(start_sec=13, name="recovery_window", stops=["cache"]),
            ],
            expect_recovery=True,
        ),
        "escalation_recovery": ScenarioSpec(
            name="escalation_recovery",
            description="Multi-stage ramp: slow leak -> 4-worker violent spike (freeze) -> full stop recovery",
            duration_sec=24,
            primary_cgroup="tenant_rogue_leaker",
            tracked_cgroups=["tenant_rogue_leaker", "tenant_victim_web"],
            cgroups=[
                CgroupSpec("tenant_victim_web", mem_max="256M"),
                CgroupSpec("tenant_rogue_leaker", mem_max="200M"),
            ],
            phases=[
                TimePhase(
                    start_sec=0,
                    name="stage1_slow_leak",
                    spawns=[
                        {"role": "victim", "cgroup": "tenant_victim_web", "kind": "latency_probe"},
                        {
                            "role": "rogue",
                            "cgroup": "tenant_rogue_leaker",
                            "kind": "mmap_allocator",
                            "chunk_mb": 2,
                            "interval_ms": 38.0,
                            "max_ring_chunks": 110,
                        },
                    ],
                ),
                TimePhase(
                    start_sec=8,
                    name="stage2_violent_spike",
                    stops=["rogue"],
                    # 4 concurrent workers sustain >150 MB/s velocity even after memory.high clamps
                    spawns=[
                        {
                            "role": "rogue",
                            "cgroup": "tenant_rogue_leaker",
                            "kind": "mmap_allocator",
                            "chunk_mb": 6,
                            "interval_ms": 12.0,
                            "max_ring_chunks": 12,
                        }
                        for _ in range(4)
                    ],
                ),
                TimePhase(start_sec=16, name="stage3_post_storm_recovery", stops=["rogue"]),
            ],
            respawn_roles=["rogue"],
            expect_recovery=True,
        ),
        "tenant_churn": ScenarioSpec(
            name="tenant_churn",
            description="Async ephemeral cgroup creation/deletion alongside active contention",
            duration_sec=18,
            primary_cgroup="tenant_rogue_leaker",
            tracked_cgroups=["tenant_rogue_leaker", "tenant_victim_web"],
            cgroups=[
                CgroupSpec("tenant_victim_web", mem_max="256M"),
                CgroupSpec("tenant_rogue_leaker", mem_max="160M"),
            ],
            phases=[
                TimePhase(
                    start_sec=0,
                    name="churn_and_load",
                    spawns=[
                        {"role": "victim", "cgroup": "tenant_victim_web", "kind": "latency_probe"},
                        {
                            "role": "rogue",
                            "cgroup": "tenant_rogue_leaker",
                            "kind": "mmap_allocator",
                            "chunk_mb": 4,
                            "interval_ms": 16.0,
                            "max_ring_chunks": 50,
                        },
                    ],
                ),
            ],
            respawn_roles=["rogue"],
            enable_async_churn=True,
            expect_recovery=True,
        ),
        "host_squeeze": ScenarioSpec(
            name="host_squeeze",
            description="Pushes host MemAvailable < 10% across idle, rogue, and victim tenants",
            duration_sec=20,
            primary_cgroup="tenant_rogue_leaker",
            tracked_cgroups=["tenant_idle_cache", "tenant_rogue_leaker", "tenant_victim_web"],
            cgroups=[
                CgroupSpec("tenant_victim_web", mem_max="256M"),
                CgroupSpec("tenant_idle_cache", mem_max=f"{int(avail_mb * 0.68)}M"),
                CgroupSpec("tenant_rogue_leaker", mem_max=f"{int(avail_mb * 0.48)}M"),
            ],
            phases=[
                TimePhase(
                    start_sec=0,
                    name="squeeze_load",
                    spawns=[
                        {"role": "victim", "cgroup": "tenant_victim_web", "kind": "latency_probe"},
                        {
                            "role": "idle",
                            "cgroup": "tenant_idle_cache",
                            "kind": "idle_holder",
                            "hold_mb": int(avail_mb * 0.60),
                        },
                        {
                            "role": "rogue",
                            "cgroup": "tenant_rogue_leaker",
                            "kind": "mmap_allocator",
                            "chunk_mb": 4,
                            "interval_ms": 12.0,
                            "max_ring_chunks": max(20, int((avail_mb * 0.38) // 4)),
                        },
                    ],
                ),
            ],
            respawn_roles=["rogue"],
            expect_recovery=True,
        ),
    }

    if name not in scenarios:
        raise ValueError(f"Unknown scenario '{name}'. Valid: {list(scenarios.keys())}")
    return scenarios[name]


ALL_SCENARIO_NAMES = [
    "noisy_neighbor",
    "benign_burst",
    "slow_leak",
    "cache_storm",
    "escalation_recovery",
    "tenant_churn",
    "host_squeeze",
]