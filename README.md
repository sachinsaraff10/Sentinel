# Sentinel — eBPF + PSI Host Memory-Guard Daemon

A closed-loop Linux host memory-isolation daemon written in Go and C (eBPF). Sentinel detects noisy-neighbor allocation velocity and direct-reclaim stalls in real time via kernel tracepoints, confirms contention against cgroup v2 Pressure Stall Information (`memory.pressure`) and host RAM headroom, and enforces graded isolation (`memory.reclaim` → `memory.high` → bounded `cgroup.freeze`) without penalizing healthy startup bursts.

---

## Problem & Motivation

Static cgroup v2 limits (`memory.max`) force an unpleasant trade-off in multi-tenant environments:
* **Strict limits** prevent memory overcommit and trigger abrupt OOM kills during legitimate, transient startup bursts.
* **Loose limits** allow runaway allocators to exhaust host `MemAvailable`, triggering global kernel direct reclaim that degrades tail latency (`p99`) for co-located, latency-sensitive services.

Sentinel solves this dynamically by pairing **low-overhead kernel-space anomaly detection** with **verified user-space stall metrics**, throttling only when allocation velocity actively threatens cgroup or host stability.

---

## Architecture & Control Loop

Sentinel separates high-frequency kernel sensing from confirmed control-plane actuation across two asynchronous loops:

1. **Kernel Space (`ebpf/bpf_kernel.c`):**
   * Attaches to `kmem/mm_page_alloc` and `vmscan/mm_vmscan_direct_reclaim_begin`.
   * Filters strictly against a `monitored_tenants` BPF hash map (keyed by cgroup directory inode) so host system slices incur zero overhead.
   * Aggregates per-tenant allocation rates and direct-reclaim events in a `tenant_metrics` map, emitting threshold-crossing structs over a lockless BPF `ringbuf`.
2. **User Space Fast Path (`HandleMemoryEvent`):**
   * Consumes ring-buffer hints and cross-checks them against `/sys/fs/cgroup/<tenant>/memory.pressure` (PSI `avg10`) and `/proc/meminfo` (`MemAvailable`).
   * Applies graded escalation across three tiers while respecting independent cooldown timers (`ClampCooldown = 2s`, `ReclaimCooldown = 500ms`).
3. **User Space Reconciliation Tick (`ReconcileFleetMemory`, every `2s`):**
   * Syncs newly created or deleted `tenant_*` cgroup inodes with the BPF whitelist.
   * Executes strict ordered recovery (releasing `cgroup.freeze` before stepping `memory.high` back up to `"max"`).
   * Performs host-level defense (`memory.reclaim`) exclusively on large (`>128 MB`), quiet tenants when host free RAM drops below `15%`.

---

## Graded Escalation & Safety Invariants

| Tier | Trigger Condition | Kernel Actuator | Guardrail / Invariant |
| :--- | :--- | :--- | :--- |
| **Tier 1: Page Cache Flush** | `EvDirectReclaim` tracepoint fires and tenant RSS `> 32 MB` | Write `16 MB` to `memory.reclaim` | Skips tiny/empty cgroups so synchronous reclaim never blocks the daemon loop; `500 ms` per-tenant cooldown. |
| **Tier 2: Velocity Throttle** | (`Velocity >= 25 MB/s` + `PSI some >= 1.0%`) **OR** (`Velocity >= 45 MB/s` + `hostFree < 20%`) | Step down `memory.high` by `12%` | Floored at `32 MB` (`MinMemoryHighBytes`) to prevent kernel livelock; single-step drop capped at `64 MB` (`MaxClampStepBytes`) to avoid reclaim stalls. |
| **Tier 3: Circuit Breaker** | (`Velocity >= 150 MB/s` + `PSI full >= 3.0%`) **OR** (`Clamped` + `Velocity >= 25 MB/s` + `PSI full >= 8.0%`) | Write `1` to `cgroup.freeze` | Bounded to `4s` (`MaxFreezeDuration`) or tenant exit so paused workloads never deadlock indefinitely. |
| **Host Idle Reclaim** | `hostFree < 15%` + `PSI some < 0.5%` | Write `16 MB` to `memory.reclaim` | Applies **only** to cgroups holding `> 128 MB` (`MinIdleReclaimRSS`), protecting small latency-sensitive victims from page-out spikes. |

---

## Closed-Loop Execution Trace (`noisy_neighbor`)

The trace below captures Sentinel isolating an overcommitted `~350 MB/s` `mmap` storm (`rogue_leaker`) competing alongside a latency-sensitive service (`victim_web`):

```text
[T+10s|rogue_storm       ] rogue_leaker: RSS=1623.5M high=1559.2M frz=0 PSI=0.00% | hostFree=19.6% hostPSI=0.26% | victim_web=130.1M  # Tier 2: hostFree < 20% triggers initial memory.high clamp
[T+11s|rogue_storm       ] rogue_leaker: RSS=1633.6M high=1949.0M frz=0 PSI=0.00% | hostFree=18.2% hostPSI=0.26% | victim_web=130.0M  # Reconciler tests +25% unclamp step while PSI is 0.00%
[T+12s|rogue_storm       ] rogue_leaker: RSS=1837.5M high=1949.0M frz=0 PSI=3.80% | hostFree=12.5% hostPSI=2.38% | victim_web=130.0M  # Rogue surges again; PSI jumps to 3.80% & hostFree drops to 12.5%
[T+13s|rogue_storm       ] rogue_leaker: RSS=1838.8M high=1949.0M frz=1 PSI=3.80% | hostFree=12.6% hostPSI=2.38% | victim_web=114.0M  # Tier 3: sustained thrashing trips cgroup.freeze (frz=1)
[T+14s|rogue_storm       ] rogue_leaker: RSS=1838.8M high=1949.0M frz=1 PSI=3.11% | hostFree=12.6% hostPSI=1.95% | victim_web=114.2M  # Rogue RSS pinned at 1838.8M; hostFree stabilizes
[T+15s|rogue_storm       ] rogue_leaker: RSS=1838.8M high=1949.0M frz=1 PSI=3.11% | hostFree=12.8% hostPSI=1.95% | victim_web=114.5M  # hostPSI decays steadily while circuit breaker holds
[T+16s|rogue_storm       ] rogue_leaker: RSS=1838.8M high=1949.0M frz=1 PSI=2.55% | hostFree=12.8% hostPSI=1.60% | victim_web=114.7M  # Final second of storm contained without OOM
[T+17s|recovery_window   ] rogue_leaker: RSS=  0.6M high=1949.0M frz=0 PSI=2.55% | hostFree=64.3% hostPSI=1.31% | victim_web=115.2M  # Ordered recovery: freeze releases first (frz=0)
[T+18s|recovery_window   ] rogue_leaker: RSS=  0.5M high=1949.0M frz=0 PSI=2.08% | hostFree=64.5% hostPSI=1.31% | victim_web=115.2M  # Cooldown tick confirms idle RSS before unclamping
[T+19s|recovery_window   ] rogue_leaker: RSS=  0.5M high=max     frz=0 PSI=2.08% | hostFree=64.7% hostPSI=1.07% | victim_web=115.5M  # Symmetric unclamp restores memory.high=max