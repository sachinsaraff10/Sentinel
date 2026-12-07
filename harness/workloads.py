from typing import Dict


def latency_probe(working_set_mb: int = 48, spin_ms: float = 5.0, sleep_ms: float = 10.0) -> str:
    """Steady victim worker measuring per-iteration loop duration (target = spin_ms + sleep_ms)."""
    return f"""
import json, mmap, os, signal, time

out_path = os.environ["VICTIM_OUT"]
running = True
def stop_handler(sig, frame):
    global running
    running = False
signal.signal(signal.SIGTERM, stop_handler)

size = {working_set_mb} * 1024 * 1024
buf = mmap.mmap(-1, size)
buf.write(b'\\x01' * size)

latencies_ms = []
spin_sec = {spin_ms} / 1000.0
sleep_sec = {sleep_ms} / 1000.0
offset = 0

while running:
    t0 = time.perf_counter()
    buf[offset] = (buf[offset] + 1) & 0xFF
    offset = (offset + 4096) % size
    end_spin = t0 + spin_sec
    while time.perf_counter() < end_spin:
        pass
    time.sleep(sleep_sec)
    latencies_ms.append((time.perf_counter() - t0) * 1000.0)

with open(out_path, "w") as f:
    json.dump(latencies_ms, f)
buf.close()
"""


def mmap_allocator(
    chunk_mb: int,
    interval_ms: float,
    max_ring_chunks: int,
    active_duration_sec: float = 999.0,
) -> str:
    """Allocates and faults anonymous mmap regions at a controlled MB/s rate, then releases."""
    return f"""
import mmap, time

chunk_bytes = {chunk_mb} * 1024 * 1024
interval_sec = {interval_ms} / 1000.0
max_chunks = {max_ring_chunks}
active_sec = {active_duration_sec}

ring = []
t_start = time.monotonic()
while True:
    if (time.monotonic() - t_start) >= active_sec:
        while ring:
            ring.pop(0).close()
        time.sleep(0.1)
        continue

    m = mmap.mmap(-1, chunk_bytes)
    m.write(b'\\xff' * chunk_bytes)
    ring.append(m)
    if len(ring) > max_chunks:
        ring.pop(0).close()
    time.sleep(interval_sec)
"""


def benign_burst_worker(burst_mb: int = 96) -> str:
    """One-time startup allocation followed by low-rate in-place page touches."""
    return f"""
import mmap, time

size = {burst_mb} * 1024 * 1024
buf = mmap.mmap(-1, size)
buf.write(b'\\xaa' * size)
idx = 0
while True:
    buf[idx] = (buf[idx] + 1) & 0xFF
    idx = (idx + 4096) % size
    time.sleep(0.025)
"""


def page_cache_streamer(file_mb: int = 128, active_duration_sec: float = 15.0) -> str:
    """Generates clean file page-cache pressure without anonymous RSS bloat."""
    return f"""
import os, tempfile, time

size = {file_mb} * 1024 * 1024
fd, path = tempfile.mkstemp(prefix="sentinel_cache_")
try:
    with os.fdopen(fd, "wb") as f:
        f.write(b'\\x33' * size)
        f.flush()
    t_start = time.monotonic()
    while True:
        if (time.monotonic() - t_start) >= {active_duration_sec}:
            time.sleep(0.1)
            continue
        with open(path, "rb") as f:
            while f.read(1024 * 1024):
                pass
        time.sleep(0.02)
finally:
    if os.path.exists(path):
        os.remove(path)
"""


def idle_holder(hold_mb: int) -> str:
    """Commits cold anonymous pages once and sleeps to test host-wide idle reclaim."""
    return f"""
import mmap, time

size = {hold_mb} * 1024 * 1024
buf = mmap.mmap(-1, size)
buf.write(b'\\x55' * size)
while True:
    time.sleep(0.5)
"""


def ephemeral_worker(alloc_mb: int = 16, hold_sec: float = 0.25) -> str:
    """Short-lived tenant task for non-blocking cgroup lifecycle churn."""
    return f"""
import mmap, time
size = {alloc_mb} * 1024 * 1024
m = mmap.mmap(-1, size)
m.write(b'\\x77' * size)
time.sleep({hold_sec})
m.close()
"""


def build_workload(spec: Dict) -> str:
    kind = spec["kind"]
    if kind == "latency_probe":
        return latency_probe(
            working_set_mb=spec.get("working_set_mb", 48),
            spin_ms=spec.get("spin_ms", 5.0),
            sleep_ms=spec.get("sleep_ms", 10.0),
        )
    if kind == "mmap_allocator":
        return mmap_allocator(
            chunk_mb=spec["chunk_mb"],
            interval_ms=spec["interval_ms"],
            max_ring_chunks=spec["max_ring_chunks"],
            active_duration_sec=spec.get("active_duration_sec", 999.0),
        )
    if kind == "benign_burst":
        return benign_burst_worker(burst_mb=spec.get("burst_mb", 96))
    if kind == "page_cache":
        return page_cache_streamer(
            file_mb=spec.get("file_mb", 128),
            active_duration_sec=spec.get("active_duration_sec", 15.0),
        )
    if kind == "idle_holder":
        return idle_holder(hold_mb=spec["hold_mb"])
    raise ValueError(f"Unknown workload kind: {kind}")