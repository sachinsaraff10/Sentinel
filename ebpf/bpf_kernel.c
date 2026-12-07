#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>

enum event_type {
    EV_ALLOC_VELOCITY = 1,
    EV_DIRECT_RECLAIM = 2,
};

// Binary-compatible with SentinelEvent in cmd/daemon/main.go (40 bytes)
struct sentinel_event {
    __u32 type;
    __u32 pad;
    __u64 cgroup_id;
    __u64 timestamp;
    __u64 metric_val1; // Velocity (bytes/sec) or Reclaim order
    __u64 metric_val2; // Secondary context (page order or GFP flags)
};

struct tenant_state {
    __u64 bytes_allocated;
    __u64 window_start_ns;
    __u64 last_reclaim_ns;
};

// Whitelist populated by Go daemon (strictly tenant_* cgroup inodes)
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 1024);
    __type(key, __u64);
    __type(value, __u8);
} monitored_tenants SEC(".maps");

// Per-tenant sliding window & reclaim rate-limiter state
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 1024);
    __type(key, __u64);
    __type(value, struct tenant_state);
} tenant_metrics SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 512 * 1024);
} ringbuf SEC(".maps");

static __always_inline void emit_event(__u32 type, __u64 cgroup_id, __u64 now, __u64 v1, __u64 v2) {
    struct sentinel_event *ev = bpf_ringbuf_reserve(&ringbuf, sizeof(*ev), 0);
    if (!ev) {
        return;
    }
    ev->type = type;
    ev->pad = 0;
    ev->cgroup_id = cgroup_id;
    ev->timestamp = now;
    ev->metric_val1 = v1;
    ev->metric_val2 = v2;
    bpf_ringbuf_submit(ev, 0);
}

// SENSOR 1: Allocation Velocity (Leading Indicator for Leaks & Bursts)
SEC("tracepoint/kmem/mm_page_alloc")
int handle_page_alloc(struct trace_event_raw_mm_page_alloc *ctx) {
    __u64 cgroup_id = bpf_get_current_cgroup_id();

    if (!bpf_map_lookup_elem(&monitored_tenants, &cgroup_id)) {
        // Evict stale state if a churned cgroup was removed by user space
        bpf_map_delete_elem(&tenant_metrics, &cgroup_id);
        return 0;
    }

    __u64 now = bpf_ktime_get_ns();
    __u32 order = ctx->order;
    if (order > 10) {
        order = 10; // Bound shift for BPF verifier safety
    }
    __u64 alloc_bytes = (1ULL << order) * 4096;

    struct tenant_state *state = bpf_map_lookup_elem(&tenant_metrics, &cgroup_id);
    if (!state) {
        struct tenant_state initial = {
            .bytes_allocated = alloc_bytes,
            .window_start_ns = now,
            .last_reclaim_ns = 0,
        };
        bpf_map_update_elem(&tenant_metrics, &cgroup_id, &initial, BPF_ANY);
        return 0;
    }

    __sync_fetch_and_add(&state->bytes_allocated, alloc_bytes);

    // Evaluate 100ms velocity window (100,000,000 ns)
    __u64 delta_ns = now - state->window_start_ns;
    if (delta_ns >= 100000000ULL) {
        __u64 bytes = state->bytes_allocated;
        state->bytes_allocated = 0;
        state->window_start_ns = now;

        // Normalize to bytes/sec: (bytes * 1e9) / delta_ns
        __u64 velocity_bps = (bytes * 1000000000ULL) / delta_ns;

        // Emit >= 25 MB/s so user-space sees slow leaks (30 MB/s clamp) and spikes (500 MB/s freeze)
        if (velocity_bps >= (25ULL * 1024 * 1024)) {
            emit_event(EV_ALLOC_VELOCITY, cgroup_id, now, velocity_bps, (__u64)order);
        }
    }

    return 0;
}

// SENSOR 2: Direct Reclaim Detection (Synchronous Memory Stall Indicator)
SEC("tracepoint/vmscan/mm_vmscan_direct_reclaim_begin")
int handle_direct_reclaim(struct trace_event_raw_mm_vmscan_direct_reclaim_begin_template *ctx) {
    __u64 cgroup_id = bpf_get_current_cgroup_id();

    if (!bpf_map_lookup_elem(&monitored_tenants, &cgroup_id)) {
        return 0;
    }

    __u64 now = bpf_ktime_get_ns();

    // Rate-limit direct reclaim alerts to once per 50ms per cgroup so storms
    // don't flood the ring buffer and drop velocity spike events.
    struct tenant_state *state = bpf_map_lookup_elem(&tenant_metrics, &cgroup_id);
    if (state) {
        if ((now - state->last_reclaim_ns) < 50000000ULL) {
            return 0;
        }
        state->last_reclaim_ns = now;
    }

    emit_event(EV_DIRECT_RECLAIM, cgroup_id, now, (__u64)ctx->order, (__u64)ctx->gfp_flags);
    return 0;
}

char LICENSE[] SEC("license") = "GPL";