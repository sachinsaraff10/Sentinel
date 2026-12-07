//go:build integration

package main

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
	"testing"
	"time"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"github.com/cilium/ebpf/ringbuf"
	"github.com/cilium/ebpf/rlimit"
)

func setupLiveBPFCollection(t *testing.T) *ebpf.Collection {
	t.Helper()
	if os.Geteuid() != 0 {
		t.Skip("skipping kernel integration test: requires root")
	}
	if err := rlimit.RemoveMemlock(); err != nil {
		t.Fatalf("RemoveMemlock failed: %v", err)
	}

	// Support running `go test` from repo root or cmd/daemon
	objPath := filepath.Join("..", "..", "ebpf", "bpf_kernel.o")
	if _, err := os.Stat(objPath); err != nil {
		objPath = filepath.Join("ebpf", "bpf_kernel.o")
	}

	spec, err := ebpf.LoadCollectionSpec(objPath)
	if err != nil {
		t.Fatalf("LoadCollectionSpec(%s) failed: %v", objPath, err)
	}
	coll, err := ebpf.NewCollection(spec)
	if err != nil {
		t.Fatalf("NewCollection failed: %v", err)
	}
	t.Cleanup(func() { coll.Close() })
	return coll
}

func getInode(t *testing.T, path string) uint64 {
	t.Helper()
	info, err := os.Stat(path)
	if err != nil {
		t.Fatalf("stat %s failed: %v", path, err)
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		t.Fatalf("failed reading Stat_t for %s", path)
	}
	return stat.Ino
}

// TestIntegrationRegistryDiscoveryAndPruning validates that SyncTenantRegistry
// whitelists only `tenant_*` cgroups in the BPF map and prunes deleted ones.
func TestIntegrationRegistryDiscoveryAndPruning(t *testing.T) {
	coll := setupLiveBPFCollection(t)
	guard := NewMemoryGuard(coll.Maps["monitored_tenants"])

	tenantPath := filepath.Join(cgroupRoot, "tenant_it_registry")
	ignoredPath := filepath.Join(cgroupRoot, "ignored_it_slice")

	_ = os.RemoveAll(tenantPath)
	_ = os.RemoveAll(ignoredPath)
	if err := os.MkdirAll(tenantPath, 0755); err != nil {
		t.Fatalf("mkdir %s failed: %v", tenantPath, err)
	}
	if err := os.MkdirAll(ignoredPath, 0755); err != nil {
		t.Fatalf("mkdir %s failed: %v", ignoredPath, err)
	}
	t.Cleanup(func() {
		_ = os.RemoveAll(tenantPath)
		_ = os.RemoveAll(ignoredPath)
	})

	tenantInode := getInode(t, tenantPath)
	ignoredInode := getInode(t, ignoredPath)

	guard.SyncTenantRegistry()

	var val uint8
	if err := coll.Maps["monitored_tenants"].Lookup(tenantInode, &val); err != nil || val != 1 {
		t.Fatalf("expected tenant_it_registry (inode=%d) in BPF map, lookup err=%v", tenantInode, err)
	}
	if err := coll.Maps["monitored_tenants"].Lookup(ignoredInode, &val); err == nil {
		t.Fatalf("ignored_it_slice (inode=%d) leaked into BPF map", ignoredInode)
	}

	// Delete tenant cgroup and confirm SyncTenantRegistry prunes it from BPF map
	if err := os.RemoveAll(tenantPath); err != nil {
		t.Fatalf("remove %s failed: %v", tenantPath, err)
	}
	guard.SyncTenantRegistry()

	if err := coll.Maps["monitored_tenants"].Lookup(tenantInode, &val); err == nil {
		t.Fatalf("deleted tenant inode=%d still present in BPF map after prune", tenantInode)
	}
}

// TestIntegrationCgroupV2ControlWrites verifies the running kernel accepts
// Sentinel's writes to memory.high, memory.reclaim, and cgroup.freeze.
func TestIntegrationCgroupV2ControlWrites(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("requires root")
	}

	cgPath := filepath.Join(cgroupRoot, "tenant_it_controls")
	_ = os.RemoveAll(cgPath)
	if err := os.MkdirAll(cgPath, 0755); err != nil {
		t.Fatalf("mkdir %s failed: %v", cgPath, err)
	}
	t.Cleanup(func() {
		_ = writeCgroupControl(cgPath, "cgroup.freeze", "0")
		_ = os.RemoveAll(cgPath)
	})

	// 1. memory.high clamp & restore
	clampBytes := uint64(64 * 1024 * 1024)
	if err := writeCgroupControl(cgPath, "memory.high", fmt.Sprintf("%d", clampBytes)); err != nil {
		t.Fatalf("writing memory.high failed: %v", err)
	}
	gotHigh, err := readUint64File(filepath.Join(cgPath, "memory.high"))
	if err != nil || gotHigh != clampBytes {
		t.Fatalf("memory.high readback mismatch: got=%d err=%v", gotHigh, err)
	}
	if err := writeCgroupControl(cgPath, "memory.high", "max"); err != nil {
		t.Fatalf("restoring memory.high=max failed: %v", err)
	}

	// 2. cgroup.freeze toggle 1 -> 0
	if err := setCgroupFreeze(cgPath, true); err != nil {
		t.Fatalf("freezing cgroup failed: %v", err)
	}
	if err := setCgroupFreeze(cgPath, false); err != nil {
		t.Fatalf("unfreezing cgroup failed: %v", err)
	}

	// 3. memory.reclaim write: only invoke when cgroup holds pages so kernel
	// doesn't block trying to reclaim from an empty cgroup
	if _, err := os.Stat(filepath.Join(cgPath, "memory.reclaim")); err == nil {
		if err := writeCgroupControl(cgPath, "memory.reclaim", "0"); err != nil {
			t.Fatalf("writing memory.reclaim=0 failed: %v", err)
		}
	}
}

// TestIntegrationEndToEndRingbufTelemetry attaches handle_page_alloc, spawns a
// real memory-allocating process inside a tenant cgroup, and asserts an
// EvAllocVelocity event arrives on the kernel ring buffer.
func TestIntegrationEndToEndRingbufTelemetry(t *testing.T) {
	coll := setupLiveBPFCollection(t)

	tp, err := link.Tracepoint("kmem", "mm_page_alloc", coll.Programs["handle_page_alloc"], nil)
	if err != nil {
		t.Fatalf("attaching mm_page_alloc failed: %v", err)
	}
	defer tp.Close()

	rd, err := ringbuf.NewReader(coll.Maps["ringbuf"])
	if err != nil {
		t.Fatalf("opening ringbuf reader failed: %v", err)
	}
	defer rd.Close()

	cgPath := filepath.Join(cgroupRoot, "tenant_it_ebpf_fire")
	_ = os.RemoveAll(cgPath)
	if err := os.MkdirAll(cgPath, 0755); err != nil {
		t.Fatalf("mkdir %s failed: %v", cgPath, err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(cgPath) })

	guard := NewMemoryGuard(coll.Maps["monitored_tenants"])
	guard.SyncTenantRegistry()
	targetInode := getInode(t, cgPath)

	// Spawn a short Python worker that faults 48 MB via mmap inside tenant_it_ebpf_fire
	script := fmt.Sprintf(
		"echo $$ > %s/cgroup.procs && exec python3 -c \"import mmap, time; m=mmap.mmap(-1, 48*1024*1024); m.write(b'\\xff'*(48*1024*1024)); time.sleep(0.25); m.close()\"",
		cgPath,
	)
	cmd := exec.Command("bash", "-c", script)
	if err := cmd.Start(); err != nil {
		t.Fatalf("failed starting test workload: %v", err)
	}
	defer func() { _ = cmd.Wait() }()

	// Read from ring buffer with deadline
	rd.SetDeadline(time.Now().Add(3 * time.Second))
	for {
		rec, err := rd.Read()
		if err != nil {
			t.Fatalf("timed out waiting for EvAllocVelocity from kernel ringbuf: %v", err)
		}
		var ev SentinelEvent
		if err := binary.Read(bytes.NewReader(rec.RawSample), binary.LittleEndian, &ev); err != nil {
			continue
		}
		if ev.CgroupID == targetInode && ev.Type == EvAllocVelocity {
			if ev.MetricVal1 < 25*1024*1024 {
				t.Fatalf("expected velocity >= 25 MB/s, got %d bytes/s", ev.MetricVal1)
			}
			t.Logf("Verified real kernel ringbuf telemetry: inode=%d velocity=%d MB/s",
				ev.CgroupID, ev.MetricVal1/(1024*1024))
			return
		}
	}
}