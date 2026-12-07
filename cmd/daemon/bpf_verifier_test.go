//go:build integration

package main

import (
	"os"
	"testing"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"github.com/cilium/ebpf/rlimit"
)

const bpfObjectPath = "../../ebpf/bpf_kernel.o"

func requireRootAndObject(t *testing.T) {
	t.Helper()
	if os.Geteuid() != 0 {
		t.Skip("skipping BPF kernel test: requires root")
	}
	if _, err := os.Stat(bpfObjectPath); err != nil {
		t.Fatalf("missing compiled BPF object %s (run clang build first): %v", bpfObjectPath, err)
	}
	if err := rlimit.RemoveMemlock(); err != nil {
		t.Fatalf("RemoveMemlock failed: %v", err)
	}
}

// TestBPFVerifierAndMapABI verifies that the live kernel's eBPF verifier accepts
// bpf_kernel.o and that all BPF map schemas match Go's expected binary layout.
func TestBPFVerifierAndMapABI(t *testing.T) {
	requireRootAndObject(t)

	spec, err := ebpf.LoadCollectionSpec(bpfObjectPath)
	if err != nil {
		t.Fatalf("LoadCollectionSpec failed: %v", err)
	}

	// Enforce ABI contract on maps before loading into kernel
	tenantsSpec, ok := spec.Maps["monitored_tenants"]
	if !ok {
		t.Fatal("missing required BPF map: monitored_tenants")
	}
	if tenantsSpec.Type != ebpf.Hash || tenantsSpec.KeySize != 8 || tenantsSpec.ValueSize != 1 {
		t.Fatalf("monitored_tenants ABI mismatch: got type=%v key=%d val=%d, want Hash key=8 val=1",
			tenantsSpec.Type, tenantsSpec.KeySize, tenantsSpec.ValueSize)
	}

	metricsSpec, ok := spec.Maps["tenant_metrics"]
	if !ok {
		t.Fatal("missing required BPF map: tenant_metrics")
	}
	// struct tenant_state = 3 * __u64 = 24 bytes
	if metricsSpec.Type != ebpf.Hash || metricsSpec.KeySize != 8 || metricsSpec.ValueSize != 24 {
		t.Fatalf("tenant_metrics ABI mismatch: got type=%v key=%d val=%d, want Hash key=8 val=24",
			metricsSpec.Type, metricsSpec.KeySize, metricsSpec.ValueSize)
	}

	rbSpec, ok := spec.Maps["ringbuf"]
	if !ok {
		t.Fatal("missing required BPF map: ringbuf")
	}
	if rbSpec.Type != ebpf.RingBuf {
		t.Fatalf("ringbuf type mismatch: got %v, want RingBuf", rbSpec.Type)
	}

	// Load into kernel (triggers live eBPF verifier checks)
	coll, err := ebpf.NewCollection(spec)
	if err != nil {
		t.Fatalf("kernel eBPF verifier rejected bpf_kernel.o: %v", err)
	}
	defer coll.Close()

	// Verify map CRUD roundtrip from user space
	monitored := coll.Maps["monitored_tenants"]
	var testInode uint64 = 999999
	var flag uint8 = 1
	if err := monitored.Put(testInode, flag); err != nil {
		t.Fatalf("BPF map Put failed: %v", err)
	}

	var gotFlag uint8
	if err := monitored.Lookup(testInode, &gotFlag); err != nil || gotFlag != 1 {
		t.Fatalf("BPF map Lookup mismatch: err=%v got=%d", err, gotFlag)
	}
	if err := monitored.Delete(testInode); err != nil {
		t.Fatalf("BPF map Delete failed: %v", err)
	}
}

// TestBPFTracepointAttachment verifies that kmem and vmscan tracepoints exist
// and bind cleanly on the host kernel.
func TestBPFTracepointAttachment(t *testing.T) {
	requireRootAndObject(t)

	spec, err := ebpf.LoadCollectionSpec(bpfObjectPath)
	if err != nil {
		t.Fatalf("LoadCollectionSpec failed: %v", err)
	}
	coll, err := ebpf.NewCollection(spec)
	if err != nil {
		t.Fatalf("NewCollection failed: %v", err)
	}
	defer coll.Close()

	hooks := []struct {
		group   string
		name    string
		progKey string
	}{
		{"kmem", "mm_page_alloc", "handle_page_alloc"},
		{"vmscan", "mm_vmscan_direct_reclaim_begin", "handle_direct_reclaim"},
	}

	for _, h := range hooks {
		prog := coll.Programs[h.progKey]
		if prog == nil {
			t.Fatalf("program %q missing from collection", h.progKey)
		}
		tp, err := link.Tracepoint(h.group, h.name, prog, nil)
		if err != nil {
			t.Fatalf("failed attaching tracepoint %s/%s: %v", h.group, h.name, err)
		}
		_ = tp.Close()
	}
}