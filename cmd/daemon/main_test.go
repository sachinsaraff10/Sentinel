package main

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestClampRespectsSafetyFloor(t *testing.T) {
	tmpRoot := t.TempDir()
	cgPath := filepath.Join(tmpRoot, "tenant_tiny")
	if err := os.MkdirAll(cgPath, 0755); err != nil {
		t.Fatal(err)
	}

	// Simulate a tiny 16 MB RSS under heavy PSI stall
	_ = os.WriteFile(filepath.Join(cgPath, "memory.current"), []byte("16777216\n"), 0644)
	_ = os.WriteFile(filepath.Join(cgPath, "memory.high"), []byte("max\n"), 0644)
	_ = os.WriteFile(filepath.Join(cgPath, "memory.pressure"), []byte(
		"some avg10=4.50 avg60=1.20 avg300=0.30 total=5000\n"+
			"full avg10=0.20 avg60=0.05 avg300=0.00 total=100\n",
	), 0644)

	guard := &MemoryGuard{
		tenants: map[uint64]*TenantRecord{
			1001: {Inode: 1001, Path: cgPath},
		},
	}

	guard.HandleMemoryEvent(SentinelEvent{
		Type:       EvAllocVelocity,
		CgroupID:   1001,
		MetricVal1: 60 * 1024 * 1024, // 60 MB/s spike
	})

	got, err := readUint64File(filepath.Join(cgPath, "memory.high"))
	if err != nil {
		t.Fatalf("expected numeric memory.high, got err: %v", err)
	}
	if got != MinMemoryHighBytes {
		t.Fatalf("expected floor %d, got %d (unsafe clamp below floor)", MinMemoryHighBytes, got)
	}
}

func TestCooldownSuppressesFlapping(t *testing.T) {
	tmpRoot := t.TempDir()
	cgPath := filepath.Join(tmpRoot, "tenant_flap")
	_ = os.MkdirAll(cgPath, 0755)
	_ = os.WriteFile(filepath.Join(cgPath, "memory.current"), []byte("268435456\n"), 0644)
	_ = os.WriteFile(filepath.Join(cgPath, "memory.pressure"), []byte("some avg10=3.00\nfull avg10=0.00\n"), 0644)

	guard := &MemoryGuard{
		tenants: map[uint64]*TenantRecord{
			2002: {Inode: 2002, Path: cgPath, LastClamp: time.Now()},
		},
	}

	guard.HandleMemoryEvent(SentinelEvent{
		Type:       EvAllocVelocity,
		CgroupID:   2002,
		MetricVal1: 80 * 1024 * 1024,
	})

	if guard.stats.SkippedCooldown != 1 || guard.stats.Clamps != 0 {
		t.Fatalf("expected 1 cooldown skip and 0 clamps, got skips=%d clamps=%d",
			guard.stats.SkippedCooldown, guard.stats.Clamps)
	}
}