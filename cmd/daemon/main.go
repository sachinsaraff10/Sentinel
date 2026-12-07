package main

import (
	"bytes"
	"encoding/binary"
	"errors"
	"io/fs"
	"log"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"github.com/cilium/ebpf/ringbuf"
	"github.com/cilium/ebpf/rlimit"
)

const (
	cgroupRoot   = "/sys/fs/cgroup"
	tenantPrefix = "tenant_"

	// Memory-focused eBPF event discriminators
	EvAllocVelocity uint32 = 1
	EvDirectReclaim uint32 = 2

	// Graded Escalation & Hysteresis Thresholds
	VelocityClampThreshold      = 25 * 1024 * 1024  // 25 MB/s -> evaluate memory.high clamp with PSI
	VelocityHostGuardThreshold  = 45 * 1024 * 1024  // 45 MB/s -> clamp early if host free RAM < 20%
	VelocityFreezeThreshold     = 150 * 1024 * 1024 // 150 MB/s -> evaluate cgroup.freeze
	PSISomeWarningThreshold     = 1.0               // 1.0% some stall (10s) confirms contention
	PSIFullCriticalThreshold    = 3.0               // 3.0% full stall (10s) confirms severe thrashing
	PSIPostClampFreezeThreshold = 8.0               // 8.0% full stall while actively allocating post-clamp -> freeze
	PSIRecoveryThreshold        = 0.5               // < 0.5% stall allows recovery

	ReclaimChunkBytes  = 16 * 1024 * 1024  // 16 MB page-cache reclaim step
	MinMemoryHighBytes = 32 * 1024 * 1024  // 32 MB floor to prevent kernel livelock
	MaxClampStepBytes  = 64 * 1024 * 1024  // Cap single-step drop at 64 MB to avoid synchronous reclaim spikes
	MinIdleReclaimRSS  = 128 * 1024 * 1024 // Only host-reclaim quiet cgroups holding > 128 MB

	ClampCooldown     = 2 * time.Second        // Minimum interval between memory.high clamps
	ReclaimCooldown   = 500 * time.Millisecond // Minimum interval between direct-reclaim flushes
	MaxFreezeDuration = 4 * time.Second        // Bounded circuit-breaker pause before resuming under clamp
	IdleSilenceWindow = 4 * time.Second        // Event silence window indicating workload stopped
	ReconcileInterval = 2 * time.Second        // Background health & recovery tick
)

// SentinelEvent matches the binary layout emitted by bpf_kernel.c
type SentinelEvent struct {
	Type       uint32
	Pad        uint32
	CgroupID   uint64
	Timestamp  uint64
	MetricVal1 uint64 // Velocity (bytes/sec) or Reclaim order
	MetricVal2 uint64 // Secondary context (GFP flags)
}

type PSIMetrics struct {
	SomeAvg10 float64
	FullAvg10 float64
}

type TenantRecord struct {
	Inode        uint64
	Path         string
	LastEvent    time.Time
	LastClamp    time.Time
	LastReclaim  time.Time
	FrozenAt     time.Time
	CurrentHigh  uint64 // 0 indicates unclamped ("max")
	Frozen       bool
	ReclaimCount uint64
}

type DaemonStats struct {
	Clamps          uint64
	Unclamps        uint64
	Reclaims        uint64
	Freezes         uint64
	Unfreezes       uint64
	SkippedCooldown uint64
	ActionErrors    uint64
}

type MemoryGuard struct {
	mu           sync.RWMutex
	tenants      map[uint64]*TenantRecord
	monitoredMap *ebpf.Map
	stats        DaemonStats
}

func NewMemoryGuard(monitoredMap *ebpf.Map) *MemoryGuard {
	return &MemoryGuard{
		tenants:      make(map[uint64]*TenantRecord),
		monitoredMap: monitoredMap,
	}
}

func main() {
	log.Println("[*] Starting Sentinel Host Memory-Guard Daemon...")

	if err := rlimit.RemoveMemlock(); err != nil {
		log.Fatalf("removing memlock rlimit: %v", err)
	}

	spec, err := ebpf.LoadCollectionSpec("ebpf/bpf_kernel.o")
	if err != nil {
		log.Fatalf("loading eBPF spec: %v", err)
	}

	coll, err := ebpf.NewCollection(spec)
	if err != nil {
		log.Fatalf("creating eBPF collection: %v", err)
	}
	defer coll.Close()

	sensors := []struct {
		group   string
		name    string
		progKey string
	}{
		{"kmem", "mm_page_alloc", "handle_page_alloc"},
		{"vmscan", "mm_vmscan_direct_reclaim_begin", "handle_direct_reclaim"},
	}

	var links []link.Link
	defer func() {
		for _, l := range links {
			l.Close()
		}
	}()

	for _, s := range sensors {
		prog := coll.Programs[s.progKey]
		if prog == nil {
			log.Fatalf("missing eBPF program %q in object file", s.progKey)
		}
		tp, err := link.Tracepoint(s.group, s.name, prog, nil)
		if err != nil {
			log.Fatalf("attaching tracepoint %s/%s: %v", s.group, s.name, err)
		}
		links = append(links, tp)
		log.Printf("[+] Attached memory sensor: %s/%s", s.group, s.name)
	}

	monitoredMap := coll.Maps["monitored_tenants"]
	ringMap := coll.Maps["ringbuf"]
	if monitoredMap == nil || ringMap == nil {
		log.Fatalf("required eBPF maps ('monitored_tenants', 'ringbuf') missing")
	}

	guard := NewMemoryGuard(monitoredMap)
	guard.SyncTenantRegistry()

	rd, err := ringbuf.NewReader(ringMap)
	if err != nil {
		log.Fatalf("opening ringbuf reader: %v", err)
	}
	defer rd.Close()

	eventChan := make(chan SentinelEvent, 1024)
	sigChan := make(chan os.Signal, 1)
	signal.Notify(sigChan, os.Interrupt, syscall.SIGTERM)

	// LOOP 1: High-Frequency eBPF Ring Buffer Ingestion
	go func() {
		for {
			record, err := rd.Read()
			if err != nil {
				if errors.Is(err, ringbuf.ErrClosed) {
					return
				}
				continue
			}

			var ev SentinelEvent
			if err := binary.Read(bytes.NewReader(record.RawSample), binary.LittleEndian, &ev); err != nil {
				continue
			}

			if ev.Type != EvAllocVelocity && ev.Type != EvDirectReclaim {
				continue
			}

			select {
			case eventChan <- ev:
			default:
			}
		}
	}()

	// LOOP 2: Low-Frequency Reconciliation, Recovery & Global Memory Guard
	ticker := time.NewTicker(ReconcileInterval)
	defer ticker.Stop()

	go func() {
		for range ticker.C {
			guard.SyncTenantRegistry()
			guard.ReconcileFleetMemory()
		}
	}()

	for {
		select {
		case ev := <-eventChan:
			guard.HandleMemoryEvent(ev)
		case <-sigChan:
			guard.ReleaseAllControls()
			guard.LogSummary()
			log.Println("[*] Shutting down Sentinel Memory-Guard gracefully.")
			return
		}
	}
}

// SyncTenantRegistry discovers cgroups matching `tenant_*` and syncs their inodes to eBPF.
func (g *MemoryGuard) SyncTenantRegistry() {
	activeInodes := make(map[uint64]string)

	_ = filepath.WalkDir(cgroupRoot, func(path string, d fs.DirEntry, err error) error {
		if err != nil || !d.IsDir() || path == cgroupRoot {
			return nil
		}

		if !strings.HasPrefix(filepath.Base(path), tenantPrefix) {
			return filepath.SkipDir
		}

		info, err := d.Info()
		if err != nil {
			return nil
		}
		stat, ok := info.Sys().(*syscall.Stat_t)
		if !ok {
			return nil
		}

		activeInodes[stat.Ino] = path
		return nil
	})

	g.mu.Lock()
	defer g.mu.Unlock()

	var flag uint8 = 1
	for inode, path := range activeInodes {
		if _, exists := g.tenants[inode]; !exists {
			g.tenants[inode] = &TenantRecord{
				Inode: inode,
				Path:  path,
			}
			_ = g.monitoredMap.Put(inode, flag)
			log.Printf("[REGISTRY] Registered tenant %s (inode=%d)", filepath.Base(path), inode)
		}
	}

	for inode, t := range g.tenants {
		if _, stillExists := activeInodes[inode]; !stillExists {
			delete(g.tenants, inode)
			_ = g.monitoredMap.Delete(inode)
			log.Printf("[REGISTRY] Pruned removed tenant %s (inode=%d)", filepath.Base(t.Path), inode)
		}
	}
}

// HandleMemoryEvent validates kernel signals against PSI/host RAM and applies graded actuation.
func (g *MemoryGuard) HandleMemoryEvent(ev SentinelEvent) {
	now := time.Now()

	g.mu.Lock()
	tenant, exists := g.tenants[ev.CgroupID]
	if !exists {
		g.mu.Unlock()
		return
	}
	tenant.LastEvent = now

	if tenant.Frozen {
		g.mu.Unlock()
		return
	}

	if ev.Type == EvDirectReclaim && now.Sub(tenant.LastReclaim) < ReclaimCooldown {
		g.stats.SkippedCooldown++
		g.mu.Unlock()
		return
	}
	if ev.Type == EvAllocVelocity && now.Sub(tenant.LastClamp) < ClampCooldown {
		g.stats.SkippedCooldown++
		g.mu.Unlock()
		return
	}

	tenantPath := tenant.Path
	currentHigh := tenant.CurrentHigh
	g.mu.Unlock()

	memPSI, err := readPSIMetrics(filepath.Join(tenantPath, "memory.pressure"))
	if err != nil {
		return
	}

	switch ev.Type {
	case EvDirectReclaim:
		currentRSS, err := readUint64File(filepath.Join(tenantPath, "memory.current"))
		if err != nil || currentRSS <= MinMemoryHighBytes {
			return
		}

		if err := writeCgroupControl(tenantPath, "memory.reclaim", strconv.FormatUint(ReclaimChunkBytes, 10)); err != nil {
			g.recordError()
			return
		}
		g.mu.Lock()
		if t, ok := g.tenants[ev.CgroupID]; ok {
			t.ReclaimCount++
			t.LastReclaim = time.Now()
		}
		g.stats.Reclaims++
		g.mu.Unlock()
		log.Printf("[RECLAIM] %s (order=%d, PSI full=%.2f%%) -> Reclaimed %d MB",
			filepath.Base(tenantPath), ev.MetricVal1, memPSI.FullAvg10, ReclaimChunkBytes/(1024*1024))

	case EvAllocVelocity:
		velocityMB := ev.MetricVal1 / (1024 * 1024)
		hostFreeRatio := getHostAvailableMemoryRatio()

		// Tier 3: Emergency Circuit Breaker
		unthrottledSpike := ev.MetricVal1 >= VelocityFreezeThreshold && memPSI.FullAvg10 >= PSIFullCriticalThreshold
		postClampThrash := currentHigh > 0 && ev.MetricVal1 >= VelocityClampThreshold && memPSI.FullAvg10 >= PSIPostClampFreezeThreshold

		if unthrottledSpike || postClampThrash {
			if err := setCgroupFreeze(tenantPath, true); err != nil {
				g.recordError()
				return
			}
			nowFreeze := time.Now()
			g.mu.Lock()
			if t, ok := g.tenants[ev.CgroupID]; ok {
				t.Frozen = true
				t.FrozenAt = nowFreeze
				t.LastClamp = nowFreeze
			}
			g.stats.Freezes++
			g.mu.Unlock()
			log.Printf("[FREEZE] %s velocity=%d MB/s, PSI full=%.2f%% (clamped=%v) -> Circuit breaker engaged",
				filepath.Base(tenantPath), velocityMB, memPSI.FullAvg10, currentHigh > 0)
			return
		}

		// Tier 2: Proactive Throttling via memory.high
		psiConfirmed := ev.MetricVal1 >= VelocityClampThreshold && memPSI.SomeAvg10 >= PSISomeWarningThreshold
		hostPressureConfirmed := ev.MetricVal1 >= VelocityHostGuardThreshold && hostFreeRatio < 0.20

		if psiConfirmed || hostPressureConfirmed {
			currentRSS, err := readUint64File(filepath.Join(tenantPath, "memory.current"))
			if err != nil || currentRSS == 0 {
				return
			}

			baseline := currentRSS
			if currentHigh > 0 && currentHigh < baseline {
				baseline = currentHigh
			}

			// Cap single-step drop to MaxClampStepBytes (64 MB) to prevent synchronous reclaim stalls
			drop := uint64(float64(baseline) * 0.12)
			if drop > MaxClampStepBytes {
				drop = MaxClampStepBytes
			}
			newHigh := baseline - drop
			if newHigh < MinMemoryHighBytes {
				newHigh = MinMemoryHighBytes
			}

			if currentHigh == newHigh {
				return
			}

			if err := writeCgroupControl(tenantPath, "memory.high", strconv.FormatUint(newHigh, 10)); err != nil {
				g.recordError()
				return
			}

			g.mu.Lock()
			if t, ok := g.tenants[ev.CgroupID]; ok {
				t.CurrentHigh = newHigh
				t.LastClamp = time.Now()
			}
			g.stats.Clamps++
			g.mu.Unlock()

			log.Printf("[CLAMP] %s velocity=%d MB/s, PSI some=%.2f%%, hostFree=%.0f%% -> Set memory.high = %d MB",
				filepath.Base(tenantPath), velocityMB, memPSI.SomeAvg10, hostFreeRatio*100, newHigh/(1024*1024))
		}
	}
}

// ReconcileFleetMemory enforces strict tier unwinding (unfreeze before unclamp)
// and reclaims cold pages strictly from large (>128 MB) quiet tenants when host RAM < 15%.
func (g *MemoryGuard) ReconcileFleetMemory() {
	hostFreeRatio := getHostAvailableMemoryRatio()

	g.mu.RLock()
	snapshot := make([]TenantRecord, 0, len(g.tenants))
	for _, t := range g.tenants {
		snapshot = append(snapshot, *t)
	}
	g.mu.RUnlock()

	for _, t := range snapshot {
		memPSI, err := readPSIMetrics(filepath.Join(t.Path, "memory.pressure"))
		if err != nil {
			continue
		}
		currentRSS, _ := readUint64File(filepath.Join(t.Path, "memory.current"))

		// 1. Symmetric Unfreeze: bounded 4s circuit-breaker timeout, empty RSS, or calm PSI
		if t.Frozen {
			freezeExpired := !t.FrozenAt.IsZero() && time.Since(t.FrozenAt) >= MaxFreezeDuration
			tenantExited := currentRSS < MinMemoryHighBytes
			psiCalm := memPSI.FullAvg10 < PSIRecoveryThreshold && hostFreeRatio > 0.15

			if freezeExpired || tenantExited || psiCalm {
				if err := setCgroupFreeze(t.Path, false); err == nil {
					g.mu.Lock()
					if live, ok := g.tenants[t.Inode]; ok {
						live.Frozen = false
						live.FrozenAt = time.Time{}
						live.LastClamp = time.Now()
					}
					g.stats.Unfreezes++
					g.mu.Unlock()
					log.Printf("[UNFREEZE] %s released (expired=%v, exited=%v, PSI full=%.2f%%)",
						filepath.Base(t.Path), freezeExpired, tenantExited, memPSI.FullAvg10)
				}
			}
			// Never unclamp memory.high on the same tick a cgroup was frozen
			continue
		}

		// 2. Symmetric Unclamp (only runs once cgroup is unfrozen):
		// - Fast restore to "max" if workload exited/stopped (RSS < 50% of clamp OR >4s event silence)
		// - Gradual 25% step-up when PSI calms or RSS drops below 70% of clamp
		if t.CurrentHigh > 0 && hostFreeRatio > 0.20 {
			workloadStopped := currentRSS < uint64(float64(t.CurrentHigh)*0.50) ||
				(!t.LastEvent.IsZero() && time.Since(t.LastEvent) >= IdleSilenceWindow && memPSI.FullAvg10 < 0.5)
			rssBelowClamp := currentRSS < uint64(float64(t.CurrentHigh)*0.70)

			if workloadStopped || memPSI.SomeAvg10 < PSIRecoveryThreshold || rssBelowClamp {
				maxLimit, hasMax := readOptionalUint64File(filepath.Join(t.Path, "memory.max"))
				nextHigh := uint64(float64(t.CurrentHigh) * 1.25)

				if workloadStopped || (hasMax && nextHigh >= maxLimit) {
					if err := writeCgroupControl(t.Path, "memory.high", "max"); err == nil {
						g.mu.Lock()
						if live, ok := g.tenants[t.Inode]; ok {
							live.CurrentHigh = 0
						}
						g.stats.Unclamps++
						g.mu.Unlock()
						log.Printf("[UNCLAMP] %s restored memory.high = max", filepath.Base(t.Path))
					}
				} else {
					if err := writeCgroupControl(t.Path, "memory.high", strconv.FormatUint(nextHigh, 10)); err == nil {
						g.mu.Lock()
						if live, ok := g.tenants[t.Inode]; ok {
							live.CurrentHigh = nextHigh
						}
						g.stats.Unclamps++
						g.mu.Unlock()
						log.Printf("[UNCLAMP] %s stepped memory.high -> %d MB",
							filepath.Base(t.Path), nextHigh/(1024*1024))
					}
				}
			}
		}

		// 3. Host-level defense: reclaim cold pages ONLY from large (>128 MB) quiet tenants
		if hostFreeRatio < 0.15 && memPSI.SomeAvg10 < PSIRecoveryThreshold && currentRSS > MinIdleReclaimRSS {
			if err := writeCgroupControl(t.Path, "memory.reclaim", strconv.FormatUint(ReclaimChunkBytes, 10)); err == nil {
				g.mu.Lock()
				if live, ok := g.tenants[t.Inode]; ok {
					live.ReclaimCount++
				}
				g.stats.Reclaims++
				g.mu.Unlock()
				log.Printf("[HOST-RECLAIM] Host free RAM %.1f%% -> Reclaimed %d MB from idle tenant %s",
					hostFreeRatio*100, ReclaimChunkBytes/(1024*1024), filepath.Base(t.Path))
			}
		}
	}
}

// ReleaseAllControls restores memory.high="max" and cgroup.freeze="0" on graceful shutdown.
func (g *MemoryGuard) ReleaseAllControls() {
	g.mu.Lock()
	defer g.mu.Unlock()
	for _, t := range g.tenants {
		if t.Frozen {
			_ = setCgroupFreeze(t.Path, false)
			t.Frozen = false
		}
		if t.CurrentHigh > 0 {
			_ = writeCgroupControl(t.Path, "memory.high", "max")
			t.CurrentHigh = 0
		}
	}
}

func (g *MemoryGuard) recordError() {
	g.mu.Lock()
	g.stats.ActionErrors++
	g.mu.Unlock()
}

func (g *MemoryGuard) LogSummary() {
	g.mu.RLock()
	defer g.mu.RUnlock()
	log.Printf("[STATS] Clamps=%d | Unclamps=%d | Reclaims=%d | Freezes=%d | Unfreezes=%d | CooldownSkips=%d | Errors=%d",
		g.stats.Clamps, g.stats.Unclamps, g.stats.Reclaims, g.stats.Freezes,
		g.stats.Unfreezes, g.stats.SkippedCooldown, g.stats.ActionErrors)
}

// --- Cgroup v2 & /proc Helpers ---

func writeCgroupControl(cgroupPath, file, value string) error {
	return os.WriteFile(filepath.Join(cgroupPath, file), []byte(value), 0644)
}

func setCgroupFreeze(cgroupPath string, freeze bool) error {
	val := "0"
	if freeze {
		val = "1"
	}
	return writeCgroupControl(cgroupPath, "cgroup.freeze", val)
}

func readUint64File(path string) (uint64, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return 0, err
	}
	return strconv.ParseUint(strings.TrimSpace(string(data)), 10, 64)
}

func readOptionalUint64File(path string) (uint64, bool) {
	data, err := os.ReadFile(path)
	if err != nil {
		return 0, false
	}
	s := strings.TrimSpace(string(data))
	if s == "max" {
		return 0, false
	}
	v, err := strconv.ParseUint(s, 10, 64)
	return v, err == nil
}

func readPSIMetrics(psiPath string) (PSIMetrics, error) {
	data, err := os.ReadFile(psiPath)
	if err != nil {
		return PSIMetrics{}, err
	}

	var metrics PSIMetrics
	for _, line := range strings.Split(string(data), "\n") {
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		for _, f := range fields[1:] {
			if strings.HasPrefix(f, "avg10=") {
				val, err := strconv.ParseFloat(strings.TrimPrefix(f, "avg10="), 64)
				if err == nil {
					switch fields[0] {
					case "some":
						metrics.SomeAvg10 = val
					case "full":
						metrics.FullAvg10 = val
					}
				}
			}
		}
	}
	return metrics, nil
}

func getHostAvailableMemoryRatio() float64 {
	data, err := os.ReadFile("/proc/meminfo")
	if err != nil {
		return 1.0
	}
	var total, avail float64
	for _, line := range strings.Split(string(data), "\n") {
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		val, _ := strconv.ParseFloat(fields[1], 64)
		switch fields[0] {
		case "MemTotal:":
			total = val
		case "MemAvailable:":
			avail = val
		}
	}
	if total == 0 {
		return 1.0
	}
	return avail / total
}