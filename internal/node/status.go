package node

import (
	"context"
	"fmt"
	"os"
	"runtime"
	"strings"
	"sync"
	"time"

	"github.com/imogenlabs/eightly-backup-server/internal/platform"
)

type NodeStatus struct {
	Hostname      string  `json:"hostname"`
	Uptime        string  `json:"uptime"`
	UptimeRaw     int64   `json:"uptime_raw"`
	CPUCount      int     `json:"cpu_count"`
	CPUModel      string  `json:"cpu_model"`
	CPUUsage      float64 `json:"cpu_usage"`
	IODelay       float64 `json:"io_delay"`
	LoadAverage   string  `json:"load_average"`
	MemTotal      uint64  `json:"mem_total"`
	MemUsed       uint64  `json:"mem_used"`
	MemFree       uint64  `json:"mem_free"`
	MemPercent    float64 `json:"mem_percent"`
	SwapTotal     uint64  `json:"swap_total"`
	SwapUsed      uint64  `json:"swap_used"`
	SwapPercent   float64 `json:"swap_percent"`
	DiskTotal     uint64  `json:"disk_total"`
	DiskUsed      uint64  `json:"disk_used"`
	DiskFree      uint64  `json:"disk_free"`
	DiskPercent   float64 `json:"disk_percent"`
	KernelVersion string  `json:"kernel_version"`
	BootMode      string  `json:"boot_mode"`
	Version       string  `json:"version"`
}

func GetStatus() (*NodeStatus, error) {
	hostname, _ := os.Hostname()
	status := &NodeStatus{
		Hostname: hostname,
		CPUCount: runtime.NumCPU(),
		Version:  platform.BuildVersion,
	}

	readUptime(status)
	readCPU(status)
	readMemory(status)
	readDisk(status)
	readKernel(status)
	readBootMode(status)

	return status, nil
}

func readUptime(s *NodeStatus) {
	data, err := os.ReadFile("/proc/uptime")
	if err != nil {
		return
	}
	var secs float64
	fmt.Sscanf(string(data), "%f", &secs)
	s.UptimeRaw = int64(secs)
	d := time.Duration(secs) * time.Second
	days := int(d.Hours()) / 24
	hours := int(d.Hours()) % 24
	mins := int(d.Minutes()) % 60
	if days > 0 {
		s.Uptime = fmt.Sprintf("%dd %dh %dm", days, hours, mins)
	} else if hours > 0 {
		s.Uptime = fmt.Sprintf("%dh %dm", hours, mins)
	} else {
		s.Uptime = fmt.Sprintf("%dm", mins)
	}
}

// cpuSample is one reading of the aggregate "cpu " line in /proc/stat. The
// values are cumulative jiffies since boot, so a single sample says nothing
// about current load — only the delta between two samples does.
type cpuSample struct {
	busy   float64 // user+nice+system (work actually done)
	idle   float64
	iowait float64
}

func (c cpuSample) total() float64 { return c.busy + c.idle + c.iowait }

// cpuTracker turns successive cumulative samples into a rate over the interval
// between them.
//
// Before EBS-151 the code divided a single since-boot sample by its own total,
// which is a lifetime average: on a box up for a week it barely moves and is
// nearly useless as a load indicator. Callers poll this endpoint (the dashboard
// every 5s), so remembering the previous sample gives a real interval without
// making the request sleep.
type cpuTracker struct {
	mu   sync.Mutex
	prev cpuSample
	has  bool
}

var cpuHistory = &cpuTracker{}

// observe records a sample and returns (cpuUsage, ioDelay) as percentages over
// the interval since the previous sample.
//
// The first call after start has no previous sample to compare against, so it
// falls back to the since-boot average rather than reporting a bogus 0.
// Counters can also reset (suspend/resume, container restart); a non-positive
// delta means the comparison is meaningless, so re-seed and fall back.
func (t *cpuTracker) observe(cur cpuSample) (cpuUsage, ioDelay float64) {
	t.mu.Lock()
	defer t.mu.Unlock()

	prev, had := t.prev, t.has
	t.prev, t.has = cur, true

	if had {
		dBusy := cur.busy - prev.busy
		dIdle := cur.idle - prev.idle
		dIowait := cur.iowait - prev.iowait
		dTotal := dBusy + dIdle + dIowait
		if dTotal > 0 && dBusy >= 0 && dIdle >= 0 && dIowait >= 0 {
			return dBusy / dTotal * 100, dIowait / dTotal * 100
		}
	}

	if tot := cur.total(); tot > 0 {
		return cur.busy / tot * 100, cur.iowait / tot * 100
	}
	return 0, 0
}

// parseCPUSample parses the aggregate "cpu " line from /proc/stat.
func parseCPUSample(line string) (cpuSample, bool) {
	fields := strings.Fields(line)
	if len(fields) < 8 {
		return cpuSample{}, false
	}
	var user, nice, system, idle, iowait float64
	fmt.Sscanf(fields[1], "%f", &user)
	fmt.Sscanf(fields[2], "%f", &nice)
	fmt.Sscanf(fields[3], "%f", &system)
	fmt.Sscanf(fields[4], "%f", &idle)
	fmt.Sscanf(fields[5], "%f", &iowait)
	return cpuSample{busy: user + nice + system, idle: idle, iowait: iowait}, true
}

func readCPU(s *NodeStatus) {
	data, err := os.ReadFile("/proc/cpuinfo")
	if err != nil {
		return
	}
	for _, line := range strings.Split(string(data), "\n") {
		if strings.HasPrefix(line, "model name") {
			parts := strings.SplitN(line, ":", 2)
			if len(parts) == 2 {
				s.CPUModel = strings.TrimSpace(parts[1])
				break
			}
		}
	}

	stat, err := os.ReadFile("/proc/stat")
	if err != nil {
		return
	}
	for _, line := range strings.Split(string(stat), "\n") {
		if strings.HasPrefix(line, "cpu ") {
			if sample, ok := parseCPUSample(line); ok {
				s.CPUUsage, s.IODelay = cpuHistory.observe(sample)
			}
			break
		}
	}

	loadData, err := os.ReadFile("/proc/loadavg")
	if err != nil {
		return
	}
	fields := strings.Fields(string(loadData))
	if len(fields) >= 3 {
		s.LoadAverage = fmt.Sprintf("%s %s %s", fields[0], fields[1], fields[2])
	}
}

func readMemory(s *NodeStatus) {
	data, err := os.ReadFile("/proc/meminfo")
	if err != nil {
		return
	}
	info := map[string]uint64{}
	for _, line := range strings.Split(string(data), "\n") {
		parts := strings.Fields(line)
		if len(parts) >= 2 {
			key := strings.TrimSuffix(parts[0], ":")
			var val uint64
			fmt.Sscanf(parts[1], "%d", &val)
			info[key] = val * 1024
		}
	}
	s.MemTotal = info["MemTotal"]
	s.MemFree = info["MemFree"] + info["Buffers"] + info["Cached"]
	if s.MemTotal > s.MemFree {
		s.MemUsed = s.MemTotal - s.MemFree
	}
	if s.MemTotal > 0 {
		s.MemPercent = float64(s.MemUsed) / float64(s.MemTotal) * 100
	}
	s.SwapTotal = info["SwapTotal"]
	// Guard the subtraction like MemUsed above: these are uint64, so if
	// SwapFree ever exceeds SwapTotal (a torn read of /proc/meminfo, or the
	// keys missing entirely and both reading 0) this underflows to a huge
	// number and the dashboard reports terabytes of swap in use (EBS-151).
	if s.SwapTotal > info["SwapFree"] {
		s.SwapUsed = s.SwapTotal - info["SwapFree"]
	}
	if s.SwapTotal > 0 {
		s.SwapPercent = float64(s.SwapUsed) / float64(s.SwapTotal) * 100
	}
}

func readDisk(s *NodeStatus) {
	out, err := platform.RunCmd(context.Background(), nil, "df", "-B1", "/")
	if err != nil {
		return
	}
	lines := strings.Split(strings.TrimSpace(out), "\n")
	if len(lines) < 2 {
		return
	}
	fields := strings.Fields(lines[1])
	if len(fields) >= 4 {
		fmt.Sscanf(fields[1], "%d", &s.DiskTotal)
		fmt.Sscanf(fields[2], "%d", &s.DiskUsed)
		fmt.Sscanf(fields[3], "%d", &s.DiskFree)
		if s.DiskTotal > 0 {
			s.DiskPercent = float64(s.DiskUsed) / float64(s.DiskTotal) * 100
		}
	}
}

func readKernel(s *NodeStatus) {
	data, err := os.ReadFile("/proc/version")
	if err != nil {
		return
	}
	fields := strings.Fields(string(data))
	if len(fields) >= 3 {
		s.KernelVersion = fields[2]
	}
}

func readBootMode(s *NodeStatus) {
	if _, err := os.Stat("/sys/firmware/efi"); err == nil {
		s.BootMode = "EFI"
	} else {
		s.BootMode = "Legacy BIOS"
	}
}
