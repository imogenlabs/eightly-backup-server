package node

import (
	"context"
	"fmt"
	"os"
	"runtime"
	"strings"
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
			fields := strings.Fields(line)
			if len(fields) >= 8 {
				var user, nice, system, idle, iowait float64
				fmt.Sscanf(fields[1], "%f", &user)
				fmt.Sscanf(fields[2], "%f", &nice)
				fmt.Sscanf(fields[3], "%f", &system)
				fmt.Sscanf(fields[4], "%f", &idle)
				fmt.Sscanf(fields[5], "%f", &iowait)
				total := user + nice + system + idle + iowait
				if total > 0 {
					s.CPUUsage = (total - idle - iowait) / total * 100
					s.IODelay = iowait / total * 100
				}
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
	s.SwapUsed = s.SwapTotal - info["SwapFree"]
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
