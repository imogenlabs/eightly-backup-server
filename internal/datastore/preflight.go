package datastore

import (
	"os"
	"path/filepath"
	"strings"
	"syscall"
)

// Preflight probes a prospective datastore path and surfaces storage warnings
// BEFORE a user commits a large datastore — so they avoid the classic traps
// (chunk store on a network share, or expecting fast restores from a slow HDD).
//
// Note: EBS's GC does not depend on filesystem atime, so we do NOT
// warn about noatime/relatime — that trap doesn't apply here.

type PreflightWarning struct {
	Level   string `json:"level"` // "warning" | "info"
	Message string `json:"message"`
}

type PreflightResult struct {
	Path       string             `json:"path"`
	Filesystem string             `json:"filesystem,omitempty"`
	Device     string             `json:"device,omitempty"`
	Network    bool               `json:"network"`
	Rotational *bool              `json:"rotational"` // true=HDD, false=SSD, nil=unknown
	FreeGB     float64            `json:"free_gb"`
	Warnings   []PreflightWarning `json:"warnings"`
}

var networkFS = map[string]bool{
	"nfs": true, "nfs4": true, "cifs": true, "smb3": true, "smbfs": true,
	"9p": true, "ceph": true, "glusterfs": true, "fuse.glusterfs": true,
	"fuse.sshfs": true, "fuse.s3fs": true, "fuse.rclone": true,
}

// Probe inspects the filesystem that backs path (or the nearest existing
// ancestor, since the datastore dir may not exist yet) and returns warnings.
func Probe(path string) PreflightResult {
	res := PreflightResult{Path: path, Warnings: []PreflightWarning{}}
	if path == "" {
		return res
	}

	// The datastore dir may not exist yet — walk up to the first existing
	// ancestor so we read the real backing mount.
	probePath := path
	for probePath != "/" {
		if _, err := os.Stat(probePath); err == nil {
			break
		}
		probePath = filepath.Dir(probePath)
	}

	dev, fstype, _ := mountForPath(probePath)
	res.Device, res.Filesystem = dev, fstype

	var st syscall.Statfs_t
	if syscall.Statfs(probePath, &st) == nil {
		res.FreeGB = round1(float64(st.Bavail) * float64(st.Bsize) / 1e9)
	}

	res.Network = networkFS[strings.ToLower(fstype)] || strings.HasPrefix(fstype, "fuse")
	res.Rotational = rotational(dev)
	res.Warnings = buildWarnings(fstype, res.Network, res.Rotational, res.FreeGB)
	return res
}

// buildWarnings is the pure, testable core of the pre-flight guard.
func buildWarnings(fstype string, network bool, rot *bool, freeGB float64) []PreflightWarning {
	w := []PreflightWarning{}
	if network {
		w = append(w, PreflightWarning{
			Level:   "warning",
			Message: "This path is on a network share (" + fstype + "). The chunk store performs poorly and can be unreliable over the network — a local disk is strongly recommended.",
		})
	}
	if rot != nil && *rot {
		w = append(w, PreflightWarning{
			Level:   "info",
			Message: "This looks like a spinning disk (HDD). Backups work fine, but for large datastores or fast restores an SSD is recommended.",
		})
	}
	if freeGB > 0 && freeGB < 10 {
		w = append(w, PreflightWarning{
			Level:   "warning",
			Message: "Low free space on this volume (" + ftoa(freeGB) + " GB).",
		})
	}
	return w
}

// IsMountpoint reports whether path is itself a mount point in /proc/mounts.
// Removable datastores live at the mount root, so this is how the mount
// watcher detects a rotation disk coming and going.
func IsMountpoint(path string) bool {
	data, err := os.ReadFile("/proc/mounts")
	if err != nil {
		return false
	}
	want := strings.TrimRight(path, "/")
	for _, line := range strings.Split(string(data), "\n") {
		f := strings.Fields(line)
		if len(f) < 2 {
			continue
		}
		if strings.TrimRight(f[1], "/") == want {
			return true
		}
	}
	return false
}

// mountForPath returns the device, fstype and options of the longest mount
// point that is a prefix of path, from /proc/mounts.
func mountForPath(path string) (device, fstype, options string) {
	data, err := os.ReadFile("/proc/mounts")
	if err != nil {
		return "", "", ""
	}
	bestLen := -1
	for _, line := range strings.Split(string(data), "\n") {
		f := strings.Fields(line)
		if len(f) < 4 {
			continue
		}
		mp := f[1]
		if mp == path || strings.HasPrefix(path, strings.TrimRight(mp, "/")+"/") || mp == "/" {
			if len(mp) > bestLen {
				bestLen = len(mp)
				device, fstype, options = f[0], f[2], f[3]
			}
		}
	}
	return device, fstype, options
}

// rotational resolves a device to its base block device and reads
// /sys/block/<base>/queue/rotational. Returns nil when it can't be determined
// (LVM/mapper/zfs/loop etc.).
func rotational(device string) *bool {
	if !strings.HasPrefix(device, "/dev/") {
		return nil
	}
	base := strings.TrimPrefix(device, "/dev/")
	// Strip a trailing partition number: sdb1 -> sdb, nvme0n1p2 -> nvme0n1.
	if strings.HasPrefix(base, "nvme") || strings.HasPrefix(base, "mmcblk") {
		if i := strings.Index(base, "p"); i > 0 {
			base = base[:i]
		}
	} else {
		base = strings.TrimRight(base, "0123456789")
	}
	data, err := os.ReadFile("/sys/block/" + base + "/queue/rotational")
	if err != nil {
		return nil
	}
	v := strings.TrimSpace(string(data)) == "1"
	return &v
}

func round1(f float64) float64 { return float64(int64(f*10+0.5)) / 10 }

func ftoa(f float64) string {
	// small helper to avoid importing strconv at call sites repeatedly
	whole := int64(f)
	frac := int64((f-float64(whole))*10 + 0.5)
	if frac >= 10 {
		whole++
		frac = 0
	}
	return itoa(whole) + "." + itoa(frac)
}

func itoa(n int64) string {
	if n == 0 {
		return "0"
	}
	neg := n < 0
	if neg {
		n = -n
	}
	var b [20]byte
	i := len(b)
	for n > 0 {
		i--
		b[i] = byte('0' + n%10)
		n /= 10
	}
	s := string(b[i:])
	if neg {
		s = "-" + s
	}
	return s
}
