package node

import (
	"context"
	"encoding/json"
	"fmt"

	"github.com/imogenlabs/eightly-backup-server/internal/platform"
)

type DiskInfo struct {
	Name       string `json:"name"`
	Path       string `json:"path"`
	Size       uint64 `json:"size"`
	SizeHuman  string `json:"size_human"`
	Model      string `json:"model"`
	Serial     string `json:"serial"`
	Type       string `json:"type"`
	Mountpoint string `json:"mountpoint"`
	Filesystem string `json:"filesystem"`
}

type lsblkOutput struct {
	Blockdevices []struct {
		Name       string  `json:"name"`
		Size       *uint64 `json:"size"`
		Model      string  `json:"model"`
		Serial     string  `json:"serial"`
		Type       string  `json:"type"`
		Mountpoint string  `json:"mountpoint"`
		Fstype     string  `json:"fstype"`
	} `json:"blockdevices"`
}

func ListDisks() ([]DiskInfo, error) {
	out, err := platform.RunCmd(context.Background(), nil, "lsblk", "-J", "-b", "-o", "NAME,SIZE,MODEL,SERIAL,TYPE,MOUNTPOINT,FSTYPE", "-d")
	if err != nil {
		return nil, err
	}

	var parsed lsblkOutput
	if err := json.Unmarshal([]byte(out), &parsed); err != nil {
		return nil, fmt.Errorf("parse lsblk: %w", err)
	}

	var disks []DiskInfo
	for _, bd := range parsed.Blockdevices {
		var size uint64
		if bd.Size != nil {
			size = *bd.Size
		}
		disks = append(disks, DiskInfo{
			Name:       bd.Name,
			Path:       "/dev/" + bd.Name,
			Size:       size,
			SizeHuman:  formatSize(size),
			Model:      bd.Model,
			Serial:     bd.Serial,
			Type:       bd.Type,
			Mountpoint: bd.Mountpoint,
			Filesystem: bd.Fstype,
		})
	}
	return disks, nil
}

func formatSize(bytes uint64) string {
	if bytes == 0 {
		return "0 B"
	}
	units := []string{"B", "KB", "MB", "GB", "TB"}
	i := 0
	size := float64(bytes)
	for size >= 1024 && i < len(units)-1 {
		size /= 1024
		i++
	}
	return fmt.Sprintf("%.2f %s", size, units[i])
}
