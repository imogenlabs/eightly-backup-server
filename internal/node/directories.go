package node

import (
	"context"
	"strings"

	"github.com/imogenlabs/eightly-backup-server/internal/platform"
)

type DirectoryInfo struct {
	Device     string `json:"device"`
	FSType     string `json:"fstype"`
	Size       string `json:"size"`
	Used       string `json:"used"`
	Avail      string `json:"avail"`
	UsePercent string `json:"use_percent"`
	Mountpoint string `json:"mountpoint"`
}

func ListDirectories() ([]DirectoryInfo, error) {
	out, err := platform.RunCmd(context.Background(), nil,
		"df", "-T", "-h",
		"-x", "tmpfs",
		"-x", "devtmpfs",
		"-x", "squashfs",
	)
	if err != nil {
		return nil, err
	}

	lines := strings.Split(strings.TrimSpace(out), "\n")
	if len(lines) < 2 {
		return []DirectoryInfo{}, nil
	}

	var dirs []DirectoryInfo
	for _, line := range lines[1:] {
		fields := strings.Fields(line)
		if len(fields) < 7 {
			continue
		}
		dirs = append(dirs, DirectoryInfo{
			Device:     fields[0],
			FSType:     fields[1],
			Size:       fields[2],
			Used:       fields[3],
			Avail:      fields[4],
			UsePercent: fields[5],
			Mountpoint: strings.Join(fields[6:], " "),
		})
	}
	return dirs, nil
}
