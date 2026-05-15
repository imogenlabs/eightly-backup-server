package node

import (
	"context"
	"errors"
	"os/exec"
	"strings"

	"github.com/imogenlabs/eightly-backup-server/internal/platform"
)

type ZFSPool struct {
	Name      string `json:"name"`
	Size      string `json:"size"`
	Allocated string `json:"allocated"`
	Free      string `json:"free"`
	Health    string `json:"health"`
	Altroot   string `json:"altroot"`
}

type ZFSDataset struct {
	Name       string `json:"name"`
	Used       string `json:"used"`
	Avail      string `json:"avail"`
	Refer      string `json:"refer"`
	Mountpoint string `json:"mountpoint"`
}

func ListZFSPools() ([]ZFSPool, error) {
	out, err := platform.RunCmd(context.Background(), nil,
		"zpool", "list", "-H", "-o", "name,size,alloc,free,health,altroot",
	)
	if err != nil {
		if isCommandNotFound(err) {
			return []ZFSPool{}, nil
		}
		return nil, err
	}

	lines := strings.Split(strings.TrimSpace(out), "\n")
	var pools []ZFSPool
	for _, line := range lines {
		if line == "" {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 5 {
			continue
		}
		altroot := "-"
		if len(fields) >= 6 {
			altroot = fields[5]
		}
		pools = append(pools, ZFSPool{
			Name:      fields[0],
			Size:      fields[1],
			Allocated: fields[2],
			Free:      fields[3],
			Health:    fields[4],
			Altroot:   altroot,
		})
	}
	return pools, nil
}

func ListZFSDatasets() ([]ZFSDataset, error) {
	out, err := platform.RunCmd(context.Background(), nil,
		"zfs", "list", "-H", "-o", "name,used,avail,refer,mountpoint",
	)
	if err != nil {
		if isCommandNotFound(err) {
			return []ZFSDataset{}, nil
		}
		return nil, err
	}

	lines := strings.Split(strings.TrimSpace(out), "\n")
	var datasets []ZFSDataset
	for _, line := range lines {
		if line == "" {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 5 {
			continue
		}
		datasets = append(datasets, ZFSDataset{
			Name:       fields[0],
			Used:       fields[1],
			Avail:      fields[2],
			Refer:      fields[3],
			Mountpoint: fields[4],
		})
	}
	return datasets, nil
}

func isCommandNotFound(err error) bool {
	var exitErr *exec.ExitError
	if errors.As(err, &exitErr) {
		return false
	}
	return strings.Contains(err.Error(), "executable file not found") ||
		strings.Contains(err.Error(), "no such file or directory")
}
