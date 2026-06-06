package agent

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

// dockerVolumeMountpoint resolves a docker volume name to its on-disk path via
// `docker volume inspect`. On Linux this is /var/lib/docker/volumes/<name>/_data.
func dockerVolumeMountpoint(name string) (string, error) {
	out, err := exec.Command("docker", "volume", "inspect", "-f", "{{.Mountpoint}}", name).Output()
	if err != nil {
		return "", fmt.Errorf("docker volume inspect %s: %w", name, err)
	}
	mp := strings.TrimSpace(string(out))
	if mp == "" {
		return "", fmt.Errorf("docker volume %s has no mountpoint", name)
	}
	return mp, nil
}

// collectVolume walks a docker volume's contents into fileEntries namespaced
// under volume/<name>/ so a restore reconstructs the volume's tree separately
// from host filesystem paths.
func collectVolume(name string) ([]fileEntry, error) {
	mp, err := dockerVolumeMountpoint(name)
	if err != nil {
		return nil, err
	}
	var out []fileEntry
	err = filepath.Walk(mp, func(path string, fi os.FileInfo, werr error) error {
		if werr != nil {
			return werr
		}
		if fi.IsDir() || !fi.Mode().IsRegular() {
			return nil
		}
		rel, rerr := filepath.Rel(mp, path)
		if rerr != nil {
			return rerr
		}
		out = append(out, fileEntry{abs: path, rel: "volume/" + name + "/" + filepath.ToSlash(rel)})
		return nil
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}
