package agent

import (
	"archive/tar"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path"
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

// errVolumeNotReadable means this user cannot read the volume's folder, which
// Docker keeps root-only; the volume is then read through Docker (streamVolume).
var errVolumeNotReadable = errors.New("volume folder not readable")

// collectVolume walks a docker volume's contents into fileEntries namespaced
// under volume/<name>/ so a restore reconstructs the volume's tree separately
// from host filesystem paths. It counts what it skipped (links, sockets,
// devices), and returns errVolumeNotReadable when the folder cannot be read.
func collectVolume(name string) ([]fileEntry, int, error) {
	mp, err := dockerVolumeMountpoint(name)
	if err != nil {
		return nil, 0, err
	}
	// Only root can read every file of a volume directly. Anyone else, and any
	// host whose volumes live inside a VM (Docker Desktop: the mountpoint is not
	// on this machine), reads it through Docker.
	if os.Geteuid() != 0 {
		return nil, 0, errVolumeNotReadable
	}
	if _, err := os.ReadDir(mp); errors.Is(err, fs.ErrPermission) || errors.Is(err, fs.ErrNotExist) {
		return nil, 0, errVolumeNotReadable
	}
	var out []fileEntry
	skipped := 0
	err = filepath.Walk(mp, func(path string, fi os.FileInfo, werr error) error {
		if errors.Is(werr, fs.ErrPermission) {
			return errVolumeNotReadable
		}
		if werr != nil {
			return werr
		}
		if fi.IsDir() {
			return nil
		}
		if !fi.Mode().IsRegular() {
			skipped++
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
		return nil, 0, err
	}
	return out, skipped, nil
}

// streamVolume reads a volume through Docker, for a user who may use Docker but
// cannot read its folders. A stopped helper container mounts the volume
// read-only and `docker cp` streams its contents as tar; each regular file goes
// to each as it arrives, so nothing is staged on disk however big the volume.
// The helper runs nothing and is removed afterwards.
func streamVolume(name string, each func(rel string, r io.Reader, linkTo string) error) (files, skipped int, err error) {
	image, err := helperImage(name)
	if err != nil {
		return 0, 0, err
	}
	// volume-nocopy: Docker must not copy the image's files into an empty
	// volume before it is read. The mount point is one no image declares a
	// VOLUME under, so no anonymous volume can hide part of this one. The
	// helper never starts, but Docker refuses to create a container whose image
	// has no command, so it is given one.
	out, err := exec.Command("docker", "create", "--label", "eightly.ebs-agent=volume-reader",
		"--mount", "type=volume,src="+name+",dst="+helperMount+",readonly,volume-nocopy",
		image, "true").Output()
	if err != nil {
		return 0, 0, fmt.Errorf("docker volume %s: create a reader: %w", name, cmdErr(err))
	}
	helper := strings.TrimSpace(string(out))
	// -v also removes anonymous volumes the image declares; the named volume
	// being backed up is not one of them.
	defer exec.Command("docker", "rm", "-f", "-v", helper).Run()

	cp := exec.Command("docker", "cp", helper+":"+helperMount+"/.", "-")
	stdout, err := cp.StdoutPipe()
	if err != nil {
		return 0, 0, err
	}
	var stderr strings.Builder
	cp.Stderr = &stderr
	if err := cp.Start(); err != nil {
		return 0, 0, fmt.Errorf("docker volume %s: read: %w", name, err)
	}
	files, skipped, err = eachTarFile(stdout, "volume/"+name+"/", each)
	if err != nil {
		cp.Process.Kill()
		cp.Wait()
		return files, skipped, err
	}
	if werr := cp.Wait(); werr != nil {
		return files, skipped, fmt.Errorf("docker volume %s: read: %v %s", name, werr, strings.TrimSpace(stderr.String()))
	}
	return files, skipped, nil
}

// helperMount is where the helper container mounts the volume being read.
const helperMount = "/.ebs-agent-volume-reader"

// eachTarFile hands every regular file in a tar stream to each, named prefix
// plus its path. A hard link (a second name for a file already in the stream)
// is handed over with linkTo naming that file and no contents; symbolic links,
// devices and the like are counted as skipped.
func eachTarFile(r io.Reader, prefix string, each func(rel string, r io.Reader, linkTo string) error) (files, skipped int, err error) {
	tr := tar.NewReader(r)
	// Names of skipped entries: a hard link to one of them (Docker links a
	// hard-linked symlink this way) is skipped too, not treated as missing.
	skippedNames := map[string]bool{}
	for {
		h, err := tr.Next()
		if err == io.EOF {
			return files, skipped, nil
		}
		if err != nil {
			return files, skipped, fmt.Errorf("read volume stream: %w", err)
		}
		switch h.Typeflag {
		case tar.TypeDir:
			continue
		case tar.TypeReg, tar.TypeLink:
		default:
			skipped++
			if rel, ok := safeTarName(h.Name); ok {
				skippedNames[rel] = true
			}
			continue
		}
		rel, ok := safeTarName(h.Name)
		if !ok {
			return files, skipped, fmt.Errorf("read volume stream: unsafe name %q", h.Name)
		}
		linkTo := ""
		if h.Typeflag == tar.TypeLink {
			target, ok := safeTarName(h.Linkname)
			if !ok {
				return files, skipped, fmt.Errorf("read volume stream: unsafe link %q", h.Linkname)
			}
			if skippedNames[target] {
				skipped++
				skippedNames[rel] = true
				continue
			}
			linkTo = prefix + target
		}
		if err := each(prefix+rel, tr, linkTo); err != nil {
			return files, skipped, err
		}
		files++
	}
}

// safeTarName cleans a name from the stream and refuses one that leaves the
// volume.
func safeTarName(name string) (string, bool) {
	rel := path.Clean(strings.TrimPrefix(name, "./"))
	if rel == "." || rel == ".." || strings.HasPrefix(rel, "../") || path.IsAbs(rel) {
		return "", false
	}
	return rel, true
}

// imagePresent reports whether Docker already has the image locally.
func imagePresent(img string) bool {
	return exec.Command("docker", "image", "inspect", "--format", "{{.Id}}", img).Run() == nil
}

// helperImage picks an image for the reader container: one a container using
// the volume already runs, so nothing is downloaded, or else busybox.
func helperImage(volume string) (string, error) {
	out, err := exec.Command("docker", "ps", "-a", "--filter", "volume="+volume, "--format", "{{.Image}}").Output()
	if err == nil {
		for _, img := range strings.Fields(string(out)) {
			if imagePresent(img) {
				return img, nil
			}
		}
	}
	if !imagePresent("busybox") {
		if err := exec.Command("docker", "pull", "busybox").Run(); err != nil {
			return "", fmt.Errorf("docker volume %s: no image to read it with (busybox could not be pulled): %w", volume, cmdErr(err))
		}
	}
	return "busybox", nil
}

// cmdErr adds a failed command's stderr to its error.
func cmdErr(err error) error {
	var ee *exec.ExitError
	if errors.As(err, &ee) && len(ee.Stderr) > 0 {
		return fmt.Errorf("%w: %s", err, strings.TrimSpace(string(ee.Stderr)))
	}
	return err
}
