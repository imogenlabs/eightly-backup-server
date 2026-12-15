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
	"runtime"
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
// from host filesystem paths. Folders and links go into rec. It counts what it
// skipped (sockets, devices), and returns errVolumeNotReadable when the folder
// cannot be read.
func collectVolume(name string, rec *metaRecorder) ([]fileEntry, int, error) {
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
	// A folder this user cannot read part-way down is read through Docker
	// instead, so what this walk recorded is kept only if it finishes.
	var mine metaRecorder
	files, skipped, err := walkTree(mp, "volume/"+name+"/", &mine)
	if errors.Is(err, fs.ErrPermission) {
		return nil, 0, errVolumeNotReadable
	}
	if err != nil {
		return nil, 0, err
	}
	for _, e := range mine.entries {
		rec.add(e)
	}
	if rec != nil {
		rec.roots += mine.roots
		rec.droppedAttrs += mine.droppedAttrs
		rec.unreadAttrs += mine.unreadAttrs
	}
	return files, skipped, nil
}

// Package seams so unit tests can exercise streamDirectVolume without Docker or root.
var (
	dockerVolumeMountpointFn = dockerVolumeMountpoint
	directVolumeEuidFn       = os.Geteuid
)

type volumeCallbackError struct {
	err error
}

func (e volumeCallbackError) Error() string { return e.err.Error() }
func (e volumeCallbackError) Unwrap() error { return e.err }

// streamDirectVolume walks a readable Docker volume mountpoint directly in
// O(1) RAM, invoking onFile for each regular file and rec.add for each folder
// or symbolic link. Returns errVolumeNotReadable when this user cannot read
// the mountpoint directly (checked before emitting any file or metadata so a
// fallback to Docker never duplicates stream or spill state).
func streamDirectVolume(name string, rec *metaRecorder, onFile func(fileEntry) error) (int, int, error) {
	mp, err := dockerVolumeMountpointFn(name)
	if err != nil {
		return 0, 0, err
	}
	if directVolumeEuidFn() != 0 {
		return 0, 0, errVolumeNotReadable
	}
	if _, err := os.ReadDir(mp); errors.Is(err, fs.ErrPermission) || errors.Is(err, fs.ErrNotExist) {
		return 0, 0, errVolumeNotReadable
	}
	// Lightweight readability pre-walk: check directory traversal before
	// writing a single byte to stream.pw or spill so mid-tree permission
	// denials fall back cleanly to Docker without polluting state.
	if perr := filepath.WalkDir(mp, func(_ string, _ fs.DirEntry, err error) error {
		return err
	}); errors.Is(perr, fs.ErrPermission) {
		return 0, 0, errVolumeNotReadable
	} else if perr != nil {
		return 0, 0, perr
	}

	prefix := "volume/" + name + "/"
	var files, skipped int
	emitted := false
	werr := filepath.Walk(mp, func(curPath string, fi os.FileInfo, err error) error {
		if err != nil {
			return err
		}
		rel, rerr := filepath.Rel(mp, curPath)
		if rerr != nil {
			return rerr
		}
		itemName := prefix + filepath.ToSlash(rel)
		if rel == "." {
			itemName = strings.TrimSuffix(prefix, "/")
		}
		switch {
		case fi.IsDir():
			if rec != nil {
				e := infoEntry(itemName, kindDir, fi)
				captureWinFolder(curPath, fi, &e, rec)
				var dropped int
				e.Xattrs, dropped = readXattrsPath(curPath)
				rec.unreadAttrs += dropped
				e.ACL, dropped = readACLPath(curPath)
				rec.unreadAttrs += dropped
				emitted = true
				rec.add(e)
				if rec.conflict != nil {
					return volumeCallbackError{err: rec.conflict}
				}
			}
		case fi.Mode().IsRegular():
			emitted = true
			if err := onFile(fileEntry{abs: curPath, rel: itemName, root: mp, inRoot: rel, size: fi.Size()}); err != nil {
				return volumeCallbackError{err: err}
			}
			files++
		case fi.Mode()&os.ModeSymlink != 0 && runtime.GOOS != "windows":
			target, lerr := os.Readlink(curPath)
			if lerr != nil {
				return lerr
			}
			if rec != nil {
				e := infoEntry(itemName, kindLink, fi)
				e.Target = target
				emitted = true
				rec.add(e)
				if rec.conflict != nil {
					return volumeCallbackError{err: rec.conflict}
				}
			}
		default:
			skipped++
		}
		return nil
	})
	var cbErr volumeCallbackError
	if errors.As(werr, &cbErr) {
		return files, skipped, cbErr.err
	}
	if !emitted && errors.Is(werr, fs.ErrPermission) {
		return 0, 0, errVolumeNotReadable
	}
	if werr != nil {
		return files, skipped, werr
	}
	return files, skipped, nil
}

// streamVolume reads a volume through Docker, for a user who may use Docker but
// cannot read its folders. A stopped helper container mounts the volume
// read-only and `docker cp` streams its contents as tar; each regular file goes
// to each as it arrives, so nothing is staged on disk however big the volume.
// The helper runs nothing and is removed afterwards.
func streamVolume(name string, rec *metaRecorder, each func(rel string, r io.Reader, linkTo string) error) (files, skipped int, err error) {
	return streamVolumeWithLinkReader(name, rec, func(rel string, r io.Reader, linkTo string, _ func(string) (io.ReadCloser, error)) error {
		return each(rel, r, linkTo)
	})
}

func streamVolumeWithLinkReader(name string, rec *metaRecorder, each func(rel string, r io.Reader, linkTo string, openLink func(string) (io.ReadCloser, error)) error) (files, skipped int, err error) {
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
	prefix := "volume/" + name + "/"
	openLink := func(linkTo string) (io.ReadCloser, error) {
		relTarget, ok := strings.CutPrefix(linkTo, prefix)
		if !ok {
			return nil, fmt.Errorf("docker volume %s: unexpected hard link target %q", name, linkTo)
		}
		return openHelperTarFile(helper, relTarget)
	}
	files, skipped, err = eachTarFile(stdout, prefix, rec, func(rel string, r io.Reader, linkTo string) error {
		return each(rel, r, linkTo, openLink)
	})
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

// openHelperTarFile streams one regular file out of the stopped read-only helper
// container so sealed backups can pack hard-linked volume entries without staging
// them in memory.
func openHelperTarFile(helper, relPath string) (io.ReadCloser, error) {
	cp := exec.Command("docker", "cp", helper+":"+helperMount+"/"+relPath, "-")
	stdout, err := cp.StdoutPipe()
	if err != nil {
		return nil, err
	}
	var stderr strings.Builder
	cp.Stderr = &stderr
	if err := cp.Start(); err != nil {
		return nil, err
	}
	tr := tar.NewReader(stdout)
	if err := nextRegularTarHeader(tr, relPath); err != nil {
		cp.Process.Kill()
		cp.Wait()
		return nil, fmt.Errorf("%w %s", err, strings.TrimSpace(stderr.String()))
	}
	return &helperFileReader{tr: tr, stdout: stdout, cp: cp, stderr: &stderr}, nil
}

func nextRegularTarHeader(tr *tar.Reader, relPath string) error {
	h, err := tr.Next()
	if err != nil {
		return fmt.Errorf("read hard-linked volume file %s: %w", relPath, err)
	}
	if h.Typeflag != tar.TypeReg {
		return fmt.Errorf("read hard-linked volume file %s: expected regular file, got tar type %q", relPath, h.Typeflag)
	}
	return nil
}

type helperFileReader struct {
	tr     *tar.Reader
	stdout io.ReadCloser
	cp     *exec.Cmd
	stderr *strings.Builder
	eof    bool
	closed bool
}

func (h *helperFileReader) Read(p []byte) (int, error) {
	n, err := h.tr.Read(p)
	if err == io.EOF {
		h.eof = true
	}
	return n, err
}

func (h *helperFileReader) Close() error {
	if h.closed {
		return nil
	}
	h.closed = true
	if !h.eof {
		if h.cp.Process != nil {
			_ = h.cp.Process.Kill()
		}
		_ = h.stdout.Close()
		_ = h.cp.Wait()
		return nil
	}
	_, _ = io.Copy(io.Discard, h.stdout)
	_ = h.stdout.Close()
	if err := h.cp.Wait(); err != nil {
		return fmt.Errorf("finish reading volume file: %w %s", err, strings.TrimSpace(h.stderr.String()))
	}
	return nil
}

// helperMount is where the helper container mounts the volume being read.
const helperMount = "/.ebs-agent-volume-reader"

// eachTarFile hands every regular file in a tar stream to each, named prefix
// plus its path. A hard link (a second name for a file already in the stream)
// is handed over with linkTo naming that file and no contents. Folders and
// symbolic links, and every item's permissions, owner, time and extended
// attributes, go into rec; devices and the like are counted as skipped.
func eachTarFile(r io.Reader, prefix string, rec *metaRecorder, each func(rel string, r io.Reader, linkTo string) error) (files, skipped int, err error) {
	tr := tar.NewReader(r)
	addMeta := func(e metaEntry) error {
		rec.add(e)
		if rec != nil {
			if rec.conflict != nil {
				return rec.conflict
			}
			if rec.limitErr != nil {
				return rec.limitErr
			}
		}
		return nil
	}
	// Names of skipped entries: a hard link to one of them is skipped too, not
	// treated as missing. Docker sends a hard-linked symbolic link as a hard
	// link to the first name, so links' targets are kept by name.
	skippedNames := map[string]bool{}
	linkTargets := map[string]string{}
	for {
		h, err := tr.Next()
		if err == io.EOF {
			return files, skipped, nil
		}
		if err != nil {
			return files, skipped, fmt.Errorf("read volume stream: %w", err)
		}
		rel, ok := safeTarName(h.Name)
		if h.Typeflag == tar.TypeDir && !ok && path.Clean(strings.TrimPrefix(h.Name, "./")) == "." {
			if err := addMeta(tarEntry(strings.TrimSuffix(prefix, "/"), kindDir, h)); err != nil {
				return files, skipped, err
			}
			if rec != nil {
				rec.roots++
			}
			continue
		}
		if !ok {
			return files, skipped, fmt.Errorf("read volume stream: unsafe name %q", h.Name)
		}
		switch h.Typeflag {
		case tar.TypeDir:
			if err := addMeta(tarEntry(prefix+rel, kindDir, h)); err != nil {
				return files, skipped, err
			}
			continue
		case tar.TypeSymlink:
			if h.Linkname == "" || strings.ContainsRune(h.Linkname, 0) {
				return files, skipped, fmt.Errorf("read volume stream: bad link %q", h.Name)
			}
			e := tarEntry(prefix+rel, kindLink, h)
			e.Target = h.Linkname
			if err := addMeta(e); err != nil {
				return files, skipped, err
			}
			linkTargets[rel] = h.Linkname
			continue
		case tar.TypeReg, tar.TypeLink:
		default:
			skipped++
			skippedNames[rel] = true
			continue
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
			if t, isLink := linkTargets[target]; isLink {
				e := tarEntry(prefix+rel, kindLink, h)
				e.Target = t
				if err := addMeta(e); err != nil {
					return files, skipped, err
				}
				linkTargets[rel] = t
				continue
			}
			linkTo = prefix + target
		}
		if err := each(prefix+rel, tr, linkTo); err != nil {
			return files, skipped, err
		}
		e := tarEntry(prefix+rel, kindFile, h)
		e.Hard = linkTo // its index is a copy of the first name's
		if err := addMeta(e); err != nil {
			return files, skipped, err
		}
		files++
	}
}

// tarEntry is the metadata a tar header carries. Docker includes extended
// attributes as PAX records when the volume's files have them.
func tarEntry(p, kind string, h *tar.Header) metaEntry {
	mode := uint32(h.Mode) & 0o7777
	uid, gid := h.Uid, h.Gid
	e := metaEntry{Path: p, Kind: kind, Mode: &mode, UID: &uid, GID: &gid, MTime: h.ModTime.UnixNano()}
	for k, v := range h.PAXRecords {
		if name, ok := strings.CutPrefix(k, "SCHILY.xattr."); ok && name != "" {
			if e.Xattrs == nil {
				e.Xattrs = map[string][]byte{}
			}
			e.Xattrs[name] = []byte(v)
		}
	}
	return e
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
