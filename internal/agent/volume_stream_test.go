package agent

import (
	"archive/tar"
	"bytes"
	"errors"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

func tarOf(t *testing.T, entries ...*tar.Header) *bytes.Buffer {
	t.Helper()
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	for _, h := range entries {
		if err := tw.WriteHeader(h); err != nil {
			t.Fatal(err)
		}
		if h.Typeflag == tar.TypeReg {
			if _, err := tw.Write(bytes.Repeat([]byte("x"), int(h.Size))); err != nil {
				t.Fatal(err)
			}
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	return &buf
}

// A volume read through Docker arrives as `docker cp`'s tar stream: every
// regular file is backed up under volume/<name>/, and folders and links are
// recorded with their permissions, owners and times, the same as when the
// folder is read directly.
func TestEachTarFileBacksUpRegularFilesAndCountsTheRest(t *testing.T) {
	stream := tarOf(t,
		&tar.Header{Name: "./", Typeflag: tar.TypeDir, Mode: 0o755},
		&tar.Header{Name: "./db.bin", Typeflag: tar.TypeReg, Size: 5000, Mode: 0o644},
		&tar.Header{Name: "./conf/", Typeflag: tar.TypeDir, Mode: 0o755},
		&tar.Header{Name: "./conf/app.yml", Typeflag: tar.TypeReg, Size: 12, Mode: 0o644},
		&tar.Header{Name: "./latest", Typeflag: tar.TypeSymlink, Linkname: "db.bin"},
	)
	got := map[string]int{}
	rec := &metaRecorder{}
	files, skipped, err := eachTarFile(stream, "volume/data/", rec, func(rel string, r io.Reader, linkTo string) error {
		b, err := io.ReadAll(r)
		got[rel] = len(b)
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	if files != 2 || skipped != 0 {
		t.Fatalf("files=%d skipped=%d, want 2 and 0", files, skipped)
	}
	if got["volume/data/db.bin"] != 5000 || got["volume/data/conf/app.yml"] != 12 {
		t.Fatalf("got %v", got)
	}
	kinds := map[string]string{}
	for _, e := range rec.entries {
		kinds[e.Path] = e.Kind
	}
	want := map[string]string{"volume/data": kindDir, "volume/data/conf": kindDir, "volume/data/latest": kindLink,
		"volume/data/db.bin": kindFile, "volume/data/conf/app.yml": kindFile}
	for p, k := range want {
		if kinds[p] != k {
			t.Errorf("%s recorded as %q, want %q (all: %v)", p, kinds[p], k, kinds)
		}
	}
}

// A name in the stream that climbs out of the volume is refused, not stored.
func TestEachTarFileRefusesAnUnsafeName(t *testing.T) {
	stream := tarOf(t, &tar.Header{Name: "../../etc/passwd", Typeflag: tar.TypeReg, Size: 1, Mode: 0o644})
	_, _, err := eachTarFile(stream, "volume/data/", nil, func(string, io.Reader, string) error {
		t.Fatal("an unsafe name must never reach the backup")
		return nil
	})
	if err == nil {
		t.Fatal("want an error for ../../etc/passwd")
	}
}

// A symlink inside a backed-up folder is kept as a link with its target, no
// longer dropped.
func TestCollectSourcesKeepsLinks(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("creating a symlink needs extra rights on Windows")
	}
	dir := t.TempDir()
	src := filepath.Join(dir, "src")
	if err := os.MkdirAll(src, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(src, "notes.txt"), []byte("hi"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("notes.txt", filepath.Join(src, "link-to-notes")); err != nil {
		t.Fatal(err)
	}
	rec := &metaRecorder{}
	files, skipped, err := collectSources(resolveSources([]string{src}), rec)
	if err != nil {
		t.Fatal(err)
	}
	if len(files) != 1 || skipped != 0 || rec.links != 1 || rec.dirs != 1 {
		t.Fatalf("files=%d skipped=%d links=%d dirs=%d, want 1, 0, 1, 1", len(files), skipped, rec.links, rec.dirs)
	}
	for _, e := range rec.entries {
		if e.Kind == kindLink && (e.Path != "src/link-to-notes" || e.Target != "notes.txt") {
			t.Fatalf("link recorded as %+v", e)
		}
	}
}

// Docker's tar stream gives the second name of a hard-linked file as a link
// entry with no contents. It must reach the backup, naming the file it shares,
// not be counted as skipped.
func TestEachTarFileHandsOverHardLinks(t *testing.T) {
	stream := tarOf(t,
		&tar.Header{Name: "./a.db", Typeflag: tar.TypeReg, Size: 10, Mode: 0o644},
		&tar.Header{Name: "./b.db", Typeflag: tar.TypeLink, Linkname: "./a.db"},
	)
	links := map[string]string{}
	files, skipped, err := eachTarFile(stream, "volume/data/", nil, func(rel string, r io.Reader, linkTo string) error {
		links[rel] = linkTo
		return nil
	})
	if err != nil || files != 2 || skipped != 0 {
		t.Fatalf("files=%d skipped=%d err=%v, want 2, 0, nil", files, skipped, err)
	}
	if links["volume/data/b.db"] != "volume/data/a.db" || links["volume/data/a.db"] != "" {
		t.Fatalf("links = %v", links)
	}
}

// Docker links a hard-linked symlink's second name to its first. Both names
// are kept as symbolic links with the same target; a hard link to a skipped
// device is skipped too, instead of failing the whole backup.
func TestEachTarFileKeepsHardLinkedSymlinks(t *testing.T) {
	stream := tarOf(t,
		&tar.Header{Name: "./data.bin", Typeflag: tar.TypeReg, Size: 4, Mode: 0o644},
		&tar.Header{Name: "./current", Typeflag: tar.TypeSymlink, Linkname: "data.bin"},
		&tar.Header{Name: "./current-too", Typeflag: tar.TypeLink, Linkname: "./current"},
		&tar.Header{Name: "./pipe", Typeflag: tar.TypeFifo},
		&tar.Header{Name: "./pipe-too", Typeflag: tar.TypeLink, Linkname: "./pipe"},
	)
	rec := &metaRecorder{}
	files, skipped, err := eachTarFile(stream, "volume/data/", rec, func(rel string, r io.Reader, linkTo string) error {
		if linkTo != "" {
			t.Fatalf("%s reached the backup as a link to %s", rel, linkTo)
		}
		return nil
	})
	if err != nil || files != 1 || skipped != 2 || rec.links != 2 {
		t.Fatalf("files=%d skipped=%d links=%d err=%v, want 1, 2, 2, nil", files, skipped, rec.links, err)
	}
	for _, e := range rec.entries {
		if e.Kind == kindLink && e.Target != "data.bin" {
			t.Fatalf("%s points at %q, want data.bin", e.Path, e.Target)
		}
	}
}

// A file found by the walk and then swapped for a link to a file outside the
// folder is skipped, never read through: a backup run as root must not copy a
// file it was not asked to.
func TestOpenSourceFileRefusesALinkSwappedIn(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Unix symlinks")
	}
	src := t.TempDir()
	secret := filepath.Join(t.TempDir(), "shadow")
	if err := os.WriteFile(secret, []byte("root only"), 0o600); err != nil {
		t.Fatal(err)
	}
	f := filepath.Join(src, "notes.txt")
	if err := os.WriteFile(f, []byte("hi"), 0o644); err != nil {
		t.Fatal(err)
	}
	files, _, err := collectSources(resolveSources([]string{src}), nil)
	if err != nil || len(files) != 1 {
		t.Fatal(files, err)
	}
	os.Remove(f)
	if err := os.Symlink(secret, f); err != nil {
		t.Fatal(err)
	}
	roots := map[string]*os.Root{}
	defer func() {
		for _, r := range roots {
			r.Close()
		}
	}()
	fh, err := openSourceFile(files[0], passthrough{}, roots)
	if err == nil {
		fh.Close()
		t.Fatal("the backup opened a link swapped in after the walk")
	}
	if !errors.Is(err, errNotAFile) {
		t.Fatalf("err = %v, want errNotAFile", err)
	}
}
