package agent

import (
	"archive/tar"
	"bytes"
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
// regular file is backed up under volume/<name>/, folders are walked, and a
// link is counted as skipped, the same as when the folder is read directly.
func TestEachTarFileBacksUpRegularFilesAndCountsTheRest(t *testing.T) {
	stream := tarOf(t,
		&tar.Header{Name: "./", Typeflag: tar.TypeDir, Mode: 0o755},
		&tar.Header{Name: "./db.bin", Typeflag: tar.TypeReg, Size: 5000, Mode: 0o644},
		&tar.Header{Name: "./conf/", Typeflag: tar.TypeDir, Mode: 0o755},
		&tar.Header{Name: "./conf/app.yml", Typeflag: tar.TypeReg, Size: 12, Mode: 0o644},
		&tar.Header{Name: "./latest", Typeflag: tar.TypeSymlink, Linkname: "db.bin"},
	)
	got := map[string]int{}
	files, skipped, err := eachTarFile(stream, "volume/data/", func(rel string, r io.Reader, linkTo string) error {
		b, err := io.ReadAll(r)
		got[rel] = len(b)
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	if files != 2 || skipped != 1 {
		t.Fatalf("files=%d skipped=%d, want 2 and 1", files, skipped)
	}
	if got["volume/data/db.bin"] != 5000 || got["volume/data/conf/app.yml"] != 12 {
		t.Fatalf("got %v", got)
	}
}

// A name in the stream that climbs out of the volume is refused, not stored.
func TestEachTarFileRefusesAnUnsafeName(t *testing.T) {
	stream := tarOf(t, &tar.Header{Name: "../../etc/passwd", Typeflag: tar.TypeReg, Size: 1, Mode: 0o644})
	_, _, err := eachTarFile(stream, "volume/data/", func(string, io.Reader, string) error {
		t.Fatal("an unsafe name must never reach the backup")
		return nil
	})
	if err == nil {
		t.Fatal("want an error for ../../etc/passwd")
	}
}

// What a run skips is counted so the agent can say so: a symlink inside the
// folder used to vanish from the backup without a word.
func TestCollectSourcesCountsSkippedLinks(t *testing.T) {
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
	files, skipped, err := collectSources(resolveSources([]string{src}))
	if err != nil {
		t.Fatal(err)
	}
	if len(files) != 1 || skipped != 1 {
		t.Fatalf("files=%d skipped=%d, want 1 and 1", len(files), skipped)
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
	files, skipped, err := eachTarFile(stream, "volume/data/", func(rel string, r io.Reader, linkTo string) error {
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

// Docker links a hard-linked symlink's second name to its first; the first is
// skipped, so the second is skipped too instead of failing the whole backup.
func TestEachTarFileSkipsHardLinksToSkippedEntries(t *testing.T) {
	stream := tarOf(t,
		&tar.Header{Name: "./data.bin", Typeflag: tar.TypeReg, Size: 4, Mode: 0o644},
		&tar.Header{Name: "./current", Typeflag: tar.TypeSymlink, Linkname: "data.bin"},
		&tar.Header{Name: "./current-too", Typeflag: tar.TypeLink, Linkname: "./current"},
	)
	files, skipped, err := eachTarFile(stream, "volume/data/", func(rel string, r io.Reader, linkTo string) error {
		if linkTo != "" {
			t.Fatalf("%s reached the backup as a link to %s", rel, linkTo)
		}
		return nil
	})
	if err != nil || files != 1 || skipped != 2 {
		t.Fatalf("files=%d skipped=%d err=%v, want 1, 2, nil", files, skipped, err)
	}
}
