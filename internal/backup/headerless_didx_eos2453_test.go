package backup

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"os"
	"path/filepath"
	"testing"
)

// EOS-2453. An Eight.ly OS box uploads its .didx as bare 40-byte entries (no
// header). On the .210 server every one of 38 snapshots failed verify with
// "invalid didx magic 0400040000000000" and GC aborted on the first, so the
// datastore could only ever grow.

// osBoxDidx is what eightly-os internal/ebsclient buildDynamicIndex writes.
func osBoxDidx(digs [][32]byte) []byte {
	buf := make([]byte, 0, 40*len(digs))
	var end uint64
	for _, d := range digs {
		end += 262148
		e := make([]byte, 40)
		binary.LittleEndian.PutUint64(e[0:8], end)
		copy(e[8:], d[:])
		buf = append(buf, e...)
	}
	return buf
}

func TestEOS2453_GCAndVerifyReadTheIndexAnOSBoxUploads(t *testing.T) {
	a := sha256.Sum256([]byte("chunk a"))
	b := sha256.Sum256([]byte("chunk b"))
	path := filepath.Join(t.TempDir(), "demo-vm-20260914-174637.qcow2.didx")
	if err := os.WriteFile(path, osBoxDidx([][32]byte{a, b}), 0o600); err != nil {
		t.Fatal(err)
	}
	got, err := digestsFromIndexFile(path)
	if err != nil {
		t.Fatalf("the index an OS box uploads could not be read: %v", err)
	}
	want := []string{hex.EncodeToString(a[:]), hex.EncodeToString(b[:])}
	if len(got) != 2 || got[0] != want[0] || got[1] != want[1] {
		t.Fatalf("got %v, want %v", got, want)
	}
}

func TestEOS2453_GCStillStopsOnATruncatedIndex(t *testing.T) {
	a := sha256.Sum256([]byte("chunk a"))
	data := osBoxDidx([][32]byte{a, a})
	path := filepath.Join(t.TempDir(), "x.didx")
	if err := os.WriteFile(path, data[:len(data)-7], 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := digestsFromIndexFile(path); err == nil {
		t.Fatal("a truncated index read without error; GC would sweep chunks it may still reference")
	}
}
