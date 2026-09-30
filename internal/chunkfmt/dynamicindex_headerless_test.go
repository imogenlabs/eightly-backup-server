package chunkfmt

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"testing"
)

// EOS-2453. Eight.ly OS boxes (eightly-os internal/ebsclient buildDynamicIndex)
// upload a .didx as bare 40-byte entries with no 4096-byte header. The server
// only read the headered form, so verify reported every such snapshot as an
// error and GC aborted on the first one, never freeing a byte.

func osClientIndex(n int) ([]byte, []DynamicEntry) {
	var buf bytes.Buffer
	var want []DynamicEntry
	var end uint64
	for i := 0; i < n; i++ {
		end += 262148
		e := DynamicEntry{EndOffset: end, Digest: sha256.Sum256([]byte{byte(i), byte(i >> 8)})}
		entry := make([]byte, dynamicEntrySize)
		binary.LittleEndian.PutUint64(entry[0:8], e.EndOffset)
		copy(entry[8:40], e.Digest[:])
		buf.Write(entry)
		want = append(want, e)
	}
	return buf.Bytes(), want
}

func TestEOS2453_ParsesTheHeaderlessIndexAnOSBoxUploads(t *testing.T) {
	for _, n := range []int{1, 3, 1000} {
		data, want := osClientIndex(n)
		got, err := ParseDynamicIndex(data)
		if err != nil {
			t.Fatalf("%d entries: %v", n, err)
		}
		if len(got) != len(want) {
			t.Fatalf("%d entries: got %d", n, len(got))
		}
		for i := range want {
			if got[i] != want[i] {
				t.Fatalf("%d entries: entry %d = %+v, want %+v", n, i, got[i], want[i])
			}
		}
	}
}

func TestEOS2453_StillParsesTheHeaderedIndex(t *testing.T) {
	_, want := osClientIndex(5)
	var buf bytes.Buffer
	if err := WriteDynamicIndex(&buf, want); err != nil {
		t.Fatal(err)
	}
	got, err := ParseDynamicIndex(buf.Bytes())
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 5 || got[4] != want[4] {
		t.Fatalf("got %+v", got)
	}
}

func TestEOS2453_ATruncatedIndexIsStillAnError(t *testing.T) {
	data, _ := osClientIndex(3)
	for _, cut := range []int{1, 20, 39} {
		if _, err := ParseDynamicIndex(data[:len(data)-cut]); err == nil {
			t.Errorf("an index %d bytes short parsed without error; GC must fail closed on it", cut)
		}
	}
}
