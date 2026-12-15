package backup

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/imogenlabs/eightly-backup-server/internal/chunkfmt"
)

const (
	sealedHeaderFile = chunkfmt.SealHeaderFile
	sealedIndexFile  = chunkfmt.SealIndexFile
)

func buildHandMadeSealedSnapshot(t *testing.T, root, backupID, ts string, encryptedStore bool, pieces [][]byte) (snapDir string, digests []string, totalSize int64) {
	t.Helper()
	var cs *ChunkStore
	var mk chunkfmt.MasterKey
	var err error
	if encryptedStore {
		cs, err = NewEncryptedChunkStore(root)
		if err != nil {
			t.Fatal(err)
		}
		mk, err = chunkfmt.LoadOrCreateMasterKey(root)
		if err != nil {
			t.Fatal(err)
		}
	} else {
		cs = NewChunkStore(root)
	}
	if err := cs.Init(); err != nil {
		t.Fatal(err)
	}

	var entries []chunkfmt.DynamicEntry
	var off uint64
	for _, p := range pieces {
		sum := sha256.Sum256(p)
		dig := hex.EncodeToString(sum[:])
		if _, err := cs.PutChunk(dig, p); err != nil {
			t.Fatalf("PutChunk: %v", err)
		}
		off += uint64(len(p))
		entries = append(entries, chunkfmt.DynamicEntry{EndOffset: off, Digest: sum})
		digests = append(digests, dig)
	}
	totalSize = int64(off)

	var didxBuf bytes.Buffer
	if err := chunkfmt.WriteDynamicIndex(&didxBuf, entries); err != nil {
		t.Fatal(err)
	}

	snapDir = filepath.Join(root, "host", backupID, ts)
	if err := os.MkdirAll(snapDir, 0o700); err != nil {
		t.Fatal(err)
	}
	files := map[string][]byte{
		sealedHeaderFile:         []byte(`{"format":"ebs-sealed-v1","kdf":"pbkdf2-sha256","iterations":600000}`),
		"seal-archive-0001.blob": []byte("sealed-archive-ciphertext"),
		sealedIndexFile:          didxBuf.Bytes(),
	}
	for name, data := range files {
		if err := os.WriteFile(filepath.Join(snapDir, name), data, 0o600); err != nil {
			t.Fatal(err)
		}
	}

	bt, err := time.Parse(time.RFC3339, ts)
	if err != nil {
		t.Fatal(err)
	}
	m, err := chunkfmt.BuildManifest(snapDir, "host", backupID, bt, int64(len(pieces)))
	if err != nil {
		t.Fatal(err)
	}
	m.PathFormat = chunkfmt.PathFormatSealed
	m.Encrypted = encryptedStore
	if encryptedStore {
		if err := chunkfmt.SignManifestStruct(m, mk.HMACKey()); err != nil {
			t.Fatal(err)
		}
	}
	if err := chunkfmt.WriteManifest(snapDir, m); err != nil {
		t.Fatal(err)
	}
	NoteSnapshotPublished(root, snapDir)
	return snapDir, digests, totalSize
}

func TestVerifyAndReadiness_SealedBackup(t *testing.T) {
	for _, tc := range []struct {
		name      string
		encrypted bool
	}{
		{name: "encrypted datastore chunks", encrypted: true},
		{name: "plain unencrypted chunks", encrypted: false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			const ts = "2026-06-15T10:00:00Z"
			pieces := [][]byte{
				[]byte("sealed-piece-one-bytes-1234567890"),
				[]byte("sealed-piece-two-bytes-abcdefghij-more"),
			}
			_, digests, totalSize := buildHandMadeSealedSnapshot(t, root, "vault", ts, tc.encrypted, pieces)

			res, err := RunVerify(root)
			if err != nil {
				t.Fatalf("RunVerify: %v", err)
			}
			if res.SnapshotsChecked != 1 || res.ChunksVerified != 2 || res.ChunksOK != 2 || len(res.Errors) != 0 {
				t.Fatalf("verify pass result = %+v", res)
			}

			recs, err := ListChecks(root, "host", "vault")
			if err != nil {
				t.Fatalf("ListChecks: %v", err)
			}
			if len(recs) != 1 {
				t.Fatalf("expected 1 check record after verify, got %d", len(recs))
			}
			if recs[0].Kind != CheckKindStorage || recs[0].Outcome != CheckOutcomeAllCameBack {
				t.Fatalf("storage check record = %+v, want kind=storage outcome=all_came_back", recs[0])
			}

			now := time.Date(2026, 6, 15, 11, 0, 0, 0, time.UTC)
			rep, err := Readiness(root, now)
			if err != nil {
				t.Fatalf("Readiness: %v", err)
			}
			if rep.Answer != ReadinessAnswerNo {
				t.Fatalf("Readiness Answer = %q, want %q", rep.Answer, ReadinessAnswerNo)
			}
			if len(rep.Machines) != 1 {
				t.Fatalf("Machines = %d, want 1", len(rep.Machines))
			}
			m := rep.Machines[0]
			if !m.Sealed {
				t.Error("expected Sealed=true")
			}
			if m.Green {
				t.Error("sealed backup with only a storage check must never be Green")
			}
			if m.State != MachineStateStorageOnly {
				t.Errorf("State = %q, want %q", m.State, MachineStateStorageOnly)
			}
			if m.NewestBackup.SizeBytes != totalSize {
				t.Errorf("NewestBackup.SizeBytes = %d, want %d", m.NewestBackup.SizeBytes, totalSize)
			}
			if m.NewestStorageCheck == nil || m.NewestStorageCheck.Outcome != CheckOutcomeAllCameBack {
				t.Errorf("NewestStorageCheck = %+v, want passed", m.NewestStorageCheck)
			}
			if m.NewestRecoveryCheck != nil {
				t.Errorf("NewestRecoveryCheck = %+v, want nil (never recovery verified by verify)", m.NewestRecoveryCheck)
			}

			// Damage one piece on disk and re-run verify.
			corruptPath := filepath.Join(root, ".chunks", digests[0][:4], digests[0])
			raw, err := os.ReadFile(corruptPath)
			if err != nil {
				t.Fatal(err)
			}
			raw[len(raw)/2] ^= 0xff
			if err := os.WriteFile(corruptPath, raw, 0o600); err != nil {
				t.Fatal(err)
			}

			res2, err := RunVerify(root)
			if err != nil {
				t.Fatalf("RunVerify after damage: %v", err)
			}
			if res2.ChunksCorrupt != 1 || len(res2.Errors) == 0 {
				t.Fatalf("expected 1 corrupt chunk after damage, got %+v", res2)
			}

			recs2, err := ListChecks(root, "host", "vault")
			if err != nil {
				t.Fatalf("ListChecks after damage: %v", err)
			}
			if len(recs2) < 2 || recs2[0].Kind != CheckKindStorage || recs2[0].Outcome != CheckOutcomeFailed {
				t.Fatalf("newest check after damage = %+v, want kind=storage outcome=failed", recs2[0])
			}

			rep2, err := Readiness(root, now.Add(time.Minute))
			if err != nil {
				t.Fatalf("Readiness after damage: %v", err)
			}
			m2 := rep2.Machines[0]
			if !m2.Sealed || m2.Green || m2.State != MachineStateFailed {
				t.Fatalf("readiness after damage = sealed:%v green:%v state:%q, want true/false/failed", m2.Sealed, m2.Green, m2.State)
			}
			if m2.NewestStorageCheck == nil || m2.NewestStorageCheck.Outcome != CheckOutcomeFailed {
				t.Fatalf("NewestStorageCheck after damage = %+v, want failed", m2.NewestStorageCheck)
			}
		})
	}
}

func TestGC_SealedBackupKeepsPiecesAndPausesWithoutIndex(t *testing.T) {
	root := t.TempDir()
	const ts = "2026-06-15T12:00:00Z"
	pieces := [][]byte{
		[]byte("sealed-gc-piece-1"),
		[]byte("sealed-gc-piece-2"),
	}
	snapDir, digests, _ := buildHandMadeSealedSnapshot(t, root, "vault", ts, true, pieces)

	// Add an unreferenced chunk and backdate all chunks so GC considers them eligible.
	cs, err := NewEncryptedChunkStore(root)
	if err != nil {
		t.Fatal(err)
	}
	unused := []byte("unreferenced-chunk-data")
	unusedSum := sha256.Sum256(unused)
	unusedDig := hex.EncodeToString(unusedSum[:])
	if _, err := cs.PutChunk(unusedDig, unused); err != nil {
		t.Fatal(err)
	}
	oldTime := time.Now().Add(-48 * time.Hour)
	for _, d := range append(append([]string(nil), digests...), unusedDig) {
		p := filepath.Join(root, ".chunks", d[:4], d)
		if err := os.Chtimes(p, oldTime, oldTime); err != nil {
			t.Fatal(err)
		}
	}

	gcRes, err := RunGCSafe(root, nil, nil)
	if err != nil {
		t.Fatalf("RunGCSafe: %v", err)
	}
	if gcRes.ChunksReferenced != 2 || gcRes.ChunksRemoved != 1 {
		t.Fatalf("GC result = %+v, want 2 referenced and 1 removed", gcRes)
	}
	for _, d := range digests {
		if !cs.HasChunk(d) {
			t.Errorf("GC swept referenced sealed piece %s", d)
		}
	}
	if cs.HasChunk(unusedDig) {
		t.Error("GC did not sweep unreferenced chunk")
	}

	// Removing seal\pieces.didx must pause GC without exposing seal\pieces.didx in the pause text.
	if err := os.Remove(filepath.Join(snapDir, sealedIndexFile)); err != nil {
		t.Fatal(err)
	}
	_, err = RunGCSafe(root, nil, nil)
	var paused *CollectionPaused
	if !errors.As(err, &paused) {
		t.Fatalf("expected CollectionPaused when sealed piece list is missing, got %v", err)
	}
	if strings.Contains(paused.Error(), sealedIndexFile) {
		t.Errorf("pause reason leaked internal index name %q: %s", sealedIndexFile, paused.Error())
	}
	if !strings.Contains(paused.Error(), "sealed") {
		t.Errorf("pause reason should mention sealed backup: %s", paused.Error())
	}
}
