package syncengine

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	bkp "github.com/imogenlabs/eightly-backup-server/internal/backup"
	"github.com/imogenlabs/eightly-backup-server/internal/chunkfmt"
	ds "github.com/imogenlabs/eightly-backup-server/internal/datastore"
	"github.com/imogenlabs/eightly-backup-server/internal/session"
	"github.com/imogenlabs/eightly-backup-server/pkg/api/auth"
	backupapi "github.com/imogenlabs/eightly-backup-server/pkg/api/backup"
	readerapi "github.com/imogenlabs/eightly-backup-server/pkg/api/reader"
)

func buildLocalSealedSnapshot(t *testing.T, root, id, ts string) (pieces [][]byte, digests []string) {
	t.Helper()
	cs, err := bkp.NewEncryptedChunkStore(root)
	if err != nil {
		t.Fatal(err)
	}
	if err := cs.Init(); err != nil {
		t.Fatal(err)
	}
	pieces = [][]byte{
		[]byte("sealed-piece-alpha-opaque-bytes"),
		[]byte("sealed-piece-beta-opaque-bytes-longer"),
	}
	var entries []chunkfmt.DynamicEntry
	var off uint64
	for _, p := range pieces {
		sum := sha256.Sum256(p)
		dig := hex.EncodeToString(sum[:])
		if _, err := cs.PutChunk(dig, p); err != nil {
			t.Fatal(err)
		}
		off += uint64(len(p))
		entries = append(entries, chunkfmt.DynamicEntry{EndOffset: off, Digest: sum})
		digests = append(digests, dig)
	}
	var didxBuf bytes.Buffer
	if err := chunkfmt.WriteDynamicIndex(&didxBuf, entries); err != nil {
		t.Fatal(err)
	}

	snapDir := filepath.Join(root, "host", id, ts)
	if err := os.MkdirAll(snapDir, 0o700); err != nil {
		t.Fatal(err)
	}
	var sk chunkfmt.SealKey
	sk[0] = 5
	pub, _ := sk.CheckKeyPair()
	hdrBytes, err := json.Marshal(chunkfmt.SealHeader{
		Format:         "ebs-sealed-v1",
		KDF:            "pbkdf2-sha256",
		Iterations:     600_000,
		Salt:           bytes.Repeat([]byte{0x11}, 32),
		ArchiveSalt:    bytes.Repeat([]byte{0x22}, 32),
		CheckPublicKey: pub,
		ArchiveParts:   2,
	})
	if err != nil {
		t.Fatal(err)
	}
	files := map[string][]byte{
		session.SealedHeaderFile: hdrBytes,
		"seal-archive-0001.blob": []byte("sealed-archive-part-1-bytes"),
		"seal-archive-0002.blob": []byte("sealed-archive-part-2-bytes"),
		session.SealedIndexFile:  didxBuf.Bytes(),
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
	mk, err := chunkfmt.LoadOrCreateMasterKey(root)
	if err != nil {
		t.Fatal(err)
	}
	m, err := chunkfmt.BuildManifest(snapDir, "host", id, bt, int64(len(pieces)))
	if err != nil {
		t.Fatal(err)
	}
	m.PathFormat = session.PathFormatSealed
	m.Encrypted = true
	if err := chunkfmt.SignManifestStruct(m, mk.HMACKey()); err != nil {
		t.Fatal(err)
	}
	if err := chunkfmt.WriteManifest(snapDir, m); err != nil {
		t.Fatal(err)
	}
	return pieces, digests
}

func fullTestServer(t *testing.T, storeName, storeDir string) (*httptest.Server, *Client) {
	t.Helper()
	mgr := ds.NewTestManager(ds.TestConfig(storeName, storeDir))
	sessions := session.NewSessionManager(mgr)
	t.Cleanup(sessions.Close)
	mux := http.NewServeMux()
	backupapi.NewHandler(sessions, mgr).RegisterRoutes(mux)
	readerapi.NewHandler(mgr).RegisterRoutes(mux)
	mux.HandleFunc("/api/datastores/"+storeName+"/content", func(w http.ResponseWriter, r *http.Request) {
		groups, err := ds.ListContent(storeDir)
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]any{"success": true, "data": groups})
	})
	asAdmin := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mux.ServeHTTP(w, auth.WithUser(r, &auth.User{ID: "admin", Role: "admin"}))
	})
	srv := httptest.NewTLSServer(asAdmin)
	hostPort := strings.TrimPrefix(srv.URL, "https://")
	i := strings.LastIndex(hostPort, ":")
	port, _ := strconv.Atoi(hostPort[i+1:])
	client := NewClient(hostPort[:i], port, "", "", 0, true)
	return srv, client
}

// A sealed backup (path_format 3, with seal\pieces.didx, seal.blob, and archive
// parts) must survive both a push and a pull over real HTTP unchanged.
func TestSealedBackupSurvivesPushAndPullOverHTTP(t *testing.T) {
	const ts = "2026-12-01T12:00:00Z"

	sourceDir := t.TempDir()
	pieces, digests := buildLocalSealedSnapshot(t, sourceDir, "vault", ts)

	// 1. Push from source -> middle server over real HTTP.
	middleDir := t.TempDir()
	midSrv, midClient := fullTestServer(t, "offsite", middleDir)
	defer midSrv.Close()

	pushRes, err := RunPush(sourceDir, midClient, "offsite", nil)
	if err != nil || len(pushRes.Errors) != 0 || pushRes.SnapshotsPushed != 1 {
		t.Fatalf("RunPush: res=%+v err=%v", pushRes, err)
	}

	midSnap := filepath.Join(middleDir, "host", "vault", ts)
	midManifest, err := chunkfmt.ReadManifest(midSnap)
	if err != nil {
		t.Fatalf("middle ReadManifest: %v", err)
	}
	if midManifest.PathFormat != session.PathFormatSealed {
		t.Fatalf("pushed manifest PathFormat = %d, want %d", midManifest.PathFormat, session.PathFormatSealed)
	}
	if _, err := os.Stat(filepath.Join(midSnap, chunkfmt.SealIndexFile)); err != nil {
		t.Fatalf("pushed %s missing: %v", chunkfmt.SealIndexFile, err)
	}

	// 2. Pull from middle server -> dest datastore over real HTTP.
	destDir := t.TempDir()
	pullRes, err := RunSync(destDir, midClient, "offsite", nil)
	if err != nil || len(pullRes.Errors) != 0 || pullRes.SnapshotsPulled != 1 {
		t.Fatalf("RunSync: res=%+v err=%v", pullRes, err)
	}

	destSnap := filepath.Join(destDir, "host", "vault", ts)
	destManifest, err := chunkfmt.ReadManifest(destSnap)
	if err != nil {
		t.Fatalf("dest ReadManifest: %v", err)
	}
	if destManifest.PathFormat != session.PathFormatSealed {
		t.Fatalf("pulled manifest PathFormat = %d, want %d", destManifest.PathFormat, session.PathFormatSealed)
	}
	destMK, err := chunkfmt.LoadMasterKey(destDir)
	if err != nil {
		t.Fatalf("dest LoadMasterKey: %v", err)
	}
	if err := chunkfmt.VerifyManifestSignature(destManifest, destMK.HMACKey()); err != nil {
		t.Fatalf("pulled manifest signature invalid: %v", err)
	}

	// Every file in the sealed backup must match the source byte-for-byte.
	srcSnap := filepath.Join(sourceDir, "host", "vault", ts)
	for _, name := range []string{session.SealedHeaderFile, "seal-archive-0001.blob", "seal-archive-0002.blob", session.SealedIndexFile} {
		want, err := os.ReadFile(filepath.Join(srcSnap, name))
		if err != nil {
			t.Fatal(err)
		}
		got, err := os.ReadFile(filepath.Join(destSnap, name))
		if err != nil {
			t.Fatalf("pulled %s missing: %v", name, err)
		}
		if !bytes.Equal(got, want) {
			t.Errorf("pulled %s content differs from source", name)
		}
	}

	// Every sealed piece must read back cleanly from dest's encrypted chunk store.
	destCS, err := bkp.NewEncryptedChunkStore(destDir)
	if err != nil {
		t.Fatal(err)
	}
	for i, dig := range digests {
		got, err := destCS.GetChunkVerified(dig)
		if err != nil {
			t.Fatalf("dest GetChunkVerified(%d): %v", i, err)
		}
		if !bytes.Equal(got, pieces[i]) {
			t.Errorf("chunk %d bytes mismatch", i)
		}
	}
}

// Pushing a sealed backup to an older server that does not echo path_format 3
// must fail cleanly instead of silently downgrading it.
func TestPushSealedFailsWhenReceiverDoesNotEchoPathFormat3(t *testing.T) {
	sourceDir := t.TempDir()
	buildLocalSealedSnapshot(t, sourceDir, "vault", "2026-12-01T12:00:00Z")

	var cancelled bool
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/api/reader/"):
			w.Write([]byte(`{"success":true,"data":[]}`))
		case r.Method == http.MethodDelete && strings.HasPrefix(r.URL.Path, "/api/backup/"):
			cancelled = true
			w.Write([]byte(`{"success":true}`))
		default:
			// Old server ignores path_format and returns 0.
			w.Write([]byte(`{"success":true,"data":{"id":"old-sess"}}`))
		}
	}))
	defer srv.Close()

	hostPort := strings.TrimPrefix(srv.URL, "https://")
	i := strings.LastIndex(hostPort, ":")
	port, _ := strconv.Atoi(hostPort[i+1:])
	client := NewClient(hostPort[:i], port, "", "", 0, true)

	res, err := RunPush(sourceDir, client, "offsite", nil)
	if err != nil {
		t.Fatalf("RunPush returned top-level error: %v", err)
	}
	if res.SnapshotsPushed != 0 || len(res.Errors) != 1 {
		t.Fatalf("want 0 pushed and 1 error, got %+v", res)
	}
	if !cancelled {
		t.Error("session was not cancelled after path_format mismatch")
	}
}
