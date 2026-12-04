package backup

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	bkp "github.com/imogenlabs/eightly-backup-server/internal/backup"
)

// An upload asks which chunks the server already has and does not send those.
// One of them is left over from a backup that was pruned, so nothing refers to
// it until this upload's index arrives. A collection that runs in between must
// keep it (EBS-218).
func TestCheckChunksKeepsAReusedChunkFromGC(t *testing.T) {
	h, mux := setup(t)
	dir := h.stores.Get("test-store").Path

	cs := bkp.NewChunkStore(dir)
	if err := cs.Init(); err != nil {
		t.Fatal(err)
	}
	data := []byte("left over from a pruned backup")
	sum := sha256.Sum256(data)
	digest := hex.EncodeToString(sum[:])
	if _, err := cs.PutChunk(digest, data); err != nil {
		t.Fatal(err)
	}
	old := time.Now().Add(-time.Hour)
	if err := os.Chtimes(filepath.Join(dir, ".chunks", digest[:4], digest), old, old); err != nil {
		t.Fatal(err)
	}

	id := createSession(t, mux)
	body, _ := json.Marshal(map[string][]string{"digests": {digest}})
	w := httptest.NewRecorder()
	mux.ServeHTTP(w, httptest.NewRequest(http.MethodPost, "/api/backup/"+id+"/check-chunks", bytes.NewReader(body)))
	var resp struct {
		Data struct {
			Existing []string `json:"existing"`
		} `json:"data"`
	}
	json.NewDecoder(w.Body).Decode(&resp)
	if w.Code != http.StatusOK || len(resp.Data.Existing) != 1 {
		t.Fatalf("check-chunks: %d %v", w.Code, resp.Data.Existing)
	}

	if _, err := bkp.RunGCSafe(dir, h.sessions, nil); err != nil {
		t.Fatal(err)
	}
	if !cs.HasChunk(digest) {
		t.Fatal("GC deleted a chunk the upload was told the server already had")
	}
}
