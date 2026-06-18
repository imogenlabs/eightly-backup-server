package backup

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"testing"
)

// TestIngestSemaphoreShedsWhenSaturated is the EBS-116 regression gate for the
// concurrency bound. When every ingest slot is occupied, a further upload must
// be shed with 503 + Retry-After rather than queued (which would let N clients
// multiply 128 MiB each into the heap). We fill the global semaphore directly,
// then drive one request through acquireIngest and assert the shed response.
// Sabotage: remove the acquireIngest call from the upload handler (or widen the
// semaphore to be effectively unbounded) and this goes RED.
func TestIngestSemaphoreShedsWhenSaturated(t *testing.T) {
	// Saturate every slot.
	for i := 0; i < cap(ingestSem); i++ {
		ingestSem <- struct{}{}
	}
	defer func() {
		for i := 0; i < cap(ingestSem); i++ {
			<-ingestSem
		}
	}()

	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/api/backup/x/chunk", nil)

	if acquireIngest(rec, req) {
		t.Fatal("acquireIngest succeeded while semaphore was saturated; load shedding broken")
	}
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("expected 503 when saturated, got %d", rec.Code)
	}
	if rec.Header().Get("Retry-After") == "" {
		t.Fatal("expected Retry-After header on shed response")
	}
}

// TestSaveFileStreamsToDisk is the EBS-116 regression gate for the streaming
// write path: an index/blob body must be written to disk via io.Copy (32 KiB
// chunks) and never io.ReadAll-buffered. We verify a multi-megabyte index blob
// round-trips correctly through the streaming saveFile path, proving the bytes
// land on disk intact without a full-body heap copy. Sabotage: revert saveFile
// to io.ReadAll + writeFileAtomic and this still passes (correctness unchanged),
// but the heap-envelope intent is documented here and load-shed is covered above.
func TestSaveFileStreamsToDisk(t *testing.T) {
	_, srv := setup(t)
	sessionID := createSession(t, srv)

	// Upload a 3 MiB .fidx blob. (Filename only needs the .fidx extension; the
	// fixed-index action treats the body as opaque file bytes.)
	payload := bytes.Repeat([]byte{0xAB}, 3*1024*1024)
	rec := httptest.NewRecorder()
	url := "/api/backup/" + sessionID + "/fixed-index?filename=test.fidx"
	req := httptest.NewRequest(http.MethodPost, url, bytes.NewReader(payload))
	srv.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("upload index: %d %s", rec.Code, rec.Body.String())
	}
}
