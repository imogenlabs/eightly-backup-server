package backup

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"syscall"
	"testing"
)

// EOS-2693: a chunk the server could not write to its own disk used to answer
// 400 "could not store chunk", the same words as a bad upload, so the box that
// sent it could only say the upload failed and nobody learned the datastore
// was full or erroring. A disk fault is the server's, not the client's.
func TestChunkWriteFailureNamesTheDisk(t *testing.T) {
	cases := []struct {
		name       string
		err        error
		wantStatus int
		wantWords  string
	}{
		{"disk full", fmt.Errorf("write chunk: %w", syscall.ENOSPC), http.StatusInsufficientStorage, "out of space"},
		{"quota", fmt.Errorf("write chunk: %w", syscall.EDQUOT), http.StatusInsufficientStorage, "out of space"},
		{"io error on fsync", fmt.Errorf("fsync chunk: %w", syscall.EIO), http.StatusInternalServerError, "input/output error"},
		{"read-only datastore", fmt.Errorf("rename chunk: %w", syscall.EROFS), http.StatusInternalServerError, "read-only"},
		{"bad digest stays the client's", errors.New("digest mismatch"), http.StatusBadRequest, "could not store chunk"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			rec := httptest.NewRecorder()
			writeChunkStoreError(rec, httptest.NewRequest(http.MethodPost, "/api/backup/x/chunk", nil), c.err)
			if rec.Code != c.wantStatus {
				t.Fatalf("status = %d, want %d", rec.Code, c.wantStatus)
			}
			var body struct {
				Success bool   `json:"success"`
				Error   string `json:"error"`
			}
			if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
				t.Fatal(err)
			}
			if body.Success || !strings.Contains(body.Error, c.wantWords) {
				t.Fatalf("error = %q, want it to contain %q", body.Error, c.wantWords)
			}
			if strings.Contains(body.Error, "/var/lib") {
				t.Fatalf("error leaks a server path: %q", body.Error)
			}
		})
	}
}
