package agent

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/imogenlabs/eightly-backup-server/internal/chunkfmt"
)

func TestClientStreamManifest_NoTotalByteCap(t *testing.T) {
	saved := jsonResponseCap
	jsonResponseCap = 64 << 10 // lower generic JSON cap to 64 KiB; manifest streaming must exceed it
	defer func() { jsonResponseCap = saved }()

	const totalFiles = 8_000
	bt := time.Date(2026, 6, 1, 10, 0, 0, 0, time.UTC)
	ct := time.Date(2026, 6, 1, 10, 5, 0, 0, time.UTC)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"success":true,"data":{"backup_type":"host","backup_id":"nas","backup_time":"`+bt.Format(time.RFC3339)+`","files":[`)
		for i := 0; i < totalFiles; i++ {
			if i > 0 {
				_, _ = io.WriteString(w, ",")
			}
			_, _ = fmt.Fprintf(w, `{"filename":"dir/file_%08d.bin.didx","size":%d,"csum":"%s"}`, i, i+100, strings.Repeat("a", 64))
		}
		_, _ = fmt.Fprintf(w, `],"chunk_count":%d,"total_size":999999,"created_at":"%s","signature":"sig123","key_fingerprint":"fp456","encrypted":true,"path_format":2}}`,
			totalFiles, ct.Format(time.RFC3339))
	}))
	defer srv.Close()

	c := &client{baseURL: srv.URL, http: srv.Client()}

	var seen int
	var first, last chunkfmt.ManifestFile
	m, err := c.StreamManifest("main", "host", "nas", bt.Format(time.RFC3339), func(mf chunkfmt.ManifestFile) error {
		if seen == 0 {
			first = mf
		}
		last = mf
		seen++
		return nil
	})
	if err != nil {
		t.Fatalf("StreamManifest: %v", err)
	}
	if seen != totalFiles {
		t.Fatalf("streamed %d files, want %d", seen, totalFiles)
	}
	if first.Filename != "dir/file_00000000.bin.didx" || first.Size != 100 {
		t.Fatalf("first = %+v", first)
	}
	if last.Filename != fmt.Sprintf("dir/file_%08d.bin.didx", totalFiles-1) || last.Size != totalFiles-1+100 {
		t.Fatalf("last = %+v", last)
	}
	if m.BackupType != "host" || m.BackupID != "nas" || !m.BackupTime.Equal(bt) || !m.CreatedAt.Equal(ct) ||
		m.ChunkCount != totalFiles || m.TotalSize != 999999 || m.Signature != "sig123" ||
		m.KeyFingerprint != "fp456" || !m.Encrypted || m.PathFormat != chunkfmt.PathFormatEscaped {
		t.Fatalf("manifest header/footer mismatch: %+v", m)
	}
	if len(m.Files) != 0 {
		t.Fatalf("StreamManifest unexpectedly buffered %d files in Manifest.Files", len(m.Files))
	}

	// GetManifest also works above jsonResponseCap because it delegates to StreamManifest.
	full, err := c.GetManifest("main", "host", "nas", bt.Format(time.RFC3339))
	if err != nil {
		t.Fatalf("GetManifest: %v", err)
	}
	if len(full.Files) != totalFiles {
		t.Fatalf("GetManifest files = %d, want %d", len(full.Files), totalFiles)
	}
}

func TestClientStreamManifest_HostileSingleRecordRefused(t *testing.T) {
	cases := []struct {
		name    string
		write   func(w io.Writer)
		wantErr error
	}{
		{
			name: "oversized single backup_id field",
			write: func(w io.Writer) {
				_, _ = io.WriteString(w, `{"success":true,"data":{"backup_id":"`)
				chunk := bytes.Repeat([]byte("a"), 256<<10)
				for i := 0; i < 8; i++ {
					if _, err := w.Write(chunk); err != nil {
						return
					}
				}
				_, _ = io.WriteString(w, `"}}`)
			},
			wantErr: errResponseTooLarge,
		},
		{
			name: "oversized single file record",
			write: func(w io.Writer) {
				_, _ = io.WriteString(w, `{"success":true,"data":{"backup_type":"host","files":[{"filename":"`)
				chunk := bytes.Repeat([]byte("b"), 256<<10)
				for i := 0; i < 8; i++ {
					if _, err := w.Write(chunk); err != nil {
						return
					}
				}
				_, _ = io.WriteString(w, `","size":1,"csum":"a"}]}}`)
			},
			wantErr: errResponseTooLarge,
		},
		{
			name: "oversized whitespace flood",
			write: func(w io.Writer) {
				_, _ = io.WriteString(w, `{"success":true,"data":{"files":[`)
				chunk := bytes.Repeat([]byte(" "), 256<<10)
				for i := 0; i < 8; i++ {
					if _, err := w.Write(chunk); err != nil {
						return
					}
				}
				_, _ = io.WriteString(w, `]}}`)
			},
			wantErr: errResponseTooLarge,
		},
		{
			name: "server error envelope",
			write: func(w io.Writer) {
				_ = json.NewEncoder(w).Encode(map[string]any{"success": false, "error": "access denied"})
			},
		},
		{
			name: "truncated json",
			write: func(w io.Writer) {
				_, _ = io.WriteString(w, `{"success":true,"data":{"backup_id":"nas","files":[{"filename":"a.didx"`)
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				tc.write(w)
			}))
			defer srv.Close()

			c := &client{baseURL: srv.URL, http: srv.Client()}
			_, err := c.StreamManifest("main", "host", "nas", "2026-06-01T10:00:00Z", func(chunkfmt.ManifestFile) error {
				return nil
			})
			if err == nil {
				t.Fatalf("%s: expected error, got nil", tc.name)
			}
			if tc.wantErr != nil && !errors.Is(err, tc.wantErr) {
				t.Fatalf("%s: err = %v, want %v", tc.name, err, tc.wantErr)
			}
		})
	}
}
