package agent

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/imogenlabs/eightly-backup-server/internal/chunkfmt"
)

func TestSealedCheck_RefusesToReportWhenSecondManifestDiffers(t *testing.T) {
	spec := fixtureTreeSpec{
		dirs: map[string]uint32{"docs": 0o755},
		files: []fixtureFileSpec{
			{path: "docs/report.txt", content: []byte("verified contents"), mode: 0o644},
		},
	}
	fix := buildSealedFixture(t, "vault", "2026-06-01T10:00:00Z", "check-manifest-pw-123", spec, 64)
	pwFile := writePasswordFile(t, fix.password)

	cloneManifest := func() chunkfmt.Manifest {
		m := *fix.manifest
		m.Files = append([]chunkfmt.ManifestFile(nil), fix.manifest.Files...)
		return m
	}

	cases := []struct {
		name   string
		mutate func(*chunkfmt.Manifest)
	}{
		{
			name: "different file csum",
			mutate: func(m *chunkfmt.Manifest) {
				m.Files[0].CSum = strings.Repeat("0", 64)
			},
		},
		{
			name: "different file size",
			mutate: func(m *chunkfmt.Manifest) {
				m.Files[0].Size += 1
			},
		},
		{
			name: "extra file in second manifest",
			mutate: func(m *chunkfmt.Manifest) {
				m.Files = append(m.Files, chunkfmt.ManifestFile{
					Filename: "seal-archive-0002.blob",
					Size:     10,
					CSum:     strings.Repeat("f", 64),
				})
			},
		},
		{
			name: "different backup_id",
			mutate: func(m *chunkfmt.Manifest) {
				m.BackupID = "other-host"
			},
		},
		{
			name: "different backup_type",
			mutate: func(m *chunkfmt.Manifest) {
				m.BackupType = "vm"
			},
		},
		{
			name: "different backup_time",
			mutate: func(m *chunkfmt.Manifest) {
				m.BackupTime = m.BackupTime.Add(time.Minute)
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			swapped := cloneManifest()
			tc.mutate(&swapped)
			swappedRaw, err := json.MarshalIndent(&swapped, "", "  ")
			if err != nil {
				t.Fatal(err)
			}

			reportCount := 0
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method == http.MethodPost && strings.HasPrefix(r.URL.Path, "/api/checks/") {
					reportCount++
					w.Header().Set("Content-Type", "application/json")
					_, _ = w.Write([]byte(`{"success":true,"data":{"recorded":true}}`))
					return
				}
				rest := strings.TrimPrefix(r.URL.Path, "/api/reader/"+fix.datastore+"/")
				if strings.HasPrefix(rest, "chunk/") {
					_, _ = w.Write(fix.chunks[strings.TrimPrefix(rest, "chunk/")])
					return
				}
				prefix := fix.backupType + "/" + fix.backupID
				if rest == prefix {
					w.Header().Set("Content-Type", "application/json")
					_ = json.NewEncoder(w).Encode(map[string]any{
						"success": true,
						"data":    []map[string]string{{"timestamp": fix.backupTime}},
					})
					return
				}
				snapPrefix := prefix + "/" + fix.backupTime
				if rest == snapPrefix {
					w.Header().Set("Content-Type", "application/json")
					_ = json.NewEncoder(w).Encode(map[string]any{"success": true, "data": fix.manifest})
					return
				}
				if strings.HasPrefix(rest, snapPrefix+"/") {
					name := strings.TrimPrefix(rest, snapPrefix+"/")
					if name == "index.json" {
						_, _ = w.Write(swappedRaw)
						return
					}
					if data, ok := fix.files[name]; ok {
						_, _ = w.Write(data)
						return
					}
				}
				http.Error(w, "not found", http.StatusNotFound)
			}))
			defer srv.Close()

			orig := newRestoreClient
			newRestoreClient = func(host string, port int, token, pinned string, allowPrivate bool) *client {
				return &client{baseURL: srv.URL, token: token, http: srv.Client()}
			}
			defer func() { newRestoreClient = orig }()

			u, _ := url.Parse(srv.URL)
			port, _ := strconv.Atoi(u.Port())
			cfg := Config{
				Host:             u.Hostname(),
				Port:             port,
				Datastore:        fix.datastore,
				BackupID:         fix.backupID,
				AllowPrivate:     true,
				SealPasswordFile: pwFile,
			}

			res, err := Check(cfg, CheckOptions{Scratch: t.TempDir()}, nil)
			if err != nil {
				// Refusing outright before reporting is also acceptable if no report was sent.
				if reportCount != 0 {
					t.Fatalf("sent %d reports despite Check error %v", reportCount, err)
				}
				return
			}
			if reportCount != 0 {
				t.Fatalf("check posted %d signed report(s) for a swapped index.json, want 0", reportCount)
			}
			if res.ReportErr == nil {
				t.Fatal("ReportErr = nil, want error refusing mismatched index.json")
			}
		})
	}
}
