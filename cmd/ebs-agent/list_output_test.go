package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/imogenlabs/eightly-backup-server/internal/chunkfmt"
)

func unescapeListPath(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); i++ {
		if s[i] == '\\' && i+1 < len(s) {
			i++
			switch s[i] {
			case 'n':
				b.WriteByte('\n')
			case 'r':
				b.WriteByte('\r')
			case 't':
				b.WriteByte('\t')
			case '\\':
				b.WriteByte('\\')
			default:
				b.WriteByte('\\')
				b.WriteByte(s[i])
			}
			continue
		}
		b.WriteByte(s[i])
	}
	return b.String()
}

func TestCLI_ListEscapesPlainAndPreservesNonUTF8InJSON(t *testing.T) {
	t.Setenv("EBS_AGENT_CONFIG_DIR", t.TempDir())
	t.Setenv("EBS_SEAL_PASSWORD", "")

	const (
		backupID = "vault"
		ts       = "2026-06-01T10:00:00Z"
		password = "list-escaping-password-1"
	)

	var salt [32]byte
	salt[0] = 42
	k, err := chunkfmt.DeriveSealKey(password, salt[:], 600_000)
	if err != nil {
		t.Fatal(err)
	}

	type testFile struct {
		path string
		body []byte
	}
	files := []testFile{
		{path: "plain/ok.txt", body: []byte("hello")},
		{path: "tricky/line\nbreak", body: []byte("nl")},
		{path: "tricky/cr\rhere", body: []byte("cr")},
		{path: "tricky/tab\there", body: []byte("tab")},
		{path: "raw/a\x80", body: []byte("raw80")},
		{path: "raw/a\x81", body: []byte("raw81")},
	}
	if runtime.GOOS != "windows" {
		files = append(files, testFile{path: `tricky/back\slash`, body: []byte("bs")})
	}

	var stream []byte
	archFiles := make([]map[string]any, 0, len(files))
	metaEntries := []map[string]any{
		{"p": "plain", "k": "d", "m": 0o755},
		{"p": "tricky", "k": "d", "m": 0o755},
		{"p": "raw", "k": "d", "m": 0o755},
	}
	for _, f := range files {
		stream = append(stream, f.body...)
		sum := sha256.Sum256(f.body)
		entry := map[string]any{
			"size":   len(f.body),
			"sha256": hex.EncodeToString(sum[:]),
		}
		me := map[string]any{"k": "f", "m": 0o644}
		if utf8.ValidString(f.path) {
			entry["path"] = f.path
			me["p"] = f.path
		} else {
			b64 := base64.StdEncoding.EncodeToString([]byte(f.path))
			entry["path_b"] = b64
			me["pb"] = b64
		}
		archFiles = append(archFiles, entry)
		metaEntries = append(metaEntries, me)
	}

	pid, sealedPiece, err := chunkfmt.SealPiece(k, stream)
	if err != nil {
		t.Fatal(err)
	}

	archJSON, err := json.Marshal(map[string]any{
		"version":     1,
		"goos":        runtime.GOOS,
		"backup_type": "host",
		"backup_id":   backupID,
		"backup_time": ts,
		"pieces":      []map[string]any{{"id": pid, "size": len(stream)}},
		"files":       archFiles,
		"meta": map[string]any{
			"header":  map[string]any{"v": 1, "os": runtime.GOOS},
			"entries": metaEntries,
		},
	})
	if err != nil {
		t.Fatal(err)
	}

	hdrBytes, parts, err := chunkfmt.SealArchive(k, salt[:], 600_000, archJSON)
	if err != nil {
		t.Fatal(err)
	}
	var dig [32]byte
	db, _ := hex.DecodeString(pid)
	copy(dig[:], db)
	var didxBuf bytes.Buffer
	if err := chunkfmt.WriteDynamicIndex(&didxBuf, []chunkfmt.DynamicEntry{{EndOffset: uint64(len(sealedPiece)), Digest: dig}}); err != nil {
		t.Fatal(err)
	}

	memFiles := map[string][]byte{
		chunkfmt.SealHeaderFile: hdrBytes,
		chunkfmt.SealIndexFile:  didxBuf.Bytes(),
	}
	for i, p := range parts {
		memFiles[chunkfmt.SealArchivePartName(i+1)] = p
	}
	bt, _ := time.Parse(time.RFC3339, ts)
	mf := &chunkfmt.Manifest{
		BackupType: "host",
		BackupID:   backupID,
		BackupTime: bt,
		CreatedAt:  bt,
		ChunkCount: 1,
		Encrypted:  true,
		PathFormat: chunkfmt.PathFormatSealed,
	}
	names := make([]string, 0, len(memFiles))
	for name := range memFiles {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		data := memFiles[name]
		sum := sha256.Sum256(data)
		mf.Files = append(mf.Files, chunkfmt.ManifestFile{
			Filename: name,
			Size:     int64(len(data)),
			CSum:     hex.EncodeToString(sum[:]),
		})
	}

	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rest := strings.TrimPrefix(r.URL.Path, "/api/reader/main/")
		switch {
		case rest == "host/"+backupID:
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{"success": true, "data": []map[string]string{{"timestamp": ts}}})
		case rest == "host/"+backupID+"/"+ts:
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{"success": true, "data": mf})
		case strings.HasPrefix(rest, "host/"+backupID+"/"+ts+"/"):
			name := strings.TrimPrefix(rest, "host/"+backupID+"/"+ts+"/")
			if data, ok := memFiles[name]; ok {
				_, _ = w.Write(data)
				return
			}
			http.Error(w, "not found", http.StatusNotFound)
		default:
			http.Error(w, "not found", http.StatusNotFound)
		}
	}))
	defer srv.Close()

	u, _ := url.Parse(srv.URL)
	host, port, _ := net.SplitHostPort(u.Host)
	rkFile := filepath.Join(t.TempDir(), "rk.txt")
	if err := os.WriteFile(rkFile, []byte(chunkfmt.FormatSealRecoveryKey(k)), 0o600); err != nil {
		t.Fatal(err)
	}

	// 1. Plain list: one line per file, reversible escaping, ordinary paths unchanged.
	t.Run("plain list", func(t *testing.T) {
		var out, errout bytes.Buffer
		code := run([]string{"list", "-server", host, "-port", port, "-token", "tok", "-datastore", "main", "-id", backupID, "-seal-recovery-key", rkFile}, &out, &errout)
		if code != 0 {
			t.Fatalf("list code=%d stderr=%q", code, errout.String())
		}
		lines := strings.Split(strings.TrimSuffix(out.String(), "\n"), "\n")
		if len(lines) != len(files) {
			t.Fatalf("got %d lines, want %d (one per file):\n%q", len(lines), len(files), out.String())
		}
		got := map[string]string{}
		for _, line := range lines {
			parts := strings.Split(line, "\t")
			if len(parts) != 2 {
				t.Fatalf("line %q does not have exactly one tab separator", line)
			}
			got[unescapeListPath(parts[0])] = parts[0]
		}
		if got["plain/ok.txt"] != "plain/ok.txt" {
			t.Errorf("ordinary path changed: got %q", got["plain/ok.txt"])
		}
		if got["tricky/line\nbreak"] != `tricky/line\nbreak` {
			t.Errorf("newline path escaped as %q, want %q", got["tricky/line\nbreak"], `tricky/line\nbreak`)
		}
		if got["tricky/cr\rhere"] != `tricky/cr\rhere` {
			t.Errorf("cr path escaped as %q, want %q", got["tricky/cr\rhere"], `tricky/cr\rhere`)
		}
		if got["tricky/tab\there"] != `tricky/tab\there` {
			t.Errorf("tab path escaped as %q, want %q", got["tricky/tab\there"], `tricky/tab\there`)
		}
		if runtime.GOOS != "windows" && got[`tricky/back\slash`] != `tricky/back\\slash` {
			t.Errorf("backslash path escaped as %q, want %q", got[`tricky/back\slash`], `tricky/back\\slash`)
		}
	})

	// 2. JSON list: valid UTF-8 in path, non-UTF-8 in path_b with empty path.
	t.Run("json list", func(t *testing.T) {
		var out, errout bytes.Buffer
		code := run([]string{"list", "-server", host, "-port", port, "-token", "tok", "-datastore", "main", "-id", backupID, "-seal-recovery-key", rkFile, "-json"}, &out, &errout)
		if code != 0 {
			t.Fatalf("list -json code=%d stderr=%q", code, errout.String())
		}
		var rows []struct {
			Path  string `json:"path"`
			PathB []byte `json:"path_b"`
			Size  int64  `json:"size"`
		}
		if err := json.Unmarshal(out.Bytes(), &rows); err != nil {
			t.Fatalf("unmarshal json: %v\n%s", err, out.String())
		}
		if len(rows) != len(files) {
			t.Fatalf("got %d json entries, want %d", len(rows), len(files))
		}
		foundRaw := map[string]bool{}
		for _, r := range rows {
			if r.Path == "plain/ok.txt" {
				if len(r.PathB) != 0 {
					t.Errorf("valid UTF-8 entry unexpectedly set path_b: %+v", r)
				}
				continue
			}
			if len(r.PathB) > 0 {
				if r.Path != "" {
					t.Errorf("non-UTF-8 entry must have empty path beside path_b: %+v", r)
				}
				foundRaw[string(r.PathB)] = true
			}
		}
		if !foundRaw["raw/a\x80"] || !foundRaw["raw/a\x81"] {
			t.Fatalf("expected distinct non-UTF-8 path_b entries for raw/a\\x80 and raw/a\\x81, got %v (raw json: %s)", foundRaw, out.String())
		}
	})
}
