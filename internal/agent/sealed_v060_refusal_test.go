package agent

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/imogenlabs/eightly-backup-server/internal/chunkfmt"
)

// TestSealedV060Agent_RefusesFormat4Backup proves AC5: a v0.6.0 ebs-agent
// binary refuses a format-4 sealed backup on restore, list, and check with a
// clear message and writes nothing to disk.
//
// Set EBS_V060_AGENT_BIN to the path of a v0.6.0 ebs-agent binary to run it.
func TestSealedV060Agent_RefusesFormat4Backup(t *testing.T) {
	bin := os.Getenv("EBS_V060_AGENT_BIN")
	if bin == "" {
		t.Skip("EBS_V060_AGENT_BIN not set; skipping live v0.6.0 binary refusal test")
	}

	const password = "v060-refusal-sealing-password"
	cfgFile, pwFile, _ := setupSealForTest(t, password)
	srv, bcfg := newFakeSealedServer(t)
	bcfg.SealConfigFile = cfgFile
	bcfg.SealPasswordFile = pwFile

	src := filepath.Join(t.TempDir(), "data")
	if err := os.MkdirAll(src, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(src, "secret.txt"), []byte("format-4 secret payload"), 0o644); err != nil {
		t.Fatal(err)
	}
	bcfg.Paths = []string{src}
	if _, err := Backup(bcfg, nil); err != nil {
		t.Fatalf("format-4 Backup: %v", err)
	}
	sess := srv.lastSession()
	if sess == nil || !sess.Finished || sess.PathFormat != chunkfmt.PathFormatSealedStream {
		t.Fatalf("expected finished format-4 session, got %+v", sess)
	}

	bt, err := time.Parse(time.RFC3339, sess.BackupTime)
	if err != nil {
		t.Fatal(err)
	}
	manifest := &chunkfmt.Manifest{
		BackupType: "host",
		BackupID:   sess.BackupID,
		BackupTime: bt,
		PathFormat: chunkfmt.PathFormatSealedStream,
	}
	for name, data := range sess.Files {
		sum := sha256.Sum256(data)
		manifest.Files = append(manifest.Files, chunkfmt.ManifestFile{
			Filename: name,
			Size:     int64(len(data)),
			CSum:     hex.EncodeToString(sum[:]),
		})
	}

	tlsSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rest := strings.TrimPrefix(r.URL.Path, "/api/reader/"+bcfg.Datastore+"/")
		if strings.HasPrefix(rest, "chunk/") {
			if data, ok := srv.chunks[strings.TrimPrefix(rest, "chunk/")]; ok {
				_, _ = w.Write(data)
				return
			}
		}
		prefix := "host/" + sess.BackupID
		if rest == prefix {
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"success": true,
				"data":    []map[string]string{{"timestamp": sess.BackupTime}},
			})
			return
		}
		snapPrefix := prefix + "/" + sess.BackupTime
		if rest == snapPrefix {
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{"success": true, "data": manifest})
			return
		}
		if strings.HasPrefix(rest, snapPrefix+"/") {
			name := strings.TrimPrefix(rest, snapPrefix+"/")
			if data, ok := sess.Files[name]; ok {
				_, _ = w.Write(data)
				return
			}
		}
		http.Error(w, "not found", http.StatusNotFound)
	}))
	defer tlsSrv.Close()

	certSum := sha256.Sum256(tlsSrv.Certificate().Raw)
	fp := hex.EncodeToString(certSum[:])
	u, _ := url.Parse(tlsSrv.URL)

	runV060 := func(args ...string) (string, error) {
		cmd := exec.Command(bin, args...)
		cmd.Env = append(os.Environ(), "EBS_AGENT_CONFIG_DIR="+t.TempDir())
		out, err := cmd.CombinedOutput()
		return string(out), err
	}

	dest := filepath.Join(t.TempDir(), "should-not-be-created")
	out, err := runV060(
		"restore",
		"-server", u.Hostname(),
		"-port", u.Port(),
		"-fingerprint", fp,
		"-token", "test-tok",
		"-datastore", bcfg.Datastore,
		"-id", sess.BackupID,
		"-time", sess.BackupTime,
		"-seal-password-file", pwFile,
		"-dest", dest,
	)
	if err == nil {
		t.Fatalf("v0.6.0 restore unexpectedly succeeded:\n%s", out)
	}
	if !strings.Contains(out, "path format 4") {
		t.Fatalf("v0.6.0 restore output did not explain path format 4 refusal:\n%s", out)
	}
	if _, statErr := os.Stat(dest); !os.IsNotExist(statErr) {
		t.Fatalf("v0.6.0 restore created or wrote to %s (stat err = %v)", dest, statErr)
	}
	t.Logf("v0.6.0 restore refused cleanly: %s", strings.TrimSpace(out))

	outList, err := runV060(
		"list",
		"-server", u.Hostname(),
		"-port", u.Port(),
		"-fingerprint", fp,
		"-token", "test-tok",
		"-datastore", bcfg.Datastore,
		"-id", sess.BackupID,
		"-time", sess.BackupTime,
		"-seal-password-file", pwFile,
	)
	if err == nil {
		t.Fatalf("v0.6.0 list unexpectedly succeeded:\n%s", outList)
	}
	if !strings.Contains(outList, "path format 4") {
		t.Fatalf("v0.6.0 list output did not explain path format 4 refusal:\n%s", outList)
	}
	t.Logf("v0.6.0 list refused cleanly: %s", strings.TrimSpace(outList))

	checkScratch := filepath.Join(t.TempDir(), "check-scratch-unused")
	outCheck, err := runV060(
		"check",
		"-server", u.Hostname(),
		"-port", u.Port(),
		"-fingerprint", fp,
		"-token", "test-tok",
		"-datastore", bcfg.Datastore,
		"-id", sess.BackupID,
		"-time", sess.BackupTime,
		"-seal-password-file", pwFile,
		"-scratch", checkScratch,
	)
	if err == nil {
		t.Fatalf("v0.6.0 check unexpectedly succeeded:\n%s", outCheck)
	}
	if !strings.Contains(outCheck, "path format 4") {
		t.Fatalf("v0.6.0 check output did not explain path format 4 refusal:\n%s", outCheck)
	}
	if _, statErr := os.Stat(checkScratch); !os.IsNotExist(statErr) {
		t.Fatalf("v0.6.0 check created or wrote to %s (stat err = %v)", checkScratch, statErr)
	}
	t.Logf("v0.6.0 check refused cleanly: %s", strings.TrimSpace(outCheck))
}
