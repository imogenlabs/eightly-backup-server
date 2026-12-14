package scheduler

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/klauspost/compress/zstd"

	bkp "github.com/imogenlabs/eightly-backup-server/internal/backup"
	"github.com/imogenlabs/eightly-backup-server/internal/chunkfmt"
	ds "github.com/imogenlabs/eightly-backup-server/internal/datastore"
	"github.com/imogenlabs/eightly-backup-server/internal/tasks"
)

type fakeActive struct {
	dirs []string
}

func (f fakeActive) ActiveSnapDirs() []string             { return f.dirs }
func (f fakeActive) OldestActiveStart() (time.Time, bool) { return time.Time{}, false }

func encodeRecoveryIndexName(rel string) string {
	r := strings.NewReplacer("%", "%25", "_", "%5F", "/", "__")
	return r.Replace(rel) + ".didx"
}

func encodeRecoveryMeta(t *testing.T, files map[string][]byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw, err := zstd.NewWriter(&buf)
	if err != nil {
		t.Fatal(err)
	}
	enc := json.NewEncoder(zw)
	if err := enc.Encode(map[string]any{"v": 1, "os": "linux"}); err != nil {
		t.Fatal(err)
	}
	dirs := map[string]bool{}
	var rels []string
	for rel := range files {
		rels = append(rels, rel)
		for d := filepath.ToSlash(filepath.Dir(rel)); d != "." && d != ""; d = filepath.ToSlash(filepath.Dir(d)) {
			dirs[d] = true
		}
	}
	var dirList []string
	for d := range dirs {
		dirList = append(dirList, d)
	}
	sort.Strings(dirList)
	sort.Strings(rels)
	for _, d := range dirList {
		if err := enc.Encode(map[string]any{"p": d, "k": "d", "m": uint32(0o755)}); err != nil {
			t.Fatal(err)
		}
	}
	for _, rel := range rels {
		if err := enc.Encode(map[string]any{"p": rel, "k": "f", "m": uint32(0o644)}); err != nil {
			t.Fatal(err)
		}
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

// addSignedBackup writes one encrypted, signed host backup into storePath and
// returns its snapshot directory and a map of rel path -> chunk digest.
func addSignedBackup(t *testing.T, storePath, backupID, backupTime string, files map[string][]byte) (string, map[string]string) {
	t.Helper()
	t.Cleanup(func() { bkp.CloseAllChunkIndexes() })
	mk, err := chunkfmt.LoadOrCreateMasterKey(storePath)
	if err != nil {
		t.Fatalf("LoadOrCreateMasterKey: %v", err)
	}
	cs := bkp.NewChunkStore(storePath)
	cs.SetEncryptionKey(mk.EncryptionKey())
	if !cs.IsInitialized() {
		if err := cs.Init(); err != nil {
			t.Fatalf("cs.Init: %v", err)
		}
	}
	snapDir := filepath.Join(storePath, "host", backupID, backupTime)
	if err := os.MkdirAll(snapDir, 0o700); err != nil {
		t.Fatal(err)
	}
	digests := make(map[string]string, len(files))
	var mfiles []chunkfmt.ManifestFile
	var rels []string
	for rel := range files {
		rels = append(rels, rel)
	}
	sort.Strings(rels)
	for _, rel := range rels {
		data := files[rel]
		sum := sha256.Sum256(data)
		dig := hex.EncodeToString(sum[:])
		if _, err := cs.PutChunk(dig, data); err != nil {
			t.Fatalf("PutChunk: %v", err)
		}
		digests[rel] = dig
		var idx bytes.Buffer
		if err := chunkfmt.WriteDynamicIndex(&idx, []chunkfmt.DynamicEntry{{EndOffset: uint64(len(data)), Digest: sum}}); err != nil {
			t.Fatal(err)
		}
		idxName := encodeRecoveryIndexName(rel)
		if err := os.WriteFile(filepath.Join(snapDir, idxName), idx.Bytes(), 0o600); err != nil {
			t.Fatal(err)
		}
		isum := sha256.Sum256(idx.Bytes())
		mfiles = append(mfiles, chunkfmt.ManifestFile{
			Filename: idxName,
			Size:     int64(idx.Len()),
			CSum:     hex.EncodeToString(isum[:]),
		})
	}
	metaBlob := encodeRecoveryMeta(t, files)
	if err := os.WriteFile(filepath.Join(snapDir, "ebs-meta-0001.blob"), metaBlob, 0o600); err != nil {
		t.Fatal(err)
	}
	msum := sha256.Sum256(metaBlob)
	mfiles = append(mfiles, chunkfmt.ManifestFile{
		Filename: "ebs-meta-0001.blob",
		Size:     int64(len(metaBlob)),
		CSum:     hex.EncodeToString(msum[:]),
	})

	bt, err := time.Parse(time.RFC3339, backupTime)
	if err != nil {
		t.Fatal(err)
	}
	m := &chunkfmt.Manifest{
		BackupType: "host",
		BackupID:   backupID,
		BackupTime: bt,
		CreatedAt:  bt,
		Files:      mfiles,
		ChunkCount: int64(len(files)),
		Encrypted:  true,
		PathFormat: chunkfmt.PathFormatEscaped,
	}
	if err := chunkfmt.SignManifestStruct(m, mk.HMACKey()); err != nil {
		t.Fatal(err)
	}
	if err := chunkfmt.WriteManifest(snapDir, m); err != nil {
		t.Fatal(err)
	}
	return snapDir, digests
}

func TestRecoveryCheckDueNotDueAndReadsNothingWhenNotDue(t *testing.T) {
	s := New(nil, nil, nil)
	store := newStore(t)
	store.Name = t.Name()
	now := time.Now()

	if !s.recoveryCheckDueFor(store, now) {
		t.Fatal("a store that has never had a recovery check must be due")
	}

	// A run counts toward the schedule only when it checked a backup.
	addSignedBackup(t, store.Path, "laptop", "2026-05-02T10:00:00Z", map[string][]byte{"docs/a.txt": []byte("hello")})
	s.runRecoveryCheck(store)
	if s.recoveryCheckDueFor(store, now.Add(24*time.Hour)) {
		t.Fatal("default weekly recovery check should not be due after 1 day")
	}
	if !s.recoveryCheckDueFor(store, now.Add(8*24*time.Hour)) {
		t.Fatal("default weekly recovery check must be due after 8 days")
	}

	// Daily override is due after 25 hours.
	daily := store
	daily.RecoveryCheck = "daily"
	if !s.recoveryCheckDueFor(daily, now.Add(25*time.Hour)) {
		t.Fatal("daily recovery check must be due after 25 hours")
	}

	// When not due, maybeRecoveryCheck must not read or recreate the store.
	away := store.Path + ".away"
	if err := os.Rename(store.Path, away); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.Rename(away, store.Path) })
	s.maybeRecoveryCheck(store, now.Add(time.Hour))
	if _, err := os.Stat(store.Path); !os.IsNotExist(err) {
		t.Fatalf("maybeRecoveryCheck touched datastore when not due: %v", err)
	}
}

func TestRecoveryCheckTurnedOff(t *testing.T) {
	s := New(nil, nil, nil)
	store := newStore(t)
	store.Name = t.Name()
	store.RecoveryCheck = ds.RecoveryCheckOff

	if s.recoveryCheckDueFor(store, time.Now()) {
		t.Fatal("a store with recovery_check=off must never be due")
	}
	// Must not even read the datastore folder when off.
	away := store.Path + ".away"
	if err := os.Rename(store.Path, away); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.Rename(away, store.Path) })
	s.maybeRecoveryCheck(store, time.Now())
	if _, err := os.Stat(store.Path); !os.IsNotExist(err) {
		t.Fatalf("recovery_check=off touched datastore: %v", err)
	}
}

func TestRecoveryCheckRestartDoesNotReRun(t *testing.T) {
	store := newStore(t)
	store.Name = t.Name()
	s1 := New(nil, nil, nil)
	now := time.Now()
	// A run counts toward the schedule only when it checked a backup.
	addSignedBackup(t, store.Path, "laptop", "2026-05-02T10:00:00Z", map[string][]byte{"docs/a.txt": []byte("hello")})
	s1.runRecoveryCheck(store)

	// Brand-new Scheduler instance simulates a server restart.
	s2 := New(nil, nil, nil)
	if s2.recoveryCheckDueFor(store, now.Add(time.Hour)) {
		t.Fatal("after restart, recovery check should not be due within the same week")
	}
	if !s2.recoveryCheckDueFor(store, now.Add(8*24*time.Hour)) {
		t.Fatal("after restart, recovery check must come due after a week")
	}
}

func TestRecoveryCheckGoodBackupRecordsCheckAndTask(t *testing.T) {
	s, store, alerts := newJobFixture(t, t.Name())
	addSignedBackup(t, store.Path, "laptop", "2026-05-01T10:00:00Z", map[string][]byte{
		"docs/old.txt": []byte("older backup"),
	})
	addSignedBackup(t, store.Path, "laptop", "2026-05-02T10:00:00Z", map[string][]byte{
		"docs/a.txt": []byte("hello world"),
		"docs/b.txt": []byte("second file"),
	})

	s.runRecoveryCheck(store)

	checks, err := bkp.ListChecks(store.Path, "host", "laptop")
	if err != nil {
		t.Fatalf("ListChecks: %v", err)
	}
	if len(checks) != 1 {
		t.Fatalf("got %d check records, want 1 (newest backup only)", len(checks))
	}
	got := checks[0]
	if got.Kind != bkp.CheckKindRecovery || got.Reporter != "server" || got.Outcome != bkp.CheckOutcomeAllCameBack {
		t.Fatalf("record = %+v, want recovery/server/all_came_back", got)
	}
	if got.BackupTime != "2026-05-02T10:00:00Z" {
		t.Fatalf("checked %q, want newest 2026-05-02T10:00:00Z", got.BackupTime)
	}
	if got.FilesChecked != 2 || got.FilesTotal != 2 || got.BytesChecked != int64(len("hello world")+len("second file")) {
		t.Fatalf("counts = %+v", got)
	}
	if got.Summary == "" {
		t.Fatal("expected non-empty summary")
	}
	if a := alerts(); len(a) != 0 {
		t.Fatalf("good recovery check sent alert: %v", a)
	}

	tk := taskFor(t, store.Name, "recovery-check")
	if tk.Status != tasks.StatusDone {
		t.Fatalf("task status = %q, want done", tk.Status)
	}
}

func TestRecoveryCheckFailedAlertsOnceAndCapsPaths(t *testing.T) {
	s, store, alerts := newJobFixture(t, t.Name())
	files := map[string][]byte{}
	for i := 1; i <= 12; i++ {
		files[fmt.Sprintf("data/file-%02d.txt", i)] = []byte(fmt.Sprintf("unique content %02d", i))
	}
	_, digests := addSignedBackup(t, store.Path, "web01", "2026-05-03T12:00:00Z", files)

	// Corrupt all 12 chunks so every file fails dry-run restore.
	for _, dig := range digests {
		p := filepath.Join(store.Path, ".chunks", dig[:4], dig)
		data, err := os.ReadFile(p)
		if err != nil {
			t.Fatal(err)
		}
		data[len(data)-1] ^= 0xff
		if err := os.WriteFile(p, data, 0o600); err != nil {
			t.Fatal(err)
		}
	}

	s.runRecoveryCheck(store)

	checks, err := bkp.ListChecks(store.Path, "host", "web01")
	if err != nil || len(checks) != 1 {
		t.Fatalf("ListChecks: %d %v", len(checks), err)
	}
	if checks[0].Outcome != bkp.CheckOutcomeFailed || checks[0].FailedCount != 12 {
		t.Fatalf("record = %+v, want failed with 12 failures", checks[0])
	}

	gotAlerts := alerts()
	if len(gotAlerts) != 1 {
		t.Fatalf("want 1 alert, got %d: %v", len(gotAlerts), gotAlerts)
	}
	body := gotAlerts[0]
	if !strings.Contains(body, "Test restore failed: host/web01") {
		t.Errorf("alert missing subject: %s", body)
	}
	if !strings.Contains(body, store.Name) || !strings.Contains(body, "2026-05-03T12:00:00Z") {
		t.Errorf("alert missing datastore or backup time: %s", body)
	}
	// Body must list up to 10 failed paths, not all 12.
	if !strings.Contains(body, "data/file-01.txt") || !strings.Contains(body, "data/file-10.txt") {
		t.Errorf("alert missing expected failed paths: %s", body)
	}
	if strings.Contains(body, "data/file-11.txt") || strings.Contains(body, "data/file-12.txt") {
		t.Errorf("alert listed more than 10 failed paths: %s", body)
	}

	// Second run on the same backup & outcome must not alert again.
	s.runRecoveryCheck(store)
	if got := alerts(); len(got) != 1 {
		t.Fatalf("re-alerted on same backup and outcome: got %d alerts", len(got))
	}

	// Even after a server restart (new Scheduler instance), same backup & outcome
	// must not alert again.
	s2 := New(nil, s.cfgMgr, nil)
	s2.runRecoveryCheck(store)
	if got := alerts(); len(got) != 1 {
		t.Fatalf("re-alerted after restart on same backup and outcome: got %d alerts", len(got))
	}
}

func TestRecoveryCheckSkipsBackupInProgress(t *testing.T) {
	s, store, alerts := newJobFixture(t, t.Name())
	snapDir, _ := addSignedBackup(t, store.Path, "busy-host", "2026-05-04T10:00:00Z", map[string][]byte{
		"a.txt": []byte("in progress"),
	})
	s.active = fakeActive{dirs: []string{snapDir}}

	s.runRecoveryCheck(store)

	checks, err := bkp.ListChecks(store.Path, "host", "busy-host")
	if err != nil {
		t.Fatal(err)
	}
	if len(checks) != 0 {
		t.Fatalf("in-progress backup should be skipped, got %d checks: %+v", len(checks), checks)
	}
	if a := alerts(); len(a) != 0 {
		t.Fatalf("skipped backup alerted: %v", a)
	}
}

func TestRecoveryCheckSealedManifestGivesCouldNotCheck(t *testing.T) {
	s, store, alerts := newJobFixture(t, t.Name())
	if err := bkp.NewChunkStore(store.Path).Init(); err != nil {
		t.Fatal(err)
	}
	if _, err := chunkfmt.LoadOrCreateMasterKey(store.Path); err != nil {
		t.Fatal(err)
	}
	snapDir := filepath.Join(store.Path, "host", "sealed-host", "2026-05-05T10:00:00Z")
	if err := os.MkdirAll(snapDir, 0o700); err != nil {
		t.Fatal(err)
	}
	m := &chunkfmt.Manifest{
		BackupType: "host",
		BackupID:   "sealed-host",
		BackupTime: time.Date(2026, 5, 5, 10, 0, 0, 0, time.UTC),
		CreatedAt:  time.Date(2026, 5, 5, 10, 0, 0, 0, time.UTC),
		PathFormat: 3, // sealed
		Encrypted:  true,
	}
	if err := chunkfmt.WriteManifest(snapDir, m); err != nil {
		t.Fatal(err)
	}

	s.runRecoveryCheck(store)

	checks, err := bkp.ListChecks(store.Path, "host", "sealed-host")
	if err != nil {
		t.Fatal(err)
	}
	if len(checks) != 1 {
		t.Fatalf("got %d checks, want 1", len(checks))
	}
	got := checks[0]
	if got.Outcome != bkp.CheckOutcomeCouldNotCheck {
		t.Fatalf("outcome = %q, want could_not_check", got.Outcome)
	}
	if got.Summary == "" {
		t.Fatal("expected plain reason in summary")
	}
	if len(got.FailedPaths) != 0 {
		t.Fatalf("sealed backup must never record failed_paths: %v", got.FailedPaths)
	}
	if a := alerts(); len(a) != 0 {
		t.Fatalf("could_not_check must never alert: %v", a)
	}
}

func TestRecoveryCheckNoMasterKeyGivesCouldNotCheck(t *testing.T) {
	s, store, alerts := newJobFixture(t, t.Name())
	if err := bkp.NewChunkStore(store.Path).Init(); err != nil {
		t.Fatal(err)
	}
	snapDir := filepath.Join(store.Path, "host", "nokey-host", "2026-05-06T10:00:00Z")
	if err := os.MkdirAll(snapDir, 0o700); err != nil {
		t.Fatal(err)
	}
	m := &chunkfmt.Manifest{
		BackupType: "host",
		BackupID:   "nokey-host",
		BackupTime: time.Date(2026, 5, 6, 10, 0, 0, 0, time.UTC),
		CreatedAt:  time.Date(2026, 5, 6, 10, 0, 0, 0, time.UTC),
		PathFormat: chunkfmt.PathFormatEscaped,
	}
	if err := chunkfmt.WriteManifest(snapDir, m); err != nil {
		t.Fatal(err)
	}

	s.runRecoveryCheck(store)

	if chunkfmt.MasterKeyExists(store.Path) {
		t.Fatal("recovery check must never create a master key on disk")
	}
	checks, err := bkp.ListChecks(store.Path, "host", "nokey-host")
	if err != nil || len(checks) != 1 {
		t.Fatalf("ListChecks: %d %v", len(checks), err)
	}
	if checks[0].Outcome != bkp.CheckOutcomeCouldNotCheck {
		t.Fatalf("outcome = %q, want could_not_check", checks[0].Outcome)
	}
	if a := alerts(); len(a) != 0 {
		t.Fatalf("could_not_check must never alert: %v", a)
	}
}

// A run that found no backup to check (a brand-new datastore) must not count
// as this week's test restore: the first backup that arrives is checked on the
// next tick, not a week later.
func TestRecoveryCheckEmptyRunStaysDue(t *testing.T) {
	store := newStore(t)
	store.Name = t.Name()
	s1 := New(nil, nil, nil)
	now := time.Now()
	s1.runRecoveryCheck(store)

	if !s1.recoveryCheckDueFor(store, now.Add(time.Hour)) {
		t.Fatal("a run with no backup to check must leave the check due")
	}
	// The same after a restart, which reads the saved state.
	s2 := New(nil, nil, nil)
	if !s2.recoveryCheckDueFor(store, now.Add(time.Hour)) {
		t.Fatal("after restart, a run with no backup to check must leave the check due")
	}
}

// A run that found nothing to check is retried after a short gap, not on every
// one-minute tick: an empty or unreadable datastore is not rescanned each minute.
func TestRecoveryCheckEmptyRunWaitsAGapBeforeRetrying(t *testing.T) {
	store := newStore(t)
	store.Name = t.Name()
	s := New(nil, nil, nil)
	now := time.Now()
	s.runRecoveryCheck(store)

	if s.recoveryCheckDueFor(store, now.Add(time.Minute)) {
		t.Fatal("an empty run must not be retried on the next tick")
	}
	if !s.recoveryCheckDueFor(store, now.Add(recoveryCheckEmptyRetry+time.Minute)) {
		t.Fatal("an empty run must be retried once the gap has passed")
	}
}
