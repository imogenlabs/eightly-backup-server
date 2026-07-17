package config

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// Override basePath for tests by creating stores directly with custom file paths.
func testStore[T named](t *testing.T, filename string) *Store[T] {
	t.Helper()
	dir := t.TempDir()
	s := &Store[T]{filePath: filepath.Join(dir, filename)}
	if err := s.load(); err != nil {
		t.Fatal(err)
	}
	return s
}

func TestRemoteCRUD(t *testing.T) {
	s := testStore[Remote](t, "remotes.json")

	// Create
	r := Remote{
		Name:         "backup-target",
		Host:         "192.168.1.100",
		Port:         8007,
		AuthID:       "root@local",
		Fingerprint:  "aa:bb:cc",
		Comment:      "test remote",
		AllowPrivate: true, // LAN remote: opt out of the SSRF egress guard
		CreatedAt:    time.Now().UTC(),
	}
	created, err := s.Create(r)
	if err != nil {
		t.Fatal(err)
	}
	if created.Name != "backup-target" {
		t.Fatalf("expected backup-target, got %s", created.Name)
	}

	// List
	list := s.List()
	if len(list) != 1 {
		t.Fatalf("expected 1 item, got %d", len(list))
	}

	// Get
	got := s.Get("backup-target")
	if got == nil {
		t.Fatal("expected to find remote")
	}
	if got.Host != "192.168.1.100" {
		t.Fatalf("expected host 192.168.1.100, got %s", got.Host)
	}

	// Get nonexistent
	if s.Get("nope") != nil {
		t.Fatal("expected nil for nonexistent remote")
	}

	// Delete
	if err := s.Delete("backup-target"); err != nil {
		t.Fatal(err)
	}
	if len(s.List()) != 0 {
		t.Fatal("expected empty after delete")
	}
}

func TestTrafficRuleCRUD(t *testing.T) {
	s := testStore[TrafficRule](t, "traffic.json")

	rule := TrafficRule{
		Name:      "limit-night",
		RateIn:    "10mbps",
		RateOut:   "5mbps",
		Network:   "192.168.1.0/24",
		Timeframe: "22:00-06:00",
		Comment:   "night rate limit",
		CreatedAt: time.Now().UTC(),
	}
	_, err := s.Create(rule)
	if err != nil {
		t.Fatal(err)
	}
	if len(s.List()) != 1 {
		t.Fatal("expected 1 rule")
	}

	got := s.Get("limit-night")
	if got == nil {
		t.Fatal("expected to find rule")
	}
	if got.RateIn != "10mbps" {
		t.Fatalf("expected 10mbps, got %s", got.RateIn)
	}

	if err := s.Delete("limit-night"); err != nil {
		t.Fatal(err)
	}
	if len(s.List()) != 0 {
		t.Fatal("expected 0 after delete")
	}
}

func TestNotificationCRUD(t *testing.T) {
	s := testStore[Notification](t, "notifications.json")

	notif := Notification{
		Name:         "email-alert",
		Type:         "smtp",
		Endpoint:     "smtp://mail.example.com",
		Comment:      "email notifications",
		Enabled:      true,
		AllowPrivate: true, // test host may not resolve: skip the egress guard
		CreatedAt:    time.Now().UTC(),
	}
	_, err := s.Create(notif)
	if err != nil {
		t.Fatal(err)
	}

	got := s.Get("email-alert")
	if got == nil {
		t.Fatal("expected to find notification")
	}
	if !got.Enabled {
		t.Fatal("expected enabled to be true")
	}

	// Update
	updated := *got
	updated.Enabled = false
	result, err := s.Update("email-alert", updated)
	if err != nil {
		t.Fatal(err)
	}
	if result.Enabled {
		t.Fatal("expected enabled to be false after update")
	}

	if err := s.Delete("email-alert"); err != nil {
		t.Fatal(err)
	}
}

func TestDuplicateNameRejection(t *testing.T) {
	s := testStore[Remote](t, "remotes.json")

	r := Remote{
		Name:         "target",
		Host:         "10.0.0.1",
		AllowPrivate: true,
		CreatedAt:    time.Now().UTC(),
	}
	_, err := s.Create(r)
	if err != nil {
		t.Fatal(err)
	}

	_, err = s.Create(r)
	if err == nil {
		t.Fatal("expected error for duplicate name")
	}
}

func TestInvalidName(t *testing.T) {
	s := testStore[Remote](t, "remotes.json")

	cases := []string{"", "-bad", "_bad", "has space", "has/slash", ".dot"}
	for _, name := range cases {
		r := Remote{Name: name, Host: "x", AllowPrivate: true, CreatedAt: time.Now().UTC()}
		_, err := s.Create(r)
		if err == nil {
			t.Fatalf("expected error for invalid name %q", name)
		}
	}
}

func TestValidNames(t *testing.T) {
	s := testStore[Remote](t, "remotes.json")

	cases := []string{"a", "A1", "test-remote", "backup_01", "My2Server"}
	for _, name := range cases {
		r := Remote{Name: name, Host: "x", AllowPrivate: true, CreatedAt: time.Now().UTC()}
		_, err := s.Create(r)
		if err != nil {
			t.Fatalf("expected valid name %q to succeed: %v", name, err)
		}
	}
}

func TestDeleteNonexistent(t *testing.T) {
	s := testStore[Remote](t, "remotes.json")
	err := s.Delete("nonexistent")
	if err == nil {
		t.Fatal("expected error for deleting nonexistent item")
	}
}

func TestUpdateNonexistent(t *testing.T) {
	s := testStore[Remote](t, "remotes.json")
	_, err := s.Update("nonexistent", Remote{Name: "nonexistent"})
	if err == nil {
		t.Fatal("expected error for updating nonexistent item")
	}
}

func TestPersistence(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "remotes.json")

	// Create a store and add data
	s1 := &Store[Remote]{filePath: path}
	s1.load()
	s1.Create(Remote{Name: "server1", Host: "10.0.0.1", AllowPrivate: true, CreatedAt: time.Now().UTC()})
	s1.Create(Remote{Name: "server2", Host: "10.0.0.2", AllowPrivate: true, CreatedAt: time.Now().UTC()})

	// Create a new store from the same file
	s2 := &Store[Remote]{filePath: path}
	if err := s2.load(); err != nil {
		t.Fatal(err)
	}

	list := s2.List()
	if len(list) != 2 {
		t.Fatalf("expected 2 items after reload, got %d", len(list))
	}

	got := s2.Get("server1")
	if got == nil {
		t.Fatal("expected to find server1 after reload")
	}
	if got.Host != "10.0.0.1" {
		t.Fatalf("expected 10.0.0.1, got %s", got.Host)
	}
}

func TestLoadEmptyFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "empty.json")
	os.WriteFile(path, []byte(""), 0600)

	s := &Store[Remote]{filePath: path}
	if err := s.load(); err != nil {
		t.Fatal(err)
	}
	if len(s.List()) != 0 {
		t.Fatal("expected empty list from empty file")
	}
}

func TestLoadCorruptFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "corrupt.json")
	os.WriteFile(path, []byte("{{{not json"), 0600)

	s := &Store[Remote]{filePath: path}
	err := s.load()
	if err == nil {
		t.Fatal("expected error for corrupt JSON")
	}
}

func TestAPITokenCRUD(t *testing.T) {
	s := testStore[APIToken](t, "tokens.json")

	token := APIToken{
		Name:      "ci-token",
		UserID:    "user-1",
		TokenID:   "tok-abc",
		Expire:    "2027-01-01",
		Comment:   "CI pipeline",
		Enabled:   true,
		CreatedAt: time.Now().UTC(),
	}
	_, err := s.Create(token)
	if err != nil {
		t.Fatal(err)
	}

	got := s.Get("ci-token")
	if got == nil {
		t.Fatal("expected to find token")
	}
	if got.TokenID != "tok-abc" {
		t.Fatalf("expected tok-abc, got %s", got.TokenID)
	}

	if err := s.Delete("ci-token"); err != nil {
		t.Fatal(err)
	}
}

func TestPermissionCRUD(t *testing.T) {
	s := testStore[Permission](t, "perms.json")

	perm := Permission{
		Name:      "ds-read",
		Path:      "/datastore/backups",
		UGID:      "user@local",
		Role:      "DatastoreReader",
		Propagate: true,
		CreatedAt: time.Now().UTC(),
	}
	_, err := s.Create(perm)
	if err != nil {
		t.Fatal(err)
	}

	got := s.Get("ds-read")
	if got == nil {
		t.Fatal("expected to find permission")
	}
	if got.Role != "DatastoreReader" {
		t.Fatalf("expected DatastoreReader, got %s", got.Role)
	}

	if err := s.Delete("ds-read"); err != nil {
		t.Fatal(err)
	}
}

func TestUpdate(t *testing.T) {
	s := testStore[Remote](t, "remotes.json")

	r := Remote{Name: "server", Host: "10.0.0.1", Port: 8007, AllowPrivate: true, CreatedAt: time.Now().UTC()}
	s.Create(r)

	updated := Remote{Name: "server", Host: "10.0.0.2", Port: 9007, AllowPrivate: true, CreatedAt: r.CreatedAt}
	result, err := s.Update("server", updated)
	if err != nil {
		t.Fatal(err)
	}
	if result.Host != "10.0.0.2" {
		t.Fatalf("expected 10.0.0.2, got %s", result.Host)
	}
	if result.Port != 9007 {
		t.Fatalf("expected 9007, got %d", result.Port)
	}
}

func TestListReturnsCopy(t *testing.T) {
	s := testStore[Remote](t, "remotes.json")
	s.Create(Remote{Name: "server", Host: "10.0.0.1", AllowPrivate: true, CreatedAt: time.Now().UTC()})

	list := s.List()
	list[0].Host = "modified"

	got := s.Get("server")
	if got.Host == "modified" {
		t.Fatal("List should return a copy, not a reference to internal state")
	}
}

func TestGetReturnsCopy(t *testing.T) {
	s := testStore[Remote](t, "remotes.json")
	s.Create(Remote{Name: "server", Host: "10.0.0.1", AllowPrivate: true, CreatedAt: time.Now().UTC()})

	got := s.Get("server")
	got.Host = "modified"

	got2 := s.Get("server")
	if got2.Host == "modified" {
		t.Fatal("Get should return a copy, not a reference to internal state")
	}
}

// TestStoreRecoversFromBackupAfterCrash simulates a crash inside the
// AtomicWriteJSON rename window: the live path is absent while the good config
// survives only in the .bak sidecar. The loader must recover those items from
// .bak — NOT silently re-initialize an empty store, which would let the next
// save overwrite .bak and destroy the last good copy (EBS-114).
//
// Sabotage check: revert ReadJSONWithRecovery so load() falls back to the
// missing-path "init empty" branch and this test goes RED.
func TestStoreRecoversFromBackupAfterCrash(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "traffic.json")

	rules := []TrafficRule{{
		Name:      "survivor",
		RateIn:    "10mbps",
		Comment:   "must survive a mid-rename crash",
		CreatedAt: time.Now().UTC(),
	}}
	body, err := json.MarshalIndent(rules, "", "  ")
	if err != nil {
		t.Fatal(err)
	}

	// Reproduce the on-disk state a crash leaves between the two renames:
	// live path renamed away to .bak, .tmp not yet renamed into place.
	if err := os.WriteFile(path+".bak", body, 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("precondition: live path must be absent, stat err=%v", err)
	}

	s := &Store[TrafficRule]{filePath: path}
	if err := s.load(); err != nil {
		t.Fatalf("load after crash must recover, got error: %v", err)
	}

	list := s.List()
	if len(list) != 1 {
		t.Fatalf("expected 1 recovered rule, got %d (store re-initialized empty over a recoverable backup — EBS-114 regression)", len(list))
	}
	if list[0].Name != "survivor" || list[0].RateIn != "10mbps" {
		t.Fatalf("recovered wrong data: %+v", list[0])
	}

	// Recovery must promote .bak back to the live path so the next save no
	// longer overwrites the surviving backup.
	if _, err := os.Stat(path); err != nil {
		t.Fatalf("expected live path restored after recovery, stat err=%v", err)
	}
}

// tempRemoteStore builds a Remote store backed by a throwaway file. Matches the
// inline &Store[Remote]{filePath: ...} construction used elsewhere in this file
// (basePath is a const, so NewManager cannot be redirected).
func tempRemoteStore(t *testing.T) *Store[Remote] {
	t.Helper()
	return &Store[Remote]{filePath: filepath.Join(t.TempDir(), "remotes.json")}
}

// EBS-146. Create validated the name; Update did not. Since the item carries
// its own name, Update can rename — so it could write a name Create would have
// refused outright.
//
// SABOTAGE: delete the validName check in Update -> RED.
func TestUpdateRejectsInvalidName(t *testing.T) {
	s := tempRemoteStore(t)
	if _, err := s.Create(Remote{Name: "good", Host: "example.com", Port: 8007}); err != nil {
		t.Fatalf("seed: %v", err)
	}

	for _, bad := range []string{"", "-bad", "_bad", "has space", "has/slash", "../evil"} {
		if _, err := s.Update("good", Remote{Name: bad, Host: "example.com", Port: 8007}); err == nil {
			t.Fatalf("Update accepted invalid name %q", bad)
		}
	}

	// The original must survive every rejected rename.
	if got := s.Get("good"); got == nil {
		t.Fatal("original entry was lost by a rejected rename")
	}
}

// EBS-146. A rename onto an existing name produced two entries sharing a name,
// which Get resolves first-match — silently shadowing one of them.
func TestUpdateRejectsRenameOntoExistingName(t *testing.T) {
	s := tempRemoteStore(t)
	// Same host, different ports: Remote.validate() resolves Host via netguard,
	// so the host must actually resolve. Ports tell the two entries apart.
	if _, err := s.Create(Remote{Name: "alpha", Host: "example.com", Port: 8001}); err != nil {
		t.Fatalf("seed alpha: %v", err)
	}
	if _, err := s.Create(Remote{Name: "beta", Host: "example.com", Port: 8002}); err != nil {
		t.Fatalf("seed beta: %v", err)
	}

	if _, err := s.Update("beta", Remote{Name: "alpha", Host: "example.com", Port: 8002}); err == nil {
		t.Fatal("Update renamed beta onto the existing name alpha")
	}

	// Both must still be present and distinct.
	if len(s.List()) != 2 {
		t.Fatalf("expected 2 entries after rejected rename, got %d", len(s.List()))
	}
	if a := s.Get("alpha"); a == nil || a.Port != 8001 {
		t.Fatalf("alpha was clobbered: %+v", a)
	}
}

// EBS-146. A legitimate rename must still work — the guards above must not
// over-reject.
func TestUpdateAllowsLegitimateRename(t *testing.T) {
	s := tempRemoteStore(t)
	if _, err := s.Create(Remote{Name: "oldname", Host: "example.com", Port: 8007}); err != nil {
		t.Fatalf("seed: %v", err)
	}
	if _, err := s.Update("oldname", Remote{Name: "newname", Host: "example.com", Port: 8007}); err != nil {
		t.Fatalf("legitimate rename rejected: %v", err)
	}
	if s.Get("newname") == nil {
		t.Fatal("renamed entry not found under its new name")
	}
	if s.Get("oldname") != nil {
		t.Fatal("entry still present under its old name")
	}
}
