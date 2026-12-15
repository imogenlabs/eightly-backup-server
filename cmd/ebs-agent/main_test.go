package main

import (
	"bytes"
	"flag"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"testing"

	"github.com/imogenlabs/eightly-backup-server/internal/ownerfile"
)

func TestVersionCommands(t *testing.T) {
	old := buildVersion
	buildVersion = "v-test-release"
	defer func() { buildVersion = old }()
	for _, mode := range []string{"version", "--version"} {
		var out, errout bytes.Buffer
		if code := run([]string{mode}, &out, &errout); code != 0 || !strings.Contains(out.String(), "v-test-release") || errout.Len() != 0 {
			t.Fatalf("%s: %d %q %q", mode, code, out.String(), errout.String())
		}
	}
}

func TestInterspersedFlags(t *testing.T) {
	for _, tc := range []struct {
		args, paths, volumes []string
		snapshot             bool
	}{
		{[]string{"/etc", "/home", "--volume", "myapp_db", "--snapshot"}, []string{"/etc", "/home"}, []string{"myapp_db"}, true},
		{[]string{"/etc", "--volume=db", "/home", "--snapshot=false", "--volume", "logs"}, []string{"/etc", "/home"}, []string{"db", "logs"}, false},
		{[]string{"/etc", "--", "--volume", "literal"}, []string{"/etc", "--volume", "literal"}, nil, false},
	} {
		fs := flag.NewFlagSet("backup", flag.ContinueOnError)
		var vols stringList
		fs.Var(&vols, "volume", "")
		snap := fs.Bool("snapshot", false, "")
		args, err := interspersedArgs(fs, tc.args)
		if err != nil {
			t.Fatal(err)
		}
		if err := fs.Parse(args); err != nil {
			t.Fatal(err)
		}
		if !reflect.DeepEqual(fs.Args(), tc.paths) || !reflect.DeepEqual([]string(vols), tc.volumes) || *snap != tc.snapshot {
			t.Fatalf("%v: paths %v volumes %v snapshot %v", tc.args, fs.Args(), vols, *snap)
		}
	}
}

func TestUsageCommandsAndDirectPort(t *testing.T) {
	var out, errout bytes.Buffer
	code := run(nil, &out, &errout)
	if code != 2 {
		t.Fatal(code)
	}
	for _, phrase := range []string{"ebs-agent enroll", "ebs-agent backup", "ebs-agent restore", "ebs-agent version", "-port 8007", "443"} {
		if !strings.Contains(errout.String(), phrase) {
			t.Errorf("usage missing %q", phrase)
		}
	}
}

func TestEnrollWithoutDatastoreAndPrivateServer(t *testing.T) {
	t.Setenv("EBS_AGENT_CONFIG_DIR", t.TempDir())
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/agents/enroll" {
			t.Errorf("unexpected path: %s", r.URL.Path)
		}
		w.Header().Set("Content-Type", "application/json")
		w.Write([]byte(`{"success":true,"data":{"token":"issued-api-token"}}`))
	}))
	defer server.Close()
	u, _ := url.Parse(server.URL)
	host, port, _ := net.SplitHostPort(u.Host)
	path := filepath.Join(t.TempDir(), "token")
	var out, errout bytes.Buffer
	code := run([]string{"enroll", "-server", host, "-port", port, "-token", "enrollment-token", "-out", path}, &out, &errout)
	if code != 0 {
		t.Fatalf("%d: %s", code, errout.String())
	}
	data, err := os.ReadFile(path)
	if err != nil || string(data) != "issued-api-token\n" {
		t.Fatalf("token: %s %v", data, err)
	}
	if err := ownerfile.Check(path); err != nil {
		t.Fatalf("token is not owner-only: %v", err)
	}
	if strings.Contains(out.String(), "issued-api-token") {
		t.Fatal("token leaked to output")
	}
}

func TestConnectionErrorHints(t *testing.T) {
	plain := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	defer plain.Close()
	u, _ := url.Parse(plain.URL)
	host, port, _ := net.SplitHostPort(u.Host)
	closed, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	closedPort := strconv.Itoa(closed.Addr().(*net.TCPAddr).Port)
	closed.Close()
	for _, pt := range []string{port, closedPort} {
		t.Setenv("EBS_AGENT_CONFIG_DIR", t.TempDir())
		var out, errout bytes.Buffer
		code := run([]string{"enroll", "-server", host, "-port", pt, "-token", "test", "-out", filepath.Join(t.TempDir(), "token")}, &out, &errout)
		if code != 1 || !strings.Contains(errout.String(), "-port 8007") || !strings.Contains(errout.String(), "HTTPS") || strings.Count(errout.String(), "\n") != 1 {
			t.Fatalf("want one-line connection help: %d %q", code, errout.String())
		}
	}
}

func TestEnrollRequiredFlags(t *testing.T) {
	for _, args := range [][]string{{"enroll", "-token", "test", "-out", "file"}, {"enroll", "-server", "host", "-out", "file"}, {"enroll", "-server", "host", "-token", "test"}} {
		var out, errout bytes.Buffer
		if run(args, &out, &errout) != 2 || strings.Contains(errout.String(), "-datastore are required") {
			t.Fatalf("validation: %v %s", args, errout.String())
		}
	}
}

func TestSealFlagsAccepted(t *testing.T) {
	// Supplying the new sealing flags must parse cleanly without "flag provided but not defined".
	var out, errout bytes.Buffer
	code := run([]string{
		"backup", "-server", "host", "-datastore", "main",
		"-seal", "-seal-password-file", "/tmp/pw", "-seal-recovery-key", "/tmp/rk", "-seal-config", "/tmp/seal.json",
	}, &out, &errout)
	if code != 2 || !strings.Contains(errout.String(), "backup needs at least one PATH or -volume") {
		t.Fatalf("seal flags rejected: code=%d stderr=%q", code, errout.String())
	}
}
