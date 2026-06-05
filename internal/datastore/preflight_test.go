package datastore

import "testing"

func boolp(b bool) *bool { return &b }

func TestBuildWarnings(t *testing.T) {
	ssd, hdd := boolp(false), boolp(true)

	cases := []struct {
		name     string
		fstype   string
		network  bool
		rot      *bool
		freeGB   float64
		wantN    int
		wantWarn bool // expect at least one level=="warning"
	}{
		{"local SSD ample", "ext4", false, ssd, 500, 0, false},
		{"local SSD unknown-rot", "xfs", false, nil, 500, 0, false},
		{"local HDD ample", "ext4", false, hdd, 500, 1, false}, // info only
		{"network share", "nfs4", true, ssd, 500, 1, true},
		{"network + HDD", "cifs", true, hdd, 500, 2, true},
		{"low space", "ext4", false, ssd, 4, 1, true},
		{"network + HDD + low space", "nfs", true, hdd, 2, 3, true},
	}

	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			ws := buildWarnings(c.fstype, c.network, c.rot, c.freeGB)
			if len(ws) != c.wantN {
				t.Fatalf("got %d warnings, want %d: %+v", len(ws), c.wantN, ws)
			}
			hasWarn := false
			for _, w := range ws {
				if w.Level != "warning" && w.Level != "info" {
					t.Errorf("bad level %q", w.Level)
				}
				if w.Level == "warning" {
					hasWarn = true
				}
			}
			if hasWarn != c.wantWarn {
				t.Errorf("hasWarning=%v want %v", hasWarn, c.wantWarn)
			}
		})
	}
}

func TestNetworkFSDetection(t *testing.T) {
	for _, fs := range []string{"nfs", "nfs4", "cifs", "smb3", "ceph", "fuse.sshfs"} {
		if !networkFS[fs] && fs[:4] != "fuse" {
			t.Errorf("%s should be treated as network", fs)
		}
	}
	if networkFS["ext4"] || networkFS["xfs"] || networkFS["zfs"] {
		t.Error("local filesystems must not be network")
	}
}

func TestFtoa(t *testing.T) {
	for in, want := range map[float64]string{56.5: "56.5", 4: "4.0", 0: "0.0", 9.96: "10.0"} {
		if got := ftoa(in); got != want {
			t.Errorf("ftoa(%v)=%q want %q", in, got, want)
		}
	}
}
