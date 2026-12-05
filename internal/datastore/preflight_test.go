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
			ws := buildWarnings(c.fstype, c.network, false, c.rot, c.freeGB)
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

const (
	mergerfsLine = "This path is on a disk array (mergerfs). A cleanup or scheduled check that finds nothing changed since the last one finishes without reading the drives. They still read the drives after a backup, after a restart, once the last full pass is a week old, and when a backup reaches its re-check age."
	shfsLine     = "This path is on an Unraid array share."
)

func networkLine(fstype string) string {
	return "This path is on a network share (" + fstype + "). The chunk store performs poorly and can be unreliable over the network — a local disk is strongly recommended."
}

// A disk array is local disks behind one mount: it is named as an array and
// never called a network share. Every other file system is judged as before.
func TestPreflightTellsADiskArrayFromANetworkShare(t *testing.T) {
	cases := []struct {
		fstype         string
		array, network bool
		lines          []string
	}{
		{"fuse.mergerfs", true, false, []string{mergerfsLine}},
		{"fuse.shfs", true, false, []string{shfsLine}},
		{"nfs", false, true, []string{networkLine("nfs")}},
		{"nfs4", false, true, []string{networkLine("nfs4")}},
		{"cifs", false, true, []string{networkLine("cifs")}},
		{"fuse.sshfs", false, true, []string{networkLine("fuse.sshfs")}},
		{"fuse.s3fs", false, true, []string{networkLine("fuse.s3fs")}},
		{"fuse.rclone", false, true, []string{networkLine("fuse.rclone")}},
		{"fuse.glusterfs", false, true, []string{networkLine("fuse.glusterfs")}},
		{"fuse.x", false, true, []string{networkLine("fuse.x")}},
		{"ext4", false, false, nil},
		{"xfs", false, false, nil},
		{"zfs", false, false, nil},
	}
	for _, c := range cases {
		t.Run(c.fstype, func(t *testing.T) {
			array, network := classify(c.fstype)
			if array != c.array || network != c.network {
				t.Fatalf("array=%v network=%v, want array=%v network=%v", array, network, c.array, c.network)
			}
			// An array's device is the word "mergerfs", not a block device,
			// so whether it spins is unknown.
			ws := buildWarnings(c.fstype, network, array, nil, 500)
			if len(ws) != len(c.lines) {
				t.Fatalf("got %d lines, want %d: %+v", len(ws), len(c.lines), ws)
			}
			for i, w := range ws {
				if w.Message != c.lines[i] {
					t.Errorf("line %d:\n got %q\nwant %q", i, w.Message, c.lines[i])
				}
				if c.array && w.Level != "info" {
					t.Errorf("an array was given a %q, want info", w.Level)
				}
			}
		})
	}
}

// What an array does not change: low space is still warned about.
func TestAnArrayLowOnSpaceIsStillWarned(t *testing.T) {
	ws := buildWarnings("fuse.mergerfs", false, true, nil, 4)
	if len(ws) != 2 || ws[0].Level != "info" || ws[1].Level != "warning" {
		t.Fatalf("want the array line then the low-space warning, got %+v", ws)
	}
}

// The word "mergerfs" is the device of an Eight.ly array mount; it has no
// entry under /sys/block, so nothing is said about spinning disks.
func TestAnArraysDeviceIsNotABlockDevice(t *testing.T) {
	if rot := rotational("mergerfs"); rot != nil {
		t.Fatalf("rotational(mergerfs) = %v, want unknown", *rot)
	}
}
