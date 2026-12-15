package agent

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/imogenlabs/eightly-backup-server/internal/chunkfmt"
)

func TestUnsealedBackupWithSealKeySource_ExplainsHowToProceed(t *testing.T) {
	const secretPW = "secret-downgrade-passphrase-123"
	var dummyKey chunkfmt.SealKey
	dummyKey[0] = 0x42
	pwFile := writePasswordFile(t, secretPW)
	rkFile := writeRecoveryKeyFile(t, dummyKey)

	unsealed := metaBackup{
		files: map[string]string{"docs/hello.txt": "hello unsealed"},
		meta: []metaEntry{
			{Path: "docs", Kind: kindDir, Mode: unixModeOnly(0o755)},
			{Path: "docs/hello.txt", Kind: kindFile, Mode: unixModeOnly(0o644)},
		},
	}

	type sourceCase struct {
		name     string
		env      string
		pwFile   string
		rkFile   string
		want     []string
		wantUndo string
		forbid   []string
	}
	cases := []sourceCase{
		{
			name:     "EBS_SEAL_PASSWORD only",
			env:      secretPW,
			want:     []string{"this backup is not sealed", "a sealing key only opens sealed backups", "EBS_SEAL_PASSWORD"},
			wantUndo: "unset ebs_seal_password",
			forbid:   []string{"-seal-password-file", "-seal-recovery-key", secretPW},
		},
		{
			name:     "-seal-password-file only",
			pwFile:   pwFile,
			want:     []string{"this backup is not sealed", "a sealing key only opens sealed backups", "-seal-password-file"},
			wantUndo: "leave out -seal-password-file",
			forbid:   []string{"EBS_SEAL_PASSWORD", "-seal-recovery-key", secretPW},
		},
		{
			name:     "-seal-recovery-key only",
			rkFile:   rkFile,
			want:     []string{"this backup is not sealed", "a sealing key only opens sealed backups", "-seal-recovery-key"},
			wantUndo: "leave out -seal-recovery-key",
			forbid:   []string{"EBS_SEAL_PASSWORD", "-seal-password-file"},
		},
		{
			name:     "EBS_SEAL_PASSWORD and -seal-password-file",
			env:      secretPW,
			pwFile:   pwFile,
			want:     []string{"this backup is not sealed", "EBS_SEAL_PASSWORD", "-seal-password-file"},
			wantUndo: "unset ebs_seal_password and leave out -seal-password-file",
			forbid:   []string{"-seal-recovery-key", secretPW},
		},
		{
			name:     "all three sources",
			env:      secretPW,
			pwFile:   pwFile,
			rkFile:   rkFile,
			want:     []string{"this backup is not sealed", "EBS_SEAL_PASSWORD", "-seal-password-file", "-seal-recovery-key"},
			wantUndo: "unset ebs_seal_password and leave out -seal-password-file and -seal-recovery-key",
			forbid:   []string{secretPW},
		},
	}

	checkMessage := func(t *testing.T, err error, tc sourceCase, extraWant ...string) {
		t.Helper()
		if err == nil {
			t.Fatal("expected refusal error, got nil")
		}
		msg := err.Error()
		for _, sub := range append(append([]string(nil), tc.want...), extraWant...) {
			if !strings.Contains(msg, sub) {
				t.Errorf("error %q missing %q", msg, sub)
			}
		}
		if !strings.Contains(strings.ToLower(msg), tc.wantUndo) {
			t.Errorf("error %q missing remediation %q", msg, tc.wantUndo)
		}
		for _, bad := range tc.forbid {
			if strings.Contains(msg, bad) {
				t.Errorf("error %q unexpectedly mentions %q", msg, bad)
			}
		}
	}

	for _, tc := range cases {
		t.Run("restore/"+tc.name, func(t *testing.T) {
			t.Setenv("EBS_SEAL_PASSWORD", tc.env)
			cfg := newRestoreTest(t, unsealed.server(t))
			cfg.SealPasswordFile = tc.pwFile
			cfg.SealRecoveryKeyFile = tc.rkFile

			dest := filepath.Join(t.TempDir(), "out")
			_, err := Restore(cfg, "2026-01-01T00:00:00Z", dest, nil)
			checkMessage(t, err, tc, "to restore it")
			if _, serr := os.Stat(dest); !os.IsNotExist(serr) {
				t.Error("dest was created despite downgrade refusal")
			}
		})

		t.Run("check/"+tc.name, func(t *testing.T) {
			t.Setenv("EBS_SEAL_PASSWORD", tc.env)
			cfg := newRestoreTest(t, unsealed.server(t))
			cfg.SealPasswordFile = tc.pwFile
			cfg.SealRecoveryKeyFile = tc.rkFile

			_, err := Check(cfg, CheckOptions{BackupTime: "2026-01-01T00:00:00Z", Scratch: t.TempDir()}, nil)
			checkMessage(t, err, tc, "to check it")
		})

		t.Run("list/"+tc.name, func(t *testing.T) {
			t.Setenv("EBS_SEAL_PASSWORD", tc.env)
			cfg := newRestoreTest(t, unsealed.server(t))
			cfg.SealPasswordFile = tc.pwFile
			cfg.SealRecoveryKeyFile = tc.rkFile

			_, err := List(cfg, "2026-01-01T00:00:00Z")
			checkMessage(t, err, tc, "dashboard's file list")
		})
	}
}
