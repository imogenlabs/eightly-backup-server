package main

import (
	"errors"
	"flag"
	"fmt"
	"io"

	"github.com/imogenlabs/eightly-backup-server/internal/agent"
)

func runSealSetup(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("seal-setup", flag.ContinueOnError)
	fs.SetOutput(stderr)
	recoveryKeyOut := fs.String("recovery-key-out", "", "path to write the new sealing recovery key file (required; must not exist)")
	replace := fs.Bool("replace", false, "replace existing sealing settings on this machine")
	sealPasswordFile := fs.String("seal-password-file", "", "file whose first line holds the sealing password (or set EBS_SEAL_PASSWORD)")
	sealConfig := fs.String("seal-config", "", "sealing settings file (default: seal.json in the agent config folder)")

	reordered, err := interspersedArgs(fs, args)
	if err != nil {
		fmt.Fprintln(stderr, "error:", err)
		return 2
	}
	if err := fs.Parse(reordered); err != nil {
		if err == flag.ErrHelp {
			sealSetupUsage(stderr)
			return 0
		}
		return 2
	}
	if len(fs.Args()) > 0 {
		fmt.Fprintln(stderr, "error: seal-setup takes no positional arguments")
		return 2
	}
	if *recoveryKeyOut == "" {
		fmt.Fprintln(stderr, "error: seal-setup needs -recovery-key-out")
		return 2
	}

	cfg := agent.Config{
		SealPasswordFile: *sealPasswordFile,
		SealConfigFile:   *sealConfig,
	}
	res, err := agent.SealSetup(cfg, agent.SealSetupOptions{
		RecoveryKeyOut: *recoveryKeyOut,
		Replace:        *replace,
		Stdin:          stdin,
		PromptOut:      stderr,
	})
	if err != nil {
		fmt.Fprintf(stderr, "seal-setup failed: %v\n", err)
		if errors.Is(err, agent.ErrUsage) {
			return 2
		}
		return 1
	}

	fmt.Fprintf(stdout, "OK: sealing set up (%s).\n", res.SettingsPath)
	fmt.Fprintf(stdout, "Recovery key saved and verified at: %s\n", res.RecoveryKeyOut)
	fmt.Fprintln(stdout, "Keep the recovery key somewhere safe and separate from this machine and the backup server. Losing both the password and the recovery key means nobody can read these backups.")
	if res.Replaced {
		fmt.Fprintln(stdout, "Note: existing sealing settings were replaced. Older sealed backups still need the old password or recovery key.")
	}
	return 0
}

func sealSetupUsage(w io.Writer) {
	fmt.Fprintln(w, `usage:
  ebs-agent seal-setup -recovery-key-out FILE [-replace] [-seal-password-file FILE] [-seal-config FILE]

Sets up client-side sealing on this machine. Writes a recovery key file (mode 0600,
never overwriting an existing file), proves it can open data sealed with your password,
and saves the sealing settings (never the password or key).`)
}
