// Command ebs-agent is the cross-platform Eight.ly backup agent CLI.
//
//	ebs-agent backup  -server HOST -token TOK -datastore DS [-id NAME] [PATH...]
//	ebs-agent restore -server HOST -token TOK -datastore DS [-id NAME] -dest DIR [-ts TIMESTAMP] [-path PATH]
//	ebs-agent list    -server HOST -token TOK -datastore DS [-id NAME] [-ts TIMESTAMP] [-json]
//	ebs-agent check   -server HOST -token TOK -datastore DS [-id NAME] [-time TIMESTAMP] [-scratch DIR] [-keep]
package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"unicode/utf8"

	"github.com/imogenlabs/eightly-backup-server/internal/agent"
	"github.com/imogenlabs/eightly-backup-server/internal/chunkfmt"
	"github.com/imogenlabs/eightly-backup-server/internal/ownerfile"
)

// buildVersion is stamped by release.yml with -X main.buildVersion.
var buildVersion = "dev"

func main() { os.Exit(run(os.Args[1:], os.Stdout, os.Stderr)) }

func run(args []string, stdout, stderr io.Writer) int {
	return runWithInput(args, os.Stdin, stdout, stderr)
}

func runWithInput(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		usage(stderr)
		return 2
	}
	mode := args[0]
	if mode == "version" || mode == "--version" {
		if len(args) != 1 {
			usage(stderr)
			return 2
		}
		fmt.Fprintf(stdout, "ebs-agent %s\n", buildVersion)
		return 0
	}
	if mode == "seal-setup" {
		return runSealSetup(args[1:], stdin, stdout, stderr)
	}
	if mode != "enroll" && mode != "backup" && mode != "restore" && mode != "list" && mode != "check" {
		usage(stderr)
		return 2
	}

	fs := flag.NewFlagSet(mode, flag.ContinueOnError)
	fs.SetOutput(stderr)
	server := fs.String("server", "", "EBS server host (required)")
	port := fs.Int("port", 443, "EBS server port (default 443; use -port 8007 when connecting directly)")
	token := fs.String("token", os.Getenv("EBS_AGENT_TOKEN"), "API token (or EBS_AGENT_TOKEN)")
	fingerprint := fs.String("fingerprint", "", "pinned TLS fingerprint (TOFU when empty)")
	datastore := fs.String("datastore", "", "target datastore (required)")
	id := fs.String("id", "", "backup id / group name (default: hostname); give each separate backup job its own id, since a restore brings back the newest run of an id")
	dest := fs.String("dest", "", "restore destination directory")
	ts := fs.String("ts", "", "snapshot timestamp to restore (default: latest)")
	checkTime := fs.String("time", "", "check: snapshot timestamp to check (default: latest)")
	scratch := fs.String("scratch", "", "check: folder to restore into temporarily (default: system temp directory)")
	keep := fs.Bool("keep", false, "check: keep the scratch folder after the check finishes")
	var pre, post *string
	if mode != "check" {
		pre = fs.String("pre", "", "comma-separated pre-backup hook commands")
		post = fs.String("post", "", "comma-separated post-backup hook commands")
	}
	out := fs.String("out", "", "file to write the issued API token to (enroll mode)")
	keyfile := fs.String("keyfile", "", "the datastore's recovery key file, or its raw key file (restore: verifies the manifest signature)")
	snapshot := fs.Bool("snapshot", false, "take a point-in-time snapshot (VSS on Windows)")
	overwrite := fs.Bool("overwrite", false, "restore: replace files and links already in -dest (folders are never replaced)")
	ignoreACLs := fs.Bool("ignore-acls", false, "restore: do not restore access lists")
	ignoreXattrs := fs.Bool("ignore-xattrs", false, "restore: do not restore extended attributes")
	ignoreOwnership := fs.Bool("ignore-ownership", false, "restore: do not restore owners")
	ignorePermissions := fs.Bool("ignore-permissions", false, "restore: do not restore permissions")
	strict := fs.Bool("strict", false, "restore: fail (exit 1) if anything was left off, after finishing the restore")
	jsonOut := fs.Bool("json", false, "restore, list: print JSON on stdout (restore messages go to stderr)")
	seal := fs.Bool("seal", false, "backup: seal files, names and metadata on this machine before sending them to the server")
	sealPasswordFile := fs.String("seal-password-file", "", "file whose first line holds the sealing password (or set EBS_SEAL_PASSWORD)")
	sealRecoveryKey := fs.String("seal-recovery-key", "", "sealing recovery key file (for listing, restoring or checking a sealed backup without the password)")
	sealConfig := fs.String("seal-config", "", "sealing settings file (default: seal.json in the agent config folder)")
	var volumes stringList
	fs.Var(&volumes, "volume", "docker volume to back up (repeatable)")
	var restorePaths stringList
	fs.Var(&restorePaths, "path", "restore: restore only this file or folder from a sealed backup (repeatable)")
	reordered, err := interspersedArgs(fs, args[1:])
	if err != nil {
		fmt.Fprintln(stderr, "error:", err)
		return 2
	}
	if err := fs.Parse(reordered); err != nil {
		if err == flag.ErrHelp {
			usage(stderr)
			return 0
		}
		return 2
	}
	if *server == "" {
		fmt.Fprintln(stderr, "error: -server is required (use -port 8007 when connecting directly)")
		return 2
	}
	if *port < 1 || *port > 65535 {
		fmt.Fprintln(stderr, "error: -port must be between 1 and 65535; use -port 8007 when connecting directly")
		return 2
	}
	if mode != "enroll" && *datastore == "" {
		fmt.Fprintln(stderr, "error: -datastore is required for backup, restore, list and check")
		return 2
	}
	if mode == "enroll" && (*token == "" || *out == "") {
		fmt.Fprintln(stderr, "error: enroll needs -token and -out")
		return 2
	}
	if len(restorePaths) > 0 && mode != "restore" {
		fmt.Fprintln(stderr, "error: -path is only valid for restore")
		return 2
	}

	var preHooks, postHooks []string
	if pre != nil {
		preHooks = splitHooks(*pre)
	}
	if post != nil {
		postHooks = splitHooks(*post)
	}
	cfg := agent.Config{
		Host: *server, Port: *port, Token: *token, Fingerprint: *fingerprint, AllowPrivate: true,
		Datastore: *datastore, BackupID: *id, Volumes: volumes, Snapshot: *snapshot,
		PreHooks: preHooks, PostHooks: postHooks,
		Overwrite: *overwrite, IgnoreACLs: *ignoreACLs, IgnoreXattrs: *ignoreXattrs,
		IgnoreOwnership: *ignoreOwnership, IgnorePermissions: *ignorePermissions,
		Seal: *seal, SealPasswordFile: *sealPasswordFile,
		SealRecoveryKeyFile: *sealRecoveryKey, SealConfigFile: *sealConfig,
	}
	logln := func(s string) { fmt.Fprintln(stderr, s) }

	switch mode {
	case "backup":
		cfg.Paths = fs.Args()
		if len(cfg.Paths) == 0 && len(cfg.Volumes) == 0 {
			fmt.Fprintln(stderr, "error: backup needs at least one PATH or -volume")
			return 2
		}
		res, err := agent.Backup(cfg, logln)
		if err != nil {
			fmt.Fprintf(stderr, "backup failed: %v\n", err)
			if errors.Is(err, agent.ErrUsage) {
				return 2
			}
			return 1
		}
		fmt.Fprintf(stdout, "OK: %d files, %d/%d chunks uploaded, %d bytes (%s @ %s)\n",
			res.Files, res.ChunksPushed, res.ChunksTotal, res.BytesRead, res.BackupID, res.Timestamp)
	case "restore":
		if *dest == "" {
			fmt.Fprintln(stderr, "error: restore needs -dest")
			return 2
		}
		who := backupIdentity{Server: *server, Datastore: *datastore, ID: *id}
		report := func(res *agent.RestoreResult, err error, code int) int {
			if werr := writeReport(stdout, res, err, code, *strict, *dest, who); werr != nil {
				fmt.Fprintf(stderr, "could not write the result: %v\n", werr)
				return exitFailed
			}
			return code
		}
		if *keyfile != "" {
			key, err := readKeyFile(*keyfile)
			if err != nil {
				fmt.Fprintf(stderr, "read keyfile: %v\n", err)
				if *jsonOut {
					return report(nil, fmt.Errorf("read keyfile: %w", err), exitFailed)
				}
				return exitFailed
			}
			cfg.MasterKey = key
		}
		res, err := agent.RestoreWithOptions(cfg, agent.RestoreOptions{
			Timestamp: *ts,
			Dest:      *dest,
			Paths:     restorePaths,
		}, logln)
		if err != nil {
			code := exitFailed
			if errors.Is(err, agent.ErrSealKeyRequired) {
				code = 2
			}
			fmt.Fprintf(stderr, "restore failed: %v\n", err)
			if *jsonOut {
				return report(res, err, code)
			}
			return code
		}
		code, line := restoreOutcome(res, *dest, *strict)
		if *jsonOut {
			fmt.Fprintln(stderr, line)
			return report(res, nil, code)
		}
		fmt.Fprintln(stdout, line)
		return code
	case "list":
		if len(fs.Args()) > 0 {
			fmt.Fprintln(stderr, "error: list takes no positional arguments")
			return 2
		}
		if *keyfile != "" {
			key, err := readKeyFile(*keyfile)
			if err != nil {
				fmt.Fprintf(stderr, "read keyfile: %v\n", err)
				return exitFailed
			}
			cfg.MasterKey = key
		}
		if *jsonOut {
			first := true
			started := false
			err := agent.ListStream(cfg, *ts, func(e agent.SealedFileEntry) error {
				if !started {
					started = true
					if _, werr := io.WriteString(stdout, "[\n"); werr != nil {
						return werr
					}
				}
				raw, merr := json.MarshalIndent(e, "  ", "  ")
				if merr != nil {
					return merr
				}
				if !first {
					if _, werr := io.WriteString(stdout, ",\n"); werr != nil {
						return werr
					}
				}
				first = false
				if _, werr := io.WriteString(stdout, "  "); werr != nil {
					return werr
				}
				_, werr := stdout.Write(raw)
				return werr
			})
			if err != nil {
				fmt.Fprintf(stderr, "list failed: %v\n", err)
				if errors.Is(err, agent.ErrSealKeyRequired) {
					return 2
				}
				return exitFailed
			}
			if !started {
				if _, werr := io.WriteString(stdout, "[]\n"); werr != nil {
					fmt.Fprintf(stderr, "could not write the list: %v\n", werr)
					return exitFailed
				}
				return 0
			}
			if _, werr := io.WriteString(stdout, "\n]\n"); werr != nil {
				fmt.Fprintf(stderr, "could not write the list: %v\n", werr)
				return exitFailed
			}
			return 0
		}
		err := agent.ListStream(cfg, *ts, func(e agent.SealedFileEntry) error {
			p := e.Path
			if p == "" && len(e.PathB) > 0 {
				p = string(e.PathB)
			}
			_, werr := fmt.Fprintf(stdout, "%s\t%d\n", escapeListPath(p), e.Size)
			return werr
		})
		if err != nil {
			fmt.Fprintf(stderr, "list failed: %v\n", err)
			if errors.Is(err, agent.ErrSealKeyRequired) {
				return 2
			}
			return exitFailed
		}
		return 0
	case "check":
		if len(fs.Args()) > 0 {
			fmt.Fprintln(stderr, "error: check takes no positional arguments")
			return 2
		}
		if *keyfile != "" {
			key, err := readKeyFile(*keyfile)
			if err != nil {
				fmt.Fprintf(stderr, "read keyfile: %v\n", err)
				return exitFailed
			}
			cfg.MasterKey = key
		}
		res, err := agent.Check(cfg, agent.CheckOptions{
			BackupTime: *checkTime,
			Scratch:    *scratch,
			Keep:       *keep,
		}, logln)
		if err != nil {
			fmt.Fprintf(stderr, "check failed: %v\n", err)
			if errors.Is(err, agent.ErrSealKeyRequired) {
				return 2
			}
			return exitFailed
		}
		code, line := checkOutcome(res)
		fmt.Fprintln(stdout, line)
		return code
	case "enroll":
		// The token goes to a new file beside the destination, owner-only from
		// the moment it exists, and is renamed into place only once complete:
		// a token file already there survives any failure here. The file is
		// made before the one-time enrollment token is spent, so a destination
		// that cannot hold it privately (a missing folder; on Windows a FAT or
		// exFAT drive) is refused while the enrollment token is still unused.
		f, err := ownerfile.CreateTemp(filepath.Dir(*out), ".ebs-token-")
		if err != nil {
			fmt.Fprintf(stderr, "write token: %v\n", err)
			return 1
		}
		defer os.Remove(f.Name())
		defer f.Close()
		apiTok, err := agent.Enroll(cfg)
		if err != nil {
			fmt.Fprintf(stderr, "enroll failed: %v\n", err)
			return 1
		}
		_, err = fmt.Fprintln(f, apiTok)
		closeErr := f.Close()
		if err != nil {
			fmt.Fprintf(stderr, "write token: %v\n", err)
			return 1
		}
		if closeErr != nil {
			fmt.Fprintf(stderr, "write token: %v\n", closeErr)
			return 1
		}
		if err := os.Rename(f.Name(), *out); err != nil {
			fmt.Fprintf(stderr, "write token: %v\n", err)
			return 1
		}
		fmt.Fprintf(stdout, "OK: enrolled; API token written to %s (readable by this account only)\n", *out)
	}
	return 0
}

type stringList []string

func (s *stringList) String() string { return strings.Join(*s, ",") }
func (s *stringList) Set(v string) error {
	*s = append(*s, v)
	return nil
}

func splitHooks(s string) []string {
	if strings.TrimSpace(s) == "" {
		return nil
	}
	parts := strings.Split(s, ",")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}

// interspersedArgs brings flags before paths for flag.FlagSet. A literal --
// ends option processing even when subsequent paths start with a dash.
func interspersedArgs(fs *flag.FlagSet, args []string) ([]string, error) {
	var flags, paths []string
	for i := 0; i < len(args); i++ {
		arg := args[i]
		if arg == "--" {
			paths = append(paths, args[i+1:]...)
			break
		}
		if arg == "-" || !strings.HasPrefix(arg, "-") {
			paths = append(paths, arg)
			continue
		}
		name, _, hasValue := strings.Cut(strings.TrimLeft(arg, "-"), "=")
		option := fs.Lookup(name)
		if option == nil {
			if name == "help" || name == "h" {
				flags = append(flags, arg)
				continue
			}
			return nil, fmt.Errorf("flag provided but not defined: -%s", name)
		}
		flags = append(flags, arg)
		boolean, ok := option.Value.(interface{ IsBoolFlag() bool })
		if hasValue || (ok && boolean.IsBoolFlag()) {
			continue
		}
		if i+1 == len(args) || args[i+1] == "--" {
			return nil, fmt.Errorf("flag needs an argument: -%s", name)
		}
		i++
		flags = append(flags, args[i])
	}
	return append(append(flags, "--"), paths...), nil
}

func usage(w io.Writer) {
	fmt.Fprintln(w, `usage:
  ebs-agent enroll     -server HOST -port 8007 [-fingerprint SHA256] -token TOKEN -out /etc/ebs-agent.token
  ebs-agent seal-setup -recovery-key-out recovery-key.txt [-replace]
  ebs-agent backup     -server HOST -port 8007 -token TOKEN -datastore main [-seal] /etc /home --volume myapp_db
  ebs-agent restore    -server HOST -port 8007 -token TOKEN -datastore main -keyfile recovery-key.txt -dest /restore [-path PATH]
  ebs-agent list       -server HOST -port 8007 -token TOKEN -datastore main -seal-password-file pw.txt [-ts TIMESTAMP] [-json]
  ebs-agent check      -server HOST -port 8007 -token TOKEN -datastore main -keyfile recovery-key.txt [-time TIMESTAMP] [-scratch DIR] [-keep]
  ebs-agent version

The default port is 443. Use -port 8007 when connecting directly to a backup server.
A restore never writes over what is already in -dest unless you pass -overwrite.
Owners, setuid bits and access lists are restored only with -keyfile (the
datastore's recovery key), which proves the backup is genuine.
A restore exits 0 when everything came back, 3 when it finished but left
something off (its last line says what), and 1 when it failed; -strict makes
anything left off a failure, and -json prints one result object on stdout.
A command line that cannot be used exits 2.
--version also prints the version. Use -- before paths that start with a dash.`)
}

// readKeyFile accepts the recovery key file the dashboard hands out, or the
// datastore's raw 32-byte key file.
func readKeyFile(path string) ([]byte, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	if len(data) == 32 {
		return data, nil
	}
	mk, err := chunkfmt.ParseRecoveryKey(string(data))
	if err != nil {
		return nil, err
	}
	return mk[:], nil
}

// escapeListPath reversibly escapes control characters, ANSI/C1/bidi sequences,
// invalid UTF-8 bytes, and backslashes in a plain `ebs-agent list` path so
// untrusted names cannot inject terminal escape sequences or break line framing.
func escapeListPath(p string) string {
	var b strings.Builder
	b.Grow(len(p))
	for i := 0; i < len(p); {
		r, size := utf8.DecodeRuneInString(p[i:])
		if r == utf8.RuneError && size == 1 {
			fmt.Fprintf(&b, `\x%02x`, p[i])
			i++
			continue
		}
		switch {
		case r == '\\':
			b.WriteString(`\\`)
		case r == '\n':
			b.WriteString(`\n`)
		case r == '\r':
			b.WriteString(`\r`)
		case r == '\t':
			b.WriteString(`\t`)
		case r < 0x20 || r == 0x7f:
			fmt.Fprintf(&b, `\x%02x`, r)
		case (r >= 0x80 && r <= 0x9f) || (r >= 0x202a && r <= 0x202e) || (r >= 0x2066 && r <= 0x2069):
			fmt.Fprintf(&b, `\u%04x`, r)
		default:
			b.WriteString(p[i : i+size])
		}
		i += size
	}
	return b.String()
}
