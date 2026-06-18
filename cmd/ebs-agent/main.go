// Command ebs-agent is the cross-platform Eight.ly backup agent CLI.
//
//	ebs-agent backup  -server HOST -token TOK -datastore DS [-id NAME] [PATH...]
//	ebs-agent restore -server HOST -token TOK -datastore DS [-id NAME] -dest DIR [-ts TIMESTAMP]
package main

import (
	"flag"
	"fmt"
	"log"
	"os"
	"strings"

	"github.com/imogenlabs/eightly-backup-server/internal/agent"
)

func main() {
	if len(os.Args) < 2 {
		usage()
	}
	mode := os.Args[1]

	fs := flag.NewFlagSet(mode, flag.ExitOnError)
	server := fs.String("server", "", "EBS server host (required)")
	port := fs.Int("port", 443, "EBS server port")
	token := fs.String("token", os.Getenv("EBS_AGENT_TOKEN"), "API token (or EBS_AGENT_TOKEN)")
	fingerprint := fs.String("fingerprint", "", "pinned TLS fingerprint (TOFU when empty)")
	datastore := fs.String("datastore", "", "target datastore (required)")
	id := fs.String("id", "", "backup id / group name (default: hostname)")
	dest := fs.String("dest", "", "restore destination directory")
	ts := fs.String("ts", "", "snapshot timestamp to restore (default: latest)")
	pre := fs.String("pre", "", "comma-separated pre-backup hook commands")
	post := fs.String("post", "", "comma-separated post-backup hook commands")
	out := fs.String("out", "", "file to write the issued API token to (enroll mode)")
	keyfile := fs.String("keyfile", "", "datastore master key file (restore: verifies the manifest signature)")
	snapshot := fs.Bool("snapshot", false, "take a point-in-time snapshot (VSS on Windows)")
	var volumes stringList
	fs.Var(&volumes, "volume", "docker volume to back up (repeatable)")
	_ = fs.Parse(os.Args[2:])

	if *server == "" || *datastore == "" {
		fmt.Fprintln(os.Stderr, "error: -server and -datastore are required")
		usage()
	}

	cfg := agent.Config{
		Host: *server, Port: *port, Token: *token, Fingerprint: *fingerprint,
		Datastore: *datastore, BackupID: *id, Volumes: volumes, Snapshot: *snapshot,
		PreHooks: splitHooks(*pre), PostHooks: splitHooks(*post),
	}
	logln := func(s string) { log.Println(s) }

	switch mode {
	case "backup":
		cfg.Paths = fs.Args()
		if len(cfg.Paths) == 0 && len(cfg.Volumes) == 0 {
			fmt.Fprintln(os.Stderr, "error: backup needs at least one PATH or -volume")
			os.Exit(2)
		}
		res, err := agent.Backup(cfg, logln)
		if err != nil {
			log.Fatalf("backup failed: %v", err)
		}
		fmt.Printf("OK: %d files, %d/%d chunks uploaded, %d bytes (%s @ %s)\n",
			res.Files, res.ChunksPushed, res.ChunksTotal, res.BytesRead, res.BackupID, res.Timestamp)
	case "restore":
		if *dest == "" {
			fmt.Fprintln(os.Stderr, "error: restore needs -dest")
			os.Exit(2)
		}
		if *keyfile != "" {
			key, err := os.ReadFile(*keyfile)
			if err != nil {
				log.Fatalf("read keyfile: %v", err)
			}
			cfg.MasterKey = key
		}
		res, err := agent.Restore(cfg, *ts, *dest, logln)
		if err != nil {
			log.Fatalf("restore failed: %v", err)
		}
		fmt.Printf("OK: restored %d files, %d bytes to %s\n", res.Files, res.BytesWritten, *dest)
	case "enroll":
		if *token == "" {
			fmt.Fprintln(os.Stderr, "error: enroll needs -token (the enrollment token)")
			os.Exit(2)
		}
		apiTok, err := agent.Enroll(cfg)
		if err != nil {
			log.Fatalf("enroll failed: %v", err)
		}
		if *out != "" {
			if err := os.WriteFile(*out, []byte(apiTok+"\n"), 0o600); err != nil {
				log.Fatalf("write token: %v", err)
			}
			fmt.Printf("OK: enrolled; API token written to %s (mode 0600)\n", *out)
		} else {
			fmt.Printf("OK: enrolled. Save this API token and pass it as -token for backup/restore:\n%s\n", apiTok)
		}
	default:
		usage()
	}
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

func usage() {
	fmt.Fprintln(os.Stderr, "usage:\n  ebs-agent backup  -server HOST -token TOK -datastore DS [-id NAME] [-pre CMD] [-post CMD] PATH...\n  ebs-agent restore -server HOST -token TOK -datastore DS [-id NAME] -dest DIR [-ts TS]")
	os.Exit(2)
}
