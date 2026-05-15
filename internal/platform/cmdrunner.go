package platform

import (
	"bytes"
	"context"
	"fmt"
	"log"
	"os"
	"os/exec"
	"sync"
	"time"
)

var BuildVersion = "dev"

type RunOpts struct {
	Timeout time.Duration
	Dir     string
	Env     []string
}

var (
	cmdSemaphore = make(chan struct{}, 20)
	cmdOnce      sync.Once
)

const DefaultCmdTimeout = 30 * time.Second

func RunCmd(ctx context.Context, opts *RunOpts, name string, args ...string) (string, error) {
	cmdOnce.Do(func() {
		log.Println("[cmd] command runner initialized, max concurrent: 20")
	})

	timeout := DefaultCmdTimeout
	if opts != nil && opts.Timeout > 0 {
		timeout = opts.Timeout
	}

	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	select {
	case cmdSemaphore <- struct{}{}:
		defer func() { <-cmdSemaphore }()
	case <-ctx.Done():
		return "", fmt.Errorf("command queue full: %w", ctx.Err())
	}

	cmd := exec.CommandContext(ctx, name, args...)
	if opts != nil {
		if opts.Dir != "" {
			cmd.Dir = opts.Dir
		}
		if len(opts.Env) > 0 {
			cmd.Env = append(os.Environ(), opts.Env...)
		}
	}

	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr

	if err := cmd.Run(); err != nil {
		return stdout.String(), fmt.Errorf("%s: %w\nstderr: %s", name, err, stderr.String())
	}
	return stdout.String(), nil
}
