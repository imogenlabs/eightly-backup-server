package agent

import (
	"os"
	"os/signal"
	"sync"
)

// withTerminalSignalRestore installs a scoped signal handler while terminal
// echo is disabled so SIGINT/SIGTERM restores the original terminal/console
// mode and writes a newline before exiting.
func withTerminalSignalRestore(restore func(), sigs ...os.Signal) func() {
	var once sync.Once
	safeRestore := func() { once.Do(restore) }
	sigCh := make(chan os.Signal, 1)
	done := make(chan struct{})
	signal.Notify(sigCh, sigs...)
	go func() {
		select {
		case <-sigCh:
			safeRestore()
			_, _ = os.Stderr.WriteString("\n")
			os.Exit(130)
		case <-done:
		}
	}()
	return func() {
		signal.Stop(sigCh)
		close(done)
		safeRestore()
	}
}
