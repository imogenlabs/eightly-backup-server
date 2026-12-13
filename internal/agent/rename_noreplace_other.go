//go:build !linux && !darwin && !windows

package agent

import (
	"errors"
	"os"
)

func renameNoReplace(_ *os.Root, oldname, newname string) error {
	return &os.LinkError{Op: "rename", Old: oldname, New: newname, Err: errors.ErrUnsupported}
}
