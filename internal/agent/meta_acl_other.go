//go:build !darwin

package agent

import (
	"errors"
	"os"
)

// Access lists in the macOS form exist only on macOS. Elsewhere nothing is
// read, and a saved one is never applied.

var errACLText = errors.New("access lists of this kind are not supported here")

var errACLUnavailable = errors.New("access lists of this kind are not supported here")

func readACLFd(*os.File) (*string, int) { return nil, 0 }

func readACLPath(string) (*string, int) { return nil, 0 }

func setACL(*os.File, string) error { return errors.ErrUnsupported }

func clearACL(*os.File) error { return nil }
