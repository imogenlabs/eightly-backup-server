//go:build !windows

package agent

import (
	"errors"
	"os"
)

// Private creation is a Windows access-list matter only.
func createPrivateFile(*os.File, string) (*os.File, error) { return nil, errors.ErrUnsupported }

func copyAccessListFrom(*os.Root, string, os.FileInfo, *os.File) error { return nil }
