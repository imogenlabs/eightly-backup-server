package agent

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
)

// checkSingleName refuses anything but one plain name component: no
// separator, no drive or stream colon, not empty, not "." or "..".
func checkSingleName(name string) error {
	if name == "" || name == "." || name == ".." || strings.ContainsAny(name, `/\:`) || strings.ContainsRune(name, 0) {
		return fmt.Errorf("%q is not a single file name", name)
	}
	return nil
}

// createRestoreTempPrivate makes a new, uniquely named hidden file in dir that
// no other account can open from the instant it exists: on Windows it is
// created with an owner-only, protected access list. It never follows or
// replaces anything already at the name.
func createRestoreTempPrivate(root *os.Root, dir string) (string, *os.File, error) {
	parent, err := root.Open(filepath.FromSlash(dir))
	if err != nil {
		return "", nil, err
	}
	defer parent.Close()
	for i := 0; i < 100; i++ {
		var b [8]byte
		if _, err := rand.Read(b[:]); err != nil {
			return "", nil, err
		}
		name := ".ebs-restore-" + hex.EncodeToString(b[:])
		f, err := createPrivateFile(parent, name)
		if errors.Is(err, fs.ErrExist) {
			continue
		}
		return filepath.Join(filepath.FromSlash(dir), name), f, err
	}
	return "", nil, fmt.Errorf("could not create a temporary file in %s", dir)
}
