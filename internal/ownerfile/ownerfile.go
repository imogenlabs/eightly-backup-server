// Package ownerfile creates files readable and writable by their owner only,
// and checks that a file is. On Linux and macOS that is mode 0600. Windows has
// no such mode: Go reports 0666 whatever the file's access list says, so there
// it is an access list that is protected from its folder's and grants the
// account that runs the program, and no one else. The file gets it in the same
// call that creates it, so no other account can open the file in between.
//
// The agent keeps its master key, its saved server pin and its API token in
// such files.
package ownerfile

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
)

// CreateTemp creates a new owner-only file in dir, named prefix followed by
// random characters, and opens it for reading and writing.
func CreateTemp(dir, prefix string) (*os.File, error) {
	for range 100 {
		var b [8]byte
		if _, err := rand.Read(b[:]); err != nil {
			return nil, err
		}
		f, err := CreateNew(filepath.Join(dir, prefix+hex.EncodeToString(b[:])))
		if errors.Is(err, fs.ErrExist) {
			continue
		}
		return f, err
	}
	return nil, &os.PathError{Op: "createtemp", Path: filepath.Join(dir, prefix+"*"), Err: fs.ErrExist}
}
