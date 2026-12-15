//go:build windows

package agent

import "os"

// statFileID reads a Windows file's (volume serial, file index) via root.Open.
// Symbolic links and files that cannot be opened return ok=false.
func statFileID(root *os.Root, name string, fi os.FileInfo) (fileID, bool) {
	if fi.Mode()&os.ModeSymlink != 0 {
		return fileID{}, false
	}
	f, err := root.Open(name)
	if err != nil {
		return fileID{}, false
	}
	defer f.Close()
	id, _, ok := fileIdentity(f)
	return id, ok
}
