//go:build windows

package agent

import "golang.org/x/sys/windows"

func platformDiskFreeBytes(path string) (uint64, error) {
	ptr, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return 0, err
	}
	var freeAvail, totalBytes, totalFree uint64
	if err := windows.GetDiskFreeSpaceEx(ptr, &freeAvail, &totalBytes, &totalFree); err != nil {
		return 0, err
	}
	return freeAvail, nil
}

// platformDiskFreeInodes: NTFS has no fixed inode count, so it is unknown.
func platformDiskFreeInodes(string) (uint64, bool, error) { return 0, false, nil }
