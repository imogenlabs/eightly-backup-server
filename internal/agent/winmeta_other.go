//go:build !windows

package agent

import "os"

// Windows attributes, owners and access lists exist only on Windows.

type winFile struct{}

func machineID() string { return "" }

func captureWin(*os.File, *metaEntry, *metaRecorder) {}

func winEnableRestorePrivilege() error { return nil }

func openWinFile(*os.File, *metaEntry, metaPolicy) (*winFile, error) { return nil, nil }

func (*winFile) setCreation() error                                  { return nil }
func (*winFile) finish(*metaEntry, metaPolicy, *RestoreResult) error { return nil }
func (*winFile) close()                                              {}

func clearReadOnly(*os.Root, string, os.FileInfo) (func(bool) error, error) {
	return func(bool) error { return nil }, nil
}

func captureWinFolder(string, os.FileInfo, *metaEntry, *metaRecorder)               {}
func probeWinLists(*os.Root, *restorePlan, map[string]metaEntry, metaPolicy) error  { return nil }
func probeWinListsOnce(*os.Root) error                                              { return nil }
func makeWinFolder(*os.Root, string, *RestoreResult) error                          { return nil }
func finishWinFolder(*os.Root, string, metaEntry, metaPolicy, *RestoreResult) error { return nil }
