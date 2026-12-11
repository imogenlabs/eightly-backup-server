//go:build !windows

package agent

import "os"

// Windows attributes, owners and access lists exist only on Windows.

type winFile struct{}

func machineID() string { return "" }

func captureWin(*os.File, *metaEntry, *metaRecorder) {}

func winEnableRestorePrivilege() error { return nil }

func openWinFile(*os.File, *metaEntry, metaPolicy) (*winFile, error) { return nil, nil }

func (*winFile) lock() error                                         { return nil }
func (*winFile) setCreation() error                                  { return nil }
func (*winFile) finish(*metaEntry, metaPolicy, *RestoreResult) error { return nil }
func (*winFile) close()                                              {}

func clearReadOnly(*os.Root, string, os.FileInfo) (func(bool), error) { return func(bool) {}, nil }
