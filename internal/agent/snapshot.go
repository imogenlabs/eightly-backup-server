package agent

// snapshot provides a point-in-time view of the source paths so a backup is
// internally consistent even while files are being written. The default
// implementation is a passthrough (read live); Windows uses VSS shadow copies.
type snapshot interface {
	// mapPath rewrites an original path to the path that should actually be
	// read (e.g. inside a shadow copy). Relative keys are unaffected because
	// the directory tree under the mapped root mirrors the original.
	mapPath(orig string) string
	cleanup()
}

type passthrough struct{}

func (passthrough) mapPath(orig string) string { return orig }
func (passthrough) cleanup()                    {}
