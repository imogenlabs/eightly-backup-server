//go:build !dev

package auth

// authDisableRequested reports whether the operator asked to disable auth via
// EBS_AUTH_DISABLED=1. In production builds (the default, no `dev` build tag)
// the kill switch does not exist: it is compiled out entirely so it can never
// be flipped on a real deployment by an environment variable (SA-009).
func authDisableRequested() bool {
	return false
}

// devKillSwitchBuilt reports whether this binary was compiled with the kill
// switch available (the `dev` build tag). Always false in production builds.
const devKillSwitchBuilt = false
