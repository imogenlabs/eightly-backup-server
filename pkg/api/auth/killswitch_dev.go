//go:build dev

package auth

import (
	"log"
	"os"
)

// authDisableRequested reports whether the operator asked to disable auth via
// EBS_AUTH_DISABLED=1. This branch is only compiled into binaries built with
// the `dev` build tag. Even then the switch is additionally gated to
// loopback-only requests in the middleware, and emits a loud persistent warning
// (SA-009).
func authDisableRequested() bool {
	if os.Getenv("EBS_AUTH_DISABLED") == "1" {
		log.Println("[auth][SECURITY] EBS_AUTH_DISABLED=1 honored in a `dev` build: " +
			"authentication is bypassed for LOOPBACK requests only. " +
			"NEVER run a dev build in production.")
		return true
	}
	return false
}

// devKillSwitchBuilt reports whether this binary was compiled with the kill
// switch available (the `dev` build tag). True here.
const devKillSwitchBuilt = true
