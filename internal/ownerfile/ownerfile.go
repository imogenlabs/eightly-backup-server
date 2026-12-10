// Package ownerfile makes a file readable and writable by its owner only, and
// checks that one is. On Linux and macOS that is mode 0600. Windows has no such
// mode: Go reports 0666 whatever the file's access list says, so there it is an
// access list that is protected from its folder's and grants the account that
// runs the program, and no one else.
//
// The agent keeps its master key, its saved server pin and its API token in
// such files.
package ownerfile
