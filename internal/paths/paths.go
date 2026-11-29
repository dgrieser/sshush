// Package paths names the files sshush keeps: the directory of the service,
// its socket, the control sockets of the connections and the ssh it runs.
package paths

import (
	"fmt"
	"os"
	"path/filepath"
)

// MaxDirLength is the longest state directory the control sockets fit in: the
// path of a unix socket holds 108 bytes, and ssh needs some of them for a
// temporary name.
const MaxDirLength = 60

// Unit is the systemd user unit that runs the service.
const Unit = "sshush.service"

// DefaultDir is the state directory the service of the systemd unit uses:
// below $XDG_RUNTIME_DIR, so it is gone with the session, like the connections.
func DefaultDir() string {
	base := os.Getenv("XDG_RUNTIME_DIR")
	if base == "" {
		home, _ := os.UserHomeDir()
		base = filepath.Join(home, ".cache")
	}
	return filepath.Join(base, "sshush")
}

// Dir is the state directory: $SSHUSH_DIR, else DefaultDir.
func Dir() string {
	dir := os.Getenv("SSHUSH_DIR")
	if dir == "" {
		dir = DefaultDir()
	}
	// ssh runs elsewhere: a relative directory would mean another place there
	if absolute, err := filepath.Abs(dir); err == nil {
		return absolute
	}
	return dir
}

// IsDefault reports whether Dir is the one of the systemd unit.
func IsDefault() bool {
	return filepath.Clean(Dir()) == filepath.Clean(DefaultDir())
}

// Ensure makes the state directory, for this user only, and checks that the
// control sockets fit in it.
func Ensure() (string, error) {
	dir := Dir()
	if len(dir) > MaxDirLength {
		return "", fmt.Errorf("too long for the control sockets: %s", dir)
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", fmt.Errorf("cannot create %s: %w", dir, err)
	}
	if err := os.Chmod(dir, 0o700); err != nil {
		return "", fmt.Errorf("cannot protect %s: %w", dir, err)
	}
	return dir, nil
}

// Socket is the socket of the service.
func Socket(dir string) string {
	return filepath.Join(dir, "sshush.sock")
}

// State is the file the service keeps its asks and tickets in across a restart.
func State(dir string) string {
	return filepath.Join(dir, "state.json")
}

// Control is the control socket of the connection of ticket id.
func Control(dir, id string) string {
	return filepath.Join(dir, id+".sock")
}

// SSH is the ssh sshush runs: $SSHUSH_SSH, else /usr/bin/ssh - not a wrapper
// found first on the PATH, which may write every call to the shell history.
func SSH() string {
	if ssh := os.Getenv("SSHUSH_SSH"); ssh != "" {
		return ssh
	}
	return "/usr/bin/ssh"
}
