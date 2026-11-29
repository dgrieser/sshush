// Package remote writes what the host runs for open: a script that runs a
// command in a window of a tmux session (screen where there is no tmux,
// directly where there is neither) and passes its output and exit status on,
// and the command that attaches you to that session.
package remote

import (
	_ "embed"
	"fmt"
	"math/rand/v2"
	"strings"
)

// session.sh waits for the command and passes its output on, so losing the
// connection ends the wait and not the command. Output and exit status stay in
// ~/.cache/sshush/ID of the host: only the caller knows whether they arrived,
// so it is the caller who removes them (Forget).
//
//go:embed session.sh
var sessionScript string

// Script is the sh script the host runs (sh -s) for command in session, with
// its output and exit status in ~/.cache/sshush/id.
func Script(session, id, command string) string {
	mark := "SSHUSH_COMMAND_END"
	for strings.Contains(command, mark) {
		mark = fmt.Sprintf("%s_%d", mark, rand.IntN(1<<30))
	}
	var script strings.Builder
	fmt.Fprintf(&script, "session='%s'\nid='%s'\n", session, id)
	fmt.Fprintf(&script, "print_command() {\ncat <<'%s'\n%s\n%s\n}\n", mark, command, mark)
	script.WriteString(sessionScript)
	return script.String()
}

// Attach is what the host runs to attach you to session; the name of a session
// holds nothing a shell takes apart.
func Attach(session string) string {
	return fmt.Sprintf(`sh -c 'if command -v tmux > /dev/null 2>&1; then exec tmux new-session -A -s %[1]s; `+
		`elif command -v screen > /dev/null 2>&1; then exec screen -xRR -S %[1]s; `+
		`else echo "ERROR: neither tmux nor screen on this host" 1>&2; exit 255; fi'`, session)
}

// Forget is what the host runs to remove the result id.
func Forget(id string) string {
	return fmt.Sprintf(`rm -rf "${HOME}/.cache/sshush/%s"`, id)
}
