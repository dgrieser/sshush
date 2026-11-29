package cli

import (
	"fmt"
	"os"

	"github.com/dgrieser/sshush/internal/paths"
	"github.com/dgrieser/sshush/internal/proto"
)

// Askpass is what ssh runs (SSH_ASKPASS) when the host asks for something,
// under the service: it hands the question to the service and prints the
// answer for ssh. The service decides whom it answers: the kernel tells it who
// asks.
func Askpass(token, prompt string) int {
	conn, err := proto.Dial(paths.Socket(paths.Dir()))
	if err != nil {
		fmt.Fprintln(os.Stderr, "sshush: no service to answer")
		return 1
	}
	defer conn.Close()
	event, err := request(conn, proto.Request{Op: proto.OpAskpass, Token: token, Prompt: prompt,
		Kind: os.Getenv("SSH_ASKPASS_PROMPT")})
	if err != nil || event.Type != proto.EventAnswer || !event.OK {
		return 1
	}
	if os.Getenv("SSH_ASKPASS_PROMPT") == "" {
		os.Stdout.WriteString(event.Answer + "\n")
	}
	return 0
}
