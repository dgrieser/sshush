// Command sshush gives an agent an SSH connection to a host that needs your
// login, without the agent ever seeing that login.
package main

import (
	"os"

	"github.com/dgrieser/sshush/internal/cli"
)

func main() {
	// ssh runs this program as its askpass, under the service, with the
	// question as the only argument
	if token := os.Getenv("SSHUSH_ATTEMPT"); token != "" && len(os.Args) == 2 {
		os.Exit(cli.Askpass(token, os.Args[1]))
	}
	os.Exit(cli.Execute())
}
