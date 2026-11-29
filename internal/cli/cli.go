// Package cli is the command line of sshush.
package cli

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"time"

	"github.com/mittwald/cli-kit/buildinfo"
	"github.com/mittwald/cli-kit/cobrax"
	"github.com/mittwald/cli-kit/notice"
	"github.com/spf13/cobra"

	"github.com/dgrieser/sshush/internal/paths"
	"github.com/dgrieser/sshush/internal/proto"
	"github.com/dgrieser/sshush/internal/record"
)

// exitError ends the program with code, after its message (if any).
type exitError struct {
	code    int
	message string
}

func (e exitError) Error() string { return e.message }

func exitWith(code int, format string, args ...any) error {
	return exitError{code: code, message: fmt.Sprintf(format, args...)}
}

const long = `sshush gives an agent an SSH connection to a host that needs your login,
without the agent ever seeing that login. The agent asks, you grant in a
terminal of your own (password, second factor), and the agent uses the
connection through the ticket it got.

A service of yours (sshush service, the systemd user unit sshush.service)
holds the connections. It opens a lost one again under its ticket, with the
password you gave, and asks you again only for what it cannot answer itself,
such as a second factor.

Passwords live in the memory of the service alone: a process no other process
of yours can read, that leaves no core dump. The ssh that opens a connection
gets the password of its own ticket only, and only while the ticket, ~/.ssh
and sshush itself are as they were when you granted it and when the service
started; otherwise you are asked.`

// Root is the command line.
func Root() *cobra.Command {
	root := &cobra.Command{
		Use:           "sshush",
		Short:         "SSH connections for agents to hosts that need your login",
		Long:          long,
		SilenceUsage:  true,
		SilenceErrors: true,
	}
	cobrax.AddColorFlag(root, "when to use color: auto, always or never")
	cobrax.SetVersion(root, buildinfo.Get())
	root.AddGroup(&cobra.Group{ID: "agent", Title: "Commands for the agent:"},
		&cobra.Group{ID: "user", Title: "Commands for you:"})
	root.AddCommand(askCommand(), openCommand(), pathCommand(), grantCommand(), statusCommand(),
		closeCommand(), serviceCommand())
	cobrax.NoFileCompletions(root)
	cobrax.AddCompletionInstall(cobrax.HardenCompletion(root))
	return root
}

// Execute runs the command line and returns the exit code.
func Execute() int {
	root := Root()
	root.SetArgs(cobrax.JoinSpacedBoolValues(root, os.Args[1:]))
	err := root.Execute()
	if err == nil {
		return 0
	}
	var exit exitError
	if errors.As(err, &exit) {
		if exit.message != "" {
			notice.Errorf("%s", exit.message)
		}
		return exit.code
	}
	notice.Error(err)
	return 1
}

// dial connects to the service.
func dial() (*proto.Conn, error) {
	dir, err := paths.Ensure()
	if err != nil {
		return nil, err
	}
	return proto.Dial(paths.Socket(dir))
}

// ensureService connects to the service, started by systemd when it is not
// running and the state directory is the one of the unit.
func ensureService() (*proto.Conn, error) {
	conn, err := dial()
	if err == nil {
		return conn, nil
	}
	if paths.IsDefault() {
		if systemctl, lookErr := exec.LookPath("systemctl"); lookErr == nil &&
			exec.Command(systemctl, "--user", "start", paths.Unit).Run() == nil {
			for range 50 {
				if conn, err = dial(); err == nil {
					return conn, nil
				}
				time.Sleep(100 * time.Millisecond)
			}
		}
	}
	return nil, exitWith(1, "no sshush service is running: enable it with 'sshush service install', "+
		"or run 'sshush service' in a terminal of its own")
}

// request sends one request and returns the first event.
func request(conn *proto.Conn, r proto.Request) (proto.Event, error) {
	if err := conn.Send(r); err != nil {
		return proto.Event{}, err
	}
	var event proto.Event
	err := conn.Receive(&event)
	return event, err
}

// splitDash takes DESTINATION [-- SSH OPTIONS] apart.
func splitDash(cmd *cobra.Command, args []string) (string, []string, error) {
	dash := cmd.ArgsLenAtDash()
	before, after := args, []string(nil)
	if dash >= 0 {
		before, after = args[:dash], args[dash:]
	}
	if len(before) == 0 {
		if len(after) > 0 {
			return "", nil, fmt.Errorf("ssh options need a destination")
		}
		return "", nil, nil
	}
	if len(before) > 1 {
		return "", nil, fmt.Errorf("unexpected argument: %s (ssh options go after --)", before[1])
	}
	if err := record.CheckDestination(before[0]); err != nil {
		return "", nil, err
	}
	if err := record.CheckOptions(after); err != nil {
		return "", nil, err
	}
	return before[0], after, nil
}

// completeTickets completes the ids of the service.
func completeTickets(states ...string) cobra.CompletionFunc {
	return func(cmd *cobra.Command, args []string, typed string) ([]cobra.Completion, cobra.ShellCompDirective) {
		if len(args) > 0 {
			return nil, cobra.ShellCompDirectiveNoFileComp
		}
		conn, err := dial()
		if err != nil {
			return nil, cobra.ShellCompDirectiveNoFileComp
		}
		defer conn.Close()
		event, err := request(conn, proto.Request{Op: proto.OpStatus})
		if err != nil {
			return nil, cobra.ShellCompDirectiveNoFileComp
		}
		var ids []cobra.Completion
		for _, r := range event.Records {
			for _, state := range states {
				if r.State == state || (state == proto.StateOpen && r.State != proto.StateAsk) {
					ids = append(ids, cobra.CompletionWithDesc(r.ID, r.Destination))
					break
				}
			}
		}
		return cobrax.CompletePrefix(cobrax.SafeCompletions(ids), typed)
	}
}
