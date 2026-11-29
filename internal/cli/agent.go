package cli

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"syscall"
	"time"

	"github.com/mittwald/cli-kit/term"
	"github.com/spf13/cobra"

	"github.com/dgrieser/sshush/internal/paths"
	"github.com/dgrieser/sshush/internal/proto"
	"github.com/dgrieser/sshush/internal/record"
	"github.com/dgrieser/sshush/internal/remote"
)

func askCommand() *cobra.Command {
	var wait int
	cmd := &cobra.Command{
		Use:     "ask DESTINATION [-- SSH OPTIONS]",
		GroupID: "agent",
		Short:   "Ask for a connection and wait until there is one, then print its ticket",
		Long: `Ask for a connection to DESTINATION and wait until there is one, then print
its ticket. A connection to DESTINATION (with the same ssh options) that is
already open gives its ticket at once, one that the service is opening again is
waited for, and two asks for one host are one ask. An ask that is not granted
in time stays: ask again later.

SSH OPTIONS are passed to ssh when the connection is opened
(e.g. -- -p 2222 -J jumphost).`,
		Example: `  ticket="$(sshush ask user@jump.example.com)"`,
		Args:    cobra.MinimumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			destination, options, err := splitDash(cmd, args)
			if err != nil {
				return err
			}
			if destination == "" {
				return fmt.Errorf("ask needs a destination")
			}
			if wait < 0 {
				return fmt.Errorf("--wait takes a number of seconds")
			}
			conn, err := ensureService()
			if err != nil {
				return err
			}
			defer conn.Close()
			dir, err := os.Getwd()
			if err != nil {
				return err
			}
			if err := conn.Send(proto.Request{Op: proto.OpAsk, Destination: destination, Options: options, Dir: dir}); err != nil {
				return err
			}
			if wait > 0 {
				time.AfterFunc(time.Duration(wait)*time.Second, func() { conn.Close() })
			}
			started := time.Now()
			for {
				var event proto.Event
				if err := conn.Receive(&event); err != nil {
					if wait > 0 && time.Since(started) >= time.Duration(wait)*time.Second {
						return exitWith(1, "no connection within %d seconds. The ask stays: run 'sshush ask' again later", wait)
					}
					return exitWith(1, "the sshush service stopped. The ask stays: run 'sshush ask' again later")
				}
				switch event.Type {
				case proto.EventTicket:
					fmt.Println(event.ID)
					return nil
				case proto.EventWaiting:
					if event.Message == "gone" {
						fmt.Fprintf(os.Stderr, "The connection to %s (%s) is gone: waiting for the sshush service to open it again.\n", destination, event.ID)
					} else {
						fmt.Fprintf(os.Stderr, "Asked for %s (%s): waiting for 'sshush grant' in a terminal of the user.\n", destination, event.ID)
					}
				case proto.EventError:
					if event.Message == "denied" {
						return exitWith(1, "the ask for %s was denied, or its connection closed", destination)
					}
					return exitWith(1, "%s", event.Message)
				}
			}
		},
	}
	cmd.Flags().IntVarP(&wait, "wait", "w", 300, "give up waiting after this many seconds (0 waits for as long as it takes)")
	cmd.ValidArgsFunction = completeHosts
	return cmd
}

// completeHosts completes the hosts of ~/.ssh/config.
func completeHosts(cmd *cobra.Command, args []string, typed string) ([]cobra.Completion, cobra.ShellCompDirective) {
	if len(args) > 0 {
		return nil, cobra.ShellCompDirectiveNoFileComp
	}
	home, _ := os.UserHomeDir()
	data, err := os.ReadFile(home + "/.ssh/config")
	if err != nil {
		return nil, cobra.ShellCompDirectiveNoFileComp
	}
	var hosts []cobra.Completion
	for line := range strings.SplitSeq(string(data), "\n") {
		fields := strings.Fields(line)
		if len(fields) < 2 || !strings.EqualFold(fields[0], "host") {
			continue
		}
		for _, host := range fields[1:] {
			if !strings.ContainsAny(host, "*?!") {
				hosts = append(hosts, host)
			}
		}
	}
	return hosts, cobra.ShellCompDirectiveNoFileComp
}

// noTicket is the exit status of open when there is no connection: what ssh
// says when it has none.
const noTicket = 255

func openCommand() *cobra.Command {
	var (
		wait    int
		direct  bool
		session string
	)
	cmd := &cobra.Command{
		Use:     "open TICKET [REMOTE COMMAND]",
		GroupID: "agent",
		Short:   "Run a command through the connection of a ticket, in a tmux session on the host",
		Long: `Run REMOTE COMMAND through the connection of TICKET, in a window of a tmux
session on the host (screen where there is no tmux, directly where there is
neither). The session is made when it is not there and used again when it is.
The command goes on when the connection or this call ends; its output (stdout
and stderr together) is printed as it comes and its exit status is returned;
stdin is not passed on. Without REMOTE COMMAND you are attached to the session.

open never opens a connection and never asks: exit status 255 when there is
none. One that the service is opening again is waited for.

A command whose result did not arrive (connection lost, call interrupted) leaves
output and exit status on the host, in the directory below ~/.cache/sshush that
is named on stderr at its start.`,
		Example: `  sshush open "${ticket}" ./long-running-job --all
  sshush open --direct "${ticket}" 'sh -s' < script.sh`,
		Args:              cobra.MinimumNArgs(1),
		ValidArgsFunction: completeTickets(proto.StateOpen),
		RunE: func(cmd *cobra.Command, args []string) error {
			id := args[0]
			if err := record.CheckID(id); err != nil {
				return err
			}
			if !validSession(session) {
				return fmt.Errorf("not a session name: %s", session)
			}
			if wait < 0 {
				return fmt.Errorf("--wait takes a number of seconds")
			}
			dir, err := paths.Ensure()
			if err != nil {
				return err
			}
			destination, err := waitOpen(id, wait)
			if err != nil {
				return err
			}
			words := args[1:]
			through := throughSocket(dir, id, destination)
			switch {
			case direct:
				return execSSH(append(through, words...))
			case len(words) == 0:
				if !term.IsTerminal(os.Stdin) {
					return exitWith(1, "attaching to the session needs a terminal")
				}
				return execSSH(append(append([]string{"-t"}, through...), remote.Attach(session)))
			}
			// as ssh does it: the words joined by spaces, taken apart by the shell of the host
			result := fmt.Sprintf("%s-%d-%d", time.Now().Format("20060102-150405"), os.Getpid(), time.Now().UnixNano()%100000)
			run := exec.Command(paths.SSH(), append(through, "sh -s")...)
			run.Stdin = strings.NewReader(remote.Script(session, result, strings.Join(words, " ")))
			run.Stdout, run.Stderr = os.Stdout, os.Stderr
			status := exitCode(run.Run())
			// 255 is ssh saying that the connection went away (or the script that
			// the session did not work): then nothing proves that the result arrived
			if status != noTicket {
				forget := exec.Command(paths.SSH(), append(through, remote.Forget(result))...)
				forget.Run()
			}
			if status != 0 {
				return exitError{code: status}
			}
			return nil
		},
	}
	cmd.Flags().SetInterspersed(false)
	cmd.Flags().IntVarP(&wait, "wait", "w", 60, "seconds to wait for a connection that is being opened again")
	cmd.Flags().BoolVarP(&direct, "direct", "d", false,
		"run REMOTE COMMAND as ssh does: stdin passed on, stdout and stderr apart, ended with the connection")
	cmd.Flags().StringVarP(&session, "session", "s", "sshush", "name of the tmux or screen session")
	return cmd
}

func validSession(name string) bool {
	// tmux gives "." and ":" a meaning of their own in the name of a session
	if name == "" {
		return false
	}
	for _, character := range name {
		if !(character == '_' || character == '-' || character >= 'a' && character <= 'z' ||
			character >= 'A' && character <= 'Z' || character >= '0' && character <= '9') {
			return false
		}
	}
	return true
}

// throughSocket is ssh through the open connection and nothing else.
// ProxyCommand: the connection may go away between the look at it and this
// call, and ssh would then quietly make one of its own. Through the socket no
// proxy is used; without it this one fails at once.
func throughSocket(dir, id, destination string) []string {
	// No config either: the connection is made, and a setting of the default
	// config (RemoteCommand) must not get in the way of one granted with -F.
	return []string{"-F", "/dev/null", "-o", "ControlMaster=no", "-o", "ControlPath=" + paths.Control(dir, id),
		"-o", "BatchMode=yes", "-o", "ProxyCommand=false", destination}
}

// execSSH lets ssh take the place of this process, so a signal sent to it ends
// ssh and with it the remote command.
func execSSH(args []string) error {
	ssh := paths.SSH()
	err := syscall.Exec(ssh, append([]string{ssh}, args...), os.Environ())
	return exitWith(noTicket, "cannot run %s: %v", ssh, err)
}

func exitCode(err error) int {
	if err == nil {
		return 0
	}
	var exit *exec.ExitError
	if errors.As(err, &exit) {
		if code := exit.ExitCode(); code >= 0 {
			return code
		}
	}
	return noTicket
}

// waitOpen returns the destination of the open connection of id, waiting for
// one the service opens again.
func waitOpen(id string, wait int) (string, error) {
	conn, err := dial()
	if err != nil {
		// no service: a connection it left may still be there
		if destination := savedDestination(id); destination != "" && controlOpen(id, destination) {
			return destination, nil
		}
		return "", exitWith(noTicket, "no connection of ticket %s, and no sshush service is running: "+
			"get a ticket with 'sshush ask DESTINATION'", id)
	}
	defer conn.Close()
	if err := conn.Send(proto.Request{Op: proto.OpWait, ID: id, Seconds: wait}); err != nil {
		return "", exitWith(noTicket, "%v", err)
	}
	for {
		var event proto.Event
		if err := conn.Receive(&event); err != nil {
			return "", exitWith(noTicket, "the sshush service stopped")
		}
		switch event.Type {
		case proto.EventTicket:
			return event.Destination, nil
		case proto.EventWaiting:
			fmt.Fprintf(os.Stderr, "The connection of ticket %s is gone: waiting for the sshush service to open it again.\n", id)
		case proto.EventError:
			if strings.HasPrefix(event.Message, "no ticket") {
				return "", exitWith(noTicket, "no ticket %s: get one with 'sshush ask DESTINATION'", id)
			}
			return "", exitWith(noTicket, "the connection of ticket %s is not back within %d seconds: try again later", id, wait)
		}
	}
}

// savedDestination is the destination of id as the last service saved it.
func savedDestination(id string) string {
	data, err := os.ReadFile(paths.State(paths.Dir()))
	if err != nil {
		return ""
	}
	var saved []struct {
		ID          string `json:"id"`
		Destination string `json:"destination"`
		Ticket      bool   `json:"ticket"`
	}
	if json.Unmarshal(data, &saved) != nil {
		return ""
	}
	for _, s := range saved {
		if s.ID == id && s.Ticket && record.CheckDestination(s.Destination) == nil {
			return s.Destination
		}
	}
	return ""
}

func controlOpen(id, destination string) bool {
	return exec.Command(paths.SSH(), "-F", "/dev/null", "-O", "check",
		"-o", "ControlPath="+paths.Control(paths.Dir(), id), destination).Run() == nil
}

func pathCommand() *cobra.Command {
	return &cobra.Command{
		Use:               "path TICKET",
		GroupID:           "agent",
		Short:             "Print the control socket of a connection, for ssh, scp or rsync with -o ControlPath=",
		Example:           `  scp -o ControlPath="$(sshush path "${ticket}")" file user@jump.example.com:`,
		Args:              cobra.ExactArgs(1),
		ValidArgsFunction: completeTickets(proto.StateOpen),
		RunE: func(cmd *cobra.Command, args []string) error {
			if err := record.CheckID(args[0]); err != nil {
				return err
			}
			path := paths.Control(paths.Dir(), args[0])
			if _, err := os.Stat(path); err != nil {
				return exitWith(1, "no ticket %s", args[0])
			}
			fmt.Println(path)
			return nil
		},
	}
}
