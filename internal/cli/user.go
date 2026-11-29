package cli

import (
	"errors"
	"fmt"
	"os"
	"os/signal"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/mittwald/cli-kit/format"
	"github.com/mittwald/cli-kit/notice"
	"github.com/mittwald/cli-kit/pick"
	"github.com/mittwald/cli-kit/term"
	"github.com/spf13/cobra"
	xterm "golang.org/x/term"

	"github.com/dgrieser/sshush/internal/proto"
	"github.com/dgrieser/sshush/internal/record"
)

func grantCommand() *cobra.Command {
	var (
		yes     bool
		persist string
		relogin string
	)
	cmd := &cobra.Command{
		Use:     "grant [DESTINATION] [-- SSH OPTIONS]",
		GroupID: "user",
		Short:   "Grant the asks, or open a connection to a destination; then stay and answer the hosts",
		Long: `Without DESTINATION: show what was asked for and have the service open the
connections you grant; prints their tickets. With DESTINATION: open a connection
to it, asked for or not, and print its ticket.

With --relogin TICKET: close the connection of TICKET and log in again under
the same ticket, so the service keeps the password you type - for a connection
opened while it kept none (after a restart of the service, or a host that let
you in by key then). What the ticket kept before is forgotten. The connection
is gone for the time of the login: what runs through it with 'open --direct'
ends, what runs in the tmux session on the host goes on. A login that fails
leaves the ticket to the service, which opens it again as a lost one. When
another grant runs, the host asks there, and this one ends with the result.

Then it stays, until you end it with Ctrl-C: it takes the asks as they come,
and it is the terminal where the hosts ask for your login (password, second
factor, an unknown host key) - also when the service opens a lost connection
again and has no answer of its own. Only one grant runs at a time. It starts
the service when it is not running.

grant needs a terminal. That keeps an agent from granting by mistake; what
really keeps it out is your login, so a host that lets your keys in without one
is not protected by this tool.`,
		Example: `  sshush grant
  sshush grant user@jump.example.com -- -p 2222
  sshush grant --relogin "${ticket}"`,
		ValidArgsFunction: completeHosts,
		RunE: func(cmd *cobra.Command, args []string) error {
			destination, options, err := splitDash(cmd, args)
			if err != nil {
				return err
			}
			if persist != "" && !record.ValidPersist(persist) {
				return fmt.Errorf("not a time: %s", persist)
			}
			if relogin != "" {
				if destination != "" || len(options) > 0 {
					return fmt.Errorf("--relogin takes a ticket, not a destination as well")
				}
				if err := record.CheckID(relogin); err != nil {
					return err
				}
			}
			// A person decides, and the host needs somewhere to ask for the login.
			if !term.IsTerminal(os.Stdin) {
				return exitWith(1, "sshush grant needs a terminal: it is for the user, not for an agent")
			}
			conn, err := ensureService()
			if err != nil {
				return err
			}
			defer conn.Close()
			// a ticket to log in again under goes with the attach: the service
			// could start to open it again for the new terminal before a later
			// request
			first, err := request(conn, proto.Request{Op: proto.OpAttach, ID: relogin})
			if err != nil {
				return exitWith(1, "the sshush service stopped")
			}
			if relogin != "" && first.Type == proto.EventError && first.Message == proto.GrantRunning {
				// the running grant answers the host
				return reloginThroughGrant(relogin)
			}
			if first.Type == proto.EventError {
				return exitWith(1, "%s", first.Message)
			}
			g := &granter{conn: conn, yes: yes, persist: persist, skipped: map[string]bool{}, watching: first.Watching,
				target: relogin, relogin: relogin != ""}
			if destination != "" {
				dir, err := os.Getwd()
				if err != nil {
					return err
				}
				g.target = destination
				if err := conn.Send(proto.Request{Op: proto.OpGrant, Destination: destination, Options: options,
					Dir: dir, Persist: persist}); err != nil {
					return err
				}
			}
			return g.run()
		},
	}
	cmd.Flags().BoolVarP(&yes, "yes", "y", false, "grant every ask without a question")
	cmd.Flags().StringVarP(&persist, "persist", "p", "",
		`close the connection after this long without use (default of the service: 8h; "yes" for never)`)
	cmd.Flags().StringVarP(&relogin, "relogin", "r", "",
		"log in again under TICKET, so the service keeps the password you type")
	cmd.RegisterFlagCompletionFunc("relogin", completeTickets(proto.StateOpen, proto.StateGone))
	return cmd
}

// granter is the running grant.
type granter struct {
	conn     *proto.Conn
	yes      bool
	persist  string
	target   string // the destination named, until its result
	relogin  bool   // target is a ticket to log in again under
	skipped  map[string]bool
	watching int
	told     bool
	// deferred: asks that came while the named destination was being opened
	deferred []proto.Event
	// inputting: the person is being asked; the terminal state to restore
	mu        sync.Mutex
	inputting bool
	state     *xterm.State
}

var errInterrupted = exitError{code: 130, message: ""}

func (g *granter) run() error {
	// buffered: the end of the service must reach the reader while the person
	// is being asked
	events := make(chan proto.Event, 256)
	go func() {
		defer close(events)
		for {
			var event proto.Event
			if err := g.conn.Receive(&event); err != nil {
				// a question on the terminal waits for a key that will not
				// matter any more: end here, the terminal as it was
				g.mu.Lock()
				if g.inputting {
					if g.state != nil {
						xterm.Restore(int(os.Stdin.Fd()), g.state)
					}
					fmt.Fprintln(os.Stderr)
					notice.Errorf("the sshush service stopped")
					os.Exit(1)
				}
				g.mu.Unlock()
				return
			}
			events <- event
		}
	}()
	signals := make(chan os.Signal, 1)
	signal.Notify(signals, os.Interrupt, syscall.SIGTERM)
	defer signal.Stop(signals)
	for {
		if g.target == "" && !g.told {
			g.say("the service watches %d connection(s); waiting for asks and for what hosts ask (Ctrl-C to end)", g.watching)
			g.told = true
		}
		select {
		case <-signals:
			fmt.Fprintln(os.Stderr)
			g.say("ended, the connections stay as they are")
			return errInterrupted
		case event, ok := <-events:
			if !ok {
				return exitWith(1, "the sshush service stopped")
			}
			if err := g.handle(event); err != nil {
				return err
			}
		}
	}
}

// input asks the person on the terminal.
func (g *granter) input(opts pick.InputOptions) (string, error) {
	g.mu.Lock()
	g.inputting = true
	g.state, _ = xterm.GetState(int(os.Stdin.Fd()))
	g.mu.Unlock()
	defer func() {
		g.mu.Lock()
		g.inputting = false
		g.mu.Unlock()
	}()
	return pick.Input(os.Stdin, os.Stderr, opts)
}

func (g *granter) say(format string, args ...any) {
	fmt.Fprintf(os.Stderr, "%s %s\n", time.Now().Format("15:04:05"), fmt.Sprintf(format, args...))
}

func (g *granter) handle(event proto.Event) error {
	switch event.Type {
	case proto.EventAsk:
		if g.skipped[event.ID] || event.Record == nil {
			return nil
		}
		if g.target != "" {
			g.deferred = append(g.deferred, event)
			return nil
		}
		fmt.Fprint(os.Stderr, "\a")
		fmt.Fprintln(os.Stderr, line(*event.Record))
		decision := proto.Yes
		if !g.yes {
			answer, err := g.input(pick.InputOptions{Prompt: "Grant? [Y]es / [n]ot now / [d]eny: "})
			if err != nil {
				return g.interrupted(err)
			}
			switch strings.ToLower(strings.TrimSpace(answer)) {
			case "", "y", "yes":
			case "d", "deny":
				decision = proto.Deny
				fmt.Fprintln(os.Stderr, "Denied.")
			default:
				decision = proto.NotNow
			}
		}
		if decision != proto.Yes {
			// an ask you said "not now" to comes up again with the next grant
			g.skipped[event.ID] = true
			g.told = false
		} else {
			// the grant is at rest again only with the result of the opening
			fmt.Fprintln(os.Stderr, "Opening it; what the host asks for comes up here.")
		}
		return g.conn.Send(proto.Request{Op: proto.OpDecide, ID: event.ID, Decision: decision, Persist: g.persist})
	case proto.EventQuestion:
		fmt.Fprintf(os.Stderr, "\a\nsshush: %s (%s) asks:\n", term.PlainLine(event.Destination), event.ID)
		answer, err := g.input(pick.InputOptions{Prompt: "%s", Subject: event.Prompt, Secret: event.Hidden})
		if err != nil {
			return g.interrupted(err)
		}
		if !event.Hidden {
			// the field is gone once answered: what was said stays on screen
			fmt.Fprintf(os.Stderr, "%s %s\n", term.PlainLine(event.Prompt), term.PlainLine(answer))
		}
		return g.conn.Send(proto.Request{Op: proto.OpAnswer, Question: event.Question, Answer: answer})
	case proto.EventInfo:
		fmt.Fprintf(os.Stderr, "\a\nsshush: %s (%s): %s\n", term.PlainLine(event.Destination), event.ID, term.PlainLine(event.Message))
	case proto.EventResult:
		named := event.Named
		g.told = false
		if named {
			g.target = ""
			if !event.OK {
				if g.relogin {
					return exitWith(1, "%s", event.Message)
				}
				return exitWith(1, "no connection to %s: %s", event.Destination, event.Message)
			}
		}
		if named && g.relogin {
			g.relogin = false
			g.say("%s (%s): %s", term.PlainLine(event.Destination), event.ID, event.Message)
		} else if event.OK {
			fmt.Fprintf(os.Stderr, "Ticket of %s:\n", event.Destination)
			fmt.Println(event.ID)
		}
		if named {
			// the asks that came meanwhile
			deferred := g.deferred
			g.deferred = nil
			for _, ask := range deferred {
				if ask.ID == event.ID {
					continue
				}
				if err := g.handle(ask); err != nil {
					return err
				}
			}
		}
		if event.OK {
			return nil
		}
		g.skipped[event.ID] = true
		notice.Errorf("no connection to %s: %s. The ask stays", event.Destination, event.Message)
	}
	return nil
}

func (g *granter) interrupted(err error) error {
	if errors.Is(err, pick.ErrInterrupted) {
		g.say("ended, the connections stay as they are")
		return errInterrupted
	}
	return err
}

// line is one line of status.
func line(r proto.Record) string {
	state := r.State
	if state == proto.StateLogin {
		state = proto.StateGone
	}
	options := ""
	if len(r.Options) > 0 {
		options = "[" + term.PlainLine(strings.Join(r.Options, " ")) + "]  "
	}
	age := format.Age(r.Since, time.Now())
	text := fmt.Sprintf("%-4s  %s  %s  %s  %sfrom %s", state, r.ID, term.PlainLine(r.Destination), age, options,
		term.PlainLine(r.Dir))
	if r.State == proto.StateLogin {
		text += "  needs your login"
	}
	if r.Kept {
		text += "  password kept"
	}
	return text
}

// reloginThroughGrant has the service log in again under id, with the running
// grant answering the host.
func reloginThroughGrant(id string) error {
	conn, err := dial()
	if err != nil {
		return exitWith(1, "no sshush service is running")
	}
	defer conn.Close()
	fmt.Fprintf(os.Stderr, "Logging in again; what the host asks for comes up on the terminal of the running sshush grant.\n")
	event, err := request(conn, proto.Request{Op: proto.OpRelogin, ID: id})
	if err != nil {
		return exitWith(1, "the sshush service stopped")
	}
	if !event.OK {
		return exitWith(1, "%s", event.Message)
	}
	fmt.Fprintln(os.Stderr, event.Message)
	return nil
}

func statusCommand() *cobra.Command {
	return &cobra.Command{
		Use:     "status",
		GroupID: "user",
		Short:   "List the asks and the connections",
		Args:    cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			conn, err := dial()
			if err != nil {
				notice.Warnf("no sshush service is running: no asks, and a connection that is gone stays gone")
				return nil
			}
			defer conn.Close()
			event, err := request(conn, proto.Request{Op: proto.OpStatus})
			if err != nil {
				return exitWith(1, "the sshush service stopped")
			}
			for _, r := range event.Records {
				fmt.Println(line(r))
			}
			return nil
		},
	}
}

func closeCommand() *cobra.Command {
	return &cobra.Command{
		Use:               "close TICKET",
		GroupID:           "user",
		Short:             "Close the connection and forget its password, or take back an ask",
		Args:              cobra.ExactArgs(1),
		ValidArgsFunction: completeTickets(proto.StateOpen, proto.StateAsk),
		RunE: func(cmd *cobra.Command, args []string) error {
			if err := record.CheckID(args[0]); err != nil {
				return err
			}
			conn, err := dial()
			if err != nil {
				return exitWith(1, "no sshush service is running")
			}
			defer conn.Close()
			event, err := request(conn, proto.Request{Op: proto.OpClose, ID: args[0]})
			if err != nil {
				return exitWith(1, "the sshush service stopped")
			}
			if event.Type == proto.EventError {
				return exitWith(1, "%s", event.Message)
			}
			return nil
		},
	}
}
