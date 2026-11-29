package cli

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/mittwald/cli-kit/fsx"
	"github.com/spf13/cobra"

	"github.com/dgrieser/sshush/internal/daemon"
	"github.com/dgrieser/sshush/internal/paths"
	"github.com/dgrieser/sshush/internal/record"
)

func serviceCommand() *cobra.Command {
	var (
		interval int
		persist  string
		remember string
		noNotify bool
	)
	cmd := &cobra.Command{
		Use:     "service",
		GroupID: "user",
		Short:   "Keep the connections open (what sshush.service runs)",
		Long: `Keep the connections open: opens the connections granted, and every INTERVAL
seconds those that are gone again under their ticket - with the password given
before, else with a desktop notification and the question on the terminal of
grant. A host that cannot be reached is tried again, with growing pauses of up
to 300 seconds. Stopping it leaves the connections open and forgets every
password.

'sshush service install' sets it up as the systemd user unit sshush.service.`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			if interval < 1 {
				return fmt.Errorf("--interval takes a number of seconds")
			}
			if !record.ValidPersist(persist) {
				return fmt.Errorf("not a time: %s", persist)
			}
			opt := daemon.Options{SSH: paths.SSH(), Interval: time.Duration(interval) * time.Second,
				Persist: persist, Keep: true, Notify: !noNotify, Log: os.Stderr}
			switch remember {
			case "yes":
			case "no":
				opt.Keep = false
			default:
				seconds, ok := record.Seconds(remember)
				if !ok || seconds == 0 {
					return fmt.Errorf("not a time: %s", remember)
				}
				opt.Remember = time.Duration(seconds) * time.Second
			}
			dir, err := paths.Ensure()
			if err != nil {
				return err
			}
			opt.Dir = dir
			self, err := os.Executable()
			if err != nil {
				return err
			}
			if opt.Self, err = filepath.EvalSymlinks(self); err != nil {
				return err
			}
			ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
			defer stop()
			if err := daemon.New(opt).Run(ctx); err != nil {
				if errors.Is(err, daemon.ErrRunning) {
					return exitWith(1, "another sshush service is running")
				}
				return err
			}
			return nil
		},
	}
	cmd.Flags().IntVarP(&interval, "interval", "i", 30, "seconds between two looks at the connections")
	cmd.Flags().StringVarP(&persist, "persist", "p", "8h",
		`close a connection after this long without use, once the service is stopped ("yes" for never)`)
	cmd.Flags().StringVarP(&remember, "remember", "r", "yes",
		`how long a password is kept ("yes": as long as its ticket, "no": never)`)
	cmd.Flags().BoolVar(&noNotify, "no-notify", false, "no desktop notifications")
	cmd.AddCommand(installCommand(), uninstallCommand())
	return cmd
}

const unitTemplate = `[Unit]
Description=Keep the SSH connections granted to agents open (sshush)
Documentation=https://github.com/dgrieser/sshush

[Service]
ExecStart=%s service
Restart=on-failure
RestartSec=10
# The connections are processes of this unit: stopping or restarting the
# service leaves them open, and a running service takes them over again.
KillMode=process
# The service makes itself undumpable; no core dump in any case.
LimitCORE=0
NoNewPrivileges=yes
UMask=0077

[Install]
WantedBy=default.target
`

// systemdQuote is path as one word of ExecStart: quoted, with no specifier
// (%) and no escape systemd would expand.
func systemdQuote(path string) string {
	replacer := strings.NewReplacer(`\`, `\\`, `"`, `\"`, "%", "%%", "$", "$$")
	return `"` + replacer.Replace(path) + `"`
}

func unitPath() (string, error) {
	config, err := os.UserConfigDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(config, "systemd", "user", paths.Unit), nil
}

func systemctl(args ...string) error {
	cmd := exec.Command("systemctl", append([]string{"--user"}, args...)...)
	cmd.Stdout, cmd.Stderr = os.Stderr, os.Stderr
	return cmd.Run()
}

func installCommand() *cobra.Command {
	return &cobra.Command{
		Use:   "install",
		Short: "Set the service up as the systemd user unit sshush.service, enabled and started",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			self, err := os.Executable()
			if err != nil {
				return err
			}
			if self, err = filepath.EvalSymlinks(self); err != nil {
				return err
			}
			unit, err := unitPath()
			if err != nil {
				return err
			}
			if err := os.MkdirAll(filepath.Dir(unit), 0o755); err != nil {
				return err
			}
			if strings.ContainsAny(self, "\n\r") {
				return fmt.Errorf("cannot run a program from %q", self)
			}
			if err := fsx.WriteFile(unit, fmt.Appendf(nil, unitTemplate, systemdQuote(self)), 0o644); err != nil {
				return err
			}
			if err := systemctl("daemon-reload"); err != nil {
				return err
			}
			if err := systemctl("enable", paths.Unit); err != nil {
				return err
			}
			// a running one takes the new program
			if err := systemctl("restart", paths.Unit); err != nil {
				return err
			}
			fmt.Fprintf(os.Stderr, "Installed %s, running %s\n", unit, self)
			return nil
		},
	}
}

func uninstallCommand() *cobra.Command {
	return &cobra.Command{
		Use:   "uninstall",
		Short: "Stop the service and remove its systemd user unit; the connections stay",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			unit, err := unitPath()
			if err != nil {
				return err
			}
			systemctl("disable", "--now", paths.Unit)
			if err := os.Remove(unit); err != nil && !os.IsNotExist(err) {
				return err
			}
			return systemctl("daemon-reload")
		},
	}
}
