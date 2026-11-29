# sshush

sshush gives an agent an SSH connection to a host that needs your login, without
the agent ever seeing that login. The agent asks, you grant in a terminal of your
own (password, second factor), and the agent uses the connection through the
ticket it got.

A service of yours holds the connections: OpenSSH control connections in the
background. It opens a lost connection again under the same ticket with the
password you gave, and asks you again only for what it cannot answer itself,
such as a second factor.

```bash
sshush service install                          # once: the systemd user unit sshush.service
ticket="$(sshush ask user@jump.example.com)"     # the agent, waits
sshush grant                                     # you, in a terminal; stays and answers the hosts
sshush open "${ticket}" ./long-running-job --all
sshush open --direct "${ticket}" 'sh -s' < script.sh
sshush open "${ticket}"                          # you: attach to the session on the host
scp -o ControlPath="$(sshush path "${ticket}")" file user@jump.example.com:
sshush grant user@jump.example.com -- -p 2222    # you, without an ask: prints the ticket
sshush grant --relogin "${ticket}"               # you: log in again, the password is kept
sshush status
sshush close "${ticket}"
journalctl --user -u sshush                      # what the service did
```

## Installation

```bash
go install github.com/dgrieser/sshush/cmd/sshush@latest   # or: make install
sshush service install
```

`sshush service install` writes `~/.config/systemd/user/sshush.service` for the
installed binary, enables it and starts it. `sshush grant` and `sshush ask`
start it when it is not running. Without systemd, run `sshush service` in a
terminal of its own.

It needs Linux and OpenSSH. It calls `/usr/bin/ssh` (`$SSHUSH_SSH`), not a wrapper
earlier on the `PATH`. Its state lives in `$XDG_RUNTIME_DIR/sshush`
(`$SSHUSH_DIR`), so it is gone with the session, like the connections.

## Commands

For the agent:

- `ask DESTINATION [-- SSH OPTIONS]` asks for a connection, sends a desktop
  notification and waits (`--wait`, default 300 seconds; `0` waits as long as it
  takes). It prints the ticket. A connection to the same destination with the
  same ssh options that is already open gives its ticket at once, one the
  service is opening again is waited for, and two asks for one host are one ask.
  An ask that is not granted in time stays. `-S`, `-M` and `-O` are refused:
  the service runs the control connection itself.
- `open TICKET [REMOTE COMMAND]` runs the command through the connection, in a
  window of a tmux session on the host (screen where there is no tmux, directly
  where there is neither). The command goes on when the connection or the call
  ends; its output (stdout and stderr together) is printed as it comes and its
  exit status is returned; stdin is not passed on. A result that did not arrive
  (exit status 255) stays on the host, in the directory below `~/.cache/sshush`
  named on stderr when the command starts. Without a command it attaches you to
  the session. `--direct` runs the command as ssh does: stdin passed on, stdout
  and stderr apart, ended with the connection. `open` never opens a connection
  and never asks; it waits for one the service opens again (`--wait`, default 60).
- `path TICKET` prints the control socket, for `ssh`, `scp` or `rsync -e` with
  `-o ControlPath=`.

For you:

- `grant [DESTINATION] [-- SSH OPTIONS]` shows every ask with the directory it
  came from and the ssh options it wants: yes, not now (the ask stays) or deny
  (the agent is told). With a destination it opens a connection to it, asked for
  or not, and prints the ticket. The service opens the connection, and what the
  host asks for (password, second factor, an unknown host key) comes up on the
  terminal of `grant`, a password without echo. Then `grant` stays until Ctrl-C:
  it takes the asks as they come, and it is where hosts ask for your login when
  the service opens a lost connection and has no answer of its own. One `grant`
  runs at a time; `--yes` grants every ask, `--persist` sets how long a
  connection stays without use once the service is stopped. `--relogin TICKET`
  closes the connection of a ticket and logs in again under it, so the service
  keeps the password you type: for a connection opened while it kept none (after
  a restart of the service, or with `--remember no`). The connection is gone for
  the time of the login: `open --direct` calls end, commands in the tmux session
  go on. A login that fails leaves the ticket to the service, which opens it
  again as a lost one. With another `grant` running, the host asks there.
- `status` lists the asks and the connections: `open`, `gone`, `needs your
  login`, `password kept`.
- `close TICKET` closes the connection and forgets its password, or takes back an ask.
- `service` keeps the connections open: it looks at them every 30 seconds
  (`--interval`). A lost one is opened again under its ticket: a host that lets
  you in by key comes back silently, a password you gave is answered by the
  service, a host that cannot be reached is tried again with growing pauses of up
  to 5 minutes. When the host asks for something the service has no answer for,
  it asks on the terminal of a running `grant`; without one you get a desktop
  notification, `status` says `needs your login`, and the service tries again as
  soon as you start `grant`. Stopping or restarting it leaves the connections
  open; a new service takes them over. `--remember TIME` forgets a password after
  that time, `--remember no` keeps none.

## How the login is kept

- The service is one process that holds the asks, the tickets and the passwords
  in its memory. It makes itself non-dumpable: no other process of yours can read
  its memory (ptrace, `/proc/PID/mem`) and it leaves no core dump. A kept password
  lives in pages of its own, locked against swap and wiped when it is forgotten;
  one whose pages cannot be locked is not kept. On its way in from `grant` a
  password passes through ordinary memory of the service, which is freed but not
  wiped: with swap that is not encrypted, such a copy can reach the disk. Nothing
  of a password goes to a file, the environment or a command line. `close`, a
  stop and a restart forget them.
- ssh runs without a terminal, with `SSH_ASKPASS` set to sshush itself. The
  askpass asks the service over its socket, and the service checks with the
  kernel (`SO_PEERCRED`) who asks: your user, the sshush program, and a process
  below the ssh the service started for that very ticket. Anybody else gets
  nothing.
- Even then a kept password goes out only while nothing that ssh may run has
  changed: the ticket's own `-F` configs and the programs its `-o` commands name
  and the libraries `-I` loads since you granted it, and all of `~/.ssh` (but
  `known_hosts`, in the home of your account and in `$HOME`), the system config
  `/etc/ssh/ssh_config`, what these configs include at any depth, the programs
  their commands and the libraries their providers name by path, and the sshush
  binary since the service started. After such a change the host asks you
  instead, until the service is restarted (which forgets every password). A
  config the service cannot follow the way ssh does (an `Include` with a token
  such as `%h`, `~user` or an escape; a command with shell syntax, a variable, a
  glob, an interpreter or a program named by a relative path) makes it keep no
  password at all.
- The ssh of a login runs the commands of its config with `SHELL=/bin/sh`, which
  reads no startup file, and the service runs with a `PATH` of system directories, and its own checks of
  the connections with `ssh -F /dev/null`; `open` uses the connection with
  `-F /dev/null` too.
- A password counts as worth keeping when the prompt asks for a password or
  passphrase and not for a one-time code. One the host refuses is forgotten.
- What the host shows on your terminal is stripped of control characters.

What this does not protect against: an agent that actively attacks your
account as you (it runs as the same user) can still get at a password, e.g. by
replacing sshush and waiting for you to restart the service, or by reading from
your terminal. What really keeps it out is the login only you can give, so a
host that lets your keys in without one is not protected by this tool, and
`grant` needing a terminal only keeps an agent from granting by mistake.
`kernel.yama.ptrace_scope` must be at least 1 (the default of Ubuntu).

## Development

```bash
make test    # unit tests and the integration tests against a stand-in for ssh
make build
```

## License

[0BSD](LICENSE): use it for anything, no conditions, not even attribution.
