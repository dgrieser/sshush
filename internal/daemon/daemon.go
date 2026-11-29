// Package daemon is the sshush service: it holds the asks and the tickets,
// opens the connections that are granted, opens a lost one again under its
// ticket, and answers what a host asks with a password it keeps or by asking
// the person at the terminal of a grant.
//
// Passwords live in the memory of the service alone. The process is not
// dumpable: no other process of the user can read its memory (ptrace,
// /proc/PID/mem) and it leaves no core dump; the pages of a password are
// locked against swap. A password goes to an askpass only when the kernel
// says (SO_PEERCRED) that it is this program, run by the ssh the service
// started for that very ticket, and only while the ticket, ~/.ssh and this
// program are as they were when it was granted and when the service started.
package daemon

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/mittwald/cli-kit/fsx"
	"github.com/mittwald/cli-kit/term"
	"golang.org/x/sys/unix"

	"github.com/dgrieser/sshush/internal/paths"
	"github.com/dgrieser/sshush/internal/proto"
	"github.com/dgrieser/sshush/internal/record"
	"github.com/dgrieser/sshush/internal/sshconf"
)

const (
	// maxPause is the longest pause between two tries to reach a host.
	maxPause = 300 * time.Second
	// loginLimit is how long a login may take, the answers of the person included.
	loginLimit = 10 * time.Minute
	// answerLimit is how long the person has for one question of a host.
	answerLimit = 5 * time.Minute
)

// Options of the service.
type Options struct {
	// Dir is the state directory, SSH the ssh to run, Self this program.
	Dir, SSH, Self string
	// Interval between two looks at the connections.
	Interval time.Duration
	// Persist is the default ControlPersist.
	Persist string
	// Keep: passwords are kept at all. Remember: how long, 0 for as long as
	// the ticket lives.
	Keep     bool
	Remember time.Duration
	// Notify: desktop notifications.
	Notify bool
	// Log takes the log lines.
	Log io.Writer
}

type secret struct {
	value   []byte
	pages   []byte
	expires time.Time
}

// newSecret holds value in pages of its own, locked against swap: a lock is
// per page, so a password never shares one with anything that is unlocked.
// It fails when the pages cannot be locked: then the password is not kept.
func newSecret(value string) (*secret, error) {
	size := (len(value)/os.Getpagesize() + 1) * os.Getpagesize()
	pages, err := unix.Mmap(-1, 0, size, unix.PROT_READ|unix.PROT_WRITE, unix.MAP_PRIVATE|unix.MAP_ANONYMOUS)
	if err != nil {
		return nil, err
	}
	if err := unix.Mlock(pages); err != nil {
		unix.Munmap(pages)
		return nil, err
	}
	// not in a core dump of any kind
	_ = unix.Madvise(pages, unix.MADV_DONTDUMP)
	copy(pages, value)
	return &secret{value: pages[:len(value)], pages: pages}, nil
}

// answerLine is the event that gives value to an askpass, as a JSON line in
// locked pages.
func answerLine(value []byte) (*secret, error) {
	const head, tail = `{"type":"answer","ok":true,"answer":"`, "\"}\n"
	// every byte escaped at most as \u00XX
	size := len(head) + 6*len(value) + len(tail)
	line, err := newSecret(string(make([]byte, size)))
	if err != nil {
		return nil, err
	}
	out := line.pages[:0]
	out = append(out, head...)
	const hexDigits = "0123456789abcdef"
	for _, character := range value {
		switch {
		case character == '"' || character == '\\':
			out = append(out, '\\', character)
		case character < 0x20 || character >= 0x7f:
			// a byte outside ASCII is passed as it is (JSON is UTF-8); control
			// characters are escaped
			if character >= 0x80 {
				out = append(out, character)
				continue
			}
			out = append(out, '\\', 'u', '0', '0', hexDigits[character>>4], hexDigits[character&15])
		default:
			out = append(out, character)
		}
	}
	out = append(out, tail...)
	line.value = out
	return line, nil
}

func (s *secret) wipe() {
	clear(s.value)
	if s.pages != nil {
		clear(s.pages)
		_ = unix.Munmap(s.pages)
	}
	s.value, s.pages = nil, nil
}

func (s *secret) live(now time.Time) bool {
	return s.value != nil && (s.expires.IsZero() || now.Before(s.expires))
}

// entry is an ask, or the ticket it became.
type entry struct {
	record.Record
	ticket  bool
	granted bool // an ask that is being opened
	opening bool // a ticket that is being opened again
	open    bool // the connection answered at the last look
	login   bool // gone, and the host wants a person
	// hash is the record as it was granted: what its options make ssh read
	hash    string
	pause   time.Duration
	nextTry time.Time
	secrets map[string]*secret
}

func (e *entry) forgetSecrets() {
	for key, s := range e.secrets {
		s.wipe()
		delete(e.secrets, key)
	}
}

func (e *entry) kept(now time.Time) bool {
	for _, s := range e.secrets {
		if s.live(now) {
			return true
		}
	}
	return false
}

// attempt is one run of ssh that opens a connection.
type attempt struct {
	id      string
	token   string
	pid     int
	trusted bool
	asked   map[string]bool
	served  []string // passwords given since the last question to a person
	person  bool     // a person was needed and not there
}

// Daemon is the service.
type Daemon struct {
	opt   Options
	home  string
	homes []string

	mu          sync.Mutex
	entries     map[string]*entry
	attempts    map[string]*attempt
	term        *session
	fingerprint string
	changed     bool
	change      chan struct{}
	logins      map[int]bool

	ctx context.Context
}

// New makes the service.
func New(opt Options) *Daemon {
	home, _ := os.UserHomeDir()
	homes := []string{home}
	// OpenSSH reads the config of the account's home, whatever $HOME says
	if account, err := user.Current(); err == nil && account.HomeDir != "" && account.HomeDir != home {
		homes = append([]string{account.HomeDir}, homes...)
	}
	return &Daemon{
		opt:      opt,
		home:     home,
		homes:    homes,
		entries:  map[string]*entry{},
		attempts: map[string]*attempt{},
		change:   make(chan struct{}),
		logins:   map[int]bool{},
	}
}

func (d *Daemon) logf(format string, args ...any) {
	fmt.Fprintf(d.opt.Log, "%s %s\n", time.Now().Format("15:04:05"), term.PlainLine(fmt.Sprintf(format, args...)))
}

// bump wakes everybody who waits for a change; d.mu is held.
func (d *Daemon) bump() {
	close(d.change)
	d.change = make(chan struct{})
}

// ErrRunning is another service on the same directory.
var ErrRunning = errors.New("another sshush service is running")

// Run serves until ctx ends. The connections stay open when it ends.
func (d *Daemon) Run(ctx context.Context) error {
	d.ctx = ctx
	// No other process of the user reads this memory, and it never lands in a
	// core dump.
	if err := unix.Prctl(unix.PR_SET_DUMPABLE, 0, 0, 0, 0); err != nil {
		return fmt.Errorf("cannot protect the memory of the service: %w", err)
	}
	if scope, err := os.ReadFile("/proc/sys/kernel/yama/ptrace_scope"); err == nil && strings.TrimSpace(string(scope)) == "0" {
		d.logf("kernel.yama.ptrace_scope is 0: any process of yours can read the memory of another, the ssh of a login included")
	}
	// nothing that a process of the user can put in the way of what it runs
	os.Setenv("PATH", "/usr/sbin:/usr/bin:/sbin:/bin")
	os.Unsetenv("BASH_ENV")
	os.Unsetenv("ENV")

	lock, err := os.OpenFile(filepath.Join(d.opt.Dir, "service.lock"), os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return err
	}
	defer lock.Close()
	if err := unix.Flock(int(lock.Fd()), unix.LOCK_EX|unix.LOCK_NB); err != nil {
		return ErrRunning
	}
	socket := paths.Socket(d.opt.Dir)
	os.Remove(socket)
	listener, err := net.Listen("unix", socket)
	if err != nil {
		return err
	}
	defer os.Remove(socket)
	os.Chmod(socket, 0o600)

	var unknown bool
	d.fingerprint, unknown = sshconf.Fingerprint(d.opt.Self, d.homes...)
	if unknown && d.opt.Keep {
		d.logf("your ssh config has something the service cannot follow the way ssh does (an Include with a token, ~user or an escape, a program named by a relative path): no password is used or kept")
		d.changed = true
	}
	d.load()
	kept := "not kept"
	if d.opt.Keep {
		kept = "kept: as long as the ticket"
		if d.opt.Remember > 0 {
			kept = "kept: " + d.opt.Remember.String()
		}
	}
	d.mu.Lock()
	watching := d.countTickets()
	d.mu.Unlock()
	d.logf("started: watching %d connection(s), passwords %s", watching, kept)

	go func() {
		<-ctx.Done()
		listener.Close()
	}()
	go d.watch(ctx)
	for {
		conn, err := listener.Accept()
		if err != nil {
			if ctx.Err() != nil {
				break
			}
			continue
		}
		go d.serve(conn)
	}
	d.stop()
	return nil
}

// stop ends the logins under way and forgets every password: the open
// connections stay.
func (d *Daemon) stop() {
	d.mu.Lock()
	defer d.mu.Unlock()
	for pid := range d.logins {
		unix.Kill(-pid, unix.SIGTERM)
	}
	for _, e := range d.entries {
		e.forgetSecrets()
		if e.granted && d.term != nil {
			d.term.result(e.ID, e.Destination, false, "the sshush service stopped")
		}
	}
	d.logf("stopped, the connections stay as they are")
}

func (d *Daemon) countTickets() int {
	count := 0
	for _, e := range d.entries {
		if e.ticket {
			count++
		}
	}
	return count
}

// --- state across a restart ---------------------------------------------------

type savedEntry struct {
	record.Record
	Ticket bool `json:"ticket,omitempty"`
}

// load takes the asks and the tickets of the last service. What went away
// while no service was running is not opened again.
func (d *Daemon) load() {
	data, err := os.ReadFile(paths.State(d.opt.Dir))
	if err != nil {
		return
	}
	var saved []savedEntry
	if json.Unmarshal(data, &saved) != nil {
		return
	}
	for _, s := range saved {
		if record.CheckID(s.ID) != nil || record.CheckDestination(s.Destination) != nil || record.CheckOptions(s.Options) != nil {
			continue
		}
		e := &entry{Record: s.Record, ticket: s.Ticket, secrets: map[string]*secret{}}
		if e.ticket {
			if !d.isOpen(e.ID, e.Destination) {
				os.Remove(paths.Control(d.opt.Dir, e.ID))
				continue
			}
			e.open = true
		}
		d.entries[e.ID] = e
	}
	d.mu.Lock()
	d.save()
	d.mu.Unlock()
}

// save writes the asks and the tickets; d.mu is held.
func (d *Daemon) save() {
	saved := make([]savedEntry, 0, len(d.entries))
	for _, e := range d.entries {
		saved = append(saved, savedEntry{Record: e.Record, Ticket: e.ticket})
	}
	sort.Slice(saved, func(i, j int) bool { return saved[i].ID < saved[j].ID })
	data, _ := json.MarshalIndent(saved, "", "  ")
	if err := fsx.WriteFile(paths.State(d.opt.Dir), data, 0o600); err != nil {
		d.logf("cannot write the state: %v", err)
	}
}

// --- requests -----------------------------------------------------------------

func (d *Daemon) serve(raw net.Conn) {
	conn := proto.NewConn(raw)
	defer conn.Close()
	var request proto.Request
	if err := conn.Receive(&request); err != nil {
		return
	}
	ctx, cancel := context.WithCancel(d.ctx)
	defer cancel()
	switch request.Op {
	case proto.OpAsk:
		go closeOnEOF(conn, cancel)
		d.ask(ctx, conn, request)
	case proto.OpStatus:
		d.status(conn)
	case proto.OpClose:
		d.close(conn, request)
	case proto.OpWait:
		go closeOnEOF(conn, cancel)
		d.waitOpen(ctx, conn, request)
	case proto.OpAttach:
		d.attach(ctx, conn, request.ID)
	case proto.OpRelogin:
		// asked outside of the running grant, which answers the host
		ok, message := d.relogin(request.ID)
		conn.Send(proto.Event{Type: proto.EventResult, ID: request.ID, OK: ok, Message: message})
	case proto.OpAskpass:
		// an askpass that is ended takes its question with it
		go closeOnEOF(conn, cancel)
		d.askpass(ctx, conn, request)
	default:
		conn.Send(proto.Event{Type: proto.EventError, Message: "unknown request: " + request.Op})
	}
}

// closeOnEOF cancels when the client goes away.
func closeOnEOF(conn *proto.Conn, cancel func()) {
	var ignored proto.Request
	for conn.Receive(&ignored) == nil {
	}
	cancel()
}

func newID(taken map[string]*entry) string {
	const letters = "abcdefghijklmnopqrstuvwxyz0123456789"
	for {
		buffer := make([]byte, 6)
		rand.Read(buffer)
		for index := range buffer {
			buffer[index] = letters[int(buffer[index])%len(letters)]
		}
		if _, used := taken[string(buffer)]; !used {
			return string(buffer)
		}
	}
}

func randomToken() string {
	buffer := make([]byte, 24)
	rand.Read(buffer)
	return hex.EncodeToString(buffer)
}

// find is the entry of the same connection as r; d.mu is held.
func (d *Daemon) find(r record.Record, ticket bool) *entry {
	for _, e := range d.entries {
		if e.ticket == ticket && e.SameAs(r) {
			return e
		}
	}
	return nil
}

// askFor finds or makes the ask for r; d.mu is held. It returns the ticket
// instead when there is one.
func (d *Daemon) askFor(r record.Record, byAgent bool) (e *entry, created bool) {
	if e := d.find(r, true); e != nil {
		return e, false
	}
	if e := d.find(r, false); e != nil {
		e.Asked = e.Asked || byAgent
		return e, false
	}
	r.ID = newID(d.entries)
	r.Since = time.Now()
	r.Asked = byAgent
	e = &entry{Record: r, secrets: map[string]*secret{}}
	d.entries[r.ID] = e
	d.save()
	d.bump()
	return e, true
}

func requestRecord(request proto.Request) (record.Record, error) {
	if err := record.CheckDestination(request.Destination); err != nil {
		return record.Record{}, err
	}
	if err := record.CheckOptions(request.Options); err != nil {
		return record.Record{}, err
	}
	if request.Persist != "" && !record.ValidPersist(request.Persist) {
		return record.Record{}, fmt.Errorf("not a time: %s", request.Persist)
	}
	dir := request.Dir
	if !filepath.IsAbs(dir) {
		return record.Record{}, fmt.Errorf("not a directory: %s", dir)
	}
	return record.Record{Destination: request.Destination, Options: request.Options, Dir: dir, Persist: request.Persist}, nil
}

// ask: an agent asks for a connection and waits until there is one.
func (d *Daemon) ask(ctx context.Context, conn *proto.Conn, request proto.Request) {
	r, err := requestRecord(request)
	if err != nil {
		conn.Send(proto.Event{Type: proto.EventError, Message: err.Error()})
		return
	}
	r.Persist = ""
	d.mu.Lock()
	e, created := d.askFor(r, true)
	id, ticket := e.ID, e.ticket
	if created {
		d.logf("%s (%s) asked for, from %s", e.Destination, e.ID, e.Dir)
		if d.term != nil {
			d.term.offer(e)
		}
	}
	d.mu.Unlock()
	if ticket && d.isOpen(id, r.Destination) {
		conn.Send(proto.Event{Type: proto.EventTicket, ID: id})
		return
	}
	message := "asked"
	if ticket {
		message = "gone"
	} else if created {
		d.notify("connection to "+r.Destination+" asked for", "Run 'sshush grant' in a terminal.")
	}
	conn.Send(proto.Event{Type: proto.EventWaiting, ID: id, Message: message})
	for {
		d.mu.Lock()
		e, there := d.entries[id]
		open := there && e.ticket && e.open
		change := d.change
		d.mu.Unlock()
		if !there {
			conn.Send(proto.Event{Type: proto.EventError, ID: id, Message: "denied"})
			return
		}
		if open && d.isOpen(id, e.Destination) {
			conn.Send(proto.Event{Type: proto.EventTicket, ID: id})
			return
		}
		select {
		case <-change:
		case <-time.After(2 * time.Second):
		case <-ctx.Done():
			return
		}
	}
}

// waitOpen: open waits until the connection of a ticket is open.
func (d *Daemon) waitOpen(ctx context.Context, conn *proto.Conn, request proto.Request) {
	deadline := time.Now().Add(time.Duration(request.Seconds) * time.Second)
	told := false
	for {
		d.mu.Lock()
		e, there := d.entries[request.ID]
		var destination string
		ticket := false
		if there {
			destination, ticket = e.Destination, e.ticket
		}
		change := d.change
		d.mu.Unlock()
		if !ticket {
			conn.Send(proto.Event{Type: proto.EventError, Message: "no ticket " + request.ID})
			return
		}
		if d.isOpen(request.ID, destination) {
			conn.Send(proto.Event{Type: proto.EventTicket, ID: request.ID, Destination: destination})
			return
		}
		if !told {
			conn.Send(proto.Event{Type: proto.EventWaiting, ID: request.ID, Destination: destination})
			told = true
		}
		if time.Now().After(deadline) {
			conn.Send(proto.Event{Type: proto.EventError, Message: "not back in time"})
			return
		}
		select {
		case <-change:
		case <-time.After(time.Second):
		case <-ctx.Done():
			return
		}
	}
}

func (d *Daemon) status(conn *proto.Conn) {
	d.mu.Lock()
	type look struct {
		id, destination string
	}
	var tickets []look
	for _, e := range d.entries {
		if e.ticket {
			tickets = append(tickets, look{e.ID, e.Destination})
		}
	}
	d.mu.Unlock()
	open := map[string]bool{}
	for _, t := range tickets {
		open[t.id] = d.isOpen(t.id, t.destination)
	}
	d.mu.Lock()
	now := time.Now()
	var records []proto.Record
	for _, e := range d.entries {
		state := proto.StateAsk
		if e.ticket {
			switch {
			case open[e.ID]:
				state = proto.StateOpen
			case e.login:
				state = proto.StateLogin
			default:
				state = proto.StateGone
			}
		}
		records = append(records, proto.Record{ID: e.ID, State: state, Destination: e.Destination,
			Options: e.Options, Dir: e.Dir, Since: e.Since, Kept: e.kept(now)})
	}
	watching := d.countTickets()
	d.mu.Unlock()
	sort.Slice(records, func(i, j int) bool {
		if (records[i].State == proto.StateAsk) != (records[j].State == proto.StateAsk) {
			return records[i].State == proto.StateAsk
		}
		return records[i].Since.Before(records[j].Since)
	})
	conn.Send(proto.Event{Type: proto.EventStatus, Records: records, Watching: watching})
}

// close: the connection is closed and its passwords forgotten, or an ask is
// taken back.
func (d *Daemon) close(conn *proto.Conn, request proto.Request) {
	d.mu.Lock()
	e, there := d.entries[request.ID]
	if !there {
		d.mu.Unlock()
		conn.Send(proto.Event{Type: proto.EventError, Message: "no ticket " + request.ID})
		return
	}
	// The entry goes first: a login under way for it then finds none and
	// closes what it opened.
	delete(d.entries, request.ID)
	e.forgetSecrets()
	d.save()
	d.bump()
	d.mu.Unlock()
	if e.ticket {
		d.disconnect(e.ID, e.Destination)
		d.logf("%s (%s) closed", e.Destination, e.ID)
	} else {
		d.logf("%s (%s) taken back", e.Destination, e.ID)
	}
	conn.Send(proto.Event{Type: proto.EventOK})
}

// --- ssh ----------------------------------------------------------------------

// control sends command (check, exit) to the connection of id, without any
// ssh config (-F /dev/null): one can run commands (Match exec), and the
// service runs nothing it did not see.
func (d *Daemon) control(id, destination, command string) bool {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, d.opt.SSH, "-F", "/dev/null", "-O", command,
		"-o", "ControlPath="+paths.Control(d.opt.Dir, id), destination)
	return cmd.Run() == nil
}

func (d *Daemon) isOpen(id, destination string) bool {
	return d.control(id, destination, "check")
}

func (d *Daemon) disconnect(id, destination string) {
	d.control(id, destination, "exit")
	os.Remove(paths.Control(d.opt.Dir, id))
}

// trusted reports whether the ssh for e may be given the passwords of e; d.mu
// is held.
func (d *Daemon) trusted(e *entry) bool {
	if !d.opt.Keep || d.changed {
		return false
	}
	fingerprint, unknown := sshconf.Fingerprint(d.opt.Self, d.homes...)
	if unknown || fingerprint != d.fingerprint {
		d.logf("~/.ssh or %s changed since the start: no password is used or kept until the service is restarted (systemctl --user restart %s), which forgets them all", d.opt.Self, paths.Unit)
		d.changed = true
		return false
	}
	hash, unknown := e.Hash(d.home)
	if unknown {
		d.logf("%s (%s): its ssh options name something the service cannot follow: no password is used or kept", e.Destination, e.ID)
		return false
	}
	if e.hash == "" {
		e.hash = hash
	} else if e.hash != hash {
		d.logf("%s (%s): what its ssh options make ssh read changed since it was granted: its passwords are forgotten", e.Destination, e.ID)
		e.forgetSecrets()
		e.hash = hash
		return false
	}
	return true
}

// outcome of a run of ssh.
type outcome struct {
	ok       bool
	person   bool // a person was needed and not there
	rejected bool // a kept password was refused and is forgotten
	reason   string
}

// connect opens the connection of id in the background. ssh has no terminal:
// what the host asks goes to the askpass (this program), which asks the
// service.
func (d *Daemon) connect(id string) outcome {
	d.mu.Lock()
	e, there := d.entries[id]
	if !there {
		d.mu.Unlock()
		return outcome{reason: "taken back"}
	}
	r := e.Record
	att := &attempt{id: id, token: randomToken(), asked: map[string]bool{}}
	att.trusted = d.trusted(e)
	d.attempts[att.token] = att
	d.mu.Unlock()
	defer func() {
		d.mu.Lock()
		delete(d.attempts, att.token)
		d.mu.Unlock()
	}()

	persist := r.Persist
	if persist == "" {
		persist = d.opt.Persist
	}
	control := paths.Control(d.opt.Dir, id)
	if !d.isOpen(id, r.Destination) {
		os.Remove(control)
	}
	args := []string{"-f", "-N",
		"-o", "ControlMaster=yes", "-o", "ControlPath=" + control, "-o", "ControlPersist=" + persist,
		"-o", "ServerAliveInterval=15", "-o", "ServerAliveCountMax=3", "-o", "ConnectTimeout=10",
		"-o", "BatchMode=no"}
	args = append(append(args, r.Options...), r.Destination)
	// A file, not a pipe: the connection in the background keeps what it got as
	// stderr open, and reading a pipe to its end waits as long as it lives.
	errors, err := os.CreateTemp(d.opt.Dir, id+".errors.*")
	if err != nil {
		return outcome{reason: err.Error()}
	}
	defer os.Remove(errors.Name())
	defer errors.Close()

	cmd := exec.Command(d.opt.SSH, args...)
	// ssh options may name files (-i ./key, -F ./config): they mean the
	// directory they were asked in
	if info, err := os.Stat(r.Cwd()); err != nil || !info.IsDir() {
		return outcome{reason: "no directory " + r.Cwd() + " to open the connection in"}
	}
	// a place of its own: a relative word of the ssh config means a file there,
	// which the trust checks watch
	cmd.Dir = r.Cwd()
	// ssh runs the commands of its config with $SHELL: /bin/sh reads no
	// startup file when not interactive (zsh would read ~/.zshenv), so only
	// what the trust checks watch runs
	cmd.Env = append(cleanEnv(), "SHELL=/bin/sh", "SSH_ASKPASS="+d.opt.Self, "SSH_ASKPASS_REQUIRE=force",
		"SSHUSH_ATTEMPT="+att.token, "SSHUSH_DIR="+d.opt.Dir)
	cmd.Stderr = errors
	// a session of its own, without a terminal; its group ends with a stop
	cmd.SysProcAttr = &unix.SysProcAttr{Setsid: true}
	if err := cmd.Start(); err != nil {
		return outcome{reason: err.Error()}
	}
	d.mu.Lock()
	att.pid = cmd.Process.Pid
	d.logins[att.pid] = true
	d.mu.Unlock()
	timer := time.AfterFunc(loginLimit, func() { unix.Kill(-att.pid, unix.SIGTERM) })
	err = cmd.Wait()
	timer.Stop()
	d.mu.Lock()
	delete(d.logins, att.pid)
	d.mu.Unlock()

	errors.Seek(0, io.SeekStart)
	text, _ := io.ReadAll(io.LimitReader(errors, 64<<10))
	result := outcome{reason: lastLine(string(text))}
	d.mu.Lock()
	result.person = att.person
	// A kept password the host refused without asking on (ssh may ask only
	// once): forgotten, so the next try asks the person.
	if err != nil && len(att.served) > 0 && strings.Contains(string(text), "Permission denied") {
		if e, there := d.entries[id]; there {
			for _, key := range att.served {
				if s := e.secrets[key]; s != nil {
					s.wipe()
					delete(e.secrets, key)
				}
			}
		}
		result.rejected = true
	}
	d.mu.Unlock()
	result.ok = err == nil && d.isOpen(id, r.Destination)
	if err == nil && !result.ok && result.reason == "" {
		result.reason = "the connection did not come up"
	}
	return result
}

// cleanEnv is the environment of the service without what steers an askpass.
func cleanEnv() []string {
	var env []string
	for _, variable := range os.Environ() {
		name, _, _ := strings.Cut(variable, "=")
		if strings.HasPrefix(name, "SSH_ASKPASS") || strings.HasPrefix(name, "SSHUSH_") || name == "SHELL" ||
			name == "ENV" || name == "BASH_ENV" {
			continue
		}
		env = append(env, variable)
	}
	return env
}

func lastLine(text string) string {
	var last string
	for line := range strings.SplitSeq(text, "\n") {
		line = strings.TrimSpace(line)
		if line != "" && !strings.HasPrefix(line, "Warning: Permanently added") {
			last = line
		}
	}
	return last
}

// --- opening ------------------------------------------------------------------

// openAsk opens the connection of a granted ask and turns it into a ticket.
func (d *Daemon) openAsk(id string) (bool, string) {
	d.mu.Lock()
	e, there := d.entries[id]
	if !there {
		d.mu.Unlock()
		return false, "the ask was taken back"
	}
	destination := e.Destination
	d.mu.Unlock()
	d.logf("%s (%s) granted, opening it", destination, id)
	result := d.connect(id)
	d.mu.Lock()
	defer d.mu.Unlock()
	e, there = d.entries[id]
	if !result.ok {
		if there {
			e.granted = false
		}
		reason := result.reason
		if !there {
			reason = "the ask was taken back"
		}
		if reason == "" {
			reason = "no reason given"
		}
		d.logf("%s (%s) not opened: %s", destination, id, reason)
		d.bump()
		return false, reason
	}
	if !there {
		// taken back during the login: a connection without a ticket would
		// stay open with nothing that lists or closes it
		go d.disconnect(id, destination)
		d.logf("%s (%s) not opened: the ask was taken back", destination, id)
		return false, "the ask was taken back"
	}
	e.ticket, e.granted, e.open, e.login = true, false, true, false
	e.Since = time.Now()
	e.pause = d.opt.Interval
	d.save()
	d.bump()
	d.logf("%s (%s) open", destination, id)
	return true, ""
}

// watch looks at every ticket each interval and opens what is gone again.
func (d *Daemon) watch(ctx context.Context) {
	looked := time.Time{}
	tick := time.NewTicker(time.Second)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
		d.expire()
		if time.Since(looked) < d.opt.Interval && !d.due() {
			continue
		}
		looked = time.Now()
		d.mu.Lock()
		var ids []string
		for id, e := range d.entries {
			if e.ticket && !e.opening {
				ids = append(ids, id)
			}
		}
		d.mu.Unlock()
		sort.Strings(ids)
		for _, id := range ids {
			d.look(id)
		}
	}
}

// due reports whether a ticket wants a try before the next look.
func (d *Daemon) due() bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	now := time.Now()
	for _, e := range d.entries {
		if e.ticket && !e.open && !e.opening && !e.nextTry.IsZero() && !now.Before(e.nextTry) {
			return true
		}
	}
	return false
}

// expire forgets passwords whose time is up.
func (d *Daemon) expire() {
	d.mu.Lock()
	defer d.mu.Unlock()
	now := time.Now()
	for _, e := range d.entries {
		for key, s := range e.secrets {
			if !s.live(now) {
				s.wipe()
				delete(e.secrets, key)
			}
		}
	}
}

// look looks at one ticket and opens it again when it is gone and due.
func (d *Daemon) look(id string) {
	d.mu.Lock()
	e, there := d.entries[id]
	if !there || e.opening {
		d.mu.Unlock()
		return
	}
	destination := e.Destination
	d.mu.Unlock()
	open := d.isOpen(id, destination)
	d.mu.Lock()
	defer d.mu.Unlock()
	e, there = d.entries[id]
	// a relogin may have started meanwhile: it opens the connection itself
	if !there || e.opening {
		return
	}
	if open {
		if !e.open {
			d.logf("%s (%s) open", destination, id)
			d.bump()
		}
		e.open, e.login, e.pause, e.nextTry = true, false, d.opt.Interval, time.Time{}
		return
	}
	if time.Now().Before(e.nextTry) {
		return
	}
	if e.open {
		d.logf("%s (%s) is gone, opening it again", destination, id)
	}
	e.open = false
	e.opening = true
	d.bump()
	go d.reopen(id, destination)
}

// reopen opens the connection of the ticket id again; e.opening is set.
func (d *Daemon) reopen(id, destination string) outcome {
	result := d.connect(id)
	if !result.ok && result.rejected {
		result = d.connect(id)
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	e, there := d.entries[id]
	if !there || !e.ticket {
		if result.ok {
			// closed while the login went on: nobody wants it any more
			go d.disconnect(id, destination)
		}
		return outcome{reason: "the ticket was closed"}
	}
	e.opening = false
	defer d.bump()
	now := time.Now()
	switch {
	case result.ok:
		e.open, e.login, e.pause, e.nextTry = true, false, d.opt.Interval, time.Time{}
		d.logf("%s (%s) open", destination, id)
	case result.person:
		if !e.login {
			d.logf("%s (%s) needs your login: run 'sshush grant' in a terminal", destination, id)
			d.notify(destination+" needs your login", "The connection is gone. Run 'sshush grant' in a terminal.")
		}
		e.login = true
		// tried again as soon as a grant is there to answer
		e.nextTry = now.Add(maxPause)
	default:
		reason := result.reason
		if reason == "" {
			reason = "no reason given"
		}
		d.logf("%s (%s) not reached: %s", destination, id, reason)
		if e.pause == 0 {
			e.pause = d.opt.Interval
		} else if !e.nextTry.IsZero() {
			e.pause = min(e.pause*2, maxPause)
		}
		e.nextTry = now.Add(e.pause)
		d.logf("%s (%s): next try in %d seconds", destination, id, int(e.pause.Seconds()))
	}
	return result
}

// relogin closes the connection of the ticket id and logs in again under the
// same ticket, the person at the grant answering the host: so the service
// keeps a password for a connection that was opened without one (e.g. before
// the service ran). What the ticket kept is forgotten first. message says how
// it went.
func (d *Daemon) relogin(id string) (ok bool, message string) {
	d.mu.Lock()
	destination, refused := d.reserveRelogin(id)
	d.mu.Unlock()
	if refused != "" {
		return false, refused
	}
	return d.runRelogin(id, destination)
}

// reserveRelogin takes the ticket id for a relogin, so the service does not
// open it meanwhile; refused says why it cannot be. d.mu is held.
func (d *Daemon) reserveRelogin(id string) (destination, refused string) {
	if record.CheckID(id) != nil {
		return "", "not a ticket: " + id
	}
	e, there := d.entries[id]
	switch {
	case !there || !e.ticket:
		return "", "no ticket " + id
	case e.opening:
		return "", "the service is opening it already"
	case d.term == nil:
		// nobody to ask: the connection would only be gone
		return "", "no sshush grant runs to answer the host"
	}
	e.forgetSecrets()
	e.open, e.opening, e.login = false, true, false
	d.bump()
	return e.Destination, ""
}

// runRelogin logs in again under the ticket id that reserveRelogin took.
func (d *Daemon) runRelogin(id, destination string) (ok bool, message string) {
	d.logf("%s (%s): logging in again", destination, id)
	d.disconnect(id, destination)
	result := d.reopen(id, destination)
	if !result.ok {
		reason := result.reason
		if result.person {
			reason = "no answer from the grant"
		} else if reason == "" {
			reason = "no reason given"
		}
		return false, reason + "; the connection is gone, the service opens it again as a lost one"
	}
	d.mu.Lock()
	kept := false
	if e, there := d.entries[id]; there {
		kept = e.kept(time.Now())
	}
	d.mu.Unlock()
	if kept {
		return true, "logged in again, the password is kept"
	}
	return true, "logged in again, but no password is kept: the host asked for none, or the service keeps none (journalctl --user -u sshush)"
}

// retryAll: somebody to ask is there, what is gone is tried at once; d.mu is held.
func (d *Daemon) retryAll() {
	for _, e := range d.entries {
		if e.ticket && !e.open {
			e.nextTry = time.Now()
		}
	}
}

func (d *Daemon) notify(summary, body string) {
	if !d.opt.Notify {
		return
	}
	go func() {
		path, err := exec.LookPath("notify-send")
		if err != nil {
			return
		}
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		exec.CommandContext(ctx, path, "--app-name", "sshush", "sshush: "+term.PlainLine(summary),
			term.PlainLine(body)).Run()
	}()
}

// --- what a host asks ---------------------------------------------------------

// isSecret: a password or passphrase worth keeping - not a one-time code, not
// a question. Only the question counts: not a quoted key file, not user@host
// or a path in it (a password of user@code.example is no code).
func isSecret(prompt string) bool {
	var words []string
	for _, word := range strings.Fields(quoted.ReplaceAllString(strings.ToLower(prompt), " ")) {
		if !strings.ContainsAny(word, "@/.") {
			words = append(words, word)
		}
	}
	question := " " + strings.Join(words, " ") + " "
	if !strings.Contains(question, "password") && !strings.Contains(question, "passphrase") {
		return false
	}
	for _, code := range []string{"one-time", "one time", "otp", "token", "verification", "code"} {
		if strings.Contains(question, code) {
			return false
		}
	}
	return true
}

// quoted is a quoted part of a prompt, such as a key file.
var quoted = regexp.MustCompile(`'[^']*'`)

func promptKey(prompt string) string {
	sum := sha256.Sum256([]byte(prompt))
	return hex.EncodeToString(sum[:16])
}

// askpass answers the askpass of a run of ssh.
func (d *Daemon) askpass(ctx context.Context, conn *proto.Conn, request proto.Request) {
	refuse := func(message string) {
		conn.Send(proto.Event{Type: proto.EventAnswer, OK: false, Message: message})
	}
	who, err := peerOf(conn.Raw())
	if err != nil || who.uid != os.Getuid() {
		refuse("who are you?")
		return
	}
	if program, err := executable(who.pid); err != nil || program != resolve(d.opt.Self) {
		refuse("not the askpass of sshush")
		return
	}
	var att *attempt
	// ssh may ask before the service noted its pid
	for range 50 {
		d.mu.Lock()
		att = d.attempts[request.Token]
		ready := att != nil && att.pid != 0
		d.mu.Unlock()
		if att == nil || ready {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if att == nil || att.pid == 0 || !descends(who.pid, att.pid) {
		refuse("no login of sshush asks this")
		return
	}
	prompt := request.Prompt
	d.mu.Lock()
	e := d.entries[att.id]
	if e == nil {
		d.mu.Unlock()
		refuse("taken back")
		return
	}
	destination := e.Destination
	if request.Kind == "none" {
		// only to inform (e.g. touch a security key): nothing to answer
		if d.term != nil {
			d.term.info(att.id, destination, prompt)
		}
		d.mu.Unlock()
		d.notify(destination+" ("+att.id+")", prompt)
		conn.Send(proto.Event{Type: proto.EventAnswer, OK: true})
		return
	}
	key := promptKey(prompt)
	keep := request.Kind != "confirm" && isSecret(prompt)
	// trusted again right now: what ssh runs may have changed during the login
	if keep && att.trusted && d.trusted(e) {
		if s := e.secrets[key]; s != nil && s.live(time.Now()) {
			if !att.asked[key] {
				att.asked[key] = true
				att.served = append(att.served, key)
				// the line is built in locked pages of its own and wiped after:
				// no copy of the password on the heap
				line, err := answerLine(s.value)
				d.mu.Unlock()
				if err != nil {
					refuse("cannot answer")
					return
				}
				conn.Raw().Write(line.value)
				line.wipe()
				return
			}
			// given in this try and asked for again: it was wrong
			s.wipe()
			delete(e.secrets, key)
		}
	}
	att.asked[key] = true
	// the host asks on: what was given before got it further
	att.served = nil
	sess := d.term
	d.mu.Unlock()

	if sess == nil {
		d.mu.Lock()
		att.person = true
		d.mu.Unlock()
		refuse("nobody to ask")
		return
	}
	hidden := request.Kind != "confirm" && !strings.Contains(prompt, "(yes/no")
	answer, ok := sess.question(ctx, att.id, destination, prompt, hidden)
	if !ok {
		d.mu.Lock()
		att.person = true
		d.mu.Unlock()
		refuse("no answer")
		return
	}
	if request.Kind == "confirm" {
		yes := strings.ToLower(strings.TrimSpace(answer))
		conn.Send(proto.Event{Type: proto.EventAnswer, OK: yes == "y" || yes == "yes"})
		return
	}
	if keep && att.trusted {
		d.mu.Lock()
		if e := d.entries[att.id]; e != nil && d.trusted(e) {
			if old := e.secrets[key]; old != nil {
				old.wipe()
			}
			delete(e.secrets, key)
			if s, err := newSecret(answer); err != nil {
				d.logf("%s (%s): the password is not kept, its memory cannot be locked against swap: %v", e.Destination, e.ID, err)
			} else {
				if d.opt.Remember > 0 {
					s.expires = time.Now().Add(d.opt.Remember)
				}
				e.secrets[key] = s
				// refused without a new question: forgotten again
				att.served = append(att.served, key)
			}
		}
		d.mu.Unlock()
	}
	conn.Send(proto.Event{Type: proto.EventAnswer, OK: true, Answer: answer})
}

// --- the grant ------------------------------------------------------------------

// attach: a grant is the terminal of the person. One at a time. relogin: the
// ticket to log in again under, taken before the tickets that are gone are
// tried again (one of them may be it).
func (d *Daemon) attach(ctx context.Context, conn *proto.Conn, relogin string) {
	d.mu.Lock()
	if d.term != nil {
		d.mu.Unlock()
		conn.Send(proto.Event{Type: proto.EventError, Message: proto.GrantRunning})
		return
	}
	sess := newSession(conn)
	d.term = sess
	conn.Send(proto.Event{Type: proto.EventOK, Watching: d.countTickets()})
	var asks []*entry
	for _, e := range d.entries {
		if !e.ticket && !e.granted {
			asks = append(asks, e)
		}
	}
	sort.Slice(asks, func(i, j int) bool { return asks[i].Since.Before(asks[j].Since) })
	for _, e := range asks {
		sess.offer(e)
	}
	if relogin != "" {
		destination, refused := d.reserveRelogin(relogin)
		if refused != "" {
			sess.named(relogin, "", false, refused)
		} else {
			go func() {
				ok, message := d.runRelogin(relogin, destination)
				sess.named(relogin, destination, ok, message)
			}()
		}
	}
	d.retryAll()
	d.bump()
	d.mu.Unlock()
	d.logf("a grant is there to answer")
	defer func() {
		d.mu.Lock()
		if d.term == sess {
			d.term = nil
		}
		d.mu.Unlock()
		sess.end()
		d.logf("the grant ended")
	}()
	for {
		var request proto.Request
		if err := conn.Receive(&request); err != nil {
			return
		}
		switch request.Op {
		case proto.OpAnswer:
			sess.answer(request.Question, request.Answer)
		case proto.OpDecide:
			d.decide(sess, request)
		case proto.OpGrant:
			d.grant(sess, request)
		}
		if ctx.Err() != nil {
			return
		}
	}
}

// decide takes the decision of the person on an ask.
func (d *Daemon) decide(sess *session, request proto.Request) {
	d.mu.Lock()
	e, there := d.entries[request.ID]
	if !there || e.ticket || e.granted {
		d.mu.Unlock()
		sess.result(request.ID, "", false, "the ask was taken back")
		return
	}
	switch request.Decision {
	case proto.Deny:
		delete(d.entries, e.ID)
		e.forgetSecrets()
		d.save()
		d.bump()
		d.mu.Unlock()
		d.logf("%s (%s) denied", e.Destination, e.ID)
		return
	case proto.Yes:
	default:
		d.mu.Unlock()
		return
	}
	if request.Persist != "" && record.ValidPersist(request.Persist) {
		e.Persist = request.Persist
	}
	e.granted = true
	destination := e.Destination
	d.mu.Unlock()
	go func() {
		ok, reason := d.openAsk(request.ID)
		sess.result(request.ID, destination, ok, reason)
	}()
}

// grant opens a connection to a destination the person named, asked for or not.
func (d *Daemon) grant(sess *session, request proto.Request) {
	r, err := requestRecord(request)
	if err != nil {
		sess.named("", request.Destination, false, err.Error())
		return
	}
	d.mu.Lock()
	e, _ := d.askFor(r, false)
	id, ticket, destination := e.ID, e.ticket, e.Destination
	if !ticket {
		if e.granted {
			d.mu.Unlock()
			sess.named(id, destination, false, "it is being opened already")
			return
		}
		if r.Persist != "" {
			e.Persist = r.Persist
		}
		e.granted = true
	} else {
		e.nextTry = time.Now()
	}
	d.mu.Unlock()
	go func() {
		if ticket {
			for {
				if d.isOpen(id, destination) {
					sess.named(id, destination, true, "")
					return
				}
				d.mu.Lock()
				_, there := d.entries[id]
				change := d.change
				d.mu.Unlock()
				if !there {
					sess.named(id, destination, false, "the ticket was closed")
					return
				}
				select {
				case <-change:
				case <-time.After(time.Second):
				case <-sess.done:
					return
				}
			}
		}
		ok, reason := d.openAsk(id)
		if !ok {
			// an ask of an agent stays for the next try, one made here does not
			d.mu.Lock()
			if e, there := d.entries[id]; there && !e.ticket && !e.Asked {
				delete(d.entries, id)
				e.forgetSecrets()
				d.save()
				d.bump()
			}
			d.mu.Unlock()
		}
		sess.named(id, destination, ok, reason)
	}()
}

// session is the connection of the running grant.
type session struct {
	conn      *proto.Conn
	mu        sync.Mutex
	questions map[string]chan string
	done      chan struct{}
	out       chan proto.Event
	once      sync.Once
}

// sessionQueue is how many events a grant may lag behind; one that lags more
// is dropped rather than block the service.
const sessionQueue = 256

func newSession(conn *proto.Conn) *session {
	s := &session{conn: conn, questions: map[string]chan string{}, done: make(chan struct{}),
		out: make(chan proto.Event, sessionQueue)}
	go s.write()
	return s
}

// write sends the events in order, outside every lock of the service.
func (s *session) write() {
	for {
		select {
		case event := <-s.out:
			s.conn.Raw().SetWriteDeadline(time.Now().Add(30 * time.Second))
			if s.conn.Send(event) != nil {
				s.conn.Close()
				return
			}
		case <-s.done:
			return
		}
	}
}

// send queues event; it never blocks.
func (s *session) send(event proto.Event) bool {
	select {
	case s.out <- event:
		return true
	default:
		s.conn.Close()
		return false
	}
}

func (s *session) end() {
	s.once.Do(func() { close(s.done) })
}

func toRecord(e *entry) *proto.Record {
	return &proto.Record{ID: e.ID, State: proto.StateAsk, Destination: e.Destination, Options: e.Options,
		Dir: e.Dir, Since: e.Since}
}

func (s *session) offer(e *entry) {
	s.send(proto.Event{Type: proto.EventAsk, ID: e.ID, Record: toRecord(e)})
}

func (s *session) info(id, destination, message string) {
	s.send(proto.Event{Type: proto.EventInfo, ID: id, Destination: destination, Message: message})
}

func (s *session) result(id, destination string, ok bool, message string) {
	s.send(proto.Event{Type: proto.EventResult, ID: id, Destination: destination, OK: ok, Message: message})
}

// named is the result of the destination the grant named.
func (s *session) named(id, destination string, ok bool, message string) {
	s.send(proto.Event{Type: proto.EventResult, ID: id, Destination: destination, OK: ok, Message: message,
		Named: true})
}

func (s *session) answer(question, answer string) {
	s.mu.Lock()
	ch := s.questions[question]
	delete(s.questions, question)
	s.mu.Unlock()
	if ch != nil {
		ch <- answer
	}
}

// question asks the person and waits for the answer.
func (s *session) question(ctx context.Context, id, destination, prompt string, hidden bool) (string, bool) {
	question := randomToken()
	ch := make(chan string, 1)
	s.mu.Lock()
	s.questions[question] = ch
	s.mu.Unlock()
	defer func() {
		s.mu.Lock()
		delete(s.questions, question)
		s.mu.Unlock()
	}()
	if !s.send(proto.Event{Type: proto.EventQuestion, ID: id, Destination: destination,
		Question: question, Prompt: prompt, Hidden: hidden}) {
		return "", false
	}
	select {
	case answer := <-ch:
		return answer, true
	case <-time.After(answerLimit):
	case <-s.done:
	case <-ctx.Done():
	}
	return "", false
}
