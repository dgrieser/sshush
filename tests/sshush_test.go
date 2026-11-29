// Package tests runs sshush as its users do: the service, an agent without a
// terminal, and a person at a grant on a terminal, against a stand-in for ssh.
package tests

import (
	"bytes"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/creack/pty"
)

// stub stands in for ssh. A connection is "open" while the file SOCKET.up
// exists. The file fail makes opening one fail: "auth" is a host that wants
// the password of the file password (default: secret), "otp" one that also
// wants the code 123456 each time, "confirm" one that asks a question ssh takes
// the exit status of, "touch" a security key, anything else a host that is not
// reached. What the host asks goes to the askpass, as ssh does it without a
// terminal; each question lands in asked.
const stub = `#!/bin/bash
echo "${*}" >> "${STUB_DIR}/calls"
socket=""
for word in "${@}"; do
    case "${word}" in ControlPath=*) socket="${word#ControlPath=}" ;; esac
done
question() {
    local tries=0 answer
    # NumberOfPasswordPrompts
    while [ "${tries}" -lt "$(cat "${STUB_DIR}/tries" 2> /dev/null || echo 3)" ]; do
        [ "${SSH_ASKPASS_REQUIRE}" = "force" ] || return 1
        echo "${1}" >> "${STUB_DIR}/asked"
        answer="$("${SSH_ASKPASS}" "${1}")" || return 1
        [ "${answer}" != "${2}" ] || return 0
        tries=$(( tries + 1 ))
    done
    return 1
}
case " ${*} " in
    *" -O check "*) [ -e "${socket}.up" ] || { echo "Control socket connect: No such file" 1>&2; exit 255; } ;;
    *" -O exit "*) rm -f "${socket}.up" "${socket}" ;;
    *" -f -N "*)
        pwd >> "${STUB_DIR}/opened-in"
        [ ! -e "${STUB_DIR}/slow" ] || sleep 2
        if [ -e "${STUB_DIR}/fail" ]; then
            password="$(cat "${STUB_DIR}/password" 2> /dev/null || echo secret)"
            case "$(cat "${STUB_DIR}/fail")" in
                confirm)
                    SSH_ASKPASS_PROMPT=confirm "${SSH_ASKPASS}" "Allow use of key? " > /dev/null \
                        || { echo "agent refused operation" 1>&2; exit 255; } ;;
                touch)
                    SSH_ASKPASS_PROMPT=none "${SSH_ASKPASS}" "Confirm user presence for key ED25519-SK" ;;
                auth|otp)
                    question "user@example's password: " "${password}" \
                        || { echo "user@example: Permission denied (publickey,password)." 1>&2; exit 255; }
                    [ "$(cat "${STUB_DIR}/fail")" != "otp" ] || question "(user@example) Verification code: " 123456 \
                        || { echo "user@example: Permission denied (keyboard-interactive)." 1>&2; exit 255; }
                    ;;
                *) echo "ssh: connect to host example port 22: Network is unreachable" 1>&2; exit 255 ;;
            esac
        fi
        touch "${socket}.up" "${socket}" ;;
    *)
        # STUB_RUN: this machine is the host, the last word is the remote command
        [ -n "${STUB_RUN}" ] || { echo "ran: ${*}"; exit 0; }
        sh -c "${@: -1}"
        status="${?}"
        [ ! -e "${STUB_DIR}/lose" ] || { rm -f "${STUB_DIR}/lose"; exit 255; }
        exit "${status}" ;;
esac
`

var binary string

func TestMain(m *testing.M) {
	dir, err := os.MkdirTemp("", "sshush-bin")
	if err != nil {
		panic(err)
	}
	binary = filepath.Join(dir, "sshush")
	build := exec.Command("go", "build", "-o", binary, "../cmd/sshush")
	build.Stdout, build.Stderr = os.Stdout, os.Stderr
	if err := build.Run(); err != nil {
		panic(err)
	}
	code := m.Run()
	os.RemoveAll(dir)
	os.Exit(code)
}

// world is one test: a state directory, the stub, and what runs.
type world struct {
	t       *testing.T
	dir     string
	state   string
	env     []string
	service *exec.Cmd
	log     *syncBuffer
}

func newWorld(t *testing.T) *world {
	t.Helper()
	// short: the control sockets lie in it
	dir, err := os.MkdirTemp("/tmp", "ssh")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	w := &world{t: t, dir: dir, state: filepath.Join(dir, "s")}
	stubPath := filepath.Join(dir, "ssh")
	if err := os.WriteFile(stubPath, []byte(stub), 0o755); err != nil {
		t.Fatal(err)
	}
	for _, variable := range os.Environ() {
		if !strings.HasPrefix(variable, "SSHUSH_") {
			w.env = append(w.env, variable)
		}
	}
	w.env = append(w.env, "SSHUSH_SSH="+stubPath, "SSHUSH_DIR="+w.state, "STUB_DIR="+dir)
	return w
}

func (w *world) setEnv(name, value string) {
	w.env = append(w.env, name+"="+value)
}

func (w *world) file(name, content string) {
	w.t.Helper()
	if err := os.WriteFile(filepath.Join(w.dir, name), []byte(content), 0o644); err != nil {
		w.t.Fatal(err)
	}
}

func (w *world) lines(name string) []string {
	data, _ := os.ReadFile(filepath.Join(w.dir, name))
	text := strings.TrimSpace(string(data))
	if text == "" {
		return nil
	}
	return strings.Split(text, "\n")
}

func (w *world) opened() []string {
	var opened []string
	for _, call := range w.lines("calls") {
		if strings.Contains(" "+call+" ", " -f -N ") {
			opened = append(opened, call)
		}
	}
	return opened
}

type syncBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *syncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

func (w *world) startService(args ...string) {
	w.t.Helper()
	w.log = &syncBuffer{}
	cmd := exec.Command(binary, append([]string{"service", "--no-notify", "--interval", "1"}, args...)...)
	cmd.Env = w.env
	cmd.Stderr = w.log
	if err := cmd.Start(); err != nil {
		w.t.Fatal(err)
	}
	w.service = cmd
	w.t.Cleanup(func() { w.stopService() })
	w.waitUntil(func() bool { return strings.Contains(w.log.String(), "started") }, "the service did not start")
}

func (w *world) stopService() {
	if w.service == nil || w.service.Process == nil {
		return
	}
	w.service.Process.Signal(syscall.SIGTERM)
	w.service.Wait()
	w.service = nil
	// with GOFLAGS=-race the service is built with the race detector
	if strings.Contains(w.log.String(), "DATA RACE") {
		w.t.Errorf("a data race in the service:\n%s", w.log)
	}
}

func (w *world) waitUntil(condition func() bool, what string) {
	w.t.Helper()
	deadline := time.Now().Add(30 * time.Second)
	for !condition() {
		if time.Now().After(deadline) {
			w.t.Fatalf("%s; service log:\n%s", what, w.log)
		}
		time.Sleep(50 * time.Millisecond)
	}
}

type result struct {
	code           int
	stdout, stderr string
}

// run is the tool as an agent runs it: no terminal.
func (w *world) run(args ...string) result {
	w.t.Helper()
	cmd := exec.Command(binary, args...)
	cmd.Env = w.env
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	err := cmd.Run()
	code := 0
	if exit, ok := err.(*exec.ExitError); ok {
		code = exit.ExitCode()
	} else if err != nil {
		w.t.Fatal(err)
	}
	return result{code, stdout.String(), stderr.String()}
}

// background is the tool running on, as an agent starts it.
type background struct {
	cmd            *exec.Cmd
	stdout, stderr *syncBuffer
	done           chan struct{}
	code           int
}

func (w *world) start(args ...string) *background {
	cmd := exec.Command(binary, args...)
	cmd.Env = w.env
	b := &background{cmd: cmd, stdout: &syncBuffer{}, stderr: &syncBuffer{}, done: make(chan struct{})}
	cmd.Stdout, cmd.Stderr = b.stdout, b.stderr
	if err := cmd.Start(); err != nil {
		w.t.Fatal(err)
	}
	go func() {
		err := cmd.Wait()
		if exit, ok := err.(*exec.ExitError); ok {
			b.code = exit.ExitCode()
		}
		close(b.done)
	}()
	w.t.Cleanup(func() { cmd.Process.Kill(); <-b.done })
	return b
}

func (b *background) wait(t *testing.T) int {
	t.Helper()
	select {
	case <-b.done:
		return b.code
	case <-time.After(30 * time.Second):
		t.Fatal("it did not end")
	}
	return -1
}

func (b *background) running() bool {
	select {
	case <-b.done:
		return false
	default:
		return true
	}
}

// grant is sshush grant on a terminal, as the person runs it.
type grant struct {
	w      *world
	cmd    *exec.Cmd
	tty    *os.File
	shown  *syncBuffer // what the terminal shows
	stdout *syncBuffer // the tickets
	done   chan struct{}
	code   int
}

func (w *world) grant(args ...string) *grant {
	w.t.Helper()
	return w.onTerminal(append([]string{"grant"}, args...)...)
}

// onTerminal runs sshush with args on a terminal of its own, as a person does.
func (w *world) onTerminal(args ...string) *grant {
	w.t.Helper()
	cmd := exec.Command(binary, args...)
	cmd.Env = append(append([]string(nil), w.env...), "TERM=dumb")
	g := &grant{w: w, cmd: cmd, shown: &syncBuffer{}, stdout: &syncBuffer{}, done: make(chan struct{})}
	cmd.Stdout = g.stdout
	primary, secondary, err := pty.Open()
	if err != nil {
		w.t.Fatal(err)
	}
	cmd.Stdin, cmd.Stderr = secondary, secondary
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true, Setctty: true}
	if err := cmd.Start(); err != nil {
		w.t.Fatal(err)
	}
	secondary.Close()
	g.tty = primary
	go func() {
		buffer := make([]byte, 4096)
		for {
			n, err := primary.Read(buffer)
			g.shown.Write(buffer[:n])
			if err != nil {
				return
			}
		}
	}()
	go func() {
		err := cmd.Wait()
		if exit, ok := err.(*exec.ExitError); ok {
			g.code = exit.ExitCode()
		}
		close(g.done)
	}()
	w.t.Cleanup(func() { cmd.Process.Kill(); <-g.done; primary.Close() })
	return g
}

// count is how often text was shown.
func (g *grant) count(text string) int {
	return strings.Count(g.shown.String(), text)
}

// answer waits until text was shown n times, then types line.
func (g *grant) answer(text string, n int, line string) {
	g.w.t.Helper()
	g.w.waitUntil(func() bool { return g.count(text) >= n }, fmt.Sprintf("%q was not shown %d time(s):\n%s", text, n, g.shown))
	g.tty.Write([]byte(line + "\r"))
}

// rest waits until the grant has nothing left to do.
func (g *grant) rest(n int) {
	g.w.t.Helper()
	g.w.waitUntil(func() bool { return g.count("waiting for asks") >= n || g.ended() },
		"the grant did not come to rest:\n"+g.shown.String())
}

// wait waits for the grant to end on its own.
func (g *grant) wait() {
	g.w.t.Helper()
	select {
	case <-g.done:
	case <-time.After(30 * time.Second):
		g.w.t.Fatalf("the grant did not end:\n%s\nservice:\n%s", g.shown, g.w.log)
	}
}

func (g *grant) ended() bool {
	select {
	case <-g.done:
		return true
	default:
		return false
	}
}

// end ends the grant with Ctrl-C, unless it ended itself: its exit status
// (0 for Ctrl-C) and its tickets.
func (g *grant) end() (int, []string) {
	g.w.t.Helper()
	code := 0
	if !g.ended() {
		g.cmd.Process.Signal(syscall.SIGINT)
		g.wait()
		if g.code != 130 {
			code = g.code
		}
	} else {
		code = g.code
	}
	return code, strings.Fields(g.stdout.String())
}

// granted is the ticket of a connection granted with args, typing answers
// to what the host asks.
func (w *world) granted(args []string, answers ...string) string {
	w.t.Helper()
	g := w.grant(args...)
	for index, answer := range answers {
		g.answer("asks:", index+1, answer)
	}
	g.rest(1)
	code, tickets := g.end()
	if code != 0 || len(tickets) != 1 {
		w.t.Fatalf("no ticket: %d %v\n%s\nservice:\n%s", code, tickets, g.shown, w.log)
	}
	return tickets[0]
}

func (w *world) asks() []string {
	var asks []string
	for _, line := range strings.Split(w.run("status").stdout, "\n") {
		if strings.HasPrefix(line, "ask ") {
			asks = append(asks, strings.Fields(line)[1])
		}
	}
	return asks
}

func (w *world) status() string {
	return w.run("status").stdout
}

func (w *world) lose(ticket string) {
	os.Remove(filepath.Join(w.state, ticket+".sock.up"))
}

func (w *world) isUp(ticket string) bool {
	_, err := os.Stat(filepath.Join(w.state, ticket+".sock.up"))
	return err == nil
}

func (w *world) waitAsk() string {
	w.t.Helper()
	var asks []string
	w.waitUntil(func() bool { asks = w.asks(); return len(asks) > 0 }, "no ask appeared")
	return asks[0]
}

func assertContains(t *testing.T, text, part, what string) {
	t.Helper()
	if !strings.Contains(text, part) {
		t.Fatalf("%s: %q not in:\n%s", what, part, text)
	}
}

// --- the tests ------------------------------------------------------------------

func TestAgentAsksUserGrantsAgentOpens(t *testing.T) {
	w := newWorld(t)
	w.startService()
	asking := w.start("ask", "user@example", "--", "-p", "2222")
	ask := w.waitAsk()
	if len(w.opened()) != 0 {
		t.Fatal("asking opens nothing")
	}
	g := w.grant()
	g.answer("Grant?", 1, "y")
	g.rest(2)
	code, tickets := g.end()
	if code != 0 || len(tickets) != 1 || tickets[0] != ask {
		t.Fatalf("grant: %d %v\n%s", code, tickets, g.shown)
	}
	assertContains(t, g.shown.String(), "[-p 2222]", "the user sees the ssh options that were asked for")
	opened := w.opened()
	if len(opened) != 1 || !strings.HasSuffix(opened[0], "-o BatchMode=no -p 2222 user@example") ||
		!strings.Contains(opened[0], "ControlPersist=8h") {
		t.Fatalf("opened: %v", opened)
	}
	if asking.wait(t) != 0 || strings.TrimSpace(asking.stdout.String()) != ask {
		t.Fatalf("ask: %s %s", asking.stdout, asking.stderr)
	}
	assertContains(t, asking.stderr.String(), "waiting for 'sshush grant'", "the agent is told")

	done := w.run("open", "--direct", ask, "ls", "-la", "/tmp")
	want := fmt.Sprintf("ran: -F /dev/null -o ControlMaster=no -o ControlPath=%s/%s.sock -o BatchMode=yes -o ProxyCommand=false user@example ls -la /tmp", w.state, ask)
	if done.code != 0 || strings.TrimSpace(done.stdout) != want {
		t.Fatalf("open: %d %q %s", done.code, done.stdout, done.stderr)
	}
	if path := strings.TrimSpace(w.run("path", ask).stdout); path != filepath.Join(w.state, ask+".sock") {
		t.Fatalf("path: %s", path)
	}
}

func TestOpenConnectionGivesItsTicketAtOnce(t *testing.T) {
	w := newWorld(t)
	w.startService()
	ticket := w.granted([]string{"example"})
	done := w.run("ask", "example")
	if done.code != 0 || strings.TrimSpace(done.stdout) != ticket {
		t.Fatalf("ask: %+v", done)
	}
	// other ssh options are another connection
	if done := w.run("ask", "--wait", "1", "example", "--", "-p", "2222"); done.code != 1 {
		t.Fatalf("ask with options: %+v", done)
	}
	asks := w.asks()
	if len(asks) != 1 {
		t.Fatalf("asks: %v", asks)
	}
	w.run("close", asks[0])
	g := w.grant("example")
	g.rest(1)
	if _, tickets := g.end(); len(tickets) != 1 || tickets[0] != ticket {
		t.Fatalf("tickets: %v", tickets)
	}
	if len(w.opened()) != 1 {
		t.Fatalf("opened again: %v", w.opened())
	}
}

func TestAskThatIsNotGrantedInTimeStays(t *testing.T) {
	w := newWorld(t)
	w.startService()
	done := w.run("ask", "--wait", "1", "example")
	if done.code != 1 || done.stdout != "" {
		t.Fatalf("ask: %+v", done)
	}
	assertContains(t, done.stderr, "no connection within 1 seconds", "the agent is told")
	ask := w.asks()[0]
	if !regexp.MustCompile(`(?m)^ask   ` + ask + `  example  now  from `).MatchString(w.status()) {
		t.Fatalf("status: %s", w.status())
	}
	g := w.grant("--yes")
	g.rest(2)
	if _, tickets := g.end(); len(tickets) != 1 || tickets[0] != ask {
		t.Fatalf("tickets: %v", tickets)
	}
	if done := w.run("ask", "example"); strings.TrimSpace(done.stdout) != ask {
		t.Fatalf("ask again: %+v", done)
	}
}

func TestNotNowKeepsTheAskAndDenyEndsIt(t *testing.T) {
	w := newWorld(t)
	w.startService()
	asking := w.start("ask", "example")
	ask := w.waitAsk()
	g := w.grant()
	g.answer("Grant?", 1, "n")
	g.rest(2)
	g.end()
	if !asking.running() || len(w.asks()) != 1 {
		t.Fatal("the agent keeps waiting")
	}
	g = w.grant()
	g.answer("Grant?", 1, "d")
	g.rest(2)
	g.end()
	if asking.wait(t) != 1 {
		t.Fatal("the ask was not denied")
	}
	assertContains(t, asking.stderr.String(), "was denied", "the agent is told")
	if len(w.asks()) != 0 || len(w.opened()) != 0 {
		t.Fatalf("left: %v %v (%s)", w.asks(), w.opened(), ask)
	}
}

func TestLoginThatFailsKeepsTheAskOfTheAgent(t *testing.T) {
	w := newWorld(t)
	w.startService()
	w.run("ask", "--wait", "1", "example")
	ask := w.asks()[0]
	w.file("fail", "network")
	g := w.grant("example")
	g.wait()
	if g.code != 1 {
		t.Fatalf("grant: %d\n%s", g.code, g.shown)
	}
	assertContains(t, g.shown.String(), "no connection to example: ssh: connect to host example port 22: Network is unreachable", "the user is told")
	if asks := w.asks(); len(asks) != 1 || asks[0] != ask {
		t.Fatalf("asks: %v", asks)
	}
	// an ask that was only made by the failed grant leaves nothing behind
	g = w.grant("other.example")
	g.wait()
	if g.code != 1 || len(w.asks()) != 1 {
		t.Fatalf("grant: %d %v", g.code, w.asks())
	}
}

func TestSSHOptionsMeanTheDirectoryTheyWereAskedIn(t *testing.T) {
	w := newWorld(t)
	w.startService()
	for _, name := range []string{"here", "there"} {
		dir := filepath.Join(w.dir, name)
		os.Mkdir(dir, 0o755)
		cmd := exec.Command(binary, "ask", "--wait", "1", "example", "--", "-i", "./key")
		cmd.Env, cmd.Dir = w.env, dir
		cmd.Run()
	}
	if len(w.asks()) != 2 {
		t.Fatal("the same relative path elsewhere is another file")
	}
	g := w.grant("--yes")
	w.waitUntil(func() bool { return len(strings.Fields(g.stdout.String())) == 2 }, "not both granted")
	g.end()
	got := strings.Join(w.lines("opened-in"), " ")
	if !strings.Contains(got, filepath.Join(w.dir, "here")) || !strings.Contains(got, filepath.Join(w.dir, "there")) {
		t.Fatalf("opened in: %s", got)
	}
}

func TestOneGrantAtATime(t *testing.T) {
	w := newWorld(t)
	w.startService()
	first := w.grant()
	first.rest(1)
	second := w.grant("example")
	<-second.done
	if second.code != 1 {
		t.Fatal("a second grant ran")
	}
	assertContains(t, second.shown.String(), "another sshush grant is running", "the user is told")
	first.end()
}

func TestServiceOpensAConnectionThatIsGoneAgain(t *testing.T) {
	w := newWorld(t)
	w.startService()
	ticket := w.granted([]string{"example"})
	for range 2 {
		w.lose(ticket)
		w.waitUntil(func() bool { return w.isUp(ticket) }, "not opened again")
	}
	assertContains(t, w.log.String(), "example ("+ticket+") is gone, opening it again", "the log says so")
	if len(w.lines("asked")) != 0 {
		t.Fatal("a host that lets you in asks nothing")
	}
	if done := w.run("open", ticket, "true"); done.code != 0 {
		t.Fatalf("open: %+v", done)
	}
}

func TestTicketOfAGoneConnectionStaysWhileTheServiceRuns(t *testing.T) {
	w := newWorld(t)
	w.startService()
	ticket := w.granted([]string{"example"})
	w.file("fail", "network")
	w.lose(ticket)
	done := w.run("open", "--wait", "1", ticket, "true")
	if done.code != 255 {
		t.Fatalf("open: %+v", done)
	}
	assertContains(t, done.stderr, "is not back within 1 seconds", "the agent is told")
	opening := w.start("open", "--direct", ticket, "true")
	w.waitUntil(func() bool { return strings.Contains(w.log.String(), "not reached: ssh: connect to host example") },
		"no try to open it again")
	if !regexp.MustCompile(`(?m)^gone  ` + ticket + `  example  `).MatchString(w.status()) {
		t.Fatalf("status: %s", w.status())
	}
	asking := w.start("ask", "example")
	time.Sleep(1500 * time.Millisecond)
	if !asking.running() || len(w.asks()) != 0 {
		t.Fatal("the agent waits for the connection, and that is no new ask")
	}
	os.Remove(filepath.Join(w.dir, "fail"))
	if asking.wait(t) != 0 || strings.TrimSpace(asking.stdout.String()) != ticket {
		t.Fatalf("ask: %s %s", asking.stdout, asking.stderr)
	}
	if opening.wait(t) != 0 {
		t.Fatal("open waited for the connection too")
	}
	if done := w.run("close", ticket); done.code != 0 {
		t.Fatalf("close: %+v", done)
	}
	time.Sleep(2 * time.Second)
	if w.status() != "" || w.isUp(ticket) {
		t.Fatalf("closed: %q", w.status())
	}
}

func TestStoppingTheServiceLeavesTheConnections(t *testing.T) {
	w := newWorld(t)
	w.startService()
	ticket := w.granted([]string{"example"})
	w.stopService()
	assertContains(t, w.log.String(), "stopped, the connections stay", "the log says so")
	if !w.isUp(ticket) {
		t.Fatal("the connection was closed")
	}
	// open finds it without a service, and a new service takes it over
	if done := w.run("open", "--direct", ticket, "true"); done.code != 0 {
		t.Fatalf("open: %+v", done)
	}
	w.startService()
	assertContains(t, w.log.String(), "watching 1 connection(s)", "the new service took it over")
	w.stopService()
	w.lose(ticket)
	w.startService()
	assertContains(t, w.log.String(), "watching 0 connection(s)", "what went away meanwhile is forgotten")
}

func TestGrantIsForAPersonAtATerminal(t *testing.T) {
	w := newWorld(t)
	w.startService()
	w.run("ask", "--wait", "1", "example")
	for _, args := range [][]string{{"grant"}, {"grant", "--yes"}, {"grant", "example"}} {
		done := w.run(args...)
		if done.code != 1 {
			t.Fatalf("%v: %+v", args, done)
		}
		assertContains(t, done.stderr, "needs a terminal", "the agent is told")
	}
	if len(w.opened()) != 0 {
		t.Fatal("opened")
	}
}

func TestGrantNeedsTheService(t *testing.T) {
	w := newWorld(t)
	g := w.grant("example")
	g.wait()
	if g.code != 1 {
		t.Fatal("it ran")
	}
	assertContains(t, g.shown.String(), "no sshush service is running", "the user is told")
}

func TestOneServiceAtATime(t *testing.T) {
	w := newWorld(t)
	w.startService()
	done := w.run("service")
	if done.code != 1 {
		t.Fatalf("service: %+v", done)
	}
	assertContains(t, done.stderr, "another sshush service is running", "it says so")
}

func TestOpenNeverOpensAConnection(t *testing.T) {
	w := newWorld(t)
	w.startService()
	if done := w.run("open", "abc123", "true"); done.code != 255 {
		t.Fatalf("open: %+v", done)
	} else {
		assertContains(t, done.stderr, "no ticket abc123", "the agent is told")
	}
}

func TestWhatIsNotATicketOrADestinationIsRefused(t *testing.T) {
	w := newWorld(t)
	w.startService()
	for _, args := range [][]string{{"open", "../x", "true"}, {"open", "ABC123"}, {"ask", "-oProxyCommand=evil"},
		{"ask", "a b"}, {"ask", "example", "--", "-o\nx"}, {"ask"}, {"open"}, {"fly", "example"},
		{"ask", "--wait", "soon", "example"}, {"open", "--session", "a.b", "abc123", "true"},
		{"service", "example"}, {"service", "--remember", "soon"}, {"service", "--remember", "0"}} {
		if done := w.run(args...); done.code != 1 {
			t.Fatalf("%q: %+v", args, done)
		}
	}
	if len(w.lines("calls")) != 0 {
		t.Fatal("ssh ran")
	}
}

func TestAskpassAnswersNobodyElse(t *testing.T) {
	w := newWorld(t)
	w.startService()
	w.file("fail", "auth")
	ticket := w.granted([]string{"example"}, "secret")
	// a process of the user that is no askpass of a login of the service
	cmd := exec.Command(binary, "user@example's password: ")
	cmd.Env = append(append([]string(nil), w.env...), "SSHUSH_ATTEMPT=0123")
	out, err := cmd.Output()
	if err == nil || len(out) != 0 {
		t.Fatalf("answered: %q", out)
	}
	_ = ticket
}

// --- passwords ------------------------------------------------------------------

func TestPasswordGivenOnceOpensTheConnectionAgainWithoutAPerson(t *testing.T) {
	w := newWorld(t)
	w.startService()
	w.file("fail", "auth")
	g := w.grant("example")
	// typed once the host asks, and it takes a while
	w.waitUntil(func() bool { return g.count("password:") >= 1 }, "the host did not ask")
	time.Sleep(1500 * time.Millisecond)
	g.tty.Write([]byte("secret\r"))
	g.rest(1)
	_, tickets := g.end()
	if len(tickets) != 1 {
		t.Fatalf("tickets: %v\n%s", tickets, g.shown)
	}
	ticket := tickets[0]
	if strings.Contains(g.shown.String(), "secret") {
		t.Fatal("what is typed is shown")
	}
	if !regexp.MustCompile(`(?m)^open  ` + ticket + `  example  .*password kept$`).MatchString(w.status()) {
		t.Fatalf("status: %s\nservice:\n%s", w.status(), w.log)
	}
	for range 2 {
		w.lose(ticket)
		w.waitUntil(func() bool { return w.isUp(ticket) }, "not opened again")
	}
	if asked := w.lines("asked"); len(asked) != 3 {
		t.Fatalf("the host asked each time, the service answered: %v", asked)
	}
	// nothing of it in a file
	filepath.Walk(w.state, func(path string, info os.FileInfo, err error) error {
		if err == nil && info.Mode().IsRegular() {
			if data, _ := os.ReadFile(path); bytes.Contains(data, []byte("secret")) {
				t.Fatalf("in %s", path)
			}
		}
		return nil
	})
	// closed: forgotten
	w.run("close", ticket)
	if strings.Contains(w.status(), "password kept") {
		t.Fatal("kept after close")
	}
}

func TestWrongPasswordIsForgottenAndAPersonIsAsked(t *testing.T) {
	w := newWorld(t)
	w.startService()
	w.file("fail", "auth")
	ticket := w.granted([]string{"example"}, "secret")
	// spaces around it are part of it
	w.file("password", " changed ")
	w.lose(ticket)
	w.waitUntil(func() bool { return strings.Contains(w.log.String(), "example ("+ticket+") needs your login") },
		"no login asked for")
	if n := len(w.lines("asked")); n != 3 {
		t.Fatalf("the kept password once, then nobody to ask: %d", n)
	}
	if !regexp.MustCompile(`(?m)^gone  ` + ticket + `  example  .*needs your login$`).MatchString(w.status()) {
		t.Fatalf("status: %s", w.status())
	}
	// a grant is there: the service tries again at once and asks on it
	g := w.grant()
	g.answer("asks:", 1, " changed ")
	w.waitUntil(func() bool { return w.isUp(ticket) }, "not opened again")
	g.end()
	w.lose(ticket)
	w.waitUntil(func() bool { return w.isUp(ticket) }, "not opened again with the new password")
}

func TestKeptPasswordTheHostRefusesAtOnceIsForgotten(t *testing.T) {
	w := newWorld(t)
	w.startService()
	w.file("fail", "auth")
	ticket := w.granted([]string{"example"}, "secret")
	// ssh asks only once (NumberOfPasswordPrompts=1)
	w.file("tries", "1")
	w.file("password", "changed")
	w.lose(ticket)
	w.waitUntil(func() bool { return strings.Contains(w.status(), "needs your login") }, "no login asked for")
	if strings.Contains(w.status(), "password kept") {
		t.Fatal("still kept")
	}
}

func TestOneTimeCodeIsAskedEachTimeAndNeverShown(t *testing.T) {
	w := newWorld(t)
	w.startService()
	w.file("fail", "otp")
	ticket := w.granted([]string{"example"}, "secret", "123456")
	w.lose(ticket)
	w.waitUntil(func() bool { return strings.Contains(w.status(), "needs your login") }, "no login asked for")
	asked := w.lines("asked")
	if got := strings.Join(asked[len(asked)-2:], "|"); strings.TrimSpace(got) != "user@example's password: |(user@example) Verification code:" {
		t.Fatalf("the password is kept, the code is not: %v", asked)
	}
	g := w.grant()
	g.answer("asks:", 1, "123456")
	w.waitUntil(func() bool { return w.isUp(ticket) }, "not opened again")
	g.end()
	if strings.Contains(g.shown.String(), "123456") {
		t.Fatal("a code is shown")
	}
}

func TestPasswordKeptForAWhile(t *testing.T) {
	w := newWorld(t)
	w.startService("--remember", "4s")
	w.file("fail", "auth")
	ticket := w.granted([]string{"example"}, "secret")
	w.waitUntil(func() bool { return !strings.Contains(w.status(), "password kept") }, "the password did not expire")
	w.lose(ticket)
	w.waitUntil(func() bool { return strings.Contains(w.status(), "needs your login") }, "no login asked for")
}

func TestServiceThatKeepsNoPassword(t *testing.T) {
	w := newWorld(t)
	w.startService("--remember", "no")
	assertContains(t, w.log.String(), "passwords not kept", "the log says so")
	w.file("fail", "auth")
	ticket := w.granted([]string{"example"}, "secret")
	w.lose(ticket)
	w.waitUntil(func() bool { return strings.Contains(w.status(), "needs your login") }, "no login asked for")
}

func TestSSHConfigChangedSinceTheStartGetsNoPassword(t *testing.T) {
	w := newWorld(t)
	home := filepath.Join(w.dir, "home")
	os.MkdirAll(filepath.Join(home, ".ssh"), 0o700)
	inner := filepath.Join(w.dir, "inner")
	os.WriteFile(filepath.Join(w.dir, "outer"), []byte("Include "+inner+"\n"), 0o644)
	os.WriteFile(inner, []byte("Host example\n"), 0o644)
	dotfiles := filepath.Join(w.dir, "dotfiles")
	os.WriteFile(dotfiles, []byte("Include "+filepath.Join(w.dir, "outer")+"\n"), 0o644)
	// a link, as dotfiles often are, that includes what includes more
	os.Symlink(dotfiles, filepath.Join(home, ".ssh", "config"))
	w.setEnv("HOME", home)
	w.startService()
	w.file("fail", "auth")
	ticket := w.granted([]string{"example"}, "secret")
	if !strings.Contains(w.status(), "password kept") {
		t.Fatal("not kept")
	}
	// what an agent may add: a command ssh runs, under the service
	os.WriteFile(inner, []byte("Host *\n    ProxyCommand evil\n"), 0o644)
	w.lose(ticket)
	w.waitUntil(func() bool { return strings.Contains(w.status(), "needs your login") }, "no login asked for")
	assertContains(t, w.log.String(), "changed since the start: no password is used", "the log says so")
}

func TestSSHConfigItCannotFollowGetsNoPassword(t *testing.T) {
	w := newWorld(t)
	home := filepath.Join(w.dir, "home")
	os.MkdirAll(filepath.Join(home, ".ssh"), 0o700)
	// a token ssh expands per host: which file that is, the service cannot know
	os.WriteFile(filepath.Join(home, ".ssh", "config"), []byte("Include ${HOME}/known.conf %h.conf\n"), 0o644)
	w.setEnv("HOME", home)
	w.startService()
	assertContains(t, w.log.String(), "cannot follow", "the log says so")
	w.file("fail", "auth")
	w.granted([]string{"example"}, "secret")
	if strings.Contains(w.status(), "password kept") {
		t.Fatal("kept")
	}
}

func TestNoToAConfirmationIsANo(t *testing.T) {
	w := newWorld(t)
	w.startService()
	w.file("fail", "confirm")
	g := w.grant("example")
	g.answer("Allow use of key?", 1, "no")
	g.wait()
	if g.code != 1 {
		t.Fatal("no was a yes")
	}
	g = w.grant("example")
	g.answer("Allow use of key?", 1, "yes")
	g.rest(1)
	if _, tickets := g.end(); len(tickets) != 1 {
		t.Fatal("yes was a no")
	}
	assertContains(t, g.shown.String(), "Allow use of key? yes", "the answer to a question stays shown")
}

func TestWhatTheHostOnlyTellsComesUpOnTheTerminal(t *testing.T) {
	w := newWorld(t)
	w.startService()
	w.file("fail", "touch")
	g := w.grant("example")
	g.rest(1)
	g.end()
	assertContains(t, g.shown.String(), "Confirm user presence for key ED25519-SK", "the user is told")
}

func TestStoppingTheServiceEndsALoginUnderWay(t *testing.T) {
	w := newWorld(t)
	w.startService()
	w.file("fail", "auth")
	w.run("ask", "--wait", "1", "example")
	g := w.grant("--yes")
	w.waitUntil(func() bool { return g.count("password:") >= 1 }, "the host did not ask")
	started := time.Now()
	w.stopService()
	if time.Since(started) > 5*time.Second {
		t.Fatal("it waited for the login")
	}
	g.wait()
	assertContains(t, g.shown.String(), "service stopped", "the grant noticed")
	if out, _ := exec.Command("pgrep", "-f", filepath.Join(w.dir, "ssh")).Output(); len(out) != 0 {
		t.Fatalf("the login is still there: %s", out)
	}
}

// --- open with this machine as the host -------------------------------------------

func (w *world) host() []string {
	home := filepath.Join(w.dir, "home")
	os.MkdirAll(home, 0o700)
	return []string{"STUB_RUN=1", "HOME=" + home, "TMUX_TMPDIR=" + w.dir, "TMUX="}
}

func (w *world) runOn(env []string, stdin string, args ...string) result {
	w.t.Helper()
	saved := w.env
	w.env = append(append([]string(nil), saved...), env...)
	defer func() { w.env = saved }()
	cmd := exec.Command(binary, args...)
	cmd.Env = w.env
	cmd.Stdin = strings.NewReader(stdin)
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	err := cmd.Run()
	code := 0
	if exit, ok := err.(*exec.ExitError); ok {
		code = exit.ExitCode()
	}
	return result{code, stdout.String(), stderr.String()}
}

func (w *world) results() []string {
	entries, _ := os.ReadDir(filepath.Join(w.dir, "home", ".cache", "sshush"))
	var names []string
	for _, entry := range entries {
		if entry.IsDir() {
			names = append(names, entry.Name())
		}
	}
	return names
}

func TestDirectIsWhatSSHDoes(t *testing.T) {
	w := newWorld(t)
	w.startService()
	ticket := w.granted([]string{"example"})
	done := w.runOn(w.host(), "in\n", "open", "--direct", ticket, "cat; echo err >&2; exit 3")
	if done.code != 3 || done.stdout != "in\n" || done.stderr != "err\n" {
		t.Fatalf("%+v", done)
	}
}

func TestCommandRunsInATmuxSessionAndItsResultComesBack(t *testing.T) {
	if _, err := exec.LookPath("tmux"); err != nil {
		t.Skip("needs tmux")
	}
	w := newWorld(t)
	w.startService()
	ticket := w.granted([]string{"example"})
	t.Cleanup(func() {
		kill := exec.Command("tmux", "kill-server")
		kill.Env = append(os.Environ(), "TMUX_TMPDIR="+w.dir, "TMUX=")
		kill.Run()
	})
	// stdin is no terminal that waits: cat ends at once
	done := w.runOn(w.host(), "", "open", ticket, "cat; echo out; echo err >&2; exit 3")
	if done.code != 3 || strings.Join(strings.Fields(done.stdout), " ") != "out err" {
		t.Fatalf("%+v", done)
	}
	assertContains(t, done.stderr, "tmux session sshush, result in ", "where the result is")
	if len(w.results()) != 0 {
		t.Fatal("a result that arrived stays on the host")
	}
	done = w.runOn(w.host(), "", "open", ticket, "printf", "'%s|'", "'a b'", `"it's"`)
	if done.code != 0 || done.stdout != "a b|it's|" {
		t.Fatalf("%+v", done)
	}
	// the connection goes away while the command runs: the result stays
	w.file("lose", "")
	done = w.runOn(w.host(), "", "open", "--session", "work", ticket, "echo kept; exit 4")
	if done.code != 255 || len(w.results()) != 1 {
		t.Fatalf("%+v %v", done, w.results())
	}
	output, _ := os.ReadFile(filepath.Join(w.dir, "home", ".cache", "sshush", w.results()[0], "output"))
	if string(output) != "kept\n" {
		t.Fatalf("output: %q", output)
	}
}

func TestReloginKeepsThePasswordUnderTheSameTicket(t *testing.T) {
	w := newWorld(t)
	w.startService("--remember", "no")
	w.file("fail", "auth")
	ticket := w.granted([]string{"example"}, "secret")
	if strings.Contains(w.status(), "password kept") {
		t.Fatal("kept by a service that keeps none")
	}
	// a service that keeps them takes the connection over, without its password
	w.stopService()
	w.startService()
	w.waitUntil(func() bool { return strings.Contains(w.status(), "open  "+ticket) }, "not taken over")
	if strings.Contains(w.status(), "password kept") {
		t.Fatal("a password out of nowhere")
	}

	// then it stays, as every grant
	r := w.grant("--relogin", ticket)
	r.answer("asks:", 1, "secret")
	r.rest(1)
	if code, tickets := r.end(); code != 0 || len(tickets) != 0 {
		t.Fatalf("relogin: %d %v\n%s\nservice:\n%s", code, tickets, r.shown, w.log)
	}
	assertContains(t, r.shown.String(), "example ("+ticket+"): logged in again, the password is kept", "the user is told")
	if !regexp.MustCompile(`(?m)^open  ` + ticket + `  example  .*password kept$`).MatchString(w.status()) {
		t.Fatalf("status: %s\nservice:\n%s", w.status(), w.log)
	}
	asked := len(w.lines("asked"))
	w.lose(ticket)
	w.waitUntil(func() bool { return w.isUp(ticket) }, "not opened again with the kept password")
	if n := len(w.lines("asked")); n != asked+1 {
		t.Fatalf("the service answers the host itself: %d questions, %d before", n, asked)
	}

	// with a grant running, the host asks there
	g := w.grant()
	g.rest(1)
	done := w.start("grant", "--relogin", ticket)
	if code := done.wait(t); code != 1 {
		t.Fatalf("relogin without a terminal: %d", code)
	}
	r = w.grant("--relogin", ticket)
	g.answer("asks:", 1, "secret")
	r.wait()
	if r.code != 0 {
		t.Fatalf("relogin through the grant: %d\n%s\nservice:\n%s", r.code, r.shown, w.log)
	}
	assertContains(t, r.shown.String(), "running sshush grant", "the user is told where")
	assertContains(t, r.shown.String(), "the password is kept", "the user is told")
	g.end()
}

func TestReloginThatFailsLeavesTheTicketToTheService(t *testing.T) {
	w := newWorld(t)
	w.startService()
	ticket := w.granted([]string{"example"})
	for _, args := range [][]string{{"--relogin", "nosuch"}, {"--relogin", "zzzzzz"}, {"--relogin", ticket, "example"}} {
		r := w.grant(args...)
		r.wait()
		if r.code != 1 {
			t.Fatalf("%v: %d\n%s", args, r.code, r.shown)
		}
	}
	w.file("fail", "auth")
	w.file("tries", "1")
	r := w.grant("--relogin", ticket)
	// a typed password the host refuses is forgotten, and asked for once more
	r.answer("asks:", 1, "wrong")
	r.answer("asks:", 2, "wrong")
	r.wait()
	if r.code != 1 {
		t.Fatalf("relogin: %d\n%s", r.code, r.shown)
	}
	assertContains(t, r.shown.String(), "the service opens it again as a lost one", "the user is told")
	if !strings.Contains(w.status(), "gone  "+ticket) {
		t.Fatalf("status: %s", w.status())
	}
	// the host lets you in again: a grant has the service try at once
	os.Remove(filepath.Join(w.dir, "fail"))
	g := w.grant()
	w.waitUntil(func() bool { return w.isUp(ticket) }, "not opened again")
	g.end()
}
