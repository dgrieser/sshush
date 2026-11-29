// Package proto is the protocol between the sshush service and its clients:
// JSON lines over the unix socket of the service, a request from the client,
// events from the service.
package proto

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"sync"
	"time"
)

// Operations of a Request.
const (
	OpAsk     = "ask"     // an agent asks for a connection and waits
	OpStatus  = "status"  // the asks and the tickets
	OpClose   = "close"   // close a connection, or take back an ask
	OpWait    = "wait"    // wait until the connection of a ticket is open
	OpAttach  = "attach"  // a grant: the terminal of the person; with ID a relogin of that ticket
	OpGrant   = "grant"   // grant: open a connection to a destination
	OpDecide  = "decide"  // grant: the decision on an ask
	OpAnswer  = "answer"  // grant: the answer to a question of a host
	OpAskpass = "askpass" // the askpass of ssh: what the host asks
	OpRelogin = "relogin" // log in again under a ticket, the person at the grant answering
)

// GrantRunning is the error of an attach while another grant is attached.
const GrantRunning = "another sshush grant is running: it takes the asks and answers the hosts"

// Decisions on an ask.
const (
	Yes    = "yes"
	NotNow = "no"
	Deny   = "deny"
)

// Event types.
const (
	EventTicket   = "ticket"   // the ticket of an open connection
	EventWaiting  = "waiting"  // the ask waits for a grant, or the connection is being opened again
	EventError    = "error"    // the request failed: Message says why
	EventOK       = "ok"       // done
	EventStatus   = "status"   // Records
	EventAsk      = "ask"      // to a grant: an ask to decide on
	EventQuestion = "question" // to a grant: what a host asks
	EventInfo     = "info"     // to a grant: what a host tells
	EventResult   = "result"   // to a grant: how an ask it granted went
	EventAnswer   = "answer"   // to askpass: the answer
)

// Ticket states in a status.
const (
	StateAsk   = "ask"
	StateOpen  = "open"
	StateGone  = "gone"
	StateLogin = "login" // gone, and the host wants a person
)

// Request is what a client sends.
type Request struct {
	Op          string   `json:"op"`
	ID          string   `json:"id,omitempty"`
	Destination string   `json:"destination,omitempty"`
	Options     []string `json:"options,omitempty"`
	Dir         string   `json:"dir,omitempty"`
	Persist     string   `json:"persist,omitempty"`
	Decision    string   `json:"decision,omitempty"`
	Question    string   `json:"question,omitempty"`
	Answer      string   `json:"answer,omitempty"`
	Token       string   `json:"token,omitempty"`
	Prompt      string   `json:"prompt,omitempty"`
	Kind        string   `json:"kind,omitempty"`
	Seconds     int      `json:"seconds,omitempty"`
}

// Record is an ask or a ticket as a status shows it.
type Record struct {
	ID          string    `json:"id"`
	State       string    `json:"state"`
	Destination string    `json:"destination"`
	Options     []string  `json:"options,omitempty"`
	Dir         string    `json:"dir"`
	Since       time.Time `json:"since"`
	Kept        bool      `json:"kept,omitempty"`
}

// Event is what the service sends.
type Event struct {
	Type        string   `json:"type"`
	ID          string   `json:"id,omitempty"`
	Destination string   `json:"destination,omitempty"`
	Message     string   `json:"message,omitempty"`
	Record      *Record  `json:"record,omitempty"`
	Records     []Record `json:"records,omitempty"`
	Question    string   `json:"question,omitempty"`
	Prompt      string   `json:"prompt,omitempty"`
	Hidden      bool     `json:"hidden,omitempty"`
	Answer      string   `json:"answer,omitempty"`
	OK          bool     `json:"ok,omitempty"`
	Watching    int      `json:"watching,omitempty"`
	// Named: the result of the destination a grant named.
	Named bool `json:"named,omitempty"`
}

// Conn is one connection to the service, either side.
type Conn struct {
	raw     net.Conn
	reader  *bufio.Reader
	writeMu sync.Mutex
}

// maxLine is the longest line either side takes.
const maxLine = 1 << 20

// NewConn wraps a connection.
func NewConn(raw net.Conn) *Conn {
	return &Conn{raw: raw, reader: bufio.NewReaderSize(raw, 64<<10)}
}

// Dial connects to the service at socket.
func Dial(socket string) (*Conn, error) {
	raw, err := net.DialTimeout("unix", socket, 5*time.Second)
	if err != nil {
		return nil, err
	}
	return NewConn(raw), nil
}

// Raw is the connection underneath.
func (c *Conn) Raw() net.Conn { return c.raw }

// Close closes the connection.
func (c *Conn) Close() error { return c.raw.Close() }

// Send writes v as one line.
func (c *Conn) Send(v any) error {
	data, err := json.Marshal(v)
	if err != nil {
		return err
	}
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	_, err = c.raw.Write(append(data, '\n'))
	return err
}

// ErrTooLong is a line longer than either side takes.
var ErrTooLong = errors.New("line too long")

// Receive reads one line into v.
func (c *Conn) Receive(v any) error {
	var line []byte
	for {
		part, isPrefix, err := c.reader.ReadLine()
		if err != nil {
			return err
		}
		line = append(line, part...)
		if len(line) > maxLine {
			return ErrTooLong
		}
		if !isPrefix {
			break
		}
	}
	if err := json.Unmarshal(line, v); err != nil {
		return fmt.Errorf("bad message: %w", err)
	}
	return nil
}
