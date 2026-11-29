// Package record is what an ask and a ticket are made of: a destination, the
// ssh options asked for and the directory they were given in.
package record

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os/user"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/dgrieser/sshush/internal/sshconf"
)

// Record is an ask or the ticket it became.
type Record struct {
	ID          string    `json:"id"`
	Destination string    `json:"destination"`
	Options     []string  `json:"options,omitempty"`
	Dir         string    `json:"dir"`
	Since       time.Time `json:"since"`
	// Persist is the ControlPersist of the connection, empty for the default.
	Persist string `json:"persist,omitempty"`
	// Asked: an agent asked for it, so a grant that only made it for itself
	// may not take it away again.
	Asked bool `json:"asked,omitempty"`
}

var (
	destinationForm = regexp.MustCompile(`^[]A-Za-z0-9@._:/%[-]+$`)
	idForm          = regexp.MustCompile(`^[a-z0-9]{6}$`)
	timeForm        = regexp.MustCompile(`^([0-9]+[smhdwSMHDW]?)+$`)
)

// CheckDestination refuses what is not user@host or ssh://user@[::1]:22.
func CheckDestination(destination string) error {
	if !destinationForm.MatchString(destination) || strings.HasPrefix(destination, "-") {
		return fmt.Errorf("not a destination: %s", destination)
	}
	return nil
}

// managedLetters are the ssh options the service sets itself for the control
// connection, which an option of the record would override: -S (another
// control socket), -M (-MM: a question for every use) and -O (a control
// command instead of a connection).
const managedLetters = "SMO"

// CheckOptions refuses ssh options that would break a line of the record, and
// those that take the control connection out of the hands of the service.
func CheckOptions(options []string) error {
	for _, option := range options {
		if strings.ContainsAny(option, "\n\r\x00") {
			return fmt.Errorf("an ssh option must not hold a line break")
		}
	}
	// as ssh takes its options apart (getopt): flags come together (-vS x), a
	// value follows its letter or comes as the next word
	wantValue := false
	for _, option := range options {
		if wantValue {
			wantValue = false
			continue
		}
		if len(option) < 2 || option[0] != '-' || option == "--" {
			continue
		}
		for index := 1; index < len(option); index++ {
			letter := option[index]
			if strings.IndexByte(managedLetters, letter) >= 0 {
				return fmt.Errorf("sshush manages the control connection itself: no -%c", letter)
			}
			if strings.IndexByte(optionsWithValue, letter) >= 0 {
				wantValue = index == len(option)-1
				break
			}
		}
	}
	return nil
}

// CheckID refuses what is not a ticket.
func CheckID(id string) error {
	if !idForm.MatchString(id) {
		return fmt.Errorf("not a ticket: %s", id)
	}
	return nil
}

// ValidPersist reports whether value is a time for ControlPersist.
func ValidPersist(value string) bool {
	return value == "yes" || timeForm.MatchString(value)
}

// Seconds is a time such as 1h30m (s, m, h, d, w) in seconds; ok is false for
// anything else.
func Seconds(value string) (int64, bool) {
	if !timeForm.MatchString(value) {
		return 0, false
	}
	var total, number int64
	for _, character := range strings.ToLower(value) {
		if character >= '0' && character <= '9' {
			number = number*10 + int64(character-'0')
			if number > 1<<40 {
				return 0, false
			}
			continue
		}
		total += number * map[rune]int64{'s': 1, 'm': 60, 'h': 3600, 'd': 86400, 'w': 604800}[character]
		number = 0
	}
	return total + number, true
}

// Key is what makes two records the same connection: the destination and, when
// there are ssh options, those and the directory they were given in (-i ./key
// means another file elsewhere).
func (r Record) Key() string {
	if len(r.Options) == 0 {
		return r.Destination
	}
	return strings.Join(append([]string{r.Destination, r.Dir}, r.Options...), "\x00")
}

// SameAs reports whether other is the same connection.
func (r Record) SameAs(other Record) bool {
	return r.Key() == other.Key()
}

// Cwd is where the ssh of the record runs: the directory it was asked in when
// there are ssh options (-i ./key), else /.
func (r Record) Cwd() string {
	if len(r.Options) > 0 {
		return r.Dir
	}
	return "/"
}

// homes are the home directories ssh may read a config from: home, and the
// one of the account where that differs.
func homes(home string) []string {
	all := []string{home}
	if account, err := user.Current(); err == nil && account.HomeDir != "" && account.HomeDir != home {
		all = append(all, account.HomeDir)
	}
	return all
}

// optionsWithValue are the letters of ssh that take a value.
const optionsWithValue = "bceilmopBDEFIJLOQRSwW"

// Hash is what a person grants: the key of the record, and the content of what
// its options make ssh read or run - -F configs with what they include, the
// programs -o commands name. unknown: the options name something it cannot
// follow (an Include in -o, a relative program in a -F config). A library -I
// loads counts as a program.
func (r Record) Hash(home string) (hash string, unknown bool) {
	var configs, settings []string
	// as ssh takes its options apart (getopt): flags come together (-vF x), a
	// value follows its letter or comes as the next word
	want := byte(0)
	for _, option := range r.Options {
		if want != 0 {
			switch want {
			case 'F':
				configs = append(configs, option)
			case 'o':
				settings = append(settings, option)
			case 'I':
				settings = append(settings, "PKCS11Provider "+option)
			}
			want = 0
			continue
		}
		if len(option) < 2 || option[0] != '-' || option == "--" {
			continue
		}
		for index := 1; index < len(option); index++ {
			letter := option[index]
			if !strings.ContainsRune(optionsWithValue, rune(letter)) {
				continue
			}
			value := option[index+1:]
			switch {
			case value == "":
				want = letter
			case letter == 'F':
				configs = append(configs, value)
			case letter == 'o':
				settings = append(settings, value)
			case letter == 'I':
				settings = append(settings, "PKCS11Provider "+value)
			}
			break
		}
	}
	var paths []string
	for _, config := range configs {
		if !filepath.IsAbs(config) {
			config = filepath.Join(r.Dir, config)
		}
		files := sshconf.Config(home, r.Cwd(), config)
		paths = append(paths, files.Paths...)
		unknown = unknown || files.Unknown
	}
	// -o settings are config lines too: the programs of their commands are
	// watched, an Include in them is not followed
	includes, programs, odd := sshconf.Words(strings.Join(settings, "\n"))
	unknown = unknown || odd || len(includes) > 0
	for _, program := range programs {
		if path, ok := sshconf.Program(home, r.Cwd(), program); ok {
			paths = append(paths, path)
		}
	}
	// the config of the account and the one of the system, read where this ssh
	// runs: its relative words
	// mean files there
	for _, configHome := range homes(home) {
		files := sshconf.Config(configHome, r.Cwd(), filepath.Join(configHome, ".ssh", "config"))
		paths = append(paths, files.Paths...)
		unknown = unknown || files.Unknown
	}
	system := sshconf.System(home, r.Cwd())
	paths = append(paths, system.Paths...)
	unknown = unknown || system.Unknown
	digest := sha256.New()
	digest.Write([]byte(r.Key() + "\x00" + sshconf.Hash(slices.Compact(paths))))
	return hex.EncodeToString(digest.Sum(nil)), unknown
}
