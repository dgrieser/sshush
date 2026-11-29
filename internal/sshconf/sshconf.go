// Package sshconf finds what an ssh run of the service may execute besides
// ssh itself: the ssh config files, what they include at any depth, and the
// programs their commands name by path. The service hashes them: a change
// since a grant or since its start means code it did not see, and no kept
// password is given out then.
//
// What it cannot follow the way ssh would (a token in an Include, ~user, an
// escape, a relative program) makes the result Unknown: the service then
// keeps no password at all rather than guess.
package sshconf

import (
	"crypto/sha256"
	"encoding/hex"
	"io"
	"os"
	"os/user"
	"path/filepath"
	"slices"
	"sort"
	"strings"
)

// Files is what a config makes ssh read or run.
type Files struct {
	Paths   []string
	Unknown bool
}

func (f *Files) add(path string) {
	f.Paths = append(f.Paths, path)
}

// maxFiles ends a loop of includes.
const maxFiles = 1000

// Config returns the config files from roots on, with what they include at
// any depth (a relative Include means ~/.ssh, as for ssh), and the programs
// their commands name by an absolute path. home is the home directory.
//
// cwd is where ssh runs: a relative word of a command means a file there. Every
// word of a command is taken for a file that may be: one that is there is
// watched with its content, one that is not with its absence.
func Config(home, cwd string, roots ...string) Files {
	return closure(home, cwd, filepath.Join(home, ".ssh"), roots)
}

// SystemConfig is the config of the system OpenSSH reads after the one of the
// user; a variable for the tests.
var SystemConfig = "/etc/ssh/ssh_config"

// System returns what the system config makes ssh read or run: as Config, but
// a relative Include means a file next to the system config, as for ssh.
func System(home, cwd string) Files {
	return closure(home, cwd, filepath.Dir(SystemConfig), []string{SystemConfig})
}

// closure follows roots and what they include; a relative Include means a file
// in includeDir.
func closure(home, cwd, includeDir string, roots []string) Files {
	var files Files
	seen := map[string]bool{}
	queue := append([]string(nil), roots...)
	for index := 0; index < len(queue) && index < maxFiles; index++ {
		file := queue[index]
		if file == "" || seen[file] {
			continue
		}
		seen[file] = true
		data, err := os.ReadFile(file)
		if err != nil {
			continue
		}
		files.add(file)
		includes, programs, unknown := Words(string(data))
		files.Unknown = files.Unknown || unknown
		for _, program := range programs {
			path, ok := Program(home, cwd, program)
			if !ok {
				files.Unknown = true
				continue
			}
			if isFile(path) || !exists(path) {
				files.add(path)
			}
		}
		for _, word := range includes {
			path, ok := includeIn(home, includeDir, word)
			if !ok {
				files.Unknown = true
				continue
			}
			matches, err := filepath.Glob(path)
			if err != nil {
				files.Unknown = true
				continue
			}
			sort.Strings(matches)
			queue = append(queue, matches...)
		}
	}
	if len(queue) > maxFiles {
		files.Unknown = true
	}
	return files
}

// Expands reports whether ssh would expand something in word (%h, ${NAME}):
// which file that is, is not known here.
func Expands(word string) bool {
	return strings.ContainsAny(word, "%$")
}

// Program is the path of a file a command names: ~/x in home, x in dir when
// dir is given. ok is false for a relative path without dir.
func Program(home, dir, word string) (string, bool) {
	switch {
	case word == "~":
		return home, true
	case strings.HasPrefix(word, "~/"):
		return filepath.Join(home, word[2:]), true
	case strings.HasPrefix(word, "/"):
		return word, true
	case dir != "":
		return filepath.Join(dir, word), true
	}
	return "", false
}

// Include is the path of an Include word as ssh expands it: environment
// variables (${NAME}), the tokens %d %u %i %l %L %%, ~ and ~/, relative to
// ~/.ssh. ok is false for anything else (another token, ~user).
func Include(home, word string) (string, bool) {
	return includeIn(home, filepath.Join(home, ".ssh"), word)
}

func includeIn(home, dir, word string) (string, bool) {
	expanded, ok := expand(home, word)
	if !ok {
		return "", false
	}
	switch {
	case expanded == "~":
		return home, true
	case strings.HasPrefix(expanded, "~/"):
		return filepath.Join(home, expanded[2:]), true
	case strings.HasPrefix(expanded, "~"):
		return "", false
	case strings.HasPrefix(expanded, "/"):
		return expanded, true
	}
	return filepath.Join(dir, expanded), true
}

func expand(home, word string) (string, bool) {
	var out strings.Builder
	for len(word) > 0 {
		index := strings.IndexAny(word, "$%")
		if index < 0 {
			out.WriteString(word)
			break
		}
		out.WriteString(word[:index])
		kind := word[index]
		rest := word[index+1:]
		if kind == '$' {
			if !strings.HasPrefix(rest, "{") {
				return "", false
			}
			end := strings.IndexByte(rest, '}')
			if end < 0 || !validName(rest[1:end]) {
				return "", false
			}
			value, set := os.LookupEnv(rest[1:end])
			if !set {
				return "", false
			}
			out.WriteString(value)
			word = rest[end+1:]
			continue
		}
		if rest == "" {
			return "", false
		}
		switch rest[0] {
		case '%':
			out.WriteByte('%')
		case 'd':
			out.WriteString(home)
		case 'u':
			current, err := user.Current()
			if err != nil {
				return "", false
			}
			out.WriteString(current.Username)
		case 'i':
			current, err := user.Current()
			if err != nil {
				return "", false
			}
			out.WriteString(current.Uid)
		case 'l':
			host, err := os.Hostname()
			if err != nil {
				return "", false
			}
			out.WriteString(host)
		case 'L':
			host, err := os.Hostname()
			if err != nil {
				return "", false
			}
			out.WriteString(strings.SplitN(host, ".", 2)[0])
		default:
			return "", false
		}
		word = rest[1:]
	}
	return out.String(), true
}

func validName(name string) bool {
	if name == "" {
		return false
	}
	for index, character := range name {
		letter := character == '_' || (character >= 'a' && character <= 'z') || (character >= 'A' && character <= 'Z')
		digit := character >= '0' && character <= '9'
		if !letter && !(digit && index > 0) {
			return false
		}
	}
	return true
}

// commandKeywords name programs: their path words are watched.
var commandKeywords = map[string]bool{
	"proxycommand": true, "localcommand": true, "knownhostscommand": true, "match": true,
	// libraries ssh loads
	"pkcs11provider": true, "securitykeyprovider": true,
}

// Words reads the config text as ssh splits it: words by space, quoted ones
// ("dot files/x") as one, the keyword also by "=", which may stand alone. It
// returns the paths of the Include lines, the words of command lines that
// name a path, and whether a line looks like an Include it does not read as
// ssh would (an escape, a mangled keyword).
func Words(text string) (includes, programs []string, unknown bool) {
	for line := range strings.SplitSeq(strings.ReplaceAll(text, "\r\n", "\n"), "\n") {
		words := split(line)
		if len(words) == 0 {
			continue
		}
		keyword := strings.ToLower(words[0])
		arguments := words[1:]
		if len(arguments) > 0 && arguments[0] == "=" {
			arguments = arguments[1:]
		} else if len(arguments) > 0 && strings.HasPrefix(arguments[0], "=") {
			arguments = append([]string{strings.TrimPrefix(arguments[0], "=")}, arguments[1:]...)
		}
		switch {
		case keyword == "include":
			if len(arguments) == 0 || strings.Contains(line, `\`) {
				unknown = true
				continue
			}
			includes = append(includes, arguments...)
		case commandKeywords[keyword] && strings.ContainsAny(strings.Join(arguments, " "), ";&|<>()`$*?[]{}\\\n"):
			// a shell takes it apart, not this: which programs run is not known
			unknown = true
		case commandKeywords[keyword] && (interpreted(arguments) || nestedConfig(arguments)):
			// a program that runs a file named relative to wherever ssh runs:
			// which file, is not known here
			unknown = true
		case commandKeywords[keyword]:
			// every word may name a file: the quoted words whole ("/x/my
			// proxy"), and split, for a shell that takes them apart again,
			// and the value of a short option (-fproxy.awk)
			for _, word := range arguments {
				for _, candidate := range append([]string{word}, strings.Fields(word)...) {
					switch {
					case strings.HasPrefix(candidate, "--"):
						// --file=x: its value; --file x: the next word
						_, value, found := strings.Cut(candidate, "=")
						if !found || value == "" {
							continue
						}
						candidate = value
					case strings.HasPrefix(candidate, "-"):
						if len(candidate) <= 2 {
							continue
						}
						candidate = candidate[2:]
					}
					if strings.HasPrefix(candidate, "~") && candidate != "~" && !strings.HasPrefix(candidate, "~/") {
						// ~user: not followed here
						unknown = true
						continue
					}
					if strings.Contains(candidate, "%") && strings.ContainsAny(candidate, " \t") {
						// a quoted command whole: its words are looked at one by one
						continue
					}
					if strings.Contains(candidate, "%") {
						if strings.Contains(candidate, "/") {
							// a path ssh expands: which file, is not known here
							unknown = true
						}
						// else a host or a port
						continue
					}
					if strings.Contains(candidate, "/") && strings.ContainsAny(candidate, ":=,@") {
						// a path inside a word (EXEC:/x/y, file=/x): not
						// followed here
						unknown = true
						continue
					}
					if !slices.Contains(programs, candidate) {
						programs = append(programs, candidate)
					}
				}
			}
		case strings.Contains(keyword, "include"):
			unknown = true
		}
	}
	return includes, programs, unknown
}

// interpreters run a file given to them.
var interpreters = map[string]bool{"sh": true, "bash": true, "dash": true, "zsh": true, "ksh": true, "fish": true,
	"env": true, "python": true, "python3": true, "perl": true, "ruby": true, "node": true, "php": true,
	"lua": true, "tclsh": true, "busybox": true, "source": true, ".": true}

// interpreted reports whether a command (Match: its exec part) runs an
// interpreter: the file it runs is not followed here.
func interpreted(arguments []string) bool {
	for _, argument := range arguments {
		for _, word := range strings.Fields(argument) {
			if interpreters[filepath.Base(word)] || strings.HasPrefix(filepath.Base(word), "python") {
				return true
			}
		}
	}
	return false
}

// sshTools read ssh configs and options of their own.
var sshTools = map[string]bool{"ssh": true, "scp": true, "sftp": true, "sshpass": true, "autossh": true}

// nestedConfig reports whether a command runs ssh with a config, options or a
// library of its own (-F, -o, -I): those are not followed here.
func nestedConfig(arguments []string) bool {
	var words []string
	for _, argument := range arguments {
		words = append(words, strings.Fields(argument)...)
	}
	for index, word := range words {
		if !sshTools[filepath.Base(word)] {
			continue
		}
		for _, option := range words[index+1:] {
			if len(option) > 1 && option[0] == '-' && option[1] != '-' && strings.ContainsAny(option[1:], "FIo") {
				return true
			}
		}
	}
	return false
}

// split takes one config line apart as ssh does.
func split(line string) []string {
	var words []string
	var word strings.Builder
	var quote rune
	inWord, first := false, true
	flush := func() {
		if inWord {
			words = append(words, word.String())
			first = false
		}
		word.Reset()
		inWord = false
	}
	for _, character := range line {
		switch {
		case quote != 0:
			if character == quote {
				quote = 0
			} else {
				word.WriteRune(character)
			}
		case character == '"' || character == '\'':
			quote = character
			inWord = true
		case character == ' ' || character == '\t' || character == '\f' || character == '\v':
			flush()
		case first && character == '=':
			// "Include=path": the "=" is the separator
			flush()
		case character == '#' && !inWord:
			flush()
			return words
		default:
			word.WriteRune(character)
			inWord = true
		}
	}
	flush()
	return words
}

// Hash is one hash of the names and contents of paths.
func Hash(paths []string) string {
	digest := sha256.New()
	for _, path := range paths {
		io.WriteString(digest, path+"\n")
		if file, err := os.Open(path); err == nil {
			io.Copy(digest, file)
			file.Close()
		} else {
			// a file that comes later is a change too
			io.WriteString(digest, "\x00absent\n")
		}
	}
	return hex.EncodeToString(digest.Sum(nil))
}

// Fingerprint is the hash of what every ssh run of the service may execute:
// the program itself, all of ~/.ssh but known_hosts (links followed), the
// config closure of ~/.ssh/config and the one of the system config. Unknown
// when a config cannot be followed.
//
// homes are every home directory ssh may take: the one of the account, which
// OpenSSH reads its config from, and $HOME where that differs.
func Fingerprint(self string, homes ...string) (string, bool) {
	paths := []string{self}
	unknown := false
	for _, home := range slices.Compact(homes) {
		paths = append(paths, tree(filepath.Join(home, ".ssh"))...)
		config := Config(home, "/", filepath.Join(home, ".ssh", "config"))
		paths = append(paths, config.Paths...)
		unknown = unknown || config.Unknown
	}
	if len(homes) > 0 {
		system := System(homes[0], "/")
		paths = append(paths, system.Paths...)
		unknown = unknown || system.Unknown
	}
	return Hash(paths), unknown
}

// tree is every file below dir, links followed (a link into a dotfiles repo
// counts with what it points to), but known_hosts.
func tree(dir string) []string {
	var files []string
	seen := map[string]bool{}
	var walk func(string)
	walk = func(path string) {
		real, err := filepath.EvalSymlinks(path)
		if err != nil || seen[real] || len(seen) > 10000 {
			return
		}
		seen[real] = true
		info, err := os.Stat(path)
		if err != nil {
			return
		}
		if info.IsDir() {
			entries, err := os.ReadDir(path)
			if err != nil {
				return
			}
			for _, entry := range entries {
				walk(filepath.Join(path, entry.Name()))
			}
			return
		}
		if info.Mode().IsRegular() && !strings.HasPrefix(filepath.Base(path), "known_hosts") {
			files = append(files, path)
		}
	}
	walk(dir)
	sort.Strings(files)
	return files
}

func exists(path string) bool {
	_, err := os.Stat(path)
	return err == nil
}

func isFile(path string) bool {
	info, err := os.Stat(path)
	return err == nil && info.Mode().IsRegular()
}
