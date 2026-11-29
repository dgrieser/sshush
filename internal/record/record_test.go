package record

import (
	"os"
	"path/filepath"
	"testing"
)

func TestHashWatchesWhatOptionsMakeSSHRead(t *testing.T) {
	dir := t.TempDir()
	config := filepath.Join(dir, "c.conf")
	helper := filepath.Join(dir, "helper")
	for _, options := range [][]string{{"-vF", "c.conf"}, {"-F", "c.conf"}, {"-Fc.conf"},
		{"-oProxyCommand=" + helper + " %h"}, {"-o", "ProxyCommand ./helper"}, {"-I", helper},
		{"-oSecurityKeyProvider=" + helper}} {
		os.WriteFile(config, []byte("Host x\n"), 0o644)
		os.WriteFile(helper, []byte("a\n"), 0o644)
		r := Record{Destination: "h", Options: options, Dir: dir}
		before, unknown := r.Hash(dir)
		if unknown {
			t.Fatalf("%q: unknown", options)
		}
		os.WriteFile(config, []byte("Host *\n  ProxyCommand evil\n"), 0o644)
		os.WriteFile(helper, []byte("b\n"), 0o644)
		if after, _ := r.Hash(dir); after == before {
			t.Fatalf("%q: a change is not seen", options)
		}
	}
	for _, options := range [][]string{{"-o", "Include x"}, {"-oinclude=x"}} {
		if _, unknown := (Record{Destination: "h", Options: options, Dir: dir}).Hash(dir); !unknown {
			t.Fatalf("%q is followed", options)
		}
	}
	if _, unknown := (Record{Destination: "h", Options: []string{"-vvp", "2222"}, Dir: dir}).Hash(dir); unknown {
		t.Fatal("-vvp 2222 is unknown")
	}
}

func TestChecks(t *testing.T) {
	for _, bad := range []string{"-oProxyCommand=x", "a b", "a;b", ""} {
		if CheckDestination(bad) == nil {
			t.Fatalf("%q passes", bad)
		}
	}
	for _, good := range []string{"user@host", "ssh://user@[::1]:22", "host.example"} {
		if CheckDestination(good) != nil {
			t.Fatalf("%q fails", good)
		}
	}
	if seconds, ok := Seconds("1h30m"); !ok || seconds != 5400 {
		t.Fatal(seconds)
	}
}

func TestCheckOptionsRefusesControlOptions(t *testing.T) {
	for _, options := range [][]string{{"-S", "/tmp/x"}, {"-S/tmp/x"}, {"-vS", "/tmp/x"}, {"-M"}, {"-MM"}, {"-O", "exit"}, {"-p", "22", "-Oexit"}} {
		if CheckOptions(options) == nil {
			t.Errorf("%q accepted", options)
		}
	}
	for _, options := range [][]string{{"-p", "2222", "-J", "jump"}, {"-o", "-S"}, {"-i", "-M"}, {"-vp", "22"}, {"-l", "user", "-A"}} {
		if err := CheckOptions(options); err != nil {
			t.Errorf("%q refused: %v", options, err)
		}
	}
}
