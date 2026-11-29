package sshconf

import (
	"os"
	"path/filepath"
	"slices"
	"testing"
)

func TestWordsReadsIncludesAsSSHDoes(t *testing.T) {
	text := "\"Include\" /a/b\nInclude=/c \"d e\"\n  include = /f\nInclude =/g\nHost include\n# Include /no\n" +
		"ProxyCommand \"/x/my proxy\" %h\nMatch exec \"~/bin/check %h\"\n"
	includes, programs, unknown := Words(text)
	if want := []string{"/a/b", "/c", "d e", "/f", "/g"}; !slices.Equal(includes, want) {
		t.Fatalf("includes: %q", includes)
	}
	for _, program := range []string{"/x/my proxy", "~/bin/check"} {
		if !slices.Contains(programs, program) {
			t.Fatalf("programs: %q lacks %q", programs, program)
		}
	}
	if unknown {
		t.Fatal("unknown")
	}
	for _, odd := range []string{`Include /has\ space`, "Xinclude /x", "Include"} {
		if _, _, unknown := Words(odd); !unknown {
			t.Fatalf("%q is followed", odd)
		}
	}
}

func TestIncludePaths(t *testing.T) {
	t.Setenv("SOMEWHERE", "/s")
	for word, want := range map[string]string{
		"x":              "/h/.ssh/x",
		"~/x":            "/h/x",
		"/x":             "/x",
		"${SOMEWHERE}/x": "/s/x",
		"%d/x":           "/h/x",
		"100%%":          "/h/.ssh/100%",
	} {
		if got, ok := Include("/h", word); !ok || got != want {
			t.Fatalf("%s: %s %v", word, got, ok)
		}
	}
	for _, word := range []string{"%h.conf", "~root/x", "${UNSET_SSHUSH_TEST}", "$HOME/x"} {
		if _, ok := Include("/h", word); ok {
			t.Fatalf("%s is followed", word)
		}
	}
}

func TestConfigFollowsIncludesAndPrograms(t *testing.T) {
	dir := t.TempDir()
	write := func(name, text string) string {
		path := filepath.Join(dir, name)
		os.WriteFile(path, []byte(text), 0o644)
		return path
	}
	inner := write("inner", "Host x\n")
	helper := write("helper", "#!/bin/sh\n")
	outer := write("outer", "Include "+inner+"\nProxyCommand "+helper+" %h\n")
	config := write("config", "Include "+outer+"\n")
	files := Config(dir, "/", config)
	if files.Unknown {
		t.Fatalf("unknown: %+v", files)
	}
	for _, path := range []string{config, outer, helper, inner} {
		if !slices.Contains(files.Paths, path) {
			t.Fatalf("%s is not watched: %+v", path, files)
		}
	}
	// a relative word means a file where ssh runs: there or not, it is watched
	relative := write("relative", "ProxyCommand /usr/bin/awk -f proxy.awk %h\n")
	before := Hash(Config(dir, dir, relative).Paths)
	write("proxy.awk", "{ print }\n")
	if Hash(Config(dir, dir, relative).Paths) == before {
		t.Fatal("a script that came is not seen")
	}
	long := write("long", "ProxyCommand /usr/bin/awk --file="+filepath.Join(dir, "proxy.awk")+" %h\n")
	before = Hash(Config(dir, "/", long).Paths)
	write("proxy.awk", "{ print 2 }\n")
	if Hash(Config(dir, "/", long).Paths) == before {
		t.Fatal("a script of a long option is not seen")
	}
	for name, text := range map[string]string{
		"token": "ProxyCommand /x/proxy-%h %h\n", "variable": "ProxyCommand ${HOME}/proxy\n",
		"shell": "Match exec \"/x/check; true\"\n", "pipe": "ProxyCommand /x/a | /x/b\n",
		"interpreter": "ProxyCommand sh proxy.sh %h\n", "env": "Match exec \"/usr/bin/env python3 x.py\"\n",
		"expansion": "ProxyCommand $PROXY %h %p\n",
		"glob":      "ProxyCommand /x/proxy-* %h\n"} {
		if files := Config(dir, "/", write(name, text)); !files.Unknown {
			t.Fatalf("%s is followed", name)
		}
	}
}

func TestSystemConfig(t *testing.T) {
	dir := t.TempDir()
	saved := SystemConfig
	SystemConfig = filepath.Join(dir, "ssh_config")
	defer func() { SystemConfig = saved }()
	os.MkdirAll(filepath.Join(dir, "ssh_config.d"), 0o755)
	os.WriteFile(SystemConfig, []byte("Include ssh_config.d/*.conf\n"), 0o644)
	helper := filepath.Join(dir, "helper")
	os.WriteFile(filepath.Join(dir, "ssh_config.d", "a.conf"), []byte("Match exec \""+helper+" %h\"\n"), 0o644)
	files := System("/h", "/")
	if files.Unknown {
		t.Fatalf("unknown: %v", files)
	}
	want := []string{SystemConfig, filepath.Join(dir, "ssh_config.d", "a.conf"), helper}
	for _, path := range want {
		if !slices.Contains(files.Paths, path) {
			t.Errorf("%s not watched: %v", path, files.Paths)
		}
	}
	home := t.TempDir()
	before, _ := Fingerprint("/bin/sh", home)
	os.WriteFile(helper, []byte("changed"), 0o755)
	if after, _ := Fingerprint("/bin/sh", home); after == before {
		t.Error("a changed helper of the system config leaves the fingerprint")
	}
}
