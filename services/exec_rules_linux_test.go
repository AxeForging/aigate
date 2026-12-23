//go:build linux

package services

import (
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"testing"

	"github.com/AxeForging/aigate/domain"
)

// programs makes dir/a and dir/b with tool in both, dir/a/other, dir/a/other-name
// (a link to tool) and dir/work/local, with a and b on PATH.
func programs(t *testing.T) string {
	t.Helper()
	dir := CanonicalPath(t.TempDir())
	for _, f := range []string{"a/tool", "a/other", "b/tool", "work/local"} {
		p := filepath.Join(dir, f)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte("#!/bin/sh\necho ran \"$@\"\n"), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Symlink("tool", filepath.Join(dir, "a/other-name")); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir+"/a:"+dir+"/b:relative::"+dir+"/none")
	return dir
}

func TestPlanExecRules(t *testing.T) {
	dir := programs(t)
	a, b := dir+"/a/tool", dir+"/b/tool"
	limit := func(name, real string, deny ...string) limitedProgram { return limitedProgram{name, real, deny} }
	for _, tc := range []struct {
		name    string
		rules   []string
		denied  []string
		limited []limitedProgram
	}{
		{"nothing", nil, nil, nil},
		{"every one on PATH", []string{"tool"}, []string{a, b}, nil},
		{"a path is that one", []string{a}, []string{a}, nil},
		{"a link is its program", []string{"other-name"}, []string{a}, nil},
		{"in the working folder", []string{"local"}, []string{dir + "/work/local"}, nil},
		{"by a relative path", []string{"../b/tool"}, []string{b}, nil},
		{"not there", []string{"missing", "missing x", "", " "}, nil, nil},
		{"subcommands of one program", []string{"tool x", "other-name y", a + " z"}, nil, []limitedProgram{limit("tool", a, "x", "y", "z")}},
		{"of two", []string{"tool x", b + " x"}, nil, []limitedProgram{limit("tool", a, "x"), limit(b, b, "x")}},
		{"several words", []string{"tool  push --force "}, nil, []limitedProgram{limit("tool", a, "push --force")}},
		{"blank after the name", []string{"other "}, []string{dir + "/a/other"}, nil},
		{"denied wins, first", []string{"tool", "other-name x"}, []string{a, b}, nil},
		{"denied wins, last", []string{a + " x", "other-name"}, []string{a}, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := planExecRules(domain.SandboxProfile{WorkDir: dir + "/work", Config: domain.Config{DenyExec: tc.rules}})
			if !reflect.DeepEqual(got, execRules{tc.denied, tc.limited}) {
				t.Errorf("got %+v, want %+v %+v", got, tc.denied, tc.limited)
			}
		})
	}
}

func TestLimitedProgram_Script(t *testing.T) {
	dir := programs(t)
	script := filepath.Join(dir, "script")
	l := limitedProgram{name: "tool", deny: []string{"delete", "push --force", "x) touch " + dir + "/made;;", "$(touch " + dir + "/made)", "*"}}
	if err := os.WriteFile(script, []byte(l.script(dir+"/a/tool")), 0o755); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		args   []string
		denied bool
	}{
		{nil, false}, {[]string{"get", "delete"}, false}, {[]string{"deleted"}, false}, {[]string{"push"}, false},
		{[]string{"push", "origin", "--force"}, false}, {[]string{"x"}, false}, {[]string{"a b"}, false},
		{[]string{"delete"}, true}, {[]string{"delete", "all"}, true}, {[]string{"push", "--force", "origin"}, true}, {[]string{"*"}, true},
	} {
		out, err := exec.Command(script, tc.args...).CombinedOutput()
		code := 0
		if err != nil {
			code = err.(*exec.ExitError).ExitCode()
		}
		if denied := code == 126; denied != tc.denied || !denied && code != 0 {
			t.Errorf("%q: exit code %d, denied should be %v\n%s", tc.args, code, tc.denied, out)
		}
	}
	if _, err := os.Stat(dir + "/made"); err == nil {
		t.Error("a rule was run as a command")
	}
}

func TestShowsOnHost(t *testing.T) {
	dir := programs(t)
	tool := dir + "/a/tool"
	root := []string{"--ro-bind", "/", "/", "--dev", "/dev", "--proc", "/proc", "--unshare-pid"}
	for _, tc := range []struct {
		name string
		more []string
		want bool
	}{
		{"whole host", nil, true},
		{"folder above it hidden", []string{"--tmpfs", dir}, false},
		{"root hidden", []string{"--tmpfs", "/"}, false},
		{"another folder hidden", []string{"--tmpfs", dir + "/b", "--tmpfs", dir + "/a/to"}, true},
		{"hidden, then shown", []string{"--tmpfs", dir, "--bind", dir + "/a", dir + "/a"}, true},
		{"shown, then hidden", []string{"--bind", dir + "/a", dir + "/a", "--tmpfs", dir}, false},
		{"covered", []string{"--ro-bind", dir + "/b/tool", tool}, false},
		{"covered through a link", []string{"--ro-bind", dir + "/b/tool", dir + "/a/other-name"}, false},
		{"another folder in its place", []string{"--bind", dir + "/b", dir + "/a"}, false},
		{"after options with values", []string{"--setenv", "--tmpfs", dir, "--unsetenv", "--tmpfs"}, true},
	} {
		if got := showsOnHost(append(append([]string{}, root...), tc.more...), tool); got != tc.want {
			t.Errorf("%s: %v, want %v", tc.name, got, tc.want)
		}
	}
	if showsOnHost(root, "/dev/shm/x") {
		t.Error("the sandbox has its own /dev")
	}
}
