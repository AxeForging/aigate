//go:build !windows

package services

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/AxeForging/aigate/domain"
)

func TestChangeableOutsideHome(t *testing.T) {
	if os.Getuid() == 0 {
		t.Skip("root can change everything")
	}
	t.Setenv("PATH", t.TempDir()) // no bwrap
	mine := CanonicalPath(t.TempDir())
	locked := filepath.Join(mine, "locked")
	putFile(t, locked, "")
	if err := os.Chmod(locked, 0o400); err != nil {
		t.Fatal(err)
	}
	root := filepath.Join(mine, "root")
	if err := os.Symlink("/", root); err != nil {
		t.Fatal(err)
	}
	for name, tc := range map[string]struct{ path, by string }{
		"the system's":                      {CanonicalPath("/etc/ssl"), ""},
		"mine, read-only":                   {locked, locked},
		"not mine, but writable":            {"/dev/null", "/dev/null"},
		"not there":                         {"/etc/no-such-thing", "/etc/no-such-thing"},
		"the system's, in a folder of mine": {filepath.Join(root, "usr"), root},
	} {
		if got := changeableOutsideHome(tc.path); got != tc.by {
			t.Errorf("%s: by %q, want %q", name, got, tc.by)
		}
	}
}

func TestConfigDirRefusal_Reach(t *testing.T) {
	home := CanonicalPath(t.TempDir())
	setHome(t, home)
	for _, d := range []string{".aigate", "dotfiles", "proj"} {
		if err := os.Mkdir(filepath.Join(home, d), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	link := func(target, name string) {
		t.Helper()
		_ = os.Remove(filepath.Join(home, name))
		if err := os.Symlink(filepath.Join(home, target), filepath.Join(home, name)); err != nil {
			t.Fatal(err)
		}
	}
	refused := func(allowed string) bool {
		return ConfigDirRefusal(domain.SandboxProfile{WorkDir: filepath.Join(home, "proj"), Config: domain.Config{AllowedPaths: []string{allowed}}}) != nil
	}
	putFile(t, filepath.Join(home, "dotfiles", "c.yaml"), "")
	putFile(t, filepath.Join(home, ".aigate", "real.yaml"), "")
	link("dotfiles", "same")

	link("dotfiles/c.yaml", ".aigate/config.yaml")
	if !refused("~/same") {
		t.Error("an allowed link to the folder with the rules is taken for another folder")
	}
	if refused("~/proj") {
		t.Error("refused, although nothing is in reach")
	}
	link(".aigate/real.yaml", ".aigate/config.yaml")
	if !refused("~/.aigate") {
		t.Error("~/.aigate is allowed and has a link: that can't be called safe")
	}
}

// What an aigate that was killed left in ~/.aigate/run goes away, what a
// session was just set up with stays.
func TestRunDir_RemovesOldLeftovers(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("only used on Linux")
	}
	home := t.TempDir()
	t.Setenv("HOME", home)
	dir := runDir()
	if want := filepath.Join(home, ".aigate", "run"); dir != want {
		t.Fatalf("runDir() = %q, want %q", dir, want)
	}
	for name, age := range map[string]time.Duration{"old": 25 * time.Hour, "new": 23 * time.Hour} {
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, nil, 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chtimes(path, time.Time{}, time.Now().Add(-age)); err != nil {
			t.Fatal(err)
		}
	}
	runDir()
	if left, _ := os.ReadDir(dir); len(left) != 1 || left[0].Name() != "new" {
		t.Errorf("left: %v, want only new", left)
	}
}

// A socket never goes to the temp folder, where another session may reach it:
// where aigate can't write to ~/.aigate, that is an error.
func TestSocketDir_NeverInTheTempFolder(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("only used on Linux")
	}
	home, tmp := filepath.Join(t.TempDir(), "file"), t.TempDir()
	if err := os.WriteFile(home, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("HOME", home)
	t.Setenv("TMPDIR", tmp)
	if _, err := SocketDir("aigate-x-"); err == nil || !strings.Contains(err.Error(), "~/.aigate/run") {
		t.Errorf("got %v, want an error that names ~/.aigate/run", err)
	}
	if left, _ := os.ReadDir(tmp); len(left) > 0 {
		t.Errorf("in the temp folder: %v", left)
	}
}
