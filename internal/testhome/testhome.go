// Package testhome keeps tests out of the real user profile.
package testhome

import (
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
)

// homeVars are where programs look for the user's folders on Windows:
// USERPROFILE (os.UserHomeDir), APPDATA and LOCALAPPDATA, and HOME for those
// that read it anyway.
var homeVars = []string{"HOME", "USERPROFILE", "APPDATA", "LOCALAPPDATA"}

// keptVars are what tests need of the developer's environment.
var keptVars = []string{
	"PATH", "HOME", "USER", "LOGNAME", "SHELL", "TERM", "LANG", "TMPDIR", "XDG_RUNTIME_DIR", "CI", "AIGATE_TEST_BIN",
	"GOCACHE", "GOPATH", "GOROOT", "GOMODCACHE", "GOTOOLCHAIN", "GOFLAGS", "GOTMPDIR", "CGO_ENABLED",
}

// DropEnv takes every other variable away, so that no test, and nothing one
// starts, gets the developer's tokens or settings: a test that fails shows what
// it found. Windows keeps them, its programs need many; no test there prints one.
func DropEnv() {
	if runtime.GOOS == "windows" {
		return
	}
	for _, entry := range os.Environ() {
		if name, _, _ := strings.Cut(entry, "="); !slices.Contains(keptVars, name) {
			_ = os.Unsetenv(name)
		}
	}
}

// Set makes dir the home folder for one test.
func Set(t testing.TB, dir string) {
	t.Helper()
	if runtime.GOOS != "windows" {
		t.Setenv("HOME", dir)
		return
	}
	for _, name := range homeVars {
		t.Setenv(name, dir)
	}
}

// Main runs a package's tests, without the developer's variables and in a
// throwaway home, so that a test that forgets to set one doesn't write to the
// real ~/.aigate. On Windows the run also fails when that changed anyway.
// before runs last, while the throwaway home is still there.
func Main(m *testing.M, before func()) int {
	DropEnv()
	real, _ := os.UserHomeDir()
	guarded := filepath.Join(real, ".aigate")
	windows := runtime.GOOS == "windows"
	was := ""
	if windows {
		was = snapshot(guarded)
	}
	keepGoFolders()
	home, err := os.MkdirTemp("", "aigate-test-home-")
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	_ = os.Setenv("HOME", home)
	if windows {
		for _, name := range homeVars {
			_ = os.Setenv(name, home)
		}
	}
	code := m.Run()
	if before != nil {
		before()
	}
	_ = os.RemoveAll(home)
	if windows && snapshot(guarded) != was {
		fmt.Fprintf(os.Stderr, "FAIL: this test run changed the real %s (a test reached the user's own profile)\n", guarded)
		return 1
	}
	return code
}

// keepGoFolders names Go's own folders, which it finds through HOME: tests that
// build aigate use the modules and the cache that are there already.
func keepGoFolders() {
	names := []string{"GOPATH", "GOMODCACHE", "GOCACHE"}
	out, err := exec.Command("go", append([]string{"env"}, names...)...).Output()
	if err != nil {
		return // no Go: nothing gets built
	}
	for i, dir := range strings.Split(strings.TrimSpace(string(out)), "\n") {
		if i < len(names) && dir != "" {
			_ = os.Setenv(names[i], strings.TrimSpace(dir))
		}
	}
}

// snapshot is every file under dir with its size and time; empty when dir is not there.
func snapshot(dir string) string {
	out := ""
	_ = filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		if info, err := d.Info(); err == nil {
			out += fmt.Sprintf("%s %d %s\n", path, info.Size(), info.ModTime())
		}
		return nil
	})
	return out
}
