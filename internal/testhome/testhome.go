// Package testhome keeps tests out of the real user profile.
package testhome

import (
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

// homeVars are where programs look for the user's folders on Windows:
// USERPROFILE (os.UserHomeDir), APPDATA and LOCALAPPDATA, and HOME for those
// that read it anyway.
var homeVars = []string{"HOME", "USERPROFILE", "APPDATA", "LOCALAPPDATA"}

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

// Main runs a package's tests. On Windows, where a test that sets only HOME
// would write to the real profile, every test starts in a throwaway home, and
// the run fails when the real ~/.aigate changed anyway. before runs last,
// while that home is still there.
func Main(m *testing.M, before func()) int {
	if runtime.GOOS != "windows" {
		return m.Run()
	}
	real, _ := os.UserHomeDir()
	guarded := filepath.Join(real, ".aigate")
	was := snapshot(guarded)
	home, err := os.MkdirTemp("", "aigate-test-home-")
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	for _, name := range homeVars {
		_ = os.Setenv(name, home)
	}
	code := m.Run()
	if before != nil {
		before()
	}
	_ = os.RemoveAll(home)
	if snapshot(guarded) != was {
		fmt.Fprintf(os.Stderr, "FAIL: this test run changed the real %s (a test reached the user's own profile)\n", guarded)
		return 1
	}
	return code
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
