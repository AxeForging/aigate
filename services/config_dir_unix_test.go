//go:build !windows

package services

import (
	"os"
	"path/filepath"
	"testing"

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
