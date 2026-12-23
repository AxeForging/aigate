//go:build !windows

package integration

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// With a config that leaves the home folder open, some files in it are
// read-only (Linux with bwrap). A project file that turns the scope on keeps
// them so, whichever folder it lists.
func TestProjectRules_ScopeKeepsFilesReadOnly(t *testing.T) {
	skipWithoutBwrap(t)
	bin := buildBinary(t)
	files := map[string]string{
		".ssh/config": "canary-ssh\n", ".gnupg/gpg.conf": "canary-gpg\n", "dotfiles/profile": "canary-profile\n", ".gitconfig": "canary-git\n", "free/a": "canary-free\n",
	}
	for _, project := range []string{
		"", "allowed_paths: [~/]\n", "allowed_paths: [~/.ssh/config, ~/.gnupg/gpg.conf, ~/.gitconfig, ~/dotfiles, ~/free]\n",
		"allowed_paths: [~/.ssh, ~/.gnupg, ~/dotfiles/profile, ~/.profile, ~/free/a]\n",
	} {
		home, work := projectHome(t, "deny_read: []\ndeny_exec: []\nallow_net: []\n", project)
		writeTree(t, home, 0o600, files)
		if err := os.Symlink("dotfiles/profile", filepath.Join(home, ".profile")); err != nil {
			t.Fatal(err)
		}
		out, err := aigateIn(t, bin, home, work, "run", "--", "/bin/sh", "-c",
			`cd ~; for f in .ssh/config .gnupg/gpg.conf dotfiles/profile .profile .gitconfig free/a; do echo changed >>$f; done 2>/dev/null; echo STARTED`)
		if err != nil || !strings.Contains(out, "STARTED") {
			t.Fatalf("%s: %v\n%s", project, err, out)
		}
		for f, content := range files {
			if got := readFile(t, filepath.Join(home, f)); got != content != (f == "free/a") {
				t.Errorf("%s%s is now %q", project, f, got)
			}
		}
	}
}
