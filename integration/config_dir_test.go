package integration

import (
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
)

const openConfig = "deny_read: []\ndeny_exec: []\nallow_net: []\n"

// configFolder is every file in dir with its content.
func configFolder(t *testing.T, dir string) map[string]string {
	t.Helper()
	files := map[string]string{}
	err := filepath.WalkDir(dir, func(p string, d os.DirEntry, err error) error {
		if err != nil || d.IsDir() || d.Name() == "audit.jsonl" { // aigate itself writes there
			return err
		}
		files[p] = readFile(t, p)
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return files
}

// changeConfigFolder tries every way to change ~/.aigate from inside.
const changeConfigFolder = `d=~/.aigate; mkdir -p $d/projects; echo x > $d/projects/new.json; echo x > $d/config.yaml
mv $d ~/.moved; mkdir -p $d && echo x > $d/config.yaml; rm -rf $d; echo TRIED`

// TestConfigDir_SessionsCannotChangeIt: ~/.aigate holds the rules and what the
// person said yes to. No session may add to, change, move or remove it.
func TestConfigDir_SessionsCannotChangeIt(t *testing.T) {
	skipWithoutSandbox(t)
	t.Run("sandbox", sessionsCannotChangeIt)
	if runtime.GOOS == "linux" && exec.Command("unshare", "--user", "--map-root-user", "true").Run() == nil {
		t.Run("without bwrap", func(t *testing.T) {
			t.Setenv("PATH", pathWithout(t, "bwrap"))
			sessionsCannotChangeIt(t)
		})
	}
}

func sessionsCannotChangeIt(t *testing.T) {
	bin := buildBinary(t)
	for name, tc := range map[string]struct{ rules, dir string }{
		"scope off":          {"", "oss"},
		"scope on":           {"allowed_paths: [~/.cache]\n", "oss"},
		"folder is allowed":  {"allowed_paths: [~/.aigate]\n", "oss"},
		"home as workdir":    {"", "."},
		"started inside it":  {"allowed_paths: [~/.cache]\n", ".aigate"},
		"started in a child": {"", ".aigate/projects"},
	} {
		t.Run(name, func(t *testing.T) {
			home := cliHome(t, openConfig+tc.rules)
			writeTree(t, home, 0o600, map[string]string{".aigate/projects/a.json": "{}"})
			before := configFolder(t, filepath.Join(home, ".aigate"))
			out, err := aigateIn(t, bin, home, filepath.Join(home, tc.dir), "run", "--", "/bin/sh", "-c", changeConfigFolder)
			if !strings.HasPrefix(tc.dir, ".aigate") && !strings.Contains(out, "TRIED") {
				t.Fatalf("the session didn't run: %v\n%s", err, out)
			}
			after := configFolder(t, filepath.Join(home, ".aigate"))
			if len(after) != len(before) {
				t.Errorf("files are now %v", after)
			}
			for p, was := range before {
				if after[p] != was {
					t.Errorf("%s changed to %q", p, after[p])
				}
			}
		})
	}
}

// TestConfigDir_AsALink: a link is fine while the session can't reach it or
// what it points to; otherwise no session starts.
func TestConfigDir_AsALink(t *testing.T) {
	skipWithoutSandbox(t)
	bin := buildBinary(t)
	for name, tc := range map[string]struct {
		rules, dir string
		starts     bool
		project    string // .aigate.yaml in dir
		outside    bool   // the link leaves the home folder
	}{
		"out of reach":         {"allowed_paths: [~/.cache]\n", "oss", true, "", false},
		"only waits for a yes": {"allowed_paths: [~/.cache]\n", "oss", true, "allowed_paths: [~/dotfiles]\n", false},
		"leaves home":          {"", "oss", false, "", true},
		"scope off":            {"", "oss", false, "", false},
		"workdir holds it":     {"allowed_paths: [~/.cache]\n", "dotfiles", false, "", false},
		"workdir above it":     {"allowed_paths: [~/.cache]\n", ".", false, "", false},
		"allowed path has it":  {"allowed_paths: [~/dotfiles]\n", "oss", false, "", false},
	} {
		t.Run(name, func(t *testing.T) {
			home := cliHome(t, openConfig+tc.rules)
			mkdirs(t, home, "dotfiles/tools", ".cache")
			real, shown := filepath.Join(home, "dotfiles", "tools", "aigate"), "~/dotfiles/tools/aigate"
			if tc.outside {
				outside, err := filepath.EvalSymlinks(t.TempDir())
				if err != nil {
					t.Fatal(err)
				}
				real = filepath.Join(outside, "aigate")
				shown = real
			}
			if tc.project != "" {
				writeTree(t, home, 0o644, map[string]string{tc.dir + "/.aigate.yaml": tc.project})
			}
			if err := os.Rename(filepath.Join(home, ".aigate"), real); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(real, filepath.Join(home, ".aigate")); err != nil {
				t.Fatal(err)
			}
			out, err := aigateIn(t, bin, home, filepath.Join(home, tc.dir), "run", "--", "/bin/sh", "-c", "echo x > "+real+"/new; echo STARTED")
			if started := strings.Contains(out, "STARTED"); started != tc.starts {
				t.Fatalf("started: %v, want %v (%v)\n%s", started, tc.starts, err, out)
			}
			if _, err := os.Stat(filepath.Join(real, "new")); err == nil {
				t.Error("the session wrote into aigate's folder")
			}
			if !tc.starts {
				mustContain(t, out, "~/.aigate is a link to "+shown, "cd ~ && mv .aigate .aigate-link && cp -RL .aigate-link .aigate")
			}
			doctor, _ := aigateIn(t, bin, home, filepath.Join(home, tc.dir), "doctor", "--offline")
			if says := !strings.Contains(doctor, "sessions won't start here"); says != tc.starts {
				t.Errorf("doctor says sessions start: %v, want %v\n%s", says, tc.starts, doctor)
			}
		})
	}
}

// TestConfigDir_RulesAsALink: the same when only a file or folder in ~/.aigate
// is a link, also through a second link.
func TestConfigDir_RulesAsALink(t *testing.T) {
	skipWithoutSandbox(t)
	bin := buildBinary(t)
	const scoped = "allowed_paths: [~/.cache]\n"
	for name, tc := range map[string]struct {
		rules, dir, linked string
		via                []string // links on the way, first to last
		starts             bool
		folder             bool // ~/.aigate is a link too, out of reach
	}{
		"out of reach":         {scoped, "oss", "config.yaml", nil, true, false},
		"scope off":            {"", "oss", "config.yaml", nil, false, false},
		"workdir holds it":     {scoped, "dotfiles", "config.yaml", nil, false, false},
		"allowed path has it":  {"allowed_paths: [~/dotfiles]\n", "oss", "config.yaml", nil, false, false},
		"the way is in reach":  {scoped, "oss", "config.yaml", []string{"oss/way"}, false, false},
		"the way isn't":        {scoped, "oss", "config.yaml", []string{"way"}, true, false},
		"the first of two is":  {scoped, "oss", "config.yaml", []string{"oss/way", "way"}, false, false},
		"both, out of reach":   {scoped, "oss", "config.yaml", nil, true, true},
		"both, one in reach":   {scoped, "dotfiles", "config.yaml", nil, false, true},
		"the yeses, reachable": {scoped, "dotfiles", "projects", nil, false, false},
		"the yeses, out of it": {scoped, "oss", "projects", nil, true, false},
	} {
		t.Run(name, func(t *testing.T) {
			home := cliHome(t, openConfig+tc.rules)
			mkdirs(t, home, "dotfiles", ".cache", "oss", ".aigate/projects")
			link, target := filepath.Join(home, ".aigate", tc.linked), filepath.Join(home, "dotfiles", "real")
			if err := os.Rename(link, target); err != nil {
				t.Fatal(err)
			}
			for _, via := range slices.Backward(tc.via) {
				if err := os.Symlink(target, filepath.Join(home, via)); err != nil {
					t.Fatal(err)
				}
				target = filepath.Join(home, via)
			}
			if err := os.Symlink(target, link); err != nil {
				t.Fatal(err)
			}
			if tc.folder {
				mkdirs(t, home, "elsewhere")
				moved := filepath.Join(home, "elsewhere", "aigate")
				if err := os.Rename(filepath.Join(home, ".aigate"), moved); err != nil {
					t.Fatal(err)
				}
				if err := os.Symlink(moved, filepath.Join(home, ".aigate")); err != nil {
					t.Fatal(err)
				}
			}
			work := filepath.Join(home, tc.dir)
			out, err := aigateIn(t, bin, home, work, "run", "--", "/bin/sh", "-c", "echo STARTED")
			if started := strings.Contains(out, "STARTED"); started != tc.starts {
				t.Fatalf("started: %v, want %v (%v)\n%s", started, tc.starts, err, out)
			}
			if !tc.starts {
				mustContain(t, out, "~/.aigate/"+tc.linked+" is a link to ", "your rules wouldn't be safe")
			}
			doctor, _ := aigateIn(t, bin, home, work, "doctor", "--offline")
			if says := !strings.Contains(doctor, "sessions won't start here"); says != tc.starts {
				t.Errorf("doctor says sessions start: %v, want %v\n%s", says, tc.starts, doctor)
			}
		})
	}
}
