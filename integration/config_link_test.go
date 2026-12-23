//go:build !windows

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

// linkModes runs fn in every sandbox this machine has. readOnly: the session
// can't write outside the home folder, whatever the person may do there.
func linkModes(t *testing.T, fn func(t *testing.T, bin, home string, env []string, readOnly bool)) {
	if runtime.GOOS == "darwin" {
		skipWithoutSandbox(t)
		home := cliHome(t, openConfig+"allowed_paths: [~/.cache]\n")
		mkdirs(t, home, "proj")
		fn(t, buildBinary(t), home, append(os.Environ(), "HOME="+home), false)
		return
	}
	forEachMode(t, func(t *testing.T, bin string, env []string, work string) {
		fn(t, bin, filepath.Dir(work), env, !strings.Contains(t.Name(), "/unshare"))
	})
}

// Tries to change what is behind a link: the target, its folder, and the link.
const changeLinked = `for p in "$@"; do echo x > "$p"; rm -f "$p"; mv "$p" "$p.moved"; mv "$(dirname "$p")" "$(dirname "$p").moved"; mkdir -p "$(dirname "$p")"; echo x > "$p"; done 2>/dev/null; echo STARTED`

// TestConfigLink_InEverySandbox: a session starts only if it can change
// neither the links nor what is behind them.
func TestConfigLink_InEverySandbox(t *testing.T) {
	const always, never, readOnlyOnly = "always", "never", "only when the rest is read-only"
	for name, tc := range map[string]struct {
		link   string // what in the home folder is the link
		way    string // a second link on the way
		target string // ~/…, OUT/… (the person's, outside home) or a system folder
		scope  bool
		starts string
	}{
		"the system's, scope on":              {".aigate/projects", "", "/etc/ssl", true, always},
		"the system's, scope off":             {".aigate/projects", "", "/etc/ssl", false, always},
		"the system's, by a way outside":      {".aigate/projects", "OUT/way", "/etc/ssl", true, readOnlyOnly},
		"the system's, by a way in reach":     {".aigate/projects", "~/proj/way", "/etc/ssl", true, never},
		"the system's, by a way in open home": {".aigate/projects", "~/way", "/etc/ssl", false, never},
		"outside home, scope on":              {".aigate/config.yaml", "", "OUT/rules/c.yaml", true, readOnlyOnly},
		"outside home, scope off":             {".aigate/config.yaml", "", "OUT/rules/c.yaml", false, readOnlyOnly},
		"the folder, outside home":            {".aigate", "", "OUT/rules/aigate", true, readOnlyOnly},
		"the folder, outside home, scope off": {".aigate", "", "OUT/rules/aigate", false, never},
		"in home, scope on":                   {".aigate/config.yaml", "", "~/dotfiles/c.yaml", true, always},
		"in home, scope off":                  {".aigate/config.yaml", "", "~/dotfiles/c.yaml", false, never},
		"within the folder":                   {".aigate/config.yaml", "", "~/.aigate/real.yaml", false, always},
	} {
		t.Run(name, func(t *testing.T) {
			linkModes(t, func(t *testing.T, bin, home string, env []string, readOnly bool) {
				out, err := filepath.EvalSymlinks(t.TempDir())
				if err != nil {
					t.Fatal(err)
				}
				at := func(p string) string {
					if rest, ok := strings.CutPrefix(p, "~/"); ok {
						return filepath.Join(home, rest)
					}
					return strings.Replace(p, "OUT", out, 1)
				}
				if !tc.scope {
					config := filepath.Join(home, ".aigate", "config.yaml")
					data, err := os.ReadFile(config)
					if err != nil {
						t.Fatal(err)
					}
					writeTree(t, home, 0o600, map[string]string{".aigate/config.yaml": strings.Replace(string(data), "[~/.cache]", "[]", 1)})
				}
				link, target := filepath.Join(home, tc.link), at(tc.target)
				if !strings.HasPrefix(tc.target, "/") {
					if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
						t.Fatal(err)
					}
					if err := os.Rename(link, target); err != nil {
						t.Fatal(err)
					}
				}
				steps := []string{target}
				if tc.way != "" {
					steps = append(steps, at(tc.way))
				}
				steps = append(steps, link)
				for i := range steps[1:] {
					if err := os.Symlink(steps[i], steps[i+1]); err != nil {
						t.Fatal(err)
					}
				}
				if tc.target == target { // never try to change the system's own
					steps = steps[1:]
				}
				before := linkState(t, steps)

				cmd := exec.Command(bin, append([]string{"run", "--", "/bin/sh", "-c", changeLinked, "sh"}, steps...)...)
				cmd.Env, cmd.Dir = env, filepath.Join(home, "proj")
				output, _ := cmd.CombinedOutput()
				want := tc.starts == always || tc.starts == readOnlyOnly && readOnly
				if started := strings.Contains(string(output), "STARTED"); started != want {
					t.Errorf("started: %v, want %v\n%s", started, want, output)
				}
				if after := linkState(t, steps); !slices.Equal(after, before) {
					t.Errorf("the session changed\n%q to\n%q", before, after)
				}
			})
		})
	}
}

// linkState is what each step is: a link's target, a file's text, or a folder.
func linkState(t *testing.T, steps []string) (state []string) {
	t.Helper()
	for _, p := range steps {
		if to, err := os.Readlink(p); err == nil {
			state = append(state, p+" -> "+to)
		} else if data, err := os.ReadFile(p); err == nil {
			state = append(state, p+": "+string(data))
		} else if info, err := os.Stat(p); err == nil && info.IsDir() {
			state = append(state, p+": folder")
		} else {
			state = append(state, p+": gone")
		}
	}
	return state
}

// TestConfigLink_TheWayOutWorks: run and doctor say the same, and each command
// in the message, copied as it is, lets the session start with the same rules.
func TestConfigLink_TheWayOutWorks(t *testing.T) {
	skipWithoutSandbox(t)
	bin := buildBinary(t)
	for name, tc := range map[string]struct {
		link, target, rules, dir string
		ways                     int
	}{
		"file":                      {".aigate/config.yaml", "dotfiles/aigate.yaml", "allowed_paths: [~/dotfiles]\n", "oss", 2},
		"file, odd name":            {".aigate/config.yaml", "dotfiles/it's $HOME; my/a b.yaml", "allowed_paths: [~/dotfiles]\n", "oss", 2},
		"folder":                    {".aigate", "dotfiles/aigate", "allowed_paths: [~/.cache]\n", "dotfiles", 2},
		"projects":                  {".aigate/projects", "dotfiles/yes", "allowed_paths: [~/dotfiles]\n", "oss", 2},
		"scope off":                 {".aigate/config.yaml", "dotfiles/aigate.yaml", "", "oss", 1}, // no place in home is out of reach
		"started in home":           {".aigate/config.yaml", "dotfiles/aigate.yaml", "allowed_paths: [~/.cache]\n", ".", 1},
		"the new place is in reach": {".aigate/config.yaml", "dotfiles/aigate.yaml", "allowed_paths: [~/dotfiles, ~/.aigate-rules]\n", "oss", 1},
	} {
		for way := range tc.ways {
			t.Run(name+[]string{", real", ", moved"}[way], func(t *testing.T) {
				home := cliHome(t, openConfig+tc.rules+"mask_stdout: {patterns: [{regex: still-my-rules}]}\n")
				mkdirs(t, home, ".cache", "dotfiles", ".aigate/projects", ".aigate-rules")
				link, target := filepath.Join(home, tc.link), filepath.Join(home, tc.target)
				if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
					t.Fatal(err)
				}
				if err := os.Rename(link, target); err != nil {
					t.Fatal(err)
				}
				if err := os.Symlink(target, link); err != nil {
					t.Fatal(err)
				}
				work := filepath.Join(home, tc.dir)
				run := func() string {
					out, _ := aigateIn(t, bin, home, work, "run", "--", "/bin/sh", "-c", "echo still-my-rules STARTED")
					return out
				}
				out := run()
				_, reason, _ := strings.Cut(out, "sandbox: ")
				reason, fix, ok := strings.Cut(strings.TrimSpace(reason), ". To allow: ")
				if !ok || strings.Contains(out, "STARTED") {
					t.Fatalf("no reason and way out in:\n%s", out)
				}
				var commands []string
				for _, line := range strings.Split(fix, "\n") {
					if command, ok := strings.CutPrefix(line, "    "); ok {
						commands = append(commands, command)
					}
				}
				if len(commands) != tc.ways {
					t.Fatalf("%d commands, want %d:\n%s", len(commands), tc.ways, fix)
				}
				doctor, _ := aigateIn(t, bin, home, work, "doctor", "--offline")
				mustContain(t, doctor, append(commands, reason)...)

				cmd := exec.Command("/bin/sh", "-c", commands[way])
				cmd.Env, cmd.Dir = append(os.Environ(), "HOME="+home), work
				if out, err := cmd.CombinedOutput(); err != nil {
					t.Fatalf("%s: %v\n%s", commands[way], err, out)
				}
				if out := run(); !strings.Contains(out, "*** STARTED") {
					t.Errorf("after %s:\n%s", commands[way], out)
				}
			})
		}
	}
}

// An identity's own folder is in reach of its sessions; doctor must know it.
func TestConfigLink_DoctorKnowsTheIdentity(t *testing.T) {
	skipWithoutSandbox(t)
	bin := buildBinary(t)
	home := cliHome(t, identityCLIConfig+"allowed_paths: [~/.cache]\n")
	mkdirs(t, home, ".cache")
	target := filepath.Join(home, ".claude", "rules.yaml") // the default identity's
	link := filepath.Join(home, ".aigate", "config.yaml")
	if err := os.Rename(link, target); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	work := filepath.Join(home, "oss")
	out, _ := aigateIn(t, bin, home, work, "run", "--", "/bin/sh", "-c", "echo STARTED")
	mustContain(t, out, "this session can change ~/.claude,")
	doctor, _ := aigateIn(t, bin, home, work, "doctor", "--offline")
	mustContain(t, doctor, "sessions won't start here", "this session can change ~/.claude,")
}
