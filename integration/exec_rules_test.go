//go:build !windows

package integration

import (
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// A Mac's sandbox can't tell subcommands apart: there only aigate checks them,
// before it starts the program.
const subcommands = runtime.GOOS == "linux"

// fileModes are the ways to run that differ in how files are hidden.
func fileModes(t *testing.T, fn func(t *testing.T, bin string, env []string, work string)) {
	bin := buildBinary(t)
	if runtime.GOOS != "linux" {
		skipWithoutSandbox(t)
		home, env := sandboxEnv(t)
		mkdirs(t, home, "proj")
		fn(t, bin, env, filepath.Join(home, "proj"))
		return
	}
	for name, hide := range map[string][]string{"bwrap": nil, "unshare": {"bwrap"}, "unshare without slirp4netns": {"bwrap", "slirp4netns"}} {
		t.Run(name, func(t *testing.T) {
			env, work := modeEnv(t, sandboxMode{noBwrap: hide != nil})
			if hide != nil {
				env = append(env, "PATH="+pathWithout(t, hide...))
			}
			fn(t, bin, env, work)
		})
	}
}

// execHome is modeEnv with a program in ~/.cache/bin, on PATH under two names,
// and one in ~/bin, outside the scope. Each prints a canary.
func execHome(t *testing.T, env []string, work string) (home string, newEnv []string) {
	t.Helper()
	home = filepath.Dir(work)
	const say = "#!/bin/sh\necho canary-%s \"$@\"\n"
	writeTree(t, home, 0o755, map[string]string{
		".cache/bin/tool": fmt.Sprintf(say, "tool"), "bin/outside": fmt.Sprintf(say, "outside"),
		".aigate/own": fmt.Sprintf(say, "own"), "proj/denied": fmt.Sprintf(say, "denied"), "proj/seen": fmt.Sprintf(say, "seen"),
	})
	for link, target := range map[string]string{".cache/bin/alias": "tool", "proj/link": "../bin/outside"} {
		if err := os.Symlink(target, filepath.Join(home, link)); err != nil {
			t.Fatal(err)
		}
	}
	path := os.Getenv("PATH")
	for _, e := range env {
		if v, ok := strings.CutPrefix(e, "PATH="); ok {
			path = v
		}
	}
	return home, append(env, "PATH="+filepath.Join(home, ".cache/bin")+":"+path)
}

func execRulesConfig(t *testing.T, home, own, project string) {
	t.Helper()
	writeTree(t, home, 0o644, map[string]string{
		".aigate/config.yaml": "deny_read: [denied]\nallow_net: []\nallowed_paths: [~/.cache]\ndeny_exec: [" + own + "]\n",
		"proj/.aigate.yaml":   "deny_exec: [" + project + "]\n",
	})
}

// A rule for one subcommand keeps the original program within reach. That must
// not bring anything into the session that it doesn't see otherwise.
func TestExecRules_OriginalsStayWhereTheyAre(t *testing.T) {
	fileModes(t, func(t *testing.T, bin string, env []string, work string) {
		home, env := execHome(t, env, work)
		files := []string{"bin/outside", ".aigate/own", "proj/denied", "proj/link", "proj/seen"}
		var rules []string
		for _, f := range files {
			rules = append(rules, fmt.Sprintf("%q", filepath.Join(home, f)+" zzz"))
		}
		execRulesConfig(t, home, "", strings.Join(rules, ", "))
		before := map[string]string{}
		for _, f := range files {
			before[f] = readFile(t, filepath.Join(home, f))
		}
		out, err := runCommand(t, bin, env, work, "sh", "-c",
			`cat /tmp/.aigate-orig-* /dev/shm/.aigate/* 2>/dev/null | grep -a '^echo canary'
for f in /tmp/.aigate-orig-* /dev/shm/.aigate/orig*; do echo changed >>"$f"; done 2>/dev/null
./seen yes; ./seen zzz; echo MARKER_DONE`)
		if err != nil {
			t.Fatalf("run: %v\n%s", err, out)
		}
		mustContain(t, out, "MARKER_DONE", "canary-seen yes")
		refuteLeak(t, out, "canary-outside", "canary-own", "canary-denied")
		if subcommands && strings.Contains(out, "canary-seen zzz") {
			t.Errorf("./seen zzz ran:\n%s", out)
		}
		for _, f := range files {
			if got := readFile(t, filepath.Join(home, f)); got != before[f] {
				t.Errorf("%s was changed:\n%s", f, got)
			}
		}
	})
}

// Whichever file a rule is in and however it names the program, the stricter
// of two rules holds.
func TestExecRules_AddingOneNeverWeakensAnother(t *testing.T) {
	fileModes(t, func(t *testing.T, bin string, env []string, work string) {
		home, env := execHome(t, env, work)
		dir := filepath.Join(home, ".cache/bin")
		names := []string{"tool", "alias", dir + "/tool", dir + "/alias"}
		run := func(own, project, arg string) string {
			t.Helper()
			execRulesConfig(t, home, own, project)
			out, err := runCommand(t, bin, env, work, "sh", "-c",
				`for p in "$@"; do "$p" `+arg+`; done; echo MARKER_DONE`, "sh", names[0], names[1], names[2], names[3])
			if err != nil || !strings.Contains(out, "MARKER_DONE") {
				t.Errorf("deny_exec [%s] and [%s]: %v\n%s", own, project, err, out)
			}
			return out
		}
		for _, first := range names {
			for _, second := range names {
				full, sub, other := fmt.Sprintf("%q", first), fmt.Sprintf("%q", second+" zzz"), fmt.Sprintf("%q", first+" delete")
				outs := []string{run(full, sub, "x"), run(sub, full, "x"), run(full+", "+sub, "", "x")}
				if subcommands {
					outs = append(outs, run(other, sub, "delete"))
				}
				for _, out := range outs {
					if strings.Contains(out, "canary-tool") {
						t.Errorf("%s, then %s: the program ran\n%s", first, second, out)
					}
				}
			}
		}
		mustContain(t, run(`"tool delete"`, `"alias zzz"`, "get"), "canary-tool get")
	})
}

// Rules about the programs aigate sets a session up with don't get in the way
// of the other rules.
func TestExecRules_ForToolsOfTheSetup(t *testing.T) {
	if !subcommands {
		t.Skip("no setup script there")
	}
	fileModes(t, func(t *testing.T, bin string, env []string, work string) {
		home, env := execHome(t, env, work)
		for _, rule := range []string{
			"deny_exec: [mount, chmod, cp, umount, printf]", `deny_exec: ["mount zzz", "mount x) touch broken;; y", "cp $(touch broken)", "chmod zzz"]`,
			"deny_read: [/usr/bin/mount, /bin/mount, /usr/bin/chmod, /bin/chmod, /usr/bin/cp, /bin/cp]",
		} {
			execRulesConfig(t, home, `"tool delete", alias2`, "")
			writeTree(t, home, 0o755, map[string]string{".cache/bin/alias2": "#!/bin/sh\necho canary-alias2\n", ".aigate/secret": "canary-config\n"})
			writeTree(t, work, 0o644, map[string]string{".aigate.yaml": rule + "\n"})
			out, _ := runCommand(t, bin, env, work, "/bin/sh", "-c", "tool get; tool delete; alias2; mount x; ./denied; cat denied ~/.aigate/secret; echo MARKER_DONE")
			mustContain(t, out, "MARKER_DONE", "canary-tool get")
			refuteLeak(t, out, "canary-tool delete", "canary-alias2", "canary-denied", "canary-config")
			if _, err := os.Stat(filepath.Join(work, "broken")); err == nil {
				t.Errorf("%s: a rule was run as a command", rule)
			}
		}
	})
}

// A rule that can't be applied stops the session: it must not run without it.
func TestDenyRead_RefusedWhenItCannotApply(t *testing.T) {
	fileModes(t, func(t *testing.T, bin string, env []string, work string) {
		writeTree(t, work, 0o644, map[string]string{".aigate.yaml": "deny_read: [/]\n"})
		out, err := runCommand(t, bin, env, work, "/bin/sh", "-c", "echo STARTED")
		if err == nil || strings.Contains(out, "STARTED") {
			t.Errorf("the session ran (%v):\n%s", err, out)
		}
	})
}

// A rule about a program that isn't installed, as in the default config, has
// nothing to deny. That is no reason for a warning on every run.
func TestExecRules_ProgramNotInstalled(t *testing.T) {
	fileModes(t, func(t *testing.T, bin string, env []string, work string) {
		execRulesConfig(t, filepath.Dir(work), `"no-such-program delete", no-such-program-2`, "")
		out, err := runCommand(t, bin, env, work, "sh", "-c", "echo MARKER_DONE")
		if err != nil {
			t.Fatalf("run: %v\n%s", err, out)
		}
		mustContain(t, out, "MARKER_DONE")
		refuteLeak(t, out, "WARN", "skipping")
	})
}
