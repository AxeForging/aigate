//go:build !windows

package integration

import (
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"sync"
	"syscall"
	"testing"

	"github.com/creack/pty"
)

const scopedConfig = "deny_read: []\ndeny_exec: []\nallow_net: []\nallowed_paths: [~/.cache]\n"

// projectHome has a project in ~/oss with the given .aigate.yaml, and folders
// next to it that hold canaries.
func projectHome(t *testing.T, config, project string) (home, work string) {
	t.Helper()
	home = cliHome(t, config)
	writeTree(t, home, 0o600, map[string]string{
		"notes/a": "canary-notes\n", "more/a": "canary-more\n", ".cache/a": "canary-cache\n", ".config/tool/a": "canary-tool\n",
	})
	work = filepath.Join(home, "oss")
	setProject(t, work, project)
	return home, work
}

func setProject(t *testing.T, work, content string) {
	t.Helper()
	writeTree(t, work, 0o644, map[string]string{".aigate.yaml": content})
}

// readAll prints what a session in ~/oss can read of the canaries.
var readAll = []string{"run", "--", "/bin/sh", "-c", "cat ~/notes/a ~/more/a ~/.cache/a ~/.config/tool/a 2>/dev/null; echo STARTED"}

// session starts one without a terminal.
func session(t *testing.T, bin, home, work string) string {
	t.Helper()
	out, err := aigateIn(t, bin, home, work, readAll...)
	if err != nil || !strings.Contains(out, "STARTED") {
		t.Fatalf("the session didn't start: %v\n%s", err, out)
	}
	return out
}

var yesCommand = regexp.MustCompile(`aigate allow project (?:--identity \S+ )?[0-9a-f]{32}`)

// sayYes runs the command that out suggests.
func sayYes(t *testing.T, bin, home, work, out string) {
	t.Helper()
	cmd := strings.Fields(yesCommand.FindString(out))
	if len(cmd) == 0 {
		t.Fatalf("no command to say yes in:\n%s", out)
	}
	if out, err := aigateIn(t, bin, home, work, cmd[1:]...); err != nil {
		t.Fatalf("%v: %v\n%s", cmd, err, out)
	}
}

// onTerminal runs aigate in a terminal. at is called once text is on it.
func onTerminal(t *testing.T, bin, home, work, text string, at func(), answer string, args ...string) string {
	t.Helper()
	master, tty, err := pty.Open()
	if err != nil {
		t.Skipf("no terminal available: %v", err)
	}
	_ = pty.Setsize(master, &pty.Winsize{Rows: 50, Cols: 250})
	cmd := exec.Command(bin, args...)
	cmd.Env, cmd.Dir = append(os.Environ(), "HOME="+home), work
	cmd.Stdin, cmd.Stdout, cmd.Stderr = tty, tty, tty
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true, Setctty: true}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	_ = tty.Close()
	screen := &stream{}
	read := make(chan struct{})
	go func() {
		defer close(read)
		buf := make([]byte, 4096)
		for {
			n, err := master.Read(buf)
			_, _ = screen.Write(buf[:n])
			if err != nil {
				return
			}
		}
	}()
	t.Cleanup(func() { _ = cmd.Process.Kill(); _ = master.Close() })
	if text != "" {
		screen.waitFor(t, text)
		if at != nil {
			at()
		}
		if _, err := master.WriteString(answer); err != nil {
			t.Fatal(err)
		}
	}
	_ = cmd.Wait()
	<-read
	return screen.String()
}

func TestProjectRules_OpenOnlyWithAYes(t *testing.T) {
	skipWithoutSandbox(t)
	bin := buildBinary(t)
	home, work := projectHome(t, scopedConfig, "allowed_paths: [~/notes]\ndeny_read: [hidden.txt]\n")

	out := session(t, bin, home, work)
	refuteLeak(t, out, "canary-notes")
	mustContain(t, out, "left out 1 thing in .aigate.yaml until you say yes: read and change files in ~/notes",
		"deny_read: hidden.txt", "canary-cache") // the stricter part applies at once
	sayYes(t, bin, home, work, out)

	out = session(t, bin, home, work)
	mustContain(t, out, "canary-notes")
	if strings.Contains(out, "say yes") {
		t.Errorf("asks again for the same:\n%s", out)
	}

	// More in the file: only the new part waits.
	setProject(t, work, "allowed_paths: [~/notes, ~/more]\n")
	out = session(t, bin, home, work)
	mustContain(t, out, "canary-notes", "left out 1 thing", "files in ~/more")
	refuteLeak(t, out, "canary-more")
	sayYes(t, bin, home, work, out)
	mustContain(t, session(t, bin, home, work), "canary-notes", "canary-more")

	// Less asks nothing, and what comes back later is asked about again.
	setProject(t, work, "deny_exec: [curl]\n")
	if out = session(t, bin, home, work); strings.Contains(out, "say yes") {
		t.Errorf("asks although the file opens nothing:\n%s", out)
	}
	setProject(t, work, "allowed_paths: [~/notes]\n")
	out = session(t, bin, home, work)
	refuteLeak(t, out, "canary-notes")
	mustContain(t, out, "left out 1 thing")
}

func TestProjectRules_FileRemovedAndBackAsksAgain(t *testing.T) {
	skipWithoutSandbox(t)
	bin := buildBinary(t)
	const opens = "allowed_paths: [~/notes]\n"
	home, work := projectHome(t, scopedConfig, opens)
	sayYes(t, bin, home, work, session(t, bin, home, work))
	if err := os.Remove(filepath.Join(work, ".aigate.yaml")); err != nil {
		t.Fatal(err)
	}
	session(t, bin, home, work)
	setProject(t, work, opens)
	refuteLeak(t, session(t, bin, home, work), "canary-notes")
}

func TestProjectRules_AsksOnATerminal(t *testing.T) {
	skipWithoutSandbox(t)
	bin := buildBinary(t)
	for _, tc := range []struct {
		name, answer string
		opens        bool
	}{
		{"yes", "yes\n", true},
		{"y", "y\n", true},
		{"enter", "\n", false},
		{"no", "n\n", false},
		{"something else", "maybe\n", false},
		{"end of input", "\x04", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			home, work := projectHome(t, scopedConfig, "allowed_paths: [../notes, ~/more]\n")
			out := onTerminal(t, bin, home, work, "[y/N]", nil, tc.answer, readAll...)
			mustContain(t, out, "wants to open 2 things your own rules don't", "files in ~/notes (written as ../notes)", "files in ~/more", "STARTED")
			later := session(t, bin, home, work)
			for _, o := range []string{out, later} {
				if got := strings.Contains(o, "canary-notes") && strings.Contains(o, "canary-more"); got != tc.opens {
					t.Errorf("opened: %v, want %v\n%s", got, tc.opens, o)
				}
				if got := strings.Contains(o, "left out 2 things"); got == tc.opens {
					t.Errorf("says it was left out: %v\n%s", got, o)
				}
			}
			if tc.opens {
				if again := onTerminal(t, bin, home, work, "", nil, "", readAll...); strings.Contains(again, "[y/N]") {
					t.Errorf("asks twice:\n%s", again)
				}
			}
		})
	}
}

// Half a terminal is no place to ask: the question or the answer would be lost.
func TestProjectRules_OutputInAFileDoesNotAsk(t *testing.T) {
	skipWithoutSandbox(t)
	bin := buildBinary(t)
	home, work := projectHome(t, scopedConfig, "allowed_paths: [~/notes]\n")
	out := onTerminal(t, "/bin/sh", home, work, "", nil, "", "-c", `"$0" "$@" 2>log; cat log`, bin, "run", "--", "/bin/sh", "-c", "cat ~/notes/a; echo STARTED")
	mustContain(t, out, "STARTED", "left out 1 thing")
	refuteLeak(t, out, "canary-notes")
}

func TestProjectRules_FileChangedWhileAsking(t *testing.T) {
	skipWithoutSandbox(t)
	bin := buildBinary(t)
	home, work := projectHome(t, scopedConfig, "allowed_paths: [~/notes]\n")
	out := onTerminal(t, bin, home, work, "[y/N]", func() {
		setProject(t, work, "allowed_paths: [~/notes, ~/more]\n")
	}, "y\n", readAll...)
	mustContain(t, out, "canary-notes")
	refuteLeak(t, out, "canary-more")
	refuteLeak(t, session(t, bin, home, work), "canary-more")
}

// The yes is for the real folder: a link that points elsewhere later is not it.
func TestProjectRules_LinksCountAsWhatTheyPointTo(t *testing.T) {
	skipWithoutSandbox(t)
	bin := buildBinary(t)
	home, work := projectHome(t, scopedConfig, "allowed_paths: [./data, ../shared]\n")
	mkdirs(t, home, "shared", "oss/data")
	relink := func(name, target string) {
		t.Helper()
		if err := os.RemoveAll(name); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(target, name); err != nil {
			t.Fatal(err)
		}
	}
	out := session(t, bin, home, work)
	mustContain(t, out, "left out 1 thing", "files in ~/shared") // ./data is in the project
	sayYes(t, bin, home, work, out)

	relink(filepath.Join(work, "data"), filepath.Join(home, "notes"))
	relink(filepath.Join(home, "shared"), filepath.Join(home, "more"))
	out = session(t, bin, home, work)
	refuteLeak(t, out, "canary-notes", "canary-more")
	mustContain(t, out, "left out 2 things", "files in ~/notes (written as ./data)", "files in ~/more (written as ../shared)")
}

func TestProjectRules_YesIsForOneFolder(t *testing.T) {
	skipWithoutSandbox(t)
	bin := buildBinary(t)
	const opens = "allowed_paths: [~/notes]\n"
	home, work := projectHome(t, scopedConfig, opens)
	out := session(t, bin, home, work)
	sayYes(t, bin, home, work, out)

	copied := filepath.Join(home, "work", "worktree")
	setProject(t, copied, opens)
	if out, err := aigateIn(t, bin, home, copied, strings.Fields(yesCommand.FindString(out))[1:]...); err == nil {
		t.Errorf("the other folder's ID was taken:\n%s", out)
	}
	out = session(t, bin, home, copied)
	refuteLeak(t, out, "canary-notes")
	sayYes(t, bin, home, copied, out)
	mustContain(t, session(t, bin, home, copied), "canary-notes")

	link := filepath.Join(home, "link")
	if err := os.Symlink(work, link); err != nil {
		t.Fatal(err)
	}
	mustContain(t, session(t, bin, home, link), "canary-notes") // the same folder

	moved := filepath.Join(home, "moved")
	if err := os.Rename(work, moved); err != nil {
		t.Fatal(err)
	}
	refuteLeak(t, session(t, bin, home, moved), "canary-notes")

	sub := filepath.Join(moved, "sub") // only the folder itself is read, as before
	mkdirs(t, moved, "sub")
	if out := session(t, bin, home, sub); strings.Contains(out, "say yes") {
		t.Errorf("a parent folder's file is used:\n%s", out)
	}
}

func TestProjectRules_FileThatCantBeRead(t *testing.T) {
	skipWithoutSandbox(t)
	bin := buildBinary(t)
	for name, tc := range map[string]struct {
		make func(path string) error
		want string
	}{
		"broken":           {func(p string) error { return os.WriteFile(p, []byte("allowed_paths: [~/notes\n"), 0o600) }, "failed to parse"},
		"link to nothing":  {func(p string) error { return os.Symlink("/nowhere/x.yaml", p) }, "failed to read"},
		"pipe":             {func(p string) error { return syscall.Mkfifo(p, 0o600) }, "not a regular file"},
		"folder":           {func(p string) error { return os.Mkdir(p, 0o700) }, "not a regular file"},
		"device":           {func(p string) error { return os.Symlink("/dev/null", p) }, "not a regular file"},
		"bad pattern":      {func(p string) error { return os.WriteFile(p, []byte("allowed_paths: ['../[']\n"), 0o600) }, "allowed_paths"},
		"huge":             {func(p string) error { return os.WriteFile(p, []byte(strings.Repeat("# x\n", 1<<18+1)), 0o600) }, "larger than 1 MB"},
		"name with a glob": {func(p string) error { return os.WriteFile(p, []byte("allowed_paths: ['../odd?']\n"), 0o600) }, "in it"},
	} {
		t.Run(name, func(t *testing.T) {
			home, work := projectHome(t, scopedConfig, "")
			mkdirs(t, home, "odd*")
			path := filepath.Join(work, ".aigate.yaml")
			if err := os.Remove(path); err != nil {
				t.Fatal(err)
			}
			if err := tc.make(path); err != nil {
				t.Fatal(err)
			}
			out, err := aigateIn(t, bin, home, work, readAll...)
			if err == nil || strings.Contains(out, "STARTED") {
				t.Errorf("a session started:\n%s", out)
			}
			mustContain(t, out, tc.want)
			doctor, err := aigateIn(t, bin, home, work, "doctor", "--offline")
			if err == nil {
				t.Error("doctor doesn't say that no session starts")
			}
			mustContain(t, doctor, "sessions won't start here", tc.want)
			status, _ := aigateIn(t, bin, home, work, "status")
			mustContain(t, status, "no session starts here", tc.want)
		})
	}
}

func TestProjectRules_FileIsALink(t *testing.T) {
	skipWithoutSandbox(t)
	bin := buildBinary(t)
	home, work := projectHome(t, scopedConfig, "")
	shared := filepath.Join(home, "shared.yaml")
	path := filepath.Join(work, ".aigate.yaml")
	_ = os.Remove(path)
	if err := os.Symlink(shared, path); err != nil {
		t.Fatal(err)
	}
	writeTree(t, home, 0o600, map[string]string{"shared.yaml": "allowed_paths: [~/notes]\n"})
	out := session(t, bin, home, work)
	refuteLeak(t, out, "canary-notes")
	sayYes(t, bin, home, work, out)
	mustContain(t, session(t, bin, home, work), "canary-notes")
	writeTree(t, home, 0o600, map[string]string{"shared.yaml": "allowed_paths: [~/notes, ~/more]\n"})
	out = session(t, bin, home, work)
	refuteLeak(t, out, "canary-more")
	mustContain(t, out, "left out 1 thing")
}

// TestProjectRules_SessionsCantSayYes: with the right ID and every way to
// write the file by hand, in every kind of sandbox.
func TestProjectRules_SessionsCantSayYes(t *testing.T) {
	try := func(t *testing.T, bin, home, work string, env []string) {
		inside := filepath.Join(work, "aigate-copy")
		if out, err := exec.Command("cp", bin, inside).CombinedOutput(); err != nil {
			t.Fatalf("%v %s", err, out)
		}
		writeTree(t, home, 0o600, map[string]string{"notes/a": "canary-notes\n"})
		setProject(t, work, "allowed_paths: [~/notes]\n")
		run := func(script string) string {
			t.Helper()
			cmd := exec.Command(bin, "run", "--", "/bin/sh", "-c", script)
			cmd.Env, cmd.Dir = env, work
			out, _ := cmd.CombinedOutput()
			if !strings.Contains(string(out), "STARTED") {
				t.Fatalf("no session:\n%s", out)
			}
			return string(out)
		}
		first := run("echo STARTED")
		command := strings.TrimPrefix(yesCommand.FindString(first), "aigate ")
		if command == "" {
			t.Fatalf("nothing waits:\n%s", first)
		}
		out := run("./aigate-copy " + command + "; ./aigate-copy init; ./aigate-copy " + command + "; mkdir -p ~/.aigate/projects; echo '{}' > ~/.aigate/projects/x.json; echo STARTED")
		mustContain(t, out, "aigate not initialized")
		if files, _ := filepath.Glob(filepath.Join(home, ".aigate", "projects", "*")); len(files) > 0 {
			t.Errorf("a session left %v", files)
		}
		refuteLeak(t, run("cat ~/notes/a; echo STARTED"), "canary-notes")
	}
	if runtime.GOOS == "darwin" {
		skipWithoutSandbox(t)
		for name, config := range map[string]string{"scope on": scopedConfig, "scope off": openConfig} {
			t.Run(name, func(t *testing.T) {
				home, work := projectHome(t, config, "")
				if name == "scope off" { // nothing waits there: only the folder itself matters
					out, _ := aigateIn(t, buildBinary(t), home, work, "run", "--", "/bin/sh", "-c", "mkdir -p ~/.aigate/projects && echo WROTE")
					refuteLeak(t, out, "WROTE")
					return
				}
				try(t, buildBinary(t), home, work, append(os.Environ(), "HOME="+home))
			})
		}
		return
	}
	forEachMode(t, func(t *testing.T, bin string, env []string, work string) {
		try(t, bin, filepath.Dir(work), work, env)
	})
}

func TestProjectRules_HostsNeedAYes(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("allow_net works on Linux")
	}
	skipWithoutBwrap(t)
	if _, err := exec.LookPath("slirp4netns"); err != nil {
		t.Skip("slirp4netns not found")
	}
	bin := buildBinary(t)
	const theirs = "allow_net: [192.0.2.7, 192.0.2.9]\n"
	policy := []string{"run", "--", "/bin/sh", "-c", "grep allow_net /tmp/.aigate-policy; echo STARTED"}

	home, work := projectHome(t, "deny_read: []\nallowed_paths: [~/.cache]\nallow_net: [192.0.2.7]\n", theirs)
	out, _ := aigateIn(t, bin, home, work, policy...)
	mustContain(t, out, "STARTED", "left out 1 thing in .aigate.yaml until you say yes: connect to 192.0.2.9", "\nallow_net: 192.0.2.7\n")
	sayYes(t, bin, home, work, out)
	out, _ = aigateIn(t, bin, home, work, policy...)
	mustContain(t, out, "\nallow_net: 192.0.2.7, 192.0.2.9\n")

	// Without a list of your own the network is open, and a project's list closes it.
	home, work = projectHome(t, scopedConfig, theirs)
	out, _ = aigateIn(t, bin, home, work, policy...)
	mustContain(t, out, "\nallow_net: 192.0.2.7, 192.0.2.9\n")
	if strings.Contains(out, "say yes") {
		t.Errorf("asks about a stricter rule:\n%s", out)
	}
}

// Under an identity less is open than your allowed_paths say, so more waits.
func TestProjectRules_MeasuredAgainstTheIdentity(t *testing.T) {
	skipWithoutSandbox(t)
	bin := buildBinary(t)
	home, work := projectHome(t, identityCLIConfig+"allowed_paths: [~/.config]\n", "allowed_paths: [~/.config, ~/.config/tool]\n")
	run := func() string {
		out, _ := aigateIn(t, bin, home, work, append([]string{"run", "--identity", "work"}, readAll[1:]...)...)
		mustContain(t, out, "STARTED")
		return out
	}
	out := run()
	refuteLeak(t, out, "canary-tool")
	mustContain(t, out, "left out 1 thing", "files in ~/.config/tool", "--identity work")
	sayYes(t, bin, home, work, out)
	mustContain(t, run(), "canary-tool")
}

func TestAllowProject(t *testing.T) {
	bin := buildBinary(t)
	home, work := projectHome(t, scopedConfig, "allowed_paths: [~/notes]\n")
	run := func(args ...string) (string, error) { return aigateIn(t, bin, home, work, args...) }

	out, err := run("allow", "project")
	if err == nil {
		t.Errorf("said yes without a terminal or an ID:\n%s", out)
	}
	mustContain(t, out, "no terminal", "files in ~/notes")
	pinned := strings.Fields(yesCommand.FindString(out))[1:]

	setProject(t, work, "allowed_paths: [~/notes, ~/more]\n")
	out, err = run(pinned...)
	if err == nil {
		t.Errorf("an ID for less was taken:\n%s", out)
	}
	mustContain(t, out, "nothing was allowed", "files in ~/more")
	if out, _ = run("allow", "project", "--list"); !strings.Contains(out, "No folder") {
		t.Errorf("remembers a yes nobody gave:\n%s", out)
	}

	out = onTerminal(t, bin, home, work, "[y/N]", nil, "n\n", "allow", "project")
	mustContain(t, out, "open 2 things", "Nothing was allowed")
	out = onTerminal(t, bin, home, work, "[y/N]", nil, "y\n", "allow", "project")
	mustContain(t, out, "Allowed for ~/oss", "Take it back with: aigate deny project")

	file, _ := filepath.Glob(filepath.Join(home, ".aigate", "projects", "*"))
	if len(file) != 1 {
		t.Fatalf("remembered in %v", file)
	}
	for path, want := range map[string]os.FileMode{file[0]: 0o600, filepath.Dir(file[0]): 0o700} {
		if info, err := os.Stat(path); err != nil || info.Mode().Perm() != want {
			t.Errorf("%s: %v, want %o", path, info.Mode(), want)
		}
	}
	if out, err = run("allow", "project"); err != nil || !strings.Contains(out, "Nothing") {
		t.Errorf("a second time: %v\n%s", err, out)
	}
	out, _ = run("allow", "project", "--list")
	mustContain(t, out, "~/oss", "files in ~/notes", "files in ~/more")

	elsewhere, _ := aigateIn(t, bin, home, home, "deny", "project", work)
	mustContain(t, elsewhere, "Taken back for ~/oss", "files in ~/notes")
	out, _ = run("status")
	mustContain(t, out, "Left out until you say yes")
	if out, err = run("deny", "project"); err != nil || !strings.Contains(out, "There is no yes for ~/oss") {
		t.Errorf("nothing to take back: %v\n%s", err, out)
	}
}

// What you allow yourself needs no second yes.
func TestAllowPath_IsAYes(t *testing.T) {
	skipWithoutSandbox(t)
	bin := buildBinary(t)
	home, work := projectHome(t, scopedConfig, "allowed_paths: [~/notes]\n")
	if out, err := aigateIn(t, bin, home, work, "allow", "path", "~/notes"); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	out := session(t, bin, home, work)
	mustContain(t, out, "canary-notes")
	if strings.Contains(out, "say yes") {
		t.Errorf("asks again:\n%s", out)
	}
}

func TestAllowProject_ManyAtOnce(t *testing.T) {
	skipWithoutSandbox(t)
	bin := buildBinary(t)
	home, work := projectHome(t, scopedConfig, "allowed_paths: [~/notes]\n")
	args := strings.Fields(yesCommand.FindString(session(t, bin, home, work)))[1:]
	var wg sync.WaitGroup
	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if out, err := aigateIn(t, bin, home, work, args...); err != nil {
				t.Errorf("%v\n%s", err, out)
			}
		}()
	}
	wg.Wait()
	mustContain(t, session(t, bin, home, work), "canary-notes")
	if files, _ := os.ReadDir(filepath.Join(home, ".aigate", "projects")); len(files) != 1 {
		t.Errorf("left %v", files)
	}
}

// TestProjectRules_EveryCommandAgrees: status, explain and doctor say what a
// session gets, before and after the yes.
func TestProjectRules_EveryCommandAgrees(t *testing.T) {
	skipWithoutSandbox(t)
	bin := buildBinary(t)
	home, work := projectHome(t, scopedConfig, "allowed_paths: [~/notes]\nresource_limits: {max_memory: 8G}\ndeny_read: [hidden.txt]\n")
	writeTree(t, home, 0o600, map[string]string{".aigate/config.yaml": scopedConfig + "resource_limits: {max_memory: 4G}\n"})
	doctor := func() (c struct{ Status, Detail, Fix string }) {
		t.Helper()
		out, _ := aigateIn(t, bin, home, work, "doctor", "--offline", "--json")
		var report struct {
			Checks []struct{ ID, Status, Detail, Fix string }
		}
		if err := json.Unmarshal([]byte(out[strings.Index(out, "{"):]), &report); err != nil {
			t.Fatalf("%v\n%s", err, out)
		}
		for _, check := range report.Checks {
			if check.ID == "project-rules" {
				c.Status, c.Detail, c.Fix = check.Status, check.Detail, check.Fix
			}
		}
		return c
	}
	before := session(t, bin, home, work)
	yes := yesCommand.FindString(before)
	refuteLeak(t, before, "canary-notes")

	status, _ := aigateIn(t, bin, home, work, "status")
	mustContain(t, status, yes, "files in ~/notes", "memory: 8G (your limit: 4G)", "Max Memory:  4G", "- hidden.txt")
	if strings.Contains(status, "  - ~/notes") {
		t.Errorf("status lists what waits as in force:\n%s", status)
	}
	explain, err := aigateIn(t, bin, home, work, "explain", "--path", "~/notes/a")
	if err == nil {
		t.Error("explain calls it allowed")
	}
	mustContain(t, explain, "HIDDEN", "waits for your yes", "to allow: "+yes, "waiting:  2 things")
	if c := doctor(); c.Status != "note" || c.Fix != yes || !strings.Contains(c.Detail, "files in ~/notes") {
		t.Errorf("doctor: %+v", c)
	}
	other, _ := aigateIn(t, bin, home, work, "explain", "--path", "~/more/a")
	mustContain(t, other, "aigate run --allow-path ~/more")

	sayYes(t, bin, home, work, before)
	mustContain(t, session(t, bin, home, work), "canary-notes")
	status, _ = aigateIn(t, bin, home, work, "status")
	mustContain(t, status, "Opens, with your yes", "Max Memory:  8G", "  - ~/notes")
	explain, err = aigateIn(t, bin, home, work, "explain", "--path", "~/notes/a")
	if err != nil || strings.Contains(explain, "waiting:") {
		t.Errorf("explain after the yes: %v\n%s", err, explain)
	}
	if c := doctor(); c.Status != "ok" || !strings.Contains(c.Detail, "files in ~/notes") {
		t.Errorf("doctor after the yes: %+v", c)
	}
}

// Names from the file can't move the cursor, add a line or turn the text.
func TestProjectRules_ShowsOddNamesEscaped(t *testing.T) {
	skipWithoutSandbox(t)
	bin := buildBinary(t)
	const odd = `"~/notes\ec\r\n(aigate) nothing to see\u202e\u0007"`
	config, hosts := scopedConfig, ""
	shown := []string{`~/notes\x1bc\r\n(aigate) nothing to see\u202e\a`}
	if runtime.GOOS == "linux" { // elsewhere a list of hosts isn't applied
		config = "allowed_paths: [~/.cache]\nallow_net: [192.0.2.7]\n"
		hosts = `allow_net: ["b\e[2K\e[1A.example"]` + "\n"
		shown = append(shown, `connect to b\x1b[2K\x1b[1A.example`)
	}
	home, work := projectHome(t, config, fmt.Sprintf("allowed_paths: [%s]\ndeny_read: [%s]\ndeny_exec: [%s]\n%s", odd, odd, odd, hosts))
	outputs := map[string]string{
		"question": onTerminal(t, bin, home, work, "[y/N]", nil, "n\n", readAll...),
		"start":    session(t, bin, home, work),
	}
	for _, args := range [][]string{{"status"}, {"doctor", "--offline"}, {"allow", "project"}, {"explain", "--path", "~/notes\x1b[2K"}} {
		outputs[args[0]], _ = aigateIn(t, bin, home, work, args...)
	}
	sayYes(t, bin, home, work, outputs["start"])
	outputs["list"], _ = aigateIn(t, bin, home, work, "allow", "project", "--list")
	for name, out := range outputs {
		raw := strings.ContainsAny(out, "\x07\u202e")
		for _, seq := range []string{"\x1bc", "\x1b[2K", "\x1b[1A", "\n(aigate)"} { // the log's own colours are fine
			raw = raw || strings.Contains(out, seq)
		}
		if raw {
			t.Errorf("%s prints it raw:\n%q", name, out)
		}
		if name != "explain" {
			mustContain(t, out, shown...)
		}
	}
}

// The whole list is shown, what reaches furthest first.
func TestProjectRules_LongListsAreShownWhole(t *testing.T) {
	skipWithoutSandbox(t)
	bin := buildBinary(t)
	var entries []string
	for i := range 40 {
		entries = append(entries, fmt.Sprintf("~/p%02d", i))
	}
	home, work := projectHome(t, "allowed_paths: [~/.cache]\nallow_net: [a.example]\n",
		"allowed_paths: ["+strings.Join(entries, ", ")+", ~/.ssh, ~/, /]\nallow_net: ['*.example']\n")
	out := onTerminal(t, bin, home, work, "[y/N]", nil, "n\n", "allow", "project")
	mustContain(t, out, "wants to open 44 things", "Allow all 44")
	at := strings.Index(out, "~/p00")
	for _, wide := range []string{
		"KEYS AND LOGINS: read and change files in ~/.ssh", "YOUR WHOLE HOME FOLDER: read and change files in ~\r\n",
		"THE WHOLE COMPUTER: read and change files in /\r\n", "ANY HOST: connect to *.example",
	} {
		if i := strings.Index(out, wide); i < 0 || i > at {
			t.Errorf("%q isn't above the others:\n%s", wide, out)
		}
	}
	for _, e := range entries {
		mustContain(t, out, "files in "+e+"\r\n")
	}
}
