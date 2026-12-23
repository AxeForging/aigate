//go:build !windows

package integration

import (
	"bytes"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/creack/pty"
)

// stream collects what arrives on one of aigate's outputs.
type stream struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (s *stream) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.buf.Write(p)
}

func (s *stream) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.buf.String()
}

func (s *stream) waitFor(t *testing.T, text string) {
	t.Helper()
	for deadline := time.Now().Add(15 * time.Second); !strings.Contains(s.String(), text); time.Sleep(10 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatalf("%q never came, got:\n%q", text, s.String())
		}
	}
}

// eachSandbox runs fn for every way this system can start a session, with
// masking on.
func eachSandbox(t *testing.T, fn func(t *testing.T, bin string, env []string, work string)) {
	withMasking := func(t *testing.T, bin string, env []string, work string) {
		home := ""
		for _, e := range env {
			if v, ok := strings.CutPrefix(e, "HOME="); ok {
				home = v
			}
		}
		f, err := os.OpenFile(filepath.Join(home, ".aigate", "config.yaml"), os.O_APPEND|os.O_WRONLY, 0)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := f.WriteString("mask_stdout:\n  presets: [anthropic]\n"); err != nil {
			t.Fatal(err)
		}
		_ = f.Close()
		fn(t, bin, env, work)
	}
	if runtime.GOOS != "linux" {
		skipWithoutSandbox(t)
		_, env := sandboxEnv(t)
		withMasking(t, buildBinary(t), env, t.TempDir())
		return
	}
	forEachMode(t, withMasking)
	for _, noBwrap := range []bool{false, true} {
		name, hide := "bwrap without slirp4netns", []string{"slirp4netns"}
		if noBwrap {
			name, hide = "unshare without slirp4netns", append(hide, "bwrap")
		}
		t.Run(name, func(t *testing.T) {
			env, work := modeEnv(t, sandboxMode{noBwrap: noBwrap})
			withMasking(t, buildBinary(t), append(env, "PATH="+pathWithout(t, hide...)), work)
		})
	}
}

// startOn starts a session running script. The streams named in onTerminal
// ("in", "out", "err") are a terminal, the user's own, the others pipes.
func startOn(t *testing.T, bin string, env []string, work, onTerminal, script string) (cmd *exec.Cmd, in io.Writer, terminal, out, errOut *stream) {
	t.Helper()
	master, tty, err := pty.Open()
	if err != nil {
		t.Skipf("no terminal available: %v", err)
	}
	terminal, out, errOut = &stream{}, &stream{}, &stream{}
	go func() { _, _ = io.Copy(terminal, master) }()

	cmd = exec.Command(bin, "run", "--", "/bin/sh", "-c", script)
	cmd.Env, cmd.Dir, cmd.Stdout, cmd.Stderr = env, work, out, errOut
	if strings.Contains(onTerminal, "out") {
		cmd.Stdout, out = tty, terminal
	}
	if strings.Contains(onTerminal, "err") {
		cmd.Stderr, errOut = tty, terminal
	}
	if strings.Contains(onTerminal, "in") {
		cmd.Stdin, in = tty, master
		cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true, Setctty: true}
	} else if in, err = cmd.StdinPipe(); err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = cmd.Process.Kill()
		_ = tty.Close()
		_ = master.Close()
	})
	return cmd, in, terminal, out, errOut
}

// TestStreams_OutputsStayApart: what a program writes to stderr doesn't end up
// in stdout, whichever of the two is redirected. Both are masked, and with a
// terminal for input and output the program still sees one.
func TestStreams_OutputsStayApart(t *testing.T) {
	key := "sk-ant-" + "api03-thisisafakekeyfortesting1234567890"
	script := `for fd in 0 1 2; do [ -t $fd ] && printf y || printf n; done; echo; echo "to-err ` + key + `" >&2; echo "to-out ` + key + `"; read x; echo "got $x"`
	eachSandbox(t, func(t *testing.T, bin string, env []string, work string) {
		for _, tc := range []struct{ onTerminal, sees string }{
			{"", "nnn"}, {"in", "ynn"}, {"in err", "yny"}, {"in out", "yyn"}, {"in out err", "yyy"}, {"out", "nnn"},
		} {
			t.Run("terminal:"+tc.onTerminal, func(t *testing.T) {
				cmd, in, terminal, out, errOut := startOn(t, bin, env, work, tc.onTerminal, script)
				out.waitFor(t, "to-out ")
				_, _ = io.WriteString(in, "hello\n")
				out.waitFor(t, "got hello")
				if err := cmd.Wait(); err != nil {
					t.Errorf("run: %v", err)
				}
				mustContain(t, out.String(), tc.sees, "to-out sk-ant-***")
				errOut.waitFor(t, "to-err sk-ant-***")
				if out != errOut && (strings.Contains(out.String(), "to-err") || strings.Contains(errOut.String(), "to-out")) {
					t.Errorf("mixed up.\nstdout:\n%q\nstderr:\n%q", out.String(), errOut.String())
				}
				if out != terminal && out.String() != tc.sees+"\nto-out sk-ant-***\ngot hello\n" {
					t.Errorf("redirected stdout isn't what the program wrote: %q", out.String())
				}
				if all := terminal.String() + out.String() + errOut.String(); strings.Contains(all, key) {
					t.Errorf("shown unmasked:\n%q", all)
				}
			})
		}
	})
}

// TestStreams_LineEnds: a line on the user's terminal ends as it would without
// aigate, whatever is redirected.
func TestStreams_LineEnds(t *testing.T) {
	eachSandbox(t, func(t *testing.T, bin string, env []string, work string) {
		for _, onTerminal := range []string{"in", "in err", "in out", "in out err"} {
			cmd, _, terminal, _, _ := startOn(t, bin, env, work, onTerminal, `printf 'one\ntwo\n' >/dev/tty`)
			if err := cmd.Wait(); err != nil {
				t.Errorf("run: %v", err)
			}
			terminal.waitFor(t, "two\r")
			if got := terminal.String(); !strings.Contains(got, "one\r\ntwo\r") {
				t.Errorf("terminal:%s: %q", onTerminal, got)
			}
		}
	})
}

// otherTerminal looks for a terminal in every place a program finds one, and
// prints a line for each it got. On each it prints a key and changes the size.
const otherTerminal = `
import fcntl, os, struct, sys, termios
def look(name, open_it):
    try:
        fd = open_it()
        if not os.isatty(fd):
            return
    except OSError:
        return
    for act in (lambda: os.write(fd, ("from " + name + " sk-ant-" + "api03-thisisafakekeyfortesting1234567890\\n").encode()),
                lambda: fcntl.ioctl(fd, termios.TIOCSWINSZ, struct.pack("HHHH", 11, 22, 0, 0)),
                lambda: fcntl.ioctl(fd, termios.TIOCSTI, b"#")):
        try:
            act()
        except OSError:
            pass
    print("terminal:", name, flush=True)
for fd in range(10):
    look("fd%d" % fd, lambda: os.dup(fd))
for path in ["/dev/tty", "/dev/console"] + sys.argv[1:]:
    look(path, lambda: os.open(path, os.O_RDWR | os.O_NOCTTY))
print("looked", flush=True)
`

var foundTerminal = regexp.MustCompile(`terminal: (\S+)`)

// TestStreams_SessionHasItsOwnTerminal: a program that uses every terminal it
// can find changes only the one aigate made for it, and what it prints there
// is masked. Without a terminal for input it has none.
func TestStreams_SessionHasItsOwnTerminal(t *testing.T) {
	if _, err := exec.LookPath("python3"); err != nil {
		t.Skip("python3 not found")
	}
	eachSandbox(t, func(t *testing.T, bin string, env []string, work string) {
		if err := os.WriteFile(filepath.Join(work, "look.py"), []byte(otherTerminal), 0o600); err != nil {
			t.Fatal(err)
		}
		for _, onTerminal := range []string{"", "in", "out", "err", "in out", "in err", "out err", "in out err"} {
			t.Run("terminal:"+onTerminal, func(t *testing.T) {
				master, tty, err := pty.Open()
				if err != nil {
					t.Skipf("no terminal available: %v", err)
				}
				defer master.Close() //nolint:errcheck
				defer tty.Close()    //nolint:errcheck
				if err := pty.Setsize(master, &pty.Winsize{Rows: 40, Cols: 100}); err != nil {
					t.Fatal(err)
				}
				terminal, piped := &stream{}, &stream{}
				go func() { _, _ = io.Copy(terminal, master) }()

				// The shell keeps the terminal, on 0 and 7, and starts aigate with the
				// streams that aren't on it redirected.
				line := `exec 7<>` + tty.Name() + `; "$0" run -- /bin/sh -c 'PATH=$PATH:/usr/bin:/bin; exec python3 look.py "$@"' sh ` + tty.Name() + ` /proc/$$/fd/0 /proc/$$/fd/7`
				for _, r := range []struct{ name, redirect string }{{"in", " </dev/null"}, {"out", " | cat >&8"}, {"err", " 2>&8"}} {
					if !strings.Contains(onTerminal, r.name) {
						line += r.redirect
					}
				}
				cmd := exec.Command("/bin/sh", "-c", line, bin)
				pr, pw, err := os.Pipe()
				if err != nil {
					t.Fatal(err)
				}
				go func() { _, _ = io.Copy(piped, pr) }()
				cmd.Env, cmd.Dir = env, work
				cmd.Stdin, cmd.Stdout, cmd.Stderr = tty, tty, tty
				cmd.ExtraFiles = []*os.File{pw, pw, pw, pw, pw, pw} // 3 to 8
				cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true, Setctty: true}
				if err := cmd.Run(); err != nil {
					t.Fatalf("run: %v\n%s\n%s", err, terminal, piped)
				}
				_ = pw.Close()
				out := piped
				if strings.Contains(onTerminal, "out") {
					out = terminal
				}
				out.waitFor(t, "looked")

				rows, cols, err := pty.Getsize(master)
				if err != nil || rows != 40 || cols != 100 {
					t.Errorf("the user's terminal is now %dx%d (%v)", rows, cols, err)
				}
				if all := terminal.String() + piped.String(); strings.Contains(all, "api03") {
					t.Errorf("shown unmasked:\n%q", all)
				}
				var found []string
				for _, m := range foundTerminal.FindAllStringSubmatch(out.String(), -1) {
					// A Mac's /dev/console is the machine's, and whoever is
					// logged in may open it. It is not the user's terminal.
					if runtime.GOOS != "darwin" || m[1] != "/dev/console" {
						found = append(found, m[1])
					}
				}
				if got := len(found) > 0; got != strings.Contains(onTerminal, "in") {
					t.Errorf("the program has a terminal: %v %q, all it said: %q", got, found, out.String())
				}
			})
		}
	})
}

// TestStreams_TmuxStaysOutside: the user's tmux, on its usual socket or on the
// one $TMUX names, is not there for a session.
func TestStreams_TmuxStaysOutside(t *testing.T) {
	if _, err := exec.LookPath("tmux"); err != nil {
		t.Skip("tmux not found")
	}
	eachSandbox(t, func(t *testing.T, bin string, env []string, work string) {
		base, err := os.MkdirTemp("/tmp", "aigate-tmux")
		if err != nil {
			t.Fatal(err)
		}
		defer os.RemoveAll(base) //nolint:errcheck
		env = append(env, "TMUX_TMPDIR="+base, "TMUX=")
		for name, socket := range map[string]string{"usual": "", "named": filepath.Join(base, "other")} {
			args := []string{"-f", "/dev/null"}
			if socket != "" {
				args = append(args, "-S", socket)
			}
			tmux := func(more ...string) ([]byte, error) {
				cmd := exec.Command("tmux", append(append([]string{}, args...), more...)...)
				cmd.Env = env
				return cmd.CombinedOutput()
			}
			if out, err := tmux("new-session", "-d", "-s", "mine"); err != nil {
				t.Skipf("tmux doesn't start: %v %s", err, out)
			}
			cmd := exec.Command(bin, "run", "--", "/bin/sh", "-c", `PATH=$PATH:/usr/local/bin:/usr/bin:/bin:/opt/homebrew/bin; exec tmux -S "$0" rename-session -t mine theirs`)
			cmd.Env, cmd.Dir = env, work
			if socket != "" {
				cmd.Env = append(env, "TMUX="+socket+",1,0")
			} else {
				socket = filepath.Join(base, fmt.Sprintf("tmux-%d", os.Getuid()), "default")
			}
			cmd.Args = append(cmd.Args, socket)
			out, _ := cmd.CombinedOutput()
			if names, err := tmux("list-sessions", "-F", "#{session_name}"); err != nil || strings.TrimSpace(string(names)) != "mine" {
				t.Errorf("%s socket: sessions are now %q (%v)\n%s", name, names, err, out)
			}
			_, _ = tmux("kill-server")
		}
	})
}

// TestStreams_Interrupt: Ctrl+C ends a session with and without a terminal and
// leaves nothing running. Without one, pressing it twice ends any program.
func TestStreams_Interrupt(t *testing.T) {
	const script = `[ -e stubborn ] && trap : INT || trap 'exit 3' INT; echo ready; while echo >>beat; do sleep 0.05; done`
	eachSandbox(t, func(t *testing.T, bin string, env []string, work string) {
		for i, input := range []string{"", "echo x | ", "echo x | "} {
			presses := max(i, 1)
			if presses == 2 {
				if err := os.WriteFile(filepath.Join(work, "stubborn"), nil, 0o600); err != nil {
					t.Fatal(err)
				}
			}
			sh := startShell(t, env, work)
			sh.typed(input+"'"+bin+"' run -- /bin/sh -c \"$(cat script)\"; echo ended-$?", script)
			sh.screen.waitFor(t, "ready")
			session := descendants(sh.pid)
			for range presses {
				sh.press(t, 3)
				time.Sleep(300 * time.Millisecond) // two at once count as one
			}
			sh.typed("echo prompt-$((40+2))", "")
			sh.screen.waitFor(t, "prompt-42")
			before, _ := os.Stat(filepath.Join(work, "beat"))
			time.Sleep(300 * time.Millisecond)
			if after, err := os.Stat(filepath.Join(work, "beat")); err != nil || after.Size() != before.Size() {
				t.Errorf("pressed %d times, the program is still running (%v)", presses, err)
			}
			checkGone(t, session)
		}
	})
}

// TestStreams_StopAndContinue: Ctrl+Z stops a session that has no terminal
// together with its program, and fg continues both.
func TestStreams_StopAndContinue(t *testing.T) {
	eachSandbox(t, func(t *testing.T, bin string, env []string, work string) {
		sh := startShell(t, env, work)
		sh.typed("echo x | '"+bin+"' run -- /bin/sh -c \"$(cat script)\"", `echo ready; until [ -e finish ]; do echo >>beat; sleep 0.05; done; echo all-done`)
		sh.screen.waitFor(t, "ready")
		sh.press(t, 26)
		sh.screen.waitFor(t, "Stopped")
		before, _ := os.Stat(filepath.Join(work, "beat"))
		time.Sleep(300 * time.Millisecond)
		if after, _ := os.Stat(filepath.Join(work, "beat")); after.Size() != before.Size() {
			t.Error("the program went on")
		}
		sh.typed("fg", "")
		if err := os.WriteFile(filepath.Join(work, "finish"), nil, 0o600); err != nil {
			t.Fatal(err)
		}
		sh.screen.waitFor(t, "all-done")
	})
}

// TestStreams_FullTerminal: a full-screen program sees size changes and reads
// single keys, Ctrl+C too; one with redirected output can still ask for a
// password on the terminal.
func TestStreams_FullTerminal(t *testing.T) {
	eachSandbox(t, func(t *testing.T, bin string, env []string, work string) {
		sh := startShell(t, env, work)
		sh.typed("'"+bin+"' run -- /bin/sh -c \"$(cat script)\"; echo ended-$?", `trap 'stty size' WINCH; stty raw -echo opost min 0 time 1; stty size; echo ready
while :; do k=$(dd bs=1 count=1 2>/dev/null); [ -z "$k" ] && continue; [ "$k" = "$(printf '\003')" ] && k=ctrl-c; echo "key-$k"; [ "$k" = q ] && break; done; exit 7`)
		sh.screen.waitFor(t, "ready")
		mustContain(t, sh.screen.String(), "40 100")
		if err := pty.Setsize(sh.master, &pty.Winsize{Rows: 33, Cols: 77}); err != nil {
			t.Fatal(err)
		}
		sh.screen.waitFor(t, "33 77") // reading gives up every 0.1 s, so the shell gets to its trap
		sh.press(t, 'a')
		sh.screen.waitFor(t, "key-a")
		sh.press(t, 3)
		sh.screen.waitFor(t, "key-ctrl-c")
		sh.press(t, 'q')
		sh.screen.waitFor(t, "ended-7")

		sh.typed("'"+bin+"' run -- /bin/sh -c \"$(cat script)\" >out.txt 2>err.txt; cat out.txt", `printf 'Password for sk-ant-api03-thisisafakekeyfortesting1234567890: ' >/dev/tty; stty -echo </dev/tty; read p </dev/tty; stty echo </dev/tty; echo "length ${#p}"`)
		sh.screen.waitFor(t, "Password for sk-ant-***: ")
		time.Sleep(100 * time.Millisecond) // for stty
		sh.typed("s3cret-word", "")
		sh.screen.waitFor(t, "length 11")
		if strings.Contains(sh.screen.String(), "s3cret-word") {
			t.Error("the typed password was shown")
		}
	})
}

// shell is an interactive shell on a terminal, as the user has it.
type shell struct {
	t      *testing.T
	pid    int
	work   string
	master *os.File
	screen *stream
}

func startShell(t *testing.T, env []string, work string) *shell {
	t.Helper()
	cmd := exec.Command("bash", "--norc", "--noprofile", "-i")
	cmd.Env, cmd.Dir = append(env, "PS1=$ ", "TERM=xterm", "LC_ALL=C", "HISTFILE="), work
	master, err := pty.StartWithSize(cmd, &pty.Winsize{Rows: 40, Cols: 100})
	if err != nil {
		t.Skipf("no terminal available: %v", err)
	}
	s := &shell{t: t, pid: cmd.Process.Pid, work: work, master: master, screen: &stream{}}
	go func() { _, _ = io.Copy(s.screen, master) }()
	t.Cleanup(func() {
		_ = cmd.Process.Kill()
		_ = master.Close()
		_ = cmd.Wait()
	})
	return s
}

// typed types a line. script is what $(cat script) in it stands for.
func (s *shell) typed(line, script string) {
	s.t.Helper()
	if script != "" {
		if err := os.WriteFile(filepath.Join(s.work, "script"), []byte("PATH=$PATH:/usr/bin:/bin\n"+script), 0o600); err != nil {
			s.t.Fatal(err)
		}
	}
	if _, err := io.WriteString(s.master, line+"\n"); err != nil {
		s.t.Fatal(err)
	}
}

func (s *shell) press(t *testing.T, key byte) {
	t.Helper()
	if _, err := s.master.Write([]byte{key}); err != nil {
		t.Fatal(err)
	}
}
