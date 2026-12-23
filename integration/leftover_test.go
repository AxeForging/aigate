//go:build !windows

package integration

import (
	"bufio"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

// TestSandbox_NothingOutlivesAigate: neither the program nor slirp4netns,
// which gives a session its network, runs on once aigate ended, however it did.
func TestSandbox_NothingOutlivesAigate(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping sandbox integration test in short mode")
	}
	if runtime.GOOS != "linux" {
		t.Skip("finds the processes in /proc")
	}
	eachSandbox(t, func(t *testing.T, bin string, env []string, work string) {
		for _, c := range []struct {
			name string
			end  func(p *os.Process, stdin *os.File) error
		}{
			{"command ends", func(_ *os.Process, stdin *os.File) error { return stdin.Close() }},
			{"SIGHUP", func(p *os.Process, _ *os.File) error { return p.Signal(syscall.SIGHUP) }},
			{"SIGTERM", func(p *os.Process, _ *os.File) error { return p.Signal(syscall.SIGTERM) }},
			{"SIGKILL", func(p *os.Process, _ *os.File) error { return p.Kill() }},
			{"SIGKILL after Ctrl+Z", func(p *os.Process, _ *os.File) error {
				stop(t, p)
				return p.Kill()
			}},
		} {
			t.Run(c.name, func(t *testing.T) {
				inR, inW, err := os.Pipe()
				if err != nil {
					t.Fatal(err)
				}
				defer inW.Close() //nolint:errcheck
				cmd := exec.Command(bin, "run", "--", "/bin/sh", "-c", "PATH=$PATH:/usr/bin:/bin; echo started; cat")
				cmd.Dir, cmd.Env, cmd.Stdin = work, env, inR
				out, err := cmd.StdoutPipe()
				if err != nil {
					t.Fatal(err)
				}
				if err := cmd.Start(); err != nil {
					t.Fatal(err)
				}
				inR.Close() //nolint:errcheck
				if line, err := bufio.NewReader(out).ReadString('\n'); err != nil || line != "started\n" {
					t.Fatalf("session did not start: %q, %v", line, err)
				}
				session := descendants(cmd.Process.Pid)
				if len(session) < 2 {
					t.Fatalf("only %v runs under aigate: nothing to test", session)
				}

				if err := c.end(cmd.Process, inW); err != nil {
					t.Fatal(err)
				}
				ended := make(chan struct{})
				go func() { _ = cmd.Wait(); close(ended) }()
				select {
				case <-ended:
				case <-time.After(5 * time.Second):
					t.Error("aigate still runs after 5s")
					_ = cmd.Process.Kill()
				}
				checkGone(t, session)
			})
		}
	})
}

// stop does what Ctrl+Z does to aigate with redirected input, and returns once
// aigate has stopped.
func stop(t *testing.T, p *os.Process) {
	t.Helper()
	if err := p.Signal(syscall.SIGTSTP); err != nil {
		t.Fatal(err)
	}
	for deadline := time.Now().Add(5 * time.Second); procState(p.Pid) != "T"; time.Sleep(10 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("aigate didn't stop")
		}
	}
}

// After Ctrl+Z and fg a session goes on, with nothing added to it.
func TestSandbox_GoesOnAfterCtrlZ(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("finds the processes in /proc")
	}
	eachSandbox(t, func(t *testing.T, bin string, env []string, work string) {
		cmd, in, _, out, _ := startOn(t, bin, env, work, "", "echo started; while read -r x; do echo got $x; done; exit 3")
		out.waitFor(t, "started")
		before := descendants(cmd.Process.Pid)
		for _, word := range []string{"one", "two"} {
			stop(t, cmd.Process)
			stopped := descendants(cmd.Process.Pid)
			if err := cmd.Process.Signal(syscall.SIGCONT); err != nil {
				t.Fatal(err)
			}
			if _, err := io.WriteString(in, word+"\n"); err != nil {
				t.Fatal(err)
			}
			out.waitFor(t, "got "+word)
			for pid := range before {
				delete(stopped, pid)
			}
			checkGone(t, stopped)
		}
		_ = in.(io.Closer).Close()
		_ = cmd.Wait()
		if got := cmd.ProcessState.ExitCode(); got != 3 {
			t.Errorf("exit code %d, want 3", got)
		}
	})
}

// When aigate itself is told to end, its exit code says by which signal, as a
// shell's does.
func TestSandbox_ExitCodeWhenAigateIsEnded(t *testing.T) {
	eachSandbox(t, func(t *testing.T, bin string, env []string, work string) {
		for sig, want := range map[syscall.Signal]int{syscall.SIGHUP: 129, syscall.SIGINT: 130, syscall.SIGTERM: 143} {
			cmd, _, _, out, _ := startOn(t, bin, env, work, "", "PATH=$PATH:/usr/bin:/bin; echo started; exec sleep 60")
			out.waitFor(t, "started")
			if err := cmd.Process.Signal(sig); err != nil {
				t.Fatal(err)
			}
			_ = cmd.Wait()
			if got := cmd.ProcessState.ExitCode(); got != want {
				t.Errorf("%v: exit code %d, want %d", sig, got, want)
			}
		}
	})
}

// A session ends with the program's own exit code, also after a signal, and
// doesn't wait for what the program left running.
func TestSandbox_ExitCodes(t *testing.T) {
	eachSandbox(t, func(t *testing.T, bin string, env []string, work string) {
		for script, want := range map[string]int{
			"exit 0":                       0,
			"exit 7":                       7,
			"kill -9 $$":                   137,
			"kill -TERM $$":                143,
			"sleep 60 >/dev/null & exit 5": 5,
			"(sleep 0.1; exit 9) & exec sh -c 'sleep 0.3; exit 4'": 4,
			"(sh -c 'sleep 0.1; exit 9' &); sleep 0.4; exit 6":     6, // left to the first process
			"exec no-such-program":                                 127,
		} {
			if runtime.GOOS == "darwin" { // the program runs without a first process of ours around it
				if strings.HasPrefix(script, "sleep") {
					continue // nothing ends it with the session there
				}
			}
			cmd := exec.Command(bin, "run", "--", "/bin/sh", "-c", "PATH=$PATH:/usr/bin:/bin; "+script)
			cmd.Env, cmd.Dir = env, work
			start := time.Now()
			out, _ := cmd.CombinedOutput()
			if got := cmd.ProcessState.ExitCode(); got != want || time.Since(start) > 30*time.Second {
				t.Errorf("%s: exit code %d after %s, want %d\n%s", script, got, time.Since(start), want, out)
			}
		}
	})
}

// checkGone fails when one of the processes (pid to name) still runs after a
// while, and ends it.
func checkGone(t *testing.T, processes map[int]string) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for pid, name := range processes {
		for ; procName(pid) == name; time.Sleep(10 * time.Millisecond) {
			if time.Now().After(deadline) {
				_ = syscall.Kill(pid, syscall.SIGKILL)
				t.Errorf("%s still runs", name)
				break
			}
		}
	}
}

// descendants are the processes started by pid and by those, with their names
// (Linux).
func descendants(pid int) map[int]string {
	children := map[int][]int{}
	files, _ := filepath.Glob("/proc/[0-9]*/stat")
	for _, f := range files {
		b, _ := os.ReadFile(f)
		_, rest, _ := strings.Cut(string(b), ") ") // after the name: state and parent
		if fields := strings.Fields(rest); len(fields) > 1 {
			child, _ := strconv.Atoi(filepath.Base(filepath.Dir(f)))
			parent, _ := strconv.Atoi(fields[1])
			children[parent] = append(children[parent], child)
		}
	}
	found := map[int]string{}
	for next := children[pid]; len(next) > 0; next = next[1:] {
		if name := procName(next[0]); name != "" { // else it has ended meanwhile
			found[next[0]] = name
		}
		next = append(next, children[next[0]]...)
	}
	return found
}

func procState(pid int) string {
	b, _ := os.ReadFile(fmt.Sprintf("/proc/%d/stat", pid))
	_, rest, _ := strings.Cut(string(b), ") ")
	state, _, _ := strings.Cut(rest, " ")
	return state
}

func procName(pid int) string {
	b, _ := os.ReadFile(fmt.Sprintf("/proc/%d/comm", pid))
	return strings.TrimSpace(string(b))
}

// Without bwrap the session's first process is aigate, which ends the session
// when the aigate outside is gone. The command must not get at it.
func TestSandbox_FirstProcessIsOutOfReach(t *testing.T) {
	eachSandbox(t, func(t *testing.T, bin string, env []string, work string) {
		if !strings.Contains(t.Name(), "/unshare") {
			t.Skip("bwrap is the first process there")
		}
		out, _ := runSandboxedCmd(t, bin, env, work, "/bin/sh", "-c", "for f in environ mem maps; do head -c1 /proc/1/$f >/dev/null 2>&1 && echo OPEN:$f; done; echo DONE")
		mustContain(t, out, "DONE")
		refuteLeak(t, out, "OPEN:")
	})
}
