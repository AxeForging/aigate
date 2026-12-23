package integration

import (
	"bufio"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

// TestSandbox_NetworkHelperEndsWithAigate: slirp4netns, which gives a session
// its network, must not outlive aigate, however aigate ends.
func TestSandbox_NetworkHelperEndsWithAigate(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping sandbox integration test in short mode")
	}
	skipWithoutBwrap(t)
	if _, err := exec.LookPath("slirp4netns"); err != nil {
		t.Skip("slirp4netns not found")
	}
	bin := buildBinary(t)
	_, env := sandboxEnv(t)

	for _, c := range []struct {
		name string
		end  func(p *os.Process, stdin *os.File) error
	}{
		{"command ends", func(_ *os.Process, stdin *os.File) error { return stdin.Close() }},
		{"SIGHUP", func(p *os.Process, _ *os.File) error { return p.Signal(syscall.SIGHUP) }},
		{"SIGTERM", func(p *os.Process, _ *os.File) error { return p.Signal(syscall.SIGTERM) }},
		{"SIGKILL", func(p *os.Process, _ *os.File) error { return p.Kill() }},
	} {
		t.Run(c.name, func(t *testing.T) {
			inR, inW, err := os.Pipe()
			if err != nil {
				t.Fatal(err)
			}
			defer inW.Close() //nolint:errcheck
			cmd := exec.Command(bin, "run", "--", "/bin/sh", "-c", "echo started; cat")
			cmd.Dir, cmd.Env, cmd.Stdin = t.TempDir(), env, inR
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
			helper := childNamed(cmd.Process.Pid, "slirp4netns")
			if helper == 0 {
				t.Fatal("no slirp4netns under aigate: nothing to test")
			}

			if err := c.end(cmd.Process, inW); err != nil {
				t.Fatal(err)
			}
			_ = cmd.Wait()
			for deadline := time.Now().Add(5 * time.Second); procName(helper) == "slirp4netns"; time.Sleep(10 * time.Millisecond) {
				if time.Now().After(deadline) {
					if p, err := os.FindProcess(helper); err == nil {
						_ = p.Kill()
					}
					t.Fatal("slirp4netns still runs 5s after aigate ended")
				}
			}
		})
	}
}

func procName(pid int) string {
	b, _ := os.ReadFile(fmt.Sprintf("/proc/%d/comm", pid))
	return strings.TrimSpace(string(b))
}

// childNamed returns the pid of parent's child process called name, or 0.
func childNamed(parent int, name string) int {
	tasks, _ := filepath.Glob(fmt.Sprintf("/proc/%d/task/*/children", parent))
	for _, f := range tasks {
		b, _ := os.ReadFile(f)
		for _, field := range strings.Fields(string(b)) {
			var pid int
			if _, err := fmt.Sscan(field, &pid); err == nil && procName(pid) == name {
				return pid
			}
		}
	}
	return 0
}
