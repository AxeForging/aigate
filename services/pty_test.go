//go:build linux || darwin

package services

import (
	"bufio"
	"bytes"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/creack/pty"
)

// TestRunSession_DoesNotStealStdinAfterExit: once the child exits, input
// typed afterwards must reach the caller (e.g. the next wizard question), not
// a leftover copy goroutine.
func TestRunSession_DoesNotStealStdinAfterExit(t *testing.T) {
	master, slave, err := pty.Open()
	if err != nil {
		t.Skipf("no pty available: %v", err)
	}
	defer master.Close() //nolint:errcheck
	defer slave.Close()  //nolint:errcheck

	orig := os.Stdin
	os.Stdin = slave
	defer func() { os.Stdin = orig }()

	var out bytes.Buffer
	if err := runSession(exec.Command("true"), &out, &out); err != nil {
		t.Fatalf("runSession: %v", err)
	}

	if _, err := master.Write([]byte("next-answer\n")); err != nil {
		t.Fatal(err)
	}
	got := make(chan string, 1)
	go func() {
		line, _ := bufio.NewReader(os.Stdin).ReadString('\n')
		got <- line
	}()
	select {
	case line := <-got:
		if line != "next-answer\n" {
			t.Errorf("caller read %q, want %q", line, "next-answer\n")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("input typed after the child exited never reached the caller (stolen by the stdin copy)")
	}
}

// TestRunSession_EndsAfterResize: a window that changed size while the program
// ran must not leave aigate waiting for one more key at the end.
func TestRunSession_EndsAfterResize(t *testing.T) {
	master, slave, err := pty.Open()
	if err != nil {
		t.Skipf("no pty available: %v", err)
	}
	defer master.Close() //nolint:errcheck
	defer slave.Close()  //nolint:errcheck
	orig := os.Stdin
	os.Stdin = slave
	defer func() { os.Stdin = orig }()

	var out bytes.Buffer
	ended := make(chan error, 1)
	go func() {
		ended <- runSession(exec.Command("sh", "-c", `kill -WINCH $PPID; sleep 0.3; stty size`), &out, &out)
	}()
	if err := pty.Setsize(master, &pty.Winsize{Rows: 31, Cols: 71}); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-ended:
		if err != nil || !strings.Contains(out.String(), "31 71") {
			t.Errorf("runSession: %v, size seen %q", err, out.String())
		}
	case <-time.After(5 * time.Second):
		_, _ = master.Write([]byte("\n"))
		<-ended
		t.Fatal("still waiting for input after the program ended")
	}
}
