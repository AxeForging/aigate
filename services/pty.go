//go:build linux || darwin

package services

import (
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/signal"
	"strconv"
	"syscall"
	"time"

	"github.com/creack/pty"
	"golang.org/x/sys/unix"
	"golang.org/x/term"
)

// session is a program running in a terminal session of its own. It never
// holds the user's terminal: aigate stands in between, so everything the
// program shows there is masked.
type session struct {
	cmd    *exec.Cmd
	ptm    *os.File  // our end of the program's terminal; nil when it has none
	screen io.Writer // where that terminal's output goes
	sigCh  chan os.Signal
}

func isTerminal(f *os.File) bool { return term.IsTerminal(int(f.Fd())) }

// startSession starts cmd. When the user's stdin is a terminal, the program
// gets a new one, and so do stdout and stderr where the user's are terminals;
// tools such as claude need that. Everything redirected is a pipe of its own,
// as it would be without aigate. Call wait or, on failure, abort.
func startSession(cmd *exec.Cmd, stdout, stderr io.Writer) (*session, error) {
	closeTerminalsOnExec()
	s := &session{cmd: cmd}
	if !isTerminal(os.Stdin) {
		out := notTerminal(stdout)
		cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, out, out
		if stderr != stdout {
			cmd.Stderr = notTerminal(stderr)
		}
		cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
		s.catchSignals()
		if err := cmd.Start(); err != nil {
			s.stopSignals()
			return nil, err
		}
		go s.passSignals(s.sigCh)
		return s, nil
	}

	cmd.Stdout, cmd.Stderr = stdout, stderr
	if isTerminal(os.Stdout) {
		cmd.Stdout, s.screen = nil, stdout
	}
	switch {
	case stderr == stdout: // one writer for both: one way to it
		cmd.Stderr = cmd.Stdout
	case isTerminal(os.Stderr):
		cmd.Stderr = nil
		if s.screen == nil {
			s.screen = stderr
		}
	}
	if s.screen == nil { // a password prompt still shows up
		s.screen = onUserTerminal(stdout)
	}
	size, _ := pty.GetsizeFull(os.Stdin)
	ptm, err := pty.StartWithAttrs(cmd, size, &syscall.SysProcAttr{Setsid: true, Setctty: true})
	if err != nil {
		return nil, fmt.Errorf("open a terminal for the session: %w", err)
	}
	s.ptm = ptm
	if !isTerminal(os.Stdout) { // the user's terminal ends the lines, see rawInput
		if t, err := unix.IoctlGetTermios(int(ptm.Fd()), getTermios); err == nil {
			t.Oflag &^= unix.ONLCR
			_ = unix.IoctlSetTermios(int(ptm.Fd()), setTermios, t)
		}
	}
	return s, nil
}

// closeTerminalsOnExec keeps terminals the shell left open on other
// descriptors from the program. Files and pipes, as in <(...), are passed on.
func closeTerminalsOnExec() {
	entries, _ := os.ReadDir("/dev/fd")
	for _, e := range entries {
		if fd, err := strconv.Atoi(e.Name()); err == nil && fd > 2 && term.IsTerminal(fd) {
			syscall.CloseOnExec(fd)
		}
	}
}

// notTerminal makes a program get a pipe where w is a terminal.
func notTerminal(w io.Writer) io.Writer {
	if f, ok := w.(*os.File); ok && isTerminal(f) {
		return struct{ io.Writer }{f}
	}
	return w
}

// onUserTerminal is a writer to the user's terminal that masks like w.
func onUserTerminal(w io.Writer) io.Writer {
	switch w := w.(type) {
	case *auditWriter:
		return onUserTerminal(w.dst)
	case *MaskingWriter:
		return &MaskingWriter{out: onUserTerminal(w.out), rules: w.rules, idle: w.idle}
	case *os.File:
		if tty, err := os.OpenFile("/dev/tty", os.O_WRONLY, 0); err == nil {
			return tty
		}
	}
	return io.Discard
}

// catchSignals collects what the terminal and the system send to aigate. A
// signal that was ignored when aigate started (nohup) stays ignored.
func (s *session) catchSignals() {
	s.sigCh = make(chan os.Signal, 4)
	for _, sig := range []os.Signal{
		syscall.SIGINT, syscall.SIGQUIT, syscall.SIGTERM, syscall.SIGHUP, syscall.SIGTSTP, syscall.SIGCONT,
	} {
		if !signal.Ignored(sig) {
			signal.Notify(s.sigCh, sig)
		}
	}
}

func (s *session) stopSignals() {
	if s.sigCh != nil {
		signal.Stop(s.sigCh)
		close(s.sigCh)
		s.sigCh = nil
	}
}

// passSignals passes signals on to the program's session, which the user's
// terminal doesn't reach. When it is still there at the second one that
// should end it, it is killed.
func (s *session) passSignals(signals <-chan os.Signal) {
	group, asked := -s.cmd.Process.Pid, false
	unguard := func() {}
	defer func() { unguard() }()
	for sig := range signals {
		switch sig {
		case syscall.SIGTSTP: // Ctrl+Z: both stop; fg sends SIGCONT
			unguard()
			unguard = guardStopped(-group)
			_ = syscall.Kill(group, syscall.SIGSTOP)
			_ = syscall.Kill(os.Getpid(), syscall.SIGSTOP)
		case syscall.SIGCONT:
			_ = syscall.Kill(group, syscall.SIGCONT)
			unguard()
			unguard = func() {}
		default:
			if asked {
				sig = syscall.SIGKILL
			}
			_ = syscall.Kill(group, sig.(syscall.Signal))
			asked = true
		}
	}
}

// guardStopped starts a shell that ends the process group when aigate is gone
// before release is called. What is stopped can't notice that itself. As long
// as aigate doesn't go on, the group's number can't become another one's.
func guardStopped(group int) (release func()) {
	r, w, err := os.Pipe()
	if err != nil {
		return func() {}
	}
	defer r.Close() //nolint:errcheck
	guard := exec.Command("/bin/sh", "-c", `read -r _; kill -s KILL -- "-$1"`, "sh", strconv.Itoa(group))
	guard.Stdin, guard.Env = r, []string{}
	guard.SysProcAttr = &syscall.SysProcAttr{Setsid: true} // Ctrl+Z is not for it
	if err := guard.Start(); err != nil {
		_ = w.Close()
		return func() {}
	}
	return func() {
		_ = guard.Process.Kill()
		_ = guard.Wait() // before the pipe ends
		_ = w.Close()
	}
}

// endedBySignal gives what a signal ended the exit code shells give it.
type endedBySignal struct {
	*exec.ExitError
	signal syscall.Signal
}

func (e endedBySignal) ExitCode() int { return 128 + int(e.signal) }

func signalAsCode(err error) error {
	var exit *exec.ExitError
	if errors.As(err, &exit) {
		if status, ok := exit.Sys().(syscall.WaitStatus); ok && status.Signaled() {
			return endedBySignal{exit, status.Signal()}
		}
	}
	return err
}

// abort ends the session without waiting for the program.
func (s *session) abort() {
	_ = s.cmd.Process.Kill()
	_ = s.cmd.Wait()
	s.stopSignals()
	if s.ptm != nil {
		_ = s.ptm.Close()
	}
}

// wait connects the user's terminal with the program's until it ends.
func (s *session) wait() error {
	if s.ptm == nil {
		defer s.stopSignals()
		return signalAsCode(s.cmd.Wait())
	}
	defer func() { _ = s.ptm.Close() }()

	// Taken once: Fd() makes stdin blocking again, and then the copy below
	// can't be stopped.
	stdin := int(os.Stdin.Fd())
	resized := make(chan os.Signal, 1)
	signal.Notify(resized, syscall.SIGWINCH)
	stopResize, resizeDone := make(chan struct{}), make(chan struct{})
	defer func() {
		signal.Stop(resized)
		close(stopResize)
		<-resizeDone
	}()
	go func() {
		defer close(resizeDone)
		for {
			if ws, err := unix.IoctlGetWinsize(stdin, unix.TIOCGWINSZ); err == nil {
				_ = pty.Setsize(s.ptm, &pty.Winsize{Rows: ws.Row, Cols: ws.Col, X: ws.Xpixel, Y: ws.Ypixel})
			}
			select {
			case <-resized:
			case <-stopResize:
				return
			}
		}
	}()

	defer rawInput(stdin)()
	// Stoppable: a leftover stdin reader would swallow the caller's next
	// input (e.g. the next question in `aigate identity add`).
	defer copyStdin(s.ptm)()

	shown := make(chan struct{})
	go func() {
		_, _ = io.Copy(s.screen, s.ptm)
		close(shown)
	}()
	err := s.cmd.Wait()
	<-shown // ends once the program's side of the terminal is closed
	if mw, ok := s.screen.(*MaskingWriter); ok {
		_ = mw.Flush()
	}
	return signalAsCode(err)
}

// rawInput makes every key go straight to the program's terminal, which does
// the echo and turns Ctrl+C into a signal. With output redirected, other
// programs may be writing to this one, so line ends stay as they were.
func rawInput(fd int) (restore func()) {
	old, err := term.MakeRaw(fd)
	if err != nil {
		return func() {}
	}
	if !isTerminal(os.Stdout) {
		if t, err := unix.IoctlGetTermios(fd, getTermios); err == nil {
			t.Oflag |= unix.OPOST
			_ = unix.IoctlSetTermios(fd, setTermios, t)
		}
	}
	return func() { _ = term.Restore(fd, old) }
}

func runSession(cmd *exec.Cmd, stdout, stderr io.Writer) error {
	s, err := startSession(cmd, stdout, stderr)
	if err != nil {
		return err
	}
	return s.wait()
}

// copyStdin copies the terminal into dst until stop is called. It reads from
// a non-blocking duplicate of stdin so stop can interrupt a pending read; a
// read left running after the child exits would swallow the user's next input
// (e.g. the next question in `aigate identity add`).
func copyStdin(dst io.Writer) (stop func()) {
	fd := int(os.Stdin.Fd())
	unstoppable := func() func() {
		go func() { _, _ = io.Copy(dst, os.Stdin) }()
		return func() {}
	}
	dupFd, err := syscall.Dup(fd)
	if err != nil {
		return unstoppable()
	}
	if err := syscall.SetNonblock(dupFd, true); err != nil {
		_ = syscall.Close(dupFd)
		return unstoppable()
	}
	f := os.NewFile(uintptr(dupFd), "stdin")
	restore := func() {
		_ = f.Close()
		_ = syscall.SetNonblock(fd, false) // the flag is shared with stdin
	}
	if err := f.SetReadDeadline(time.Time{}); err != nil {
		// Not pollable: can't interrupt it, so don't leave stdin non-blocking.
		restore()
		return unstoppable()
	}
	done := make(chan struct{})
	go func() {
		_, _ = io.Copy(dst, f)
		close(done)
	}()
	return func() {
		_ = f.SetReadDeadline(time.Now())
		<-done
		restore()
	}
}
