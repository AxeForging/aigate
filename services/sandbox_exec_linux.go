//go:build linux

package services

import (
	"fmt"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"unsafe"

	"github.com/AxeForging/aigate/domain"
	"golang.org/x/sys/unix"
)

// SandboxExecArg is the hidden first argument that turns aigate into the last
// step of the unshare fallback: hide what the rules deny, drop every
// capability, then run the command. The setup before it (iptables, mounts)
// needs capabilities the command must never get, so setup scripts end with
// `exec <aigate> __sandbox-exec OPTIONS -- CMD ARGS…`.
const SandboxExecArg = "__sandbox-exec"

// Options of the step.
const (
	optInit  = "--init"  // the second start, which holds no capabilities in any thread
	optAlive = "--alive" // FD: see aliveFD
	optStage = "--stage" // DIR: see sandboxExecStage
	optHide  = "--hide"  // PATH: matches deny_read
	optDeny  = "--deny"  // PATH: a program that can't run
	optLimit = "--limit" // PATH: a program some subcommands of which can't run
	optEnter = "--enter" // hide paths in a running sandbox instead, see hideLate
)

// SandboxExec hides what the options say, drops all capabilities for good,
// starts itself again and, as the first process of the session, runs the
// command until it ends. The code it returns is the command's, or 126 (can't
// prepare or run) and 127 (not found), like a shell's.
func SandboxExec(args []string) int {
	refuse := func(why any) int {
		fmt.Fprintf(os.Stderr, "[aigate] refusing to run: %v\n", why)
		return 126
	}
	var command []string
	if split := slices.Index(args, "--"); split >= 0 {
		args, command = args[:split], args[split+1:]
	}
	step, err := parseExecStep(args)
	switch {
	case err != nil:
		return refuse(err)
	case step.enter:
		return hideLate(step.hide)
	case len(command) == 0:
		return refuse("no command")
	case step.init:
		return runAsInit(step.alive, command)
	}

	self, err := unix.Open("/proc/self/exe", unix.O_PATH|unix.O_CLOEXEC, 0)
	if err != nil {
		return refuse(fmt.Errorf("open aigate: %w", err))
	}
	if err := step.applyRules(); err != nil {
		return refuse(err)
	}
	// Credentials are per thread: drop and exec from the same one.
	runtime.LockOSThread()
	if err := DropAllCapabilities(); err != nil {
		return refuse(err)
	}
	next := append([]string{"aigate", SandboxExecArg, optInit, optAlive, strconv.Itoa(step.alive), "--"}, command...)
	return refuse(fmt.Errorf("start aigate again: %w", execFD(self, next)))
}

// execStep is what the setup script asks of SandboxExec.
type execStep struct {
	init, enter       bool
	alive             int // -1: none
	stage             string
	hide, deny, limit []string
}

func parseExecStep(args []string) (execStep, error) {
	step := execStep{alive: -1}
	for ; len(args) > 0; args = args[1:] {
		switch args[0] {
		case optInit:
			step.init = true
			continue
		case optEnter:
			step.enter = true
			continue
		}
		if len(args) == 1 {
			return step, fmt.Errorf("%s needs a value", args[0])
		}
		option, value := args[0], args[1]
		args = args[1:]
		switch option {
		case optAlive:
			fd, err := strconv.Atoi(value)
			if err != nil {
				return step, fmt.Errorf("%s: %w", option, err)
			}
			step.alive = fd
		case optStage:
			step.stage = value
		case optHide:
			step.hide = append(step.hide, value)
		case optDeny:
			step.deny = append(step.deny, value)
		case optLimit:
			step.limit = append(step.limit, value)
		default:
			return step, fmt.Errorf("unknown option %q", option)
		}
	}
	return step, nil
}

// execFD replaces this process with the program open at fd.
func execFD(fd int, args []string) error {
	argv, err := syscall.SlicePtrFromStrings(args)
	if err != nil {
		return err
	}
	env, err := syscall.SlicePtrFromStrings(os.Environ())
	if err != nil {
		return err
	}
	_, _, errno := syscall.RawSyscall6(unix.SYS_EXECVEAT, uintptr(fd), uintptr(unsafe.Pointer(new(byte))),
		uintptr(unsafe.Pointer(&argv[0])), uintptr(unsafe.Pointer(&env[0])), unix.AT_EMPTY_PATH, 0)
	return errno
}

// runAsInit runs command as its child. When this process ends, the kernel ends
// everything else in the session; it does when the command is done or when
// aigate is gone, which closes the other end of alive.
func runAsInit(alive int, command []string) int {
	path, err := exec.LookPath(command[0])
	if err != nil {
		fmt.Fprintf(os.Stderr, "%s: command not found\n", command[0])
		return 127
	}
	if err := unix.Prctl(unix.PR_SET_DUMPABLE, 0, 0, 0, 0); err != nil { // the command can't trace this process
		fmt.Fprintln(os.Stderr, "[aigate] refusing to run: "+err.Error())
		return 126
	}
	// A signal for the session is for the command, not for this process.
	// Catching Ctrl+C also undoes that the setup script's shell ignores it
	// for background jobs; what else was ignored (nohup) stays so.
	signals := []os.Signal{syscall.SIGINT, syscall.SIGQUIT}
	for _, sig := range []os.Signal{syscall.SIGTERM, syscall.SIGHUP} {
		if !signal.Ignored(sig) {
			signals = append(signals, sig)
		}
	}
	signal.Notify(make(chan os.Signal, 1), signals...)

	if alive >= 0 {
		syscall.CloseOnExec(alive)
	}
	pid, err := syscall.ForkExec(path, command, &syscall.ProcAttr{Env: os.Environ(), Files: []uintptr{0, 1, 2}})
	if err != nil {
		fmt.Fprintf(os.Stderr, "%s: %v\n", command[0], err)
		return 126
	}
	if alive >= 0 {
		go func() {
			for {
				if n, err := syscall.Read(alive, make([]byte, 1)); n == 0 || err != nil && err != syscall.EINTR {
					os.Exit(128 + int(syscall.SIGKILL))
				}
			}
		}()
	}
	for {
		var status syscall.WaitStatus
		ended, err := syscall.Wait4(-1, &status, 0, nil) // also what the command left behind
		switch {
		case err == syscall.EINTR || err == nil && ended != pid:
		case err != nil:
			return 126
		case status.Signaled():
			return 128 + int(status.Signal())
		default:
			return status.ExitStatus()
		}
	}
}

// aliveFD is a descriptor for the session's helpers that reads as ended once
// aigate is gone, however it went. release does the same.
func aliveFD() (fd int, release func(), err error) {
	r, w, err := os.Pipe()
	if err != nil {
		return 0, nil, err
	}
	defer r.Close() //nolint:errcheck
	// Not closed on exec, and past the descriptors the setup script uses.
	fd, err = unix.FcntlInt(r.Fd(), unix.F_DUPFD, 20)
	if err != nil {
		_ = w.Close()
		return 0, nil, err
	}
	return fd, func() {
		_ = w.Close()
		_ = unix.Close(fd)
	}, nil
}

// DropAllCapabilities leaves the calling thread with no capabilities that any
// later exec could get back:
//   - no_new_privs: exec can't gain privileges (setuid files, file caps, or
//     uid 0's implicit full set — new caps are capped to the old, empty set);
//   - ambient and permitted/effective/inheritable sets cleared;
//   - bounding set emptied where allowed (needs CAP_SETPCAP; no_new_privs
//     already covers it when that's missing).
func DropAllCapabilities() error {
	if err := unix.Prctl(unix.PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0); err != nil {
		return fmt.Errorf("set no_new_privs: %w", err)
	}
	if err := unix.Prctl(unix.PR_CAP_AMBIENT, unix.PR_CAP_AMBIENT_CLEAR_ALL, 0, 0, 0); err != nil {
		return fmt.Errorf("clear ambient capabilities: %w", err)
	}
	for c := 0; c <= unix.CAP_LAST_CAP; c++ {
		_ = unix.Prctl(unix.PR_CAPBSET_DROP, uintptr(c), 0, 0, 0) // best effort, see above
	}
	hdr := unix.CapUserHeader{Version: unix.LINUX_CAPABILITY_VERSION_3}
	var data [2]unix.CapUserData
	if err := unix.Capset(&hdr, &data[0]); err != nil {
		return fmt.Errorf("drop capabilities: %w", err)
	}
	return nil
}

// sandboxExecBinary is the aigate binary the sandbox execs as its last step.
func sandboxExecBinary() (string, error) {
	exe, err := os.Executable()
	if err != nil {
		return "", fmt.Errorf("find aigate binary: %w", err)
	}
	return CanonicalPath(exe), nil
}

// sandboxExecStage is what the unshare fallback, whose /tmp is the host's,
// prepares for one run: a folder of its own, with an empty file that the aigate
// binary (src) is bound over and the files that stand in for denied ones.
type sandboxExecStage struct {
	src, dir string
	alive    int // see aliveFD
	rules    execRules
}

// Files in the stage's folder.
const (
	stageAigate   = "aigate"
	stageHidden   = "hidden" // the deny_read marker
	stageDenied   = "denied" // stands in for a denied program
	stageScript   = "script-"
	stageOriginal = "original-"
)

// stageSandboxExec makes the folder; cleanup removes it after the run.
func stageSandboxExec(profile domain.SandboxProfile) (sandboxExecStage, func(), error) {
	fail := func(err error) (sandboxExecStage, func(), error) {
		return sandboxExecStage{}, func() {}, fmt.Errorf("stage sandbox exec: %w", err)
	}
	src, err := sandboxExecBinary()
	if err != nil {
		return fail(err)
	}
	dir, err := os.MkdirTemp("", "aigate-exec-*")
	if err != nil {
		return fail(err)
	}
	s := sandboxExecStage{src: src, dir: dir, rules: planExecRules(profile)}
	if err := s.writeFiles(); err != nil {
		_ = os.RemoveAll(dir)
		return fail(err)
	}
	alive, release, err := aliveFD()
	if err != nil {
		_ = os.RemoveAll(dir)
		return fail(err)
	}
	s.alive = alive
	return s, func() {
		release()
		_ = os.RemoveAll(dir)
	}, nil
}

func (s sandboxExecStage) writeFiles() error {
	data := map[string]string{stageAigate: "", stageHidden: DenyReadMarker()}
	scripts := map[string]string{stageDenied: denyExecScript}
	for i, l := range s.rules.limited {
		original := stageOriginal + strconv.Itoa(i)
		data[original] = ""
		scripts[stageScript+strconv.Itoa(i)] = l.script(filepath.Join(s.dir, original))
	}
	for name, content := range data {
		if err := os.WriteFile(filepath.Join(s.dir, name), []byte(content), 0o600); err != nil {
			return err
		}
	}
	for name, content := range scripts {
		if err := os.WriteFile(filepath.Join(s.dir, name), []byte(content), 0o700); err != nil {
			return err
		}
	}
	return nil
}

// bindScript mounts the binary over the placeholder read-only; it runs before
// scope hides $HOME (where aigate may live). Fail-closed: no helper, no run.
func (s sandboxExecStage) bindScript() string {
	src, dst := shellQuote(s.src), shellQuote(filepath.Join(s.dir, stageAigate))
	return fmt.Sprintf("mount --bind %s %s && mount -o remount,bind,ro %s || { echo '[aigate] could not prepare the sandbox (mount aigate binary)' >&2; exit 126; }\n", src, dst, dst)
}

// execAsCommand is the last line of every setup script: back into the working
// dir, then hide what the rules deny, drop capabilities and run the command.
func (s sandboxExecStage) execAsCommand(profile domain.SandboxProfile, cmd string, args []string, vals *scriptArgs) string {
	var sb strings.Builder
	if profile.WorkDir != "" {
		fmt.Fprintf(&sb, "cd %s || exit 126\n", shellQuote(profile.WorkDir))
	}
	fmt.Fprintf(&sb, "exec %s %s %s %d %s %s", shellQuote(filepath.Join(s.dir, stageAigate)), SandboxExecArg, optAlive, s.alive, optStage, shellQuote(s.dir))
	paths, _ := resolvePatterns(profile.Config.DenyRead, profile.WorkDir)
	for _, p := range paths {
		fmt.Fprintf(&sb, " %s %s", optHide, vals.ref(p))
	}
	for _, p := range s.rules.denied {
		fmt.Fprintf(&sb, " %s %s", optDeny, vals.ref(p))
	}
	for _, l := range s.rules.limited {
		fmt.Fprintf(&sb, " %s %s", optLimit, vals.ref(l.real))
	}
	fmt.Fprintf(&sb, " -- %s\n", shellEscape(cmd, args))
	return sb.String()
}

// writeNetSetup (unshare fallback) brings up the sandbox's own network: wait for slirp4netns,
// point DNS at it, and with allow_net install the firewall. Without allow_net
// every host is reachable, but the host's loopback and abstract sockets
// still aren't (own namespace, --disable-host-loopback).
func writeNetSetup(sb *strings.Builder, allowNet []string, ipv6Enabled bool, stage sandboxExecStage, vals *scriptArgs) {
	writeWaitForTap0(sb)
	writeResolvConf(sb, ipv6Enabled, stage)
	if len(allowNet) > 0 {
		// Debian keeps iptables in sbin; prefer the nf_tables variant (legacy
		// needs kernel modules a normal user can't load).
		sb.WriteString("PATH=\"$PATH:/usr/sbin:/sbin\"\n")
		sb.WriteString("iptables() { if command -v iptables-nft >/dev/null 2>&1; then command iptables-nft \"$@\"; else command iptables \"$@\"; fi; }\n")
		if ipv6Enabled {
			sb.WriteString("ip6tables() { if command -v ip6tables-nft >/dev/null 2>&1; then command ip6tables-nft \"$@\"; else command ip6tables \"$@\"; fi; }\n")
		}
		writeIPv4Rules(sb, allowNet, vals)
		if ipv6Enabled {
			writeIPv6Rules(sb, allowNet, vals)
		}
	}
}
