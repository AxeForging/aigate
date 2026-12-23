//go:build linux

package services

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/AxeForging/aigate/domain"
	"github.com/AxeForging/aigate/helpers"
)

// slirpArgs builds the slirp4netns CLI args for a given sandbox child PID.
// When ipv6Enabled is true, --enable-ipv6 is prepended so the inner namespace
// gets a v6 NAT path (forwarder at fd00::3, sandbox addr in fd00::/64).
// ipv6Enabled must only be true on hosts that also have ip6tables — otherwise
// the sandbox has v6 connectivity with no filter, which is worse than no v6.
func slirpArgs(childPID int, ipv6Enabled bool) []string {
	// --disable-host-loopback: 10.0.2.2 must not reach the host's 127.0.0.1.
	args := []string{"--disable-host-loopback", "--configure", strconv.Itoa(childPID), "tap0"}
	if ipv6Enabled {
		args = append([]string{"--enable-ipv6"}, args...)
	}
	return args
}

// runWithBwrap runs a command in a Bubblewrap sandbox.
//
// bwrap replaces the shell-script-based unshare approach:
//   - Mount namespace is set up declaratively via flags (no shell injection risk)
//   - deny_read: --ro-bind deny-marker over files, --tmpfs over dirs
//   - deny_exec: --ro-bind deny stub or wrapper over binary paths
//   - Config protection: --tmpfs over ~/.aigate
//   - cmd and args are passed directly after --, no shell escaping needed
//
// Falls back to runUnshare when bwrap is not installed.
func (p *LinuxPlatform) runWithBwrap(profile domain.SandboxProfile, cmd string, args []string, stdout, stderr io.Writer) error {
	var tmpFiles []string
	defer func() {
		for _, f := range tmpFiles {
			os.Remove(f) //nolint:errcheck
		}
	}()

	bwrapArgs, err := p.buildBwrapArgs(profile, &tmpFiles)
	if err != nil {
		return fmt.Errorf("failed to build bwrap args: %w", err)
	}

	bwrapArgs = append(bwrapArgs, "--")
	bwrapArgs = append(bwrapArgs, cmd)
	bwrapArgs = append(bwrapArgs, args...)

	return p.exec.RunPassthroughWith(sandboxEnv(profile), stdout, stderr, "bwrap", bwrapArgs...)
}

// buildBwrapArgs constructs the bwrap argument list for the given profile.
// Paths of temp files created for bind mounts are appended to tmpFiles; the
// caller is responsible for removing them after bwrap exits.
func (p *LinuxPlatform) buildBwrapArgs(profile domain.SandboxProfile, tmpFiles *[]string) ([]string, error) {
	args := []string{
		"--ro-bind", "/", "/", // read-only root (system dirs protected)
		"--dev", "/dev", // minimal private /dev
		"--proc", "/proc", // fresh /proc for PID namespace
		"--tmpfs", "/tmp", // isolated writable /tmp (no host /tmp leaks)
		"--unshare-pid",  // new PID namespace
		"--unshare-user", // user namespace (current UID → root inside)
		"--die-with-parent",
	}

	// Home mount: without scope mode, tools (claude, git, npm, etc.) get a
	// writable $HOME for their config/cache dirs. With allowed_paths
	// configured, $HOME is replaced by an empty tmpfs — non-scoped files are
	// invisible, so both reads and writes fail to reach the host — and only
	// the workdir + allowed paths are bound back in read-write below. Writes
	// elsewhere under $HOME land in the ephemeral tmpfs and are discarded.
	scoped := len(profile.Config.AllowedPaths) > 0
	home, homeErr := os.UserHomeDir()
	if homeErr == nil {
		if scoped {
			args = append(args, "--tmpfs", home)
		} else {
			args = append(args, "--bind", home, home)
		}
	}

	// Workdir: always accessible read-write. Without scope mode it's already
	// covered when inside $HOME; with scope mode the bind must be explicit to
	// punch through the tmpfs hiding home.
	if profile.WorkDir != "" {
		if scoped || homeErr != nil || !strings.HasPrefix(profile.WorkDir, home+"/") && profile.WorkDir != home {
			args = append(args, "--bind", profile.WorkDir, profile.WorkDir)
		}
	}

	// allowed_paths: bound back in read-write on top of the home tmpfs (bwrap
	// creates the mount points inside the tmpfs automatically). Sensitive
	// dotfiles and deny mounts are applied after so they always win.
	var scopedPaths []string
	if scoped {
		// Drop a breadcrumb at the root of the hidden home so an agent that
		// lists or probes $HOME learns aigate scoped it (and why), instead of
		// only seeing bare "No such file" errors on non-scoped paths.
		if homeErr == nil {
			markerPath, mErr := writeTmpFile("aigate-scope-*", scopeMarkerContent(profile))
			if mErr != nil {
				return nil, fmt.Errorf("write scope marker: %w", mErr)
			}
			*tmpFiles = append(*tmpFiles, markerPath)
			args = append(args, "--ro-bind", markerPath, filepath.Join(home, ".aigate-scope-README"))
		}
		scopedPaths = resolveScopedPaths(profile)
		for _, path := range scopedPaths {
			args = append(args, "--bind", path, path)
		}
	}

	// Protect sensitive dotfiles from tampering by AI agents. Without scope
	// mode they are overlaid read-only on the writable $HOME bind. In scope
	// mode the home tmpfs already hides them — an ro-bind there would
	// re-expose content — so only re-protect ones reachable again through the
	// workdir or an allowed path.
	if homeErr == nil {
		exposedRoots := append([]string{}, scopedPaths...)
		if profile.WorkDir != "" {
			exposedRoots = append(exposedRoots, profile.WorkDir)
		}
		realRoots := make([]string, len(exposedRoots))
		for i, root := range exposedRoots {
			realRoots[i] = realTarget(root)
		}
		for _, sensitive := range []string{
			".ssh",
			".gnupg",
			".bashrc",
			".bash_profile",
			".profile",
			".zshrc",
			".gitconfig",
		} {
			path := filepath.Join(home, sensitive)
			if _, err := os.Stat(path); err != nil {
				continue
			}
			if profile.Config.ScopeFromProject {
				args = append(args, keepReadOnly(realTarget(path), realRoots)...)
				continue
			}
			real := realTarget(path) // a link can't be mounted over
			if scoped && (!underAny(path, exposedRoots) || !underAny(real, realRoots)) {
				continue // already hidden by the home tmpfs
			}
			args = append(args, "--ro-bind", real, real)
		}
		// Hide aigate config directory completely.
		for _, dir := range configDirs() {
			args = append(args, "--tmpfs", dir)
		}
	}

	// Write the policy file to a temp path, then bind it to /tmp/.aigate-policy
	// inside the sandbox so AI agents can read why access is restricted.
	policyPath, err := writeTmpFile("aigate-policy-*", policyFileContent(profile))
	if err != nil {
		return nil, fmt.Errorf("write policy file: %w", err)
	}
	*tmpFiles = append(*tmpFiles, policyPath)
	args = append(args, "--bind", policyPath, "/tmp/.aigate-policy")

	// deny_read: bind a deny marker over files, mount empty tmpfs over dirs.
	// For files with hardlinks, also deny all alternate paths in the workdir
	// that share the same inode (hardlinks bypass path-based bind mounts).
	denyMarkerPath := ""
	if len(profile.Config.DenyRead) > 0 {
		if denyMarkerPath, err = writeTmpFile("aigate-denied-*", DenyReadMarker()); err != nil {
			return nil, fmt.Errorf("write deny marker: %w", err)
		}
		*tmpFiles = append(*tmpFiles, denyMarkerPath)
	}
	for _, pattern := range profile.Config.DenyRead {
		paths, _ := resolvePatterns([]string{pattern}, profile.WorkDir)
		for _, path := range paths {
			info, statErr := os.Stat(path)
			if statErr != nil {
				helpers.Log.Debug().Str("path", path).Msg("deny_read: nothing to hide (not found)")
				continue
			}
			if info.IsDir() {
				args = append(args, "--tmpfs", path)
			} else {
				args = append(args, "--ro-bind", denyMarkerPath, path)

				// Deny hardlinks: find all paths in the workdir that share the
				// same inode and add deny bind mounts for each.
				hardlinks := findHardlinks(path, profile.WorkDir)
				for _, link := range hardlinks {
					args = append(args, "--ro-bind", denyMarkerPath, link)
				}
			}
		}
	}

	if denyMarkerPath != "" {
		// Also at a fixed path: files that appear later are covered with it
		// from outside (see platform_linux_denywatch.go).
		args = append(args, "--ro-bind", denyMarkerPath, sandboxDenyMarker)
	}

	// deny_exec: bind deny stubs / wrappers over binary paths.
	agentArgs := bwrapAgentArgs()
	execArgs, execTmp, err := buildBwrapExecDenyArgs(profile, append(slices.Clone(args), agentArgs...))
	*tmpFiles = append(*tmpFiles, execTmp...)
	if err != nil {
		return nil, err
	}
	args = append(args, execArgs...)

	// After deny mounts so the identity's ssh key survives the ~/.ssh/ deny.
	args = append(args, bwrapIdentityArgs(profile)...)

	// Last, so it wins over the home and allowed_paths binds above.
	args = append(args, agentArgs...)

	return args, nil
}

// keepReadOnly is for a real path that would be read-only without scope mode:
// the parts of it that the roots, which are bound writable, bring back stay so.
func keepReadOnly(path string, roots []string) (args []string) {
	for _, root := range roots {
		switch {
		case underAny(path, []string{root}):
			args = append(args, "--ro-bind", path, path)
		case underAny(root, []string{path}):
			args = append(args, "--ro-bind", root, root)
		}
	}
	return args
}

// policyFileContent returns the human-readable sandbox policy summary written
// to /tmp/.aigate-policy inside the sandbox.
func policyFileContent(profile domain.SandboxProfile) string {
	var sb strings.Builder
	sb.WriteString("[aigate] sandbox policy\n\n")
	if len(profile.Config.DenyRead) > 0 {
		fmt.Fprintf(&sb, "deny_read: %s\n", strings.Join(profile.Config.DenyRead, ", "))
		sb.WriteString("These files/directories appear empty or contain a deny marker inside the sandbox.\n\n")
	}
	if len(profile.Config.DenyExec) > 0 {
		fmt.Fprintf(&sb, "deny_exec: %s\n", strings.Join(profile.Config.DenyExec, ", "))
		sb.WriteString("These commands are blocked both before and inside the sandbox.\n\n")
	}
	if len(profile.Config.AllowNet) > 0 {
		fmt.Fprintf(&sb, "allow_net: %s\n", strings.Join(profile.Config.AllowNet, ", "))
		sb.WriteString("Only these hosts are reachable. All other outbound connections are rejected.\n\n")
	}
	if len(profile.Config.AllowedPaths) > 0 {
		fmt.Fprintf(&sb, "allowed_paths: %s\n", strings.Join(profile.Config.AllowedPaths, ", "))
		sb.WriteString("Only the working directory and these paths are accessible. The rest of the home directory is hidden and the filesystem is read-only.\n\n")
	}
	return sb.String()
}

// scopeMarkerContent is the breadcrumb dropped at ~/.aigate-scope-README when
// scope mode is active, explaining why most of $HOME appears empty.
func scopeMarkerContent(profile domain.SandboxProfile) string {
	var sb strings.Builder
	sb.WriteString("[aigate] filesystem scope active\n\n")
	sb.WriteString("Most of this home directory is intentionally hidden by aigate sandbox policy.\n")
	sb.WriteString("Files outside the allowed scope are neither readable nor writable — a write\n")
	sb.WriteString("here goes to an ephemeral overlay and is discarded when the session ends.\n\n")
	if len(profile.Config.AllowedPaths) > 0 {
		fmt.Fprintf(&sb, "Accessible: the working directory plus %s\n\n", strings.Join(profile.Config.AllowedPaths, ", "))
	}
	sb.WriteString("See /tmp/.aigate-policy for the full active policy.\n")
	return sb.String()
}

// writeTmpFile creates a named temp file with the given content and returns its path.
func writeTmpFile(pattern, content string) (string, error) {
	if dir := runDir(); dir != "" {
		if path, err := writeTmpFileIn(dir, pattern, content); err == nil {
			return path, nil
		}
	}
	return writeTmpFileIn("", pattern, content)
}

func writeTmpFileIn(dir, pattern, content string) (string, error) {
	f, err := os.CreateTemp(dir, pattern)
	if err != nil {
		return "", err
	}
	defer f.Close() //nolint:errcheck
	if _, err := f.WriteString(content); err != nil {
		os.Remove(f.Name()) //nolint:errcheck
		return "", err
	}
	return f.Name(), nil
}

// runWithBwrapNetFilter runs a sandbox with its own network: bwrap +
// slirp4netns, configured from the host side.
//
//		bwrap [mounts] --unshare-net --info-fd 3 --block-fd 4 -- CMD
//		  ├── slirp4netns --configure <child-PID> tap0   (host side, --ready-fd)
//		  └── nsenter … iptables-restore                 (host side, allow_net/ports)
//
//	 1. bwrap writes {"child-pid": N} to info-fd once namespaces exist, then
//	    waits on block-fd before running CMD.
//	 2. Go starts slirp4netns and waits until tap0 is up.
//	 3. Go installs the firewall / port redirects inside the namespace.
//	 4. Go releases block-fd: CMD starts, holding no capabilities.
func (p *LinuxPlatform) runWithBwrapNetFilter(profile domain.SandboxProfile, cmd string, args []string, stdout, stderr io.Writer) error {
	ipv6Enabled := ipv6SandboxSupported()
	helpers.Log.Debug().
		Strs("allow_net", profile.Config.AllowNet).
		Bool("ipv6", ipv6Enabled).
		Msg("starting bwrap sandbox with its own network namespace")

	var tmpFiles []string
	defer func() {
		for _, f := range tmpFiles {
			os.Remove(f) //nolint:errcheck
		}
	}()

	knownDenied := denyMatchesNow(profile) // before planning mounts: see startLateDenyGuard
	bwrapArgs, err := p.buildBwrapArgs(profile, &tmpFiles)
	if err != nil {
		return fmt.Errorf("failed to build bwrap args: %w", err)
	}
	resolvArgs, err := resolvConfArgs(ipv6Enabled, &tmpFiles)
	if err != nil {
		return err
	}
	bwrapArgs = append(bwrapArgs, resolvArgs...)
	bwrapArgs = appendBwrapNetArgs(bwrapArgs, cmd, args)

	// fd 3: bwrap reports the child PID. fd 4: bwrap waits for a byte here
	// before running the command.
	infoR, infoW, err := os.Pipe()
	if err != nil {
		return fmt.Errorf("create info pipe: %w", err)
	}
	defer infoR.Close() //nolint:errcheck
	blockR, blockW, err := os.Pipe()
	if err != nil {
		infoW.Close() //nolint:errcheck
		return fmt.Errorf("create block pipe: %w", err)
	}
	defer blockW.Close() //nolint:errcheck

	bwrapCmd := exec.Command("bwrap", bwrapArgs...)
	bwrapCmd.Env = sandboxEnv(profile)
	bwrapCmd.ExtraFiles = []*os.File{infoW, blockR}

	program, err := startSession(bwrapCmd, stdout, stderr)
	infoW.Close()  //nolint:errcheck // the child has its own copies
	blockR.Close() //nolint:errcheck
	if err != nil {
		return fmt.Errorf("start bwrap: %w", err)
	}
	// Never release block-fd on failure: bwrap reads EOF there as "go" and
	// would run the command without its network setup. Kill instead — the
	// waiting sandbox child too, which otherwise keeps the output pipes open.
	childPID := 0
	bwrapCmd.WaitDelay = 2 * time.Second
	abort := func(cause error) error {
		if childPID > 0 {
			syscall.Kill(childPID, syscall.SIGKILL) //nolint:errcheck
		}
		program.abort()
		return cause
	}

	childPID, err = readBwrapInfoPID(infoR)
	if err != nil {
		return abort(fmt.Errorf("bwrap info-fd: %w", err))
	}

	waitLoopback(childPID, 2*time.Second)
	sandboxNet, err := openSandboxNet(childPID)
	if err != nil {
		return abort(fmt.Errorf("sandbox network: %w", err))
	}
	defer sandboxNet.Close()

	slirp, apiSocket, cleanupSlirp, err := startSlirp(childPID, sandboxNet.userns, ipv6Enabled, len(profile.Ports) > 0)
	if err != nil {
		return abort(err)
	}
	defer cleanupSlirp()
	if err := configureSandboxNet(sandboxNet, profile.Config.AllowNet, ipv6Enabled, profile.Ports); err != nil {
		return abort(err)
	}
	if apiSocket != "" {
		publishPorts(apiSocket, profile.Ports)
	}
	stopGuard := startLateDenyGuard(childPID, profile, knownDenied)
	defer stopGuard()
	if _, err := blockW.Write([]byte{1}); err != nil { // network ready: run the command
		return abort(fmt.Errorf("start command: %w", err))
	}
	blockW.Close() //nolint:errcheck

	// Wait for bwrap to finish (and its output to drain); slirp stops after.
	bwrapErr := program.wait()
	if bwrapErr != nil {
		helpers.Log.Debug().Str("slirp4netns", slirp.String()).Msg("network helper output")
	}
	return bwrapErr
}

// waitLoopback waits until bwrap has brought up the sandbox's loopback.
// slirp4netns --configure also brings lo up; both at once intermittently
// fails bwrap with "loopback: Failed RTM_NEWADDR" on slower machines.
// Gives up quietly after timeout: slirp's own setup still applies.
func waitLoopback(pid int, timeout time.Duration) {
	path := fmt.Sprintf("/proc/%d/net/fib_trie", pid)
	for deadline := time.Now().Add(timeout); time.Now().Before(deadline); time.Sleep(5 * time.Millisecond) {
		if b, err := os.ReadFile(path); err == nil && loopbackUp(string(b)) {
			return
		}
	}
	helpers.Log.Debug().Int("pid", pid).Msg("sandbox loopback not seen up; starting slirp4netns anyway")
}

// loopbackUp reports whether fib_trie has 127.0.0.1 as a local address,
// which the kernel adds once lo has the address and is up.
func loopbackUp(fibTrie string) bool {
	lines := strings.Split(fibTrie, "\n")
	for i, l := range lines {
		if strings.TrimSpace(l) == "|-- 127.0.0.1" && i+1 < len(lines) && strings.Contains(lines[i+1], "/32 host LOCAL") {
			return true
		}
	}
	return false
}

// startSlirp attaches slirp4netns to the sandbox's network namespace and
// waits until tap0 is configured. userns is the user namespace that owns that
// network (bwrap nests the command one deeper; joining that one fails with
// EPERM). With api, it also opens the control socket used to publish ports.
// cleanup stops it.
func startSlirp(childPID int, userns *os.File, ipv6, api bool) (out *strings.Builder, apiSocket string, cleanup func(), err error) {
	out = &strings.Builder{}
	args := slirpArgs(childPID, ipv6)
	removeAPI, workDir := func() {}, ""
	if api {
		dir, err := SocketDir("aigate-slirp-")
		if err != nil {
			return out, "", func() {}, fmt.Errorf("publish ports: %w", err)
		}
		// Relative to the folder it starts in, so the path is short there too.
		args = append([]string{"--api-socket", slirpSocket}, args...)
		apiSocket, removeAPI, workDir = dir.Socket(slirpSocket), dir.Remove, dir.Path
	}
	readyR, readyW, err := os.Pipe()
	if err != nil {
		removeAPI()
		return out, "", func() {}, err
	}
	defer readyR.Close() //nolint:errcheck
	// slirp4netns exits once aliveW closes, which the kernel does however
	// aigate ends: cleanup doesn't run when a signal kills it.
	aliveR, aliveW, err := os.Pipe()
	if err != nil {
		readyW.Close() //nolint:errcheck
		removeAPI()
		return out, "", func() {}, err
	}
	args = append([]string{"--ready-fd", "3", "--userns-path", "/proc/self/fd/4", "--exit-fd", "5"}, args...)
	cmd := exec.Command("slirp4netns", args...)
	cmd.Dir = workDir
	cmd.Stdout, cmd.Stderr = out, out // protocol chatter; kept to explain a failure
	cmd.ExtraFiles = []*os.File{readyW, userns, aliveR}
	err = cmd.Start()
	aliveR.Close() //nolint:errcheck
	if err != nil {
		readyW.Close() //nolint:errcheck
		aliveW.Close() //nolint:errcheck
		removeAPI()
		return out, "", func() {}, fmt.Errorf("start slirp4netns: %w", err)
	}
	readyW.Close() //nolint:errcheck
	cleanup = func() {
		cmd.Process.Kill() //nolint:errcheck
		cmd.Wait()         //nolint:errcheck
		aliveW.Close()     //nolint:errcheck
		removeAPI()
	}
	ready := make(chan error, 1)
	go func() {
		buf := make([]byte, 1)
		_, err := readyR.Read(buf)
		ready <- err
	}()
	select {
	case err := <-ready:
		if err != nil {
			cleanup()
			return out, "", func() {}, fmt.Errorf("slirp4netns didn't start: %s", strings.TrimSpace(out.String()))
		}
	case <-time.After(10 * time.Second):
		cleanup()
		return out, "", func() {}, fmt.Errorf("slirp4netns didn't come up within 10s: %s", strings.TrimSpace(out.String()))
	}
	return out, apiSocket, cleanup, nil
}

// appendBwrapNetArgs adds the own-network flags and the command. bwrap runs
// the command itself (no setup shell, no extra capabilities); it waits on
// block-fd (fd 4) until the host side has configured the network.
func appendBwrapNetArgs(args []string, cmd string, cmdArgs []string) []string {
	args = append(args, "--unshare-net", "--info-fd", "3", "--block-fd", "4", "--", cmd)
	return append(args, cmdArgs...)
}

// readBwrapInfoPID reads the {"child-pid": N} JSON that bwrap writes to its
// --info-fd once namespaces are set up and the child is ready to exec.
func readBwrapInfoPID(r io.Reader) (int, error) {
	var info struct {
		ChildPID int `json:"child-pid"`
	}
	if err := json.NewDecoder(r).Decode(&info); err != nil {
		return 0, fmt.Errorf("decode bwrap info JSON: %w", err)
	}
	if info.ChildPID == 0 {
		return 0, fmt.Errorf("bwrap info JSON: missing child-pid")
	}
	return info.ChildPID, nil
}

// findHardlinks scans searchDir for files that share the same device+inode as
// targetPath (i.e. hardlinks). Returns paths of hardlinks found, excluding
// targetPath itself. Only scans when the target has nlink > 1.
func findHardlinks(targetPath, searchDir string) []string {
	var targetStat syscall.Stat_t
	if err := syscall.Stat(targetPath, &targetStat); err != nil {
		return nil
	}
	if targetStat.Nlink <= 1 {
		return nil
	}

	var links []string
	walkForHardlinks(searchDir, targetPath, targetStat.Dev, targetStat.Ino, &links)
	return links
}

// walkForHardlinks recursively scans dir for files matching the given dev+ino.
// Uses os.ReadDir + syscall.Stat directly instead of filepath.WalkDir.
func walkForHardlinks(dir, excludePath string, dev uint64, ino uint64, links *[]string) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return
	}
	for _, e := range entries {
		path := filepath.Join(dir, e.Name())
		if e.IsDir() {
			walkForHardlinks(path, excludePath, dev, ino, links)
			continue
		}
		if path == excludePath {
			continue
		}
		var st syscall.Stat_t
		if syscall.Stat(path, &st) == nil && st.Dev == dev && st.Ino == ino {
			*links = append(*links, path)
		}
	}
}

// resolveLinks is path with its links resolved, or path as it is when that
// fails. bwrap can't mount over a link.
func resolveLinks(path string) string {
	if resolved, err := filepath.EvalSymlinks(path); err == nil {
		return resolved
	}
	return path
}

// buildBwrapExecDenyArgs generates bwrap bind-mount args for deny_exec rules.
//
// A program denied as a whole gets a stub over it. One with denied subcommands
// (e.g. "kubectl delete") gets a script over it that starts the original, kept
// at /tmp/.aigate-orig-<cmd>. The original is only there when the session sees
// the program where it is, which mounts, all the other bwrap args, tell.
//
// Returns the bwrap args to append and temp file paths to clean up.
func buildBwrapExecDenyArgs(profile domain.SandboxProfile, mounts []string) (bwrapArgs []string, tmpFiles []string, err error) {
	rules := planExecRules(profile)
	addScript := func(pattern, content string) (string, error) {
		path, err := writeTmpFile(pattern, content)
		if err != nil {
			return "", fmt.Errorf("write deny_exec script: %w", err)
		}
		tmpFiles = append(tmpFiles, path)
		if err := os.Chmod(path, 0o755); err != nil {
			return "", fmt.Errorf("write deny_exec script: %w", err)
		}
		return path, nil
	}

	if len(rules.denied) > 0 {
		stub, err := addScript("aigate-deny-exec-*", denyExecScript)
		if err != nil {
			return nil, tmpFiles, err
		}
		for _, real := range rules.denied {
			bwrapArgs = append(bwrapArgs, "--ro-bind", stub, real)
		}
	}
	taken := map[string]bool{}
	for _, l := range rules.limited {
		if !showsOnHost(mounts, l.real) {
			helpers.Log.Debug().Str("cmd", l.name).Msg("deny_exec subcommand: the session doesn't see this program")
			continue
		}
		original := "/tmp/.aigate-orig-" + filepath.Base(l.name)
		for n := 2; taken[original]; n++ {
			original = fmt.Sprintf("/tmp/.aigate-orig-%d-%s", n, filepath.Base(l.name))
		}
		taken[original] = true
		script, err := addScript("aigate-wrap-*", l.script(original))
		if err != nil {
			return nil, tmpFiles, err
		}
		bwrapArgs = append(bwrapArgs, "--ro-bind", l.real, original, "--ro-bind", script, l.real)
	}
	return bwrapArgs, tmpFiles, nil
}

// showsOnHost reports whether a sandbox with these bwrap args has at path, a
// real path, the same file as the host: the last mount above it decides.
func showsOnHost(args []string, path string) bool {
	shows := false
	for i := 0; i < len(args); i++ {
		switch args[i] {
		case "--bind", "--ro-bind":
			from, to := realTarget(args[i+1]), realTarget(args[i+2])
			if rel, err := filepath.Rel(to, path); err == nil && filepath.IsLocal(rel) {
				shows = realTarget(filepath.Join(from, rel)) == path
			}
			i += 2
		case "--tmpfs", "--dev", "--proc":
			if rel, err := filepath.Rel(realTarget(args[i+1]), path); err == nil && filepath.IsLocal(rel) {
				shows = false
			}
			i++
		case "--setenv":
			i += 2
		case "--unsetenv":
			i++
		}
	}
	return shows
}
