//go:build darwin

package services

import (
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	"github.com/AxeForging/aigate/domain"
	"github.com/AxeForging/aigate/helpers"
	"golang.org/x/sys/unix"
)

const getTermios, setTermios = unix.TIOCGETA, unix.TIOCSETA

func newPlatform(exec Executor) Platform {
	return &DarwinPlatform{exec: exec}
}

// DarwinPlatform implements sandbox operations using macOS ACLs and sandbox-exec.
type DarwinPlatform struct {
	exec Executor
}

func (p *DarwinPlatform) Name() string {
	return "darwin"
}

func (p *DarwinPlatform) CreateGroup(name string) error {
	exists, err := p.GroupExists(name)
	if err != nil {
		return err
	}
	if exists {
		return fmt.Errorf("%w: group %q", helpers.ErrAlreadyInit, name)
	}
	// Find next available GID above 500
	gid := "600"
	out, err := p.exec.Run("dscl", ".", "-create", fmt.Sprintf("/Groups/%s", name))
	if err != nil {
		return fmt.Errorf("failed to create group %q: %s (%w)", name, string(out), err)
	}
	out, err = p.exec.Run("dscl", ".", "-create", fmt.Sprintf("/Groups/%s", name), "PrimaryGroupID", gid)
	if err != nil {
		return fmt.Errorf("failed to set GID for group %q: %s (%w)", name, string(out), err)
	}
	return nil
}

func (p *DarwinPlatform) CreateUser(name, group string) error {
	exists, err := p.UserExists(name)
	if err != nil {
		return err
	}
	if exists {
		return fmt.Errorf("%w: user %q", helpers.ErrAlreadyInit, name)
	}
	uid := "600"
	cmds := [][]string{
		{"dscl", ".", "-create", fmt.Sprintf("/Users/%s", name)},
		{"dscl", ".", "-create", fmt.Sprintf("/Users/%s", name), "UniqueID", uid},
		{"dscl", ".", "-create", fmt.Sprintf("/Users/%s", name), "PrimaryGroupID", "600"},
		{"dscl", ".", "-create", fmt.Sprintf("/Users/%s", name), "UserShell", "/usr/bin/false"},
		{"dscl", ".", "-create", fmt.Sprintf("/Users/%s", name), "NFSHomeDirectory", "/var/empty"},
	}
	for _, c := range cmds {
		out, err := p.exec.Run(c[0], c[1:]...)
		if err != nil {
			return fmt.Errorf("failed to create user %q: %s (%w)", name, string(out), err)
		}
	}
	return nil
}

func (p *DarwinPlatform) DeleteGroup(name string) error {
	exists, err := p.GroupExists(name)
	if err != nil {
		return err
	}
	if !exists {
		return nil
	}
	out, err := p.exec.Run("dscl", ".", "-delete", fmt.Sprintf("/Groups/%s", name))
	if err != nil {
		return fmt.Errorf("failed to delete group %q: %s (%w)", name, string(out), err)
	}
	return nil
}

func (p *DarwinPlatform) DeleteUser(name string) error {
	exists, err := p.UserExists(name)
	if err != nil {
		return err
	}
	if !exists {
		return nil
	}
	out, err := p.exec.Run("dscl", ".", "-delete", fmt.Sprintf("/Users/%s", name))
	if err != nil {
		return fmt.Errorf("failed to delete user %q: %s (%w)", name, string(out), err)
	}
	return nil
}

func (p *DarwinPlatform) GroupExists(name string) (bool, error) {
	_, err := p.exec.Run("dscl", ".", "-read", fmt.Sprintf("/Groups/%s", name))
	if err != nil {
		return false, nil
	}
	return true, nil
}

func (p *DarwinPlatform) UserExists(name string) (bool, error) {
	_, err := p.exec.Run("dscl", ".", "-read", fmt.Sprintf("/Users/%s", name))
	if err != nil {
		return false, nil
	}
	return true, nil
}

func (p *DarwinPlatform) SetFileACLDeny(group string, patterns []string, workDir string) error {
	paths, err := resolvePatterns(patterns, workDir)
	if err != nil {
		return err
	}
	for _, path := range paths {
		info, err := os.Stat(path)
		if err != nil {
			helpers.Log.Warn().Str("path", path).Msg("skipping (not found)")
			continue
		}
		aclPerms := "deny read,readattr,readextattr,readsecurity"
		if info.IsDir() {
			aclPerms += ",list,search,file_inherit,directory_inherit"
			out, err := p.exec.Run("chmod", "+a", fmt.Sprintf("group:%s %s", group, aclPerms), path)
			if err != nil {
				return fmt.Errorf("chmod +a failed for %s: %s (%w)", path, string(out), err)
			}
		} else {
			out, err := p.exec.Run("chmod", "+a", fmt.Sprintf("group:%s %s", group, aclPerms), path)
			if err != nil {
				return fmt.Errorf("chmod +a failed for %s: %s (%w)", path, string(out), err)
			}
		}
		helpers.Log.Info().Str("path", path).Msg("ACL deny set")
	}
	return nil
}

func (p *DarwinPlatform) RemoveFileACL(group string, patterns []string, workDir string) error {
	paths, err := resolvePatterns(patterns, workDir)
	if err != nil {
		return err
	}
	for _, path := range paths {
		if _, err := os.Stat(path); os.IsNotExist(err) {
			continue
		}
		// Remove all ACL entries for the group
		out, err := p.exec.Run("chmod", "-a", fmt.Sprintf("group:%s deny read,readattr,readextattr,readsecurity", group), path)
		if err != nil {
			helpers.Log.Warn().Str("path", path).Str("output", string(out)).Msg("failed to remove ACL")
		}
	}
	return nil
}

func (p *DarwinPlatform) ListACLs(workDir string) ([]string, error) {
	out, err := p.exec.Run("ls", "-leR", workDir)
	if err != nil {
		return nil, fmt.Errorf("ls -leR failed: %w", err)
	}
	var results []string
	for _, line := range strings.Split(string(out), "\n") {
		if strings.Contains(line, "ai-agents") || strings.Contains(line, "ai-runner") {
			results = append(results, strings.TrimSpace(line))
		}
	}
	return results, nil
}

func (p *DarwinPlatform) RunSandboxed(profile domain.SandboxProfile, cmd string, args []string, stdout, stderr io.Writer) error {
	if err := HostListRefusal("darwin", profile); err != nil {
		return err
	}
	// Generate sandbox-exec profile
	sbProfile := generateSeatbeltProfile(profile)

	// Write profile to temp file
	tmpFile, err := os.CreateTemp("", "aigate-sandbox-*.sb")
	if err != nil {
		return fmt.Errorf("failed to create sandbox profile: %w", err)
	}
	defer func() { _ = os.Remove(tmpFile.Name()) }()

	if _, err := tmpFile.WriteString(sbProfile); err != nil {
		_ = tmpFile.Close()
		return fmt.Errorf("failed to write sandbox profile: %w", err)
	}
	if err := tmpFile.Close(); err != nil {
		return fmt.Errorf("failed to write sandbox profile: %w", err)
	}

	// Run command under sandbox-exec; /usr/bin/env applies identity env vars.
	sandboxArgs := []string{"-f", tmpFile.Name()}
	sandboxArgs = append(sandboxArgs, identityEnvCommand(profile)...)
	sandboxArgs = append(sandboxArgs, cmd)
	sandboxArgs = append(sandboxArgs, args...)
	return p.exec.RunPassthroughWith(nil, stdout, stderr, "sandbox-exec", sandboxArgs...)
}

// writeSeatbeltScopeRules emits the allowed_paths scope rules: nothing under
// $HOME is readable or writable, and nothing anywhere is writable, unless it
// is the workdir, an allowed path, or a temp/dev location tools require.
// No-op when scope mode is off or unenforceable (workdir/scope covers home).
func writeSeatbeltScopeRules(sb *strings.Builder, profile domain.SandboxProfile) {
	if len(profile.Config.AllowedPaths) == 0 {
		return
	}
	home, homeErr := os.UserHomeDir()
	if homeErr != nil {
		return
	}
	scoped := resolveScopedPaths(profile)
	if profile.WorkDir == home || underAny(home, scoped) {
		return // run action warns: scope unenforceable from $HOME itself
	}

	fmt.Fprintf(sb, "(deny file-write*)\n")

	// Temp + device locations interactive tools need to function.
	for _, p := range []string{"/tmp", "/private/tmp", "/private/var/tmp", "/private/var/folders", "/dev"} {
		fmt.Fprintf(sb, "(allow file-write* (subpath %q))\n", p)
	}
	// After the temp allows, so $HOME stays hidden even if it lives under one.
	fmt.Fprintf(sb, "(deny file-read* file-write* (subpath %q))\n", realPath(home))

	allowPath := func(path string) {
		info, err := os.Stat(path)
		if err != nil {
			return
		}
		path = realPath(path)
		if info.IsDir() {
			fmt.Fprintf(sb, "(allow file-read* file-write* (subpath %q))\n", path)
		} else {
			fmt.Fprintf(sb, "(allow file-read* file-write* (literal %q))\n", path)
		}
	}
	if profile.WorkDir != "" {
		allowPath(profile.WorkDir)
	}
	for _, p := range scoped {
		allowPath(p)
	}

	// Tools like git stat every parent of the working dir; allow metadata
	// (not listing or contents) of the folders between $HOME and each
	// allowed path, or they fail with "Operation not permitted".
	seen := map[string]bool{}
	for _, p := range append([]string{profile.WorkDir}, scoped...) {
		for _, dir := range parentsWithin(realPath(p), realPath(home)) {
			if !seen[dir] {
				seen[dir] = true
				fmt.Fprintf(sb, "(allow file-read-metadata (literal %q))\n", dir)
			}
		}
	}
}

// parentsWithin returns the parent dirs of p up to and including root, or
// nothing when p is not under root.
func parentsWithin(p, root string) []string {
	if p == "" || !strings.HasPrefix(p, root+"/") {
		return nil
	}
	var out []string
	for dir := filepath.Dir(p); ; dir = filepath.Dir(dir) {
		out = append(out, dir)
		if dir == root || dir == "/" {
			return out
		}
	}
}

// controllingTerminal is the path of the terminal aigate runs in, if any.
func controllingTerminal() string {
	self, err := unix.SysctlKinfoProc("kern.proc.pid", os.Getpid())
	if err != nil {
		return ""
	}
	names, _ := filepath.Glob("/dev/ttys*")
	for _, name := range names {
		var st unix.Stat_t
		if unix.Stat(name, &st) == nil && st.Rdev == self.Eproc.Tdev {
			return name
		}
	}
	return ""
}

func generateSeatbeltProfile(profile domain.SandboxProfile) string {
	var sb strings.Builder
	sb.WriteString("(version 1)\n")
	sb.WriteString("(allow default)\n")

	// Scope mode (allowed_paths): hide $HOME from reads and writes, deny
	// writes everywhere, then allow the workdir + allowed paths (and the temp
	// locations interactive tools need) back in. Placed FIRST so the specific
	// deny_read / deny_exec / config-dir rules below still win — Seatbelt
	// gives later rules precedence.
	writeSeatbeltScopeRules(&sb, profile)

	// Deny read access to protected paths
	for _, pattern := range profile.Config.DenyRead {
		paths, _ := resolvePatterns([]string{pattern}, profile.WorkDir)
		for _, path := range paths {
			info, err := os.Stat(path)
			if err != nil {
				continue
			}
			if info.IsDir() {
				fmt.Fprintf(&sb, "(deny file-read* (subpath %q))\n", realPath(path))
			} else {
				fmt.Fprintf(&sb, "(deny file-read* (literal %q))\n", realPath(path))
			}
		}
	}

	// The identity's ssh key, re-allowed after any ~/.ssh deny (later wins).
	if id := profile.Identity; id != nil && id.SSHKey != "" {
		fmt.Fprintf(&sb, "(allow file-read* (literal %q))\n", realPath(id.SSHKey))
	}

	// aigate's own folder: neither read nor changed.
	for _, dir := range configDirs() {
		fmt.Fprintf(&sb, "(deny file-read* file-write* (subpath %q))\n", dir)
	}

	// Deny execution of blocked commands
	for _, entry := range profile.Config.DenyExec {
		words := strings.Fields(entry)
		if len(words) != 1 {
			// Subcommand blocks can't be enforced via Seatbelt; pre-sandbox check handles these
			continue
		}
		if path, err := exec.LookPath(words[0]); err == nil {
			fmt.Fprintf(&sb, "(deny process-exec (literal %q))\n", realPath(path))
		}
	}

	// ssh-agent: its socket would let the agent sign with the user's keys.
	// The env vars are removed too (darwinAgentEnvVars).
	if sock := os.Getenv("SSH_AUTH_SOCK"); filepath.IsAbs(sock) {
		fmt.Fprintf(&sb, "(deny network-outbound (remote unix-socket (path-literal %q)))\n", realPath(sock))
	}
	// tmux and screen: the user's own terminals.
	if sock := tmuxSocket(); sock != "" {
		fmt.Fprintf(&sb, "(deny network-outbound (remote unix-socket (path-literal %q)))\n", realPath(sock))
	}
	for _, d := range terminalSocketDirs() {
		if d != "" {
			fmt.Fprintf(&sb, "(deny file-read* file-write* (subpath %q))\n", realPath(d))
			fmt.Fprintf(&sb, "(deny network-outbound (remote unix-socket (subpath %q)))\n", realPath(d))
		}
	}

	// The program has a terminal of its own (see session).
	if tty := controllingTerminal(); tty != "" {
		fmt.Fprintf(&sb, "(deny file-read-data file-write-data (literal %q))\n", tty)
	}

	return sb.String()
}

// realPath resolves symlinks (e.g. /var → /private/var, /tmp → /private/tmp):
// Seatbelt matches resolved paths, so rules on the symlinked form never apply.
func realPath(p string) string {
	if r, err := filepath.EvalSymlinks(p); err == nil {
		return r
	}
	return p
}

// darwinAgentEnvVars point at agents holding the user's keys; every session
// runs without them.
var darwinAgentEnvVars = []string{"SSH_AUTH_SOCK", "SSH_AGENT_PID", "GPG_AGENT_INFO"}

// identityEnvCommand returns "/usr/bin/env -u X … K=V …": the agent sockets'
// vars removed, plus the identity's env when one is active.
func identityEnvCommand(profile domain.SandboxProfile) []string {
	set, unset := sessionEnv(profile, profile.JudgeSocket) // /tmp is shared on macOS
	unset = append(unset, darwinAgentEnvVars...)
	args := []string{"/usr/bin/env"}
	for _, v := range unset {
		args = append(args, "-u", v)
	}
	for _, v := range set {
		args = append(args, v.Name+"="+v.Value)
	}
	return args
}
