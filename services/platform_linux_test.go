//go:build linux

package services

import (
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/AxeForging/aigate/domain"
)

type mockExecutor struct {
	calls   []mockCall
	results map[string]mockResult
}

type mockCall struct {
	Name string
	Args []string
	Env  []string
}

type mockResult struct {
	Output []byte
	Err    error
}

func newMockExecutor() *mockExecutor {
	return &mockExecutor{
		results: make(map[string]mockResult),
	}
}

func (m *mockExecutor) Run(name string, args ...string) ([]byte, error) {
	m.calls = append(m.calls, mockCall{Name: name, Args: args})
	key := name
	if len(args) > 0 {
		key = fmt.Sprintf("%s %s", name, args[0])
	}
	if r, ok := m.results[key]; ok {
		return r.Output, r.Err
	}
	return nil, nil
}

func (m *mockExecutor) RunPassthrough(name string, args ...string) error {
	return m.RunPassthroughWith(nil, os.Stdout, os.Stderr, name, args...)
}

func (m *mockExecutor) RunPassthroughWith(env []string, _ io.Writer, _ io.Writer, name string, args ...string) error {
	m.calls = append(m.calls, mockCall{Name: name, Args: args, Env: env})
	key := name
	if len(args) > 0 {
		key = fmt.Sprintf("%s %s", name, args[0])
	}
	if r, ok := m.results[key]; ok {
		return r.Err
	}
	return nil
}

func (m *mockExecutor) setResult(key string, output []byte, err error) {
	m.results[key] = mockResult{Output: output, Err: err}
}

func (m *mockExecutor) lastCall() mockCall {
	if len(m.calls) == 0 {
		return mockCall{}
	}
	return m.calls[len(m.calls)-1]
}

func (m *mockExecutor) callCount() int {
	return len(m.calls)
}

func TestLinuxPlatform_Name(t *testing.T) {
	p := &LinuxPlatform{exec: newMockExecutor()}
	if p.Name() != "linux" {
		t.Errorf("Name() = %q, want %q", p.Name(), "linux")
	}
}

func TestLinuxPlatform_GroupExists(t *testing.T) {
	exec := newMockExecutor()
	p := &LinuxPlatform{exec: exec}

	// Group does not exist
	exec.setResult("getent group", nil, fmt.Errorf("not found"))
	exists, err := p.GroupExists("ai-agents")
	if err != nil {
		t.Fatalf("GroupExists() error = %v", err)
	}
	if exists {
		t.Error("GroupExists() should return false")
	}
}

func TestLinuxPlatform_GroupExistsTrue(t *testing.T) {
	exec := newMockExecutor()
	p := &LinuxPlatform{exec: exec}

	// Group exists
	exists, err := p.GroupExists("ai-agents")
	if err != nil {
		t.Fatalf("GroupExists() error = %v", err)
	}
	if !exists {
		t.Error("GroupExists() should return true")
	}
}

func TestLinuxPlatform_CreateGroup(t *testing.T) {
	exec := newMockExecutor()
	p := &LinuxPlatform{exec: exec}

	// Group doesn't exist yet
	exec.setResult("getent group", nil, fmt.Errorf("not found"))
	err := p.CreateGroup("ai-agents")
	if err != nil {
		t.Fatalf("CreateGroup() error = %v", err)
	}
	// Should have called groupadd
	found := false
	for _, c := range exec.calls {
		if c.Name == "groupadd" {
			found = true
			break
		}
	}
	if !found {
		t.Error("CreateGroup() should call groupadd")
	}
}

func TestLinuxPlatform_CreateGroupAlreadyExists(t *testing.T) {
	exec := newMockExecutor()
	p := &LinuxPlatform{exec: exec}

	// Group already exists (getent succeeds)
	err := p.CreateGroup("ai-agents")
	if err == nil {
		t.Error("CreateGroup() should error when group already exists")
	}
}

func TestLinuxPlatform_UserExists(t *testing.T) {
	exec := newMockExecutor()
	p := &LinuxPlatform{exec: exec}

	exec.setResult("getent passwd", nil, fmt.Errorf("not found"))
	exists, err := p.UserExists("ai-runner")
	if err != nil {
		t.Fatalf("UserExists() error = %v", err)
	}
	if exists {
		t.Error("UserExists() should return false")
	}
}

func TestLinuxPlatform_CreateUser(t *testing.T) {
	exec := newMockExecutor()
	p := &LinuxPlatform{exec: exec}

	exec.setResult("getent passwd", nil, fmt.Errorf("not found"))
	err := p.CreateUser("ai-runner", "ai-agents")
	if err != nil {
		t.Fatalf("CreateUser() error = %v", err)
	}
	found := false
	for _, c := range exec.calls {
		if c.Name == "useradd" {
			found = true
			break
		}
	}
	if !found {
		t.Error("CreateUser() should call useradd")
	}
}

func TestLinuxPlatform_DeleteGroupNotExists(t *testing.T) {
	exec := newMockExecutor()
	p := &LinuxPlatform{exec: exec}

	exec.setResult("getent group", nil, fmt.Errorf("not found"))
	err := p.DeleteGroup("ai-agents")
	if err != nil {
		t.Fatalf("DeleteGroup() error = %v (should be nil for non-existent)", err)
	}
}

func TestLinuxPlatform_DeleteUserNotExists(t *testing.T) {
	exec := newMockExecutor()
	p := &LinuxPlatform{exec: exec}

	exec.setResult("getent passwd", nil, fmt.Errorf("not found"))
	err := p.DeleteUser("ai-runner")
	if err != nil {
		t.Fatalf("DeleteUser() error = %v (should be nil for non-existent)", err)
	}
}

func TestLinuxPlatform_SetFileACLDeny(t *testing.T) {
	tmpDir := t.TempDir()
	exec := newMockExecutor()
	p := &LinuxPlatform{exec: exec}

	// Create a test file
	testFile := tmpDir + "/test.env"
	writeTestFile(t, testFile, "SECRET=foo")

	err := p.SetFileACLDeny("ai-agents", []string{"test.env"}, tmpDir)
	if err != nil {
		t.Fatalf("SetFileACLDeny() error = %v", err)
	}
	// Should have called setfacl
	found := false
	for _, c := range exec.calls {
		if c.Name == "setfacl" {
			found = true
			break
		}
	}
	if !found {
		t.Error("SetFileACLDeny() should call setfacl")
	}
}

func TestLinuxPlatform_RemoveFileACL(t *testing.T) {
	tmpDir := t.TempDir()
	exec := newMockExecutor()
	p := &LinuxPlatform{exec: exec}

	testFile := tmpDir + "/test.env"
	writeTestFile(t, testFile, "SECRET=foo")

	err := p.RemoveFileACL("ai-agents", []string{"test.env"}, tmpDir)
	if err != nil {
		t.Fatalf("RemoveFileACL() error = %v", err)
	}
}

func TestResolvePatterns(t *testing.T) {
	tmpDir := t.TempDir()
	writeTestFile(t, tmpDir+"/test.env", "foo")
	writeTestFile(t, tmpDir+"/prod.env", "bar")

	paths, err := resolvePatterns([]string{"*.env"}, tmpDir)
	if err != nil {
		t.Fatalf("resolvePatterns() error = %v", err)
	}
	if len(paths) != 2 {
		t.Errorf("resolvePatterns() len = %d, want 2", len(paths))
	}
}

func TestResolvePatterns_NonExistent(t *testing.T) {
	tmpDir := t.TempDir()
	paths, err := resolvePatterns([]string{"nonexistent.txt"}, tmpDir)
	if err != nil {
		t.Fatalf("resolvePatterns() error = %v", err)
	}
	if len(paths) != 1 {
		t.Errorf("resolvePatterns() should keep non-existent paths, got len = %d", len(paths))
	}
}

func TestResolvePatterns_Absolute(t *testing.T) {
	paths, err := resolvePatterns([]string{"/tmp/some-file"}, "/irrelevant")
	if err != nil {
		t.Fatalf("resolvePatterns() error = %v", err)
	}
	if len(paths) != 1 || paths[0] != "/tmp/some-file" {
		t.Errorf("resolvePatterns() absolute path = %v, want [/tmp/some-file]", paths)
	}
}

func writeTestFile(t *testing.T, path, content string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatalf("writeFile(%s) error = %v", path, err)
	}
}

func TestResolveAllowedIPs(t *testing.T) {
	t.Run("raw IPv4 passes through", func(t *testing.T) {
		ips := resolveAllowedIPs([]string{"1.2.3.4", "5.6.7.8"})
		if len(ips) != 2 {
			t.Fatalf("expected 2 IPs, got %d: %v", len(ips), ips)
		}
		if ips[0] != "1.2.3.4" || ips[1] != "5.6.7.8" {
			t.Errorf("unexpected IPs: %v", ips)
		}
	})

	t.Run("deduplicates IPs", func(t *testing.T) {
		ips := resolveAllowedIPs([]string{"1.2.3.4", "1.2.3.4"})
		if len(ips) != 1 {
			t.Fatalf("expected 1 IP after dedup, got %d: %v", len(ips), ips)
		}
	})

	t.Run("filters out IPv6", func(t *testing.T) {
		ips := resolveAllowedIPs([]string{"::1"})
		if len(ips) != 0 {
			t.Errorf("expected 0 IPs for IPv6, got %d: %v", len(ips), ips)
		}
	})

	t.Run("unresolvable host skipped", func(t *testing.T) {
		ips := resolveAllowedIPs([]string{"this-domain-does-not-exist.invalid"})
		if len(ips) != 0 {
			t.Errorf("expected 0 IPs for unresolvable host, got %d: %v", len(ips), ips)
		}
	})

	t.Run("resolves real hostname", func(t *testing.T) {
		ips := resolveAllowedIPs([]string{"localhost"})
		// localhost should resolve to 127.0.0.1 on any system
		found := false
		for _, ip := range ips {
			if ip == "127.0.0.1" {
				found = true
			}
		}
		if !found {
			t.Errorf("expected 127.0.0.1 from localhost, got %v", ips)
		}
	})
}

// testStage is a staged aigate binary for script-building tests.
var testStage = sandboxExecStage{src: "/opt/aigate", alive: 20}

func TestBuildNetFilterScript(t *testing.T) {
	profile := domain.SandboxProfile{
		Config: domain.Config{
			DenyRead: []string{"/nonexistent/path/for/test"},
		},
		WorkDir: "/tmp",
	}

	t.Run("resolves hosts inside namespace via getent", func(t *testing.T) {
		script := netFilterScript([]string{"api.anthropic.com", "1.2.3.4"}, false, profile, testStage, "echo", []string{"hello"})
		// Hostnames and raw IPs both go through getent inside the namespace.
		for _, want := range []string{`getent ahostsv4 "api.anthropic.com"`, `getent ahostsv4 "1.2.3.4"`, "iptables -A OUTPUT -j REJECT"} {
			if !strings.Contains(script, want) {
				t.Errorf("script should contain %q", want)
			}
		}
	})

	// DNS goes only to slirp4netns' forwarder. Allowing the host's DNS servers
	// (all ports) or port 53 to any address let traffic around allow_net —
	// e.g. 1.1.1.1:443 was reachable when the host used 1.1.1.1 for DNS.
	t.Run("DNS only to the slirp forwarder", func(t *testing.T) {
		script := netFilterScript([]string{"example.com"}, true, profile, testStage, "echo", nil)
		for _, want := range []string{
			"iptables -A OUTPUT -d 10.0.2.3 -p udp --dport 53 -j ACCEPT",
			"iptables -A OUTPUT -d 10.0.2.3 -p tcp --dport 53 -j ACCEPT",
			"ip6tables -A OUTPUT -d fd00::3 -p udp --dport 53 -j ACCEPT",
			"ip6tables -A OUTPUT -d fd00::3 -p tcp --dport 53 -j ACCEPT",
		} {
			if !strings.Contains(script, want) {
				t.Errorf("script should contain %q, got:\n%s", want, script)
			}
		}
		for _, line := range strings.Split(script, "\n") {
			if strings.Contains(line, "--dport 53") && !strings.Contains(line, "-d 10.0.2.3 ") && !strings.Contains(line, "-d fd00::3 ") {
				t.Errorf("DNS port open beyond the forwarder: %s", line)
			}
		}
	})

	t.Run("stops the run when the firewall isn't in place", func(t *testing.T) {
		script := netFilterScript([]string{"example.com"}, true, profile, testStage, "echo", nil)
		for _, want := range []string{
			"iptables -C OUTPUT -j REJECT --reject-with icmp-admin-prohibited 2>/dev/null || {",
			"ip6tables -C OUTPUT -j REJECT --reject-with icmp6-adm-prohibited 2>/dev/null || {",
			"the allow_net firewall could not be set up",
		} {
			if !strings.Contains(script, want) {
				t.Errorf("script should contain %q, got:\n%s", want, script)
			}
		}
		guard := strings.Index(script, "iptables -C OUTPUT")
		if guard == -1 || guard > strings.Index(script, "__sandbox-exec") {
			t.Error("the guard must run before the command")
		}
	})

	t.Run("contains resolv.conf fix", func(t *testing.T) {
		script := netFilterScript(nil, false, profile, testStage, "echo", nil)
		if !strings.Contains(script, "nameserver 10.0.2.3") {
			t.Error("script should set resolv.conf to slirp4netns DNS")
		}
	})

	t.Run("contains wait for tap0", func(t *testing.T) {
		script := netFilterScript(nil, false, profile, testStage, "echo", nil)
		if !strings.Contains(script, "ip addr show tap0") {
			t.Error("script should wait for tap0 interface")
		}
	})

	t.Run("waits for real DNS before resolving hosts", func(t *testing.T) {
		script := netFilterScript([]string{"example.com", "other.com"}, false, profile, testStage, "echo", nil)
		// DNS readiness check should use the FIRST AllowNet host, not localhost
		dnsWaitIdx := strings.Index(script, "getent ahostsv4 \"example.com\" >/dev/null")
		if dnsWaitIdx == -1 {
			t.Fatal("script should check DNS readiness with first AllowNet host")
		}
		if strings.Contains(script, "getent ahostsv4 localhost") {
			t.Error("should NOT use localhost for DNS readiness (resolves from /etc/hosts, not DNS)")
		}
	})

	t.Run("retries host resolution on failure", func(t *testing.T) {
		script := netFilterScript([]string{"example.com"}, false, profile, testStage, "echo", nil)
		if !strings.Contains(script, "_attempt in 1 2 3") {
			t.Error("should retry getent resolution")
		}
	})

	t.Run("contains target command", func(t *testing.T) {
		script := netFilterScript(nil, false, profile, testStage, "mycommand", []string{"--flag", "value"})
		if !strings.Contains(script, "exec /dev/shm/.aigate/aigate __sandbox-exec --alive 20 --hide \"/nonexistent/path/for/test\" -- mycommand --flag value") {
			t.Errorf("script should exec the command through the capability drop, got:\n%s", script)
		}
	})

	t.Run("goes back into the workdir before exec", func(t *testing.T) {
		// The shell starts in the workdir as it was before the mounts; without
		// the cd, relative paths would skip deny_read and scope.
		script := netFilterScript(nil, false, profile, testStage, "echo", nil)
		cd := strings.LastIndex(script, "cd /tmp ||")
		exec := strings.LastIndex(script, "exec /dev/shm/.aigate/aigate")
		if cd == -1 || exec == -1 || cd > exec {
			t.Errorf("script should cd into the workdir right before exec, got:\n%s", script)
		}
	})

	t.Run("binds the aigate binary read-only before anything hides it", func(t *testing.T) {
		script := netFilterScript(nil, false, profile, testStage, "echo", nil)
		bind := strings.Index(script, "mount --bind \"/opt/aigate\" /dev/shm/.aigate/aigate &&\nmount -o remount,bind,ro /dev/shm/.aigate/aigate")
		if bind == -1 || bind > strings.Index(script, "aigate-policy") {
			t.Errorf("script should bind the binary read-only first, got:\n%s", script)
		}
	})

	t.Run("no firewall without allow_net", func(t *testing.T) {
		// Own namespace (host loopback unreachable) but every host allowed.
		script := netFilterScript(nil, false, profile, testStage, "echo", nil)
		if strings.Contains(script, "iptables") {
			t.Errorf("no allow_net should mean no firewall rules, got:\n%s", script)
		}
		if !strings.Contains(script, "nameserver 10.0.2.3") {
			t.Error("DNS must still point at slirp4netns")
		}
	})

	// IPv6 path: when ipv6Enabled=true, the script must also emit ip6tables
	// rules, a v6 DNS forwarder, and AAAA resolution for allow_net hosts.
	t.Run("emits ip6tables rules when ipv6Enabled", func(t *testing.T) {
		script := netFilterScript([]string{"example.com"}, true, profile, testStage, "echo", nil)
		for _, want := range []string{
			"ip6tables -A OUTPUT -o lo -j ACCEPT",
			"getent ahostsv6 \"example.com\"",
			"ip6tables -A OUTPUT -j REJECT --reject-with icmp6-adm-prohibited",
			"nameserver fd00::3",
		} {
			if !strings.Contains(script, want) {
				t.Errorf("script should contain %q, got:\n%s", want, script)
			}
		}
		// v4 rules must still be present.
		if !strings.Contains(script, "getent ahostsv4 \"example.com\"") {
			t.Error("v4 rules must still be emitted when ipv6Enabled=true")
		}
	})

	t.Run("omits ip6tables and fd00::3 when ipv6Enabled=false", func(t *testing.T) {
		script := netFilterScript([]string{"example.com"}, false, profile, testStage, "echo", nil)
		if strings.Contains(script, "ip6tables") {
			t.Errorf("script must not contain ip6tables when ipv6Enabled=false, got:\n%s", script)
		}
		if strings.Contains(script, "fd00::3") {
			t.Errorf("script must not include v6 forwarder when ipv6Enabled=false")
		}
		if strings.Contains(script, "getent ahostsv6") {
			t.Errorf("script must not resolve AAAA when ipv6Enabled=false")
		}
	})
}

func TestRunSandboxedDispatch(t *testing.T) {
	t.Run("AllowNet set without slirp4netns falls back (no --net)", func(t *testing.T) {
		if hasSlirp4netns() {
			t.Skip("slirp4netns is installed; this test covers the no-slirp fallback path only")
		}
		mock := newMockExecutor()
		p := &LinuxPlatform{exec: mock}
		profile := domain.SandboxProfile{
			Config:  domain.Config{AllowNet: []string{"example.com"}},
			WorkDir: "/tmp",
		}
		_ = p.RunSandboxed(profile, "echo", []string{"hello"}, os.Stdout, os.Stderr)
		if mock.callCount() == 0 {
			t.Fatal("expected executor to be called via fallback")
		}
		// Should use bwrap or unshare — never the net-filter path.
		last := mock.lastCall()
		if last.Name != "bwrap" && last.Name != "unshare" {
			t.Errorf("expected bwrap or unshare fallback, got %q", last.Name)
		}
		for _, arg := range last.Args {
			if arg == "--net" {
				t.Error("no-slirp fallback should not pass --net flag")
			}
		}
	})
}

func TestBuildOrchestrationScript(t *testing.T) {
	inner := "echo hello world\n"

	t.Run("passes the inner script on unchanged", func(t *testing.T) {
		const odd = "echo 'it'\\''s' \"$1\" \\\\ # %s\n"
		script := buildOrchestrationScript(odd, false, 20)
		_, script, _ = strings.Cut(script, "unshare --net --mount --pid --fork -- ")
		script, _, _ = strings.Cut(script, " <&3 &\n")
		out, err := exec.Command("sh", "-c", "sh() { printf %s \"$2\"; }; "+script).Output()
		if err != nil || string(out) != odd {
			t.Errorf("got %q (%v), want %q, from:\n%s", out, err, odd, script)
		}
	})

	t.Run("preserves stdin via fd 3", func(t *testing.T) {
		script := buildOrchestrationScript(inner, false, 20)
		if !strings.Contains(script, "exec 3<&0") {
			t.Error("should save stdin to fd 3")
		}
		if !strings.Contains(script, "<&3") {
			t.Error("should redirect fd 3 to sandbox stdin")
		}
	})

	t.Run("uses two-layer unshare", func(t *testing.T) {
		script := buildOrchestrationScript(inner, false, 20)
		// Inner unshare should create net namespace (outer only creates user ns)
		if !strings.Contains(script, "unshare --net --mount --pid --fork") {
			t.Error("inner unshare should create net/mount/pid namespaces")
		}
	})

	t.Run("runs slirp4netns inside user namespace", func(t *testing.T) {
		script := buildOrchestrationScript(inner, false, 20)
		if !strings.Contains(script, "slirp4netns --exit-fd 20 --disable-host-loopback --configure $_SANDBOX_PID tap0") {
			t.Error("should launch slirp4netns with sandbox PID")
		}
		if strings.Contains(script, "--enable-ipv6") {
			t.Error("ipv6Enabled=false should not enable v6 on slirp4netns")
		}
	})

	t.Run("passes --enable-ipv6 to slirp4netns when ipv6Enabled=true", func(t *testing.T) {
		script := buildOrchestrationScript(inner, true, 20)
		if !strings.Contains(script, "slirp4netns --exit-fd 20 --disable-host-loopback --enable-ipv6 --configure $_SANDBOX_PID tap0") {
			t.Errorf("ipv6Enabled=true should pass --enable-ipv6 to slirp4netns, got:\n%s", script)
		}
	})

	t.Run("waits for namespace and cleans up", func(t *testing.T) {
		script := buildOrchestrationScript(inner, false, 20)
		if !strings.Contains(script, "readlink /proc/$_SANDBOX_PID/ns/net") {
			t.Error("should wait for net namespace to differ from host")
		}
		if !strings.Contains(script, "wait $_SANDBOX_PID") {
			t.Error("should wait for sandbox to finish")
		}
		if !strings.Contains(script, "kill $_SLIRP_PID") {
			t.Error("should kill slirp4netns on cleanup")
		}
	})
}

func TestResolvePatterns_TildeExpansion(t *testing.T) {
	tmpDir := t.TempDir()
	t.Setenv("HOME", tmpDir)

	// Create a file at ~/testfile
	writeTestFile(t, tmpDir+"/testfile", "content")

	paths, err := resolvePatterns([]string{"~/testfile"}, "/irrelevant")
	if err != nil {
		t.Fatalf("resolvePatterns() error = %v", err)
	}
	if len(paths) != 1 {
		t.Fatalf("resolvePatterns() len = %d, want 1", len(paths))
	}
	if paths[0] != tmpDir+"/testfile" {
		t.Errorf("resolvePatterns() = %q, want %q", paths[0], tmpDir+"/testfile")
	}
}

func TestResolvePatterns_TildeDir(t *testing.T) {
	tmpDir := t.TempDir()
	t.Setenv("HOME", tmpDir)

	// Create ~/.ssh/ directory
	_ = os.MkdirAll(tmpDir+"/.ssh", 0o755)

	paths, err := resolvePatterns([]string{"~/.ssh/"}, "/irrelevant")
	if err != nil {
		t.Fatalf("resolvePatterns() error = %v", err)
	}
	if len(paths) != 1 {
		t.Fatalf("resolvePatterns() len = %d, want 1", len(paths))
	}
	expected := tmpDir + "/.ssh"
	if paths[0] != expected {
		t.Errorf("resolvePatterns() = %q, want %q", paths[0], expected)
	}
}

// filled is the setup script build returns with its values written in.
func filled(profile domain.SandboxProfile, build func(domain.SandboxProfile, *scriptArgs) string) string {
	vals := &scriptArgs{}
	script := build(profile, vals)
	for i, v := range vals.list {
		script = strings.ReplaceAll(script, fmt.Sprintf(`"${%d}"`, i+1), `"`+v+`"`)
	}
	return script
}

func netFilterScript(hosts []string, ipv6 bool, profile domain.SandboxProfile, stage sandboxExecStage, cmd string, args []string) string {
	return filled(profile, func(p domain.SandboxProfile, v *scriptArgs) string {
		return buildNetFilterScript(hosts, ipv6, p, stage, cmd, args, v)
	})
}

// The person's other sessions see /tmp and the temp folder too. The policy is
// there to be read; nothing the setup relies on is.
func TestSetupScript_UsesNothingInTheTempFolder(t *testing.T) {
	home, tmp := t.TempDir(), t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("TMPDIR", tmp)
	if err := os.Mkdir(filepath.Join(home, ".cache"), 0o700); err != nil {
		t.Fatal(err)
	}
	profile := domain.SandboxProfile{WorkDir: "/srv", Config: domain.Config{
		AllowNet: []string{"example.com"}, AllowedPaths: []string{"~/.cache"}, DenyExec: []string{"sh zzz", "ls"},
	}}
	stage, cleanup, err := stageSandboxExec(profile)
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup()
	vals := &scriptArgs{}
	script := buildOrchestrationScript(buildNetFilterScript(profile.Config.AllowNet, true, profile, stage, "true", nil, vals), true, stage.alive)
	script = strings.ReplaceAll(script, "/tmp/.aigate-policy", "")
	for _, dir := range userRuntimeDirs() { // hidden
		script = strings.ReplaceAll(script, dir, "")
	}
	if strings.Contains(script, "/tmp") || strings.Contains(script, "mktemp") {
		t.Errorf("uses the temp folder:\n%s", script)
	}
	if left, _ := os.ReadDir(tmp); len(left) > 0 {
		t.Errorf("files in the temp folder: %v", left)
	}
}

// Without bwrap a session has its own shared memory, so it can't work in all of
// it: what it wrote there would be gone with it. Folders in there are fine.
func TestStage_RefusesAllOfSharedMemory(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	for _, c := range []struct {
		name, workDir, allowed string
		refused                bool
	}{
		{"working directory", "/dev/shm", "/srv", true},
		{"allowed folder", "/srv", "/dev/shm/", true},
		{"written differently", "/srv", "/dev/../dev/shm", true},
		{"neither", "/srv", "/dev/shm/no-such-folder", false},
	} {
		_, cleanup, err := stageSandboxExec(domain.SandboxProfile{WorkDir: c.workDir, Config: domain.Config{AllowedPaths: []string{c.allowed}}})
		cleanup()
		if (err != nil) != c.refused || c.refused && !strings.Contains(err.Error(), "/dev/shm") {
			t.Errorf("%s: got %v, want refused %v", c.name, err, c.refused)
		}
	}
}

// Whatever a config holds is data for the setup script, never part of it.
func TestSetupScript_KeepsConfigValuesOutOfItsText(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	const odd = `x'"$(touch made)`
	work := t.TempDir()
	for _, name := range []string{odd, "bin"} {
		if err := os.Mkdir(work+"/"+name, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	vals := &scriptArgs{}
	script := buildNetFilterScript([]string{odd}, true, domain.SandboxProfile{WorkDir: work, Config: domain.Config{
		DenyRead: []string{odd}, DenyExec: []string{odd, odd + " sub"}, AllowNet: []string{odd}, AllowedPaths: []string{odd},
	}}, testStage, "true", nil, vals)
	if strings.Contains(script, "touch made") {
		t.Errorf("a config value is part of the script:\n%s", script)
	}
	if !slices.Contains(vals.list, odd) || !slices.Contains(vals.list, work+"/"+odd) {
		t.Errorf("the values don't reach the script unchanged: %q", vals.list)
	}
}

func TestBuildConfigDirOverride(t *testing.T) {
	tmpDir := t.TempDir()
	t.Setenv("HOME", tmpDir)

	result := filled(domain.SandboxProfile{}, func(_ domain.SandboxProfile, v *scriptArgs) string { return buildConfigDirOverride(v) })
	expected := tmpDir + "/.aigate"
	if !strings.Contains(result, "mount -t tmpfs") {
		t.Error("should mount tmpfs")
	}
	if !strings.Contains(result, expected) {
		t.Errorf("should mount over %s, got: %s", expected, result)
	}
}

func TestBuildNetFilterScript_MountMakeRprivate(t *testing.T) {
	profile := domain.SandboxProfile{
		Config:  domain.Config{},
		WorkDir: "/tmp",
	}
	script := netFilterScript(nil, false, profile, testStage, "echo", nil)
	if !strings.Contains(script, "mount --make-rprivate /") {
		t.Error("net filter script should start with mount --make-rprivate /")
	}
	// Verify rprivate comes BEFORE any bind mounts
	rprivateIdx := strings.Index(script, "mount --make-rprivate /")
	procIdx := strings.Index(script, "mount -t proc proc /proc")
	if rprivateIdx > procIdx {
		t.Error("mount --make-rprivate should come before mount -t proc")
	}
}

func TestRunUnshare_MountMakeRprivate(t *testing.T) {
	mock := newMockExecutor()
	p := &LinuxPlatform{exec: mock}
	profile := domain.SandboxProfile{
		Config:  domain.Config{},
		WorkDir: "/tmp",
	}
	// Call runUnshare directly: RunSandboxed prefers bwrap when available.
	_ = p.runUnshare(profile, "echo", []string{"hello"}, os.Stdout, os.Stderr)

	if mock.callCount() == 0 {
		t.Fatal("expected executor to be called")
	}
	last := mock.lastCall()
	shellCmd := last.Args[slices.Index(last.Args, "-c")+1]
	if !strings.Contains(shellCmd, "mount --make-rprivate /") {
		t.Error("runUnshare should include mount --make-rprivate /")
	}
	// Verify rprivate comes first (before any other commands)
	if !strings.HasPrefix(shellCmd, "mount --make-rprivate /") {
		t.Error("mount --make-rprivate should be the first command in the script")
	}
	// Verify exec is used before the command
	if !regexp.MustCompile(`__sandbox-exec --alive \d+ -- echo hello`).MatchString(shellCmd) {
		t.Error("runUnshare should exec the target command through the capability drop")
	}
}

// ── shellQuote / shellEscape ─────────────────────────────────────────────────

func TestShellQuote_SafeStrings(t *testing.T) {
	cases := []string{"echo", "--flag", "value", "/usr/bin/sh", "123"}
	for _, s := range cases {
		got := shellQuote(s)
		if got != s {
			t.Errorf("shellQuote(%q) = %q; safe string should be unchanged", s, got)
		}
	}
}

func TestShellQuote_StringWithSpaces(t *testing.T) {
	got := shellQuote("hello world")
	if got != "'hello world'" {
		t.Errorf("shellQuote(%q) = %q, want %q", "hello world", got, "'hello world'")
	}
}

func TestShellQuote_StringWithSingleQuote(t *testing.T) {
	got := shellQuote("it's fine")
	// Expected: 'it'\''s fine'
	want := `'it'\''s fine'`
	if got != want {
		t.Errorf("shellQuote(%q) = %q, want %q", "it's fine", got, want)
	}
}

func TestShellQuote_DollarSign(t *testing.T) {
	got := shellQuote("$SECRET")
	if got != "'$SECRET'" {
		t.Errorf("shellQuote(%q) = %q, want %q", "$SECRET", got, "'$SECRET'")
	}
}

func TestShellEscape_PreservesArgOrder(t *testing.T) {
	got := shellEscape("echo", []string{"a", "b c", "d"})
	// "a" and "d" are safe, "b c" gets quoted
	want := "echo a 'b c' d"
	if got != want {
		t.Errorf("shellEscape = %q, want %q", got, want)
	}
}

// Every way to start a sandbox starts it without what the session doesn't get.
func TestSandboxEnv_InEveryMode(t *testing.T) {
	for _, name := range []string{"GH_TOKEN", "SSH_AUTH_SOCK", "JUDGE_KEY"} {
		t.Setenv(name, "canary")
	}
	t.Setenv("MY_TOKEN", "kept")
	profile := domain.SandboxProfile{
		WorkDir: t.TempDir(), UnsetEnv: []string{"JUDGE_KEY"},
		Identity: &domain.ResolvedIdentity{Name: "work"},
	}
	mock := newMockExecutor()
	p := &LinuxPlatform{exec: mock}
	for name, run := range map[string]func(domain.SandboxProfile, string, []string, io.Writer, io.Writer) error{
		"bwrap": p.runWithBwrap, "unshare": p.runUnshare, "unshare with slirp4netns": p.runWithNetFilter,
	} {
		if err := run(profile, "echo", nil, os.Stdout, os.Stderr); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		env := mock.lastCall().Env
		if !slices.Contains(env, "MY_TOKEN=kept") {
			t.Errorf("%s was started without MY_TOKEN", name)
		}
		for _, entry := range env {
			if taken, value, _ := strings.Cut(entry, "="); value == "canary" {
				t.Errorf("%s was started with %s", name, taken) // never a value
			}
		}
	}
}
