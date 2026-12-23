//go:build darwin

package services

import (
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/AxeForging/aigate/domain"
)

func TestRealPath_ResolvesSymlinkedTemp(t *testing.T) {
	if got := realPath("/tmp"); got != "/private/tmp" {
		t.Errorf("realPath(/tmp) = %q, want /private/tmp", got)
	}
	if got := realPath("/does/not/exist"); got != "/does/not/exist" {
		t.Errorf("missing paths must be returned unchanged, got %q", got)
	}
}

func TestGenerateSeatbeltProfile_IdentityRuleOrder(t *testing.T) {
	home, cfg := identityHome(t)
	svc := NewIdentityService()
	id, err := svc.Resolve(cfg, "work", home)
	if err != nil {
		t.Fatal(err)
	}
	allowed, err := svc.EffectiveAllowedPaths(cfg, id, home+"/work/api")
	if err != nil {
		t.Fatal(err)
	}
	sb := generateSeatbeltProfile(domain.SandboxProfile{
		Config:   domain.Config{DenyRead: []string{"~/.ssh/"}, AllowedPaths: allowed},
		WorkDir:  home + "/work/api",
		Identity: id,
	})
	realHome := realPath(home)
	idx := func(rule string) int {
		i := strings.Index(sb, rule)
		if i < 0 {
			t.Fatalf("profile missing %q:\n%s", rule, sb)
		}
		return i
	}
	tempAllow := idx(`(allow file-write* (subpath "/private/var/folders"))`)
	homeDeny := idx(`(deny file-read* file-write* (subpath "` + realHome + `"))`)
	claudeAllow := idx(`(allow file-read* file-write* (subpath "` + realHome + `/.claude-work"))`)
	sshDeny := idx(`(deny file-read* (subpath "` + realHome + `/.ssh"))`)
	keyAllow := idx(`(allow file-read* (literal "` + realHome + `/.ssh/id_work"))`)

	if homeDeny < tempAllow {
		t.Error("$HOME deny must come after temp allows, or a HOME under /var/folders stays writable")
	}
	if claudeAllow < homeDeny {
		t.Error("identity dir allow must come after the $HOME deny")
	}
	if keyAllow < sshDeny {
		t.Error("identity ssh key allow must come after the ~/.ssh deny")
	}
	if strings.Contains(sb, filepath.Join(realHome, ".claude")+`"))`) {
		t.Errorf("personal's ~/.claude must not be allowed for work:\n%s", sb)
	}
}

func TestIdentityEnvCommand(t *testing.T) {
	// Every session drops the agent sockets' env vars, identity or not.
	if got := strings.Join(identityEnvCommand(domain.SandboxProfile{}), " "); got != "/usr/bin/env -u SSH_AUTH_SOCK -u SSH_AGENT_PID -u GPG_AGENT_INFO" {
		t.Errorf("no identity → only the agent vars removed, got %q", got)
	}
	home := t.TempDir()
	t.Setenv("HOME", home)
	got := identityEnvCommand(domain.SandboxProfile{Identity: &domain.ResolvedIdentity{Name: "work", Identity: domain.Identity{
		ClaudeDir: home + "/.claude-work", GhDir: home + "/gh",
	}}})
	if got[0] != "/usr/bin/env" {
		t.Fatalf("want /usr/bin/env wrapper, got %v", got)
	}
	joined := strings.Join(got, " ")
	for _, want := range []string{"-u ANTHROPIC_API_KEY", "CLAUDE_CONFIG_DIR=" + home + "/.claude-work", "AIGATE_IDENTITY=work"} {
		if !strings.Contains(joined, want) {
			t.Errorf("missing %q in %v", want, got)
		}
	}
	if _, err := os.Stat("/usr/bin/env"); err != nil {
		t.Errorf("/usr/bin/env must exist on macOS: %v", err)
	}
}

func TestParentsWithin(t *testing.T) {
	got := parentsWithin("/Users/me/work/api", "/Users/me")
	want := []string{"/Users/me/work", "/Users/me"}
	if strings.Join(got, ",") != strings.Join(want, ",") {
		t.Errorf("parentsWithin = %v, want %v", got, want)
	}
	if got := parentsWithin("/opt/x", "/Users/me"); got != nil {
		t.Errorf("outside root → nothing, got %v", got)
	}
	if got := parentsWithin("/Users/meow/x", "/Users/me"); got != nil {
		t.Errorf("prefix-but-not-child must not match, got %v", got)
	}
}

func TestGenerateSeatbeltProfile_ParentMetadataOnly(t *testing.T) {
	home, cfg := identityHome(t)
	svc := NewIdentityService()
	id, _ := svc.Resolve(cfg, "work", home)
	allowed, _ := svc.EffectiveAllowedPaths(cfg, id, home+"/work/api")
	sb := generateSeatbeltProfile(domain.SandboxProfile{
		Config: domain.Config{AllowedPaths: allowed}, WorkDir: home + "/work/api", Identity: id,
	})
	rh := realPath(home)
	for _, want := range []string{
		`(allow file-read-metadata (literal "` + rh + `/work"))`,
		`(allow file-read-metadata (literal "` + rh + `"))`,
	} {
		if !strings.Contains(sb, want) {
			t.Errorf("missing %s:\n%s", want, sb)
		}
	}
	if strings.Contains(sb, `(allow file-read* (subpath "`+rh+`"))`) || strings.Contains(sb, `file-read-data (literal "`+rh+`")`) {
		t.Errorf("$HOME itself must not become listable/readable:\n%s", sb)
	}
}

// TestSeatbeltProfile_BlocksAgentSocketAndRealExecPath: the ssh-agent socket
// is denied, and deny_exec names the resolved path (Seatbelt matches those;
// /var → /private/var made blocked tools under /var/folders still run).
func TestSeatbeltProfile_BlocksAgentSocketAndRealExecPath(t *testing.T) {
	dir := t.TempDir() // under /var/folders: a symlinked path
	tool := filepath.Join(dir, "blocked-tool")
	if err := os.WriteFile(tool, []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir+":"+os.Getenv("PATH"))
	sock := filepath.Join(dir, "agent.sock")
	t.Setenv("SSH_AUTH_SOCK", sock)
	real, _ := filepath.EvalSymlinks(dir)

	sb := generateSeatbeltProfile(domain.SandboxProfile{WorkDir: dir, Config: domain.Config{DenyExec: []string{"blocked-tool zzz", "blocked-tool ", "blocked-tool x"}}})
	for _, want := range []string{
		`(deny process-exec (literal "` + filepath.Join(real, "blocked-tool") + `"))`,
		`(deny network-outbound (remote unix-socket (path-literal "`,
	} {
		if !strings.Contains(sb, want) {
			t.Errorf("missing %s in:\n%s", want, sb)
		}
	}
}

// TestSeatbeltProfile_HasNoHostRules: macOS can't limit the network to a list
// of hosts yet, so the profile has no rules for one.
func TestSeatbeltProfile_HasNoHostRules(t *testing.T) {
	t.Setenv("SSH_AUTH_SOCK", filepath.Join(t.TempDir(), "agent.sock"))
	def := *NewConfigService().InitDefaultConfig()
	for name, cfg := range map[string]domain.Config{"empty": {}, "default": def, "hosts": {AllowNet: []string{"api.example.com", "localhost:3000", "*:443"}}} {
		sb := generateSeatbeltProfile(domain.SandboxProfile{WorkDir: t.TempDir(), Config: cfg})
		if strings.Contains(sb, "(allow network") {
			t.Errorf("%s: network rule in:\n%s", name, sb)
		}
	}
}

func TestDarwinRunSandboxed_RefusesHostList(t *testing.T) {
	for _, hosts := range [][]string{{"api.example.com"}, {"localhost:3000"}, {"*:443"}, {""}} {
		p := &DarwinPlatform{} // no executor: starting anything would panic
		err := p.RunSandboxed(domain.SandboxProfile{WorkDir: t.TempDir(), Config: domain.Config{AllowNet: hosts}}, "true", nil, io.Discard, io.Discard)
		if err == nil || !strings.Contains(err.Error(), "can't start") {
			t.Errorf("allow_net %q: got %v, want a refusal", hosts, err)
		}
	}
}

func TestGenerateSeatbeltProfile_ConfigDirIsClosed(t *testing.T) {
	home := t.TempDir()
	setHome(t, home)
	if err := os.MkdirAll(home+"/.aigate/projects", 0o700); err != nil {
		t.Fatal(err)
	}
	for name, cfg := range map[string]domain.Config{
		"scope off":         {},
		"scope on":          {AllowedPaths: []string{"~/.cache"}},
		"folder is allowed": {AllowedPaths: []string{"~/.aigate"}},
	} {
		sb := generateSeatbeltProfile(domain.SandboxProfile{Config: cfg, WorkDir: home})
		deny := `(deny file-read* file-write* (subpath "` + realPath(home) + `/.aigate"))`
		at := strings.LastIndex(sb, deny)
		if at < 0 {
			t.Errorf("%s: missing %s in:\n%s", name, deny, sb)
		} else if strings.Contains(sb[at:], "(allow file") {
			t.Errorf("%s: a later rule opens files again:\n%s", name, sb[at:])
		}
	}
}
