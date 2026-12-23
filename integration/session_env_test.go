//go:build !windows

package integration

import (
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// takenAway are variables a session of an identity, with the judge set up,
// doesn't get.
var takenAway = []string{
	"GH_TOKEN", "GITHUB_TOKEN", "ANTHROPIC_API_KEY", "ANTHROPIC_AUTH_TOKEN", "CLAUDE_CODE_OAUTH_TOKEN", "SSH_ASKPASS",
	"SSH_AUTH_SOCK", "SSH_AGENT_PID", "GPG_AGENT_INFO", "DBUS_SESSION_BUS_ADDRESS",
	"JUDGE_KEY",                        // the judge's own
	"GH_CONFIG_DIR", "GIT_AUTHOR_NAME", // replaced by the identity's
}

// TestSandbox_TakenVariablesAreGone: what aigate takes out for the command
// can't be read from any process in the session, nor from a command line.
// Everything else arrives as it was. Without bwrap this can't fail for the
// environments: a session there may not read those of the setup's programs, so
// only TestSandboxEnv_InEveryMode notices when they get too much.
func TestSandbox_TakenVariablesAreGone(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("reads /proc")
	}
	eachSandbox(t, func(t *testing.T, bin string, env []string, work string) {
		home := filepath.Dir(work)
		mkdirs(t, home, ".claude-work", ".config/gh-work", ".cache")
		cfg := filepath.Join(home, ".aigate", "config.yaml")
		writeTree(t, home, 0o644, map[string]string{".aigate/config.yaml": readFile(t, cfg) + `
default_identity: work
identities:
  work: {claude_dir: ~/.claude-work, gh_dir: ~/.config/gh-work, git: {name: Test Work, email: work@example.test}}
judge:
  enabled: true
  chain: [rules]
  providers: {cloudflare: {token_env: JUDGE_KEY}}
`})
		for _, name := range takenAway {
			env = append(env, name+"=taken-canary-"+name)
		}
		kept := []string{"LANG=C.UTF-8", "XDG_DATA_HOME=" + home + "/data", "GIT_PAGER=cat", "MY_TOKEN=kept-value", "EMPTY=", "LINES_OF=a\nb"}
		env = append(env, kept...)

		// The value is put together here, or the search would find itself. Only
		// names are shown.
		const script = `PATH=$PATH:/usr/bin:/bin; c=taken-can; c="${c}ary"
for f in /proc/[0-9]*/environ /proc/[0-9]*/cmdline /proc/[0-9]*/task/*/environ; do tr '\0' '\n' 2>/dev/null <"$f" | grep "$c" | sed "s|=.*||; s|^|FOUND $f |"; done 2>/dev/null
env | grep "$c" | sed 's/=.*//; s/^/FOUND env /'; echo "who=$AIGATE_IDENTITY git=$GIT_AUTHOR_NAME"
for v in EMPTY GIT_PAGER LANG LINES_OF MY_TOKEN XDG_DATA_HOME; do eval "echo \"[$v=\${$v-missing}]\""; done
echo DONE`
		out, err := runSandboxedCmd(t, bin, env, work, "/bin/sh", "-c", script)
		if err != nil {
			t.Fatalf("run: %v\n%s", err, out)
		}
		mustContain(t, out, "DONE", "git=Test Work")
		if strings.Contains(out, "FOUND ") {
			t.Errorf("still there:\n%s", out)
		}
		for _, v := range kept {
			mustContain(t, out, "["+v+"]")
		}
	})
}
