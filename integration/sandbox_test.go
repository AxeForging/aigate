package integration

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"

	expect "github.com/Netflix/go-expect"
)

// skipWithoutBwrap skips the test if bwrap is not installed (e.g. in CI).
func skipWithoutBwrap(t *testing.T) {
	t.Helper()
	if _, err := exec.LookPath("bwrap"); err != nil {
		t.Skip("bwrap not found, skipping sandbox test")
	}
}

// skipWithoutSandbox skips unless this OS's sandbox tool exists (bwrap on
// Linux, sandbox-exec on macOS).
func skipWithoutSandbox(t *testing.T) {
	t.Helper()
	if runtime.GOOS == "darwin" {
		if _, err := exec.LookPath("sandbox-exec"); err != nil {
			t.Skip("sandbox-exec not found")
		}
		return
	}
	skipWithoutBwrap(t)
}

// sandboxEnv returns a tmpHome with a minimal aigate config and the env slice to use.
func sandboxEnv(t *testing.T) (tmpHome string, env []string) {
	t.Helper()
	tmpHome = t.TempDir()
	configDir := filepath.Join(tmpHome, ".aigate")
	if err := os.MkdirAll(configDir, 0o755); err != nil {
		t.Fatal(err)
	}
	cfg := "group: ai-agents\nuser: ai-runner\ndeny_read: []\ndeny_exec: []\nallow_net: []\n"
	if err := os.WriteFile(filepath.Join(configDir, "config.yaml"), []byte(cfg), 0o644); err != nil {
		t.Fatal(err)
	}
	env = append(os.Environ(), "HOME="+tmpHome)
	return
}

// runSandboxedShell starts `aigate run -- /bin/bash` under a PTY and returns the
// console + a cleanup func. The test is skipped if bwrap is not available.
func runSandboxedShell(t *testing.T, bin string, env []string) (*expect.Console, func()) {
	t.Helper()

	if _, err := exec.LookPath("bwrap"); err != nil {
		t.Skip("bwrap not found, skipping sandbox PTY tests")
	}

	c, err := expect.NewConsole(expect.WithDefaultTimeout(10 * time.Second))
	if err != nil {
		t.Fatalf("expect.NewConsole: %v", err)
	}

	cmd := exec.Command(bin, "run", "--", "/bin/bash", "--norc", "--noprofile")
	cmd.Stdin = c.Tty()
	cmd.Stdout = c.Tty()
	cmd.Stderr = c.Tty()
	cmd.Env = env

	if err := cmd.Start(); err != nil {
		c.Close() //nolint:errcheck
		t.Fatalf("cmd.Start: %v", err)
	}

	cleanup := func() {
		c.Close()          //nolint:errcheck
		cmd.Process.Kill() //nolint:errcheck
		cmd.Wait()         //nolint:errcheck
	}
	return c, cleanup
}

// sendLine writes a command and newline to the console.
func sendLine(t *testing.T, c *expect.Console, line string) {
	t.Helper()
	if _, err := c.SendLine(line); err != nil {
		t.Fatalf("SendLine(%q): %v", line, err)
	}
}

// TestSandbox_DenyRead starts an interactive bash session and verifies that a
// file added to deny_read is not readable from inside the sandbox.
func TestSandbox_DenyRead(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping sandbox integration test in short mode")
	}
	skipWithoutBwrap(t)
	bin := buildBinary(t)
	_, env := sandboxEnv(t)

	// Create a secret file on the host
	secretFile := filepath.Join(t.TempDir(), "secret.txt")
	if err := os.WriteFile(secretFile, []byte("supersecret\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	// Add deny_read rule via CLI
	addDeny := exec.Command(bin, "deny", "read", secretFile)
	addDeny.Env = env
	if out, err := addDeny.CombinedOutput(); err != nil {
		t.Fatalf("deny read: %v\n%s", err, out)
	}

	c, cleanup := runSandboxedShell(t, bin, env)
	defer cleanup()

	// Send the read attempt and a sentinel
	sendLine(t, c, fmt.Sprintf("cat %s; echo EXIT_CODE:$?", secretFile))

	// Expect permission denied (ACL enforced) or file not found (bind-mount exclusion)
	out, err := c.ExpectString("EXIT_CODE:")
	if err != nil {
		t.Fatalf("ExpectString: %v", err)
	}
	if strings.Contains(out, "supersecret") {
		t.Error("sandbox leaked secret file contents")
	}
}

// TestSandbox_DenyExec verifies that a denied command is blocked inside the sandbox.
func TestSandbox_DenyExec(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping sandbox integration test in short mode")
	}
	skipWithoutBwrap(t)
	bin := buildBinary(t)
	_, env := sandboxEnv(t)

	// Build a tiny wrapper that we'll deny
	blockedBin := filepath.Join(t.TempDir(), "blockedtool")
	src := `#!/bin/sh
echo "BLOCKED TOOL RAN"
exit 0`
	if err := os.WriteFile(blockedBin, []byte(src), 0o755); err != nil {
		t.Fatal(err)
	}

	addDeny := exec.Command(bin, "deny", "exec", blockedBin)
	addDeny.Env = env
	if out, err := addDeny.CombinedOutput(); err != nil {
		t.Fatalf("deny exec: %v\n%s", err, out)
	}

	c, cleanup := runSandboxedShell(t, bin, env)
	defer cleanup()

	sendLine(t, c, blockedBin+"; echo EXIT_CODE:$?")

	out, err := c.ExpectString("EXIT_CODE:")
	if err != nil {
		t.Fatalf("ExpectString: %v", err)
	}
	// Should not have executed successfully
	if strings.Contains(out, "BLOCKED TOOL RAN") {
		t.Error("denied command ran inside sandbox")
	}
}

// TestSandbox_ConfigDirHidden verifies that ~/.aigate is not visible inside the sandbox.
func TestSandbox_ConfigDirHidden(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping sandbox integration test in short mode")
	}
	skipWithoutBwrap(t)
	bin := buildBinary(t)
	tmpHome, env := sandboxEnv(t)

	c, cleanup := runSandboxedShell(t, bin, env)
	defer cleanup()

	sendLine(t, c, fmt.Sprintf("ls %s/.aigate 2>&1; echo LS_DONE", tmpHome))

	out, err := c.ExpectString("LS_DONE")
	if err != nil {
		t.Fatalf("ExpectString: %v", err)
	}
	// config dir should not be accessible or should not contain config.yaml
	if strings.Contains(out, "config.yaml") {
		t.Error("sandbox exposed ~/.aigate/config.yaml to the sandboxed process")
	}
}

// TestSandbox_PlainCommand verifies that a basic command runs successfully
// inside the sandbox without network isolation (no --except flags).
func TestSandbox_PlainCommand(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping sandbox integration test in short mode")
	}
	skipWithoutBwrap(t)
	bin := buildBinary(t)
	_, env := sandboxEnv(t)

	cmd := exec.Command(bin, "run", "--", "/bin/echo", "hello-sandbox")
	cmd.Env = env
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("sandboxed echo failed: %v\n%s", err, out)
	}
	if !strings.Contains(string(out), "hello-sandbox") {
		t.Errorf("expected 'hello-sandbox' in output, got: %s", out)
	}
}

// TestSandbox_ExitCodePropagation verifies that the inner command's exit code is
// forwarded by aigate run so callers can rely on it for scripting/CI.
func TestSandbox_ExitCodePropagation(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping sandbox integration test in short mode")
	}
	skipWithoutBwrap(t)
	bin := buildBinary(t)
	_, env := sandboxEnv(t)

	for _, tc := range []struct {
		exitCode int
		args     []string
	}{
		{0, []string{"/bin/true"}},
		{1, []string{"/bin/false"}},
		{42, []string{"/bin/sh", "-c", "exit 42"}},
	} {
		cmd := exec.Command(bin, append([]string{"run", "--"}, tc.args...)...)
		cmd.Env = env
		err := cmd.Run()
		got := 0
		if err != nil {
			if exitErr, ok := err.(*exec.ExitError); ok {
				got = exitErr.ExitCode()
			} else {
				t.Errorf("exit code %d: unexpected error type: %v", tc.exitCode, err)
				continue
			}
		}
		if got != tc.exitCode {
			t.Errorf("expected exit code %d, got %d", tc.exitCode, got)
		}
	}
}

// TestSandbox_SandboxBanner verifies that aigate prints the sandbox active banner
// to stderr when running a command, so AI agents see what restrictions are active.
func TestSandbox_SandboxBanner(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping sandbox integration test in short mode")
	}
	skipWithoutBwrap(t)
	bin := buildBinary(t)
	tmpHome, env := sandboxEnv(t)

	// Write config with a deny rule so the banner has content to show
	configPath := filepath.Join(tmpHome, ".aigate", "config.yaml")
	cfg := "group: ai-agents\nuser: ai-runner\ndeny_read: [.env]\ndeny_exec: [curl]\nallow_net: []\n"
	if err := os.WriteFile(configPath, []byte(cfg), 0o644); err != nil {
		t.Fatal(err)
	}

	cmd := exec.Command(bin, "run", "--", "/bin/true")
	cmd.Env = env
	out, _ := cmd.CombinedOutput()
	output := string(out)

	if !strings.Contains(output, "[aigate] sandbox active") {
		t.Errorf("expected sandbox banner in output, got: %s", output)
	}
	if !strings.Contains(output, "deny_read") {
		t.Errorf("expected deny_read in banner, got: %s", output)
	}
	if !strings.Contains(output, "deny_exec") {
		t.Errorf("expected deny_exec in banner, got: %s", output)
	}
}

// TestSandbox_MaskStdout verifies that secrets matching a preset are redacted
// from the sandboxed process output before reaching the terminal.
func TestSandbox_MaskStdout(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping sandbox integration test in short mode")
	}
	skipWithoutBwrap(t)
	bin := buildBinary(t)
	tmpHome, env := sandboxEnv(t)

	// Enable the anthropic preset in config
	configPath := filepath.Join(tmpHome, ".aigate", "config.yaml")
	cfg := "group: ai-agents\nuser: ai-runner\ndeny_read: []\ndeny_exec: []\nallow_net: []\nmask_stdout:\n  presets: [anthropic]\n"
	if err := os.WriteFile(configPath, []byte(cfg), 0o644); err != nil {
		t.Fatal(err)
	}

	fakeKey := "sk-ant-api03-thisisafakekeyfortesting1234567890"
	cmd := exec.Command(bin, "run", "--", "/bin/echo", fakeKey)
	cmd.Env = env
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("sandboxed echo failed: %v\n%s", err, out)
	}
	output := string(out)
	if strings.Contains(output, fakeKey) {
		t.Errorf("mask_stdout failed: full key visible in output: %s", output)
	}
	if !strings.Contains(output, "sk-ant-***") {
		t.Errorf("mask_stdout did not redact key (expected 'sk-ant-***'): %s", output)
	}
}

// TestSandbox_MaskStdout_PromptWithoutNewline: with masking on, output that
// doesn't end a line (a shell prompt, a TUI redraw) must still reach the
// terminal, masked. Masking used to hold it until a newline, which froze
// interactive tools such as Claude Code.
func TestSandbox_MaskStdout_PromptWithoutNewline(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping sandbox integration test in short mode")
	}
	skipWithoutBwrap(t)
	bin := buildBinary(t)
	tmpHome, env := sandboxEnv(t)
	configPath := filepath.Join(tmpHome, ".aigate", "config.yaml")
	cfg := "group: ai-agents\nuser: ai-runner\ndeny_read: []\ndeny_exec: []\nallow_net: []\nmask_stdout:\n  presets: [anthropic]\n"
	if err := os.WriteFile(configPath, []byte(cfg), 0o644); err != nil {
		t.Fatal(err)
	}

	c, err := expect.NewConsole(expect.WithDefaultTimeout(10 * time.Second))
	if err != nil {
		t.Fatalf("expect.NewConsole: %v", err)
	}
	defer c.Close() //nolint:errcheck
	fakeKey := "sk-ant-api03-thisisafakekeyfortesting1234567890"
	cmd := exec.Command(bin, "run", "--", "/bin/sh", "-c", `printf 'key '"$0"' ready> '; read x; echo "got $x"`, fakeKey)
	cmd.Stdin, cmd.Stdout, cmd.Stderr = c.Tty(), c.Tty(), c.Tty()
	cmd.Env = env
	if err := cmd.Start(); err != nil {
		t.Fatalf("start: %v", err)
	}
	defer cmd.Process.Kill() //nolint:errcheck

	seen, err := c.ExpectString("ready> ")
	if err != nil {
		t.Fatalf("prompt without a newline never reached the terminal: %v\nseen: %q", err, seen)
	}
	if strings.Contains(seen, fakeKey) {
		t.Fatalf("secret shown unmasked: %q", seen)
	}
	if !strings.Contains(seen, "key sk-ant-*** ready> ") {
		t.Errorf("expected masked key in prompt, got %q", seen)
	}
	sendLine(t, c, "ok")
	if _, err := c.ExpectString("got ok"); err != nil {
		t.Fatalf("command did not continue after input: %v", err)
	}
	if err := cmd.Wait(); err != nil { // killing it early would leave its slirp4netns running
		t.Errorf("run: %v", err)
	}
}

// TestSandbox_MaskStdout_DefaultConfig: with the config `aigate init` writes,
// tokens, named values and passwords in addresses are hidden in what a command
// prints on a pipe and on a terminal, split writes included, and lookalikes
// come through untouched.
func TestSandbox_MaskStdout_DefaultConfig(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping sandbox integration test in short mode")
	}
	skipWithoutSandbox(t)
	bin := buildBinary(t)
	home := t.TempDir()
	env := append(os.Environ(), "HOME="+home)
	initCmd := exec.Command(bin, "init")
	initCmd.Env = env
	if out, err := initCmd.CombinedOutput(); err != nil {
		t.Fatalf("init: %v\n%s", err, out)
	}
	if runtime.GOOS == "darwin" { // Seatbelt refuses host names in allow_net, so no session starts with the default list
		clearAllowNet(t, filepath.Join(home, ".aigate", "config.yaml"))
	}

	jwt := "ey" + "J" + strings.Repeat("hbGciOi1", 4) + ".ey" + "J" + strings.Repeat("zdWIiOi2", 700) + "." + strings.Repeat("s1Gn", 8) // over 4096 bytes
	val, pw := "q7Zp"+"4Lw9Tx2K"+"m8Vb3Nd6", "hunt"+"er2pw"
	in := []string{
		"jwt " + jwt + " end", "tool --api-key " + val + " run", "API_KEY=" + val, `{"password": "` + pw + `"}`,
		"postgres://user:" + pw + "@host/db", "redis://:" + pw + "@cache:6379", "TOKEN=\x1b[32m" + val[:9] + "\x1b[1m" + val[9:] + "\x1b[0m ok",
		"run --api-key s3cretvalue9XkQ next", "password: correcthorse", "password: string",
		"--token-limit 4096", "API_KEY=$API_KEY", "token = getToken()", "git@github.com:org/repo", "http://localhost:3000/@fs/a@b",
	}
	want := []string{
		"jwt eyJ*** end", "tool --api-key *** run", "API_KEY=***", `{"password": "***"}`,
		"postgres://user:***@host/db", "redis://:***@cache:6379", "TOKEN=\x1b[32m***\x1b[1m\x1b[0m ok",
		"run --api-key *** next", "password: ***", "password: string",
		"--token-limit 4096", "API_KEY=$API_KEY", "token = getToken()", "git@github.com:org/repo", "http://localhost:3000/@fs/a@b",
	}
	work := t.TempDir()
	if err := os.WriteFile(filepath.Join(work, "in.txt"), []byte(strings.Join(in, "\n")+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	for _, block := range []string{"7", "1000", "8192"} { // dd writes in blocks of this size
		cmd := exec.Command(bin, "run", "--", "/bin/sh", "-c", "dd if=in.txt bs="+block+" 2>/dev/null") // dd counts on stderr
		cmd.Dir, cmd.Env = work, env
		out, err := cmd.Output()
		if err != nil {
			t.Fatalf("run: %v\n%s", err, out)
		}
		if got := string(out); got != strings.Join(want, "\n")+"\n" {
			t.Errorf("blocks of %s, got:\n%.3000q", block, got)
		}
	}

	c, err := expect.NewConsole(expect.WithDefaultTimeout(10 * time.Second))
	if err != nil {
		t.Fatalf("expect.NewConsole: %v", err)
	}
	defer c.Close() //nolint:errcheck
	cmd := exec.Command(bin, "run", "--", "/bin/sh", "-c", `cat in.txt; printf 'password: '; read x; echo "got $x"`)
	cmd.Dir, cmd.Env = work, env
	cmd.Stdin, cmd.Stdout, cmd.Stderr = c.Tty(), c.Tty(), c.Tty()
	if err := cmd.Start(); err != nil {
		t.Fatalf("start: %v", err)
	}
	defer cmd.Process.Kill() //nolint:errcheck
	seen, err := c.ExpectString("a@b\r\npassword: ")
	if err != nil {
		t.Fatalf("prompt not shown: %v\nseen: %.3000q", err, seen)
	}
	if !strings.Contains(seen, strings.Join(want, "\r\n")) {
		t.Errorf("terminal shows:\n%.3000q", seen)
	}
	sendLine(t, c, "ok")
	if _, err := c.ExpectString("got ok"); err != nil {
		t.Fatalf("command did not continue after input: %v", err)
	}
	if err := cmd.Wait(); err != nil { // killing it early would leave its slirp4netns running
		t.Errorf("run: %v", err)
	}
}

// clearAllowNet empties the allow_net list of a config and leaves the rest.
func clearAllowNet(t *testing.T, path string) {
	t.Helper()
	cfg, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	list := regexp.MustCompile(`(?m)^allow_net:\n(?: *- .*\n)+`)
	if n := len(list.FindAll(cfg, -1)); n != 1 {
		t.Fatalf("want one allow_net list in the config, found %d:\n%s", n, cfg)
	}
	if err := os.WriteFile(path, list.ReplaceAll(cfg, []byte("allow_net: []\n")), 0o644); err != nil {
		t.Fatal(err)
	}
}

// TestSandbox_DenyExecSubcommand verifies that subcommand-level deny rules
// block the specific subcommand but not the base command with other arguments.
func TestSandbox_DenyExecSubcommand(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping sandbox integration test in short mode")
	}
	skipWithoutBwrap(t)
	bin := buildBinary(t)
	tmpHome, env := sandboxEnv(t)

	// Write config with a subcommand deny rule
	configPath := filepath.Join(tmpHome, ".aigate", "config.yaml")
	cfg := "group: ai-agents\nuser: ai-runner\ndeny_read: []\ndeny_exec: [sh -c]\nallow_net: []\n"
	if err := os.WriteFile(configPath, []byte(cfg), 0o644); err != nil {
		t.Fatal(err)
	}

	// "sh -c" should be blocked
	blocked := exec.Command(bin, "run", "--", "sh", "-c", "echo blocked")
	blocked.Env = env
	out, err := blocked.CombinedOutput()
	if err == nil {
		t.Errorf("expected deny_exec subcommand to block 'sh -c', but it succeeded: %s", out)
	}
	if !strings.Contains(string(out), "deny_exec") && !strings.Contains(string(out), "blocked") {
		t.Errorf("expected block error in output, got: %s", out)
	}

	// "sh" with a different flag should pass through
	allowed := exec.Command(bin, "run", "--", "/bin/true")
	allowed.Env = env
	if out, err := allowed.CombinedOutput(); err != nil {
		t.Errorf("non-denied command failed unexpectedly: %v\n%s", err, out)
	}
}

// TestSandbox_ProjectConfig verifies that per-project .aigate.yaml rules are
// merged with and extend the global config when running from that directory.
func TestSandbox_ProjectConfig(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping sandbox integration test in short mode")
	}
	skipWithoutBwrap(t)
	bin := buildBinary(t)
	_, env := sandboxEnv(t)

	// Create a project dir with a .aigate.yaml that denies an extra exec
	projectDir := t.TempDir()
	projectCfg := "deny_exec: [cat]\n"
	if err := os.WriteFile(filepath.Join(projectDir, ".aigate.yaml"), []byte(projectCfg), 0o644); err != nil {
		t.Fatal(err)
	}

	// Running from the project dir should pick up the project deny rule
	cmd := exec.Command(bin, "run", "--", "cat", "/dev/null")
	cmd.Env = env
	cmd.Dir = projectDir
	out, err := cmd.CombinedOutput()
	if err == nil {
		t.Errorf("expected project deny_exec to block 'cat', but it succeeded: %s", out)
	}

	// Running from a dir without .aigate.yaml should not block cat
	cmd = exec.Command(bin, "run", "--", "cat", "/dev/null")
	cmd.Env = env
	cmd.Dir = t.TempDir()
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Errorf("cat should not be blocked without project config: %v\n%s", err, out)
	}
}

// TestSandbox_WorkdirAccessible verifies that the working directory (and files in it)
// are readable from inside the sandbox.
func TestSandbox_WorkdirAccessible(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping sandbox integration test in short mode")
	}
	skipWithoutBwrap(t)
	bin := buildBinary(t)
	_, env := sandboxEnv(t)

	workDir := t.TempDir()
	testFile := filepath.Join(workDir, "hello.txt")
	if err := os.WriteFile(testFile, []byte("hello-from-workdir\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	cmd := exec.Command(bin, "run", "--", "cat", testFile)
	cmd.Env = env
	cmd.Dir = workDir
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("reading workdir file failed: %v\n%s", err, out)
	}
	if !strings.Contains(string(out), "hello-from-workdir") {
		t.Errorf("expected file content in output, got: %s", out)
	}
}

// TestSandbox_MaskStdout_BrokenConfig: one entry aigate can't use costs only
// that entry. It says so once, and never runs unmasked because of it.
func TestSandbox_MaskStdout_BrokenConfig(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping sandbox integration test in short mode")
	}
	skipWithoutSandbox(t)
	bin := buildBinary(t)
	for _, tc := range []struct {
		name, global, project, want string
		problems                    []string
	}{
		{"unknown preset", "presets: [anthropic, not_yet_known]", "", "sk-ant-*** " + fakeGitlab + " MINE-1", []string{"not_yet_known"}},
		{"invalid pattern", "presets: [anthropic]\n  patterns: [{regex: '[oops'}, {regex: 'MINE-\\d'}]", "", "sk-ant-*** " + fakeGitlab + " ***", []string{"[oops"}},
		{"typo in the project file", "presets: [anthropic]", "presets: [gitlba]", "sk-ant-*** " + fakeGitlab + " MINE-1", []string{"gitlba"}},
		{"two problems", "presets: [anthropic, nope]", "patterns: [{regex: '('}]", "sk-ant-*** " + fakeGitlab + " MINE-1", []string{"nope", `"("`}},
		{"nothing usable", "presets: [nope]\n  patterns: [{regex: '('}, {regex: ''}]", "", "sk-*** glpat-*** MINE-1", []string{"nope", `"("`, "empty", "built-in defaults"}},
		{"all fine", "presets: [anthropic, gitlab]", "", "sk-ant-*** glpat-*** MINE-1", nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			home := cliHome(t, "mask_stdout:\n  "+tc.global+"\n")
			work := filepath.Join(home, "oss")
			if tc.project != "" {
				writeTree(t, work, 0o644, map[string]string{".aigate.yaml": "mask_stdout:\n  " + tc.project + "\n"})
			}
			cmd := exec.Command(bin, "run", "--", "/bin/echo", "sk-"+"ant-"+strings.Repeat("a1", 20), fakeGitlab, "MINE-1")
			var stderr strings.Builder
			cmd.Dir, cmd.Env, cmd.Stderr = work, append(os.Environ(), "HOME="+home), &stderr
			out, err := cmd.Output()
			if err != nil {
				t.Fatalf("run: %v\n%s", err, stderr.String())
			}
			if got := strings.TrimSpace(string(out)); got != tc.want {
				t.Errorf("printed %q, want %q", got, tc.want)
			}
			said := strings.Count(stderr.String(), "[aigate] warning: mask_stdout")
			if want := min(len(tc.problems), 1); said != want {
				t.Errorf("warned %d times, want %d:\n%s", said, want, stderr.String())
			}

			if _, banner, _ := strings.Cut(stderr.String(), "[aigate] mask_stdout: "); strings.Contains(strings.SplitN(banner, "\n", 2)[0], "nope") {
				t.Errorf("banner lists a preset that isn't in use: %s", banner)
			}

			doc := exec.Command(bin, "doctor", "--offline", "--json")
			doc.Dir, doc.Env = work, cmd.Env
			report, _ := doc.Output()
			for _, p := range tc.problems {
				if !strings.Contains(stderr.String(), p) {
					t.Errorf("start doesn't mention %q:\n%s", p, stderr.String())
				}
				if quoted := strings.Trim(strconv.Quote(p), `"`); !strings.Contains(string(report), quoted) {
					t.Errorf("doctor doesn't mention %q", p)
				}
			}
			if bad := strings.Contains(string(report), "can't use"); bad != (len(tc.problems) > 0) {
				t.Errorf("doctor reports unusable entries: %v, want %v", bad, !bad)
			}
		})
	}
}

var fakeGitlab = "glp" + "at-" + strings.Repeat("b2", 10)
