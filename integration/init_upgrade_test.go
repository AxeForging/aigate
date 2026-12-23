package integration

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// A config written before the newer mask presets existed (#33), with the
// user's own rules that an upgrade must keep.
const preUpgradeConfig = `group: ai-agents
user: ai-runner
deny_read: [".env", "my-secrets/"]
deny_exec: [curl]
allow_net: [api.anthropic.com]
mask_stdout:
  presets: [openai, anthropic, github]
  patterns:
    - regex: 'MY_TOKEN=\S+'
`

func initUpgrade(t *testing.T, bin, home string) (string, error) {
	t.Helper()
	cmd := exec.Command(bin, "init", "--upgrade")
	cmd.Env = append(os.Environ(), "HOME="+home)
	out, err := cmd.CombinedOutput()
	return string(out), err
}

func presetCheck(t *testing.T, bin, home string) (status, detail, fix string) {
	t.Helper()
	out, _ := doctor(t, bin, home, nil, "--json")
	var d doctorJSON
	if err := json.Unmarshal([]byte(out), &d); err != nil {
		t.Fatalf("not JSON: %v\n%s", err, out)
	}
	for _, c := range d.Checks {
		if c.ID == "mask-presets" {
			return c.Status, c.Detail, c.Fix
		}
	}
	t.Fatalf("no mask-presets check in:\n%s", out)
	return "", "", ""
}

// TestInitUpgrade_AddsNewPresetsKeepsUserRules: doctor points at the missing
// presets, `init --upgrade` adds exactly those, keeps every user rule, and is
// a no-op the second time.
func TestInitUpgrade_AddsNewPresetsKeepsUserRules(t *testing.T) {
	bin := buildBinary(t)
	home := cliHome(t, preUpgradeConfig)

	status, detail, fix := presetCheck(t, bin, home)
	if status != "warn" || !strings.Contains(detail, "cloudflare") || fix != "aigate init --upgrade" {
		t.Fatalf("doctor before upgrade: %s / %s / %s", status, detail, fix)
	}

	out, err := initUpgrade(t, bin, home)
	if err != nil || !strings.Contains(out, "cloudflare") || !strings.Contains(out, "Added") {
		t.Fatalf("init --upgrade: %v\n%s", err, out)
	}
	cfg := readFile(t, filepath.Join(home, ".aigate/config.yaml"))
	for _, keep := range []string{"my-secrets/", "curl", "api.anthropic.com", `MY_TOKEN=\S+`, "openai", "cloudflare", "huggingface"} {
		if !strings.Contains(cfg, keep) {
			t.Errorf("config after upgrade lost or lacks %q:\n%s", keep, cfg)
		}
	}
	for _, added := range []string{"- jwt", "- url_password", "- secret_value"} {
		if strings.Count(cfg, added) != 1 || !strings.Contains(out, added[2:]) {
			t.Errorf("want %q once in the config and named in the output:\n%s\n%s", added, cfg, out)
		}
	}
	if strings.Count(cfg, "- openai") > 1 {
		t.Errorf("presets duplicated:\n%s", cfg)
	}

	if status, _, _ := presetCheck(t, bin, home); status != "ok" {
		t.Errorf("doctor after upgrade: %s", status)
	}
	before := readFile(t, filepath.Join(home, ".aigate/config.yaml"))
	out, err = initUpgrade(t, bin, home)
	if err != nil || !strings.Contains(out, "already up to date") {
		t.Errorf("second upgrade should be a no-op: %v\n%s", err, out)
	}
	if after := readFile(t, filepath.Join(home, ".aigate/config.yaml")); after != before {
		t.Error("a no-op upgrade must not rewrite the config")
	}
}

func TestInitUpgrade_WithoutConfigPointsToInit(t *testing.T) {
	bin := buildBinary(t)
	out, err := initUpgrade(t, bin, t.TempDir())
	if err == nil || !strings.Contains(out, "aigate init") {
		t.Errorf("want an error pointing to aigate init, got %v\n%s", err, out)
	}
}

// TestInitUpgrade_ReplacesOnlyAigatesOwnOldPattern: a config written by 1.3.0
// carries aigate's catch-all pattern. Nothing but `init --upgrade` removes it,
// and a pattern the user wrote or edited stays.
func TestInitUpgrade_ReplacesOnlyAigatesOwnOldPattern(t *testing.T) {
	const old = `(?:api_?key|secret|password|passwd|token|credential)\s*[=:]\s*\S+`
	const own = `(?:api_?key|secret|pin)\s*[=:]\s*\S+`
	bin := buildBinary(t)
	home := cliHome(t, "group: ai-agents\nuser: ai-runner\nmask_stdout:\n  presets: [openai, jwt, url_password, secret_value]\n"+
		"  patterns:\n    - regex: '"+old+"'\n      show_prefix: 0\n      case_insensitive: true\n"+
		"    - regex: '"+own+"'\n      show_prefix: 0\n      case_insensitive: true\n")
	path := filepath.Join(home, ".aigate/config.yaml")
	before := readFile(t, path)

	if status, _, fix := presetCheck(t, bin, home); status != "warn" || fix != "aigate init --upgrade" {
		t.Errorf("doctor before: %s / %s", status, fix)
	}
	cmd := exec.Command(bin, "status")
	cmd.Env = append(os.Environ(), "HOME="+home)
	_, _ = cmd.CombinedOutput()
	if readFile(t, path) != before {
		t.Fatal("doctor or status changed the config")
	}

	out, err := initUpgrade(t, bin, home)
	if err != nil || !strings.Contains(out, "secret_value does its job") {
		t.Fatalf("init --upgrade: %v\n%s", err, out)
	}
	cfg := readFile(t, path)
	if strings.Contains(cfg, "|credential)") || !strings.Contains(cfg, "|pin)") {
		t.Errorf("want only aigate's own pattern gone:\n%s", cfg)
	}
	if status, _, _ := presetCheck(t, bin, home); status != "ok" {
		t.Errorf("doctor after: %s", status)
	}
}

// TestInitUpgrade_NotesOldPatternNextToNewPresets: someone who added the new
// presets by hand hears why code is still being hidden.
func TestInitUpgrade_NotesOldPatternNextToNewPresets(t *testing.T) {
	bin := buildBinary(t)
	home := cliHome(t, "group: ai-agents\nuser: ai-runner\n")
	if out, err := initUpgrade(t, bin, home); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	path := filepath.Join(home, ".aigate/config.yaml")
	cfg := strings.Replace(readFile(t, path), "patterns: []", "patterns:\n        - regex: '(?:api_?key|secret|password|passwd|token|credential)\\s*[=:]\\s*\\S+'\n          case_insensitive: true", 1)
	if !strings.Contains(cfg, "credential") {
		t.Fatalf("could not add the old pattern to:\n%s", cfg)
	}
	if err := os.WriteFile(path, []byte(cfg), 0o644); err != nil {
		t.Fatal(err)
	}
	if status, detail, fix := presetCheck(t, bin, home); status != "note" || !strings.Contains(detail, "getToken()") || fix != "aigate init --upgrade" {
		t.Errorf("doctor: %s / %s / %s", status, detail, fix)
	}
}
