package integration

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// onMac skips elsewhere: only macOS can't limit the network to a list of
// hosts. The decision itself is unit-tested on every system.
func onMac(t *testing.T) string {
	t.Helper()
	if runtime.GOOS != "darwin" {
		t.Skip("macOS only")
	}
	skipWithoutSandbox(t)
	return buildBinary(t)
}

// TestMacNetwork_InitConfigStarts: a session starts with the config
// `aigate init` writes, and init and the session say the network is open.
func TestMacNetwork_InitConfigStarts(t *testing.T) {
	bin := onMac(t)
	home, work := t.TempDir(), t.TempDir()
	out, err := aigateIn(t, bin, home, work, "init")
	if err != nil || !strings.Contains(out, "Network: open") {
		t.Fatalf("init: %v\n%s", err, out)
	}
	cfg, err := os.ReadFile(filepath.Join(home, ".aigate", "config.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	mustContain(t, string(cfg), "# Empty: sessions have the whole network.", "\nallow_net: []\n")
	out, err = aigateIn(t, bin, home, work, "run", "--", "/bin/echo", "it-started")
	if err != nil {
		t.Fatalf("run: %v\n%s", err, out)
	}
	mustContain(t, out, "it-started", "[aigate] network: all of it")
}

// TestMacNetwork_ListStopsTheSession: hosts from any config file stop the
// session before anything runs, and doctor says the same.
func TestMacNetwork_ListStopsTheSession(t *testing.T) {
	bin := onMac(t)
	const judge = "judge:\n  enabled: true\n  chain: [rules]\n"
	const list = "allow_net: [api.example.com]\n"
	const inGlobal, inProject = "config.yaml", "this folder's .aigate.yaml"
	for _, tc := range []struct {
		name, global, project string
		args                  []string
		from                  []string // empty: starts
	}{
		{"global", list, "", nil, []string{inGlobal}},
		{"project", "allow_net: []\n", list, nil, []string{inProject}},
		{"both", list, list, nil, []string{inGlobal, inProject}},
		{"port entry", "allow_net: [\"localhost:3000\"]\n", "", nil, []string{inGlobal}},
		{"with an identity", identityCLIConfig + list, "", []string{"--identity", "work"}, []string{inGlobal}},
		{"with the judge", judge + list, "", nil, []string{inGlobal}},
		{"empty", "allow_net: []\n", "", nil, nil},
		{"absent", "deny_exec: [curl]\n", "deny_read: [x.txt]\n", nil, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			home := cliHome(t, tc.global)
			work := filepath.Join(home, "oss")
			if tc.project != "" {
				writeTree(t, work, 0o644, map[string]string{".aigate.yaml": tc.project})
			}
			args := append([]string{"run"}, tc.args...)
			out, err := aigateIn(t, bin, home, work, append(args, "--", "/usr/bin/touch", "ran")...)
			_, statErr := os.Stat(filepath.Join(work, "ran"))
			var exit *exec.ExitError
			doctor, docErr := aigateIn(t, bin, home, work, "doctor", "--offline")
			if len(tc.from) == 0 {
				if err != nil || statErr != nil {
					t.Errorf("did not start: %v\n%s", err, out)
				}
				if docErr != nil {
					t.Errorf("doctor: %v\n%s", docErr, doctor)
				}
				return
			}
			if !errors.As(err, &exit) || exit.ExitCode() == 0 || statErr == nil {
				t.Fatalf("started: %v, file made: %v\n%s", err, statErr == nil, out)
			}
			mustContain(t, out, append(tc.from, "can't start", "allow_net: []")...)
			if docErr == nil {
				t.Error("doctor doesn't report it as blocking")
			}
			mustContain(t, doctor, append(tc.from, "sessions won't start", "allow_net: []")...)
		})
	}
}

func TestMacNetwork_AddingHostsWarns(t *testing.T) {
	bin := onMac(t)
	home := cliHome(t, "allow_net: []\n")
	out, err := aigateIn(t, bin, home, home, "deny", "net", "--except", "api.example.com")
	if err != nil {
		t.Fatalf("deny net: %v\n%s", err, out)
	}
	mustContain(t, out, "No session starts on this Mac")
}
