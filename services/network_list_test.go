package services

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/AxeForging/aigate/domain"
)

func hostProfile(hosts []string, files ...string) domain.SandboxProfile {
	return domain.SandboxProfile{Config: domain.Config{AllowNet: hosts}, AllowNetFiles: files}
}

func TestHostListRefusal(t *testing.T) {
	const global, project = "~/.aigate/config.yaml", "this folder's .aigate.yaml"
	for _, tc := range []struct {
		name, goos string
		profile    domain.SandboxProfile
		want       []string // nil: the session may start
	}{
		{"mac, no list", "darwin", hostProfile(nil), nil},
		{"mac, empty list", "darwin", hostProfile([]string{}), nil},
		{"mac, global list", "darwin", hostProfile([]string{"a.example"}, global), []string{"hosts in " + global + ".", "`allow_net: []` in " + global + "."}},
		{"mac, project list", "darwin", hostProfile([]string{"a.example"}, project), []string{"hosts in " + project + "."}},
		{"mac, both", "darwin", hostProfile([]string{"a.example"}, global, project), []string{global + " and " + project, global + " and in " + project}},
		{"mac, unknown origin", "darwin", hostProfile([]string{"a.example"}), []string{"allow_net has hosts.", "in your config"}},
		{"mac, only a port", "darwin", hostProfile([]string{"localhost:3000"}), []string{"can't start"}},
		{"mac, wildcard", "darwin", hostProfile([]string{"*:443"}), []string{"can't start"}},
		{"mac, blank entry", "darwin", hostProfile([]string{""}), []string{"can't start"}},
		{"linux enforces it", "linux", hostProfile([]string{"a.example"}, global), nil},
		{"windows has its own switch", "windows", hostProfile([]string{"a.example"}, global), nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := HostListRefusal(tc.goos, tc.profile)
			if (err != nil) != (tc.want != nil) {
				t.Fatalf("got %v, want refusal: %v", err, tc.want != nil)
			}
			for _, w := range tc.want {
				if !strings.Contains(err.Error(), w) {
					t.Errorf("missing %q in:\n%v", w, err)
				}
			}

			checks := NetworkChecks(tc.goos, tc.profile)
			if tc.goos != "darwin" {
				if len(checks) != 0 {
					t.Errorf("doctor on %s: %+v", tc.goos, checks)
				}
				return
			}
			if blocked := DoctorVerdict(checks) == VerdictBlocked; blocked != (err != nil) {
				t.Errorf("doctor blocked: %v, run refused: %v", blocked, err != nil)
			}
			if err != nil && !strings.Contains(checks[0].Fix, "allow_net: []") {
				t.Errorf("doctor gives no way out: %+v", checks[0])
			}
		})
	}
}

func TestAllowNetFiles_NamesWhereHostsComeFrom(t *testing.T) {
	setHome(t, t.TempDir())
	with, without := &domain.Config{AllowNet: []string{"a.example"}}, &domain.Config{}
	const project = "this folder's .aigate.yaml"
	svc := NewConfigService()
	path, _ := svc.GlobalConfigPath()
	global := TildePath(path)
	for _, tc := range []struct {
		global, project *domain.Config
		want            []string
	}{
		{without, nil, nil},
		{with, nil, []string{global}},
		{without, with, []string{project}},
		{with, without, []string{global}},
		{with, with, []string{global, project}},
	} {
		if got := svc.AllowNetFiles(tc.global, tc.project); !slices.Equal(got, tc.want) {
			t.Errorf("got %q, want %q", got, tc.want)
		}
	}
}

func TestDefaultConfigFor_StartsOnEverySystem(t *testing.T) {
	svc := NewConfigService()
	for _, goos := range []string{"linux", "darwin", "windows"} {
		cfg := svc.DefaultConfigFor(goos)
		if err := HostListRefusal(goos, domain.SandboxProfile{Config: *cfg}); err != nil {
			t.Errorf("%s: the default config is refused: %v", goos, err)
		}
		if goos != "darwin" && len(cfg.AllowNet) == 0 {
			t.Errorf("%s: the default config lost its hosts", goos)
		}
		if len(cfg.DenyRead) == 0 || len(cfg.DenyExec) == 0 || len(cfg.AllowedPaths) == 0 || len(cfg.MaskStdout.Presets) == 0 {
			t.Errorf("%s: another default is missing: %+v", goos, cfg)
		}
	}
}

func TestNoteOpenNetwork(t *testing.T) {
	const open, hosts = "group: g\nallow_net: []\nallowed_paths: []\n", "group: g\nallow_net:\n    - a.example\n"
	if got := string(noteOpenNetwork("darwin", []byte(open))); !strings.Contains(got, "\n# Empty: sessions have the whole network.") || strings.Count(got, "allow_net: []") != 1 {
		t.Errorf("no note above the empty list:\n%s", got)
	}
	for goos, in := range map[string]string{"linux": open, "windows": open, "darwin": hosts} {
		if got := string(noteOpenNetwork(goos, []byte(in))); got != in {
			t.Errorf("%s changed:\n%s", goos, got)
		}
	}
}

func TestSaveGlobal_KeepsConfigReadable(t *testing.T) {
	setHome(t, t.TempDir())
	svc := NewConfigService()
	path, _ := svc.GlobalConfigPath()
	cfg := svc.DefaultConfigFor("darwin")
	for range 2 { // saving again must not pile up notes
		if err := svc.SaveGlobal(cfg); err != nil {
			t.Fatal(err)
		}
		data, _ := os.ReadFile(filepath.Clean(path))
		if err := os.WriteFile(path, noteOpenNetwork("darwin", data), 0o600); err != nil {
			t.Fatal(err)
		}
		var err error
		if cfg, err = svc.LoadGlobal(); err != nil || len(cfg.AllowNet) != 0 || len(cfg.DenyRead) == 0 {
			t.Fatalf("reading it back: %+v, %v", cfg, err)
		}
	}
}

func TestExplainHostList(t *testing.T) {
	list := hostProfile([]string{"a.example"}, "~/.aigate/config.yaml")
	allowed := Explanation{}.set(AccessAllowed, LayerSandbox, "", "no rule blocks this command", "")
	denied := Explanation{}.set(AccessBlocked, LayerRule, "deny_exec curl", "curl is in deny_exec", "aigate allow exec curl")
	otherHost := Explanation{}.set(AccessBlocked, LayerSandbox, "allow_net", "b.example is not in allow_net", "aigate allow net b.example")
	if e := ExplainHostList("darwin", list, allowed); e.Allowed || !strings.Contains(e.Fix, "allow_net: []") {
		t.Errorf("a command that can't start is explained as %+v", e)
	}
	if e := ExplainHostList("darwin", list, otherHost); !strings.Contains(e.Fix, "allow_net: []") {
		t.Errorf("adding a host doesn't help on a Mac: %+v", e)
	}
	if e := ExplainHostList("darwin", list, denied); e.Rule != denied.Rule {
		t.Errorf("deny_exec must keep its reason: %+v", e)
	}
	if e := ExplainHostList("linux", list, allowed); !e.Allowed {
		t.Errorf("linux: %+v", e)
	}
	if e := ExplainHostList("darwin", hostProfile(nil), allowed); !e.Allowed {
		t.Errorf("no list: %+v", e)
	}
}

func TestHostListWarning(t *testing.T) {
	with := &domain.Config{AllowNet: []string{"a.example"}}
	if HostListWarning("darwin", with) == "" || HostListWarning("darwin", &domain.Config{}) != "" || HostListWarning("linux", with) != "" {
		t.Error("want a warning on macOS with hosts, and only there")
	}
}
