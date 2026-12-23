package services

import (
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"slices"
	"strings"
	"testing"

	"github.com/AxeForging/aigate/domain"
)

func putFile(t *testing.T, path, content string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
}

// projectIn writes yaml as the .aigate.yaml of ~/proj and reads it back.
func projectIn(t *testing.T, global *domain.Config, yaml string) (*ProjectRules, string) {
	t.Helper()
	home := CanonicalPath(t.TempDir())
	setHome(t, home)
	work := filepath.Join(home, "proj")
	for _, d := range []string{work, home + "/.cache/sub", home + "/notes"} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	putFile(t, filepath.Join(work, ".aigate.yaml"), yaml)
	r, err := NewConfigService().ProjectRules(global, work, "")
	if err != nil {
		t.Fatal(err)
	}
	return r, home
}

func TestProjectRules_WhatOpensMore(t *testing.T) {
	scoped := &domain.Config{
		AllowedPaths: []string{"~/.cache"}, AllowNet: []string{"a.example"},
		ResourceLimits: domain.ResourceLimits{MaxMemory: "4G", MaxCPUPercent: 80, MaxPIDs: 100},
	}
	open := &domain.Config{}
	outsideHome := "[/opt]"
	if runtime.GOOS == "windows" {
		outsideHome = `['C:\opt']`
	}
	for _, tc := range []struct {
		name, yaml string
		global     *domain.Config
		waiting    int
	}{
		{"only stricter rules", "deny_read: [x]\ndeny_exec: [y]\nmask_stdout: {presets: [openai], patterns: [{regex: z}]}", scoped, 0},
		{"folder", "allowed_paths: [~/notes]", scoped, 1},
		{"folder that isn't there yet", "allowed_paths: [~/later]", scoped, 1},
		{"same folder twice", "allowed_paths: [~/notes, ../notes]", scoped, 1},
		{"folder of yours", "allowed_paths: [~/.cache]", scoped, 0},
		{"inside a folder of yours", "allowed_paths: [~/.cache/sub]", scoped, 0},
		{"above a folder of yours", "allowed_paths: [~/]", scoped, 1},
		{"name that only starts the same", "allowed_paths: [~/.cache2]", scoped, 1},
		{"in the project", "allowed_paths: [., ./x, x/../y]", scoped, 0},
		{"above the project", "allowed_paths: [..]", scoped, 1},
		{"pattern", "allowed_paths: ['~/n*']", scoped, 1},
		{"pattern without a match", "allowed_paths: ['~/z*']", scoped, 0},
		{"outside home, your scope off", "allowed_paths: " + outsideHome, open, 1},
		{"host", "allow_net: [b.example]", scoped, 1},
		{"host of yours", "allow_net: [a.example]", scoped, 0},
		{"host, your network open", "allow_net: [b.example]", open, 0},
		{"higher limits", "resource_limits: {max_memory: 4097M, max_cpu_percent: 81, max_pids: 101}", scoped, 3},
		{"lower limits", "resource_limits: {max_memory: 4095M, max_cpu_percent: 79, max_pids: 99}", scoped, 0},
		{"same limits", "resource_limits: {max_memory: 4096M, max_cpu_percent: 80, max_pids: 100}", scoped, 0},
		{"limit that can't be read", "resource_limits: {max_memory: lots}", scoped, 1},
		{"the same limit, not a size", "resource_limits: {max_memory: lots}", &domain.Config{ResourceLimits: domain.ResourceLimits{MaxMemory: "lots"}}, 0},
		{"limit where you have none", "resource_limits: {max_memory: 64G}", open, 0},
		{"keys without effect", "group: x\nuser: y\nwindows_allow_network: true\nnot_yet_known: 1", scoped, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r, _ := projectIn(t, tc.global, tc.yaml)
			if len(r.Waiting) != tc.waiting || len(r.Allowed) != 0 {
				t.Errorf("waiting %q, allowed %q, want %d waiting", Texts(r.Waiting), Texts(r.Allowed), tc.waiting)
			}
			if tc.waiting == 0 {
				return
			}
			merged := NewConfigService().Merge(tc.global, r.Config)
			for _, o := range r.Waiting {
				if slices.Contains(merged.AllowedPaths, o.Target) || slices.Contains(merged.AllowNet, o.Target) {
					t.Errorf("%s applies without a yes", o.Text())
				}
			}
			if merged.ResourceLimits != tc.global.ResourceLimits {
				t.Errorf("limits are %+v", merged.ResourceLimits)
			}
		})
	}
}

// With scope off, any allowed_paths turns it on. That part of a project's list
// is stricter, so it stays when the folders in it wait.
func TestProjectRules_ScopeTurnedOnStaysOn(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("scope is always on there")
	}
	r, home := projectIn(t, &domain.Config{}, "allowed_paths: [/opt]")
	if !slices.Equal(r.Config.AllowedPaths, []string{home + "/proj"}) || len(r.Waiting) != 1 {
		t.Errorf("allowed_paths %q, waiting %q", r.Config.AllowedPaths, Texts(r.Waiting))
	}
	r, home = projectIn(t, &domain.Config{}, "allowed_paths: [/opt, ~/notes]")
	if !slices.Equal(r.Config.AllowedPaths, []string{home + "/notes"}) {
		t.Errorf("allowed_paths %q", r.Config.AllowedPaths)
	}
}

// Paths are read as patterns later on, so in such a folder they could match
// another one.
func TestProjectRules_FolderNamedLikeAPattern(t *testing.T) {
	_, home := projectIn(t, &domain.Config{}, "")
	work := filepath.Join(home, "app[1]")
	if err := os.Mkdir(work, 0o755); err != nil {
		t.Fatal(err)
	}
	for yaml, refused := range map[string]bool{"allowed_paths: [./x]": true, "deny_read: [x]": false} {
		putFile(t, filepath.Join(work, ".aigate.yaml"), yaml)
		if _, err := NewConfigService().ProjectRules(&domain.Config{}, work, ""); (err != nil) != refused {
			t.Errorf("%s: %v, want refused: %v", yaml, err, refused)
		}
	}
}

func TestProjectRules_YesToALimitCoversLower(t *testing.T) {
	global := &domain.Config{ResourceLimits: domain.ResourceLimits{MaxMemory: "4G"}}
	r, home := projectIn(t, global, "resource_limits: {max_memory: 8G}")
	if err := r.SayYes(); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		limit   string
		waiting int
	}{{"8G", 0}, {"6G", 0}, {"9G", 1}} {
		putFile(t, home+"/proj/.aigate.yaml", "resource_limits: {max_memory: "+tc.limit+"}")
		if r, err := NewConfigService().ProjectRules(global, home+"/proj", ""); err != nil || len(r.Waiting) != tc.waiting {
			t.Errorf("%s: waiting %q (%v), want %d", tc.limit, Texts(r.Waiting), err, tc.waiting)
		}
	}
}

func TestProjectRules_DamagedYesCountsAsNone(t *testing.T) {
	global := &domain.Config{AllowedPaths: []string{"~/.cache"}}
	r, home := projectIn(t, global, "allowed_paths: [~/notes]")
	if err := r.SayYes(); err != nil {
		t.Fatal(err)
	}
	again := func() int {
		t.Helper()
		r, err := NewConfigService().ProjectRules(global, home+"/proj", "")
		if err != nil {
			t.Fatal(err)
		}
		return len(r.Waiting)
	}
	if again() != 0 {
		t.Fatal("the yes isn't remembered")
	}
	good, err := os.ReadFile(r.yes.path)
	if err != nil {
		t.Fatal(err)
	}
	for name, content := range map[string]string{
		"cut short":            string(good[:len(good)/2]),
		"empty":                "",
		"for another folder":   strings.Replace(string(good), "proj", "other", 1),
		"nothing recognizable": `{"dir": 3, "allowed": "all"}`,
	} {
		putFile(t, r.yes.path, content)
		if again() != 1 {
			t.Errorf("%s: taken as a yes", name)
		}
	}
}

// TestProjectRules_EveryKeyIsDecided: a new config key must be put in one of
// these groups before a project file can set it.
func TestProjectRules_EveryKeyIsDecided(t *testing.T) {
	decided := map[string]string{
		"deny_read": "stricter", "deny_exec": "stricter", "mask_stdout": "stricter",
		"allowed_paths": "asks", "allow_net": "asks", "resource_limits": "asks",
		"default_identity": "refused", "identities": "refused", "identity_bindings": "refused", "judge": "refused",
		"group": "ignored", "user": "ignored", "windows_allow_network": "ignored",
	}
	limits := map[string]bool{openMemory: true, openCPU: true, openPIDs: true}
	keys := func(v any) (out []string) {
		for _, f := range reflect.VisibleFields(reflect.TypeOf(v)) {
			if name, _, _ := strings.Cut(f.Tag.Get("yaml"), ","); name != "-" { // no key: set by aigate
				out = append(out, name)
			}
		}
		return out
	}
	for _, key := range keys(domain.Config{}) {
		if decided[key] == "" {
			t.Errorf("nobody decided what a project's %q may do", key)
		}
	}
	for _, key := range keys(domain.ResourceLimits{}) {
		if !limits[key] {
			t.Errorf("a project's limit %q isn't compared with the person's", key)
		}
	}
	// Ignored means ignored.
	global := &domain.Config{Group: "g", User: "u"}
	merged := NewConfigService().Merge(global, &domain.Config{
		Group: "x", User: "x", WindowsAllowNetwork: true,
		Judge: domain.JudgeConfig{Enabled: true}, DefaultIdentity: "x",
	})
	if !reflect.DeepEqual(merged, global) {
		t.Errorf("a project changed %+v", merged)
	}
}

func TestSafeText(t *testing.T) {
	for in, want := range map[string]string{
		"~/notes and Größe 日本": "~/notes and Größe 日本",
		"a\x1b[2Jb\r\n":        `a\x1b[2Jb\r\n`,
		"a\u202eb\u200b\u00a0": `a\u202eb\u200b\u00a0`,
		"bad\xffbyte":          `bad\xffbyte`,
	} {
		if got := SafeText(in); got != want {
			t.Errorf("SafeText(%q) = %s, want %s", in, got, want)
		}
	}
}

func TestShellArg_QuotesWhatAShellWouldRead(t *testing.T) {
	for in, want := range map[string]string{
		"~/notes/a-b_c.txt": "~/notes/a-b_c.txt", "kubectl delete": "'kubectl delete'", "a;b": "'a;b'", "`x`": "'`x`'", "": "''", "it's": `'it'\''s'`,
	} {
		if got := shellArg(in); got != want {
			t.Errorf("shellArg(%q) = %s, want %s", in, got, want)
		}
	}
}
