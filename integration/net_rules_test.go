//go:build !windows

package integration

import (
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

// hostsAfter runs aigate on a config with these hosts and says which are left.
func hostsAfter(t *testing.T, bin string, hosts []string, args ...string) (left []string, out string, err error) {
	t.Helper()
	home := cliHome(t, "allow_net: ["+strings.Join(hosts, ", ")+"]\n")
	out, err = aigateIn(t, bin, home, home, args...)
	data, readErr := os.ReadFile(filepath.Join(home, ".aigate", "config.yaml"))
	if readErr != nil {
		t.Fatal(readErr)
	}
	var cfg struct {
		AllowNet []string `yaml:"allow_net"`
	}
	if err := yaml.Unmarshal(data, &cfg); err != nil {
		t.Fatal(err)
	}
	return cfg.AllowNet, out, err
}

// TestNetRules_AllowAddsDenyRemoves: an empty list means the whole network, so
// no command may empty it, and none may start one by the name of "allow".
func TestNetRules_AllowAddsDenyRemoves(t *testing.T) {
	bin := buildBinary(t)
	ab := []string{"a.example", "b.example"}
	for name, tc := range map[string]struct {
		have, args, want []string
		fails            bool
		says             string
	}{
		"allow adds":                  {ab[:1], []string{"allow", "net", "b.example"}, ab, false, "a.example, b.example"},
		"allow one that is there":     {ab, []string{"allow", "net", "a.example"}, ab, false, "a.example, b.example"},
		"allow the only one":          {ab[:1], []string{"allow", "net", "a.example"}, ab[:1], false, "a.example"},
		"allow without a list":        {nil, []string{"allow", "net", "a.example"}, nil, false, "whole network"},
		"allow any":                   {ab, []string{"allow", "net", "*"}, ab, true, "can't be a host"},
		"allow an empty name":         {ab, []string{"allow", "net", "c.example", ""}, ab, true, "can't be a host"},
		"allow an address":            {ab[:1], []string{"allow", "net", "https://b.example/x"}, ab[:1], true, "can't be a host"},
		"except for no host":          {nil, []string{"deny", "net", "--except", "a b"}, nil, true, "can't be a host"},
		"deny the last real one":      {[]string{"a.example", "'*'"}, []string{"deny", "net", "a.example"}, []string{"a.example", "*"}, true, "~/.aigate/config.yaml"},
		"deny what can't be one":      {[]string{"a.example", "'*'"}, []string{"deny", "net", "*"}, ab[:1], false, "a.example"},
		"allow nothing":               {ab, []string{"allow", "net"}, ab, true, "usage"},
		"deny removes":                {ab, []string{"deny", "net", "a.example"}, ab[1:], false, "b.example"},
		"deny one that isn't there":   {ab, []string{"deny", "net", "c.example"}, ab, false, "a.example, b.example"},
		"deny the last":               {ab[:1], []string{"deny", "net", "a.example"}, ab[:1], true, "`allow_net: []` in ~/.aigate/config.yaml"},
		"deny all at once":            {ab, []string{"deny", "net", "b.example", "a.example"}, ab, true, "whole network"},
		"deny without a list":         {nil, []string{"deny", "net", "a.example"}, nil, true, "--except"},
		"deny nothing":                {ab, []string{"deny", "net"}, ab, true, "usage"},
		"deny, only trying":           {ab, []string{"deny", "net", "--dry-run", "a.example"}, ab, false, "dry-run"},
		"except starts a list":        {nil, []string{"deny", "net", "--except", "a.example"}, ab[:1], false, "a.example"},
		"except adds to the list":     {ab[:1], []string{"deny", "net", "--except", "b.example"}, ab, false, "a.example, b.example"},
		"except, only trying":         {nil, []string{"deny", "net", "--dry-run", "--except", "a.example"}, nil, false, "dry-run"},
		"except for one, then a host": {nil, []string{"deny", "net", "--except", "a.example", "b.example"}, nil, true, "--except before each"},
		"a host, then except":         {ab, []string{"deny", "net", "a.example", "--except", "b.example"}, ab, true, "--except before each"},
	} {
		t.Run(name, func(t *testing.T) {
			got, out, err := hostsAfter(t, bin, tc.have, tc.args...)
			if !slices.Equal(got, tc.want) {
				t.Errorf("list is %q, want %q\n%s", got, tc.want, out)
			}
			if (err != nil) != tc.fails {
				t.Errorf("failed: %v, want %v\n%s", err, tc.fails, out)
			}
			mustContain(t, out, tc.says)
		})
	}
}

// Your own `allow net` is your yes for a host in a project's list, and the
// command that explain names must work.
func TestNetRules_InAProject(t *testing.T) {
	if runtime.GOOS == "darwin" {
		t.Skip("with hosts in allow_net no session starts on a Mac")
	}
	bin := buildBinary(t)
	explain := func(home, work string) string {
		out, _ := aigateIn(t, bin, home, work, "explain", "--", "curl", "https://b.example/x")
		return out
	}
	home, work := projectHome(t, "allow_net: [a.example]\nallowed_paths: [~/.cache]\n", "allow_net: [b.example]\n")
	mustContain(t, explain(home, work), "waits for your yes", "aigate allow project")
	if out, err := aigateIn(t, bin, home, work, "allow", "net", "b.example"); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	status, _ := aigateIn(t, bin, home, work, "status")
	if strings.Contains(status, "Left out") {
		t.Errorf("asks again for a host you allowed:\n%s", status)
	}
	// Taken back, it waits again.
	if out, err := aigateIn(t, bin, home, work, "deny", "net", "b.example"); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	status, _ = aigateIn(t, bin, home, work, "status")
	mustContain(t, status, "Left out until you say yes", "connect to b.example")

	// Only the project has a list: your own config can't add to it.
	home, work = projectHome(t, "allow_net: []\nallowed_paths: [~/.cache]\n", "allow_net: [a.example]\n")
	out := explain(home, work)
	mustContain(t, out, "b.example is not in allow_net", "this folder's .aigate.yaml")
	if strings.Contains(out, "aigate allow net") {
		t.Errorf("names a command that changes nothing:\n%s", out)
	}
}
