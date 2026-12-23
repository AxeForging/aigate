package testhome

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestMain(m *testing.M) { os.Exit(Main(m, nil)) }

func TestMain_GivesAThrowawayHome(t *testing.T) {
	home, err := os.UserHomeDir()
	if err != nil || !strings.HasPrefix(filepath.Base(home), "aigate-test-home-") {
		t.Errorf("tests run with home %q (%v)", home, err)
	}
}

func TestDropEnv_KeepsOnlyWhatTestsNeed(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("keeps everything there")
	}
	for _, name := range []string{"MADE_UP_TOKEN", "CLAUDE_CONFIG_DIR", "GOPRIVATE"} {
		t.Setenv(name, "made-up")
	}
	path := os.Getenv("PATH")
	DropEnv()
	for _, name := range []string{"MADE_UP_TOKEN", "CLAUDE_CONFIG_DIR", "GOPRIVATE"} {
		if _, set := os.LookupEnv(name); set {
			t.Errorf("%s is still set", name)
		}
	}
	if os.Getenv("PATH") != path {
		t.Error("PATH is gone")
	}
}
