package actions

import (
	"os"
	"strings"
	"testing"

	"github.com/AxeForging/aigate/internal/testhome"
	"github.com/AxeForging/aigate/services"
)

func TestSetWindowsNetwork(t *testing.T) {
	testhome.Set(t, t.TempDir())
	svc := services.NewConfigService()
	a := NewSetupAction(nil, svc)

	// No config yet: setup writes the defaults with the network on.
	msg, err := a.setWindowsNetwork(true)
	if err != nil || strings.HasPrefix(msg, "Already") {
		t.Fatalf("first run: %q, %v", msg, err)
	}
	cfg, err := svc.LoadGlobal()
	if err != nil || !cfg.WindowsAllowNetwork || len(cfg.DenyRead) == 0 {
		t.Fatalf("config after setup: %+v, %v", cfg, err)
	}

	// Idempotent: a second run says so and leaves the file alone.
	path, _ := svc.GlobalConfigPath()
	before, _ := os.ReadFile(path)
	if msg, _ = a.setWindowsNetwork(true); !strings.HasPrefix(msg, "Already set.") {
		t.Fatalf("second run: %q", msg)
	}
	if after, _ := os.ReadFile(path); string(after) != string(before) {
		t.Fatal("second run changed the config")
	}

	// --no-network turns it off and keeps the user's other rules.
	cfg.DenyRead = append(cfg.DenyRead, "mine.txt")
	if err := svc.SaveGlobal(cfg); err != nil {
		t.Fatal(err)
	}
	if _, err := a.setWindowsNetwork(false); err != nil {
		t.Fatal(err)
	}
	cfg, _ = svc.LoadGlobal()
	if cfg.WindowsAllowNetwork || cfg.DenyRead[len(cfg.DenyRead)-1] != "mine.txt" {
		t.Fatalf("after --no-network: %+v", cfg)
	}
}
