package integration

import (
	"fmt"
	"os"
	"runtime"
	"testing"
)

// This suite drives sh scripts and the Linux/macOS sandboxes, and points
// aigate at a throwaway $HOME (which Windows ignores: it reads USERPROFILE).
// The Windows sandbox is tested in services/platform_windows_test.go.
func TestMain(m *testing.M) {
	if runtime.GOOS == "windows" {
		fmt.Println("skipped on Windows: unix-only suite")
		os.Exit(0)
	}
	// Run from a Claude Code session, this names the developer's real settings,
	// and the judge install tests would edit them.
	_ = os.Unsetenv("CLAUDE_CONFIG_DIR")
	os.Exit(m.Run())
}
