package integration

import (
	"fmt"
	"os"
	"runtime"
	"testing"

	"github.com/AxeForging/aigate/internal/testhome"
)

// This suite drives sh scripts and the Linux/macOS sandboxes, and points
// aigate at a throwaway $HOME (which Windows ignores: it reads USERPROFILE).
// The Windows sandbox is tested in services/platform_windows_test.go.
func TestMain(m *testing.M) {
	if runtime.GOOS == "windows" {
		fmt.Println("skipped on Windows: unix-only suite")
		os.Exit(0)
	}
	// Also CLAUDE_CONFIG_DIR: it names the developer's real settings, which the
	// judge install tests would edit.
	os.Exit(testhome.Main(m, nil))
}
