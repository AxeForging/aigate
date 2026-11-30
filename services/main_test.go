package services

import (
	"os"
	"testing"

	"github.com/AxeForging/aigate/internal/testhome"
)

// TestMain lets this test binary stand in for aigate inside sandboxes that
// tests start: the sandbox's last step re-runs the binary as
// `<binary> __sandbox-exec -- CMD`, which must exec CMD, not the tests.
func TestMain(m *testing.M) {
	if len(os.Args) > 1 && os.Args[1] == SandboxExecArg {
		os.Exit(SandboxExec(os.Args[2:]))
	}
	// Stand-in programs for sandbox tests to start (platform_windows_test.go).
	if len(os.Args) > 1 && testTool != nil {
		testTool(os.Args[1:])
	}
	os.Exit(testhome.Main(m, afterTests))
}

// Set by the Windows tests: their stand-in programs, and what removes the
// AppContainer profiles they made.
var (
	testTool   func(args []string)
	afterTests func()
)

func setHome(t *testing.T, dir string) { testhome.Set(t, dir) }
