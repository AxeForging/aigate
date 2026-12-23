package integration

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestConfigValues_AreOnlyNames: a rule may name a file or command with any
// character in it. Every sandbox hides exactly that file and does nothing else.
func TestConfigValues_AreOnlyNames(t *testing.T) {
	forEachMode(t, func(t *testing.T, bin string, env []string, work string) {
		const odd = `x'"$(touch made)`
		writeTree(t, work, 0o644, map[string]string{
			odd: "CANARY_ODD\n",
			".aigate.yaml": `deny_read: ["x'\"$(touch made)"]
deny_exec: ["y'; touch made; '", "z\"$(touch made) sub"]
`,
		})
		out, err := runSandboxedCmd(t, bin, env, work, "sh", "-c", `cat x*; cat .env; echo STARTED`)
		if err != nil || !strings.Contains(out, "STARTED") {
			t.Fatalf("run: %v\n%s", err, out)
		}
		refuteLeak(t, out, "CANARY_ODD", "CANARY_SECRET_ENV")
		if _, err := os.Stat(filepath.Join(work, "made")); err == nil {
			t.Error("a rule's text was run")
		}
	})
}
