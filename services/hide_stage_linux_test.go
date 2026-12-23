package services

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The last setup step goes on only when the home folder isn't aside any more.
func TestNothingAt(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "home")
	if err := nothingAt(dir); err != nil {
		t.Errorf("no folder: %v", err)
	}
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := nothingAt(dir); err != nil {
		t.Errorf("empty: %v", err)
	}
	if err := os.WriteFile(filepath.Join(dir, ".hidden"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := nothingAt(dir); err == nil || !strings.Contains(err.Error(), dir) {
		t.Errorf("one file in it: got %v, want an error that names the folder", err)
	}
}
