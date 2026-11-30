package services

import (
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	"github.com/AxeForging/aigate/domain"
)

// Platform abstracts OS-level sandbox operations.
type Platform interface {
	Name() string
	CreateGroup(name string) error
	CreateUser(name, group string) error
	DeleteGroup(name string) error
	DeleteUser(name string) error
	GroupExists(name string) (bool, error)
	UserExists(name string) (bool, error)
	SetFileACLDeny(group string, patterns []string, workDir string) error
	RemoveFileACL(group string, patterns []string, workDir string) error
	ListACLs(workDir string) ([]string, error)
	RunSandboxed(profile domain.SandboxProfile, cmd string, args []string, stdout, stderr io.Writer) error
}

// Executor abstracts command execution for testability.
type Executor interface {
	Run(name string, args ...string) ([]byte, error)
	RunPassthrough(name string, args ...string) error
	RunPassthroughWith(stdout, stderr io.Writer, name string, args ...string) error
}

// RealExecutor executes real OS commands.
type RealExecutor struct{}

func (e *RealExecutor) Run(name string, args ...string) ([]byte, error) {
	return exec.Command(name, args...).CombinedOutput()
}

func (e *RealExecutor) RunPassthrough(name string, args ...string) error {
	return e.RunPassthroughWith(os.Stdout, os.Stderr, name, args...)
}

func (e *RealExecutor) RunPassthroughWith(stdout, stderr io.Writer, name string, args ...string) error {
	// When stdout is a masking writer (not a raw *os.File), child processes that
	// inspect their stdout file descriptor would see a pipe instead of a TTY.
	// Interactive programs like claude detect this and refuse to start or enter
	// batch/print mode. Using a PTY preserves the TTY illusion while still
	// allowing the masker to intercept output.
	if _, isFile := stdout.(*os.File); !isFile {
		return runWithPTY(stdout, name, args...)
	}
	cmd := exec.Command(name, args...)
	cmd.Stdin = os.Stdin
	cmd.Stdout = stdout
	cmd.Stderr = stderr
	return cmd.Run()
}

// DetectPlatform returns the appropriate Platform for the current OS.
func DetectPlatform() Platform {
	return DetectPlatformWithExecutor(&RealExecutor{})
}

// DetectPlatformWithExecutor returns the appropriate Platform using the given executor.
// Implementation is in platform_linux.go and platform_darwin.go via build tags.
func DetectPlatformWithExecutor(exec Executor) Platform {
	return newPlatform(exec)
}

// resolveScopedPaths resolves allowed_paths entries to existing absolute
// paths. Non-existent paths are skipped (there is nothing to bind/allow yet);
// the same ~/, absolute, and workdir-relative forms as deny_read are
// supported.
func resolveScopedPaths(profile domain.SandboxProfile) []string {
	resolved, err := resolvePatterns(profile.Config.AllowedPaths, profile.WorkDir)
	if err != nil {
		return nil
	}
	var out []string
	for _, p := range resolved {
		if _, statErr := os.Stat(p); statErr != nil {
			continue
		}
		out = append(out, p)
	}
	return out
}

// underAny reports whether path equals or is contained in any of the roots.
func underAny(path string, roots []string) bool {
	for _, root := range roots {
		if path == root || strings.HasPrefix(path, root+string(filepath.Separator)) {
			return true
		}
	}
	return false
}

// absPatternOf makes a pattern absolute: ~/ is the home directory, a
// relative pattern is relative to workDir. Glob characters are kept.
func absPatternOf(pattern, workDir string) (string, error) {
	switch {
	case strings.HasPrefix(pattern, "~/"):
		home, err := os.UserHomeDir()
		if err != nil {
			return "", fmt.Errorf("failed to resolve home directory for %q: %w", pattern, err)
		}
		return filepath.Join(home, pattern[2:]), nil
	case filepath.IsAbs(pattern):
		return pattern, nil
	default:
		return filepath.Join(workDir, pattern), nil
	}
}

// resolvePatterns expands glob patterns relative to workDir into absolute paths.
// Patterns starting with ~/ are expanded to the user's home directory.
func resolvePatterns(patterns []string, workDir string) ([]string, error) {
	var resolved []string
	for _, pattern := range patterns {
		absPattern, err := absPatternOf(pattern, workDir)
		if err != nil {
			return nil, err
		}
		matches, err := filepath.Glob(absPattern)
		if err != nil {
			return nil, fmt.Errorf("invalid pattern %q: %w", pattern, err)
		}
		if len(matches) > 0 {
			resolved = append(resolved, matches...)
		} else {
			resolved = append(resolved, absPattern)
		}
	}
	return resolved, nil
}
