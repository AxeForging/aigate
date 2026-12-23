//go:build linux || darwin

package services

import (
	"fmt"
	"os"
	"os/user"
	"path/filepath"
	"strings"
)

// terminalSocketDirs returns where tmux and screen keep the sockets of the
// user's own terminals. Sessions don't share those.
func terminalSocketDirs() []string {
	tmux := os.Getenv("TMUX_TMPDIR")
	if tmux == "" {
		tmux = "/tmp"
	}
	dirs := []string{
		filepath.Join(tmux, fmt.Sprintf("tmux-%d", os.Getuid())),
		fmt.Sprintf("/tmp/tmux-%d", os.Getuid()),
		os.Getenv("SCREENDIR"),
	}
	if u, err := user.Current(); err == nil {
		for _, base := range []string{"/run/screen", "/var/run/screen", "/tmp/screens"} {
			dirs = append(dirs, filepath.Join(base, "S-"+u.Username))
		}
	}
	return dirs
}

// tmuxSocket is the socket of the tmux aigate runs in, which can be anywhere.
func tmuxSocket() string {
	path, _, _ := strings.Cut(os.Getenv("TMUX"), ",")
	return path
}
