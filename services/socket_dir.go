package services

import (
	"fmt"
	"os"
	"path/filepath"
	"runtime"
)

// SocketFolder is a folder of its own for one session's socket.
type SocketFolder struct {
	Path string
	open *os.File // Linux
}

// SocketDir makes the folder, on Linux in runDir. There is no
// other place for it there: the temp folder isn't a session's own.
func SocketDir(prefix string) (*SocketFolder, error) {
	if runtime.GOOS != "linux" {
		dir, err := os.MkdirTemp("", prefix)
		return &SocketFolder{Path: dir}, err
	}
	dir, err := "", os.ErrNotExist
	if parent := runDir(); parent != "" {
		dir, err = os.MkdirTemp(parent, prefix)
	}
	if err != nil {
		return nil, fmt.Errorf("aigate can't write to ~/%s/run, where the socket for it goes. Make that folder writable", globalConfigDir)
	}
	open, err := os.Open(dir)
	if err != nil {
		_ = os.Remove(dir)
		return nil, err
	}
	return &SocketFolder{Path: dir, open: open}, nil
}

// Socket is the path under which aigate itself listens on or connects to the
// socket name. A socket's path has to be short (107 characters on Linux), and
// a home folder can be anywhere; the way through the open folder always fits.
func (f *SocketFolder) Socket(name string) string {
	if f.open == nil {
		return filepath.Join(f.Path, name)
	}
	return fmt.Sprintf("/proc/self/fd/%d/%s", f.open.Fd(), name)
}

// Remove removes the folder and what is in it.
func (f *SocketFolder) Remove() {
	if f.open != nil {
		_ = f.open.Close()
	}
	_ = os.RemoveAll(f.Path)
}
