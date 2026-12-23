//go:build !windows

package services

import (
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"syscall"

	"golang.org/x/sys/unix"
)

// hasBwrap checks whether bwrap (Bubblewrap) is available on the system.
func hasBwrap() bool {
	_, err := exec.LookPath("bwrap")
	return err == nil
}

// changeableOutsideHome: bwrap shows everything outside home read-only. The
// other sandboxes don't, or not always, so there the person themself must be
// unable to change path and each folder above it. What can't be told counts as
// changeable.
func changeableOutsideHome(path string) string {
	if runtime.GOOS == "linux" && hasBwrap() {
		return ""
	}
	for p := path; ; p = filepath.Dir(p) {
		info, err := os.Lstat(p)
		if err != nil {
			return p
		}
		stat, ok := info.Sys().(*syscall.Stat_t)
		if !ok || int(stat.Uid) == os.Getuid() {
			return p // an owner can always make it writable
		}
		if unix.Access(p, unix.W_OK) == nil {
			return p
		}
		if p == filepath.Dir(p) {
			return ""
		}
	}
}
