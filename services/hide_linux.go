//go:build linux

package services

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"strconv"

	"golang.org/x/sys/unix"
)

// This file hides paths in the mount namespace aigate is in, with system calls
// only: the rules may be about mount or the shell, and a folder in PATH may
// belong to the session.

// applyRules puts what the rules deny out of reach. The files that stand in
// come from stageDir; it and /proc are opened first, for the rules may hide
// those too. After that the session can only read what is there.
func (s execStep) applyRules() error {
	workDir, err := os.Getwd()
	if err != nil {
		return err
	}
	stage, err := pathFD(stageDir)
	if err != nil {
		return err
	}
	if err := nothingAt(stageHome); err != nil {
		return err
	}
	// From here on a descriptor's number is a path to what it is open on.
	if err := os.Chdir("/proc/self/fd"); err != nil {
		return err
	}

	for _, path := range s.hide {
		if err := hide(stage+"/"+stageHidden, path); err != nil {
			return fmt.Errorf("hide %s: %w", TildePath(path), err)
		}
	}
	for i, path := range s.limit {
		if err := keepOriginal(path, stage+"/"+stageOriginal+strconv.Itoa(i)); isNotThere(err) {
			continue // hidden: the session has nothing to start
		} else if err != nil {
			return fmt.Errorf("limit %s: %w", TildePath(path), err)
		}
		if err := bindReadOnly(stage+"/"+stageScript+strconv.Itoa(i), path); err != nil {
			return fmt.Errorf("limit %s: %w", TildePath(path), err)
		}
	}
	for _, path := range s.deny {
		if err := bindReadOnly(stage+"/"+stageDenied, path); err != nil && !isNotThere(err) {
			return fmt.Errorf("deny %s: %w", TildePath(path), err)
		}
	}
	if err := unix.Mount("", stage, "", unix.MS_REMOUNT|unix.MS_BIND|unix.MS_RDONLY, ""); err != nil {
		return err
	}
	// By name, so that relative paths go through the new mounts.
	return os.Chdir(workDir)
}

// nothingAt refuses a folder that still shows something: the setup put the
// home folder aside there and must have taken it away again.
func nothingAt(dir string) error {
	entries, err := os.ReadDir(dir)
	if isNotThere(err) {
		return nil
	}
	if err != nil {
		return err
	}
	if len(entries) > 0 {
		return fmt.Errorf("the home folder is still at %s", dir)
	}
	return nil
}

func isNotThere(err error) bool {
	return errors.Is(err, fs.ErrNotExist) || errors.Is(err, unix.ENOTDIR)
}

// pathFD opens path without access to its content and returns the number.
func pathFD(path string) (string, error) {
	fd, err := unix.Open(path, unix.O_PATH|unix.O_CLOEXEC, 0)
	if err != nil {
		return "", fmt.Errorf("open %s: %w", path, err)
	}
	return strconv.Itoa(fd), nil
}

// keepOriginal makes the program at path available at original too. What the
// session doesn't see as a program counts as not there.
func keepOriginal(path, original string) error {
	program, err := pathFD(path)
	if err != nil {
		return err
	}
	if info, err := os.Stat(program); err != nil {
		return err
	} else if !info.Mode().IsRegular() || info.Mode()&0o111 == 0 {
		return fs.ErrNotExist
	}
	return bindReadOnly(program, original)
}

// hide covers a file with marker and a folder with an empty one. A path that
// isn't there is fine.
func hide(marker, path string) error {
	if filepath.Clean(path) == "/" {
		return errors.New("a session needs the root folder")
	}
	info, err := os.Stat(path)
	if isNotThere(err) {
		return nil
	}
	if err != nil {
		return err
	}
	if !info.IsDir() {
		if err := bindReadOnly(marker, path); !isNotThere(err) {
			return err
		}
		return nil
	}
	if err := unix.Mount("tmpfs", path, "tmpfs", 0, "size=4k"); err != nil {
		return err
	}
	// Only a hint for who looks there: the folder is hidden either way.
	_ = os.WriteFile(filepath.Join(path, ".aigate-denied"), []byte(DenyReadDirMarker()), 0o444)
	_ = unix.Mount("", path, "", unix.MS_REMOUNT|unix.MS_BIND|unix.MS_RDONLY, "")
	return nil
}

// bindReadOnly makes the file src appear at dst.
func bindReadOnly(src, dst string) error {
	if err := unix.Mount(src, dst, "", unix.MS_BIND, ""); err != nil {
		return err
	}
	var st unix.Statfs_t
	if err := unix.Statfs(dst, &st); err != nil {
		return err
	}
	// Flags the mount came with can't be taken off here, so they are repeated.
	flags := uintptr(unix.MS_REMOUNT | unix.MS_BIND | unix.MS_RDONLY)
	for has, set := range map[int64]uintptr{
		unix.ST_NOSUID: unix.MS_NOSUID, unix.ST_NODEV: unix.MS_NODEV, unix.ST_NOEXEC: unix.MS_NOEXEC,
		unix.ST_NOATIME: unix.MS_NOATIME, unix.ST_NODIRATIME: unix.MS_NODIRATIME, unix.ST_RELATIME: unix.MS_RELATIME,
	} {
		if int64(st.Flags)&has != 0 { //nolint:unconvert // its size differs by architecture
			flags |= set
		}
	}
	return unix.Mount("", dst, "", flags, "")
}

// Descriptors hideLate gets, after the one nsenter uses.
const (
	lateMountNS = 4
	lateRoot    = 5
	lateAigate  = 6
)

// hideLate hides paths in a sandbox that is running already. It is started in
// the user namespace that owns the sandbox's mounts and still sees the host's
// files; from the sandbox it uses nothing but the marker.
func hideLate(paths []string) int {
	runtime.LockOSThread() // what follows is for this thread alone
	if err := enterMounts(); err != nil {
		fmt.Fprintf(os.Stderr, "enter the sandbox: %v\n", err)
		return 126
	}
	code := 0
	for _, p := range paths {
		if err := hide(sandboxDenyMarker, p); err != nil {
			fmt.Fprintf(os.Stderr, "%s: %v\n", SafeText(p), err)
			code = 1
		}
	}
	return code
}

func enterMounts() error {
	if err := unix.Unshare(unix.CLONE_FS); err != nil {
		return err
	}
	if err := unix.Setns(lateMountNS, unix.CLONE_NEWNS); err != nil {
		return err
	}
	if err := unix.Fchdir(lateRoot); err != nil {
		return err
	}
	if err := unix.Chroot("."); err != nil {
		return err
	}
	return unix.Chdir("/")
}
