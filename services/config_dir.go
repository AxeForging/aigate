package services

import (
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/AxeForging/aigate/domain"
)

// configDirs is ~/.aigate and, when that is a link, the folder behind it.
func configDirs() []string {
	home, err := os.UserHomeDir()
	if err != nil {
		return nil
	}
	dir := filepath.Join(home, globalConfigDir)
	return appendUnique([]string{dir}, []string{CanonicalPath(dir)})
}

// runDir is the folder, in ~/.aigate and so hidden from every session, for the
// files aigate sets a Linux session up with. In the temp folder another session
// may see them. "" where it can't be used.
func runDir() string {
	home, err := os.UserHomeDir()
	if err != nil || runtime.GOOS != "linux" {
		return ""
	}
	dir := filepath.Join(home, globalConfigDir, "run")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return ""
	}
	// Left behind by an aigate that was killed. A session that still runs has
	// its own hold on them.
	entries, _ := os.ReadDir(dir)
	for _, e := range entries {
		if info, err := e.Info(); err == nil && time.Since(info.ModTime()) > 24*time.Hour {
			_ = os.RemoveAll(filepath.Join(dir, e.Name()))
		}
	}
	return dir
}

// ConfigDirRefusal says why a session must not start when ~/.aigate, or the
// rules or yeses in it, are a link and the session could change one of the
// links on the way or what is behind them: a mount over a folder doesn't stop
// the folders above it from being moved. Nil: go ahead.
func ConfigDirRefusal(profile domain.SandboxProfile) *Block {
	home, err := os.UserHomeDir()
	if err != nil {
		return nil
	}
	home = CanonicalPath(home)
	var reach []string
	for _, p := range append([]string{profile.WorkDir}, resolveScopedPaths(profile)...) {
		reach = append(reach, CanonicalPath(p))
	}
	if len(profile.Config.AllowedPaths) == 0 && runtime.GOOS != "windows" {
		reach = append(reach, home)
	}
	var safe []string // ~/.aigate, once it passed: hidden, and nothing above it can be moved
	for _, name := range []string{globalConfigDir, globalConfigDir + "/" + globalConfigFile, globalConfigDir + "/" + projectYesDir} {
		way := linksOnTheWay(home, name)
		for _, step := range way {
			if len(way) == 1 {
				break // no link
			}
			if p := changeable(step, home, safe, reach); p != "" {
				return &Block{
					What: "this run", Layer: LayerSandbox,
					Reason: fmt.Sprintf("~/%s is a link to %s, and this session can change %s, so your rules wouldn't be safe", name, TildePath(way[len(way)-1]), TildePath(p)),
					Fix:    wayOut(name, way[len(way)-1], home, reach),
				}
			}
		}
		if name == globalConfigDir {
			safe = []string{way[len(way)-1]}
		}
	}
	return nil
}

// changeable is the folder or file through which a session with this reach
// can change what is at path, "" when it can't.
func changeable(path, home string, safe, reach []string) string {
	for _, p := range reach {
		if underAny(path, []string{p}) && (!underAny(path, safe) || underAny(p, safe)) {
			return p
		}
	}
	if underAny(path, append(safe, home)) {
		return "" // hidden
	}
	return changeableOutsideHome(path)
}

// wayOut is how to get sessions started again, as commands to copy.
func wayOut(name, target, home string, reach []string) string {
	if runtime.GOOS == "windows" {
		return "make ~/" + name + " a real file or folder, or move what it links to to a folder that no session can change"
	}
	base := filepath.Base(name)
	aside := base + "-link"
	if stem, ok := strings.CutSuffix(base, ".yaml"); ok {
		aside = stem + "-link.yaml"
	}
	fix := "make it a real one:\n    cd " + filepath.Dir("~/"+name) + " && mv " + base + " " + aside + " && cp -RL " + aside + " " + base
	if place := filepath.Join(home, globalConfigDir+"-rules"); !underAny(place, reach) {
		to := filepath.Join(place, filepath.Base(target))
		fix += "\n  or move what it links to out of reach:\n    mkdir -p " + homeArg(place) + " && mv " + homeArg(target) + " " + homeArg(to) + " && ln -sfn " + homeArg(to) + " ~/" + name
	}
	return fix
}

// homeArg is path for a command to copy, with ~ only where the shell expands it.
func homeArg(path string) string {
	if short := TildePath(path); shellArg(short) == short {
		return short
	}
	return shellArg(path)
}

// linksOnTheWay follows name, seen from the folder dir, and returns where each
// link on the way is, and last where it ends.
func linksOnTheWay(dir, name string) (way []string) {
	parts := strings.Split(filepath.ToSlash(name), "/")
	for len(parts) > 0 && len(way) < 40 { // more links than any system follows
		part := parts[0]
		parts = parts[1:]
		next := filepath.Join(dir, part)
		target, err := os.Readlink(next)
		if part == "" || err != nil {
			dir = next
			continue
		}
		way = append(way, next)
		if filepath.IsAbs(target) {
			dir = filepath.VolumeName(target) + string(filepath.Separator)
			target = target[len(filepath.VolumeName(target)):]
		}
		parts = append(strings.Split(filepath.ToSlash(target), "/"), parts...)
	}
	return append(way, dir)
}
