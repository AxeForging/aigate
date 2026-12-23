//go:build linux

package services

import (
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/AxeForging/aigate/domain"
	"github.com/AxeForging/aigate/helpers"
)

// execRules is deny_exec worked out for the programs on this computer. Both
// Linux sandboxes start from it, so rules that meet in one program, by name,
// by path or through a link, give the same result in both.
type execRules struct {
	denied  []string // real paths of programs that don't run at all
	limited []limitedProgram
}

// limitedProgram runs, but not with every subcommand.
type limitedProgram struct {
	name string   // as the first rule for it writes it
	real string   // real path
	deny []string // what its arguments can't start with
}

// planExecRules sorts the entries of deny_exec by program. A program that is
// denied as a whole stays so whatever else is said about it, and all rules for
// parts of one program count together.
func planExecRules(profile domain.SandboxProfile) execRules {
	var rules execRules
	var parts [][]string
	for _, entry := range profile.Config.DenyExec {
		words := strings.Fields(entry)
		switch len(words) {
		case 0:
		case 1:
			for _, real := range programsNamed(words[0], profile.WorkDir) {
				if !slices.Contains(rules.denied, real) {
					rules.denied = append(rules.denied, real)
				}
			}
		default:
			parts = append(parts, words)
		}
	}
	missing := map[string]bool{}
	for _, words := range parts {
		found := programsNamed(words[0], "")
		if strings.Contains(words[0], "/") {
			found = programsNamed(words[0], profile.WorkDir)
		}
		if len(found) == 0 {
			if !missing[words[0]] {
				helpers.Log.Warn().Str("cmd", words[0]).Msg("deny_exec subcommand: binary not found in PATH, skipping")
			}
			missing[words[0]] = true
			continue
		}
		real, sub := found[0], strings.Join(words[1:], " ")
		if slices.Contains(rules.denied, real) {
			continue
		}
		i := slices.IndexFunc(rules.limited, func(l limitedProgram) bool { return l.real == real })
		if i < 0 {
			i = len(rules.limited)
			rules.limited = append(rules.limited, limitedProgram{name: words[0], real: real})
		}
		rules.limited[i].deny = append(rules.limited[i].deny, sub)
	}
	return rules
}

// programsNamed returns the real paths of the programs a rule means: every one
// of that name on PATH and a file of that name in workDir, or the one at that
// path.
func programsNamed(name, workDir string) []string {
	var paths []string
	if strings.Contains(name, "/") {
		if !filepath.IsAbs(name) {
			name = filepath.Join(workDir, name)
		}
		paths = []string{name}
	} else {
		// The last two are where the session looks as well (see writeNetSetup).
		for _, dir := range append(filepath.SplitList(os.Getenv("PATH")), "/usr/sbin", "/sbin") {
			if filepath.IsAbs(dir) {
				paths = append(paths, filepath.Join(dir, name))
			}
		}
		if workDir != "" {
			paths = append(paths, filepath.Join(workDir, name))
		}
	}
	var found []string
	for _, p := range paths {
		info, err := os.Stat(p)
		if err != nil || info.IsDir() || info.Mode()&0o111 == 0 && !underAny(p, []string{workDir}) {
			continue
		}
		if real := resolveLinks(p); !slices.Contains(found, real) {
			found = append(found, real)
		}
	}
	return found
}

// denyExecScript stands in for a program that is denied as a whole.
var denyExecScript = "#!/bin/sh\necho \"" + DenyExecShellMessage(`$(basename "$0")`, `$(basename "$0")`) + "\" >&2\nexit 126\n"

// script stands in for the program and starts the original, kept at original,
// unless a rule says no. What the rules say is data in it, never commands.
func (l limitedProgram) script(original string) string {
	var sb strings.Builder
	sb.WriteString("#!/bin/sh\ncase \"$* \" in\n")
	for _, sub := range l.deny {
		entry := l.name + " " + sub
		fmt.Fprintf(&sb, "%s*) printf '%%s\\n' %s >&2; exit 126;;\n", shellQuote(sub+" "), shellQuote(DenyExecShellMessage(entry, shellQuote(entry))))
	}
	fmt.Fprintf(&sb, "esac\nexec %s \"$@\"\n", shellQuote(original))
	return sb.String()
}
