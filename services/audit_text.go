package services

import (
	"regexp"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"
)

const (
	// maxAuditText caps a captured message; block messages are well under it.
	maxAuditText = 300
	// maxDisplayText caps text shown in the dashboard, which folds it to a
	// few lines with "Show more".
	maxDisplayText = 1000
)

// ansiRe matches terminal escape sequences: CSI (colors, cursor moves),
// OSC (titles, links) and two-byte escapes.
var ansiRe = regexp.MustCompile(`\x1b\[[0-?]*[ -/]*[@-~]|\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)?|\x1b[@-Z\\-_]`)

// plainText removes escape codes and control characters and collapses
// whitespace, so text captured from a TUI reads as one plain line.
func plainText(s string) string {
	s = ansiRe.ReplaceAllString(s, " ")
	s = strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f || r == utf8.RuneError {
			return ' '
		}
		return r
	}, s)
	return strings.Join(strings.Fields(s), " ")
}

// SafeText shows s as it is, with everything that isn't a visible character
// escaped (\x1b, \n, \u202e): text from somebody else's file can't move the
// cursor, start a line of its own or turn the reading direction.
func SafeText(s string) string {
	var b strings.Builder
	for len(s) > 0 {
		r, n := utf8.DecodeRuneInString(s)
		if r == utf8.RuneError && n == 1 || !unicode.IsPrint(r) {
			q := strconv.Quote(s[:n])
			b.WriteString(q[1 : len(q)-1])
		} else {
			b.WriteString(s[:n])
		}
		s = s[n:]
	}
	return b.String()
}

// SafeList is SafeText for every entry, joined for one line.
func SafeList(entries []string) string {
	out := make([]string, len(entries))
	for i, e := range entries {
		out[i] = SafeText(TildePath(e))
	}
	return strings.Join(out, ", ")
}

func clipText(s string, n int) string {
	if r := []rune(s); len(r) > n {
		return string(r[:n-1]) + "…"
	}
	return s
}

// CleanAuditText makes a stored command or detail displayable: plain text,
// starting at the aigate message it contains (older versions stored raw TUI
// screen output around it), capped at maxDisplayText.
func CleanAuditText(s string) string {
	s = plainText(s)
	if i := strings.Index(s, "[aigate]"); i > 0 {
		s = s[i:]
	}
	return clipText(s, maxDisplayText)
}
