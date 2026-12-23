package services

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/AxeForging/aigate/domain"
)

// builtinPresets maps preset names to their regex pattern and how many leading
// bytes to preserve before the *** replacement (0 = fully masked).
var builtinPresets = map[string]struct {
	pattern    string
	showPrefix int
	hints      []string // literals one of which every match contains; lines without them skip the regex
}{
	// OpenAI: sk-... or sk-proj-...
	"openai": {`sk-[a-zA-Z0-9\-_]{20,}`, 3, []string{"sk-"}},
	// Anthropic: sk-ant-api03-...
	"anthropic": {`sk-ant-[a-zA-Z0-9\-_]{20,}`, 7, []string{"sk-ant-"}},
	// AWS access key ID
	"aws_key": {`AKIA[0-9A-Z]{16}`, 4, []string{"AKIA"}},
	// AWS secret access key (matched by env var name since the value has no fixed prefix)
	"aws_secret": {`AWS_SECRET_ACCESS_KEY\s*[=:]\s*\S+`, 22, []string{"AWS_SECRET_ACCESS_KEY"}},
	// GitHub tokens: ghp_, gho_, ghu_, ghs_, ghr_ and fine-grained github_pat_
	"github": {`gh[pousr]_[A-Za-z0-9_]{36,}|github_pat_[A-Za-z0-9_]{22,}`, 4, []string{"gh", "github_pat_"}},
	// Cloudflare scannable credentials: cfut_ (user token), cfat_ (account
	// token), cfk_ (global key) + 40 chars + 8 hex checksum
	"cloudflare": {`cf(?:ut|at|k)_[A-Za-z0-9]{40}[0-9a-f]{8}`, 4, []string{"cf"}},
	// GitLab personal/project access tokens
	"gitlab": {`glpat-[A-Za-z0-9\-_]{20,}`, 6, []string{"glpat-"}},
	// Slack bot/user/app tokens
	"slack": {`xox[baprs]-[A-Za-z0-9\-]{10,}`, 5, []string{"xox"}},
	// Stripe live secret and restricted keys
	"stripe": {`(?:sk|rk)_live_[A-Za-z0-9]{20,}`, 8, []string{"_live_"}},
	// Google API keys
	"google": {`AIza[0-9A-Za-z\-_]{35}`, 4, []string{"AIza"}},
	// npm access tokens
	"npm": {`npm_[A-Za-z0-9]{36}`, 4, []string{"npm_"}},
	// Hugging Face access tokens
	"huggingface": {`hf_[A-Za-z0-9]{34,}`, 3, []string{"hf_"}},
}

// finderPresets need more than a pattern and a prefix: bearer is written in any
// capitalization, a jwt may outgrow maskMaxHold, the others judge the value.
var finderPresets = map[string]struct {
	find  func(line []byte, at linePlace) []maskSpan
	hints []string
}{
	// Generic Bearer token in headers/logs
	"bearer": {findBearer, nil},
	// JSON Web Token on its own. The signature may be empty or yet to arrive.
	"jwt": {findRegexp(regexp.MustCompile(`eyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{4,}(?:\.[A-Za-z0-9_-]*)*`), 3, isJWTByte), []string{"eyJ"}},
	// scheme://user:PASSWORD@host
	"url_password": {findURLPasswords, []string{"://"}},
	// --api-key VALUE, API_KEY=VALUE, "password": "VALUE"; any capitalization: no literal prefilter
	"secret_value": {findNamedSecrets, nil},
}

var findBearerToken = findRegexp(regexp.MustCompile(`(?i)Bearer [A-Za-z0-9._\-]{20,}`), 7, nil)

// findBearer looks for the word first: a pattern that ignores case has no
// literal to skip ahead to and is slow on long lines.
func findBearer(line []byte, at linePlace) []maskSpan {
	word := []byte("bearer ")
	for i := 0; i+len(word) <= len(line); i++ {
		if line[i]|0x20 == 'b' && bytes.EqualFold(line[i:i+len(word)], word) {
			return findBearerToken(line, at)
		}
	}
	return nil
}

func isJWTByte(b byte) bool { return isNameByte(b) || b == '.' }

// BuiltinPresetNames returns the sorted list of available preset names.
// Used for validation and documentation.
func BuiltinPresetNames() []string {
	names := make([]string, 0, len(builtinPresets)+len(finderPresets))
	for k := range builtinPresets {
		names = append(names, k)
	}
	for k := range finderPresets {
		names = append(names, k)
	}
	sort.Strings(names)
	return names
}

type maskRule struct {
	find  func(line []byte, at linePlace) []maskSpan
	hints [][]byte // empty: always run find
	raw   bool     // custom patterns see escape codes too, as they always have
}

// maskSpan is one match. A write never ends between start and end; the bytes
// from hide to hideEnd become ***.
type maskSpan struct {
	start, end, hide, hideEnd int
	more                      func(b byte) bool // bytes that would still belong to the secret; nil when it can't grow
}

// findRegexp hides each match of re except its first showPrefix bytes.
func findRegexp(re *regexp.Regexp, showPrefix int, more func(byte) bool) func([]byte, linePlace) []maskSpan {
	return func(line []byte, _ linePlace) []maskSpan {
		var spans []maskSpan
		for _, loc := range re.FindAllIndex(line, -1) {
			s := maskSpan{start: loc[0], end: loc[1], hide: loc[0], hideEnd: loc[1], more: more}
			if showPrefix > 0 && loc[1]-loc[0] > showPrefix {
				s.hide += showPrefix
			}
			spans = append(spans, s)
		}
		return spans
	}
}

// MaskingWriter wraps an io.Writer and redacts secrets before forwarding to
// the underlying writer. Output is passed on as it arrives, so prompts and
// TUI redraws that never end a line still show. Only the last few words of an
// unfinished line are held back, so a secret split across two writes is still
// caught; they are released, masked, once output pauses for maskIdle.
type MaskingWriter struct {
	out   io.Writer
	rules []maskRule
	idle  time.Duration

	mu    sync.Mutex
	buf   []byte
	more  func(b byte) bool // set while the secret masked last may still be going on
	shown []byte            // text of the current line that is out already, up to maxPairStart
	timer *time.Timer
}

const (
	// maskIdle: how long a held tail waits for more output before it is shown.
	maskIdle = 25 * time.Millisecond
	// maskHoldWords: words held back at the end of an unfinished line. The
	// longest preset ("AWS_SECRET_ACCESS_KEY = value") spans three.
	maskHoldWords = 3
	// maskMaxHold: a tail longer than this is shown anyway.
	maskMaxHold = 4096
)

func presetRule(name string) (maskRule, error) {
	f, isFinder := finderPresets[name]
	rule, hints := maskRule{find: f.find}, f.hints
	if !isFinder {
		p, ok := builtinPresets[name]
		if !ok {
			return maskRule{}, fmt.Errorf("unknown preset %q (available: %s)", name, strings.Join(BuiltinPresetNames(), ", "))
		}
		re, err := regexp.Compile(p.pattern)
		if err != nil {
			return maskRule{}, fmt.Errorf("internal error compiling preset %q: %w", name, err)
		}
		rule.find, hints = findRegexp(re, p.showPrefix, nil), p.hints
	}
	for _, h := range hints {
		rule.hints = append(rule.hints, []byte(h))
	}
	return rule, nil
}

func patternRule(mp domain.MaskPattern) (maskRule, error) {
	if mp.Regex == "" {
		return maskRule{}, errors.New("a pattern with an empty regex")
	}
	pattern := mp.Regex
	if mp.CaseInsensitive {
		pattern = "(?i)" + pattern
	}
	re, err := regexp.Compile(pattern)
	if err != nil {
		return maskRule{}, fmt.Errorf("invalid pattern %q: %w", mp.Regex, err)
	}
	return maskRule{find: findRegexp(re, mp.ShowPrefix, nil), raw: true}, nil
}

// UsableMasking returns cfg without the entries aigate can't use, such as a
// preset only a newer version knows, and what is wrong with each. When none
// is left it returns the defaults: a typo must not turn masking off.
func UsableMasking(cfg domain.MaskStdout) (usable domain.MaskStdout, problems []string) {
	usable, problems = usableEntries(cfg)
	nothing := func(m domain.MaskStdout) bool { return len(m.Presets)+len(m.Patterns) == 0 }
	lost := len(problems) > 0 && nothing(usable)
	if cfg.Project != nil {
		project, more := usableEntries(*cfg.Project)
		lost = lost || len(more) > 0 && nothing(project) && nothing(usable)
		usable.Project = &project
		problems = append(problems, more...)
	}
	if lost {
		defaults := NewConfigService().InitDefaultConfig().MaskStdout
		usable.Presets, usable.Patterns = defaults.Presets, defaults.Patterns
		problems = append(problems, "nothing usable is left, so the built-in defaults apply")
	}
	return usable, problems
}

// usableEntries is UsableMasking for one of the lists, without the defaults.
func usableEntries(cfg domain.MaskStdout) (usable domain.MaskStdout, problems []string) {
	for _, name := range cfg.Presets {
		if _, err := presetRule(name); err != nil {
			problems = append(problems, err.Error())
			continue
		}
		usable.Presets = append(usable.Presets, name)
	}
	for _, mp := range cfg.Patterns {
		if _, err := patternRule(mp); err != nil {
			problems = append(problems, err.Error())
			continue
		}
		usable.Patterns = append(usable.Patterns, mp)
	}
	return usable, problems
}

// NewMaskingWriter builds a MaskingWriter from the given MaskStdout config.
// Returns (nil, nil) when no presets or patterns are configured — callers
// should fall back to the raw writer in that case.
func NewMaskingWriter(out io.Writer, cfg domain.MaskStdout) (*MaskingWriter, error) {
	var next *MaskingWriter
	if cfg.Project != nil {
		var err error
		if next, err = NewMaskingWriter(out, *cfg.Project); err != nil {
			return nil, err
		}
		if next != nil {
			out = next
		}
	}
	var rules []maskRule
	for _, name := range cfg.Presets {
		rule, err := presetRule(name)
		if err != nil {
			return nil, err
		}
		rules = append(rules, rule)
	}
	for _, mp := range cfg.Patterns {
		rule, err := patternRule(mp)
		if err != nil {
			return nil, err
		}
		rules = append(rules, rule)
	}

	if len(rules) == 0 {
		return next, nil
	}
	return &MaskingWriter{out: out, rules: rules, idle: maskIdle}, nil
}

// Write redacts and forwards complete lines and everything of an unfinished
// line except its last few words, and returns len(p).
func (m *MaskingWriter) Write(p []byte) (int, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.buf = append(m.buf, p...)
	if err := m.dropRest(); err != nil {
		return 0, err
	}
	for {
		idx := bytes.IndexByte(m.buf, '\n')
		if idx < 0 {
			break
		}
		if err := m.emit(idx + 1); err != nil {
			return 0, err
		}
	}
	if err := m.emit(m.safeSplit()); err != nil {
		return 0, err
	}
	if len(m.buf) > 0 {
		m.armIdle()
	}
	return len(p), nil
}

// Flush writes any remaining buffered bytes (last line without a trailing newline).
// Call this after the child process exits.
func (m *MaskingWriter) Flush() error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.timer != nil {
		m.timer.Stop()
	}
	if err := m.emit(len(m.buf)); err != nil {
		return err
	}
	if next, ok := m.out.(*MaskingWriter); ok {
		return next.Flush()
	}
	return nil
}

// emit redacts and writes buf[:n], keeping the rest.
func (m *MaskingWriter) emit(n int) error {
	if n <= 0 {
		return nil
	}
	cut := n < len(m.buf) && m.buf[n-1] != '\n'
	masked, more := m.redact(m.buf[:n], linePlace{before: m.shown, cut: cut})
	m.remember(m.buf[:n])
	if m.more = more; n < len(m.buf) {
		m.more = nil // what follows is here already and wasn't part of it
	}
	_, err := m.out.Write(masked)
	m.buf = append(m.buf[:0], m.buf[n:]...)
	return err
}

// remember keeps the start of the current line for rules that depend on it.
func (m *MaskingWriter) remember(out []byte) {
	text := newLineView(out).text
	if i := bytes.LastIndexByte(text, '\n'); i >= 0 {
		m.shown, text = m.shown[:0], text[i+1:]
	}
	m.shown = append(m.shown, text[:min(len(text), maxPairStart-len(m.shown))]...)
}

// dropRest removes the rest of a secret whose start was already shown as ***,
// after a pause or because it outgrew maskMaxHold. Colour codes in it stay.
func (m *MaskingWriter) dropRest() error {
	var codes []byte
	i := 0
	for m.more != nil && i < len(m.buf) {
		size, looks := escapeCode(m.buf[i:])
		if size < 0 {
			break // the code's end hasn't arrived
		}
		switch {
		case size > 0 && looks == 0:
			codes = append(codes, m.buf[i:i+size]...)
			i += size
		case size == 0 && m.more(m.buf[i]):
			i++
		default:
			m.more = nil
		}
	}
	m.buf = append(m.buf[:0], m.buf[i:]...)
	if len(codes) == 0 {
		return nil
	}
	_, err := m.out.Write(codes)
	return err
}

// safeSplit is how much of an unfinished line can be shown now: up to its
// last few words, and never cutting through text a rule already matches
// (e.g. "AWS_SECRET_ACCESS_KEY = value" where the value has just arrived).
func (m *MaskingWriter) safeSplit() int {
	split := holdFrom(m.buf)
	if split == 0 {
		return 0
	}
	var matches [][2]int
	view := newLineView(m.buf)
	for _, rule := range m.rules {
		v := view
		if rule.raw {
			v = lineView{raw: m.buf, text: m.buf}
		}
		for _, s := range rule.spans(v.text, linePlace{before: m.shown}) {
			matches = append(matches, [2]int{v.rawStart(s.start), v.rawEnd(s.end)})
		}
	}
	for moved := true; moved; {
		moved = false
		for _, r := range matches {
			if r[0] < split && r[1] > split {
				split, moved = r[0], true
			}
		}
	}
	if len(m.buf)-split > maskMaxHold {
		return len(m.buf)
	}
	return split
}

func (m *MaskingWriter) armIdle() {
	if m.timer == nil {
		m.timer = time.AfterFunc(m.idle, func() {
			m.mu.Lock()
			defer m.mu.Unlock()
			_ = m.emit(len(m.buf))
		})
		return
	}
	m.timer.Reset(m.idle)
}

// holdFrom returns where the held-back tail of an unfinished line starts: the
// beginning of its last maskHoldWords words. Whitespace and control bytes
// (including the escape sequences TUIs draw with) separate words.
func holdFrom(line []byte) int {
	words, i := 0, len(line)
	for i > 0 {
		for i > 0 && isMaskSeparator(line[i-1]) {
			i--
		}
		if i == 0 {
			break
		}
		for i > 0 && !isMaskSeparator(line[i-1]) {
			i--
		}
		if i > 0 && line[i-1] == 0x1b { // keep an escape sequence whole
			i--
		}
		if words++; words == maskHoldWords {
			break
		}
	}
	if len(line)-i > maskMaxHold { // a long line without spaces: half is enough to see any secret whole
		return len(line) - maskMaxHold/2
	}
	return i
}

func isMaskSeparator(b byte) bool { return b <= ' ' || b == 0x7f }

// redact returns line with every secret hidden, and which bytes would continue
// a secret that reaches the line's end (nil when none does).
func (m *MaskingWriter) redact(line []byte, at linePlace) (masked []byte, more func(byte) bool) {
	view := newLineView(line)
	for _, rule := range m.rules {
		v := view
		if rule.raw {
			v = lineView{raw: view.raw, text: view.raw}
		}
		spans := rule.spans(v.text, at)
		if len(spans) == 0 {
			continue
		}
		if last := spans[len(spans)-1]; last.hideEnd == len(v.text) {
			more = last.more
		}
		view = newLineView(v.hide(spans))
	}
	return view.raw, more
}

func (r maskRule) spans(text []byte, at linePlace) []maskSpan {
	if !r.mayMatch(text) {
		return nil
	}
	return r.find(text, at)
}

// mayMatch is a cheap prefilter: without any hint literal in the line the
// preset can't match, so it is skipped.
func (r maskRule) mayMatch(line []byte) bool {
	if len(r.hints) == 0 {
		return true
	}
	for _, h := range r.hints {
		if bytes.Contains(line, h) {
			return true
		}
	}
	return false
}
