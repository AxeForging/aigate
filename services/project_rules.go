package services

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strconv"
	"strings"

	"github.com/AxeForging/aigate/domain"
)

// A project's .aigate.yaml may make the rules stricter freely. What it opens
// beyond the person's own config needs their yes, given for that folder and
// kept in ~/.aigate (project_yes.go). Without it, that part is left out.

// Kinds of Opening. The limits are named after their config keys.
const (
	openPath   = "path"
	openHost   = "host"
	openMemory = "max_memory"
	openCPU    = "max_cpu_percent"
	openPIDs   = "max_pids"
)

// Opening is one thing a project file asks for that can open more: a folder
// (its real path, links resolved), a host or a limit.
type Opening struct {
	Kind   string `json:"kind"`
	Target string `json:"target"`
	note   string // how the file writes it, or the person's own limit
}

// Text says what the opening allows, safe to print.
func (o Opening) Text() string {
	s := map[string]string{
		openPath: "read and change files in ", openHost: "connect to ",
		openMemory: "use this much memory: ", openCPU: "use this many percent of the CPU: ", openPIDs: "start this many processes: ",
	}[o.Kind] + SafeText(TildePath(o.Target))
	if o.note != "" {
		s += " (" + SafeText(o.note) + ")"
	}
	if w := o.wide(); w != "" {
		s = w + ": " + s
	}
	return s
}

// keyPlaces hold keys, tokens or logins.
var keyPlaces = []string{
	"~/.ssh", "~/.gnupg", "~/.aws", "~/.gcloud", "~/.azure", "~/.kube", "~/.docker", "~/.config/gh", "~/.config/gcloud",
	"~/.claude", "~/.claude.json", "~/.codex", "~/.gemini", "~/.npmrc", "~/.pypirc", "~/.netrc", "~/.git-credentials",
	"~/.password-store", "~/.local/share/keyrings", "~/.mozilla", "~/Library/Keychains",
}

// wide names, in capitals, an opening that reaches far more than one project
// needs. Those are listed first.
func (o Opening) wide() string {
	if o.Kind == openHost && (strings.Contains(o.Target, "*") || strings.HasSuffix(o.Target, "/0") || o.Target == "0.0.0.0" || o.Target == "::") {
		return "ANY HOST"
	}
	if o.Kind != openPath {
		return ""
	}
	if filepath.Dir(o.Target) == o.Target {
		return "THE WHOLE COMPUTER"
	}
	home, _ := os.UserHomeDir()
	if underAny(CanonicalPath(home), []string{o.Target}) {
		return "YOUR WHOLE HOME FOLDER"
	}
	places, _ := resolvePatterns(keyPlaces, "")
	for _, p := range places {
		if p = realTarget(p); underAny(p, []string{o.Target}) || underAny(o.Target, []string{p}) {
			return "KEYS AND LOGINS"
		}
	}
	return ""
}

func (o Opening) same(p Opening) bool { return o.Kind == p.Kind && o.Target == p.Target }

// coveredBy reports whether one of yes allows o. A yes to a limit also covers
// a lower one.
func (o Opening) coveredBy(yes []Opening) bool {
	return slices.ContainsFunc(yes, func(y Opening) bool {
		isLimit := o.Kind != openPath && o.Kind != openHost
		return o.same(y) || isLimit && o.Kind == y.Kind && !higher(o.Target, y.Target)
	})
}

// ProjectRules is a folder's .aigate.yaml, read once and measured against the
// person's own config.
type ProjectRules struct {
	Dir     string         // the folder's real path
	File    *domain.Config // as read; nil without a file
	Config  *domain.Config // what applies: File without Waiting, paths resolved
	Allowed []Opening      // opens more than the person's config, with their yes
	Waiting []Opening      // the same, without a yes

	asks     []Opening // everything in File that could open something
	scopeOff bool      // the person's own config leaves $HOME open
	yes      projectYes
}

// ProjectRules reads workDir's .aigate.yaml. Every command gets the project's
// part of the rules here, so they all agree.
func (s *ConfigService) ProjectRules(global *domain.Config, workDir, identityFlag string) (*ProjectRules, error) {
	file, err := s.LoadProject(workDir)
	if err != nil {
		return nil, err
	}
	dir := CanonicalPath(workDir)
	yes, err := s.loadYes(dir)
	if err != nil {
		return nil, err
	}
	r := &ProjectRules{Dir: dir, File: file, yes: yes}
	if file == nil {
		return r, nil
	}

	svc := NewIdentityService()
	id, err := svc.Resolve(global, identityFlag, workDir)
	if err != nil {
		return nil, err
	}
	own, err := svc.EffectiveAllowedPaths(global, id, workDir)
	if err != nil {
		return nil, err
	}
	r.scopeOff = len(own) == 0 && runtime.GOOS != "windows"
	reach := []string{dir}
	if r.scopeOff {
		home, _ := os.UserHomeDir()
		reach = append(reach, CanonicalPath(home))
	}
	ownPaths, err := resolvePatterns(own, workDir)
	if err != nil {
		return nil, err
	}
	for _, p := range ownPaths {
		reach = append(reach, realTarget(p))
	}

	paths, err := projectPaths(global, file, workDir)
	if err != nil {
		return nil, err
	}
	for _, p := range paths {
		r.add(p, isPipe(p.Target) || !underAny(p.Target, reach))
	}
	for _, h := range file.AllowNet {
		// Without a list of their own the whole network is open: a project's list closes it.
		r.add(Opening{Kind: openHost, Target: h}, len(global.AllowNet) > 0 && !slices.Contains(global.AllowNet, h))
	}
	theirs, ours := file.ResourceLimits, global.ResourceLimits
	r.addLimit(openMemory, theirs.MaxMemory, ours.MaxMemory)
	r.addLimit(openCPU, positive(theirs.MaxCPUPercent), positive(ours.MaxCPUPercent))
	r.addLimit(openPIDs, positive(theirs.MaxPIDs), positive(ours.MaxPIDs))

	var wide, rest []Opening
	for _, o := range r.Waiting {
		if o.wide() != "" {
			wide = append(wide, o)
		} else {
			rest = append(rest, o)
		}
	}
	r.Waiting = append(wide, rest...)
	r.apply()
	return r, nil
}

// add files one thing the project asks for.
func (r *ProjectRules) add(o Opening, opens bool) {
	if slices.ContainsFunc(r.asks, o.same) {
		return
	}
	r.asks = append(r.asks, o)
	switch {
	case !opens:
	case o.coveredBy(r.yes.Allowed):
		r.Allowed = append(r.Allowed, o)
	default:
		r.Waiting = append(r.Waiting, o)
	}
}

func (r *ProjectRules) addLimit(kind, theirs, ours string) {
	if theirs != "" {
		r.add(Opening{Kind: kind, Target: theirs, note: "your limit: " + ours}, ours != "" && theirs != ours && higher(theirs, ours))
	}
}

// apply sets Config to File without what waits.
func (r *ProjectRules) apply() {
	cfg := *r.File
	inForce := func(kind string) (targets []string) {
		for _, o := range r.asks {
			if o.Kind == kind && !slices.ContainsFunc(r.Waiting, o.same) {
				targets = append(targets, o.Target)
			}
		}
		return targets
	}
	cfg.AllowNet = inForce(openHost)
	cfg.AllowedPaths = inForce(openPath)
	cfg.ScopeFromProject = r.scopeOff
	if r.scopeOff && len(r.File.AllowedPaths) > 0 && len(cfg.AllowedPaths) == 0 {
		cfg.AllowedPaths = []string{r.Dir} // the file turned scope on; that part is stricter and stays
	}
	if len(inForce(openMemory)) == 0 {
		cfg.ResourceLimits.MaxMemory = ""
	}
	if len(inForce(openCPU)) == 0 {
		cfg.ResourceLimits.MaxCPUPercent = 0
	}
	if len(inForce(openPIDs)) == 0 {
		cfg.ResourceLimits.MaxPIDs = 0
	}
	r.Config = &cfg
}

// WithWaiting is cfg as it would be with a yes to everything that waits.
func (r *ProjectRules) WithWaiting(cfg domain.Config) domain.Config {
	for _, o := range r.Waiting {
		switch o.Kind {
		case openPath:
			cfg.AllowedPaths = append(slices.Clone(cfg.AllowedPaths), o.Target)
		case openHost:
			cfg.AllowNet = append(slices.Clone(cfg.AllowNet), o.Target)
		}
	}
	return cfg
}

// ID names exactly what waits in this folder: a yes given with it can't
// cover anything that was added to the file since.
func (r *ProjectRules) ID() string {
	waiting := slices.Clone(r.Waiting)
	slices.SortFunc(waiting, func(a, b Opening) int { return strings.Compare(a.Kind+a.Target, b.Kind+b.Target) })
	b, _ := json.Marshal([]any{r.Dir, waiting})
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:16])
}

// YesCommand is what the person runs in the folder to allow what waits.
func (r *ProjectRules) YesCommand(identityFlag string) string {
	cmd := "aigate allow project "
	if identityFlag != "" {
		cmd += "--identity " + shellArg(identityFlag) + " "
	}
	return cmd + r.ID()
}

// Texts are the openings' Text.
func Texts(openings []Opening) []string {
	out := make([]string, len(openings))
	for i, o := range openings {
		out[i] = o.Text()
	}
	return out
}

// Things is "1 thing" or "3 things".
func Things(n int) string {
	if n == 1 {
		return "1 thing"
	}
	return fmt.Sprintf("%d things", n)
}

// projectPaths resolves the file's allowed_paths to real folders. Those are
// what the person says yes to and what the session gets: a link that points
// elsewhere tomorrow is a different folder.
func projectPaths(global, file *domain.Config, workDir string) ([]Opening, error) {
	unreadable := func(path string) error {
		// It would be read as a pattern again and could match other folders.
		return fmt.Errorf("%s: allowed_paths can't be used here: the name %s has one of %s in it. List what you need in your own config instead",
			projectConfigFile, SafeText(TildePath(path)), globChars())
	}
	if dir := CanonicalPath(workDir); len(file.AllowedPaths) > 0 && strings.ContainsAny(dir, globChars()) {
		return nil, unreadable(dir)
	}
	var out []Opening
	for _, entry := range file.AllowedPaths {
		if slices.Contains(global.AllowedPaths, entry) {
			continue // theirs already
		}
		if isPipe(entry) { // Windows; looking at a pipe would connect to it
			out = append(out, Opening{Kind: openPath, Target: entry})
			continue
		}
		matches, err := resolvePatterns([]string{entry}, workDir)
		if err != nil {
			return nil, fmt.Errorf("%s: allowed_paths: %s", projectConfigFile, SafeText(err.Error()))
		}
		for _, m := range matches {
			target := realTarget(m)
			if strings.ContainsAny(target, globChars()) {
				if _, err := os.Lstat(m); err != nil {
					continue // a pattern that matches nothing now
				}
				return nil, unreadable(target)
			}
			o := Opening{Kind: openPath, Target: target}
			if written := strings.TrimSuffix(entry, "/"); entry != target && written != TildePath(target) {
				o.note = "written as " + entry
			}
			out = append(out, o)
		}
	}
	return out, nil
}

func globChars() string {
	if runtime.GOOS == "windows" {
		return `*?[`
	}
	return `*?[\`
}

// realTarget resolves links in p, also when its last parts don't exist yet.
func realTarget(p string) string {
	if real, err := filepath.EvalSymlinks(p); err == nil {
		return real
	}
	p = filepath.Clean(p)
	if dir := filepath.Dir(p); dir != p {
		return filepath.Join(realTarget(dir), filepath.Base(p))
	}
	return p
}

func positive(n int) string {
	if n <= 0 {
		return ""
	}
	return strconv.Itoa(n)
}

var sizeRe = regexp.MustCompile(`^(\d+(?:\.\d+)?)([KMGT]?)(?:I?B)?$`)

// higher compares two limits such as 80, 512M or 4G. What it can't read
// counts as higher.
func higher(a, b string) bool {
	size := func(s string) (float64, bool) {
		m := sizeRe.FindStringSubmatch(strings.ToUpper(strings.TrimSpace(s)))
		if m == nil {
			return 0, false
		}
		n, err := strconv.ParseFloat(m[1], 64)
		return n * math.Pow(1024, float64(strings.Index(" KMGT", m[2]))), err == nil // no unit: index 0
	}
	x, okA := size(a)
	y, okB := size(b)
	return !okA || !okB || x > y
}
