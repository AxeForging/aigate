package services

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
)

// projectYesDir, in ~/.aigate, has one file per project folder: two sessions
// that start at once in different projects never write the same one. Sessions
// can't reach ~/.aigate, so only the person can say yes.
const projectYesDir = "projects"

// projectYes is what the person allowed one folder to open.
type projectYes struct {
	Dir     string    `json:"dir"`
	Allowed []Opening `json:"allowed"`

	path string
}

func (s *ConfigService) yesPath(dir string) (string, error) {
	base, err := s.GlobalConfigDir()
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256([]byte(dir))
	return filepath.Join(base, projectYesDir, hex.EncodeToString(sum[:16])+".json"), nil
}

// loadYes returns what dir has a yes for. A file that can't be read or is for
// another folder counts as no yes.
func (s *ConfigService) loadYes(dir string) (projectYes, error) {
	path, err := s.yesPath(dir)
	if err != nil {
		return projectYes{}, err
	}
	yes := readYes(path)
	if yes.Dir != dir {
		yes = projectYes{}
	}
	yes.Dir, yes.path = dir, path
	return yes, nil
}

func readYes(path string) (yes projectYes) {
	b, err := os.ReadFile(path)
	if err != nil || json.Unmarshal(b, &yes) != nil {
		return projectYes{}
	}
	return yes
}

// save replaces the file in one step, so another session never reads half.
func (y projectYes) save() error {
	if len(y.Allowed) == 0 {
		if err := os.Remove(y.path); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		return nil
	}
	if err := os.MkdirAll(filepath.Dir(y.path), 0o700); err != nil {
		return err
	}
	b, err := json.MarshalIndent(y, "", "  ")
	if err != nil {
		return err
	}
	f, err := os.CreateTemp(filepath.Dir(y.path), ".new-*") // 0600
	if err != nil {
		return err
	}
	_, err = f.Write(append(b, '\n'))
	if err = errors.Join(err, f.Close()); err == nil {
		err = os.Rename(f.Name(), y.path)
	}
	if err != nil {
		_ = os.Remove(f.Name())
	}
	return err
}

// stillAsked is what of the person's yes the file still asks for.
func (r *ProjectRules) stillAsked() []Opening {
	return slices.DeleteFunc(slices.Clone(r.asks), func(o Opening) bool { return !o.coveredBy(r.yes.Allowed) })
}

// Forget drops the yes for what is no longer in the file, so a line that
// comes back is asked about again.
func (r *ProjectRules) Forget() error {
	still := r.stillAsked()
	if slices.EqualFunc(still, r.yes.Allowed, Opening.same) {
		return nil
	}
	r.yes.Allowed = still
	return r.yes.save()
}

// SayYes allows everything that waits, also when it can't be remembered.
func (r *ProjectRules) SayYes() error {
	waiting := r.Waiting
	r.yes.Allowed = slices.DeleteFunc(slices.Clone(r.asks), func(o Opening) bool {
		return !o.coveredBy(r.yes.Allowed) && !slices.ContainsFunc(waiting, o.same)
	})
	r.Allowed, r.Waiting = append(r.Allowed, waiting...), nil
	r.apply()
	if err := r.yes.save(); err != nil {
		return fmt.Errorf("can't remember your yes: %w", err)
	}
	return nil
}

// AllowedProject is a folder with a remembered yes.
type AllowedProject struct {
	Dir     string
	Allowed []Opening
}

// AllowedProjects lists every folder with a remembered yes.
func (s *ConfigService) AllowedProjects() ([]AllowedProject, error) {
	base, err := s.GlobalConfigDir()
	if err != nil {
		return nil, err
	}
	files, err := filepath.Glob(filepath.Join(base, projectYesDir, "*.json"))
	if err != nil {
		return nil, err
	}
	var out []AllowedProject
	for _, f := range files {
		if yes := readYes(f); yes.Dir != "" {
			out = append(out, AllowedProject{yes.Dir, yes.Allowed})
		}
	}
	slices.SortFunc(out, func(a, b AllowedProject) int { return strings.Compare(a.Dir, b.Dir) })
	return out, nil
}

// WithdrawYes forgets the yes for dir and returns what it allowed.
func (s *ConfigService) WithdrawYes(dir string) ([]Opening, error) {
	yes, err := s.loadYes(CanonicalPath(dir))
	if err != nil {
		return nil, err
	}
	was := yes.Allowed
	yes.Allowed = nil
	return was, yes.save()
}
