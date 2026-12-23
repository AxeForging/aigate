package services

import (
	"bytes"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"slices"

	"github.com/AxeForging/aigate/domain"
	"github.com/AxeForging/aigate/helpers"
	"gopkg.in/yaml.v3"
)

const (
	globalConfigDir   = ".aigate"
	globalConfigFile  = "config.yaml"
	projectConfigFile = ".aigate.yaml"
)

type ConfigService struct{}

func NewConfigService() *ConfigService {
	return &ConfigService{}
}

func (s *ConfigService) GlobalConfigPath() (string, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return "", fmt.Errorf("failed to get home directory: %w", err)
	}
	return filepath.Join(home, globalConfigDir, globalConfigFile), nil
}

func (s *ConfigService) GlobalConfigDir() (string, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return "", fmt.Errorf("failed to get home directory: %w", err)
	}
	return filepath.Join(home, globalConfigDir), nil
}

func (s *ConfigService) LoadGlobal() (*domain.Config, error) {
	path, err := s.GlobalConfigPath()
	if err != nil {
		return nil, err
	}
	return s.loadFromFile(path)
}

func (s *ConfigService) LoadProject(workDir string) (*domain.Config, error) {
	path := filepath.Join(workDir, projectConfigFile)
	data, err := readProjectFile(path)
	if data == nil || err != nil {
		return nil, err
	}
	if err := rejectProjectIdentityKeys(path, data); err != nil {
		return nil, err
	}
	var cfg domain.Config
	if err := yaml.Unmarshal(data, &cfg); err != nil {
		return nil, fmt.Errorf("failed to parse config %s: %s", path, SafeText(err.Error()))
	}
	return &cfg, nil
}

// maxProjectFile is far more than any real .aigate.yaml.
const maxProjectFile = 1 << 20

// readProjectFile reads the file once; everything is decided on that content.
// Nil without a file. One that is there but can't be read is an error: its
// deny rules would be missing.
func readProjectFile(path string) ([]byte, error) {
	if _, err := os.Lstat(path); os.IsNotExist(err) {
		return nil, nil
	}
	info, err := os.Stat(path) // follows a link; opening a pipe would hang
	if err != nil {
		return nil, fmt.Errorf("failed to read config %s: %w", path, err)
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("failed to read config %s: not a regular file", path)
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("failed to read config %s: %w", path, err)
	}
	defer func() { _ = f.Close() }()
	data := bytes.NewBuffer([]byte{})
	if _, err := io.Copy(data, io.LimitReader(f, maxProjectFile+1)); err != nil {
		return nil, fmt.Errorf("failed to read config %s: %w", path, err)
	}
	if data.Len() > maxProjectFile {
		return nil, fmt.Errorf("failed to read config %s: larger than 1 MB", path)
	}
	return data.Bytes(), nil
}

// projectIdentityKeys may only appear in the global config: a cloned repo
// must not be able to pick (or widen) one of the user's identities.
var projectIdentityKeys = []string{"identity", "default_identity", "identities", "identity_bindings"}

func rejectProjectIdentityKeys(path string, data []byte) error {
	var raw map[string]any
	if err := yaml.Unmarshal(data, &raw); err != nil {
		return fmt.Errorf("failed to parse config %s: %s", path, SafeText(err.Error()))
	}
	if _, ok := raw["judge"]; ok {
		return fmt.Errorf("%s sets \"judge\", but judge settings live only in ~/.aigate/config.yaml (a cloned repo must not be able to turn it off). "+
			"Remove it from the project config", path)
	}
	for _, key := range projectIdentityKeys {
		if _, ok := raw[key]; ok {
			return fmt.Errorf("%s sets %q, but a project config can't choose your identity (a cloned repo could pick your work logins). "+
				"Remove it and bind this folder instead: aigate identity use NAME", path, key)
		}
	}
	return nil
}

func (s *ConfigService) loadFromFile(path string) (*domain.Config, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, helpers.ErrConfigNotFound
		}
		return nil, fmt.Errorf("failed to read config %s: %w", path, err)
	}
	var cfg domain.Config
	if err := yaml.Unmarshal(data, &cfg); err != nil {
		return nil, fmt.Errorf("failed to parse config %s: %w", path, err)
	}
	return &cfg, nil
}

func (s *ConfigService) SaveGlobal(cfg *domain.Config) error {
	dir, err := s.GlobalConfigDir()
	if err != nil {
		return err
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return fmt.Errorf("failed to create config directory: %w", err)
	}
	path := filepath.Join(dir, globalConfigFile)
	data, err := yaml.Marshal(cfg)
	if err != nil {
		return fmt.Errorf("failed to marshal config: %w", err)
	}
	if err := os.WriteFile(path, noteOpenNetwork(runtime.GOOS, data), 0o644); err != nil {
		return fmt.Errorf("failed to write config: %w", err)
	}
	return nil
}

func (s *ConfigService) Merge(global, project *domain.Config) *domain.Config {
	if project == nil {
		return global
	}
	merged := *global
	if len(project.DenyRead) > 0 {
		merged.DenyRead = appendUnique(merged.DenyRead, project.DenyRead)
	}
	if len(project.DenyExec) > 0 {
		merged.DenyExec = appendUnique(merged.DenyExec, project.DenyExec)
	}
	if len(project.AllowNet) > 0 {
		merged.AllowNet = appendUnique(merged.AllowNet, project.AllowNet)
	}
	if len(project.AllowedPaths) > 0 {
		merged.AllowedPaths = appendUnique(merged.AllowedPaths, project.AllowedPaths)
		merged.ScopeFromProject = project.ScopeFromProject
	}
	if project.ResourceLimits.MaxMemory != "" {
		merged.ResourceLimits.MaxMemory = project.ResourceLimits.MaxMemory
	}
	if project.ResourceLimits.MaxCPUPercent > 0 {
		merged.ResourceLimits.MaxCPUPercent = project.ResourceLimits.MaxCPUPercent
	}
	if project.ResourceLimits.MaxPIDs > 0 {
		merged.ResourceLimits.MaxPIDs = project.ResourceLimits.MaxPIDs
	}
	more := domain.MaskStdout{Patterns: project.MaskStdout.Patterns}
	for _, p := range project.MaskStdout.Presets {
		if !slices.Contains(merged.MaskStdout.Presets, p) {
			more.Presets = append(more.Presets, p)
		}
	}
	if len(more.Presets)+len(more.Patterns) > 0 {
		merged.MaskStdout.Project = &more
	}
	return &merged
}

func (s *ConfigService) InitDefaultConfig() *domain.Config {
	return &domain.Config{
		Group: "ai-agents",
		User:  "ai-runner",
		DenyRead: []string{
			".env",
			".env.*",
			"secrets/",
			"credentials/",
			"~/.ssh/",
			"*.pem",
			"*.key",
			"*.p12",
			"~/.aws/",
			"~/.gcloud/",
			"~/.kube/config",
			"~/.npmrc",
			"~/.pypirc",
			"terraform.tfstate",
			"*.tfvars",
		},
		DenyExec: []string{
			"curl",
			"wget",
			"nc",
			"ncat",
			"netcat",
			"ssh",
			"scp",
			"rsync",
			"ftp",
			"kubectl delete",
			"kubectl exec",
		},
		AllowNet: []string{
			"api.anthropic.com",
			"api.openai.com",
			"api.github.com",
			"registry.npmjs.org",
			"proxy.golang.org",
		},
		// Scope: the working directory is always accessible; these cover the
		// config/cache dirs common agent tools need. Everything else in $HOME
		// is hidden (unreadable and unwritable) inside the sandbox.
		AllowedPaths: []string{
			"~/.cache",
			"~/.config",
			"~/.local",
			"~/.claude",
			"~/.claude.json",
			"~/.npm",
		},
		ResourceLimits: domain.ResourceLimits{
			MaxMemory:     "4G",
			MaxCPUPercent: 80,
			MaxPIDs:       1000,
		},
		MaskStdout: domain.MaskStdout{
			Presets: []string{
				"openai",
				"anthropic",
				"aws_key",
				"aws_secret",
				"github",
				"bearer",
				"cloudflare",
				"gitlab",
				"slack",
				"stripe",
				"google",
				"npm",
				"huggingface",
				"jwt",
				"url_password",
				"secret_value",
			},
		},
	}
}

func (s *ConfigService) ConfigExists() bool {
	path, err := s.GlobalConfigPath()
	if err != nil {
		return false
	}
	_, err = os.Stat(path)
	return err == nil
}

func (s *ConfigService) RemoveConfig() error {
	dir, err := s.GlobalConfigDir()
	if err != nil {
		return err
	}
	return os.RemoveAll(dir)
}

func appendUnique(base, extra []string) []string {
	seen := make(map[string]bool, len(base))
	for _, v := range base {
		seen[v] = true
	}
	for _, v := range extra {
		if !seen[v] {
			base = append(base, v)
			seen[v] = true
		}
	}
	return base
}

// MissingDefaultPresets lists the default mask presets cfg doesn't enable,
// in default order: a config written by an older aigate misses newer ones.
func (s *ConfigService) MissingDefaultPresets(cfg *domain.Config) []string {
	var missing []string
	for _, p := range s.InitDefaultConfig().MaskStdout.Presets {
		if !slices.Contains(cfg.MaskStdout.Presets, p) {
			missing = append(missing, p)
		}
	}
	return missing
}

// oldNamePattern is the catch-all aigate up to 1.3 wrote into every config,
// before the secret_value preset. It hides the name along with the value and
// also hits code such as token = getToken().
var oldNamePattern = domain.MaskPattern{
	Regex:           `(?:api_?key|secret|password|passwd|token|credential)\s*[=:]\s*\S+`,
	CaseInsensitive: true,
}

// HasOldNamePattern reports whether cfg still carries aigate's own old
// catch-all, letter for letter. A pattern someone edited is theirs.
func (s *ConfigService) HasOldNamePattern(cfg *domain.Config) bool {
	return slices.Contains(cfg.MaskStdout.Patterns, oldNamePattern)
}

// UpgradeMasking enables the default presets cfg misses and drops the old
// catch-all, which secret_value replaces. It reports what it changed.
func (s *ConfigService) UpgradeMasking(cfg *domain.Config) (added []string, replaced bool) {
	added = s.MissingDefaultPresets(cfg)
	cfg.MaskStdout.Presets = append(cfg.MaskStdout.Presets, added...)
	replaced = s.HasOldNamePattern(cfg)
	cfg.MaskStdout.Patterns = slices.DeleteFunc(cfg.MaskStdout.Patterns, func(p domain.MaskPattern) bool { return p == oldNamePattern })
	return added, replaced
}
