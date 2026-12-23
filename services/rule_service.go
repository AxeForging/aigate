package services

import (
	"fmt"
	"net"
	"regexp"
	"slices"
	"strings"

	"github.com/AxeForging/aigate/domain"
	"github.com/AxeForging/aigate/helpers"
)

type RuleService struct{}

func NewRuleService() *RuleService {
	return &RuleService{}
}

func (s *RuleService) AddDenyRule(cfg *domain.Config, ruleType domain.RuleType, patterns []string) error {
	if len(patterns) == 0 {
		return fmt.Errorf("%w: no patterns provided", helpers.ErrInvalidRule)
	}
	switch ruleType {
	case domain.RuleTypeRead:
		cfg.DenyRead = appendUnique(cfg.DenyRead, patterns)
	case domain.RuleTypeExec:
		cfg.DenyExec = appendUnique(cfg.DenyExec, patterns)
	case domain.RuleTypeNet:
		for _, p := range patterns {
			if !canBeHost(p) {
				return fmt.Errorf("%w: %q can't be a host; write one name or IP address, such as api.example.com, without https://, port or *", helpers.ErrInvalidRule, p)
			}
		}
		cfg.AllowNet = appendUnique(cfg.AllowNet, patterns)
	default:
		return fmt.Errorf("%w: unknown rule type %q", helpers.ErrInvalidRule, ruleType)
	}
	return nil
}

var hostRe = regexp.MustCompile(`^(?i:[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?\.)*(?i:[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?)\.?$`)

// canBeHost reports whether allow_net can work with s: a name to look up or an
// IP address.
func canBeHost(s string) bool {
	return net.ParseIP(s) != nil || len(strings.TrimSuffix(s, ".")) <= 253 && hostRe.MatchString(s)
}

func (s *RuleService) RemoveRule(cfg *domain.Config, ruleType domain.RuleType, patterns []string) error {
	if len(patterns) == 0 {
		return fmt.Errorf("%w: no patterns provided", helpers.ErrInvalidRule)
	}
	switch ruleType {
	case domain.RuleTypeRead:
		cfg.DenyRead = removePatterns(cfg.DenyRead, patterns)
	case domain.RuleTypeExec:
		cfg.DenyExec = removePatterns(cfg.DenyExec, patterns)
	case domain.RuleTypeNet:
		if len(cfg.AllowNet) == 0 {
			return fmt.Errorf("%w: allow_net is empty, so sessions have the whole network; to limit it to some hosts: aigate deny net --except HOST", helpers.ErrInvalidRule)
		}
		left := removePatterns(cfg.AllowNet, patterns)
		if !slices.ContainsFunc(left, canBeHost) {
			return fmt.Errorf("%w: without a host in allow_net, sessions would have the whole network, so nothing was removed; if you want that, set `allow_net: []` in %s", helpers.ErrInvalidRule, "~/"+globalConfigDir+"/"+globalConfigFile)
		}
		cfg.AllowNet = left
	default:
		return fmt.Errorf("%w: unknown rule type %q", helpers.ErrInvalidRule, ruleType)
	}
	return nil
}

// AddAllowedPaths adds paths to the session scope. Unlike the deny rules,
// allowed_paths is an allowlist: adding entries widens what the sandbox may
// access (and having any entries at all turns scope mode on).
func (s *RuleService) AddAllowedPaths(cfg *domain.Config, paths []string) error {
	if len(paths) == 0 {
		return fmt.Errorf("%w: no paths provided", helpers.ErrInvalidRule)
	}
	cfg.AllowedPaths = appendUnique(cfg.AllowedPaths, paths)
	return nil
}

// RemoveAllowedPaths removes paths from the session scope.
func (s *RuleService) RemoveAllowedPaths(cfg *domain.Config, paths []string) error {
	if len(paths) == 0 {
		return fmt.Errorf("%w: no paths provided", helpers.ErrInvalidRule)
	}
	cfg.AllowedPaths = removePatterns(cfg.AllowedPaths, paths)
	return nil
}

func (s *RuleService) ListRules(cfg *domain.Config) []domain.Rule {
	var rules []domain.Rule
	if len(cfg.DenyRead) > 0 {
		rules = append(rules, domain.Rule{
			Type:     domain.RuleTypeRead,
			Patterns: cfg.DenyRead,
		})
	}
	if len(cfg.DenyExec) > 0 {
		rules = append(rules, domain.Rule{
			Type:     domain.RuleTypeExec,
			Patterns: cfg.DenyExec,
		})
	}
	if len(cfg.AllowNet) > 0 {
		rules = append(rules, domain.Rule{
			Type:     domain.RuleTypeNet,
			Patterns: cfg.AllowNet,
		})
	}
	if len(cfg.AllowedPaths) > 0 {
		rules = append(rules, domain.Rule{
			Type:     domain.RuleTypePath,
			Patterns: cfg.AllowedPaths,
		})
	}
	return rules
}

func (s *RuleService) IsCommandBlocked(cfg *domain.Config, cmd string, args []string) bool {
	for _, denied := range cfg.DenyExec {
		parts := strings.SplitN(denied, " ", 2)
		if len(parts) == 2 {
			// Subcommand rule: "command subcommand"
			if parts[0] == cmd {
				for _, arg := range args {
					if arg == parts[1] {
						return true
					}
				}
			}
		} else {
			// Full command rule
			if denied == cmd {
				return true
			}
		}
	}
	return false
}

func removePatterns(slice, patterns []string) []string {
	toRemove := make(map[string]bool, len(patterns))
	for _, p := range patterns {
		toRemove[p] = true
	}
	var result []string
	for _, v := range slice {
		if !toRemove[v] {
			result = append(result, v)
		}
	}
	return result
}
