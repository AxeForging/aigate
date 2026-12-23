package services

import (
	"errors"
	"fmt"
	"strings"

	"github.com/AxeForging/aigate/domain"
)

// macNetwork is the one reason every message about it gives.
const macNetwork = "macOS can't limit the network to a list of hosts yet"

// HostListRefusal says why a session with this profile must not start on
// goos: macOS can't limit the network to a list of hosts yet. Nil means go
// ahead.
func HostListRefusal(goos string, profile domain.SandboxProfile) error {
	if goos != "darwin" || len(profile.Config.AllowNet) == 0 {
		return nil
	}
	return errors.New("[aigate] can't start: " + macNetwork + ", and allow_net has hosts" + inFiles(profile.AllowNetFiles) + ".\n" +
		"  To run with the whole network open, " + hostListFix(profile.AllowNetFiles) + ".\n" +
		"  Files, commands and masking stay protected.")
}

func inFiles(files []string) string {
	if len(files) == 0 {
		return ""
	}
	return " in " + strings.Join(files, " and ")
}

func hostListFix(files []string) string {
	where := "your config"
	if len(files) > 0 {
		where = strings.Join(files, " and in ")
	}
	return "set `allow_net: []` in " + where
}

// AllowNetFiles names the config files that list allow_net hosts.
func (s *ConfigService) AllowNetFiles(global, project *domain.Config) []string {
	var files []string
	if global != nil && len(global.AllowNet) > 0 {
		path, _ := s.GlobalConfigPath()
		files = append(files, TildePath(path))
	}
	if project != nil && len(project.AllowNet) > 0 {
		files = append(files, "this folder's "+projectConfigFile)
	}
	return files
}

// NetworkChecks is doctor's view of the same decision. Only macOS needs it:
// Linux tests its firewall and Windows has its own check.
func NetworkChecks(goos string, profile domain.SandboxProfile) []Check {
	if goos != "darwin" {
		return nil
	}
	c := Check{
		ID: "network", Group: "Sandbox", Name: "network", Status: StatusNote,
		Detail: "sessions have the whole network: " + macNetwork,
	}
	if HostListRefusal(goos, profile) != nil {
		c.Status = StatusFail
		c.Detail = "sessions won't start: " + macNetwork + ", and allow_net has hosts" + inFiles(profile.AllowNetFiles)
		c.Fix = hostListFix(profile.AllowNetFiles) + "   # sessions then have the whole network"
	}
	return []Check{c}
}

// ExplainHostList corrects e, the answer for a command, where no session
// starts at all. What another rule blocks keeps its own reason.
func ExplainHostList(goos string, profile domain.SandboxProfile, e Explanation) Explanation {
	if HostListRefusal(goos, profile) == nil || !e.Allowed && e.Rule != "allow_net" {
		return e
	}
	return e.set(AccessBlocked, LayerSandbox, "allow_net", "no session starts: "+macNetwork+", and allow_net has hosts"+inFiles(profile.AllowNetFiles),
		hostListFix(profile.AllowNetFiles))
}

// DefaultConfigFor is the config `aigate init` writes on goos. On macOS it has
// no allow_net hosts, or no session would start with it.
func (s *ConfigService) DefaultConfigFor(goos string) *domain.Config {
	cfg := s.InitDefaultConfig()
	if goos == "darwin" {
		cfg.AllowNet = []string{}
	}
	return cfg
}

// noteOpenNetwork explains an empty allow_net to whoever opens the file.
func noteOpenNetwork(goos string, data []byte) []byte {
	const empty = "\nallow_net: []\n"
	if goos != "darwin" {
		return data
	}
	return []byte(strings.Replace(string(data), empty, "\n# Empty: sessions have the whole network. "+macNetwork+";\n# with hosts here no session starts on a Mac."+empty, 1))
}

// HostListWarning is what status and `deny net` print when cfg has hosts that
// keep sessions from starting on goos.
func HostListWarning(goos string, cfg *domain.Config) string {
	if HostListRefusal(goos, domain.SandboxProfile{Config: *cfg}) == nil {
		return ""
	}
	return fmt.Sprintf("Warning: %s. No session starts on this Mac until allow_net is empty again.", macNetwork)
}
