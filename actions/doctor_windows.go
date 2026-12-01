//go:build windows

package actions

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"

	"github.com/AxeForging/aigate/domain"
	"github.com/AxeForging/aigate/services"
)

// windowsChecks runs a real AppContainer session against a file it must not
// reach, then says what Windows can't enforce: allow_net per host, and
// deny_exec on Windows' own programs.
func (a *DoctorAction) windowsChecks(cfg *domain.Config) []services.Check {
	if cfg == nil {
		cfg = &domain.Config{}
	}
	checks := []services.Check{a.appContainerCheck()}
	if closed := services.StatClosed(); len(closed) > 0 {
		checks = append(checks, services.Check{ID: "stat-roots", Group: "Sandbox", Name: "folders above home", Status: services.StatusWarn,
			Detail: "git, node and .cmd programs fail inside a session: Windows doesn't let it stat " + strings.Join(closed, " and "),
			Fix:    "aigate setup   # once, from an administrator terminal: lets app containers stat (not list) those folders"})
	}

	// Either way less than allow_net promises: Windows can't filter by host.
	net := services.Check{ID: "network", Group: "Sandbox", Name: "network", Status: services.StatusWarn,
		Detail: "sessions have no network, so agents can't reach their API: Windows can't filter by host, and allow_net is not applied there",
		Fix:    "aigate setup   # from an administrator terminal: sets windows_allow_network: true in ~/.aigate/config.yaml, the whole network"}
	if cfg.WindowsAllowNetwork {
		net.Detail, net.Fix = "sessions have the whole network (windows_allow_network): Windows can't filter by host, so allow_net is not applied", ""
	}
	checks = append(checks, net)

	if open := services.DenyExecUnenforced(cfg.DenyExec); len(open) > 0 {
		checks = append(checks, services.Check{ID: "deny-exec", Group: "Sandbox", Name: "deny_exec", Status: services.StatusWarn,
			Detail: "programs inside a session can still start " + strings.Join(open, ", ") +
				" (Windows' own files; blocking them needs admin rights). Starting them with aigate run is refused"})
	}
	if cfg.Judge.Enabled {
		checks = append(checks, services.Check{ID: "judge-windows", Group: "Sandbox", Name: "judge in sessions", Status: services.StatusWarn,
			Detail: "the judge's socket isn't reachable from inside a Windows session yet; only its local rules apply"})
	}
	return checks
}

func (a *DoctorAction) appContainerCheck() services.Check {
	c := services.Check{ID: "appcontainer", Group: "Sandbox", Name: "AppContainer", Status: services.StatusOK,
		Detail: "a session reads and writes its working directory and can't read a file outside it (tested)"}
	wd, err := os.MkdirTemp("", "aigate-doctor-")
	outside, err2 := os.MkdirTemp("", "aigate-doctor-")
	if err != nil || err2 != nil {
		c.Status, c.Detail = services.StatusWarn, "could not create a test folder"
		return c
	}
	defer func() { _ = os.RemoveAll(wd); _ = os.RemoveAll(outside); services.PruneSandboxState() }()
	secret := filepath.Join(outside, "secret.txt")
	_ = os.WriteFile(secret, []byte("aigate-doctor-canary"), 0o600)
	var out bytes.Buffer
	err = a.platform.RunSandboxed(domain.SandboxProfile{WorkDir: wd}, "cmd.exe",
		[]string{"/d", "/c", "type " + secret + " & echo ok> inside.txt"}, &out, &out)
	switch _, statErr := os.Stat(filepath.Join(wd, "inside.txt")); {
	case strings.Contains(out.String(), "aigate-doctor-canary"):
		c.Status, c.Detail = services.StatusFail, "a session read a file outside its working directory"
		c.Fix = "update aigate; report it with the output of: aigate doctor --report"
	case err != nil || statErr != nil:
		c.Status, c.Detail = services.StatusFail, "could not run a test session: "+firstLine(out.String()+" ")
		if err != nil {
			c.Detail = "could not start a test session: " + err.Error()
		}
		c.Fix = "aigate run -- cmd /c ver   # shows the full error"
	}
	return c
}
