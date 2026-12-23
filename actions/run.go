package actions

import (
	"fmt"
	"os"
	"runtime"
	"slices"
	"strconv"
	"strings"

	"github.com/AxeForging/aigate/domain"
	"github.com/AxeForging/aigate/helpers"
	"github.com/AxeForging/aigate/services"
	"github.com/urfave/cli"
)

type RunAction struct {
	runner    *services.RunnerService
	configSvc *services.ConfigService
	platform  services.Platform
}

func NewRunAction(r *services.RunnerService, c *services.ConfigService, p services.Platform) *RunAction {
	return &RunAction{runner: r, configSvc: c, platform: p}
}

func (a *RunAction) Execute(c *cli.Context) error {
	if c.Bool("verbose") {
		helpers.SetupLogger("debug")
	}

	args := c.Args()
	if len(args) == 0 {
		return fmt.Errorf("usage: aigate run -- <command> [args...]")
	}

	cmd := args[0]
	var cmdArgs []string
	if len(args) > 1 {
		cmdArgs = args[1:]
	}

	workDir, _ := os.Getwd()
	ask := func(r *services.ProjectRules) { askForProject(r, c.String("identity")) }
	globalCfg, profile, _, err := buildRunProfile(a.configSvc, workDir, c.String("identity"), c.StringSlice("allow-path"), ask)
	if err != nil {
		return err
	}
	if err := services.HostListRefusal(runtime.GOOS, profile); err != nil {
		return err
	}
	merged, identity := &profile.Config, profile.Identity
	profile.ReadPaths = c.StringSlice("allow-read")
	if profile.Ports, err = parsePorts(c.StringSlice("port")); err != nil {
		return err
	}
	judgeOff, err := judgeOffForRun(a.configSvc, c.String("judge"), &profile)
	if err != nil {
		return err
	}
	if !judgeOff {
		stopJudge, err := startJudgeBroker(a.configSvc, globalCfg, &profile)
		if err != nil {
			return err
		}
		defer stopJudge()
	}

	helpers.Log.Debug().
		Str("command", cmd).
		Strs("args", cmdArgs).
		Str("platform", a.platform.Name()).
		Int("deny_read", len(merged.DenyRead)).
		Int("deny_exec", len(merged.DenyExec)).
		Int("allow_net", len(merged.AllowNet)).
		Int("allowed_paths", len(merged.AllowedPaths)).
		Msg("Running sandboxed command")

	var unusable []string
	if merged.MaskStdout, unusable = services.UsableMasking(merged.MaskStdout); len(unusable) > 0 {
		fmt.Fprintf(os.Stderr, "[aigate] warning: mask_stdout: skipped entries this version can't use: %s\n", strings.Join(unusable, "; "))
	}
	printIdentityBanner(globalCfg, identity)
	printSandboxBanner(merged, workDir)
	for _, port := range profile.Ports {
		fmt.Fprintf(os.Stderr, "[aigate] port %d: a server the agent starts on it opens at http://localhost:%d\n", port, port)
	}

	return a.runner.Run(profile, cmd, cmdArgs)
}

// buildRunProfile resolves everything `aigate run` enforces: global +
// project config, session --allow-path, identity and its narrowed scope.
// `aigate explain` and `aigate status` use it too, so they can't disagree.
// ask, when set, may get the person's yes for what the project file opens.
func buildRunProfile(configSvc *services.ConfigService, workDir, identityFlag string, allowPaths []string, ask func(*services.ProjectRules)) (*domain.Config, domain.SandboxProfile, *services.ProjectRules, error) {
	fail := func(err error) (*domain.Config, domain.SandboxProfile, *services.ProjectRules, error) {
		return nil, domain.SandboxProfile{}, nil, err
	}
	globalCfg, err := configSvc.LoadGlobal()
	if err != nil {
		return fail(fmt.Errorf("%w", helpers.ErrNotInitialized))
	}
	// A broken project config must stop the run: ignoring it would silently
	// drop its deny rules.
	project, err := configSvc.ProjectRules(globalCfg, workDir, identityFlag)
	if err != nil {
		return fail(err)
	}
	if ask != nil {
		ask(project)
	}
	merged := configSvc.Merge(globalCfg, project.Config)
	for _, p := range allowPaths {
		if !slices.Contains(merged.AllowedPaths, p) {
			merged.AllowedPaths = append(merged.AllowedPaths, p)
		}
	}
	identity, err := resolveRunIdentity(globalCfg, merged, identityFlag, workDir)
	if err != nil {
		return fail(err)
	}
	return globalCfg, domain.SandboxProfile{
		Config:        *merged,
		WorkDir:       workDir,
		Identity:      identity,
		AllowNetFiles: configSvc.AllowNetFiles(globalCfg, project.File),
		// Judge provider credentials stay outside, judge on or off.
		UnsetEnv: services.JudgeCredentialEnv(globalCfg.Judge),
	}, project, nil
}

// resolveRunIdentity picks the identity for this run and narrows merged's
// allowed_paths to it. Fatal problems with the chosen identity (or ones that
// concern several identities) stop the run; others are printed as warnings.
func resolveRunIdentity(global, merged *domain.Config, flag, workDir string) (*domain.ResolvedIdentity, error) {
	svc := services.NewIdentityService()
	id, err := svc.Resolve(global, flag, workDir)
	if err != nil {
		return nil, err
	}
	if id == nil {
		return nil, nil
	}

	var fatal []string
	for _, p := range svc.Validate(global) {
		relevant := p.Identity == "" || p.Identity == id.Name
		line := p.Message
		if p.Fix != "" {
			line += ". Fix: " + p.Fix
		}
		if p.Fatal && relevant {
			fatal = append(fatal, line)
		} else if relevant {
			fmt.Fprintln(os.Stderr, "[aigate] warning: "+line)
		}
	}
	if len(fatal) > 0 {
		return nil, fmt.Errorf("can't run as identity %q:\n  %s", id.Name, strings.Join(fatal, "\n  "))
	}

	allowed, err := svc.EffectiveAllowedPaths(merged, id, workDir)
	if err != nil {
		return nil, err
	}
	merged.AllowedPaths = allowed
	return id, nil
}

// printIdentityBanner says which identity is active and why, so users never
// have to guess whose logins a session can see.
func printIdentityBanner(global *domain.Config, id *domain.ResolvedIdentity) {
	switch {
	case id != nil:
		fmt.Fprintf(os.Stderr, "[aigate] identity: %s (%s)\n", id.Name, id.Reason)
	case len(global.Identities) > 0:
		fmt.Fprintln(os.Stderr, "[aigate] identity: none (pick one with --identity NAME, or bind this folder: aigate identity use NAME)")
	}
}

// printSandboxBanner prints active restrictions to stderr so AI agents
// (and users) can see exactly what is enforced inside the sandbox.
func printSandboxBanner(cfg *domain.Config, workDir string) {
	fmt.Fprintln(os.Stderr, "[aigate] sandbox active")
	if len(cfg.DenyRead) > 0 {
		fmt.Fprintf(os.Stderr, "[aigate] deny_read: %s\n", services.SafeList(cfg.DenyRead))
	}
	if len(cfg.DenyExec) > 0 {
		fmt.Fprintf(os.Stderr, "[aigate] deny_exec: %s\n", services.SafeList(cfg.DenyExec))
	}
	if len(cfg.AllowNet) > 0 && runtime.GOOS != "windows" { // there the sandbox says what the network is
		fmt.Fprintf(os.Stderr, "[aigate] allow_net: %s (all other outbound connections will be blocked)\n", services.SafeList(cfg.AllowNet))
	}
	if runtime.GOOS == "darwin" {
		fmt.Fprintln(os.Stderr, "[aigate] network: all of it (macOS can't limit it to a list of hosts yet)")
	}
	if len(cfg.AllowedPaths) > 0 {
		fmt.Fprintf(os.Stderr, "[aigate] allowed_paths: %s (plus the working directory; the rest of $HOME is hidden)\n", services.SafeList(cfg.AllowedPaths))
		if home, err := os.UserHomeDir(); err == nil && workDir == home {
			fmt.Fprintln(os.Stderr, "[aigate] WARNING: running from your home directory — allowed_paths scoping cannot be enforced (the working directory is always accessible). cd into a project directory to enable it.")
		}
	}
	if masking := cfg.MaskStdout.All(); len(masking.Presets) > 0 || len(masking.Patterns) > 0 {
		var parts []string
		if len(masking.Presets) > 0 {
			parts = append(parts, strings.Join(masking.Presets, ", "))
		}
		if len(masking.Patterns) > 0 {
			parts = append(parts, fmt.Sprintf("+%d custom pattern(s)", len(masking.Patterns)))
		}
		fmt.Fprintf(os.Stderr, "[aigate] mask_stdout: %s\n", strings.Join(parts, "; "))
	}
}

// parsePorts reads --port values (1–65535, no duplicates).
func parsePorts(raw []string) ([]int, error) {
	var ports []int
	for _, r := range raw {
		p, err := strconv.Atoi(strings.TrimSpace(r))
		if err != nil || p < 1 || p > 65535 {
			return nil, fmt.Errorf("--port %q: want a port number from 1 to 65535, e.g. --port 3000", r)
		}
		if !slices.Contains(ports, p) {
			ports = append(ports, p)
		}
	}
	return ports, nil
}
