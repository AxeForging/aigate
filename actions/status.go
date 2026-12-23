package actions

import (
	"fmt"
	"os"
	"runtime"

	"github.com/AxeForging/aigate/helpers"
	"github.com/AxeForging/aigate/services"
	"github.com/urfave/cli"
)

type StatusAction struct {
	configSvc *services.ConfigService
	platform  services.Platform
}

func NewStatusAction(c *services.ConfigService, p services.Platform) *StatusAction {
	return &StatusAction{configSvc: c, platform: p}
}

func (a *StatusAction) Execute(c *cli.Context) error {
	if c.Bool("verbose") {
		helpers.SetupLogger("debug")
	}

	fmt.Printf("Platform: %s/%s\n", runtime.GOOS, runtime.GOARCH)
	fmt.Printf("Sandbox engine: %s\n\n", a.platform.Name())

	// Check config
	if !a.configSvc.ConfigExists() {
		fmt.Println("Status: NOT INITIALIZED")
		fmt.Println("  Run 'aigate init' to set up the sandbox")
		return nil
	}

	cfg, err := a.configSvc.LoadGlobal()
	if err != nil {
		return fmt.Errorf("failed to load config: %w", err)
	}

	workDir, _ := os.Getwd()
	_, profile, project, projectErr := buildRunProfile(a.configSvc, workDir, "", nil, nil)
	if projectErr == nil {
		cfg = &profile.Config // what `aigate run` enforces in this folder
	}

	fmt.Println("Status: INITIALIZED")
	fmt.Printf("  Group: %s\n", cfg.Group)
	fmt.Printf("  User:  %s\n\n", cfg.User)

	// Check group/user existence
	groupExists, _ := a.platform.GroupExists(cfg.Group)
	userExists, _ := a.platform.UserExists(cfg.User)
	fmt.Printf("OS State:\n")
	fmt.Printf("  Group exists: %v\n", groupExists)
	fmt.Printf("  User exists:  %v\n\n", userExists)

	if projectErr != nil {
		fmt.Printf("This folder: no session starts here: %v\n\n", projectErr)
	} else {
		printProject(os.Stdout, project)
	}

	// Show rules
	fmt.Println("Deny Read Rules:")
	if len(cfg.DenyRead) == 0 {
		fmt.Println("  (none)")
	}
	for _, r := range cfg.DenyRead {
		fmt.Printf("  - %s\n", services.SafeText(r))
	}

	fmt.Println("\nDeny Exec Rules:")
	if len(cfg.DenyExec) == 0 {
		fmt.Println("  (none)")
	}
	for _, r := range cfg.DenyExec {
		fmt.Printf("  - %s\n", services.SafeText(r))
	}

	fmt.Println("\nAllowed Network Domains:")
	if len(cfg.AllowNet) == 0 {
		fmt.Println("  (none - all network allowed)")
	}
	for _, r := range cfg.AllowNet {
		fmt.Printf("  - %s\n", services.SafeText(r))
	}

	if w := services.HostListWarning(runtime.GOOS, cfg); w != "" {
		fmt.Println("  " + w)
	}
	if runtime.GOOS == "windows" {
		fmt.Printf("  Windows can't filter by host, so this list is not applied there: sessions get no network,\n")
		fmt.Printf("  or all of it with windows_allow_network (now: %v)\n", cfg.WindowsAllowNetwork)
	}

	fmt.Println("\nScope (allowed_paths):")
	if len(cfg.AllowedPaths) == 0 {
		if runtime.GOOS == "windows" {
			fmt.Println("  (none - only the working directory is accessible in the sandbox)")
		} else {
			fmt.Println("  (off - $HOME fully accessible in the sandbox)")
		}
	} else {
		fmt.Println("  Only the working directory and these paths are accessible;")
		fmt.Println("  the rest of $HOME is hidden inside the sandbox:")
		for _, r := range cfg.AllowedPaths {
			fmt.Printf("  - %s\n", services.SafeText(tildePath(r)))
		}
	}

	fmt.Printf("\nResource Limits:\n")
	fmt.Printf("  Max Memory:  %s\n", services.SafeText(cfg.ResourceLimits.MaxMemory))
	fmt.Printf("  Max CPU:     %d%%\n", cfg.ResourceLimits.MaxCPUPercent)
	fmt.Printf("  Max PIDs:    %d\n", cfg.ResourceLimits.MaxPIDs)

	return nil
}
