package actions

import (
	"fmt"
	"runtime"
	"strings"

	"github.com/AxeForging/aigate/helpers"
	"github.com/AxeForging/aigate/services"
	"github.com/urfave/cli"
)

type InitAction struct {
	configSvc *services.ConfigService
}

func NewInitAction(c *services.ConfigService) *InitAction {
	return &InitAction{configSvc: c}
}

func (a *InitAction) Execute(c *cli.Context) error {
	if c.Bool("verbose") {
		helpers.SetupLogger("debug")
	}

	if c.Bool("upgrade") {
		return a.upgrade()
	}
	if !c.Bool("force") && a.configSvc.ConfigExists() {
		return fmt.Errorf("%w: use --force to reinitialize", helpers.ErrAlreadyInit)
	}

	cfg := a.configSvc.DefaultConfigFor(runtime.GOOS)
	if err := a.configSvc.SaveGlobal(cfg); err != nil {
		return fmt.Errorf("failed to save config: %w", err)
	}

	configPath, _ := a.configSvc.GlobalConfigPath()
	fmt.Printf("aigate initialized\n")
	fmt.Printf("  Config: %s\n", configPath)
	if runtime.GOOS == "darwin" {
		fmt.Printf("  Network: open. macOS can't limit it to a list of hosts yet, so sessions reach every host (allow_net is empty).\n")
	}
	fmt.Printf("\nNext steps:\n")
	if runtime.GOOS == "windows" {
		fmt.Printf("  aigate setup                   # Once, from an administrator terminal: lets git and node run in sessions\n")
	} else {
		fmt.Printf("  sudo aigate setup              # Create OS group/user (one-time)\n")
	}
	fmt.Printf("  aigate deny read .env secrets/  # Add file restrictions\n")
	fmt.Printf("  aigate run -- claude            # Run AI tool in sandbox\n")
	return nil
}

// upgrade adds what newer aigate versions protect by default (today: mask
// presets, in place of the pattern older versions wrote) without touching the user's own rules. A no-op leaves the file
// untouched.
func (a *InitAction) upgrade() error {
	cfg, err := a.configSvc.LoadGlobal()
	if err != nil {
		return fmt.Errorf("no config to upgrade yet; create one with: aigate init")
	}
	added, replaced := a.configSvc.UpgradeMasking(cfg)
	if len(added) == 0 && !replaced {
		fmt.Println("Config already up to date: every built-in secret format is masked.")
		return nil
	}
	if err := a.configSvc.SaveGlobal(cfg); err != nil {
		return fmt.Errorf("failed to save config: %w", err)
	}
	path, _ := a.configSvc.GlobalConfigPath()
	if len(added) > 0 {
		fmt.Printf("Added %d secret formats to output masking: %s\n", len(added), strings.Join(added, ", "))
	}
	if replaced {
		fmt.Println("Removed the name=value pattern older versions wrote; secret_value does its job, keeps the name visible")
		fmt.Println("  and leaves code such as token = getToken() alone.")
	}
	fmt.Printf("  Config: %s (your other rules are unchanged)\n", services.TildePath(path))
	return nil
}
