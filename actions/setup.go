package actions

import (
	"errors"
	"fmt"
	"runtime"

	"github.com/AxeForging/aigate/helpers"
	"github.com/AxeForging/aigate/services"
	"github.com/urfave/cli"
)

type SetupAction struct {
	platform  services.Platform
	configSvc *services.ConfigService
}

func NewSetupAction(p services.Platform, c *services.ConfigService) *SetupAction {
	return &SetupAction{platform: p, configSvc: c}
}

func (a *SetupAction) Execute(c *cli.Context) error {
	if c.Bool("verbose") {
		helpers.SetupLogger("debug")
	}

	group := c.String("group")
	user := c.String("user")

	helpers.Log.Info().Str("platform", a.platform.Name()).Msg("Setting up aigate system resources")

	// Create group — skip if already exists
	helpers.Log.Info().Str("group", group).Msg("Creating sandbox group")
	if err := a.platform.CreateGroup(group); err != nil {
		if errors.Is(err, helpers.ErrAlreadyInit) {
			helpers.Log.Info().Str("group", group).Msg("group already exists, skipping")
		} else {
			return fmt.Errorf("failed to create group: %w", err)
		}
	}

	// Create user — skip if already exists
	helpers.Log.Info().Str("user", user).Str("group", group).Msg("Creating sandbox user")
	if err := a.platform.CreateUser(user, group); err != nil {
		if errors.Is(err, helpers.ErrAlreadyInit) {
			helpers.Log.Info().Str("user", user).Msg("user already exists, skipping")
		} else {
			return fmt.Errorf("failed to create user: %w", err)
		}
	}

	fmt.Printf("System setup complete\n")
	fmt.Printf("  Group: %s\n", group)
	fmt.Printf("  User:  %s\n", user)
	if runtime.GOOS != "windows" {
		return nil // --no-network only matters on Windows, where sessions have no network by default
	}
	msg, err := a.setWindowsNetwork(!c.Bool("no-network"))
	if err != nil {
		return err
	}
	fmt.Println(msg)
	return nil
}

// setWindowsNetwork sets windows_allow_network in the global config (never a
// project's): without it a Windows session can't reach its agent's API.
func (a *SetupAction) setWindowsNetwork(on bool) (string, error) {
	cfg, err := a.configSvc.LoadGlobal()
	if errors.Is(err, helpers.ErrConfigNotFound) {
		cfg = a.configSvc.InitDefaultConfig()
	} else if err != nil {
		return "", err
	}
	msg := "Sessions get the network (windows_allow_network: true): Windows can't filter by host; run `aigate setup --no-network` to keep them offline."
	if !on {
		msg = "Sessions stay offline (windows_allow_network off): agents can't reach their API; run `aigate setup` to give them the network."
	}
	if cfg.WindowsAllowNetwork == on {
		return "Already set. " + msg, nil
	}
	cfg.WindowsAllowNetwork = on
	if err := a.configSvc.SaveGlobal(cfg); err != nil {
		return "", fmt.Errorf("failed to save config: %w", err)
	}
	return msg, nil
}
