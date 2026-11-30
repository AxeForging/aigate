//go:build !windows

package actions

import (
	"github.com/AxeForging/aigate/domain"
	"github.com/AxeForging/aigate/services"
)

func (a *DoctorAction) windowsChecks(*domain.Config) []services.Check { return nil }
