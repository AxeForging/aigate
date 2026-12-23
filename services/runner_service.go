package services

import (
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/AxeForging/aigate/domain"
	"github.com/AxeForging/aigate/helpers"
)

type RunnerService struct {
	platform Platform
	audit    *AuditService
}

func NewRunnerService(platform Platform) *RunnerService {
	return &RunnerService{platform: platform}
}

func NewRunnerServiceWithAudit(platform Platform, audit *AuditService) *RunnerService {
	return &RunnerService{platform: platform, audit: audit}
}

func (s *RunnerService) Run(profile domain.SandboxProfile, cmd string, args []string) error {
	if s.audit != nil {
		s.audit.LogRunStarted(profile, cmd, args)
	}
	// Extract the base command name for deny_exec checking
	baseName := filepath.Base(cmd)
	for _, denied := range profile.Config.DenyExec {
		parts := strings.SplitN(denied, " ", 2)
		if len(parts) == 2 {
			// Subcommand rule: "command subcommand" — block only when subcommand is in args
			if parts[0] == baseName || parts[0] == cmd {
				for _, arg := range args {
					if arg == parts[1] {
						if s.audit != nil {
							s.audit.LogBlocked(profile, cmd, args, "deny_exec", "preflight", DenyExecBlock(denied).Reason)
						}
						return blockedErr{DenyExecBlock(denied)}
					}
				}
			}
		} else {
			// Full command rule: block all usage
			if denied == baseName || denied == cmd {
				if s.audit != nil {
					s.audit.LogBlocked(profile, cmd, args, "deny_exec", "preflight", DenyExecBlock(denied).Reason)
				}
				return blockedErr{DenyExecBlock(denied)}
			}
		}
	}

	if b, hidden := scopeHidesCommand(profile, cmd); hidden {
		if s.audit != nil {
			s.audit.LogBlocked(profile, cmd, args, "allowed_paths", "preflight", b.Reason)
		}
		return blockedErr{b}
	}

	if b := ConfigDirRefusal(profile); b != nil {
		if s.audit != nil {
			s.audit.LogBlocked(profile, cmd, args, "config_dir", "preflight", b.Reason)
		}
		return *b
	}

	stdout, stderr := buildOutputWriters(profile.Config.MaskStdout)
	if mw, ok := stdout.(*MaskingWriter); ok {
		defer mw.Flush() //nolint:errcheck
	}
	if mw, ok := stderr.(*MaskingWriter); ok {
		defer mw.Flush() //nolint:errcheck
	}
	if s.audit != nil {
		stdout = NewAuditWriter(stdout, s.audit, profile, cmd, args, "stdout")
		stderr = NewAuditWriter(stderr, s.audit, profile, cmd, args, "stderr")
		for _, w := range []io.Writer{stdout, stderr} {
			if aw, ok := w.(*auditWriter); ok {
				defer aw.Flush()
			}
		}
	}
	return s.platform.RunSandboxed(profile, cmd, args, stdout, stderr)
}

// buildOutputWriters returns (stdout, stderr) writers with masking applied when
// mask_stdout is configured, and os.Stdout/os.Stderr when it is not. Entries
// that can't be used are skipped; `aigate run` has said so by then.
func buildOutputWriters(cfg domain.MaskStdout) (io.Writer, io.Writer) {
	cfg, _ = UsableMasking(cfg)
	outMasker, err := NewMaskingWriter(os.Stdout, cfg)
	if err != nil || outMasker == nil { // no error is possible with usable entries
		return os.Stdout, os.Stderr
	}
	errMasker, _ := NewMaskingWriter(os.Stderr, cfg)
	return outMasker, errMasker
}

// blockedErr prints as the uniform block message and still matches
// helpers.ErrCommandBlocked for callers using errors.Is.
type blockedErr struct{ Block }

func (e blockedErr) Unwrap() error { return helpers.ErrCommandBlocked }
