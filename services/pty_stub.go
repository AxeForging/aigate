//go:build !linux && !darwin

package services

import (
	"io"
	"os"
	"os/exec"
)

func runSession(cmd *exec.Cmd, stdout, stderr io.Writer) error {
	cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, stdout, stderr
	return cmd.Run()
}
