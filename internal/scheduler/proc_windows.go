//go:build windows

package scheduler

import (
	"os/exec"
)

func configureProcGroup(cmd *exec.Cmd) {}

func signalTerminateGroup(cmd *exec.Cmd) error {
	if cmd.Process == nil {
		return nil
	}
	return cmd.Process.Kill()
}

func signalKillGroup(cmd *exec.Cmd) error {
	if cmd.Process == nil {
		return nil
	}
	return cmd.Process.Kill()
}
