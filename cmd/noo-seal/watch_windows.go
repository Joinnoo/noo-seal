//go:build windows

package main

import (
	"os"
	"os/exec"

	"golang.org/x/sys/windows"
)

// lockFile holds an exclusive lock on f while the process lives: one watch per agent.
func lockFile(f *os.File) error {
	return windows.LockFileEx(windows.Handle(f.Fd()), windows.LOCKFILE_EXCLUSIVE_LOCK|windows.LOCKFILE_FAIL_IMMEDIATELY, 0, 1, 0,
		&windows.Overlapped{})
}

func shellCommand(command string) (cmd *exec.Cmd, stop func()) {
	cmd = exec.Command("cmd", "/C", command)
	return cmd, func() { _ = cmd.Process.Kill() }
}
