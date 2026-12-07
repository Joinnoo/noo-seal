//go:build !windows

package main

import (
	"os"
	"os/exec"
	"syscall"
)

// lockFile holds an exclusive lock on f while the process lives: one watch per agent.
func lockFile(f *os.File) error {
	return syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB)
}

// shellCommand runs command in its own process group; stop ends the whole group (all it started).
func shellCommand(command string) (cmd *exec.Cmd, stop func()) {
	cmd = exec.Command("/bin/sh", "-c", command)
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	return cmd, func() { _ = syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL) }
}
