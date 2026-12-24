//go:build !windows

package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"syscall"
	"testing"
	"time"

	"noo/seal/store"
)

// D33: pair's wait lives as long as the command, and an AI app ends a command with its turn, or its chat: the owner's
// yes then came to no one. So pair also leaves a second noo-seal (pair --resume) in a session of its own, out of the
// terminal's and the AI app's reach, which takes over once pair is gone, until the wait's end. Two steps, so the one
// left is no child of pair's: an AI app that ends a command with everything it started doesn't end it.
const backgroundEnv = "NOO_SEAL_PAIR_BACKGROUND" // "off": none; "detach", "wait": the two steps

// startBackgroundWait starts the background wait for this process; the log's path, "" when none started.
func startBackgroundWait(a *store.Agent) string {
	if testing.Testing() || os.Getenv(backgroundEnv) != "" {
		return ""
	}
	return spawnResume(a, "detach", os.Getpid())
}

// detachWait is the background wait's first step: it starts the second, and ends at once.
func detachWait(a *store.Agent) bool {
	if os.Getenv(backgroundEnv) != "detach" {
		return false
	}
	pid, _ := strconv.Atoi(os.Getenv(backgroundEnv + "_FOR"))
	spawnResume(a, "wait", pid)
	return true
}

// waitForPair is the second step's start: nothing while pair (pid) still waits itself; true once it's paired.
func waitForPair(a *store.Agent) bool {
	pid, _ := strconv.Atoi(os.Getenv(backgroundEnv + "_FOR"))
	if os.Getenv(backgroundEnv) != "wait" || pid <= 1 {
		return false
	}
	for syscall.Kill(pid, 0) == nil {
		time.Sleep(pollEvery())
		if a.Reread() == nil && a.Paired() {
			return true
		}
	}
	return a.Reread() == nil && a.Paired()
}

func spawnResume(a *store.Agent, step string, pid int) string {
	exe, err := os.Executable()
	if err != nil || os.MkdirAll(a.Home, 0o700) != nil {
		return ""
	}
	log := filepath.Join(a.Home, "pair.log")
	f, err := os.OpenFile(log, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return ""
	}
	defer f.Close()
	cmd := exec.Command(exe, "pair", "--resume")
	cmd.Env = append(os.Environ(), backgroundEnv+"="+step, backgroundEnv+"_FOR="+strconv.Itoa(pid), "NOO_SEAL_NO_OPEN=1")
	cmd.Stdout, cmd.Stderr = f, f
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	if cmd.Start() != nil {
		return ""
	}
	if step == "detach" {
		_ = cmd.Wait() // it starts the second step and ends: that one has no parent here
	} else {
		_ = cmd.Process.Release()
	}
	return log
}
