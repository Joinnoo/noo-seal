package main

import "noo/seal/store"

// D33's background wait is for macOS and Linux: on Windows, pair waits as long as its command (pair --resume goes on).
func startBackgroundWait(*store.Agent) string { return "" }

func detachWait(*store.Agent) bool { return false }

func waitForPair(*store.Agent) bool { return false }
