package main

import (
	"context"
	"io"
	"os"
	"path/filepath"
	"strings"

	"noo/seal/api"
	"noo/seal/release"
)

// updater is the real release; tests point it at their own server and key.
var updater = release.Updater{}

// update takes the newest release when the person asks (no auto-update): the manifest and the file each carry a
// signature by the release key built into this binary, naming the version and the file, and the file's SHA-256 is
// the signed manifest's. Anything else is refused, and the running noo-seal stays as it is.
func update(args []string, stdout io.Writer) error {
	check := len(args) == 1 && args[0] == "--check"
	if len(args) > 1 || (len(args) == 1 && !check) {
		return usageErr{}
	}
	if updater.Manifest == "" && api.RealUse != "yes" {
		if release.TestManifest == "" {
			return refuse("this build talks to the local stack only: it doesn't fetch updates from joinnoo.com")
		}
		// A local-stack build made by tools/noo-seal/e2e/run.sh: its own release on 127.0.0.1, under a throwaway key.
		k, err := release.ParseKey(release.TestKey)
		if err != nil || !strings.HasPrefix(release.TestManifest, "http://127.0.0.1:") {
			return refuse("this build's test release isn't a local one")
		}
		updater = release.Updater{Manifest: release.TestManifest, Key: &k}
	}
	ctx := context.Background()
	m, err := updater.Check(ctx)
	if err != nil {
		return refuse("no update: %v", err)
	}
	if !release.Newer(m.Version, api.Version) {
		return printJSON(stdout, map[string]any{"version": api.Version, "latest": m.Version, "up_to_date": true})
	}
	if check {
		return printJSON(stdout, map[string]any{"version": api.Version, "latest": m.Version, "up_to_date": false, "then": "noo-seal update"})
	}
	b, err := updater.Fetch(ctx, m)
	if err != nil {
		return refuse("no update: %v", err)
	}
	exe := os.Getenv("NOO_SEAL_UPDATE_EXE") // tests only: the file to replace
	if exe == "" {
		if exe, err = os.Executable(); err != nil {
			return err
		}
		if exe, err = filepath.EvalSymlinks(exe); err != nil {
			return err
		}
	}
	if err := release.Replace(exe, b); err != nil {
		return refuse("the new noo-seal is checked but couldn't be put in place: %v", err)
	}
	return printJSON(stdout, map[string]any{"updated": m.Version, "from": api.Version, "file": exe})
}
