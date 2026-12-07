package release

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"
)

// Latest is where a release publishes its manifest (build.sh's noo-seal.json, + .minisig).
const Latest = "https://joinnoo.com/agents/noo-seal.json"

// TestManifest and TestKey (set with -ldflags -X by tools/noo-seal/e2e/run.sh only) point a local-stack build's
// `noo-seal update` at a release on 127.0.0.1 under a throwaway key. A real-use build (api.RealUse) ignores them, and
// publish-seal.sh never publishes a build that isn't one.
var TestManifest, TestKey string

const maxBinary = 64 << 20

// Manifest is noo-seal.json: one entry per platform, as Go names them.
type Manifest struct {
	Version   string `json:"version"`
	Platforms map[string]struct {
		File   string `json:"file"`
		URL    string `json:"url"`
		SHA256 string `json:"sha256"`
		Bytes  int64  `json:"bytes"`
	} `json:"platforms"`
}

// Updater fetches and checks a release. The zero value takes the real release: Latest, under the built-in key.
type Updater struct {
	Manifest string       // manifest URL (default Latest)
	Key      *Key         // default PublicKey()
	HTTP     *http.Client // default: 2 minutes
	GOOS     string       // default runtime's
	GOARCH   string
}

func (u Updater) get(ctx context.Context, url string, max int64) ([]byte, error) {
	if !strings.HasPrefix(url, "https://") && !strings.HasPrefix(url, "http://127.0.0.1:") {
		return nil, fmt.Errorf("refusing %s: releases come over https only", url)
	}
	c := u.HTTP
	if c == nil {
		c = &http.Client{Timeout: 2 * time.Minute}
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	resp, err := c.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return nil, fmt.Errorf("%s: HTTP %d", url, resp.StatusCode)
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, max+1))
	if err != nil {
		return nil, err
	}
	if int64(len(b)) > max {
		return nil, fmt.Errorf("%s: too big", url)
	}
	return b, nil
}

// signed fetches url and url.minisig, checks the signature and returns its trusted comment.
func (u Updater) signed(ctx context.Context, url string, max int64) ([]byte, string, error) {
	k := u.Key
	if k == nil {
		pk, err := ParseKey(PublicKeyFile)
		if err != nil {
			return nil, "", err
		}
		k = &pk
	}
	b, err := u.get(ctx, url, max)
	if err != nil {
		return nil, "", err
	}
	sig, err := u.get(ctx, url+".minisig", 4096)
	if err != nil {
		return nil, "", err
	}
	trusted, err := k.Verify(b, string(sig))
	if err != nil {
		return nil, "", fmt.Errorf("%s: %w", url, err)
	}
	return b, trusted, nil
}

// Check returns the signed manifest. Its signature must name noo-seal.json and the version it holds.
func (u Updater) Check(ctx context.Context) (Manifest, error) {
	url := u.Manifest
	if url == "" {
		url = Latest
	}
	b, trusted, err := u.signed(ctx, url, 1<<20)
	if err != nil {
		return Manifest{}, err
	}
	var m Manifest
	if err := json.Unmarshal(b, &m); err != nil || m.Version == "" {
		return Manifest{}, errors.New("the release manifest isn't readable")
	}
	if want := Trusted(m.Version, "noo-seal.json"); trusted != want {
		return Manifest{}, fmt.Errorf("%s: signed as %q, not %q", url, trusted, want)
	}
	return m, nil
}

// Fetch downloads this platform's file of m, checked twice: its own signature (naming the version and the file)
// and the SHA-256 in the signed manifest.
func (u Updater) Fetch(ctx context.Context, m Manifest) ([]byte, error) {
	goos, goarch := u.GOOS, u.GOARCH
	if goos == "" {
		goos, goarch = runtime.GOOS, runtime.GOARCH
	}
	p, ok := m.Platforms[goos+"/"+goarch]
	if !ok {
		return nil, fmt.Errorf("release %s has no noo-seal for %s/%s", m.Version, goos, goarch)
	}
	if p.File == "" || strings.ContainsAny(p.File, `/\`) {
		return nil, errors.New("the release manifest names a bad file")
	}
	b, trusted, err := u.signed(ctx, p.URL, maxBinary)
	if err != nil {
		return nil, err
	}
	if want := Trusted(m.Version, p.File); trusted != want {
		return nil, fmt.Errorf("%s: signed as %q, not %q", p.File, trusted, want)
	}
	sum := sha256.Sum256(b)
	if hex.EncodeToString(sum[:]) != strings.ToLower(p.SHA256) {
		return nil, fmt.Errorf("%s: its SHA-256 isn't the one in the signed manifest", p.File)
	}
	return b, nil
}

// Newer says whether version a is after b (x.y.z; a "-dev" or other suffix is before the plain version).
func Newer(a, b string) bool {
	pa, sa := parseVersion(a)
	pb, sb := parseVersion(b)
	for i := range pa {
		if pa[i] != pb[i] {
			return pa[i] > pb[i]
		}
	}
	return sa == "" && sb != ""
}

func parseVersion(v string) ([3]int, string) {
	v, suffix, _ := strings.Cut(strings.TrimPrefix(v, "v"), "-")
	var n [3]int
	for i, p := range strings.SplitN(v, ".", 3) {
		n[i], _ = strconv.Atoi(p)
	}
	return n, suffix
}

// Replace puts b in place of the file at exe, atomically: a new file beside it, then a rename. On Windows a running
// .exe can't be overwritten but can be renamed, so the old one moves to exe.old first.
func Replace(exe string, b []byte) error {
	dir := filepath.Dir(exe)
	tmp, err := os.CreateTemp(dir, ".noo-seal-update-*")
	if err != nil {
		return fmt.Errorf("can't write next to %s: %w", exe, err)
	}
	defer os.Remove(tmp.Name())
	if _, err := tmp.Write(b); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Chmod(tmp.Name(), 0o755); err != nil {
		return err
	}
	if runtime.GOOS == "windows" {
		os.Remove(exe + ".old")
		if err := os.Rename(exe, exe+".old"); err != nil {
			return err
		}
	}
	return os.Rename(tmp.Name(), exe)
}
