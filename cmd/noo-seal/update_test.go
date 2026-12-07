package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"noo/seal/api"
	"noo/seal/release"
)

func TestUpdateCommand(t *testing.T) {
	sk, _ := release.GenerateKey()
	mux := http.NewServeMux()
	srv := httptest.NewServer(mux)
	defer srv.Close()
	serve := func(path, name string, b []byte, s *release.SecretKey) {
		sig, _ := s.Sign(b, release.Trusted("0.2.0", name))
		mux.HandleFunc(path, func(w http.ResponseWriter, _ *http.Request) { w.Write(b) })
		mux.HandleFunc(path+".minisig", func(w http.ResponseWriter, _ *http.Request) { w.Write([]byte(sig)) })
	}
	bin := []byte("noo-seal 0.2.0")
	sum := sha256.Sum256(bin)
	m, _ := json.Marshal(map[string]any{"version": "0.2.0", "platforms": map[string]any{"linux/amd64": map[string]any{
		"file": "noo-seal-linux-amd64", "url": srv.URL + "/0.2.0/noo-seal-linux-amd64", "sha256": hex.EncodeToString(sum[:])}}})
	serve("/noo-seal.json", "noo-seal.json", m, &sk)
	serve("/0.2.0/noo-seal-linux-amd64", "noo-seal-linux-amd64", bin, &sk)

	exe := filepath.Join(t.TempDir(), "noo-seal")
	os.WriteFile(exe, []byte("noo-seal 0.1.0"), 0o755)
	t.Setenv("NOO_SEAL_UPDATE_EXE", exe)
	oldU, oldV := updater, api.Version
	defer func() { updater, api.Version = oldU, oldV }()
	updater = release.Updater{Manifest: srv.URL + "/noo-seal.json", Key: &sk.Key, GOOS: "linux", GOARCH: "amd64"}
	api.Version = "0.1.0"

	var out bytes.Buffer
	if err := run([]string{"update", "--check"}, nil, &out, &out); err != nil || !strings.Contains(out.String(), `"up_to_date":false`) {
		t.Fatalf("check: %v %s", err, out.String())
	}
	if got, _ := os.ReadFile(exe); string(got) != "noo-seal 0.1.0" {
		t.Fatal("--check replaced the file")
	}
	out.Reset()
	if err := run([]string{"update"}, nil, &out, &out); err != nil || !strings.Contains(out.String(), `"updated":"0.2.0"`) {
		t.Fatalf("update: %v %s", err, out.String())
	}
	if got, _ := os.ReadFile(exe); !bytes.Equal(got, bin) {
		t.Fatalf("file is %q", got)
	}

	// The built-in key isn't the test key: the same release is refused, and nothing changes.
	os.WriteFile(exe, []byte("noo-seal 0.1.0"), 0o755)
	updater.Key = nil
	if err := run([]string{"update"}, nil, &out, &out); err == nil || !strings.Contains(err.Error(), "another key") {
		t.Fatalf("a release under another key: %v", err)
	}
	if got, _ := os.ReadFile(exe); string(got) != "noo-seal 0.1.0" {
		t.Fatal("a refused update changed the file")
	}

	out.Reset()
	if err := run([]string{"version"}, nil, &out, &out); err != nil || !strings.Contains(out.String(), release.PublicKey()) {
		t.Fatalf("version doesn't show the release key: %s", out.String())
	}
	if !strings.Contains(out.String(), "servers: a local stack only") {
		t.Fatalf("a test build says it talks to production: %s", out.String())
	}
}
