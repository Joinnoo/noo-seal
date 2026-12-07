package release

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestBuiltInKey(t *testing.T) {
	k, err := ParseKey(PublicKeyFile)
	if err != nil {
		t.Fatalf("the embedded release key: %v", err)
	}
	if k.String() != PublicKey() || !strings.Contains(PublicKeyFile, k.KeyID()) {
		t.Fatalf("minisign.pub doesn't hold one consistent key: %q", PublicKeyFile)
	}
}

func TestSignVerify(t *testing.T) {
	sk, err := GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	back, err := ParseSecretKey(sk.File())
	if err != nil || back.String() != sk.String() {
		t.Fatalf("secret key file doesn't read back: %v", err)
	}
	pub, err := ParseKey(sk.Key.File())
	if err != nil {
		t.Fatal(err)
	}
	msg := []byte("noo-seal-linux-amd64 bytes")
	sig, err := back.Sign(msg, Trusted("1.2.3", "noo-seal-linux-amd64"))
	if err != nil {
		t.Fatal(err)
	}
	if tc, err := pub.Verify(msg, sig); err != nil || tc != "noo-seal 1.2.3 noo-seal-linux-amd64" {
		t.Fatalf("verify: %q %v", tc, err)
	}
	if _, err := pub.Verify([]byte("noo-seal-linux-amd64 byteS"), sig); err == nil {
		t.Fatal("a changed file verified")
	}
	lines := strings.Split(sig, "\n")
	lines[2] = "trusted comment: noo-seal 9.9.9 noo-seal-linux-amd64"
	if _, err := pub.Verify(msg, strings.Join(lines, "\n")); err == nil {
		t.Fatal("a changed trusted comment verified")
	}
	other, _ := GenerateKey()
	if _, err := other.Key.Verify(msg, sig); err == nil {
		t.Fatal("another key verified it")
	}
	if _, err := back.Sign(msg, "two\nlines"); err == nil {
		t.Fatal("a two-line trusted comment was signed")
	}
	bad := []byte(sk.File())
	bad[len(bad)-5] ^= 1
	if _, err := ParseSecretKey(string(bad)); err == nil {
		t.Fatal("a damaged secret key was read")
	}
}

// A key and signature made by aead.dev/minisign v0.3.0, an independent implementation (its legacy "Ed" form, not
// the prehashed "ED" that noo-seal-sign writes; build.sh's files are cross-checked the other way, see README).
var minisignVector = struct{ pub, msg, sig, trusted string }{
	pub: "untrusted comment: minisign public key: 678112A64C353328\nRWQoMzVMphKBZ9REaSQZg+izF4eU9sLVVTwtIEBGThPkdeEC5Oacqupq\n",
	msg: "noo-seal: the release key's vector\n",
	sig: "untrusted comment: from aead.dev/minisign\n" +
		"RWQoMzVMphKBZ8h32y1F+pxXz/o80X8qpKmaGoGxsGHhOtCtyXbS0wZDPsVdnfQPY6z1CHTU+w603b6EWPxpgQK5ii2hIF+OHQw=\n" +
		"trusted comment: noo-seal test\n" +
		"fcAFs4t3g3WFu+H+Px6Pg9A8/cpZhaIBjuJT47KJeSmxWFY6BtZYPzDtdNIM0QC8e7WIKB7rtlvc1AKz2KbQAg==\n",
	trusted: "noo-seal test",
}

func TestMinisignVector(t *testing.T) {
	k, err := ParseKey(minisignVector.pub)
	if err != nil {
		t.Fatal(err)
	}
	tc, err := k.Verify([]byte(minisignVector.msg), minisignVector.sig)
	if err != nil || tc != minisignVector.trusted {
		t.Fatalf("minisign's own signature: %q %v", tc, err)
	}
}

func TestNewer(t *testing.T) {
	for _, c := range []struct {
		a, b string
		want bool
	}{{"0.1.1", "0.1.0", true}, {"0.1.0", "0.1.0", false}, {"0.1.0", "0.1.0-dev", true}, {"0.1.0-dev", "0.1.0", false},
		{"0.10.0", "0.9.9", true}, {"0.1.0", "0.2.0", false}, {"1.0.0", "0.99.99", true}} {
		if got := Newer(c.a, c.b); got != c.want {
			t.Errorf("Newer(%s, %s) = %v", c.a, c.b, got)
		}
	}
}

// release is a signed release on a test server: noo-seal.json and one file per platform, as build.sh lays it out.
func release(t *testing.T, sk SecretKey, version string, files map[string][]byte) *httptest.Server {
	t.Helper()
	mux := http.NewServeMux()
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	m := map[string]any{"version": version, "platforms": map[string]any{}}
	put := func(path string, b []byte, name string) {
		sig, err := sk.Sign(b, Trusted(version, name))
		if err != nil {
			t.Fatal(err)
		}
		mux.HandleFunc(path, func(w http.ResponseWriter, _ *http.Request) { w.Write(b) })
		mux.HandleFunc(path+".minisig", func(w http.ResponseWriter, _ *http.Request) { w.Write([]byte(sig)) })
	}
	for plat, b := range files {
		name := "noo-seal-" + strings.ReplaceAll(plat, "/", "-")
		sum := sha256.Sum256(b)
		m["platforms"].(map[string]any)[plat] = map[string]any{"file": name, "url": srv.URL + "/" + version + "/" + name,
			"sha256": hex.EncodeToString(sum[:]), "bytes": len(b)}
		put("/"+version+"/"+name, b, name)
	}
	mb, _ := json.Marshal(m)
	put("/noo-seal.json", mb, "noo-seal.json")
	return srv
}

func TestUpdate(t *testing.T) {
	sk, _ := GenerateKey()
	srv := release(t, sk, "0.2.0", map[string][]byte{"linux/amd64": []byte("new noo-seal"), "darwin/arm64": []byte("mac")})
	u := Updater{Manifest: srv.URL + "/noo-seal.json", Key: &sk.Key, GOOS: "linux", GOARCH: "amd64"}
	ctx := context.Background()
	m, err := u.Check(ctx)
	if err != nil || m.Version != "0.2.0" {
		t.Fatalf("check: %+v %v", m, err)
	}
	b, err := u.Fetch(ctx, m)
	if err != nil || string(b) != "new noo-seal" {
		t.Fatalf("fetch: %q %v", b, err)
	}
	exe := filepath.Join(t.TempDir(), "noo-seal")
	os.WriteFile(exe, []byte("old"), 0o755)
	if err := Replace(exe, b); err != nil {
		t.Fatal(err)
	}
	if got, _ := os.ReadFile(exe); string(got) != "new noo-seal" {
		t.Fatalf("replaced with %q", got)
	}
	if st, _ := os.Stat(exe); st.Mode().Perm()&0o100 == 0 {
		t.Fatal("not executable")
	}

	// Another key's release: refused.
	other, _ := GenerateKey()
	if _, err := (Updater{Manifest: u.Manifest, Key: &other.Key}).Check(ctx); err == nil {
		t.Fatal("a release signed by another key was taken")
	}
	// Another platform's signed file passed off as this one's: its trusted comment names the other file.
	m.Platforms["linux/amd64"] = m.Platforms["darwin/arm64"]
	p := m.Platforms["linux/amd64"]
	p.File = "noo-seal-linux-amd64"
	m.Platforms["linux/amd64"] = p
	if _, err := u.Fetch(ctx, m); err == nil || !strings.Contains(err.Error(), "signed as") {
		t.Fatalf("another platform's file was taken: %v", err)
	}
	// A manifest claiming another version than its signature names.
	m2, _ := u.Check(ctx)
	m2.Version = "0.3.0"
	if _, err := u.Fetch(ctx, m2); err == nil {
		t.Fatal("a file signed for 0.2.0 was taken as 0.3.0")
	}
	// Plain http to anywhere but this computer: refused.
	if _, err := (Updater{Manifest: "http://joinnoo.com/agents/noo-seal.json"}).Check(ctx); err == nil {
		t.Fatal("plain http taken")
	}
}
