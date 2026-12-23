package api

import (
	"encoding/base64"
	"os"
	"regexp"
	"strings"
	"testing"
)

// The pins are the apps' Release pins, byte for byte: the iPhone's xcconfig (URL-safe, no padding) and Android's
// release buildType (standard). A change on one side that the other misses fails here.
func TestPinsAreTheAppsReleasePins(t *testing.T) {
	// The public tree (opensource/export.sh) has no apps beside it: nothing to compare there. In Noo's repository a
	// missing file still fails below.
	if _, err := os.Stat("../../../app"); os.IsNotExist(err) {
		t.Skip("no apps beside this tree (the public repository)")
	}
	xc, err := os.ReadFile("../../../app/Config/Noo.xcconfig")
	if err != nil {
		t.Fatal(err)
	}
	gradle, err := os.ReadFile("../../../android/app/build.gradle.kts")
	if err != nil {
		t.Fatal(err)
	}
	release := string(gradle)
	if i := strings.Index(release, "release {"); i >= 0 {
		release = release[i:]
	}
	for _, k := range []struct{ name, pin string }{
		{"NOO_PRIVATE_SERVER_KEY", PrivatePins.Server},
		{"NOO_PRIVATE_ENDORSE_KEY", PrivatePins.Endorse},
		{"NOO_PRIVATE_JOIN_KEY", PrivatePins.Join},
	} {
		want, err := base64.StdEncoding.DecodeString(k.pin)
		if err != nil || len(want) != 64 {
			t.Fatalf("%s: not 64 bytes of base64", k.name)
		}
		m := regexp.MustCompile(k.name + `\[config=Release\] = (\S+)`).FindSubmatch(xc)
		if m == nil {
			t.Fatalf("%s: no Release value in Noo.xcconfig", k.name)
		}
		if ios, err := base64.RawURLEncoding.DecodeString(string(m[1])); err != nil || string(ios) != string(want) {
			t.Errorf("%s: the iPhone pins another key", k.name)
		}
		a := regexp.MustCompile(`"` + k.name + `", "\\"([^\\]+)\\""`).FindStringSubmatch(release)
		if a == nil || a[1] != k.pin {
			t.Errorf("%s: Android's release build pins another key", k.name)
		}
	}
}

func TestALocalStackGetsNoPins(t *testing.T) {
	for _, base := range []string{"http://127.0.0.1:8080", "http://localhost:9000/", "http://[::1]:8080", "http://192.168.1.20:8080",
		"http://10.0.0.5", "http://[fd00::5]:8080", "http://noo-dev.local:8080", "http://api.localhost"} {
		if p, err := PinsFor(base); err != nil || len(p.Keys) != 0 || p.JoinAgents != "" {
			t.Errorf("%s: %+v %v", base, p, err)
		}
	}
}

// Production always gets the pins, all four, or nothing at all: never the first keys a server offers.
func TestProductionNeedsEveryPin(t *testing.T) {
	kept := PrivatePins
	defer func() { PrivatePins = kept }()
	PrivatePins.JoinAgents = ""
	if _, err := PinsFor(Production); err == nil || !strings.Contains(err.Error(), "agents' join") {
		t.Fatalf("no agents' key: %v", err)
	}
	PrivatePins.JoinAgents = base64.StdEncoding.EncodeToString(make([]byte, 64))
	p, err := PinsFor(Production + "/")
	if err != nil || len(p.Keys) != 1 || p.Keys[0].Server != kept.Server || p.Keys[0].Join != kept.Join || p.JoinAgents != PrivatePins.JoinAgents {
		t.Fatalf("%+v %v", p, err)
	}
	PrivatePins.Endorse = "AAAA"
	if _, err := PinsFor(Production); err == nil || !strings.Contains(err.Error(), "endorse") {
		t.Fatalf("short endorse key: %v", err)
	}
}

// Osprey 367: prod under another spelling is still prod (pinned), and any other server is refused, never trusted as
// first seen.
func TestPinsFailClosed(t *testing.T) {
	kept := PrivatePins
	defer func() { PrivatePins = kept }()
	PrivatePins.JoinAgents = base64.StdEncoding.EncodeToString(make([]byte, 64))
	for _, base := range []string{"https://API.joinnoo.com", "https://api.joinnoo.com:443/", "HTTPS://api.joinnoo.com"} {
		if p, err := PinsFor(base); err != nil || len(p.Keys) != 1 {
			t.Errorf("%s: %+v %v", base, p, err)
		}
	}
	for _, base := range []string{"https://api.joinnoo.com/v1", "https://api.joinnoo.com:8443", "http://api.joinnoo.com",
		"https://51.38.1.2", "https://api2.joinnoo.com", "https://joinnoo.com", "https://8.8.8.8:443", "not a url"} {
		if _, err := PinsFor(base); err == nil {
			t.Errorf("%s: pinned nothing and didn't refuse", base)
		}
	}
}
