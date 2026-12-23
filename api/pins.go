package api

import (
	"encoding/base64"
	"fmt"
	"net/netip"
	"net/url"
	"strings"
)

// PrivatePins: the public keys of Noo's server's private circles (docs/privacy/private-circles.md), standard base64, 64
// bytes each: the credential key, the endorsement key, the people's join key, and the agents' join key (W2, Osprey
// 283). They are the values the iPhone and Android Release builds pin (app/Config/Noo.xcconfig,
// android/app/build.gradle.kts; pins_test.go checks they match), printed on Noo's server by `noo-server private-keys`
// (deploy/ovh/PRIVATE-KEYS.md). The core refuses any other keys, so a server can't hand one agent keys of its own.
//
// JoinAgents is empty until Noo's server runs a server that derives it (the W2 server): step 3 of PRIVATE-KEYS.md prints
// it as NOO_PRIVATE_JOIN_AGENTS_KEY, then it goes here, and release/check-pins.sh checks it against prod's
// GET /v1/private/params. A real-use build refuses private circles while it is empty (ProductionPins).
var PrivatePins = struct{ Server, Endorse, Join, JoinAgents string }{
	Server:     "8PMh0dAiP/Gqg53zTyG3Yygo5uuCUUNRaVyFPBNTtHH4vfsWOI75KiaMpznPlSvzbSYiWPkx+ETK5TQLJYygFw==",
	Endorse:    "ztvTxN7e8t7Rh/5NOnbtnBPdmDc2c3j6c3h9DcMRNh+ybto9wAEnTK87gB7Zk0KfocJHzl8CdKtYr2hKrIxNAQ==",
	Join:       "kv3jsv4bdV3pfRCOk5xvFfJOTJZQuQj+ujsK0il1BDAyw55+XiOxsE0K/soNTSLmDfn2WLchVByep+rFT14fNg==",
	JoinAgents: "zq+pSZrQ1ITZgF247qxaL1S2OQqSJm5UdquZ38WMEzoOlbva+9SWr/DfEmNkOWPWfc3rsVpnbhRlA4BWZvmJHw==",
}

// Pins is what the core's `setup` takes: the key sets it accepts, and the agents' join key.
type Pins struct {
	Keys       []PinnedKeys `json:"pins"`
	JoinAgents string       `json:"join_agents_public,omitempty"`
}

// PinnedKeys is one set of the server's keys (noo-engine's PrivateKeys), standard base64.
type PinnedKeys struct {
	Server  string `json:"server_public"`
	Endorse string `json:"endorse_public"`
	Join    string `json:"join_public"`
}

// PinsFor: none for a local stack (loopback, a private address, localhost or *.local: its keys are its own and never
// pinned in a release; the core keeps the first it sees and refuses a change, as the apps' Debug builds do), Noo's server's
// for Noo's server, and an error for any other server: it fails closed (Osprey 367), so the server reached under another
// spelling (a case, :443, an IP, another name) never gets a server's first keys trusted.
func PinsFor(base string) (Pins, error) {
	u, err := url.Parse(strings.TrimSpace(base))
	if err != nil || u.Host == "" {
		return Pins{}, fmt.Errorf("not a server address: %q", base)
	}
	if localStack(u.Hostname()) {
		return Pins{}, nil
	}
	host := strings.ToLower(u.Host)
	if strings.EqualFold(u.Scheme, "https") {
		host = strings.TrimSuffix(host, ":443")
	}
	if strings.ToLower(u.Scheme)+"://"+host != Production || strings.Trim(u.Path, "/") != "" || u.RawQuery != "" {
		return Pins{}, fmt.Errorf("this noo-seal only pins Noo's server (%s), not %s", Production, u.Redacted())
	}
	return ProductionPins()
}

// localStack: a server that can only be a developer's own.
func localStack(host string) bool {
	h := strings.TrimSuffix(strings.ToLower(host), ".")
	if h == "localhost" || strings.HasSuffix(h, ".localhost") || strings.HasSuffix(h, ".local") {
		return true
	}
	ip, err := netip.ParseAddr(h)
	return err == nil && (ip.IsLoopback() || ip.IsPrivate())
}

// ProductionPins: all four keys, each 64 bytes, or an error that says which is missing.
func ProductionPins() (Pins, error) {
	p := PrivatePins
	for _, k := range []struct{ name, v string }{{"server", p.Server}, {"endorse", p.Endorse}, {"join", p.Join}, {"agents' join", p.JoinAgents}} {
		b, err := base64.StdEncoding.DecodeString(k.v)
		if err != nil || len(b) != 64 {
			return Pins{}, fmt.Errorf("this noo-seal doesn't pin Noo's server's %s key: private circles need a build that does", k.name)
		}
	}
	return Pins{Keys: []PinnedKeys{{p.Server, p.Endorse, p.Join}}, JoinAgents: p.JoinAgents}, nil
}
