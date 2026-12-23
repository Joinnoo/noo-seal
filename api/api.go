// Package api is the little of Noo's HTTP API noo-seal calls: pairing, reading logs, keys and circles, and (D15)
// uploading a photo it sealed. It never sends a write on a circle; what the agent writes goes through Noo's hosted MCP,
// sealed here first, and names those uploads.
package api

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// Production is Noo's API. RealUse is set at build time (-ldflags "-X noo/seal/api.RealUse=yes") for release
// builds; otherwise only a local stack answers.
const Production = "https://api.joinnoo.com"

var RealUse = "no"

// Version is set at build time.
var Version = "0.1.0-dev"

// ProtocolVersion is what noo-seal sends as Noo-Protocol. 12: it opens sealed writes (protocol 12), as its core does.
// K10: at 8 it made every named circle it is in not sealed-ready again each time it spoke after its core (14), and a
// phone that had written sealed there then waited for ever (409 named_only). Not 13 (private routes) nor 14 (moves):
// those stay its core's.
var ProtocolVersion = "12"

// CheckServer: the local stack always, the production API only with RealUse, nothing else ever.
func CheckServer(base string) error {
	u, err := url.Parse(base)
	if err != nil || u.Host == "" {
		return fmt.Errorf("not a server address: %q", base)
	}
	switch u.Hostname() {
	case "127.0.0.1", "localhost", "::1":
		return nil
	}
	if strings.TrimRight(base, "/") == Production {
		if RealUse == "yes" {
			return nil
		}
		return fmt.Errorf("Noo's production server isn't open to agents yet; use a local stack")
	}
	return fmt.Errorf("noo-seal talks only to a local Noo server or %s, not %s", Production, u.Hostname())
}

// Error is a server's refusal.
type Error struct {
	Status int
	Code   string
}

func (e *Error) Error() string {
	if e.Code != "" {
		return fmt.Sprintf("HTTP %d %s", e.Status, e.Code)
	}
	return fmt.Sprintf("HTTP %d", e.Status)
}

type Client struct {
	Base  string
	Token string
	http  *http.Client
}

func New(base, token string) (*Client, error) {
	if err := CheckServer(base); err != nil {
		return nil, err
	}
	return &Client{Base: strings.TrimRight(base, "/"), Token: token, http: &http.Client{
		Timeout: 30 * time.Second,
		// Never follow a redirect: the token would go with it.
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}}, nil
}

// Do sends one request; out (a pointer) gets the JSON answer.
func (c *Client) Do(method, path string, in, out any) error {
	if in == nil {
		return c.send(method, path, "", nil, out)
	}
	b, err := json.Marshal(in)
	if err != nil {
		return err
	}
	return c.send(method, path, "application/json", b, out)
}

// send is Do with the body's bytes and type as they are (a sealed blob is application/octet-stream).
func (c *Client) send(method, path, contentType string, in []byte, out any) error {
	var body io.Reader
	if in != nil {
		body = bytes.NewReader(in)
	}
	req, err := http.NewRequest(method, c.Base+path, body)
	if err != nil {
		return err
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("Noo-Protocol", ProtocolVersion)
	req.Header.Set("User-Agent", "noo-seal/"+Version)
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	if c.Token != "" {
		req.Header.Set("Authorization", "Bearer "+c.Token)
	}
	r, err := c.http.Do(req)
	if err != nil {
		return err
	}
	defer r.Body.Close()
	b, err := io.ReadAll(io.LimitReader(r.Body, 32<<20))
	if err != nil {
		return err
	}
	if r.StatusCode/100 != 2 {
		var e struct {
			Error string `json:"error"`
			Code  string `json:"code"`
		}
		_ = json.Unmarshal(b, &e)
		return &Error{Status: r.StatusCode, Code: e.Error + e.Code}
	}
	if out == nil || len(bytes.TrimSpace(b)) == 0 {
		return nil
	}
	return json.Unmarshal(b, out)
}
