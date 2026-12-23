package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"noo/seal/api"
	"noo/seal/store"
)

// One sign-in, one code: once paired, the agent signs its AI app in to Noo's hosted MCP
// itself. Claude Code runs `noo-seal mcp-headers` (its headersHelper) and sends what it prints; there is no OAuth page
// and no second code. The token is this agent's own (POST /v1/agents/mcp-token takes only an agent's session), lasts an
// hour, and dies with the agent: revoking it on the phone ends every /mcp call at once.

// mcpLine is the command that (re)adds the hosted MCP to Claude Code with noo-seal as its headers helper.
func mcpLine(a *store.Agent) string {
	self, err := os.Executable()
	if err != nil {
		self = "noo-seal"
	}
	helper := shellQuote(self) + " mcp-headers"
	if a.Name != "default" {
		helper = "NOO_SEAL_AGENT=" + shellQuote(a.Name) + " " + helper
	}
	if h := os.Getenv("NOO_SEAL_HOME"); h != "" {
		helper = "NOO_SEAL_HOME=" + shellQuote(h) + " " + helper
	}
	cfg, _ := json.Marshal(map[string]string{"type": "http", "url": strings.TrimRight(a.Secrets.API, "/") + "/mcp", "headersHelper": helper})
	// The MCP added before pairing (no sign-in yet, local scope by default) goes first: Claude Code keeps one server per
	// name, and a local one hides a user one. User scope: Claude Code runs a headersHelper there with no trust dialog
	// (a local one waits for the folder's trust, and `claude mcp list` then says "Needs authentication"), and the agent
	// is the same in every folder.
	return "claude mcp remove -s local noo >/dev/null 2>&1; claude mcp remove -s user noo >/dev/null 2>&1; " +
		"claude mcp add-json -s user noo " + shellQuote(string(cfg))
}

func shellQuote(s string) string { return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'" }

// mcpHeaders prints {"Authorization": "Bearer …"} and nothing else, never to a log. A token with more than 5 minutes
// left is reused (the keychain keeps it beside the session), so an AI app that reconnects doesn't hit the server's
// one-a-minute limit.
// mcpTokenReuse: a cached token is handed out again for this long after it was made. Short, so a sign-in the owner
// ended on the phone and allowed again comes back within 10 minutes, and long enough for the 1-a-minute limit.
const mcpTokenReuse = 10 * time.Minute

func mcpHeaders(a *store.Agent, stdout, stderr io.Writer) error {
	s := a.Secrets
	made := time.Unix(s.MCPTokenMade, 0)
	if s.MCPToken == "" || time.Since(made) >= mcpTokenReuse || time.Since(made) < 0 ||
		time.Until(time.Unix(s.MCPTokenExpires, 0)) < 5*time.Minute {
		c, err := api.New(s.API, s.SessionToken)
		if err != nil {
			return err
		}
		app := os.Getenv("NOO_SEAL_APP")
		if app == "" {
			app = "Claude Code"
		}
		t, err := c.MCPToken(app)
		var refused *api.Error
		if errors.As(err, &refused) && refused.Code == "ended_on_phone" {
			// D10 step 2: the owner ended this sign-in on their phone. Nothing cached is handed out again.
			s.MCPToken, s.MCPTokenExpires, s.MCPTokenMade = "", 0, 0
			if serr := a.SaveSecrets(); serr != nil {
				return serr
			}
			fmt.Fprintln(stderr, "noo-seal: your owner stopped this AI app's sign-in on their phone (Noo › Me › Your agents). It stays stopped until they allow it again.")
			return err
		}
		if err != nil {
			return err
		}
		now := time.Now()
		s.MCPToken, s.MCPTokenExpires, s.MCPTokenMade = t.AccessToken, now.Add(time.Duration(t.ExpiresIn)*time.Second).Unix(), now.Unix()
		if err := a.SaveSecrets(); err != nil {
			return err
		}
	}
	return printJSON(stdout, map[string]string{"Authorization": "Bearer " + s.MCPToken})
}
