package api

import (
	"bufio"
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"time"
)

// Hint is one event of GET /v1/live: a kind and ids, never a word (the server's hintItem).
type Hint struct {
	Kind      string `json:"kind"`
	CircleID  string `json:"circle_id"`
	MessageID string `json:"message_id"`
}

// Live keeps GET /v1/live open (Server-Sent Events) and calls on for `ready` (kind "ready") and each hint, until the
// stream ends, ctx ends, or no byte comes for idle (the server pings every 25 s). It returns why it ended.
func (c *Client) Live(ctx context.Context, idle time.Duration, on func(Hint)) error {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, "GET", c.Base+"/v1/live", nil)
	if err != nil {
		return err
	}
	req.Header.Set("Accept", "text/event-stream")
	req.Header.Set("Noo-Protocol", ProtocolVersion)
	req.Header.Set("User-Agent", "noo-seal/"+Version)
	req.Header.Set("Authorization", "Bearer "+c.Token)
	hc := &http.Client{CheckRedirect: c.http.CheckRedirect} // no overall timeout: the stream lasts minutes
	r, err := hc.Do(req)
	if err != nil {
		return err
	}
	defer r.Body.Close()
	if r.StatusCode != http.StatusOK {
		var e struct {
			Error string `json:"error"`
		}
		_ = json.NewDecoder(r.Body).Decode(&e)
		return &Error{Status: r.StatusCode, Code: e.Error}
	}
	alive := time.AfterFunc(idle, cancel)
	defer alive.Stop()
	sc := bufio.NewScanner(r.Body)
	sc.Buffer(make([]byte, 4096), 64<<10)
	event := ""
	for sc.Scan() {
		alive.Reset(idle)
		line := sc.Text()
		switch {
		case line == "":
			event = ""
		case strings.HasPrefix(line, "event:"):
			event = strings.TrimSpace(line[6:])
			if event == "ready" {
				on(Hint{Kind: "ready"})
			}
		case strings.HasPrefix(line, "data:") && event == "hint":
			var h Hint
			if json.Unmarshal([]byte(strings.TrimSpace(line[5:])), &h) == nil {
				on(h)
			}
		}
	}
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if err := sc.Err(); err != nil {
		return err
	}
	return context.Canceled // the server closed it (LiveMaxAge): reconnect
}
