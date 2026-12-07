package api

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"net/http"
	"time"
)

// PutBlob is PUT /v1/blobs/{sha256} (D15): one photo or preview this computer sealed (NOOM), named by its SHA-256, as
// the phones upload theirs before a post or a chat message names it. The server holds only these sealed bytes; it
// counts them against the agent's upload quota, as anyone's (posts.go: 200 MiB a file, 2 GiB in 30 days).
func (c *Client) PutBlob(blob []byte) (string, error) {
	h := sha256.Sum256(blob)
	name := hex.EncodeToString(h[:])
	// A photo can take longer than a JSON call on a slow line: one minute per 4 MiB, at least the usual 30 s.
	if t := time.Duration(len(blob)>>22+1) * time.Minute; t > c.http.Timeout {
		hc := *c.http
		hc.Timeout = t
		cc := *c
		cc.http = &hc
		c = &cc
	}
	if err := c.send("PUT", "/v1/blobs/"+name, "application/octet-stream", blob, nil); err != nil {
		return "", fmt.Errorf("upload: %w", err)
	}
	return name, nil
}

// BlobMax is the most GetBlob reads: the server's 200 MiB file cap, plus the seal's tags.
const BlobMax = 200<<20 + 4<<20

// GetBlob is GET /v1/blobs/{sha256} (U148): a sealed file a message this agent reads names, as the server holds it.
// The server answers only a member who sees that message; the bytes are checked against their name here.
func (c *Client) GetBlob(sha string) ([]byte, error) {
	if len(sha) != 64 {
		return nil, fmt.Errorf("download: not a file name")
	}
	hc := *c.http
	hc.Timeout = 30 * time.Minute
	req, err := http.NewRequest("GET", c.Base+"/v1/blobs/"+sha, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Noo-Protocol", ProtocolVersion)
	req.Header.Set("User-Agent", "noo-seal/"+Version)
	if c.Token != "" {
		req.Header.Set("Authorization", "Bearer "+c.Token)
	}
	r, err := hc.Do(req)
	if err != nil {
		return nil, fmt.Errorf("download: %w", err)
	}
	defer r.Body.Close()
	if r.StatusCode/100 != 2 {
		return nil, &Error{Status: r.StatusCode, Code: "download"}
	}
	b, err := io.ReadAll(io.LimitReader(r.Body, BlobMax+1))
	if err != nil {
		return nil, fmt.Errorf("download: %w", err)
	}
	h := sha256.Sum256(b)
	if len(b) > BlobMax || hex.EncodeToString(h[:]) != sha {
		return nil, fmt.Errorf("download: the server's bytes aren't the file the message names")
	}
	return b, nil
}
