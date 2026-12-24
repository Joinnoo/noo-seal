package api

import (
	"fmt"
	"net/url"
)

// The routes noo-seal reads (docs/protocol/agents.md). Bytes are standard base64 ([]byte in Go's JSON).

// Claim is POST /v1/agents/claim's answer, once the owner's phone paired (D7: with the owner's card and its MAC).
type Claim struct {
	AccountID        string `json:"account_id"`
	DeviceID         string `json:"device_id"`
	SessionToken     string `json:"session_token"`
	SessionExpiresAt string `json:"session_expires_at"`
	OwnerCard        []byte `json:"owner_card"`
	OwnerCardMAC     []byte `json:"owner_card_mac"`
	OwnerName        string `json:"owner_name"`
}

// RegisterCode is POST /v1/agent-codes (D10): the code the owner will type, with what it stands for.
func (c *Client) RegisterCode(code, tag string, card []byte) error {
	return c.Do("POST", "/v1/agent-codes", map[string]any{"code": code, "pairing_tag": tag, "device_public_key": card}, nil)
}

// MCPToken is POST /v1/agents/mcp-token (D10): a 1-hour token for the hosted MCP, this agent's own.
type MCPToken struct {
	AccessToken string `json:"access_token"`
	ExpiresIn   int    `json:"expires_in"`
}

func (c *Client) MCPToken(app string) (*MCPToken, error) {
	var out MCPToken
	return &out, c.Do("POST", "/v1/agents/mcp-token", map[string]string{"app": app}, &out)
}

// Link is POST /v1/agents/link (D11): this computer's card for the agent the owner's phone made from the AI app's
// sign-in code; the answer is a claim's, with the owner's card and no MAC.
func (c *Client) Link(secretB64URL string, card []byte) (*Claim, error) {
	var out Claim
	return &out, c.Do("POST", "/v1/agents/link", map[string]any{"link_secret": secretB64URL, "device_public_key": card}, &out)
}

// RedeemInvite is POST /v1/agent-invites/redeem (D26): this computer's card for the invitation its owner's phone made;
// a request their phone shows, nothing paired yet.
func (c *Client) RedeemInvite(invite, tag string, card []byte, name, provider string) error {
	return c.Do("POST", "/v1/agent-invites/redeem", map[string]any{"invite": invite, "pairing_tag": tag, "device_public_key": card,
		"name": name, "provider": provider}, nil)
}

// InviteWaits is GET /v1/agent-invites/{invite} (D26): nil while the owner hasn't answered, a 404 once they refused or
// it ended.
func (c *Client) InviteWaits(invite string) error {
	return c.Do("GET", "/v1/agent-invites/"+invite, nil, nil)
}

// PairingStatus is GET /v1/agent-pairings/{id} (D33): where a pairing stands, "waiting", "accepted", "claimed" or
// "unknown"; id is SHA-256 of the pairing tag, which names the pairing without being any part of what pairs it.
func (c *Client) PairingStatus(id string) (string, error) {
	var out struct {
		State string `json:"state"`
	}
	return out.State, c.Do("GET", "/v1/agent-pairings/"+id, nil, &out)
}

func (c *Client) Claim(secretB64URL string) (*Claim, error) {
	var out Claim
	return &out, c.Do("POST", "/v1/agents/claim", map[string]string{"pairing_secret": secretB64URL}, &out)
}

// Add is one owner-signed add request (« Ajouter mon agent ») for a circle: GET /v1/agent/adds.
type Add struct {
	CircleID string `json:"circle_id"`
	Request  []byte `json:"request"`
}

func (c *Client) Adds() ([]Add, error) {
	var out struct {
		Adds []Add `json:"adds"`
	}
	return out.Adds, c.Do("GET", "/v1/agent/adds", nil, &out)
}

// Log is GET /v1/circles/{c}/log: the entries, each encoded.
func (c *Client) Log(circle string) ([][]byte, error) {
	var out struct {
		Entries [][]byte `json:"entries"`
	}
	return out.Entries, c.Do("GET", "/v1/circles/"+url.PathEscape(circle)+"/log", nil, &out)
}

type WrappedKey struct {
	Epoch      uint64 `json:"epoch"`
	WrappedKey []byte `json:"wrapped_key"`
}

// Keys is GET /v1/circles/{c}/keys: the server's epoch and this device's wrapped keys.
type Keys struct {
	KeyEpoch uint64       `json:"key_epoch"`
	Keys     []WrappedKey `json:"keys"`
}

func (c *Client) Keys(circle string) (*Keys, error) {
	var out Keys
	return &out, c.Do("GET", "/v1/circles/"+url.PathEscape(circle)+"/keys", nil, &out)
}

// Circle is GET /v1/circles/{c}, the part noo-seal reads.
type Circle struct {
	ID            string `json:"id"`
	KeyEpoch      uint64 `json:"key_epoch"`
	EncryptedMeta []byte `json:"encrypted_meta"`
	Kind          string `json:"kind"`
	RekeyNeeded   bool   `json:"rekey_needed"`
}

func (c *Client) Circle(circle string) (*Circle, error) {
	var out Circle
	return &out, c.Do("GET", "/v1/circles/"+url.PathEscape(circle), nil, &out)
}

// ChatMessage is one message of GET /v1/chat/since/{cursor} (what the hosted MCP's fetch hands over as is).
type ChatMessage struct {
	ID         string `json:"id"`
	CircleID   string `json:"circle_id"`
	Author     string `json:"author_account_id"`
	CreatedAt  string `json:"created_at"`
	Cursor     int64  `json:"cursor"`
	Ciphertext []byte `json:"ciphertext"`
	Deleted    bool   `json:"deleted"`
	// W2: a private circle's message, already opened by the core (`private latest`); never from the server's JSON.
	Private map[string]any `json:"-"`
}

type ChatPage struct {
	Messages []ChatMessage `json:"messages"`
	Cursor   int64         `json:"cursor"`
	More     bool          `json:"more"`
}

// Route and RoutedPost are GET /v1/circles/{c}/posts's.
type Route struct {
	CircleID string `json:"circle_id"`
	Slip     []byte `json:"slip"`
}

type RoutedPost struct {
	ID        string  `json:"id"`
	Author    string  `json:"author_account_id"`
	CreatedAt string  `json:"created_at"`
	Body      []byte  `json:"body"`
	Routes    []Route `json:"routes"`
}

type PostsPage struct {
	RoutedPosts []RoutedPost `json:"routed_posts"`
}

// ChatSince is GET /v1/chat/since/{cursor}: the sealed chat after the cursor, every circle the agent is in.
func (c *Client) ChatSince(cursor int64) (*ChatPage, error) {
	var p ChatPage
	return &p, c.Do("GET", fmt.Sprintf("/v1/chat/since/%d", cursor), nil, &p)
}

// ChatBefore is GET /v1/circles/{c}/chat/before/{cursor} (0: the newest): one circle's chat, a page going back.
func (c *Client) ChatBefore(circle string, cursor int64) (*ChatPage, error) {
	var p ChatPage
	return &p, c.Do("GET", fmt.Sprintf("/v1/circles/%s/chat/before/%d", url.PathEscape(circle), cursor), nil, &p)
}

// Member is one of GET /v1/circles/{c}/members's (kind "agent" for an agent, D5's badge).
type Member struct {
	AccountID string `json:"account_id"`
	Kind      string `json:"kind"`
}

func (c *Client) Members(circle string) ([]Member, error) {
	var m struct {
		Members []Member `json:"members"`
	}
	return m.Members, c.Do("GET", "/v1/circles/"+circle+"/members", nil, &m)
}
