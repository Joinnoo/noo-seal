package main

import (
	"errors"
	"fmt"
	"html"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"

	"rsc.io/qr"

	"noo/seal/api"
	"noo/seal/nc"
	"noo/seal/pairing"
	"noo/seal/store"
)

// pair makes the agent's device keys and a pairing secret (in the keychain at once, so a pairing survives a restart),
// shows the one code (D10: typed on the phone, or scanned as the QR, which also carries the secret), and waits up to
// 15 minutes for the owner's phone. The code comes from the card (pairing.PairCode): the phone checks it, so nothing
// else needs comparing.
func pair(a *store.Agent, base string, stdout, stderr io.Writer) error {
	if a.Paired() {
		return refuse("this agent is already paired. To start again: revoke it in Noo › Me › Your agents, then noo-seal forget")
	}
	c, err := api.New(base, "")
	if err != nil {
		return err
	}
	if a.Secrets == nil || a.Secrets.API != base || a.Secrets.PairingSecret == nil {
		if err := a.NewSecrets(&store.Secrets{API: base, X25519: nc.RandomBytes(32), P256: nc.NewP256PrivateKey(),
			PairingSecret: nc.RandomBytes(32)}); err != nil {
			return err
		}
	}
	me, err := identity(a)
	if err != nil {
		return err
	}
	secret, card := a.Secrets.PairingSecret, me.Card.Encoded()
	text, code, tag := pairing.Code(base, secret, card), pairing.PairCode(card), pairing.Tag(secret)
	// A server from before D10 has no codes: the QR and its text still pair.
	register := func() bool { return c.RegisterCode(code, tag, card) == nil }
	typed := register()
	registered := time.Now()
	q, err := qr.Encode(text, qr.M)
	if err != nil {
		return err
	}
	if typed {
		fmt.Fprintf(stderr, "On your phone: Noo › Me › Your agents › Add an agent, and type this code (or scan the QR below):\n\n    %s\n\n%s\n", code, qrText(q))
		if os.Getenv("NOO_SEAL_SHOW_TEXT") == "1" { // the e2e's phone reads the QR's text, having no camera
			fmt.Fprintf(stderr, "  %s\n\n", text)
		}
	} else {
		fmt.Fprintf(stderr, "On your phone: Noo › Me › Your agents › Add an agent, and scan this QR. Can't scan? Copy the text below and tap « Paste ».\n\n%s\n  %s\n\n", qrText(q), text)
	}
	// An AI app may fold a command's output away, QR included: the same code and QR open as a page on this computer.
	shown := ""
	if typed {
		shown = code
	}
	if page := showQR(a.Name, q, shown, text); page != "" {
		defer os.Remove(page)
		fmt.Fprintf(stderr, "The same code is open on this computer: %s\n", page)
	}
	fmt.Fprintln(stderr, "Waiting for your phone (15 minutes)…")
	poll := 2 * time.Second
	if s, err := strconv.ParseFloat(os.Getenv("NOO_SEAL_POLL"), 64); err == nil && s > 0 {
		poll = time.Duration(s * float64(time.Second))
	}
	deadline := time.Now().Add(15 * time.Minute)
	for time.Now().Before(deadline) {
		got, err := c.Claim(nc.B64Url(secret))
		var ae *api.Error
		if errors.As(err, &ae) && ae.Status == 404 {
			if typed && time.Since(registered) > 9*time.Minute { // the server keeps a code 10 minutes
				register()
				registered = time.Now()
			}
			time.Sleep(poll)
			continue
		}
		if err != nil {
			return err
		}
		// The QR's way brings the owner's card under the secret's MAC. The typed code's way can't: the card is
		// pinned unconfirmed, and the owner's first « Add my agent » must verify against it (core.go).
		var owner *nc.DeviceCard
		unconfirmed := len(got.OwnerCardMAC) == 0
		if unconfirmed {
			owner, err = nc.DecodeDeviceCard(got.OwnerCard)
		} else {
			owner, err = pairing.CheckOwnerCard(secret, got.OwnerCard, got.OwnerCardMAC)
		}
		if err != nil {
			return refuse("the owner's card doesn't come with the pairing: refused (pair again)")
		}
		s := a.Secrets
		s.AccountID, s.DeviceID, s.SessionToken, s.SessionExpiresAt = got.AccountID, got.DeviceID, got.SessionToken, got.SessionExpiresAt
		s.OwnerCard, s.OwnerUnconfirmed, s.PairingSecret = owner.Encoded(), unconfirmed, nil
		if err := a.SaveSecrets(); err != nil {
			return err
		}
		whose := "your"
		if n := strings.TrimSpace(got.OwnerName); n != "" {
			whose = n + "'s"
		}
		fmt.Fprintf(stderr, "Paired with %s Noo. You are in their contacts: they can write to you now. Keep noo-seal listen running to get their messages.\n", whose)
		if unconfirmed {
			// I11 A-M5: whoever saw the typed code first could have typed it on their own phone. The phone that did
			// has this code: if Noo › Me › Your agents › this agent › Compare doesn't show it, run noo-seal forget.
			owner := pairing.PairCode(got.OwnerCard)
			fmt.Fprintf(stderr, "The phone that typed the code shows %s (Noo › Me › Your agents › this agent › Compare). If yours doesn't, someone else typed it: run noo-seal forget.\n", owner)
			return printJSON(stdout, map[string]any{"paired": got.AccountID, "owner_code": owner})
		}
		return printJSON(stdout, map[string]any{"paired": got.AccountID})
	}
	return refuse("no phone paired within 15 minutes; run noo-seal pair again for a new code")
}

// pairLink (D11): the owner's phone made this agent when it scanned the AI app's Noo sign-in code; pair_sealer gave the
// link secret. Make the keys, send the card, keep the session: no code to show, nothing to wait for. The owner's card
// comes from the server unchecked, so it is pinned unconfirmed, as for a typed code.
func pairLink(a *store.Agent, base, link string, stdout, stderr io.Writer) error {
	if a.Paired() {
		return refuse("this agent is already paired. To start again: revoke it in Noo › Me › Your agents, then noo-seal forget")
	}
	c, err := api.New(base, "")
	if err != nil {
		return err
	}
	if a.Secrets == nil || a.Secrets.API != base {
		if err := a.NewSecrets(&store.Secrets{API: base, X25519: nc.RandomBytes(32), P256: nc.NewP256PrivateKey()}); err != nil {
			return err
		}
	}
	me, err := identity(a)
	if err != nil {
		return err
	}
	got, err := c.Link(link, me.Card.Encoded())
	var ae *api.Error
	if errors.As(err, &ae) && (ae.Status == 404 || ae.Status == 410) {
		return refuse("this link is unknown, used or expired: ask Noo's MCP for a new one (pair_sealer)")
	}
	if err != nil {
		return err
	}
	owner, err := nc.DecodeDeviceCard(got.OwnerCard)
	if err != nil {
		return refuse("the owner's card doesn't come with the link: refused (call pair_sealer again)")
	}
	s := a.Secrets
	s.AccountID, s.DeviceID, s.SessionToken, s.SessionExpiresAt = got.AccountID, got.DeviceID, got.SessionToken, got.SessionExpiresAt
	s.OwnerCard, s.OwnerUnconfirmed, s.PairingSecret = owner.Encoded(), true, nil
	if err := a.SaveSecrets(); err != nil {
		return err
	}
	whose := "your"
	if n := strings.TrimSpace(got.OwnerName); n != "" {
		whose = n + "'s"
	}
	// Ibis on D11: the server alone vouched for this card, so the phone marks it unchecked until its owner compares
	// this code with the one the agent's page shows (Noo › Me › Your agents › the agent › Compare).
	code := pairing.PairCode(me.Card.Encoded())
	fmt.Fprintf(stderr, "Paired with %s Noo. You are in their contacts: they can write to you now. Keep noo-seal listen running to get their messages.\n", whose)
	fmt.Fprintf(stderr, "This agent's code is %s: to be sure no one swapped its key, compare it with the one in Noo › Me › Your agents › this agent › Compare.\n", code)
	return printJSON(stdout, map[string]any{"paired": got.AccountID, "code": code})
}

// pairInvite (D26, « Commencer dans Noo »): the owner's phone made a link and handed it to this agent. Redeem it with this
// computer's new card: the owner's phone shows « <name> veut devenir ton agent » with 4 words, printed here too, and
// Accepter / Refuser. Only their yes pairs, exactly as a typed code does, plus their card under the link's MAC, so it is
// pinned confirmed. A second redemption, a refusal or 15 minutes end it.
func pairInvite(a *store.Agent, link, name, provider string, stdout, stderr io.Writer) error {
	if a.Paired() {
		return refuse("this agent is already paired. To start again: revoke it in Noo › Me › Your agents, then noo-seal forget")
	}
	base, invite, k, err := readInvite(link)
	if err != nil {
		return refuse("%s", "this isn't a Noo invitation link ("+err.Error()+"). Ask your owner for a new one: Noo › Me › Your agents › Add an agent › Start in Noo")
	}
	c, err := api.New(base, "")
	if err != nil {
		return err
	}
	if a.Secrets == nil || a.Secrets.API != base || a.Secrets.PairingSecret == nil {
		if err := a.NewSecrets(&store.Secrets{API: base, X25519: nc.RandomBytes(32), P256: nc.NewP256PrivateKey(),
			PairingSecret: nc.RandomBytes(32)}); err != nil {
			return err
		}
	}
	me, err := identity(a)
	if err != nil {
		return err
	}
	secret, card := a.Secrets.PairingSecret, me.Card.Encoded()
	tag := pairing.Tag(secret)
	if name == "" && a.Name != "" && a.Name != "default" {
		name = strings.ToUpper(a.Name[:1]) + a.Name[1:]
	}
	err = c.RedeemInvite(invite, tag, card, name, provider)
	var ae *api.Error
	switch {
	case errors.As(err, &ae) && ae.Status == 404:
		return refuse("this link is unknown or expired (links last 15 minutes): ask your owner for a new one")
	case errors.As(err, &ae) && ae.Status == 410:
		return refuse("this link was already used. Tell your owner: refuse the request on their phone, then make a new link")
	case err != nil:
		return err
	}
	words, err := inviteWords(k, card, "")
	if err != nil {
		return err
	}
	mots, err := inviteWords(k, card, "fr")
	if err != nil {
		return err
	}
	// F4: the phone shows the 4 in its own language; the same 4 by index, so both are printed.
	fmt.Fprintf(stderr, "Your owner's phone now asks them to accept you, with these 4 words:\n\n    %s\n    (on a phone in French: %s)\n\n"+
		"Tell your owner these 4 words, in the language their phone shows: they tap « Accepter » only if it shows the same.\n"+
		"Waiting for their answer (15 minutes)…\n", words, mots)
	poll := 2 * time.Second
	if s, err := strconv.ParseFloat(os.Getenv("NOO_SEAL_POLL"), 64); err == nil && s > 0 {
		poll = time.Duration(s * float64(time.Second))
	}
	registered, checked := time.Now(), time.Now()
	deadline := time.Now().Add(15 * time.Minute)
	for time.Now().Before(deadline) {
		got, err := c.Claim(nc.B64Url(secret))
		if errors.As(err, &ae) && ae.Status == 404 {
			if time.Since(checked) > 5*poll { // refused or ended: stop waiting
				checked = time.Now()
				if err := c.InviteWaits(invite); errors.As(err, &ae) && ae.Status == 404 {
					if got, err := c.Claim(nc.B64Url(secret)); err == nil { // accepted in between
						return keepInviteClaim(a, got, k, words, stdout, stderr)
					}
					return refuse("your owner refused, or the request ended. Nothing was paired; ask them for a new link if they want you as their agent")
				}
			}
			if time.Since(registered) > 9*time.Minute { // the server keeps a code 10 minutes
				_ = c.RegisterCode(pairing.PairCode(card), tag, card)
				registered = time.Now()
			}
			time.Sleep(poll)
			continue
		}
		if err != nil {
			return err
		}
		return keepInviteClaim(a, got, k, words, stdout, stderr)
	}
	return refuse("your owner didn't answer within 15 minutes; ask them for a new link")
}

// keepInviteClaim keeps the session the owner's yes made; their card must come under the link's MAC.
func keepInviteClaim(a *store.Agent, got *api.Claim, k []byte, words string, stdout, stderr io.Writer) error {
	owner, err := pairing.CheckOwnerCard(k, got.OwnerCard, got.OwnerCardMAC)
	if err != nil {
		return refuse("the owner's card doesn't come with the link's proof: refused (ask for a new link)")
	}
	s := a.Secrets
	s.AccountID, s.DeviceID, s.SessionToken, s.SessionExpiresAt = got.AccountID, got.DeviceID, got.SessionToken, got.SessionExpiresAt
	s.OwnerCard, s.OwnerUnconfirmed, s.PairingSecret = owner.Encoded(), false, nil
	if err := a.SaveSecrets(); err != nil {
		return err
	}
	whose := "your"
	if n := strings.TrimSpace(got.OwnerName); n != "" {
		whose = n + "'s"
	}
	fmt.Fprintf(stderr, "Paired with %s Noo. You are in their contacts: they can write to you now. Keep noo-seal listen running to get their messages.\n", whose)
	return printJSON(stdout, map[string]any{"paired": got.AccountID, "words": words})
}

// showQR writes the code, the QR and the text as a page only this user can read, and opens it (macOS, or Linux
// with a display); NOO_SEAL_NO_OPEN=1 doesn't. It returns the page's path, removed once pairing ends: the text in it
// is the pairing secret, as on the terminal. "" when nothing was opened.
func showQR(agent string, q *qr.Code, code, text string) string {
	var opener []string
	switch {
	case os.Getenv("NOO_SEAL_NO_OPEN") == "1":
		return ""
	case runtime.GOOS == "darwin":
		opener = []string{"open"}
	case runtime.GOOS == "linux" && (os.Getenv("DISPLAY") != "" || os.Getenv("WAYLAND_DISPLAY") != ""):
		opener = []string{"xdg-open"}
	default:
		return ""
	}
	dir, err := os.MkdirTemp("", "noo-seal-pair-")
	if err != nil {
		return ""
	}
	page := filepath.Join(dir, "pair.html")
	if os.WriteFile(page, []byte(qrPage(agent, q, code, text)), 0o600) != nil {
		os.RemoveAll(dir)
		return ""
	}
	if exec.Command(opener[0], append(opener[1:], page)...).Start() != nil {
		os.RemoveAll(dir)
		return ""
	}
	return page
}

// qrPage: the code to type, big, then its QR, then the text to paste (code "": a server from before D10).
func qrPage(agent string, q *qr.Code, code, text string) string {
	var path strings.Builder
	for y := 0; y < q.Size; y++ {
		for x := 0; x < q.Size; x++ {
			if q.Black(x, y) {
				fmt.Fprintf(&path, "M%d %dh1v1h-1z", x+4, y+4)
			}
		}
	}
	n := q.Size + 8
	lead := `<p>On your phone: Noo › Me › Your agents › Add an agent, and scan this QR.</p>`
	if code != "" {
		lead = `<p>On your phone: Noo › Me › Your agents › Add an agent, and type this code:</p><p class="code">` + html.EscapeString(code) +
			`</p><p>Or scan this QR:</p>`
	}
	return fmt.Sprintf(`<!doctype html><html><head><meta charset="utf-8"><meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'">
<title>Noo · %s</title><style>body{font:16px/1.45 -apple-system,system-ui,sans-serif;color:#14143A;background:#F2F3FF;max-width:560px;margin:40px auto;padding:0 20px}
svg{display:block;width:300px;height:300px;margin:12px auto}.code{font:600 40px ui-monospace,Menlo,monospace;letter-spacing:.08em;text-align:center;margin:8px 0}
code{display:block;word-break:break-all;background:#fff;border:1px solid #DADCF0;border-radius:12px;padding:12px;font-size:13px}</style></head>
<body><h1>Noo</h1>%s
<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 %d %d" shape-rendering="crispEdges"><rect width="%d" height="%d" fill="#fff"/><path fill="#14143A" d="%s"/></svg>
<details><summary>Paste instead</summary><p>Copy this text, then tap « Paste » on your phone:</p><code>%s</code></details></body></html>`,
		html.EscapeString(agent), lead, n, n, n, n, path.String(), html.EscapeString(text))
}

// qrText draws the code with half blocks: two rows of modules per line, light on dark terminals and dark ones alike.
func qrText(q *qr.Code) string {
	const quiet = 2
	n := q.Size
	black := func(x, y int) bool { return x >= 0 && y >= 0 && x < n && y < n && q.Black(x, y) }
	out := []rune{}
	for y := -quiet; y < n+quiet; y += 2 {
		for x := -quiet; x < n+quiet; x++ {
			top, bottom := black(x, y), black(x, y+1)
			switch {
			case top && bottom:
				out = append(out, ' ')
			case top:
				out = append(out, '▄')
			case bottom:
				out = append(out, '▀')
			default:
				out = append(out, '█')
			}
		}
		out = append(out, '\n')
	}
	return string(out)
}

// identity is the agent's device, from the keychain.
func identity(a *store.Agent) (*nc.DeviceIdentity, error) {
	signer, err := nc.NewSoftwareSigner(a.Secrets.P256)
	if err != nil {
		return nil, err
	}
	return nc.NewDeviceIdentity(a.Secrets.X25519, signer)
}
