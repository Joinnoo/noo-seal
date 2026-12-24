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

// pairTTL is how long a pairing waits for the owner's phone: the server keeps an invitation, and the session the yes
// made, 15 minutes each.
const pairTTL = 15 * time.Minute

// yesKept is how long the owner's yes waits on Noo for this computer to claim it (D33 step 2: the server keeps it in its
// database, a day): pair --resume finishes a pairing that long after its wait was stopped.
const yesKept = 24 * time.Hour

// pairingID names a pairing for pair --status and the MCP's pairing_status: SHA-256 of its tag, never part of what pairs.
func pairingID(secret []byte) string { return nc.Hex(nc.Sha256([]byte(pairing.Tag(secret)))) }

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
	typed := c.RegisterCode(code, tag, card) == nil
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
	w := pairWait{c: c, secret: secret, card: card, register: typed, until: time.Now().Add(pairTTL)}
	if err := w.keep(a); err != nil {
		return err
	}
	w.background(a, stderr)
	fmt.Fprintln(stderr, "Waiting for your phone (15 minutes)…")
	return w.wait(a, stdout, stderr)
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
	// D33: this computer already redeemed this link (its wait was stopped: an AI app's turn ended, a restart): no second
	// redemption, which the server refuses; wait again for the same answer.
	again := a.Secrets != nil && a.Secrets.API == base && a.Secrets.PairingSecret != nil && a.Secrets.PairingInvite == invite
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
	if name == "" && a.Name != "" && a.Name != "default" {
		name = strings.ToUpper(a.Name[:1]) + a.Name[1:]
	}
	w := pairWait{c: c, secret: secret, card: card, register: true, invite: invite, link: k, until: time.Now().Add(pairTTL)}
	if again {
		w.until = time.Unix(max(a.Secrets.PairingUntil, time.Now().Unix()), 0)
	} else {
		err = c.RedeemInvite(invite, pairing.Tag(secret), card, name, provider)
		var ae *api.Error
		switch {
		case errors.As(err, &ae) && ae.Status == 404:
			return refuse("this link is unknown or expired (links last 15 minutes): ask your owner for a new one")
		case errors.As(err, &ae) && ae.Status == 410:
			// A noo-seal before 0.8.10 may have redeemed it from this computer, with these keys, and then stopped: its
			// answer, if any, still comes to this pairing secret. Anyone else's redemption never does.
			if got, err := c.Claim(nc.B64Url(secret)); err == nil {
				return w.done(a, got, stdout, stderr)
			}
			return refuse("this link was already used, not by this computer's pairing. Tell your owner: refuse the request on their phone, then make a new link")
		case err != nil:
			return err
		}
	}
	if w.words, err = inviteWords(k, card, ""); err != nil {
		return err
	}
	mots, err := inviteWords(k, card, "fr")
	if err != nil {
		return err
	}
	if err := w.keep(a); err != nil {
		return err
	}
	w.background(a, stderr) // before the words: a turn may end the moment they show
	// F4: the phone shows the 4 in its own language; the same 4 by index, so both are printed.
	fmt.Fprintf(stderr, "Your owner's phone now asks them to accept you, with these 4 words:\n\n    %s\n    (on a phone in French: %s)\n\n"+
		"Tell your owner these 4 words, in the language their phone shows: they tap « Accepter » only if it shows the same.\n"+
		"Waiting for their answer (15 minutes)…\n", w.words, mots)
	return w.wait(a, stdout, stderr)
}

// pairWait is a pairing waiting for the owner's yes (D33): whichever noo-seal on this computer waits, the one that ran
// pair, the one it left waiting in the background, pair --resume or listen --wait, the first to claim keeps it.
type pairWait struct {
	c        *api.Client
	secret   []byte    // the pairing secret: the claim's key
	card     []byte    // this computer's card, whose code the server keeps 10 minutes
	register bool      // keep the code registered (the server keeps it 10 minutes)
	invite   string    // D26: the invitation, "" for pair's own code
	link     []byte    // D26: the link's secret, the owner's card's MAC key
	words    string    // D26: the 4 words, printed with the result
	until    time.Time // the wait's end
	legacy   bool      // started by a noo-seal before 0.8.10: how is unknown, so the owner's card is pinned unconfirmed
}

// background leaves the wait to a noo-seal of its own as well, should this command be stopped (D33).
func (w *pairWait) background(a *store.Agent, stderr io.Writer) {
	if log := startBackgroundWait(a); log != "" {
		fmt.Fprintf(stderr, "If this command is stopped before the answer, noo-seal goes on waiting in the background until %s. "+
			"To see where it stands, or to finish it: noo-seal pair --resume (log: %s).\n", w.until.Local().Format("15:04"), log)
	}
	fmt.Fprintf(stderr, "Your owner's yes waits on Noo: if nothing here finishes it, noo-seal pair --resume does. "+
		"Where it stands: noo-seal pair --status (pairing id %s).\n", pairingID(w.secret))
}

// keep writes the wait in the keychain beside the pairing secret, for another noo-seal to finish.
func (w *pairWait) keep(a *store.Agent) error {
	s := a.Secrets
	s.PairingUntil, s.PairingInvite, s.PairingLink = w.until.Unix(), w.invite, w.link
	return a.SaveSecrets()
}

// waitFrom is the wait a noo-seal on this computer started, read back from the keychain (pair --resume). A noo-seal
// before 0.8.10 kept only the secret: legacy, and 15 minutes from now.
func waitFrom(a *store.Agent) (*pairWait, error) {
	s := a.Secrets
	c, err := api.New(s.API, "")
	if err != nil {
		return nil, err
	}
	me, err := identity(a)
	if err != nil {
		return nil, err
	}
	w := &pairWait{c: c, secret: s.PairingSecret, card: me.Card.Encoded(), register: true, invite: s.PairingInvite,
		link: s.PairingLink, until: time.Unix(s.PairingUntil, 0)}
	if s.PairingUntil == 0 {
		w.legacy, w.until = true, time.Now().Add(pairTTL)
	}
	if w.link != nil {
		w.words, _ = inviteWords(w.link, w.card, "")
	}
	return w, nil
}

func pollEvery() time.Duration {
	if s, err := strconv.ParseFloat(os.Getenv("NOO_SEAL_POLL"), 64); err == nil && s > 0 {
		return time.Duration(s * float64(time.Second))
	}
	return 2 * time.Second
}

// wait asks for the claim until the owner's yes, their « Refuser », or the end. Noo out of reach for a while (Wi-Fi,
// sleep) doesn't end it (D33): the yes waits on the server, and the next claim takes it. Another noo-seal on this
// computer may claim first: the keychain then says paired.
func (w *pairWait) wait(a *store.Agent, stdout, stderr io.Writer) error {
	poll := pollEvery()
	registered, checked, away := time.Now(), time.Now(), false
	for {
		got, err := w.c.Claim(nc.B64Url(w.secret))
		if err == nil {
			return w.done(a, got, stdout, stderr)
		}
		var ae *api.Error
		switch {
		case errors.As(err, &ae) && ae.Status == 404:
			away = false
		case errors.As(err, &ae) && ae.Status != 429 && ae.Status < 500:
			return err
		case !away:
			away = true
			fmt.Fprintf(stderr, "Noo can't be reached right now (%v); still waiting.\n", err)
		}
		if time.Since(checked) > 5*poll {
			checked = time.Now()
			if err := a.Reread(); err == nil && a.Paired() {
				return pairedHere(a, stdout, stderr)
			}
			if w.invite != "" { // refused or ended: stop waiting
				if err := w.c.InviteWaits(w.invite); errors.As(err, &ae) && ae.Status == 404 {
					if got, err := w.c.Claim(nc.B64Url(w.secret)); err == nil { // accepted in between
						return w.done(a, got, stdout, stderr)
					}
					return refuse("your owner refused, or the request ended. Nothing was paired; ask them for a new link if they want you as their agent")
				}
			}
		}
		if !time.Now().Before(w.until) {
			break
		}
		if w.register && time.Since(registered) > 9*time.Minute { // the server keeps a code 10 minutes
			_ = w.c.RegisterCode(pairing.PairCode(w.card), pairing.Tag(w.secret), w.card)
			registered = time.Now()
		}
		time.Sleep(poll)
	}
	if w.invite != "" || w.link != nil {
		return refuse("your owner didn't answer within 15 minutes; ask them for a new link")
	}
	return refuse("no phone paired within 15 minutes; run noo-seal pair again for a new code")
}

// done keeps the session the owner's yes made. The QR's way and a link's bring the owner's card under a MAC (the
// pairing secret's, the link's); the typed code's can't: the card is pinned unconfirmed, and the owner's first « Add my
// agent » must verify against it (core.go).
func (w *pairWait) done(a *store.Agent, got *api.Claim, stdout, stderr io.Writer) error {
	if w.link != nil {
		return keepInviteClaim(a, got, w.link, w.words, stdout, stderr)
	}
	var owner *nc.DeviceCard
	var err error
	unconfirmed := len(got.OwnerCardMAC) == 0 || w.legacy
	if unconfirmed {
		owner, err = nc.DecodeDeviceCard(got.OwnerCard)
	} else {
		owner, err = pairing.CheckOwnerCard(w.secret, got.OwnerCard, got.OwnerCardMAC)
	}
	if err != nil {
		return refuse("the owner's card doesn't come with the pairing: refused (pair again)")
	}
	s := a.Secrets
	s.AccountID, s.DeviceID, s.SessionToken, s.SessionExpiresAt = got.AccountID, got.DeviceID, got.SessionToken, got.SessionExpiresAt
	s.OwnerCard, s.OwnerUnconfirmed = owner.Encoded(), unconfirmed
	s.ClearPairing()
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

// pairedHere: another noo-seal on this computer finished this pairing (D33).
func pairedHere(a *store.Agent, stdout, stderr io.Writer) error {
	fmt.Fprintln(stderr, "Paired with your Noo (noo-seal finished it in the background). You are in their contacts: they can write to you now. Keep noo-seal listen running to get their messages.")
	return printJSON(stdout, map[string]any{"paired": a.Secrets.AccountID})
}

// pairResume (D33): noo-seal pair --resume finishes a pairing whose wait was stopped (the AI app's turn or chat ended,
// the computer restarted): with the owner's yes already given, at once; else it waits for it, as pair did. Paired
// already: says so, and succeeds. As often as you like.
func pairResume(a *store.Agent, stdout, stderr io.Writer) error {
	if a.Paired() {
		fmt.Fprintln(stderr, "This agent is paired. Keep noo-seal listen running to get your owner's messages.")
		return printJSON(stdout, map[string]any{"paired": a.Secrets.AccountID, "already": true})
	}
	if a.Secrets == nil || a.Secrets.PairingSecret == nil {
		return refuse("no pairing is waiting on this computer for this agent (NOO_SEAL_AGENT=%s): run noo-seal pair, or noo-seal pair '<link>' with a new link from your owner", a.Name)
	}
	if detachWait(a) { // the background wait's first step: leave its own waiter, and end
		return nil
	}
	if waitForPair(a) { // the second: pair itself finished it
		return pairedHere(a, stdout, stderr)
	}
	w, err := waitFrom(a)
	if err != nil {
		return err
	}
	if !time.Now().Before(w.until) {
		if got, err := w.c.Claim(nc.B64Url(w.secret)); err == nil {
			return w.done(a, got, stdout, stderr)
		}
		return refuse("%s", "no yes from your owner is waiting on Noo (it waits 15 minutes for their answer, then a day for "+
			"this computer). If Noo › Me › Your agents on their phone lists this agent, they revoke it there; then run noo-seal forget, and pair again")
	}
	fmt.Fprintf(stderr, "Waiting for your owner's answer (until %s)…\n", w.until.Local().Format("15:04"))
	return w.wait(a, stdout, stderr)
}

// pairStatus (D33 step 2): noo-seal pair --status says where this computer's pairing stands, and changes nothing:
// paired, waiting for the owner's yes, accepted (pair --resume takes it), or nothing waiting. Its pairing id is what an AI
// app may pass to the MCP's pairing_status.
func pairStatus(a *store.Agent, stdout, stderr io.Writer) error {
	if a.Paired() {
		fmt.Fprintln(stderr, "Paired. Keep noo-seal listen running to get your owner's messages.")
		return printJSON(stdout, map[string]any{"state": "paired", "paired": a.Secrets.AccountID})
	}
	if a.Secrets == nil || a.Secrets.PairingSecret == nil {
		fmt.Fprintln(stderr, "No pairing waits on this computer: run noo-seal pair (in the background), or noo-seal pair '<link>' with a link from your owner.")
		return printJSON(stdout, map[string]any{"state": "none"})
	}
	w, err := waitFrom(a)
	if err != nil {
		return err
	}
	id := pairingID(w.secret)
	state, err := w.c.PairingStatus(id)
	var ae *api.Error
	var do string
	switch {
	case errors.As(err, &ae) && ae.Status == 404: // a Noo before D33 step 2
		state, do = "unknown", "this Noo doesn't say: run noo-seal pair --resume"
	case err != nil:
		return err
	case state == "accepted", state == "claimed":
		state, do = "accepted", "your owner said yes: run noo-seal pair --resume now"
	case state == "waiting":
		do = "waiting for your owner's yes on their phone; their yes is kept, so if this computer's wait stopped, noo-seal pair --resume finishes it after"
	default:
		state, do = "ended", "nothing waits on Noo any more (no yes within 15 minutes, or refused): noo-seal forget, then pair again"
		if time.Now().Before(w.until) {
			state, do = "waiting", "waiting for your owner to scan the code or accept on their phone"
		}
	}
	fmt.Fprintln(stderr, strings.ToUpper(do[:1])+do[1:]+".")
	return printJSON(stdout, map[string]any{"state": state, "do": do, "pairing_id": id, "until": w.until.UTC().Format(time.RFC3339)})
}

// claimOnce (listen --wait, D33): one claim for a pairing this computer is waiting on; true once paired.
func claimOnce(a *store.Agent, stderr io.Writer) bool {
	if a.Secrets == nil || a.Secrets.PairingSecret == nil || a.Secrets.PairingUntil == 0 ||
		time.Since(time.Unix(a.Secrets.PairingUntil, 0)) > yesKept {
		return false
	}
	w, err := waitFrom(a)
	if err != nil {
		return false
	}
	got, err := w.c.Claim(nc.B64Url(w.secret))
	return err == nil && w.done(a, got, io.Discard, stderr) == nil
}

// keepInviteClaim keeps the session the owner's yes made; their card must come under the link's MAC.
func keepInviteClaim(a *store.Agent, got *api.Claim, k []byte, words string, stdout, stderr io.Writer) error {
	owner, err := pairing.CheckOwnerCard(k, got.OwnerCard, got.OwnerCardMAC)
	if err != nil {
		return refuse("the owner's card doesn't come with the link's proof: refused (ask for a new link)")
	}
	s := a.Secrets
	s.AccountID, s.DeviceID, s.SessionToken, s.SessionExpiresAt = got.AccountID, got.DeviceID, got.SessionToken, got.SessionExpiresAt
	s.OwnerCard, s.OwnerUnconfirmed = owner.Encoded(), false
	s.ClearPairing()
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
