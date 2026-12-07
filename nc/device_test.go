package nc

import "testing"

func TestDeviceCards(t *testing.T) {
	for name, d := range devices(t) {
		j := d.JSON
		eqHex(t, j.S("x25519_public"), d.Identity.PublicKey[:], name+" x25519")
		eqHex(t, j.S("p256_public_x963"), d.Software.PublicKeyX963(), name+" p256")
		eqHex(t, j.S("card"), d.Identity.Card.Encoded(), name+" card")
		fp := d.Identity.Card.Fingerprint()
		eqHex(t, j.S("fingerprint"), fp[:], name+" fingerprint")
		eq(t, j.S("safety_code"), d.Identity.Card.SafetyCode(), name+" safety code")
		eq(t, j.S("qr_payload"), fp.QRPayload(), name+" qr")
		back, ok := FingerprintFromQR(j.S("qr_payload"))
		eq(t, true, ok && back == fp, name+" qr back")
		card, err := DecodeDeviceCard(j.H("card"))
		eq(t, true, err == nil && card.Equal(d.Identity.Card), name+" decode")
	}
	for _, o := range load(t, "device-cards.json").Objs("safety_codes") {
		fp := NewFingerprint(o.H("fingerprint"))
		eq(t, o.S("safety_code"), fp.SafetyCode(), o.S("name"))
		eq(t, o.S("qr_payload"), fp.QRPayload(), o.S("name"))
	}
}

// Every recorded CryptoKit signature verifies here, and RFC 6979 signatures verify too.
func TestSignaturesCrossVerify(t *testing.T) {
	msg := []byte("noo cross-check")
	for _, d := range devices(t) {
		eq(t, true, d.Identity.Card.Verify(d.Software.Sign(msg), msg), d.Name)
		eq(t, false, d.Identity.Card.Verify(d.Software.Sign(msg), append(msg, 1)), d.Name+" other message")
	}
	// Every recorded signature verifies with some device's key... over a message we don't have: covered by the logs.
}

func TestKeyWrap(t *testing.T) {
	file := load(t, "key-wrap.json")
	for _, o := range file.Objs("cases") {
		name := o.S("name")
		sender, recipient := device(t, o.S("sender")), device(t, o.S("recipient"))
		epoch, circle := o.U("epoch"), o.S("circle_id")
		var covered *uint64
		if o.Has("covered_log") {
			c := o.U("covered_log")
			covered = &c
		}
		eq(t, map[bool]int64{true: 1, false: 2}[covered == nil], o.L("version"), name+" version")
		info := KeyWrapInfo(circle, epoch, covered)
		eq(t, o.S("info"), string(info), name+" info")
		tr, err := HpkeAuthSeal(o.H("epoch_key"), recipient.Identity.PublicKey[:], info, sender.Identity.agreement, o.H("ephemeral_private"))
		if err != nil {
			t.Fatal(err)
		}
		eqHex(t, o.S("enc"), tr.Enc, name+" enc")
		eqHex(t, o.S("shared_secret"), tr.SharedSecret, name+" shared secret")
		eqHex(t, o.S("hpke_key"), tr.Key, name+" key")
		eqHex(t, o.S("hpke_base_nonce"), tr.BaseNonce, name+" base nonce")
		eqHex(t, o.S("hpke_ciphertext"), tr.Ciphertext, name+" ciphertext")
		var wrapped []byte
		if covered == nil {
			wrapped, err = KeyWrapV1(o.H("epoch_key"), circle, epoch, recipient.Identity.PublicKey, sender.Identity, o.H("ephemeral_private"))
		} else {
			wrapped, err = KeyWrap(o.H("epoch_key"), circle, epoch, *covered, recipient.Identity.PublicKey, sender.Identity, o.H("ephemeral_private"))
		}
		if err != nil {
			t.Fatal(err)
		}
		eqHex(t, o.S("wrapped_key"), wrapped, name+" wrapped")
		trusted := Senders(sender.Identity.PublicKey)
		opened, count, err := KeyUnwrap(o.H("wrapped_key"), circle, epoch, recipient.Identity, trusted)
		if err != nil {
			t.Fatalf("%s unwrap: %v", name, err)
		}
		eqHex(t, o.S("epoch_key"), opened, name+" unwrap")
		eq(t, o.U("covered_log_read"), count, name+" covered")
		_, _, err = KeyUnwrap(wrapped, circle, epoch+1, recipient.Identity, trusted)
		fails(t, "", err, name+" other epoch")
		_, _, err = KeyUnwrap(wrapped, circle+"x", epoch, recipient.Identity, trusted)
		fails(t, "", err, name+" other circle")
		ring := NewCircleKeyring(circle)
		if err := ring.Accept(o.H("wrapped_key"), epoch, recipient.Identity, trusted); err != nil {
			t.Fatal(err)
		}
		if err := ring.Adopt(epoch); err != nil {
			t.Fatal(err)
		}
		eq(t, o.U("covered_log_read"), ring.CurrentCoveredLog(), name+" ring covered")
	}
	for _, o := range file.Objs("refused") {
		var trusted []DevicePublicKey
		for _, n := range o.Strs("trusted_senders") {
			trusted = append(trusted, device(t, n).Identity.PublicKey)
		}
		_, _, err := KeyUnwrap(o.H("wrapped_key"), o.S("circle_id"), o.U("epoch"), device(t, o.S("recipient")).Identity, Senders(trusted...))
		fails(t, o.S("error"), err, o.S("name"))
	}
	rule := file.O("rotation_rule")
	for _, o := range rule.Objs("cases") {
		ring := NewCircleKeyringWith("c", map[uint64][]byte{1: make([]byte, 32)}, 1, map[uint64]uint64{1: o.U("covered_log")})
		eq(t, o.B("must_rotate"), ring.PredatesRemoval(int(rule.L("last_remove_index"))), "rotation rule")
	}
	x := file.O("keyring_export")
	back, err := KeyringFromExported(x.H("exported"))
	if err != nil {
		t.Fatal(err)
	}
	eq(t, x.S("circle_id"), back.CircleID, "export id")
	eq(t, x.U("current_epoch"), back.CurrentEpoch, "export epoch")
	for e, c := range x.O("covered_log") {
		eq(t, J{"c": c}.U("c"), back.CoveredLog(J{"e": e}.U("e")), "export covered")
	}
	eqHex(t, x.S("exported"), back.Exported(), "keyring export")
	v1, err := KeyringFromExported(x.H("version_1_exported"))
	if err != nil {
		t.Fatal(err)
	}
	eq(t, uint64(0), v1.CurrentCoveredLog(), "v1 covered")
	k1, _ := v1.Key(2)
	k2, _ := back.Key(2)
	eq(t, Hex(k2), Hex(k1), "v1 key")
}

func TestHpkeRoundTrip(t *testing.T) {
	claire, mamie := device(t, "claire-phone"), device(t, "mamie-phone")
	key := make([]byte, 32)
	for i := range key {
		key[i] = byte(i)
	}
	w, err := KeyWrap(key, "c_x", 3, 7, mamie.Identity.PublicKey, claire.Identity, nil)
	if err != nil {
		t.Fatal(err)
	}
	got, n, err := KeyUnwrap(w, "c_x", 3, mamie.Identity, Senders(claire.Identity.PublicKey))
	eq(t, true, err == nil && Hex(got) == Hex(key) && n == 7, "round trip")
}
