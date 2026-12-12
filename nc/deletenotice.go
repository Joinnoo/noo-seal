package nc

// Sealed delete notices (sealed sender, I22 forum 119). A v1 delete notice ("NOOD", docs/protocol, NooCore
// DeleteNotice.swift) holds its signer's fingerprint in clear, so it can't go with a sealed delete
// (POST /v1/sealed/delete) without naming the author. The phone seals the same notice, byte for byte, under each
// route circle's key: EpochSeal version 2 "NODN", info "noo.delete-notice.v1", no binding (the AAD still holds the
// circle). The server relays the bytes alone, as it relays notices, so a reader knows neither circle nor post before
// opening (I22 120, 121): it tries the key of each circle it holds at the header's epoch, checks the inner names a
// post (kind 1) in that circle, then checks the inner notice as any other (signer in the log, the post's author or
// the owner). The signed inner names the post, so a seal can't be moved to another post.

var SealDeleteNotice = EpochSealKind{"NODN", "noo.delete-notice.v1"}

const (
	deleteNoticeMagic = "NOOD"
	deleteNoticePost  = 1
	// DeleteNoticeSealMax is what the server takes: a notice (at most 1024) + the header (41) + nonce and tag (28).
	DeleteNoticeSealMax = 1200
)

// DeleteNoticeSeal seals a v1 post notice for one of the post's circles.
func DeleteNoticeSeal(notice []byte, circle *CircleKeyring, salt, nonce []byte) ([]byte, error) {
	if c, _, ok := parsePostNotice(notice); !ok || c != circle.CircleID {
		return nil, cryptoErr(BadFormat)
	}
	return EpochSealV2(notice, SealDeleteNotice, circle, nil, salt, nonce)
}

// DeleteNoticeOpen opens a sealed notice with one circle's keyring and returns the inner v1 notice and its post,
// for the reader's usual notice check (which this doesn't do).
func DeleteNoticeOpen(data []byte, circle *CircleKeyring) (notice []byte, postID string, err error) {
	notice, err = EpochOpenV2(data, SealDeleteNotice, circle, nil)
	if err != nil {
		return nil, "", err
	}
	c, p, ok := parsePostNotice(notice)
	if !ok || c != circle.CircleID {
		return nil, "", cryptoErr(BadFormat)
	}
	return notice, p, nil
}

// DeleteNoticeOpenAny tries each circle the phone holds; it returns the circle it opened under, or the last error
// (decryption_failed, missing_epoch_key) when none opens it: the reader then collects and drops it.
func DeleteNoticeOpenAny(data []byte, circles []*CircleKeyring) (notice []byte, circleID, postID string, err error) {
	err = cryptoErr(DecryptionFailed)
	for _, c := range circles {
		n, p, e := DeleteNoticeOpen(data, c)
		if e == nil {
			return n, c.CircleID, p, nil
		}
		if ErrorName(e) == string(BadFormat) {
			return nil, "", "", e
		}
		err = e
	}
	return nil, "", "", err
}

// parsePostNotice reads a v1 notice's circle and target, if it is a post notice laid out right.
func parsePostNotice(n []byte) (circle, target string, ok bool) {
	r := NewReader(n)
	magic, ok1 := r.Bytes(4)
	version, ok2 := r.U8()
	kind, ok3 := r.U8()
	circle, ok4 := r.String()
	target, ok5 := r.String()
	_, ok6 := r.Bytes(32)
	sig, ok7 := r.LP()
	if !(ok1 && ok2 && ok3 && ok4 && ok5 && ok6 && ok7) || string(magic) != deleteNoticeMagic || version != 1 ||
		kind != deleteNoticePost || len(sig) == 0 || !r.AtEnd() || len(n) > 1024 {
		return "", "", false
	}
	return circle, target, true
}
