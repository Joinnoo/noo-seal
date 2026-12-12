package nc

import "strconv"

// Sealed sender (protocol 12, docs/privacy/sealed-sender.md §2.1, §2.4): what a phone derives to write to a circle
// without its session, and to delete what it wrote. The server keeps only the checks.

// SendPass is a circle's send pass at an epoch: HKDF-SHA256(ikm = the epoch key, salt = empty,
// info = "noo.send-pass.v1|" + circle + "|" + decimal(epoch), 32).
func SendPass(epochKey []byte, circle string, epoch uint64) []byte {
	return HkdfSha256(epochKey, nil, []byte("noo.send-pass.v1|"+circle+"|"+strconv.FormatUint(epoch, 10)), 32)
}

// PassCheck is what the server keeps of a pass: SHA-256("noo.send-pass-check.v1" | pass).
func PassCheck(pass []byte) []byte { return Sha256([]byte("noo.send-pass-check.v1"), pass) }

// SendPassHeader is the Noo-Send-Pass header of a sealed write: circle.epoch.base64url(pass), unpadded.
func SendPassHeader(circle string, epoch uint64, pass []byte) string {
	return circle + "." + strconv.FormatUint(epoch, 10) + "." + B64Url(pass)
}

// DeleteCode is what a phone with delete secret d shows to delete its sealed write id:
// HMAC-SHA256(d, "noo.delete-code.v1|" + id).
func DeleteCode(d []byte, id string) []byte { return HmacSha256(d, []byte("noo.delete-code.v1|"+id)) }

// DeleteCheck is what a sealed write carries, and the server keeps: SHA-256("noo.delete-check.v1" | code).
func DeleteCheck(code []byte) []byte { return Sha256([]byte("noo.delete-check.v1"), code) }
