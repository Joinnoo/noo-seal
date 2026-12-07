package nc

import (
	"fmt"
	"sort"
)

// CircleKeyring is the keys of one circle, one per epoch, as held on a member's device (noo-core's CircleKeyring).
// Each epoch also carries how many membership-log entries the phone that made it had (coveredLog): a removal at a
// later position means a removed device may still hold the current key (B-001).
type CircleKeyring struct {
	CircleID     string
	keys         map[uint64][]byte
	covered      map[uint64]uint64
	CurrentEpoch uint64
}

func NewCircleKeyring(circleID string) *CircleKeyring {
	return &CircleKeyring{CircleID: circleID, keys: map[uint64][]byte{}, covered: map[uint64]uint64{}}
}

// NewCircleKeyringWith is a keyring with keys and counts given (tests, a new circle).
func NewCircleKeyringWith(circleID string, keys map[uint64][]byte, current uint64, covered map[uint64]uint64) *CircleKeyring {
	k := NewCircleKeyring(circleID)
	for e, v := range keys {
		k.keys[e] = append([]byte(nil), v...)
	}
	for e, v := range covered {
		k.covered[e] = v
	}
	k.CurrentEpoch = current
	return k
}

func (k *CircleKeyring) Epochs() []uint64 {
	out := make([]uint64, 0, len(k.keys))
	for e := range k.keys {
		out = append(out, e)
	}
	sort.Slice(out, func(i, j int) bool { return out[i] < out[j] })
	return out
}

func (k *CircleKeyring) Key(epoch uint64) ([]byte, error) {
	v, ok := k.keys[epoch]
	if !ok {
		return nil, cryptoErrEpoch(MissingEpochKey, epoch)
	}
	return append([]byte(nil), v...), nil
}

func (k *CircleKeyring) CurrentKey() ([]byte, error) { return k.Key(k.CurrentEpoch) }

func (k *CircleKeyring) Holds(epoch uint64) bool { _, ok := k.keys[epoch]; return ok }

func (k *CircleKeyring) CoveredLog(epoch uint64) uint64 { return k.covered[epoch] }

func (k *CircleKeyring) CurrentCoveredLog() uint64 { return k.CoveredLog(k.CurrentEpoch) }

// PredatesRemoval: the log removes a device at a position the current key doesn't cover, so nothing new may be sealed
// with it. lastRemoveIndex is the index of the log's last REMOVE entry, or -1.
func (k *CircleKeyring) PredatesRemoval(lastRemoveIndex int) bool {
	return lastRemoveIndex >= 0 && uint64(lastRemoveIndex) >= k.CurrentCoveredLog()
}

// Accept unwraps a key sent to this device if one of trustedSenders wrapped it. It doesn't change the current epoch.
func (k *CircleKeyring) Accept(wrapped []byte, epoch uint64, recipient *DeviceIdentity, trustedSenders map[DevicePublicKey]bool) error {
	key, count, err := KeyUnwrap(wrapped, k.CircleID, epoch, recipient, trustedSenders)
	if err != nil {
		return err
	}
	k.keys[epoch] = key
	if count > k.covered[epoch] {
		k.covered[epoch] = count
	}
	return nil
}

// Adopt makes the server's epoch current once its key is held; never goes back.
func (k *CircleKeyring) Adopt(serverEpoch uint64) error {
	if !k.Holds(serverEpoch) || serverEpoch < k.CurrentEpoch {
		return cryptoErrEpoch(EpochNotAdoptable, serverEpoch)
	}
	k.CurrentEpoch = serverEpoch
	return nil
}

// Follow is Adopt for a device that holds keys: a server epoch with no verified key leaves it on the last key it holds.
func (k *CircleKeyring) Follow(serverEpoch uint64) error {
	if k.Holds(serverEpoch) && serverEpoch >= k.CurrentEpoch {
		k.CurrentEpoch = serverEpoch
		return nil
	}
	es := k.Epochs()
	if len(es) == 0 {
		return cryptoErrEpoch(EpochNotAdoptable, serverEpoch)
	}
	if last := es[len(es)-1]; last > k.CurrentEpoch {
		k.CurrentEpoch = last
	}
	return nil
}

// WrapFor wraps the key of epoch for one device.
func (k *CircleKeyring) WrapFor(epoch uint64, recipient DevicePublicKey, from *DeviceIdentity) ([]byte, error) {
	key, err := k.Key(epoch)
	if err != nil {
		return nil, err
	}
	return KeyWrap(key, k.CircleID, epoch, k.CoveredLog(epoch), recipient, from, nil)
}

// Exported is the same layout as NooCore's CircleKeyring.exported (version 2, with each epoch's covered count).
func (k *CircleKeyring) Exported() []byte {
	w := NewWriter().U8(2).String(k.CircleID).U64(k.CurrentEpoch)
	for _, e := range k.Epochs() {
		w.U64(e).Bytes(k.keys[e]).U64(k.covered[e])
	}
	return w.Data()
}

// KeyringFromExported reads version 2, and version 1 (no covered counts: they read as 0).
func KeyringFromExported(data []byte) (*CircleKeyring, error) {
	r := NewReader(data)
	bad := cryptoErr(BadFormat)
	version, ok := r.U8()
	if !ok || (version != 1 && version != 2) {
		return nil, bad
	}
	id, ok := r.String()
	if !ok {
		return nil, bad
	}
	current, ok := r.U64()
	if !ok || current > 0xFFFFFFFF {
		return nil, bad
	}
	k := NewCircleKeyring(id)
	k.CurrentEpoch = current
	for !r.AtEnd() {
		epoch, ok := r.U64()
		if !ok || epoch > 0xFFFFFFFF {
			return nil, bad
		}
		key, ok := r.Bytes(32)
		if !ok {
			return nil, bad
		}
		k.keys[epoch] = key
		if version == 2 {
			count, ok := r.U64()
			if !ok || count > 0xFFFFFFFF {
				return nil, bad
			}
			k.covered[epoch] = count
		}
	}
	return k, nil
}

// KeyWrapInfo is "noo.circle-key.v2|<circle id>|<epoch>|<covered>"; covered nil: the version 1 info.
func KeyWrapInfo(circleID string, epoch uint64, covered *uint64) []byte {
	if covered == nil {
		return []byte(fmt.Sprintf("noo.circle-key.v1|%s|%d", circleID, epoch))
	}
	return []byte(fmt.Sprintf("noo.circle-key.v2|%s|%d|%d", circleID, epoch, *covered))
}

// KeyWrap wraps an epoch key for one device (`wrapped_key`):
//
//	0x02 | sender X25519 public key (32) | covered log entries (u32 BE) | HPKE enc (32) | HPKE ciphertext (32 + 16)
//
// ephemeral nil: a fresh one. KeyWrapV1 writes a version 1 copy (vectors only).
func KeyWrap(key []byte, circleID string, epoch, covered uint64, recipient DevicePublicKey, from *DeviceIdentity, ephemeral []byte) ([]byte, error) {
	if covered > 0xFFFFFFFF {
		return nil, fmt.Errorf("covered count out of range")
	}
	t, err := HpkeAuthSeal(key, recipient[:], KeyWrapInfo(circleID, epoch, &covered), from.agreement, ephemeral)
	if err != nil {
		return nil, err
	}
	return cat([]byte{2}, from.PublicKey[:], BigEndian32(covered), t.Enc, t.Ciphertext), nil
}

func KeyWrapV1(key []byte, circleID string, epoch uint64, recipient DevicePublicKey, from *DeviceIdentity, ephemeral []byte) ([]byte, error) {
	t, err := HpkeAuthSeal(key, recipient[:], KeyWrapInfo(circleID, epoch, nil), from.agreement, ephemeral)
	if err != nil {
		return nil, err
	}
	return cat([]byte{1}, from.PublicKey[:], t.Enc, t.Ciphertext), nil
}

// KeyUnwrap returns the key and the log length it covers (0 for a version 1 copy).
func KeyUnwrap(wrapped []byte, circleID string, epoch uint64, recipient *DeviceIdentity, trustedSenders map[DevicePublicKey]bool) ([]byte, uint64, error) {
	version := 0
	if len(wrapped) > 0 {
		version = int(wrapped[0])
	}
	if len(wrapped) <= 65 || !(version == 1 || (version == 2 && len(wrapped) > 69)) {
		return nil, 0, cryptoErr(BadFormat)
	}
	var sender DevicePublicKey
	copy(sender[:], wrapped[1:33])
	if !trustedSenders[sender] {
		return nil, 0, cryptoErr(UntrustedSender)
	}
	var covered *uint64
	start := 33
	if version == 2 {
		c := uint64(wrapped[33])<<24 | uint64(wrapped[34])<<16 | uint64(wrapped[35])<<8 | uint64(wrapped[36])
		covered = &c
		start = 37
	}
	if len(wrapped) < start+32 {
		return nil, 0, cryptoErr(BadFormat)
	}
	raw, err := HpkeAuthOpen(wrapped[start:start+32], wrapped[start+32:], recipient.agreement, KeyWrapInfo(circleID, epoch, covered), sender[:])
	if err != nil {
		return nil, 0, cryptoErr(DecryptionFailed)
	}
	if len(raw) != 32 {
		return nil, 0, cryptoErr(BadFormat)
	}
	if covered == nil {
		return raw, 0, nil
	}
	return raw, *covered, nil
}

// Senders is a set of X25519 keys, for KeyUnwrap.
func Senders(keys ...DevicePublicKey) map[DevicePublicKey]bool {
	m := map[DevicePublicKey]bool{}
	for _, k := range keys {
		m[k] = true
	}
	return m
}
