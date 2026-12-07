package nc

import "testing"

func TestEpochSealVectors(t *testing.T) {
	for _, o := range load(t, "epoch-seal.json").Objs("cases") {
		name := o.S("name")
		ring := NewCircleKeyringWith(o.S("circle_id"), map[uint64][]byte{o.U("epoch"): o.H("epoch_key")}, o.U("epoch"), nil)
		meta, err := DecodeCircleMeta([]byte(o.S("plaintext_json")))
		if err != nil {
			t.Fatal(name, err)
		}
		eq(t, o.S("plaintext_json"), string(meta.Encoded()), name+" json")
		sealed, err := meta.Seal(ring, o.H("salt"), o.H("gcm_nonce"))
		if err != nil {
			t.Fatal(name, err)
		}
		eqHex(t, o.S("sealed"), sealed, name+" sealed")
		eqHex(t, o.S("aad"), EpochSealAAD(sealed[:EpochSealHeaderSize], o.S("circle_id"), nil), name+" aad")
		back, err := OpenCircleMeta(o.H("sealed"), ring)
		eq(t, true, err == nil && back.Equal(meta), name+" open")
		_, err = OpenCircleMeta(o.H("sealed"), NewCircleKeyringWith("c_other", map[uint64][]byte{o.U("epoch"): o.H("epoch_key")}, o.U("epoch"), nil))
		fails(t, "decryption_failed", err, name+" other circle")
	}
}
