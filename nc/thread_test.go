package nc

import (
	"reflect"
	"strings"
	"testing"
)

// docs/protocol/vectors/quotes-and-reactions.json (T432), as android/noo-core's QuoteReactionVectorsTest: quoting
// replies (a reply's ref) and reactions (kind 7) folded with hearts.

type quoteVectors struct {
	*postOnceVectors
	q J
}

func newQuotes(t *testing.T) *quoteVectors {
	return &quoteVectors{newPostOnce(t), load(t, "quotes-and-reactions.json")}
}

func (v *quoteVectors) postID() string { return v.q.O("post").S("post_id") }

func (v *quoteVectors) keys() *CircleKeyring {
	return NewCircleKeyringWith(v.postID(), map[uint64][]byte{1: v.q.O("post").H("post_key")}, 1, nil)
}

func (v *quoteVectors) logs() []*MembershipState {
	return []*MembershipState{familyState(v.t), v.friendsState()}
}

func (v *quoteVectors) opened() []*ThreadEntry {
	var out []*ThreadEntry
	for _, o := range v.q.Objs("entries") {
		e, err := ThreadEntryOpen(o.H("sealed"), v.keys(), o.S("id"), o.S("author"), v.logs())
		if err != nil {
			v.t.Fatalf("%s: %v", o.S("name"), err)
		}
		out = append(out, e)
	}
	return out
}

func TestQuoteEntriesSealByteForByte(t *testing.T) {
	v := newQuotes(t)
	keys := v.keys()
	for _, o := range v.q.Objs("entries") {
		name := o.S("name")
		sealed, err := ThreadEntrySeal(int(o.L("kind")), o.S("id"), o.S("author"), o.S("via"), o.S("ref"), o.H("body"), keys,
			v.device(o.S("signer")).Identity, o.L("created_at_ms"), o.H("salt"), o.H("gcm_nonce"))
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		eqHex(t, o.S("sealed"), sealed, name+" sealed")
		binding := IDAuthorBinding(o.S("id"), o.S("author"))
		inner, err := EpochOpen(sealed, SealThreadEntry, keys, binding)
		if err != nil {
			t.Fatal(err)
		}
		eqHex(t, o.S("inner_plaintext"), inner, name+" inner")
		eqHex(t, o.S("signed_bytes"), ThreadSignedBytes(inner[:len(inner)-68], 1), name+" signed")
		eqHex(t, o.S("aad"), EpochSealAAD(sealed[:EpochSealHeaderSize], v.postID(), binding), name+" aad")
		e, err := ThreadEntryOpen(sealed, keys, o.S("id"), o.S("author"), v.logs())
		if err != nil {
			t.Fatalf("%s open: %v", name, err)
		}
		eq(t, KnownDevice, e.Signer, name)
		eq(t, o.S("ref"), e.Ref, name)
		eqHex(t, o.S("body"), e.Body, name)
		if o.L("kind") == EntryReaction {
			r, _ := e.Reaction()
			eq(t, o.S("body_text"), r, name)
			b, err := ReactionBody(o.S("body_text"))
			eq(t, true, err == nil && Hex(b) == o.S("body"), name+" reaction body")
		}
	}
}

func (v *quoteVectors) held() func(post, entry string) bool {
	h := v.q.O("held")
	replies := map[string]bool{}
	for _, r := range h.Strs("post_replies") {
		replies[r] = true
	}
	return func(post, entry string) bool {
		if post == v.postID() {
			return entry == "" || replies[entry]
		}
		return post == h.S("other_post") && (entry == "" || entry == h.S("other_post_reply"))
	}
}

func quoteJSON(q Quote) map[string]string {
	switch q.Kind {
	case "post":
		return map[string]string{"quotes": "post", "post_id": q.PostID}
	case "reply":
		return map[string]string{"quotes": "reply", "post_id": q.PostID, "entry_id": q.EntryID}
	}
	return map[string]string{"quotes": q.Kind}
}

func strs(o J) map[string]string {
	out := map[string]string{}
	for k := range o {
		out[k] = o.S(k)
	}
	return out
}

func TestQuotesResolveFromWhatThePhoneHolds(t *testing.T) {
	v := newQuotes(t)
	for _, o := range v.q.Objs("quotes") {
		eq(t, true, reflect.DeepEqual(strs(o.O("resolved")), quoteJSON(ResolveQuote(o.S("ref"), v.postID(), false, v.held()))), o.S("entry"))
	}
	for _, o := range v.q.Objs("quote_rules") {
		got := ResolveQuote(o.S("ref"), o.S("thread_post_id"), o.B("direct"), v.held())
		if !reflect.DeepEqual(strs(o.O("resolved")), quoteJSON(got)) {
			t.Errorf("%s: want %v, got %v", o.S("ref"), strs(o.O("resolved")), quoteJSON(got))
		}
	}
	for _, o := range v.q.Objs("first_lines") {
		eq(t, o.S("first_line"), QuoteFirstLine(o.S("text")), "first line of "+o.S("text"))
	}
}

func TestReactionsFoldWithHearts(t *testing.T) {
	v := newQuotes(t)
	all := v.opened()
	for i, j := 0, len(all)-1; i < j; i, j = i+1, j-1 {
		all[i], all[j] = all[j], all[i]
	}
	folded := map[string]map[string]string{}
	for k, p := range ReactionsFold(all) {
		if k == "" {
			k = "post"
		}
		folded[k] = p
	}
	want := map[string]map[string]string{}
	for k := range v.q.O("reactions") {
		want[k] = strs(v.q.O("reactions").O(k))
	}
	if !reflect.DeepEqual(want, folded) {
		t.Errorf("reactions: want %v, got %v", want, folded)
	}
	pills := map[string][]string{}
	for k, p := range folded {
		for _, pill := range ReactionPills(p) {
			pills[k] = append(pills[k], pill.Emoji+":"+strings.Join(pill.People, ","))
		}
	}
	wantPills := map[string][]string{}
	for k := range v.q.O("pills") {
		for _, p := range v.q.O("pills").Objs(k) {
			wantPills[k] = append(wantPills[k], p.S("emoji")+":"+strings.Join(p.Strs("people"), ","))
		}
	}
	if !reflect.DeepEqual(wantPills, pills) {
		t.Errorf("pills: want %v, got %v", wantPills, pills)
	}
}

func TestBadReactionsAreRefused(t *testing.T) {
	v := newQuotes(t)
	for _, o := range v.q.Objs("refused") {
		_, err := ThreadEntryOpen(o.H("sealed"), v.keys(), o.S("id"), o.S("author"), v.logs())
		fails(t, "bad_entry", err, o.S("name"))
		if o.S("name") != "reaction-broken-utf8" {
			_, err := ReactionBody(string(o.H("body")))
			fails(t, "bad_entry", err, o.S("name")+" body")
		}
	}
}

func TestAChangeOfReactionSendsWhatTheSpecSays(t *testing.T) {
	k := func(a, b string) string {
		var out []string
		for _, c := range ReactionChanges(a, b) {
			out = append(out, string(rune('0'+c.Kind))+":"+string(c.Body))
		}
		return strings.Join(out, "|")
	}
	eq(t, "2:\x01", k("", "❤️"), "none → heart")
	eq(t, "2:\x00|7:😂", k("❤️", "😂"), "heart → laugh")
	eq(t, "2:\x00", k("❤️", ""), "heart → none")
	eq(t, "7:", k("😂", ""), "laugh → none")
	eq(t, "7:🙏", k("😂", "🙏"), "laugh → pray")
	eq(t, "", k("🙏", "🙏"), "same")
}

// Sealed sender (protocol 12): a version-2 entry is served as by SealedAuthorID and opens with the author signed inside,
// and only a device the logs know for that author vouches for it.
func TestThreadEntrySealedV2(t *testing.T) {
	v := newQuotes(t)
	keys := v.keys()
	o := v.q.Objs("entries")[0]
	seal := func(author string) []byte {
		b, err := ThreadEntrySealV2(int(o.L("kind")), o.S("id"), author, o.S("via"), o.S("ref"), o.H("body"), keys,
			v.device(o.S("signer")).KotlinIdentity, o.L("created_at_ms"), nil, nil)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	v2 := seal(o.S("author"))
	e, err := ThreadEntryOpen(v2, keys, o.S("id"), SealedAuthorID, v.logs())
	if err != nil {
		t.Fatal("open v2:", err)
	}
	eq(t, o.S("author"), e.Author, "the author signed inside")
	eq(t, KnownDevice, e.Signer, "known device")
	_, err = ThreadEntryOpen(v2, keys, o.S("id"), o.S("author"), v.logs())
	fails(t, "bad_format", err, "v2 served as by its author")
	_, err = ThreadEntryOpen(o.H("sealed"), keys, o.S("id"), SealedAuthorID, v.logs())
	fails(t, "bad_format", err, "v1 served as sealed")
	_, err = ThreadEntryOpen(seal("a_00000000000000000000000000000abc"), keys, o.S("id"), SealedAuthorID, v.logs())
	fails(t, "bad_signature", err, "v2 naming another author")
	_, err = ThreadEntryOpen(v2, keys, o.S("id"), SealedAuthorID, nil)
	fails(t, "bad_signature", err, "v2 with no log vouching")
}
