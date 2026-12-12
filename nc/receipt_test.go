package nc

import "testing"

func TestStoryViewOpensOnEachAuthorPhone(t *testing.T) {
	f := load(t, "discussions.json")
	circle := f.O("circle").S("id")
	log := familyState(t)
	o := f.Objs("messages")[0]
	viewer := device(t, o.S("signer")).KotlinIdentity
	a := device(t, "claire-phone").KotlinIdentity
	b := device(t, "mamie-phone").KotlinIdentity // stands in for the author's second phone
	post := "p_" + Hex(RandomBytes(16))
	view, err := StoryViewSeal(post, circle, o.S("author"), viewer, []DevicePublicKey{a.PublicKey, b.PublicKey}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	logFor := func(string) *MembershipState { return log }
	for _, me := range []*DeviceIdentity{a, b} {
		if r, err := StoryViewOpen(view, post, me, logFor); err != nil || r.Author != o.S("author") {
			t.Fatal(err)
		}
	}
	other, _ := StoryViewSeal(post, circle, o.S("author"), viewer, []DevicePublicKey{a.PublicKey}, nil, nil)
	if len(other) != len(view) {
		t.Fatal("the number of the author's phones shows in the size")
	}
}
