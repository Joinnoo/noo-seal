package main

import (
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"noo/seal/nc"
	"noo/seal/store"
)

// D29: a send that didn't end « sent » leaves its id for the same content; once sent, the same content is a new message.
func TestAnUnfinishedSendKeepsItsIDForTheSameContent(t *testing.T) {
	a := &store.Agent{Home: t.TempDir()}
	now := time.Now()
	key := onceKey("c_1", "text", []byte("Bonjour"))
	id, again, err := onceID(a, key, now)
	if err != nil || again || !nc.IsMessageID(id) {
		t.Fatalf("first try: %q %v %v", id, again, err)
	}
	// The answer was an error (the message went anyway): the same command again names the same id.
	if id2, again, _ := onceID(a, key, now.Add(5*time.Second)); id2 != id || !again {
		t.Fatalf("a retry reuses %s: got %s again=%v", id, id2, again)
	}
	// Another text, or the same in another circle, is another message.
	for _, k := range []string{onceKey("c_1", "text", []byte("Bonjour!")), onceKey("c_2", "text", []byte("Bonjour"))} {
		if other, again, _ := onceID(a, k, now); other == id || again {
			t.Fatalf("other content got %s again=%v", other, again)
		}
	}
	// No words on disk, only hashes; 0600.
	b, _ := os.ReadFile(oncePath(a))
	if strings.Contains(string(b), "Bonjour") {
		t.Fatal("the text is on disk")
	}
	if st, _ := os.Stat(oncePath(a)); st.Mode().Perm() != 0o600 {
		t.Fatalf("mode %v", st.Mode().Perm())
	}
	// Sent: the same words later are a new message (an agent may say « ok » twice).
	if err := onceDone(a, key, now); err != nil {
		t.Fatal(err)
	}
	if id3, again, _ := onceID(a, key, now); id3 == id || again {
		t.Fatalf("after « sent », a new id: got %s again=%v", id3, again)
	}
	// A day on, an unfinished one is forgotten.
	if id4, again, _ := onceID(a, onceKey("c_1", "text", []byte("Bonjour!")), now.Add(25*time.Hour)); again || id4 == "" {
		t.Fatalf("kept past a day: %s", id4)
	}
}

// J6106: sends at once (beside listen) each keep their entry; none loses its write or its rename.
func TestSendsAtOnceKeepEachTheirID(t *testing.T) {
	a := &store.Agent{Home: t.TempDir()}
	now := time.Now()
	ids := make([]string, 8)
	errs := make(chan error, len(ids))
	var wg sync.WaitGroup
	for i := range ids {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			id, _, err := onceID(a, onceKey("c_1", "text", []byte{byte(i)}), now)
			ids[i] = id
			errs <- err
		}(i)
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatal(err)
		}
	}
	if m := onceLoad(a, now); len(m) != len(ids) {
		t.Fatalf("%d entries kept of %d", len(m), len(ids))
	}
	for i, id := range ids {
		if again, _, _ := onceID(a, onceKey("c_1", "text", []byte{byte(i)}), now); again != id {
			t.Fatalf("send %d: %s then %s", i, id, again)
		}
	}
}
