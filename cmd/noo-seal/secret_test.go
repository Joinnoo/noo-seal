//go:build nooagent

package main

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// T16 secret-never-in-context: the child gets the canary in its environment; what run writes back never holds it, in
// any of the forms the core masks; noo-seal's own environment never had it.
const canary = "NOO-CANARY-7f3c9a1e5b2d4f60"

func TestSecretRunGivesTheChildTheValueAndMasksItsOutput(t *testing.T) {
	env := append(os.Environ(), "K="+canary)
	secrets := []maskEntry{{Value: canary, Last4: "4f60"}}
	script := `test "$K" = '` + canary + `' || exit 9
echo "key=$K"
printf %s "$K" | base64
printf %s "$K" | od -An -tx1 | tr -d ' \n'; echo
echo "to stderr $K" >&2
exit 4`
	var out, errb bytes.Buffer
	code, err := runMasked([]string{"sh", "-c", script}, env, secrets, strings.NewReader(""), &out, &errb)
	if err != nil {
		t.Fatal(err)
	}
	if code != 4 {
		t.Fatalf("exit %d, want the child's 4 (9: the child didn't get the value); stderr %q", code, errb.String())
	}
	all := out.String() + errb.String()
	for _, f := range []string{canary, base64.StdEncoding.EncodeToString([]byte(canary)), hex.EncodeToString([]byte(canary)), "c9a1e5b2"} {
		if strings.Contains(all, f) {
			t.Fatalf("%q is in run's output:\n%s", f, all)
		}
	}
	if !strings.Contains(out.String(), "key=••••4f60") || !strings.Contains(errb.String(), "masked 4 secret value(s)") {
		t.Fatalf("not masked as expected:\nstdout %q\nstderr %q", out.String(), errb.String())
	}
	if strings.Contains(strings.Join(os.Environ(), "\n"), canary) {
		t.Fatal("the canary is in noo-seal's own environment")
	}
}

func TestSecretRunArguments(t *testing.T) {
	envs, in, cmd, err := parseRun([]string{"--env", "OPENAI_API_KEY", "--env", "KEY=CLE_OPENAI", "--", "python3", "x.py"})
	if err != nil || len(envs) != 2 || envs[0] != [2]string{"OPENAI_API_KEY", "OPENAI_API_KEY"} || envs[1] != [2]string{"KEY", "CLE_OPENAI"} || strings.Join(cmd, " ") != "python3 x.py" || in != "" {
		t.Fatalf("%v %v %v", envs, cmd, err)
	}
	if _, in, cmd, err := parseRun([]string{"--stdin", "GH_TOKEN", "--", "gh", "auth", "login", "--with-token"}); err != nil || in != "GH_TOKEN" || len(cmd) != 4 {
		t.Fatalf("--stdin: %q %v %v", in, cmd, err)
	}
	for _, bad := range [][]string{{"--", "ls"}, {"--env", "K"}, {"--env", "1X", "--", "ls"}, {"--env", "K", "ls"},
		{"--stdin", "A", "--stdin", "B", "--", "ls"}, {"--stdin", "1X", "--", "ls"}} {
		if _, _, _, err := parseRun(bad); err == nil {
			t.Fatalf("%v: accepted", bad)
		}
	}
}

func TestSecretListLineHoldsNoValue(t *testing.T) {
	var e secretEntry
	e.Shown.Name, e.Shown.Label, e.Shown.Last4 = "OPENAI_API_KEY", "Clé OpenAI", "4f60"
	e.Author, e.Circle = "a_max", "c_max_agent"
	if l := secretListLine(e); !strings.Contains(l, "••••4f60") || !strings.Contains(l, "OPENAI_API_KEY") {
		t.Fatal(l)
	}
}

// --stdin: the child reads the canary on its stdin (and nowhere else: not its environment); what comes back is masked.
func TestSecretRunStdinFeedsTheChildOnly(t *testing.T) {
	secrets := []maskEntry{{Value: canary, Last4: "4f60"}}
	script := `read -r v; test "$v" = '` + canary + `' || exit 9
env | grep -q '` + canary + `' && exit 8
echo "got $v"; printf %s "$v" | base64 >&2
exit 0`
	var out, errb bytes.Buffer
	code, err := runMasked([]string{"sh", "-c", script}, os.Environ(), secrets, strings.NewReader(canary+"\n"), &out, &errb)
	if err != nil || code != 0 {
		t.Fatalf("exit %d (9: not on stdin, 8: in the environment), %v; stderr %q", code, err, errb.String())
	}
	all := out.String() + errb.String()
	for _, f := range []string{canary, base64.StdEncoding.EncodeToString([]byte(canary)), "c9a1e5b2"} {
		if strings.Contains(all, f) {
			t.Fatalf("%q is in run's output:\n%s", f, all)
		}
	}
	if !strings.Contains(out.String(), "got ••••4f60") {
		t.Fatalf("stdout %q", out.String())
	}
}

// write: the value is in the file (600), the file's other lines kept and its old line replaced; what write says holds
// only ••••4f60; a link or a folder anyone can write to is refused unless --force.
func TestSecretWritePutsItInTheFileOnly(t *testing.T) {
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil { // a private folder, as write asks
		t.Fatal(err)
	}
	env := filepath.Join(dir, ".env")
	if err := os.WriteFile(env, []byte("# mine\nOPENAI_API_KEY=old\nOTHER=1\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	o, err := parseWrite([]string{"CLE_OPENAI", "--to", env, "--var", "OPENAI_API_KEY"})
	if err != nil {
		t.Fatal(err)
	}
	if err := writeSecretFile(o, canary); err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(env)
	if string(b) != "# mine\nOPENAI_API_KEY="+canary+"\nOTHER=1\n" {
		t.Fatalf("env file %q", b)
	}
	if fi, _ := os.Stat(env); fi.Mode().Perm() != 0o600 {
		t.Fatalf("mode %v", fi.Mode().Perm())
	}
	said := writtenLine("4f60", env)
	if strings.Contains(said, canary) || !strings.Contains(said, "écrit ••••4f60 → "+env) {
		t.Fatal(said)
	}

	raw := filepath.Join(dir, "key.txt")
	o, _ = parseWrite([]string{"CLE_OPENAI", "--to", raw, "--format", "raw"})
	if err := writeSecretFile(o, canary); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(raw); string(b) != canary {
		t.Fatalf("raw %q", b)
	}
	if entries, _ := os.ReadDir(dir); len(entries) != 2 {
		t.Fatalf("a temporary file stayed: %v", entries)
	}

	link := filepath.Join(dir, "link")
	if err := os.Symlink(raw, link); err != nil {
		t.Fatal(err)
	}
	o, _ = parseWrite([]string{"CLE_OPENAI", "--to", link, "--format", "raw"})
	if err := writeSecretFile(o, canary); err == nil || strings.Contains(err.Error(), canary) {
		t.Fatalf("a link: %v", err)
	}
	o.force = true
	if err := writeSecretFile(o, canary+"2"); err != nil {
		t.Fatal(err)
	}
	if fi, _ := os.Lstat(link); fi.Mode()&os.ModeSymlink == 0 {
		t.Fatal("--force replaced the link itself")
	}

	open := filepath.Join(dir, "open")
	os.Mkdir(open, 0o777)
	os.Chmod(open, 0o777)
	o, _ = parseWrite([]string{"CLE_OPENAI", "--to", filepath.Join(open, ".env")})
	if err := writeSecretFile(o, canary); err == nil {
		t.Fatal("a folder anyone can write to: accepted")
	}
	shared := filepath.Join(dir, "shared")
	os.Mkdir(shared, 0o755)
	os.Chmod(shared, 0o755)
	o, _ = parseWrite([]string{"CLE_OPENAI", "--to", filepath.Join(shared, ".env")})
	if err := writeSecretFile(o, canary); err == nil || strings.Contains(err.Error(), canary) {
		t.Fatalf("a folder anyone can read: %v", err)
	}
	o.force = true
	if err := writeSecretFile(o, canary); err != nil {
		t.Fatal(err)
	}
	if fi, _ := os.Stat(filepath.Join(shared, ".env")); fi.Mode().Perm() != 0o600 {
		t.Fatalf("forced: mode %v", fi.Mode().Perm())
	}

	for _, bad := range [][]string{{"--to", env}, {"K"}, {"K", "--to", env, "--format", "json"}, {"K", "--to", env, "--format", "raw", "--var", "V"}, {"K", "--to", env, "--var", "1V"}} {
		if _, err := parseWrite(bad); err == nil {
			t.Fatalf("%v: accepted", bad)
		}
	}
	if got := envWithLine("", "K", "a b'c"); got != `K='a b'\''c'`+"\n" {
		t.Fatalf("quoted %q", got)
	}
}

// The listener: a secret that arrives is kept by the core's sync (its store), and the agent is told its line and NAME,
// never its value (the core's `latest` gives no value to pass on).
func TestTheListenerShowsASecretByItsName(t *testing.T) {
	pm := newPrivateMarks(time.Now().Add(-time.Minute))
	latest := func(js string) []privateLatest {
		var l []privateLatest
		if err := json.Unmarshal([]byte(js), &l); err != nil {
			t.Fatal(err)
		}
		return l
	}
	pm.news(latest(`[{"circle":"c_a","messages":[{"id":"m1","seq":1,"author":"a_max","text":"avant"}]}]`))
	n := pm.news(latest(`[{"circle":"c_a","messages":[{"id":"m2","seq":2,"author":"a_max","kind":"secret",
		"text":"[secret] 🔑 Clé OpenAI ••••4f60 name=CLE_OPENAI id=m2 (use without reading it: noo-seal secret run --env CLE_OPENAI -- <command>, or noo-seal secret write CLE_OPENAI --to <file>)",
		"secret":{"label":"Clé OpenAI","name":"CLE_OPENAI","last4":"4f60","expired":false}}]}]`))
	if len(n) != 1 {
		t.Fatalf("%d news", len(n))
	}
	b, _ := json.Marshal(n[0].Private)
	if !strings.Contains(string(b), `"name":"CLE_OPENAI"`) || !strings.Contains(string(b), "secret write CLE_OPENAI") || strings.Contains(string(b), canary) {
		t.Fatalf("%s", b)
	}
}
