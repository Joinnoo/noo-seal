//go:build nooagent

package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"regexp"
	"strings"

	"noo/seal/agentcore"
	"noo/seal/store"
)

// T16 (docs/protocol/secrets.md §4): a secret someone shared in one of this agent's chats. Its value stays in the core's
// store on this computer (sealed under the key in the keychain); the words the agent reads carry only its masked line.
//
//	noo-seal secret list                               name, label, ••••ab12, who, where, expiry
//	noo-seal secret run --env NAME [--env VAR=NAME]... [--stdin NAME] -- <command> [args]...
//	noo-seal secret write NAME --to PATH [--var VAR] [--format env|raw] [--force]
//
// `run` puts each value in the command's environment (or, with --stdin, on its standard input) only, never an argument
// or noo-seal's output, and writes the command's stdout and stderr with every value, and its base64, URL and hex forms,
// replaced by « ••••ab12 ». `write` puts one value in a file (mode 600), for the program that reads it there (the owner:
// « télécharger la clé et ensuite la déposer dans l'endroit voulu avec une cmd et sans lire la clé »).
func secretCmd(a *store.Agent, args []string, stdin io.Reader, stdout, stderr io.Writer) error {
	if len(args) == 0 {
		return usageErr{}
	}
	if !a.Paired() {
		return refuse("not paired: noo-seal pair first")
	}
	switch args[0] {
	case "list":
		return secretList(a, stdout)
	case "write":
		return secretWrite(a, args[1:], stdout)
	case "run":
		code, err := secretRun(a, args[1:], stdin, stdout, stderr)
		if err != nil {
			return err
		}
		if code != 0 {
			os.Exit(code)
		}
		return nil
	}
	return usageErr{}
}

type secretEntry struct {
	Circle  string `json:"circle"`
	Message string `json:"message"`
	Author  string `json:"author"`
	AtMs    int64  `json:"at_ms"`
	Shown   struct {
		Label     string `json:"label"`
		Name      string `json:"name"`
		Last4     string `json:"last4"`
		Line      string `json:"line"`
		ExpiresMs *int64 `json:"expires_ms"`
		Expired   bool   `json:"expired"`
	} `json:"shown"`
}

func secretList(a *store.Agent, stdout io.Writer) error {
	core, err := openCore(a)
	if err != nil {
		return err
	}
	defer core.Close()
	_, _ = core.Call(map[string]any{"cmd": "sync"})
	raw, err := core.Call(map[string]any{"cmd": "secrets"})
	if err != nil {
		return err
	}
	var list []secretEntry
	if err := json.Unmarshal(raw, &list); err != nil {
		return err
	}
	if len(list) == 0 {
		fmt.Fprintln(stdout, "no secrets: someone shares one in a chat with « + › Partager un secret »")
		return nil
	}
	for _, e := range list {
		fmt.Fprintln(stdout, secretListLine(e))
	}
	return nil
}

// secretListLine never holds a value: only what the core's masked line gives.
func secretListLine(e secretEntry) string {
	expires := "never"
	if e.Shown.Expired {
		expires = "expired"
	} else if e.Shown.ExpiresMs != nil {
		expires = fmt.Sprintf("at %d (ms)", *e.Shown.ExpiresMs)
	}
	mask := "••••" + e.Shown.Last4
	return fmt.Sprintf("%-20s %-24s %-10s from %s in %s  expires %s", e.Shown.Name, e.Shown.Label, mask, e.Author, e.Circle, expires)
}

var envVar = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)

// parseRun: the --env pairs (variable, secret name), the --stdin secret's name, and the command after `--`.
func parseRun(args []string) (envs [][2]string, stdinName string, command []string, err error) {
	for i := 0; i < len(args); i++ {
		switch a := args[i]; {
		case a == "--":
			command = args[i+1:]
			if len(command) == 0 {
				return nil, "", nil, errors.New("secret run: no command after --")
			}
			if len(envs) == 0 && stdinName == "" {
				return nil, "", nil, errors.New("secret run: name at least one secret with --env NAME or --stdin NAME")
			}
			return envs, stdinName, command, nil
		case a == "--stdin" && i+1 < len(args) && stdinName == "":
			i++
			if !envVar.MatchString(args[i]) {
				return nil, "", nil, fmt.Errorf("secret run: --stdin %q is not a secret's NAME", args[i])
			}
			stdinName = args[i]
		case a == "--env" && i+1 < len(args):
			i++
			v, name, ok := strings.Cut(args[i], "=")
			if !ok {
				name = v
			}
			if !envVar.MatchString(v) || name == "" {
				return nil, "", nil, fmt.Errorf("secret run: --env %q is not NAME or VAR=NAME", args[i])
			}
			envs = append(envs, [2]string{v, name})
		default:
			return nil, "", nil, fmt.Errorf("secret run: unexpected %q (secret run --env NAME -- <command>)", a)
		}
	}
	return nil, "", nil, errors.New("secret run: put the command after --")
}

type maskEntry struct {
	Value string `json:"value"`
	Last4 string `json:"last4"`
}

// maskThroughCore: the core's mask_output, one implementation for every platform.
func maskThroughCore(text string, secrets []maskEntry) (string, int, error) {
	raw, err := agentcore.Pure(map[string]any{"cmd": "mask", "text": text, "secrets": secrets})
	if err != nil {
		return "", 0, err
	}
	var v struct {
		Text  string `json:"text"`
		Count int    `json:"count"`
	}
	if err := json.Unmarshal(raw, &v); err != nil {
		return "", 0, err
	}
	return v.Text, v.Count, nil
}

// maxOutput: what run keeps of a command's output to mask it (the rest is cut, never written unmasked).
const maxOutput = 64 << 20

func secretRun(a *store.Agent, args []string, stdin io.Reader, stdout, stderr io.Writer) (int, error) {
	envs, stdinName, command, err := parseRun(args)
	if err != nil {
		return 0, err
	}
	core, err := openCore(a)
	if err != nil {
		return 0, err
	}
	_, _ = core.Call(map[string]any{"cmd": "sync"})
	env := os.Environ()
	var secrets []maskEntry
	for _, e := range envs {
		v, code, err := secretFromCore(core, e[1], stderr)
		if err != nil || code != 0 {
			core.Close()
			return code, err
		}
		env = append(env, e[0]+"="+v.Value)
		secrets = append(secrets, v)
	}
	if stdinName != "" {
		v, code, err := secretFromCore(core, stdinName, stderr)
		if err != nil || code != 0 {
			core.Close()
			return code, err
		}
		// The value and a newline, as `--password-stdin` and `--with-token` read it; this noo-seal's stdin isn't passed on.
		stdin = strings.NewReader(v.Value + "\n")
		secrets = append(secrets, v)
	}
	core.Close()
	return runMasked(command, env, secrets, stdin, stdout, stderr)
}

// secretFromCore: one secret's value by its NAME; 3 (said on stderr, never the value) when this computer hasn't it.
func secretFromCore(core coreCaller, name string, stderr io.Writer) (maskEntry, int, error) {
	raw, err := core.Call(map[string]any{"cmd": "secret_value", "name": name})
	if err != nil {
		fmt.Fprintf(stderr, "noo-seal: %s: no such secret here (revoked, expired or never shared): %s\n", name, secretReason(err))
		return maskEntry{}, 3, nil
	}
	var v maskEntry
	if err := json.Unmarshal(raw, &v); err != nil || v.Value == "" {
		return maskEntry{}, 0, errors.New("secret: the core gave no value")
	}
	return v, 0, nil
}

type coreCaller interface {
	Call(any) (json.RawMessage, error)
}

// secretReason: the core's refusal, which never holds a value.
func secretReason(err error) string {
	s := err.Error()
	if i := strings.LastIndex(s, ": "); i >= 0 && strings.Contains(s, "refused") {
		return s[i+2:]
	}
	return s
}

// runMasked starts the command with env, its stdin this one's, and writes its output once it ends, masked.
func runMasked(command, env []string, secrets []maskEntry, stdin io.Reader, stdout, stderr io.Writer) (int, error) {
	cmd := exec.Command(command[0], command[1:]...)
	cmd.Env = env
	cmd.Stdin = stdin
	var out, errb capped
	cmd.Stdout, cmd.Stderr = &out, &errb
	runErr := cmd.Run()
	code := 0
	var exit *exec.ExitError
	if errors.As(runErr, &exit) {
		code = exit.ExitCode()
	} else if runErr != nil {
		return 0, fmt.Errorf("secret run: %s: %v", command[0], runErr)
	}
	total := 0
	for _, p := range []struct {
		b *capped
		w io.Writer
	}{{&out, stdout}, {&errb, stderr}} {
		text, n, err := maskThroughCore(p.b.String(), secrets)
		if err != nil {
			return 0, fmt.Errorf("secret run: masking failed, output withheld: %v", err)
		}
		total += n
		io.WriteString(p.w, text)
		if p.b.cut {
			fmt.Fprintln(p.w, "\nnoo-seal: output cut at 64 MiB")
		}
	}
	if total > 0 {
		fmt.Fprintf(stderr, "noo-seal: masked %d secret value(s) in the output\n", total)
	}
	return code, nil
}

// capped keeps the first maxOutput bytes.
type capped struct {
	bytes.Buffer
	cut bool
}

func (c *capped) Write(p []byte) (int, error) {
	if room := maxOutput - c.Len(); room < len(p) {
		c.cut = true
		if room > 0 {
			c.Buffer.Write(p[:room])
		}
		return len(p), nil
	}
	return c.Buffer.Write(p)
}
