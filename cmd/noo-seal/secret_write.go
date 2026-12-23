//go:build nooagent

package main

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"noo/seal/store"
)

// writeOpts: `secret write NAME --to PATH [--var VAR] [--format env|raw] [--force]`.
type writeOpts struct {
	name, path, variable, format string
	force                        bool
}

func parseWrite(args []string) (writeOpts, error) {
	o := writeOpts{format: "env"}
	for i := 0; i < len(args); i++ {
		a := args[i]
		next := func() (string, error) {
			if i+1 >= len(args) {
				return "", fmt.Errorf("secret write: %s needs a value", a)
			}
			i++
			return args[i], nil
		}
		var err error
		switch {
		case a == "--to":
			o.path, err = next()
		case a == "--var":
			o.variable, err = next()
		case a == "--format":
			o.format, err = next()
		case a == "--force":
			o.force = true
		case !strings.HasPrefix(a, "-") && o.name == "":
			o.name = a
		default:
			err = fmt.Errorf("secret write: unexpected %q (secret write NAME --to PATH)", a)
		}
		if err != nil {
			return o, err
		}
	}
	switch {
	case !envVar.MatchString(o.name):
		return o, errors.New("secret write: name the secret (its NAME from secret list)")
	case o.path == "":
		return o, errors.New("secret write: say where with --to PATH")
	case o.format != "env" && o.format != "raw":
		return o, fmt.Errorf("secret write: --format %q is env or raw", o.format)
	case o.format == "raw" && o.variable != "":
		return o, errors.New("secret write: --var goes with --format env")
	}
	if o.variable == "" {
		o.variable = o.name
	}
	if !envVar.MatchString(o.variable) {
		return o, fmt.Errorf("secret write: --var %q is not a variable name", o.variable)
	}
	return o, nil
}

func secretWrite(a *store.Agent, args []string, stdout io.Writer) error {
	o, err := parseWrite(args)
	if err != nil {
		return err
	}
	core, err := openCore(a)
	if err != nil {
		return err
	}
	_, _ = core.Call(map[string]any{"cmd": "sync"})
	v, code, err := secretFromCore(core, o.name, os.Stderr)
	core.Close()
	if err != nil {
		return err
	}
	if code != 0 {
		os.Exit(code)
	}
	if err := writeSecretFile(o, v.Value); err != nil {
		return err
	}
	fmt.Fprintln(stdout, writtenLine(v.Last4, o.path))
	return nil
}

// writtenLine: all that write says, never the value.
func writtenLine(last4, path string) string { return "écrit ••••" + last4 + " → " + path }

// writeSecretFile puts the value at o.path, mode 600, atomically (a temporary file beside it, then a rename): env, the
// line VAR=value in place of an existing VAR line (the file's other lines kept); raw, the value alone. It refuses a
// symbolic link (the value would land where the link points) and a folder anyone on this computer can read or write
// (others could list it, or put a link there first), unless --force. Its errors never hold the value.
func writeSecretFile(o writeOpts, value string) error {
	path := o.path
	dir := filepath.Dir(path)
	if fi, err := os.Lstat(path); err == nil {
		if fi.Mode()&os.ModeSymlink != 0 && !o.force {
			return fmt.Errorf("secret write: %s is a symbolic link; write to the file it points to, or --force", path)
		}
		if !fi.Mode().IsRegular() && fi.Mode()&os.ModeSymlink == 0 {
			return fmt.Errorf("secret write: %s is not a file", path)
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("secret write: %s: %v", path, err)
	}
	di, err := os.Stat(dir)
	if err != nil {
		return fmt.Errorf("secret write: folder %s: %v", dir, err)
	}
	if di.Mode().Perm()&0o006 != 0 && !o.force {
		return fmt.Errorf("secret write: anyone on this computer can open %s (mode %o); choose a private folder, or --force", dir, di.Mode().Perm())
	}
	content := value
	if o.format == "env" {
		old := ""
		if b, err := os.ReadFile(path); err == nil {
			old = string(b)
		} else if !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("secret write: reading %s: %v", path, err)
		}
		content = envWithLine(old, o.variable, value)
	}
	tmp, err := os.CreateTemp(dir, ".noo-secret-*")
	if err != nil {
		return fmt.Errorf("secret write: %v", err)
	}
	done := false
	defer func() {
		if !done {
			os.Remove(tmp.Name())
		}
	}()
	if err := tmp.Chmod(0o600); err != nil {
		tmp.Close()
		return fmt.Errorf("secret write: %v", err)
	}
	if _, err := tmp.WriteString(content); err != nil {
		tmp.Close()
		return fmt.Errorf("secret write: %v", err)
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return fmt.Errorf("secret write: %v", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("secret write: %v", err)
	}
	target := path
	if o.force {
		// A forced write through a link replaces the file it points to, not the link.
		if t, err := filepath.EvalSymlinks(path); err == nil {
			target = t
		}
	}
	if err := os.Rename(tmp.Name(), target); err != nil {
		return fmt.Errorf("secret write: %v", err)
	}
	done = true
	return nil
}

var plainEnvValue = regexp.MustCompile(`^[A-Za-z0-9_\-./+:=@,%]+$`)

// envWithLine: old's lines with VAR=value in place of its VAR line (or `export VAR=`), else added at the end. A value
// with other characters is single-quoted, as shells and dotenv read it.
func envWithLine(old, variable, value string) string {
	v := value
	if !plainEnvValue.MatchString(value) {
		v = "'" + strings.ReplaceAll(value, "'", `'\''`) + "'"
	}
	line := variable + "=" + v
	var out []string
	replaced := false
	if old != "" {
		for _, l := range strings.Split(strings.TrimSuffix(old, "\n"), "\n") {
			t := strings.TrimSpace(l)
			if strings.HasPrefix(t, variable+"=") || strings.HasPrefix(t, "export "+variable+"=") {
				if !replaced {
					if strings.HasPrefix(t, "export ") {
						out = append(out, "export "+line)
					} else {
						out = append(out, line)
					}
					replaced = true
				}
				continue
			}
			out = append(out, l)
		}
	}
	if !replaced {
		out = append(out, line)
	}
	return strings.Join(out, "\n") + "\n"
}
