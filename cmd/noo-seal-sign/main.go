// noo-seal-sign makes and uses noo-seal's release key, at release time only (build.sh). Its files are minisign's, so
// `minisign -Vm <file> -P <key>` checks them too. It never prints the secret key.
//
//	noo-seal-sign keygen <secret key file> <public key file>   new key pair; refuses to overwrite either file
//	noo-seal-sign pub <secret key file>                        the public key's one line
//	noo-seal-sign sign <secret key file> <version> <file>...   writes <file>.minisig, trusted "noo-seal <version> <name>"
//	noo-seal-sign verify <public key file> <version> <file>... checks each <file>.minisig and its trusted comment
package main

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"noo/seal/release"
)

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, "noo-seal-sign:", err)
		os.Exit(1)
	}
}

func secret(path string) (release.SecretKey, error) {
	st, err := os.Stat(path)
	if err != nil {
		return release.SecretKey{}, err
	}
	if st.Mode().Perm()&0o077 != 0 {
		return release.SecretKey{}, fmt.Errorf("%s is readable by others (mode %o): chmod 600 it", path, st.Mode().Perm())
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return release.SecretKey{}, err
	}
	return release.ParseSecretKey(string(b))
}

func run(args []string) error {
	if len(args) < 2 {
		return errors.New("usage: keygen <secret> <public> | pub <secret> | sign <secret> <version> <file>... | verify <public> <version> <file>...")
	}
	switch args[0] {
	case "keygen":
		if len(args) != 3 {
			return errors.New("usage: keygen <secret key file> <public key file>")
		}
		for _, p := range args[1:] {
			if _, err := os.Stat(p); err == nil {
				return fmt.Errorf("%s already exists: not overwriting a release key", p)
			}
		}
		sk, err := release.GenerateKey()
		if err != nil {
			return err
		}
		if err := os.MkdirAll(filepath.Dir(args[1]), 0o700); err != nil {
			return err
		}
		f, err := os.OpenFile(args[1], os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
		if err != nil {
			return err
		}
		if _, err := f.WriteString(sk.File()); err != nil {
			f.Close()
			return err
		}
		if err := f.Close(); err != nil {
			return err
		}
		if err := os.WriteFile(args[2], []byte(sk.Key.File()), 0o644); err != nil {
			return err
		}
		fmt.Println(sk.Key.String())
	case "pub":
		sk, err := secret(args[1])
		if err != nil {
			return err
		}
		fmt.Println(sk.Key.String())
	case "sign":
		if len(args) < 4 {
			return errors.New("usage: sign <secret key file> <version> <file>...")
		}
		sk, err := secret(args[1])
		if err != nil {
			return err
		}
		for _, p := range args[3:] {
			b, err := os.ReadFile(p)
			if err != nil {
				return err
			}
			sig, err := sk.Sign(b, release.Trusted(args[2], filepath.Base(p)))
			if err != nil {
				return err
			}
			if err := os.WriteFile(p+".minisig", []byte(sig), 0o644); err != nil {
				return err
			}
		}
	case "verify":
		if len(args) < 4 {
			return errors.New("usage: verify <public key file> <version> <file>...")
		}
		kb, err := os.ReadFile(args[1])
		if err != nil {
			return err
		}
		k, err := release.ParseKey(string(kb))
		if err != nil {
			return err
		}
		for _, p := range args[3:] {
			b, err := os.ReadFile(p)
			if err != nil {
				return err
			}
			sig, err := os.ReadFile(p + ".minisig")
			if err != nil {
				return err
			}
			trusted, err := k.Verify(b, string(sig))
			if err != nil {
				return fmt.Errorf("%s: %w", p, err)
			}
			if want := release.Trusted(args[2], filepath.Base(p)); trusted != want {
				return fmt.Errorf("%s: signed as %q, not %q", p, trusted, want)
			}
			fmt.Printf("ok  %s  (%s)\n", filepath.Base(p), trusted)
		}
	default:
		return fmt.Errorf("unknown command %q", args[0])
	}
	return nil
}
