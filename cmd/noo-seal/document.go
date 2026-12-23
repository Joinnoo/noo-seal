package main

import (
	"errors"
	"fmt"
	"io"
	"os"
	"strings"

	"noo/seal/api"
	"noo/seal/nc"
	"noo/seal/store"
)

// U148, documents (artifacts/u148/spec.md): `seal --file` sends one file as a chat message; its name, type and size travel
// only inside the sealed message. K7: it goes through the core, as a phone's « + › Document » (`sendDocument`), in a named
// circle as in a private one, a 1:1 or a group; `private file` opens one from a private chat. `file` fetches one back from
// a named circle's chat and opens it here. A post's replies carry no documents.

// documentLine is how open, listen and file name a document to an agent: `[document] rapport.pdf (120 KB,
// application/pdf) id=m_…`.
func documentLine(f *nc.ChatFile, id string) string {
	return fmt.Sprintf("[document] %s (%s, %s) id=%s", f.Name, nc.DocumentSize(f.Media.PlaintextSize, "en"), f.Media.ContentType, id)
}

// openDocument opens one file to send (K7: before the core is opened), refusing what isn't a file or is over 100 MiB.
func openDocument(path string) (*os.File, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, refuse("can't read %s", path)
	}
	if st, err := f.Stat(); err != nil || !st.Mode().IsRegular() {
		f.Close()
		return nil, refuse("%s isn't a file", path)
	} else if st.Size() > nc.DocumentMaxBytes {
		f.Close()
		return nil, refuse("%s is over 100 MB: a document can be at most 100 MiB", path)
	}
	return f, nil
}

type sealArgs struct {
	circle, replyTo, file, lang string
	post                        bool
	images                      []string
}

// parseSeal reads `seal <circle> [--reply-to <id>] [--post] [--image <file>]… | [--file <path> [--lang fr]]`.
func parseSeal(rest []string) (sealArgs, error) {
	o := sealArgs{circle: rest[0]}
	for i := 1; i < len(rest); i++ {
		switch {
		case rest[i] == "--post":
			o.post = true
		case rest[i] == "--file" && i+1 < len(rest):
			if o.file != "" {
				return o, refuse("one --file at a time: each document is its own message")
			}
			o.file = rest[i+1]
			i++
		case rest[i] == "--lang" && i+1 < len(rest):
			o.lang = rest[i+1]
			i++
		case rest[i] == "--image" && i+1 < len(rest):
			o.images = append(o.images, rest[i+1])
			i++
		case rest[i] == "--reply-to" && i+1 < len(rest):
			o.replyTo = rest[i+1]
			i++
		default:
			return o, refuse("the text to seal comes on stdin, never as an argument (others on this computer could read it)")
		}
	}
	if o.post && o.replyTo != "" {
		return o, usageErr{}
	}
	if o.lang != "" && o.lang != "en" && o.lang != "fr" {
		return o, refuse("--lang takes en or fr")
	}
	if o.file != "" && (o.post || len(o.images) > 0) {
		return o, refuse("--file sends one document on its own: not with --image or --post")
	}
	if o.file == "" && o.lang != "" {
		return o, refuse("--lang goes with --file (the text old apps show for a document)")
	}
	return o, nil
}

// fileMaxPages: how far back `file` looks in each circle's chat for the message (200 messages a page).
const fileMaxPages = 50

// fileCmd is `file <message-id> --out <path> [--circle <id>]`: finds the message in the chats this agent reads, newest
// first, opens it, fetches its sealed file and writes the opened bytes to path ("-": stdout). It never overwrites a
// file, and never uses the document's own name as a path.
func fileCmd(a *store.Agent, args []string, stdout io.Writer) error {
	id, out, only := "", "", ""
	for i := 0; i < len(args); i++ {
		switch {
		case args[i] == "--out" && i+1 < len(args):
			out = args[i+1]
			i++
		case args[i] == "--circle" && i+1 < len(args):
			only = args[i+1]
			i++
		case id == "" && !strings.HasPrefix(args[i], "-"):
			id = args[i]
		default:
			return usageErr{}
		}
	}
	if id == "" || out == "" {
		return usageErr{}
	}
	if !nc.IsMessageID(id) {
		return refuse("file takes a message id (m_…), as open and listen show it")
	}
	s, err := newSession(a)
	if err != nil {
		return err
	}
	if _, err := s.sync(only); err != nil {
		return err
	}
	cm, err := s.findChat(id, only)
	if err != nil {
		return err
	}
	doc := nc.DocumentOf(cm)
	if doc == nil {
		return refuse("message %s isn't a document", id)
	}
	blob, err := s.c.GetBlob(doc.Media.Sha256)
	var ae *api.Error
	if errors.As(err, &ae) && ae.Status == 404 {
		return refuse("the file is no longer on the server (files leave some days after their message), or this agent can't read it")
	} else if err != nil {
		return err
	}
	plain, err := nc.MediaOpen(blob, doc.Media)
	if err != nil || int64(len(plain)) != doc.Media.PlaintextSize {
		return refuse("the file didn't open (%s)", errName(err))
	}
	info := map[string]any{"message_id": id, "name": doc.Name, "size": doc.Media.PlaintextSize, "type": doc.Media.ContentType}
	if out == "-" {
		_, err := stdout.Write(plain)
		return err
	}
	f, err := os.OpenFile(out, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		if errors.Is(err, os.ErrExist) {
			return refuse("%s already exists: give another --out", out)
		}
		return err
	}
	if _, err := f.Write(plain); err != nil {
		f.Close()
		os.Remove(out)
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	info["saved"] = out
	return printJSON(stdout, info)
}

// findChat looks for message id in each ready circle's chat (or only's), newest first, and opens it.
func (s *session) findChat(id, only string) (*nc.ChatMessage, error) {
	for cid, h := range s.loaded() {
		if only != "" && cid != only {
			continue
		}
		cursor := int64(0)
		for page := 0; page < fileMaxPages; page++ {
			p, err := s.c.ChatBefore(cid, cursor)
			if err != nil {
				return nil, err
			}
			for _, m := range p.Messages {
				if m.ID != id {
					continue
				}
				if m.Deleted || len(m.Ciphertext) == 0 {
					return nil, refuse("message %s was deleted", id)
				}
				cm, err := nc.ChatOpen(m.Ciphertext, h.ring, m.ID, m.Author, h.log.State)
				if err != nil {
					return nil, refuse("message %s didn't open (%s)", id, errName(err))
				}
				return cm, nil
			}
			if !p.More || p.Cursor == 0 {
				break
			}
			cursor = p.Cursor
		}
	}
	return nil, refuse("no message %s in the chats this agent reads", id)
}
