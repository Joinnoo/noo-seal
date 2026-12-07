package main

import (
	"bytes"
	"errors"
	"fmt"
	"image"
	"os"
	"path/filepath"
	"strings"
	"time"

	"noo/seal/api"
	"noo/seal/nc"
	"noo/seal/store"
)

// An AI app can read the photos and documents its circles send. open and listen used to say only
// "media": 2. Now each photo (and each document) a received message carries is fetched from the server, opened here
// with the circle's key, and saved under the agent's folder, so an AI app can read the file:
//
//	<agent folder>/media/<circle id>/<message id>-<n>.<ext>     (folders 0700, files 0600)
//
// The server only ever gave sealed bytes; the clear file exists only on this computer, and is never sent anywhere.
// The sender's app already redrew the photo without EXIF or GPS. Files go after mediaKeep (each open or listen sweeps
// them), and noo-seal forget deletes the folder. --no-media keeps the old behaviour (nothing fetched, nothing written).
const (
	mediaMaxSize = 20 << 20           // larger files are listed (type, size) but not fetched
	mediaKeep    = 7 * 24 * time.Hour // a saved file is deleted this long after it was written
	mediaMaxEach = 10                 // a message carries at most 10 photos
)

// mediaJob: one message's (or post's) files, and the JSON entry their description goes into.
type mediaJob struct {
	o      map[string]any
	circle string
	id     string
	keys   []nc.MediaKey
	doc    string // a document's own name (never used as a path)
}

func mediaRoot(a *store.Agent) string { return filepath.Join(a.Home, "media") }

// mediaExt: the file's extension from its sealed type; a document keeps its name's extension when it is plain.
func mediaExt(contentType, name string) string {
	switch strings.ToLower(strings.TrimSpace(strings.SplitN(contentType, ";", 2)[0])) {
	case "image/jpeg":
		return ".jpg"
	case "image/png":
		return ".png"
	case "image/gif":
		return ".gif"
	case "image/heic":
		return ".heic"
	case "image/webp":
		return ".webp"
	case "application/pdf":
		return ".pdf"
	case "text/plain":
		return ".txt"
	}
	if e := strings.ToLower(filepath.Ext(name)); len(e) >= 2 && len(e) <= 6 && safeID.MatchString(e[1:]) {
		return e
	}
	return ".bin"
}

// saveMedia fetches, opens and saves each job's files, and writes what an agent needs into its entry:
// "media": [{"path","type","size","w","h"}] (a document: "document": {…, "path"}). A file it can't fetch says why
// in "error" and the others still come. Never under the watcher's lock: downloads take time.
func (s *session) saveMedia(jobs []mediaJob) {
	if len(jobs) == 0 {
		return
	}
	root := mediaRoot(s.a)
	sweepMedia(root, time.Now())
	for _, j := range jobs {
		if !safeID.MatchString(j.circle) || !safeID.MatchString(j.id) {
			continue
		}
		dir := filepath.Join(root, j.circle)
		dirErr := mkPrivateDir(root, dir)
		items := []map[string]any{}
		for n, k := range j.keys {
			if n >= mediaMaxEach {
				break
			}
			m := map[string]any{"type": k.ContentType, "size": k.PlaintextSize}
			path := filepath.Join(dir, fmt.Sprintf("%s-%d%s", j.id, n+1, mediaExt(k.ContentType, j.doc)))
			if dirErr != nil {
				m["error"] = "couldn't make the media folder"
			} else if err := s.saveOne(k, path); err != nil {
				m["error"] = err.Error()
			} else {
				m["path"] = path
				if w, h, ok := imageSize(path, k.ContentType); ok {
					m["w"], m["h"] = w, h
				}
			}
			items = append(items, m)
		}
		if j.doc != "" {
			if d, ok := j.o["document"].(map[string]any); ok && len(items) == 1 {
				for _, f := range []string{"path", "error"} {
					if v, ok := items[0][f]; ok {
						d[f] = v
					}
				}
			}
			continue
		}
		j.o["media"] = items
	}
}

// saveOne: the file at path when it is already there (the same message opened twice), else fetched, opened and
// written whole (a temp file, then renamed), 0600.
func (s *session) saveOne(k nc.MediaKey, path string) error {
	if k.PlaintextSize > mediaMaxSize {
		return fmt.Errorf("larger than %d MB: not fetched", mediaMaxSize>>20)
	}
	if fi, err := os.Lstat(path); err == nil && fi.Mode().IsRegular() && fi.Size() == k.PlaintextSize {
		return nil
	}
	blob, err := s.c.GetBlob(k.Sha256)
	var ae *api.Error
	if errors.As(err, &ae) && ae.Status == 404 {
		return errors.New("no longer on the server")
	} else if err != nil {
		return errors.New("couldn't fetch it")
	}
	plain, err := nc.MediaOpen(blob, k)
	if err != nil || int64(len(plain)) != k.PlaintextSize {
		return fmt.Errorf("didn't open (%s)", errName(err))
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".part-*")
	if err != nil {
		return errors.New("couldn't write it")
	}
	_ = tmp.Chmod(0o600)
	_, werr := tmp.Write(plain)
	cerr := tmp.Close()
	if werr != nil || cerr != nil || os.Rename(tmp.Name(), path) != nil {
		os.Remove(tmp.Name())
		return errors.New("couldn't write it")
	}
	return nil
}

// mkPrivateDir makes root and dir 0700 (and tightens them if they were looser).
func mkPrivateDir(root, dir string) error {
	for _, d := range []string{root, dir} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			return err
		}
		if err := os.Chmod(d, 0o700); err != nil {
			return err
		}
	}
	return nil
}

func imageSize(path, contentType string) (int, int, bool) {
	if !strings.HasPrefix(contentType, "image/") {
		return 0, 0, false
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return 0, 0, false
	}
	c, _, err := image.DecodeConfig(bytes.NewReader(b))
	if err != nil {
		return 0, 0, false
	}
	return c.Width, c.Height, true
}

// sweepMedia deletes saved files older than mediaKeep, and circle folders left empty.
func sweepMedia(root string, now time.Time) {
	circles, err := os.ReadDir(root)
	if err != nil {
		return
	}
	for _, c := range circles {
		if !c.IsDir() {
			continue
		}
		dir := filepath.Join(root, c.Name())
		files, err := os.ReadDir(dir)
		if err != nil {
			continue
		}
		left := 0
		for _, f := range files {
			fi, err := f.Info()
			if err == nil && fi.Mode().IsRegular() && now.Sub(fi.ModTime()) > mediaKeep {
				os.Remove(filepath.Join(dir, f.Name()))
				continue
			}
			left++
		}
		if left == 0 {
			os.Remove(dir)
		}
	}
}
