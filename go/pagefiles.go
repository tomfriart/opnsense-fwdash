package main

// The page's own files. Text goes out compressed (the world map is a third of
// its size then); each file is compressed once and kept in memory until it
// changes. Answers of /api are not compressed: they can hold a secret (the
// Teams address) next to text from outside, and the size of a compressed
// answer gives such a secret away bit by bit.

import (
	"bytes"
	"compress/gzip"
	"io"
	"mime"
	"net/http"
	"path"
	"strings"
	"sync"
	"time"
)

type packedFile struct {
	mod  time.Time
	size int64
	body []byte
}

func pageFiles(dir string) http.Handler {
	root := noListing{http.Dir(dir)}
	plain := http.FileServer(root)
	var mu sync.Mutex
	packed := map[string]packedFile{}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		name := path.Clean("/" + r.URL.Path)
		if name == "/" {
			name = "/index.html"
		} else if name == "/index.html" { // FileServer sends this one to "/"
			plain.ServeHTTP(w, r)
			return
		}
		ext := path.Ext(name)
		switch ext {
		case ".html", ".js", ".css", ".json", ".svg":
		default:
			plain.ServeHTTP(w, r)
			return
		}
		w.Header().Set("Vary", "Accept-Encoding")
		if !strings.Contains(r.Header.Get("Accept-Encoding"), "gzip") || r.Header.Get("Range") != "" {
			plain.ServeHTTP(w, r)
			return
		}
		f, err := root.Open(name)
		if err != nil {
			plain.ServeHTTP(w, r)
			return
		}
		defer f.Close()
		st, err := f.Stat()
		if err != nil || st.IsDir() {
			plain.ServeHTTP(w, r)
			return
		}
		mu.Lock()
		p, ok := packed[name]
		if !ok || !p.mod.Equal(st.ModTime()) || p.size != st.Size() {
			var b bytes.Buffer
			z, _ := gzip.NewWriterLevel(&b, gzip.BestCompression)
			if _, err := io.Copy(z, f); err != nil || z.Close() != nil {
				mu.Unlock()
				http.Error(w, "could not read the file", http.StatusInternalServerError)
				return
			}
			p = packedFile{mod: st.ModTime(), size: st.Size(), body: b.Bytes()}
			packed[name] = p
		}
		mu.Unlock()
		if ct := mime.TypeByExtension(ext); ct != "" {
			w.Header().Set("Content-Type", ct)
		}
		w.Header().Set("Content-Encoding", "gzip")
		http.ServeContent(w, r, "", p.mod, bytes.NewReader(p.body))
	})
}
