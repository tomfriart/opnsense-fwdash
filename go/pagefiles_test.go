package main

import (
	"compress/gzip"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"
)

// The page's own text files travel compressed; the answers of /api never do
// (they can hold the Teams address next to text an outsider chose).
func TestPageFilesCompressed(t *testing.T) {
	dir := t.TempDir()
	js := strings.Repeat("const a = 'fwdash';\n", 500)
	os.WriteFile(filepath.Join(dir, "app.js"), []byte(js), 0o644)
	os.WriteFile(filepath.Join(dir, "a.png"), []byte(strings.Repeat("x", 5000)), 0o644)
	os.WriteFile(filepath.Join(dir, "index.html"), []byte("<html>"+js), 0o644)
	h := noCache(pageFiles(dir))
	ask := func(path string, hd ...string) *httptest.ResponseRecorder {
		r := httptest.NewRequest("GET", path, nil)
		for i := 0; i+1 < len(hd); i += 2 {
			r.Header.Set(hd[i], hd[i+1])
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w
	}
	unzip := func(w *httptest.ResponseRecorder) string {
		z, err := gzip.NewReader(w.Body)
		if err != nil {
			t.Fatal(err)
		}
		b, _ := io.ReadAll(z)
		return string(b)
	}
	w := ask("/app.js", "Accept-Encoding", "gzip, br")
	if w.Code != 200 || w.Header().Get("Content-Encoding") != "gzip" || w.Body.Len() > len(js)/4 {
		t.Fatalf("not compressed: %d %v, %d bytes", w.Code, w.Header(), w.Body.Len())
	}
	if ct := w.Header().Get("Content-Type"); !strings.Contains(ct, "javascript") || w.Header().Get("Vary") != "Accept-Encoding" || w.Header().Get("Cache-Control") != "no-cache" {
		t.Fatalf("headers %v", w.Header())
	}
	mod := w.Header().Get("Last-Modified")
	if unzip(w) != js {
		t.Fatal("content changed")
	}
	if w := ask("/app.js", "Accept-Encoding", "gzip", "If-Modified-Since", mod); w.Code != 304 || w.Body.Len() != 0 {
		t.Fatalf("unchanged file sent again: %d", w.Code)
	}
	if w := ask("/", "Accept-Encoding", "gzip"); w.Header().Get("Content-Encoding") != "gzip" || !strings.HasPrefix(unzip(w), "<html>") {
		t.Fatal("start page not compressed")
	}
	if w := ask("/app.js"); w.Header().Get("Content-Encoding") != "" || w.Body.String() != js {
		t.Fatal("compressed for a browser that did not ask")
	}
	if w := ask("/a.png", "Accept-Encoding", "gzip"); w.Header().Get("Content-Encoding") != "" || w.Body.Len() != 5000 {
		t.Fatal("a picture was compressed again")
	}
	for _, p := range []string{"/none.js", "/../secret.js", "/..%2fsecret.js"} {
		if w := ask(p, "Accept-Encoding", "gzip"); w.Code == 200 {
			t.Fatalf("%s served", p)
		}
	}
	// a new version is served at once, not the old one from memory
	os.WriteFile(filepath.Join(dir, "app.js"), []byte("new version "+js), 0o644)
	os.Chtimes(filepath.Join(dir, "app.js"), time.Now(), time.Now().Add(5*time.Second))
	if !strings.HasPrefix(unzip(ask("/app.js", "Accept-Encoding", "gzip")), "new version") {
		t.Fatal("old file served")
	}
}

// Nothing in the page may need an exception in the security rules: no inline
// scripts, styles or event handlers, nothing from another server.
func TestStrictPageSecurity(t *testing.T) {
	csp := get(t, newGuard(okHandler(), ""), "10.0.0.5:1", "/").Header().Get("Content-Security-Policy")
	if strings.Contains(csp, "unsafe") || !strings.Contains(csp, "style-src 'self';") || !strings.Contains(csp, "script-src 'self';") || !strings.Contains(csp, "require-trusted-types-for 'script'") {
		t.Fatalf("policy: %s", csp)
	}
	root := "../static"
	if _, err := os.Stat(root); err != nil {
		t.Skip("the page files are not next to the Go code here")
	}
	bad := map[string]*regexp.Regexp{
		".html": regexp.MustCompile(`(?i)<script(\s[^>]*)?>[^<]|<style|\sstyle=|\son[a-z]+=|(src|href)="(https?:)?//`),
		".js":   regexp.MustCompile(`innerHTML|outerHTML|insertAdjacentHTML|document\.write|\beval\(|new Function|srcdoc|setAttribute\('style'`),
		".css":  regexp.MustCompile(`(?i)url\(\s*['"]?(https?:)?//|@import`),
	}
	n := 0
	filepath.Walk(root, func(p string, fi os.FileInfo, err error) error {
		if re := bad[filepath.Ext(p)]; err == nil && re != nil {
			n++
			b, _ := os.ReadFile(p)
			if m := re.Find(b); m != nil {
				t.Errorf("%s: %q", p, m)
			}
		}
		return nil
	})
	if n < 3 {
		t.Fatalf("only %d page files found", n)
	}
}

var _ http.Handler = pageFiles("")

// The page draws charts and maps itself from the numbers: ready-made drawings
// would only make the answer bigger.
func TestPanelAnswerHasNoDrawings(t *testing.T) {
	a, st := newTestApp(t)
	addFwRow(t, st, FwEvent{TS: time.Now().Add(-time.Minute).UnixMilli(), Action: "block", Src: "203.0.113.5", CC: "RU", Rule: "r"})
	for _, id := range []string{"fwlog", "map"} {
		rec := httptest.NewRecorder()
		a.handlePanel(rec, httptest.NewRequest("GET", "/api/panel?id="+id+"&range=1h", nil))
		if rec.Code != 200 || strings.Contains(rec.Body.String(), "svg") {
			t.Fatalf("%s: %d, %d bytes with a drawing in it", id, rec.Code, rec.Body.Len())
		}
	}
}
