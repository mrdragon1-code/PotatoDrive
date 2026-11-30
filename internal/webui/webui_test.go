package webui

import (
	"net/http"
	"net/http/httptest"
	"testing"
	"testing/fstest"
)

func site() http.Handler {
	return New(fstest.MapFS{
		"index.html":            {Data: []byte("<!doctype html><title>PD</title>")},
		"assets/app-abc123.js":  {Data: []byte("console.log(1)")},
		"assets/app-abc123.css": {Data: []byte("body{}")},
		"favicon.svg":           {Data: []byte("<svg/>")},
		".gitkeep":              {Data: nil},
	})
}

func get(h http.Handler, method, target string, hdr ...string) *httptest.ResponseRecorder {
	r := httptest.NewRequest(method, target, nil)
	for i := 0; i+1 < len(hdr); i += 2 {
		r.Header.Set(hdr[i], hdr[i+1])
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w
}

func TestFilesAndTheirHeaders(t *testing.T) {
	h := site()
	for _, c := range []struct{ path, ctype, cache string }{
		{"/", "text/html; charset=utf-8", "no-cache"},
		{"/index.html", "text/html; charset=utf-8", "no-cache"},
		{"/assets/app-abc123.js", "text/javascript; charset=utf-8", "public, max-age=31536000, immutable"},
		{"/assets/app-abc123.css", "text/css; charset=utf-8", "public, max-age=31536000, immutable"},
		{"/favicon.svg", "image/svg+xml", "no-cache"},
	} {
		w := get(h, "GET", c.path)
		if w.Code != 200 || w.Header().Get("Content-Type") != c.ctype || w.Header().Get("Cache-Control") != c.cache {
			t.Errorf("%s: %d, type %q, cache %q; want 200, %q, %q", c.path, w.Code,
				w.Header().Get("Content-Type"), w.Header().Get("Cache-Control"), c.ctype, c.cache)
		}
	}
}

func TestScreensFallBackToTheIndex(t *testing.T) {
	h := site()
	for _, p := range []string{"/files/docs/reports", "/security", "/s/abcdef", "/login"} {
		w := get(h, "GET", p)
		if w.Code != 200 || w.Body.String() != "<!doctype html><title>PD</title>" {
			t.Errorf("%s: %d %q", p, w.Code, w.Body.String())
		}
	}
}

func TestMissingFilesAndApiPathsAre404(t *testing.T) {
	h := site()
	for _, p := range []string{"/assets/missing.js", "/robots.txt", "/api", "/api/x", "/dav", "/dav/x", "/.gitkeep"} {
		if w := get(h, "GET", p); w.Code != 404 {
			t.Errorf("%s: %d, want 404", p, w.Code)
		}
	}
}

func TestOnlyReadingIsAllowed(t *testing.T) {
	h := site()
	for _, m := range []string{"POST", "PUT", "DELETE", "PATCH"} {
		w := get(h, m, "/")
		if w.Code != 405 || w.Header().Get("Allow") != "GET, HEAD" {
			t.Errorf("%s: %d, Allow %q", m, w.Code, w.Header().Get("Allow"))
		}
	}
	if w := get(h, "HEAD", "/"); w.Code != 200 || w.Body.Len() != 0 {
		t.Errorf("HEAD: %d with %d body bytes", w.Code, w.Body.Len())
	}
}

func TestConditionalRequests(t *testing.T) {
	h := site()
	first := get(h, "GET", "/assets/app-abc123.js")
	etag := first.Header().Get("ETag")
	if etag == "" {
		t.Fatal("no ETag")
	}
	if w := get(h, "GET", "/assets/app-abc123.js", "If-None-Match", etag); w.Code != 304 {
		t.Errorf("matching ETag: %d, want 304", w.Code)
	}
	if w := get(h, "GET", "/assets/app-abc123.js", "If-None-Match", `"other"`); w.Code != 200 {
		t.Errorf("other ETag: %d, want 200", w.Code)
	}
	if other := get(h, "GET", "/favicon.svg").Header().Get("ETag"); other == etag {
		t.Error("two different files share an ETag")
	}
}

func TestTraversalFindsNothing(t *testing.T) {
	h := site()
	index := "<!doctype html><title>PD</title>"
	// Each path is cleaned to something inside the site before it is looked
	// up: a screen gets the index, a missing file gets a 404, and nothing ever
	// reaches outside the map of embedded files.
	for _, c := range []struct {
		path string
		code int
		body string
	}{
		{"/../index.html", 200, index},
		{"/assets/../../index.html", 200, index},
		{"/%2e%2e/%2e%2e/etc/passwd", 200, index},
		{"/assets/..%2f..%2fx.js", 404, ""},
		{"/..%5c..%5cwindows%5cwin.ini", 404, ""}, // it has an extension, so it is a file that is not there
	} {
		w := get(h, "GET", c.path)
		if w.Code != c.code || (c.code == 200 && w.Body.String() != c.body) {
			t.Errorf("%s: %d %q, want %d", c.path, w.Code, w.Body.String(), c.code)
		}
	}
}

func TestHiddenFilesAreNeverServed(t *testing.T) {
	h := New(fstest.MapFS{
		"index.html":      {Data: []byte("<title>PD</title>")},
		".DS_Store":       {Data: []byte("junk")},
		"assets/.env":     {Data: []byte("SECRET=1")},
		"assets/app-1.js": {Data: []byte("1")},
	})
	for _, p := range []string{"/.DS_Store", "/assets/.env"} {
		if w := get(h, "GET", p); w.Code != 404 {
			t.Errorf("%s: %d, want 404", p, w.Code)
		}
	}
	if w := get(h, "GET", "/assets/app-1.js"); w.Code != 200 {
		t.Errorf("a normal asset: %d", w.Code)
	}
}

func TestUnbuiltInterfaceSaysSo(t *testing.T) {
	h := New(fstest.MapFS{".gitkeep": {}})
	w := get(h, "GET", "/")
	if w.Code != 503 || w.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("unbuilt: %d, cache %q", w.Code, w.Header().Get("Cache-Control"))
	}
	if get(h, "GET", "/assets/x.js").Code != 404 {
		t.Error("a missing asset is not a 404 when the interface is not built")
	}
}

func TestEmbeddedHandlerWorksWithoutABuild(t *testing.T) {
	// A checkout that has not run the web build still compiles and answers.
	w := get(Handler(), "GET", "/")
	if w.Code != 200 && w.Code != 503 {
		t.Fatalf("embedded handler: %d", w.Code)
	}
}
