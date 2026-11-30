// Package webui serves the web interface that is built into the binary.
package webui

import (
	"bytes"
	"crypto/sha256"
	"embed"
	"encoding/hex"
	"io/fs"
	"net/http"
	"path"
	"strings"
	"time"
)

// dist holds the interface as built by `npm run build` in web/. The .gitkeep
// file makes the folder exist in a checkout that has not been built yet.
//
//go:embed all:dist
var dist embed.FS

// Handler serves the embedded interface.
func Handler() http.Handler {
	sub, err := fs.Sub(dist, "dist")
	if err != nil {
		panic(err) // "dist" is embedded above, so it exists
	}
	return New(sub)
}

type asset struct {
	data []byte
	etag string
	ctyp string
}

// contentTypes is spelled out because on Windows the registry decides what
// mime.TypeByExtension says, and it is known to call scripts text/plain, which
// browsers refuse under nosniff.
var contentTypes = map[string]string{
	".html":        "text/html; charset=utf-8",
	".js":          "text/javascript; charset=utf-8",
	".mjs":         "text/javascript; charset=utf-8",
	".css":         "text/css; charset=utf-8",
	".json":        "application/json; charset=utf-8",
	".webmanifest": "application/manifest+json",
	".svg":         "image/svg+xml",
	".png":         "image/png",
	".ico":         "image/x-icon",
	".txt":         "text/plain; charset=utf-8",
	".map":         "application/json; charset=utf-8",
	".woff2":       "font/woff2",
}

// New returns a handler for the interface held in root. Files are read once;
// one that cannot be read is left out, and asking for it gets a 404. Hidden
// files (names starting with a dot, such as the .gitkeep that keeps the folder
// in a checkout) are never served. A path that is not a file and has no
// extension is a screen of the single page application, so it gets index.html
// and the page picks the screen.
func New(root fs.FS) http.Handler {
	assets := map[string]asset{}
	_ = fs.WalkDir(root, ".", func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || strings.HasPrefix(d.Name(), ".") {
			return nil
		}
		data, err := fs.ReadFile(root, p)
		if err != nil {
			return nil
		}
		sum := sha256.Sum256(data)
		ctyp := contentTypes[strings.ToLower(path.Ext(p))]
		if ctyp == "" {
			ctyp = "application/octet-stream"
		}
		assets[p] = asset{data: data, etag: `"` + hex.EncodeToString(sum[:16]) + `"`, ctyp: ctyp}
		return nil
	})
	index, haveIndex := assets["index.html"]

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			w.Header().Set("Allow", "GET, HEAD")
			http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
			return
		}
		name := strings.TrimPrefix(path.Clean("/"+r.URL.Path), "/")
		a, ok := assets[name]
		switch {
		case ok:
		case name == "api" || strings.HasPrefix(name, "api/") || name == "dav" || strings.HasPrefix(name, "dav/"):
			http.NotFound(w, r)
			return
		case path.Ext(name) != "":
			http.NotFound(w, r)
			return
		case !haveIndex:
			w.Header().Set("Content-Type", "text/plain; charset=utf-8")
			w.Header().Set("Cache-Control", "no-store")
			w.WriteHeader(http.StatusServiceUnavailable)
			if r.Method == http.MethodGet {
				_, _ = w.Write([]byte("The web interface is not built into this program.\nRun \"npm run build\" in the web folder, then build potatod again.\n"))
			}
			return
		default:
			a = index
		}
		h := w.Header()
		h.Set("Content-Type", a.ctyp)
		h.Set("ETag", a.etag)
		if strings.HasPrefix(name, "assets/") {
			// File names under assets/ carry a hash of their content.
			h.Set("Cache-Control", "public, max-age=31536000, immutable")
		} else {
			h.Set("Cache-Control", "no-cache")
		}
		http.ServeContent(w, r, name, time.Time{}, bytes.NewReader(a.data))
	})
}
