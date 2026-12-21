package webui

import (
	"embed"
	"io/fs"
	"net/http"
	"strings"
)

//go:embed all:dist
var distEmbed embed.FS

// Handler serves the embedded React SPA, falling back to index.html for client-side routes.
func Handler() http.Handler {
	sub, err := fs.Sub(distEmbed, "dist")
	if err != nil {
		return http.NotFoundHandler()
	}
	fileServer := http.FileServer(http.FS(sub))

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p := strings.TrimPrefix(r.URL.Path, "/")
		if p == "" {
			p = "index.html"
		}
		if f, err := sub.Open(p); err == nil {
			_ = f.Close()
			fileServer.ServeHTTP(w, r)
			return
		}
		// SPA fallback to index.html
		r2 := *r
		u2 := *r.URL
		u2.Path = "/"
		r2.URL = &u2
		fileServer.ServeHTTP(w, &r2)
	})
}
