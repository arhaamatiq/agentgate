package cloud

import (
	"mime"
	"net/http"
	"path"
	"strings"
)

// The web app ships its own fonts. Go's built-in table has no font types and
// the distroless image has no /etc/mime.types, so without these the fonts
// would go out as application/octet-stream.
func init() {
	_ = mime.AddExtensionType(".woff2", "font/woff2")
	_ = mime.AddExtensionType(".woff", "font/woff")
}

// webApp serves the built single-page app from Options.WebDir.
//
// A path that is a file is served as that file. Any other path without a
// file extension is one of the app's own routes (/agents/123), so it gets
// index.html and the app renders the route. A missing file with an
// extension stays a 404: answering a request for a script or image with
// HTML hides the real error.
func (s *Server) webApp() http.Handler {
	root := http.Dir(s.opts.WebDir)
	serve := func(w http.ResponseWriter, r *http.Request, name string) bool {
		f, err := root.Open(name)
		if err != nil {
			return false
		}
		defer f.Close()
		st, err := f.Stat()
		if err != nil || st.IsDir() {
			return false
		}
		// Vite fingerprints everything under assets/, so those never change.
		// The rest (index.html above all) must be revalidated, or a deploy
		// keeps serving the old app.
		cache := "no-cache"
		if strings.HasPrefix(name, "/assets/") {
			cache = "public, max-age=31536000, immutable"
		}
		w.Header().Set("Cache-Control", cache)
		w.Header().Set("X-Content-Type-Options", "nosniff")
		http.ServeContent(w, r, name, st.ModTime(), f)
		return true
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			w.Header().Set("Allow", "GET, HEAD")
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		name := path.Clean("/" + r.URL.Path)
		if serve(w, r, name) {
			return
		}
		if path.Ext(name) != "" || !serve(w, r, "/index.html") {
			http.NotFound(w, r)
		}
	})
}
