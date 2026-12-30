package main

import (
	"net/http"
	"os"
	"path"
	"strings"
)

// static serves the built frontend from WEB_DIST (CONTRACT.md section 5.17):
// a file when one exists at the path, otherwise index.html for app routes
// (a last segment without a dot, such as /dashboard), otherwise 404. No
// directory listings. os.Root refuses any path that leaves the directory,
// through ".." or a symbolic link.
func (a *app) static(w http.ResponseWriter, r *http.Request) {
	if a.cfg.WebDist == "" {
		http.NotFound(w, r)
		return
	}
	root, err := os.OpenRoot(a.cfg.WebDist)
	if err != nil {
		http.Error(w, "the frontend is not built: run npm run build in web/", http.StatusNotFound)
		return
	}
	defer root.Close()

	name := strings.TrimPrefix(path.Clean("/"+r.URL.Path), "/")
	if name != "" && name != "index.html" && serveFile(w, r, root, name) {
		return
	}
	if strings.Contains(path.Base("/"+name), ".") && name != "index.html" {
		http.NotFound(w, r)
		return
	}
	// The app's own pages: the SPA routes on the client. Revalidated every
	// time, so a new build is picked up at once; the hashed assets it names
	// can be cached.
	w.Header().Set("Cache-Control", "no-cache")
	if !serveFile(w, r, root, "index.html") {
		w.Header().Del("Cache-Control")
		http.NotFound(w, r)
	}
}

// serveFile serves name from root if it is a regular file there, and
// reports whether it did.
func serveFile(w http.ResponseWriter, r *http.Request, root *os.Root, name string) bool {
	f, err := root.Open(name)
	if err != nil {
		return false
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() {
		return false
	}
	http.ServeContent(w, r, info.Name(), info.ModTime(), f)
	return true
}
