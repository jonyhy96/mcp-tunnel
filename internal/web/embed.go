package web

import (
	_ "embed"
	"net/http"
)

//go:embed assets/portal.html
var portalHTML []byte

//go:embed assets/admin.html
var adminHTML []byte

func serveHTML(w http.ResponseWriter, body []byte) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("X-Frame-Options", "DENY")
	w.Header().Set("Referrer-Policy", "same-origin")
	w.Header().Set("Content-Security-Policy", "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; connect-src 'self'; frame-ancestors 'none'")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(body)
}

// PortalHandler serves the embedded /portal self-service SPA.
func PortalHandler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		serveHTML(w, portalHTML)
	})
}

// AdminHandler serves the embedded /admin management console SPA.
func AdminHandler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		serveHTML(w, adminHTML)
	})
}
