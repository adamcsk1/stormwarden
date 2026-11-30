package app

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
)

var pwaAssets = []string{
	"/offline.html", "/manifest.webmanifest",
	"/static/app.css", "/static/brand.css", "/static/pwa.css", "/static/pwa.js",
	"/static/incidents.css", "/static/dns-paths.css", "/static/assets.css", "/static/htmx.min.js",
	"/static/favicon.svg", "/static/stormwarden-logo.svg",
	"/static/icon-192.png", "/static/icon-512.png", "/static/icon-maskable-512.png", "/static/apple-touch-icon.png",
}

func pwaFile(path string) string {
	if strings.HasPrefix(path, "/static/") {
		return "web" + path
	}
	return "web/static" + path
}

func servePWAFile(path, contentType string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		data, err := webFiles.ReadFile(pwaFile(path))
		if err != nil {
			http.Error(w, "asset unavailable", http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", contentType)
		w.Header().Set("Cache-Control", "no-cache")
		_, _ = w.Write(data)
	}
}

func serviceWorker(w http.ResponseWriter, r *http.Request) {
	source, err := webFiles.ReadFile("web/static/sw.js")
	if err != nil {
		http.Error(w, "service worker unavailable", http.StatusInternalServerError)
		return
	}
	hash := sha256.New()
	_, _ = hash.Write(source)
	for _, asset := range pwaAssets {
		data, err := webFiles.ReadFile(pwaFile(asset))
		if err != nil {
			http.Error(w, "asset unavailable", http.StatusInternalServerError)
			return
		}
		_, _ = fmt.Fprint(hash, asset)
		_, _ = hash.Write(data)
	}
	assets, _ := json.Marshal(pwaAssets)
	script := strings.ReplaceAll(string(source), "__CACHE_VERSION__", fmt.Sprintf("%x", hash.Sum(nil)))
	script = strings.ReplaceAll(script, "__PRECACHE_ASSETS__", string(assets))
	w.Header().Set("Content-Type", "text/javascript; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Service-Worker-Allowed", "/")
	_, _ = w.Write([]byte(script))
}
