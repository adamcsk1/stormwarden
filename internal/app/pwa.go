package app

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"html/template"
	"net/http"
	"strings"
)

var pwaAssets = []string{
	"/offline.html", "/manifest.webmanifest",
	"/static/app.css", "/static/brand.css", "/static/pwa.css", "/static/pwa.js",
	"/static/layout.css", "/static/dashboard.js",
	"/static/incidents.css", "/static/dns-paths.css", "/static/assets.css",
	"/static/panels.js", "/static/forms.js", "/static/router.js", "/static/readings.js", "/static/auth.js", "/static/sim-controls.js", "/static/history.js",
	"/static/favicon.svg", "/static/stormwarden-logo.svg",
	"/static/icon-192.png", "/static/icon-512.png", "/static/icon-maskable-512.png", "/static/apple-touch-icon.png",
}

// A versioned directory also versions every relative ES module import.
var staticVersionPath = func() string {
	hash := sha256.New()
	for _, path := range pwaAssets {
		data, err := webFiles.ReadFile(pwaFile(path))
		if err != nil {
			panic(err)
		}
		fmt.Fprint(hash, path)
		hash.Write(data)
	}
	return fmt.Sprintf("/static/%x/", hash.Sum(nil))
}()

var dashboardAssetURLs = func() map[string]string {
	urls := make(map[string]string)
	for _, path := range pwaAssets {
		if strings.HasSuffix(path, ".js") || path == "/static/layout.css" || path == "/static/app.css" || path == "/static/incidents.css" {
			urls[path] = staticVersionPath + strings.TrimPrefix(path, "/static/")
		}
	}
	return urls
}()

func pwaFile(path string) string {
	if strings.HasPrefix(path, "/static/") {
		return "web" + path
	}
	return "web/static" + path
}

func (a *App) servePWAFile(path, contentType string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		data, err := webFiles.ReadFile(pwaFile(path))
		if err != nil {
			http.Error(w, "asset unavailable", http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", contentType)
		w.Header().Set("Cache-Control", "no-cache")
		if path == "/offline.html" {
			// Navigation keeps the requested URL, including deep paths, while offline.
			t := template.Must(template.New("offline").Parse(string(data)))
			if err := t.Execute(w, map[string]string{"Base": a.withBase("/"), "Style": a.withBase(dashboardAssetURLs["/static/app.css"])}); err != nil {
				a.logger.Error("offline page rendering failed", "error", err)
			}
			return
		}
		_, _ = w.Write(data)
	}
}

func (a *App) serviceWorker(w http.ResponseWriter, r *http.Request) {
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
	paths := make([]string, len(pwaAssets))
	for i, path := range pwaAssets {
		if versioned, ok := dashboardAssetURLs[path]; ok {
			path = versioned
		}
		paths[i] = a.withBase(path)
	}
	assets, _ := json.Marshal(paths)
	script := strings.ReplaceAll(string(source), "__CACHE_VERSION__", fmt.Sprintf("%x", hash.Sum(nil)))
	script = strings.ReplaceAll(script, "__PRECACHE_ASSETS__", string(assets))
	w.Header().Set("Content-Type", "text/javascript; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Service-Worker-Allowed", a.withBase("/"))
	_, _ = w.Write([]byte(script))
}
