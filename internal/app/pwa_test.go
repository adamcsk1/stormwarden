package app

import (
	"encoding/json"
	"image/png"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
)

func TestPWAPublicAssetsAndPrivateCacheHeaders(t *testing.T) {
	a := newTestApp(t)
	handler := a.Handler()
	for _, path := range append(append([]string{}, pwaAssets...), "/sw.js") {
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, httptest.NewRequest(http.MethodGet, path, nil))
		if w.Code != http.StatusOK {
			t.Fatalf("public asset %s: %d", path, w.Code)
		}
		if path == "/sw.js" {
			if strings.Contains(w.Body.String(), "__CACHE_VERSION__") || strings.Contains(w.Body.String(), "__PRECACHE_ASSETS__") {
				t.Fatal("service worker placeholders unresolved")
			}
			if w.Header().Get("Service-Worker-Allowed") != "/" || w.Header().Get("Cache-Control") != "no-store" {
				t.Fatal("worker scope/cache headers missing")
			}
		}
	}
	cookie := login(t, a)
	for _, path := range []string{"/", "/login", "/ui/settings", "/ui/summary", "/ui/modem"} {
		w := httptest.NewRecorder()
		r := httptest.NewRequest(http.MethodGet, path, nil)
		r.AddCookie(cookie)
		handler.ServeHTTP(w, r)
		if w.Header().Get("Cache-Control") != "no-store" {
			t.Errorf("private response can be cached: %s", path)
		}
		if path == "/" && (!strings.Contains(w.Body.String(), `rel="manifest"`) || !strings.Contains(w.Body.String(), `rel="apple-touch-icon"`)) {
			t.Error("dashboard lacks install metadata")
		}
		if strings.Contains(w.Body.String(), `id="pwa-install"`) {
			t.Errorf("custom install button remains: %s", path)
		}
	}
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/login", nil))
	if !strings.Contains(w.Body.String(), `rel="manifest"`) || !strings.Contains(w.Body.String(), `rel="apple-touch-icon"`) || !strings.Contains(w.Body.String(), `class="pwa-tools" hidden`) {
		t.Error("login install metadata or hidden notices missing")
	}
	if strings.Contains(w.Body.String(), `id="pwa-install"`) {
		t.Error("login still has custom install button")
	}
}

func TestPWAManifestAndIcons(t *testing.T) {
	raw, err := webFiles.ReadFile("web/static/manifest.webmanifest")
	if err != nil {
		t.Fatal(err)
	}
	var manifest struct {
		ID, Name, Scope, Display string
		StartURL                 string `json:"start_url"`
		Icons                    []struct{ Src, Sizes, Type, Purpose string }
	}
	if err := json.Unmarshal(raw, &manifest); err != nil {
		t.Fatal(err)
	}
	if manifest.ID != "" || manifest.StartURL != "./" || manifest.Scope != "./" || manifest.Display != "standalone" || manifest.Name != "Stormwarden" {
		t.Fatalf("invalid manifest: %+v", manifest)
	}
	if len(manifest.Icons) != 3 {
		t.Fatal("missing install icons")
	}
	for _, icon := range manifest.Icons {
		file, err := webFiles.Open(pwaFile("/" + icon.Src))
		if err != nil {
			t.Fatal(err)
		}
		image, err := png.DecodeConfig(file)
		file.Close()
		if err != nil {
			t.Fatal(err)
		}
		if (image.Width != 192 && image.Width != 512) || image.Width != image.Height || icon.Type != "image/png" {
			t.Fatalf("bad icon: %+v", icon)
		}
		if icon.Sizes != strconv.Itoa(image.Width)+"x"+strconv.Itoa(image.Height) {
			t.Errorf("icon sizes declaration mismatch: %+v", icon)
		}
	}
	if manifest.Icons[2].Purpose != "maskable" {
		t.Error("missing dedicated maskable icon")
	}
	apple, err := webFiles.Open("web/static/apple-touch-icon.png")
	if err != nil {
		t.Fatal(err)
	}
	defer apple.Close()
	image, err := png.DecodeConfig(apple)
	if err != nil || image.Width != 180 || image.Height != 180 {
		t.Fatalf("invalid Apple touch icon: %+v %v", image, err)
	}
}
