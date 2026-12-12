package app

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"
)

func TestBaseHrefConfig(t *testing.T) {
	t.Setenv("APP_PASSWORD", "test-password")
	for input, want := range map[string]string{"": "/", "/": "/", "stormwarden": "/stormwarden/", "/stormwarden": "/stormwarden/", "/stormwarden/": "/stormwarden/", "/apps/storm-warden_2/": "/apps/storm-warden_2/"} {
		t.Run(input, func(t *testing.T) {
			t.Setenv("BASE_HREF", input)
			cfg, err := LoadConfig()
			if err != nil || cfg.BaseHref != want {
				t.Fatalf("base = %q, error = %v; want %q", cfg.BaseHref, err, want)
			}
		})
	}
	for _, input := range []string{"https://example.test/", "/../", "/a//b/", "/a?b", "/a#b", "/a%2fb", "/a\\b", "/a b", "///"} {
		t.Run(input, func(t *testing.T) {
			t.Setenv("BASE_HREF", input)
			if _, err := LoadConfig(); err == nil {
				t.Fatal("invalid BASE_HREF accepted")
			}
		})
	}
}

func TestBaseHrefRoutes(t *testing.T) {
	for _, base := range []string{"/", "/stormwarden/", "/apps/stormwarden/"} {
		t.Run(base, func(t *testing.T) {
			a := newTestApp(t)
			a.cfg.BaseHref = base
			handler := a.Handler()
			request := func(method, path, body string, cookie *http.Cookie) *httptest.ResponseRecorder {
				t.Helper()
				r := httptest.NewRequest(method, path, strings.NewReader(body))
				r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
				if cookie != nil {
					r.AddCookie(cookie)
				}
				w := httptest.NewRecorder()
				handler.ServeHTTP(w, r)
				return w
			}
			checkRedirect := func(w *httptest.ResponseRecorder, location string) {
				t.Helper()
				if w.Code != http.StatusSeeOther || w.Header().Get("Location") != location {
					t.Fatalf("redirect: %d %q; want %q", w.Code, w.Header().Get("Location"), location)
				}
			}
			if base != "/" {
				w := request("GET", strings.TrimSuffix(base, "/")+"?test=1", "", nil)
				if w.Code != http.StatusTemporaryRedirect || w.Header().Get("Location") != base+"?test=1" {
					t.Fatalf("missing trailing-slash redirect: %d %s", w.Code, w.Header().Get("Location"))
				}
				for _, path := range []string{"/", "/login", strings.TrimSuffix(base, "/") + "-other/"} {
					if w := request("GET", path, "", nil); w.Code != http.StatusNotFound {
						t.Fatalf("outside mount %s: %d", path, w.Code)
					}
				}
			}
			checkRedirect(request("GET", base, "", nil), base+"login")
			checkRedirect(request("POST", base+"login", "password=wrong", nil), base+"login?error=1")
			w := request("POST", base+"login", "password=correct-password", nil)
			checkRedirect(w, base)
			cookie := w.Result().Cookies()[0]
			if cookie.Path != base || !cookie.HttpOnly || cookie.SameSite != http.SameSiteStrictMode {
				t.Fatalf("invalid session cookie: %+v", cookie)
			}
			checkRedirect(request("GET", base+"login", "", cookie), base)
			path := filepath.Join(a.cfg.ExportDir, "base-test.zip")
			if err := os.WriteFile(path, []byte("test report"), 0600); err != nil {
				t.Fatal(err)
			}
			if _, err := a.db.Exec(`INSERT INTO exports(id, created_at, range_name, path, size, status) VALUES ('base-test', ?, 'day', ?, 11, 'complete')`, dbTime(time.Now()), path); err != nil {
				t.Fatal(err)
			}
			links := regexp.MustCompile(`(?:href|src|action|hx-get|hx-post)="([^"]+)"`)
			for _, path := range []string{"", "diagnostics", "history", "settings", "login", "ui/summary", "ui/settings", "ui/compare", "ui/exports", "ui/modem-recovery"} {
				c := cookie
				if path == "login" {
					c = nil
				}
				w := request("GET", base+path, "", c)
				if w.Code != http.StatusOK {
					t.Fatalf("page %s: %d %s", path, w.Code, w.Body.String())
				}
				for _, match := range links.FindAllStringSubmatch(w.Body.String(), -1) {
					if !strings.HasPrefix(match[1], base) && !strings.HasPrefix(match[1], "#") {
						t.Errorf("page %s escaped base: %s", path, match[1])
					}
				}
				if path == "ui/exports" && !strings.Contains(w.Body.String(), base+"exports/base-test/download") {
					t.Fatal("missing prefixed download link")
				}
			}
			if w := request("GET", base+"exports/base-test/download", "", cookie); w.Code != 200 || w.Body.String() != "test report" {
				t.Fatalf("download failed: %d %s", w.Code, w.Body.String())
			}
			for _, path := range append(append([]string{}, pwaAssets...), "/sw.js") {
				if w := request("GET", a.withBase(path), "", nil); w.Code != 200 {
					t.Fatalf("asset %s: %d", path, w.Code)
				}
			}
			w = request("GET", base+"sw.js", "", nil)
			if w.Header().Get("Service-Worker-Allowed") != base || !strings.Contains(w.Body.String(), `"`+base+`offline.html"`) {
				t.Fatal("worker scope or precache URL escaped base")
			}
			w = request("GET", base+"offline.html", "", nil)
			if !strings.Contains(w.Body.String(), `<base href="`+base+`">`) {
				t.Fatal("offline navigation lacks explicit base")
			}
			var manifest struct {
				ID, Scope string
				StartURL  string `json:"start_url"`
				Icons     []struct{ Src string }
			}
			if err := json.Unmarshal(request("GET", base+"manifest.webmanifest", "", nil).Body.Bytes(), &manifest); err != nil {
				t.Fatal(err)
			}
			manifestURL, _ := url.Parse("https://example.test" + base + "manifest.webmanifest")
			startReference, err := url.Parse(manifest.StartURL)
			if err != nil {
				t.Fatal(err)
			}
			identity := manifestURL.ResolveReference(startReference)
			if manifest.ID != "" {
				// Explicit manifest IDs resolve against the start URL's origin.
				idReference, err := url.Parse(manifest.ID)
				if err != nil {
					t.Fatal(err)
				}
				origin := &url.URL{Scheme: identity.Scheme, Host: identity.Host, Path: "/"}
				identity = origin.ResolveReference(idReference)
			}
			if identity.String() != "https://example.test"+base {
				t.Fatalf("PWA identity escaped base: %s", identity)
			}
			for _, value := range append([]string{manifest.Scope, manifest.StartURL}, manifest.Icons[0].Src) {
				reference, err := url.Parse(value)
				if err != nil || !strings.HasPrefix(manifestURL.ResolveReference(reference).Path, base) {
					t.Fatalf("manifest URL escaped base: %q", value)
				}
			}
			if w := request("GET", "/healthz", "", nil); w.Code != 200 {
				t.Fatalf("Docker healthcheck broken: %d", w.Code)
			}
			if w := request("POST", base+"ui/settings", "profile=minimal", cookie); w.Code != 403 {
				t.Fatal("missing CSRF accepted")
			}
			session, _ := a.sessions.get(cookie.Value)
			w = request("POST", base+"ui/annotations", "note=base-path-test&csrf="+url.QueryEscape(session.CSRF), cookie)
			if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), "base-path-test") {
				t.Fatalf("authenticated action failed: %d %s", w.Code, w.Body.String())
			}
			w = request("POST", base+"logout", "csrf="+url.QueryEscape(session.CSRF), cookie)
			checkRedirect(w, base+"login")
			if cookies := w.Result().Cookies(); len(cookies) != 2 || cookies[0].Path != base || cookies[0].MaxAge != -1 || cookies[1].Path != base || cookies[1].MaxAge != -1 {
				t.Fatal("logout did not expire both scoped cookies")
			}
			checkRedirect(request("GET", base, "", cookie), base+"login")
			if w := request("GET", base+"ui/settings", "", cookie); w.Code != http.StatusUnauthorized {
				t.Fatalf("expired fragment session: %d", w.Code)
			}
		})
	}
}
