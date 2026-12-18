package app

import (
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync/atomic"
	"testing"
)

func TestPWABrowser(t *testing.T) {
	if os.Getenv("CHROME_BIN") == "" {
		t.Skip("CHROME_BIN is not set")
	}
	a := newTestApp(t)
	app := a.Handler()
	var version atomic.Int32
	mux := http.NewServeMux()
	mux.HandleFunc("POST /pwa-test/update", func(w http.ResponseWriter, r *http.Request) { version.Store(2) })
	mux.HandleFunc("GET /sw.js", func(w http.ResponseWriter, r *http.Request) {
		result := httptest.NewRecorder()
		app.ServeHTTP(result, r)
		for name, values := range result.Header() {
			w.Header()[name] = values
		}
		source := result.Body.String()
		if version.Load() == 2 {
			source = strings.Replace(source, "const CACHE = CACHE_PREFIX + '", "const CACHE = CACHE_PREFIX + 'browser-v2-", 1)
		} else {
			// The installed release precached these assets under unversioned URLs.
			for path, versioned := range dashboardAssetURLs {
				source = strings.ReplaceAll(source, versioned, path)
			}
		}
		_, _ = io.WriteString(w, source)
	})
	mux.HandleFunc("GET /offline.html", func(w http.ResponseWriter, r *http.Request) {
		result := httptest.NewRecorder()
		app.ServeHTTP(result, r)
		for name, values := range result.Header() {
			w.Header()[name] = values
		}
		_, _ = io.WriteString(w, strings.Replace(result.Body.String(), "</body>", `<p id="browser-result">RUNNING</p><script src="/pwa-test/finish.js"></script></body>`, 1))
	})
	mux.HandleFunc("GET /pwa-test/finish.js", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/javascript")
		_, _ = io.WriteString(w, `const ok = sessionStorage.getItem('pwa-test') === 'ready' && document.body.textContent.includes('Live monitoring data is unavailable') && !document.querySelector('.settings-content'); document.querySelector('#browser-result').textContent = ok ? 'PASS' : 'FAIL: offline fallback exposed stale data';`)
	})
	mux.HandleFunc("GET /pwa-offline-test", func(w http.ResponseWriter, r *http.Request) {
		conn, _, err := w.(http.Hijacker).Hijack()
		if err == nil {
			_ = conn.Close()
		}
	})
	mux.HandleFunc("GET /pwa-test", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		_, _ = io.WriteString(w, `<!doctype html><html><body><p id="browser-result">RUNNING</p><script>
(async () => {
  const assert = (ok, message) => { if (!ok) throw new Error(message); };
  const stage = name => document.querySelector('#browser-result').dataset.stage = name;
  try {
    stage('registration');
    let registration = await navigator.serviceWorker.register('/sw.js');
    stage('ready');
    await navigator.serviceWorker.ready;
    stage('control');
    if (!navigator.serviceWorker.controller) await new Promise(resolve => navigator.serviceWorker.addEventListener('controllerchange', resolve, {once: true}));
    const manifest = await (await fetch('/manifest.webmanifest')).json();
    stage('login/logout');
    assert(manifest.display === 'standalone' && manifest.icons.length === 3, 'Invalid manifest');
    await fetch('/login', {method: 'POST', body: new URLSearchParams({password: 'correct-password'})});
    const settings = await (await fetch('/ui/settings')).text();
    const csrf = new DOMParser().parseFromString(settings, 'text/html').querySelector('[name="csrf"]').value;
    const dashboard = new DOMParser().parseFromString(await (await fetch('/')).text(), 'text/html');
    await fetch('/logout', {method: 'POST', body: new URLSearchParams({csrf})});
    assert((await fetch('/ui/settings')).status === 401, 'Logout did not revoke session');
    const before = (await caches.keys()).filter(name => name.startsWith('stormwarden-public-'));
    assert(before.length === 1, 'Unexpected public caches');
    for (const request of await (await caches.open(before[0])).keys()) {
      const path = new URL(request.url).pathname;
      assert(path.startsWith('/static/') || path === '/offline.html' || path === '/manifest.webmanifest', 'Private response was cached: ' + path);
    }
    await fetch('/pwa-test/update', {method: 'POST'});
    stage('update');
    registration = await navigator.serviceWorker.register('/sw.js?test-version=2', {scope: '/'});
    stage('waiting worker');
    if (!registration.waiting) {
      const worker = registration.installing;
      assert(worker, 'Update did not install');
      await new Promise((resolve, reject) => {
        const check = () => {
          stage('worker ' + worker.state);
          if (worker.state === 'installed') resolve();
          if (worker.state === 'redundant') reject(new Error('Updated service worker failed installation'));
        };
        worker.addEventListener('statechange', check);
        check();
      });
    }
    assert(registration.waiting && (await caches.keys()).includes(before[0]), 'Update activated without consent');
    const oldCache = await caches.open(before[0]);
    for (const [path, url] of [
      ['/static/dashboard.js', dashboard.querySelector('script[src*="dashboard.js"]').src],
      ['/static/panels.js', new URL('./panels.js', dashboard.querySelector('script[src*="dashboard.js"]').src)],
      ['/static/history.js', new URL('./history.js', dashboard.querySelector('link[href$="panels.js"]').href)],
      ['/static/layout.css', dashboard.querySelector('link[href*="layout.css"]').href],
      ['/static/incidents.css', dashboard.querySelector('link[href$="/incidents.css"]').href],
      ['/static/app.css', dashboard.querySelector('link[href$="/app.css"]').href],
    ]) {
      await oldCache.put(path, new Response('old asset'));
      assert(await (await fetch(path)).text() === 'old asset', 'Previous cache is not controlling the page');
      const current = await fetch(url);
      assert(current.ok && await current.text() !== 'old asset', 'Dashboard received stale ' + path);
    }
    const changed = new Promise(resolve => navigator.serviceWorker.addEventListener('controllerchange', resolve, {once: true}));
    const waiting = registration.waiting;
    const activated = new Promise(resolve => waiting.addEventListener('statechange', () => { if (waiting.state === 'activated') resolve(); }));
    waiting.postMessage({type: 'ACTIVATE_UPDATE'});
    stage('activation');
    await changed;
    await activated;
    assert(!(await caches.keys()).includes(before[0]), 'Old public cache was not removed');
    sessionStorage.setItem('pwa-test', 'ready');
    stage('offline navigation');
    location.href = '/pwa-offline-test';
  } catch (error) {
    document.querySelector('#browser-result').textContent = 'FAIL: ' + error.message;
  }
})();
</script></body></html>`)
	})
	mux.Handle("/", app)
	srv := httptest.NewServer(mux)
	defer srv.Close()
	runChromeWorkerTest(t, srv.URL+"/pwa-test")
}

func TestPWAProxyOutageBrowser(t *testing.T) {
	if os.Getenv("CHROME_BIN") == "" {
		t.Skip("CHROME_BIN is not set")
	}
	a := newTestApp(t)
	mux := http.NewServeMux()
	mux.HandleFunc("GET /offline.html", func(w http.ResponseWriter, r *http.Request) {
		result := httptest.NewRecorder()
		a.Handler().ServeHTTP(result, r)
		for name, values := range result.Header() {
			w.Header()[name] = values
		}
		_, _ = io.WriteString(w, strings.Replace(result.Body.String(), "</body>", `<p id="browser-result">RUNNING</p><script src="/pwa-test/finish.js"></script></body>`, 1))
	})
	mux.HandleFunc("GET /pwa-test/finish.js", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/javascript")
		_, _ = io.WriteString(w, `const ok = sessionStorage.getItem('proxy-test') === 'ready' && document.querySelector('h2')?.textContent === 'Connection unavailable' && !document.body.textContent.includes('Previously loaded measurements'); document.querySelector('#browser-result').textContent = ok ? 'PASS' : 'FAIL: proxy outage fallback incorrect';`)
	})
	mux.HandleFunc("GET /pwa-test/error", func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "Bad Gateway", http.StatusBadGateway)
	})
	mux.HandleFunc("GET /pwa-test/unauthorized", func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "session expired", http.StatusUnauthorized)
	})
	mux.HandleFunc("GET /pwa-test", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		_, _ = io.WriteString(w, `<!doctype html><html><head>`)
		a.render(w, "pwa-head.html", nil)
		_, _ = io.WriteString(w, `</head><body>`)
		a.render(w, "pwa-tools.html", nil)
		_, _ = io.WriteString(w, `<div id="telemetry">Previously loaded measurements</div><p id="browser-result">RUNNING</p><script>
window.addEventListener('load', async () => {
  const assert = (ok, message) => { if (!ok) throw new Error(message); };
  try {
    await navigator.serviceWorker.ready;
    if (!navigator.serviceWorker.controller) await new Promise(resolve => navigator.serviceWorker.addEventListener('controllerchange', resolve, {once: true}));
    const status = document.querySelector('#connection-status');
    const {loadPanel} = await import('/static/panels.js');
    const panel = document.querySelector('#telemetry');
    await loadPanel(panel, {url: '/pwa-test/unauthorized'});
    assert(status.hidden, 'Authentication error was treated as an outage');
    await loadPanel(panel, {url: '/pwa-test/error'});
    assert(!status.hidden && status.textContent.includes('outdated'), 'Proxy outage did not warn about stale measurements');
    assert(document.querySelector('#telemetry').textContent === 'Previously loaded measurements', 'Failed response replaced telemetry');
    sessionStorage.setItem('proxy-test', 'ready');
    location.href = '/pwa-test/error';
  } catch (error) {
    document.querySelector('#browser-result').textContent = 'FAIL: ' + error.message;
  }
});
</script></body></html>`)
	})
	mux.Handle("/", a.Handler())
	srv := httptest.NewServer(mux)
	defer srv.Close()
	runChromeWorkerTest(t, srv.URL+"/pwa-test")
}
