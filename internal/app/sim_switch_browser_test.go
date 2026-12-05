package app

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"testing"
	"time"
)

func TestManualSIMBrowser(t *testing.T) {
	if os.Getenv("CHROME_BIN") == "" {
		t.Skip("CHROME_BIN is not set")
	}
	a, router := simTestApp(t)
	a.cfg.BaseHref = "/storm/"
	a.pollSIMStatus(context.Background(), time.Now())
	mux := http.NewServeMux()
	mux.HandleFunc("GET /sim-test", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		io.WriteString(w, `<!doctype html><html><body><p id="browser-result">RUNNING</p><script>`+simBrowserScript+`</script></body></html>`)
	})
	mux.HandleFunc("POST /sim-test/tick", func(w http.ResponseWriter, r *http.Request) {
		a.pollSIMStatus(r.Context(), time.Now())
		a.pollSIMStatus(r.Context(), time.Now())
	})
	app := a.Handler()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		result := httptest.NewRecorder()
		app.ServeHTTP(result, r)
		for name, values := range result.Header() {
			if name != "X-Frame-Options" { // Only this test embeds the real dashboard.
				w.Header()[name] = values
			}
		}
		w.WriteHeader(result.Code)
		_, _ = w.Write(result.Body.Bytes())
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()
	runChromeWorkerTest(t, srv.URL+"/sim-test")
	router.mu.Lock()
	defer router.mu.Unlock()
	if router.switches != 2 || router.defaults != 2 || router.active != "1" || router.primary != "1" {
		t.Fatalf("switches=%d defaults=%d active=%s primary=%s", router.switches, router.defaults, router.active, router.primary)
	}
}

const simBrowserScript = `
(async () => {
  const assert = (condition, message) => { if (!condition) throw new Error(message); };
  let stage = 'initial load';
  const wait = async predicate => {
    for (let i = 0; i < 200; i++) { if (predicate()) return; await new Promise(resolve => setTimeout(resolve, 25)); }
    throw new Error('Timed out waiting for SIM UI: ' + stage + ' / ' + document.querySelector('iframe')?.contentDocument?.querySelector('#sim-control')?.textContent);
  };
  try {
    const login = await fetch('/storm/login', {method:'POST', body:new URLSearchParams({password:'correct-password'})});
    assert(login.ok, 'Login failed');
    const frame = document.createElement('iframe');
    frame.style.width = '360px';
    const loaded = new Promise(resolve => frame.onload = resolve);
    frame.src = '/storm/diagnostics';
    document.body.append(frame);
    await loaded;
    await wait(() => frame.contentDocument?.querySelector('#sim-control [name="slot"]') && !frame.contentDocument.querySelector('#sim-control').classList.contains('htmx-settling'));
    const doc = frame.contentDocument;
    const panel = () => doc.querySelector('#sim-control');
    assert(panel().textContent.includes('Active SIM: SIM 1'), 'Active slot missing without radio metrics');
    assert(frame.contentWindow.getComputedStyle(panel().querySelector('.sim-request-status')).display === 'none', 'Idle UI claims a request is running');
    assert(doc.documentElement.scrollWidth <= doc.documentElement.clientWidth + 1, 'Mobile layout overflows');
    for (const slot of ['2', '1']) {
      stage = 'requesting SIM ' + slot;
      const button = panel().querySelector('[name="slot"][value="' + slot + '"]');
      assert(!button.disabled, 'Switch unavailable');
      button.focus();
      button.click();
      await wait(() => panel().textContent.includes('Switching to SIM ' + slot));
      assert([...panel().querySelectorAll('button')].every(button => button.disabled), 'Pending switch allows duplicate action');
      assert(panel().querySelector('[role="status"]'), 'Missing accessible status');
      assert((await fetch('/sim-test/tick', {method:'POST'})).ok, 'Observation failed');
      stage = 'confirming SIM ' + slot;
      frame.contentWindow.htmx.trigger(doc.body, 'refresh-view');
      await wait(() => panel().textContent.includes('SIM ' + slot + ' was active and default.') && !panel().classList.contains('htmx-settling'));
      assert(panel().textContent.includes('Active SIM: SIM ' + slot), 'Active label not refreshed');
    }
    document.querySelector('#browser-result').textContent = 'PASS';
  } catch (error) {
    document.querySelector('#browser-result').textContent = 'FAIL: ' + error.message;
  }
})();`
