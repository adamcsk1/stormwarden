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
	installTestDevice(t, a, a.device.(*teltonikaClient).baseURL)
	a.cfg.BaseHref = "/storm/"
	a.pollSIMStatus(context.Background(), time.Now())
	mux := http.NewServeMux()
	mux.HandleFunc("POST /sim-test/state/{state}", func(w http.ResponseWriter, r *http.Request) {
		router.mu.Lock()
		defer router.mu.Unlock()
		router.stage = 19
		if r.PathValue("state") == "busy" {
			router.stage = 4
		}
		router.configFailed = r.PathValue("state") == "denied"
		router.activateCode = http.StatusOK
		if r.PathValue("state") == "write-denied" {
			router.activateCode = http.StatusForbidden
		}
	})
	mux.HandleFunc("GET /sim-test", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		io.WriteString(w, `<!doctype html><html><body><p id="browser-result">RUNNING</p><script>`+simBrowserScript+`</script></body></html>`)
	})
	mux.HandleFunc("POST /sim-test/tick", func(w http.ResponseWriter, r *http.Request) {
		a.simMu.Lock()
		now := a.sim.AttemptedAt.Add(30 * time.Second)
		a.simMu.Unlock()
		a.pollSIMStatus(r.Context(), now)
		a.pollSIMStatus(r.Context(), now)
	})
	app := a.Handler()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		result := httptest.NewRecorder()
		app.ServeHTTP(result, r)
		if r.URL.Path == "/storm/ui/modem/sim" {
			// Exercise overlapping status reads and submissions.
			time.Sleep(100 * time.Millisecond)
		}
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
	if router.switches != 3 || router.defaults != 2 || router.active != "1" || router.primary != "1" {
		t.Fatalf("switches=%d defaults=%d active=%s primary=%s", router.switches, router.defaults, router.active, router.primary)
	}
}

const simBrowserScript = `
(async () => {
  const assert = (condition, message) => { if (!condition) throw new Error(message); };
  let stage = 'initial load';
  const wait = async predicate => {
    for (let i = 0; i < 200; i++) { if (predicate()) return; await new Promise(resolve => setTimeout(resolve, 25)); }
    throw new Error('Timed out waiting for SIM UI: ' + stage + ' / ' + document.querySelector('iframe')?.contentDocument?.querySelector('#sim-status')?.outerHTML);
  };
  try {
    const login = await fetch('/storm/login', {method:'POST', body:new URLSearchParams({password:'correct-password'})});
    assert(login.ok, 'Login failed');
    const oldSettings = await fetch('/storm/ui/settings', {headers: {'HX-Request': 'true'}});
    assert(oldSettings.headers.get('HX-Refresh') === 'true' && !(await oldSettings.text()), 'Old tab received incompatible settings forms');
    const legacy = await fetch('/storm/ui/modem/sim', {headers:{'X-Panel-Request':'true', 'X-Panel-Target':'sim-control'}});
    const legacyPanel = new DOMParser().parseFromString(await legacy.text(), 'text/html');
    assert(legacyPanel.querySelector('a[href="/storm/diagnostics"]')?.textContent === 'Reload Diagnostics', 'Old panel missing reload link');
    const frame = document.createElement('iframe');
    frame.style.width = '360px';
    const open = async path => {
      const loaded = new Promise(resolve => frame.onload = resolve);
      frame.src = '/storm/' + path;
      await loaded;
      frame.contentDocument.querySelector('#sim-status')?.scrollIntoView();
      await wait(() => frame.contentDocument.querySelector('#sim-status')?.textContent.includes('Active SIM: SIM 1'));
    };
    document.body.append(frame);
    await open('');
    assert(!frame.contentDocument.querySelector('#sim-control form'), 'Overview exposes switch controls');
    assert(frame.contentDocument.querySelector('a[href="/storm/diagnostics#mobile-radio"]'), 'Overview missing diagnostics link');
    await open('diagnostics');
    const doc = frame.contentDocument;
    const oldPoll = await fetch('/storm/ui/modem/sim', {headers: {'HX-Request': 'true', 'HX-Target': 'sim-time'}});
    assert(oldPoll.ok && oldPoll.headers.get('HX-Refresh') === 'true', 'Legacy SIM poll must reload');
    for (const target of ['sim-control', 'sim-status', 'sim-command']) {
      const body = new URLSearchParams({slot: '2', csrf: doc.querySelector('#signout [name="csrf"]').value});
      const response = await fetch('/storm/ui/modem/sim', {method: 'POST', body,
        headers: {'HX-Request': 'true', 'HX-Target': target}});
      assert(response.ok && response.headers.get('HX-Refresh') === 'true', 'Legacy SIM action must reload without switching');
    }
    const panel = () => doc.querySelector('#sim-control');
    assert(panel().textContent.includes('Active SIM: SIM 1'), 'Active slot missing without radio metrics');
    assert(frame.contentWindow.getComputedStyle(panel().querySelector('.sim-request-status')).display === 'none', 'Idle UI claims a request is running');
    assert(doc.documentElement.scrollWidth <= doc.documentElement.clientWidth + 1, 'Mobile layout overflows');
    const reading = panel().querySelector('[data-sim-reading] strong');
    const idleButton = panel().querySelector('[value="2"]');
    const position = idleButton.getBoundingClientRect().top;
    idleButton.focus({preventScroll:true});
    const indicator = panel().querySelector('.sim-request-status');
    const visible = () => frame.contentWindow.getComputedStyle(indicator).display !== 'none';
    let indicatorDuringPoll, indicatorDuringPost;
    let switchPosts = 0;
    const request = frame.contentWindow.fetch.bind(frame.contentWindow);
    let pollSignal;
    frame.contentWindow.fetch = (url, options) => {
      if (String(url).includes('/ui/modem/sim')) {
        if (options.method === 'POST') { switchPosts++; indicatorDuringPost = visible(); }
        else { indicatorDuringPoll = visible(); pollSignal = options.signal; }
      }
      return request(url, options);
    };
    const refresh = () => doc.querySelector('#refresh-view').click();
    const pollDone = () => new Promise(resolve => {
      const done = event => {
        if (event.detail.source.id !== 'sim-status') return;
        doc.removeEventListener('panel-complete', done);
        resolve();
      };
      doc.addEventListener('panel-complete', done);
    });
    for (let i = 0; i < 2; i++) {
      const polled = pollDone();
      refresh();
      await polled;
      assert(indicatorDuringPoll === false, 'Status refresh shows switch progress');
      assert(doc.activeElement === idleButton && panel().contains(reading), 'Idle refresh replaced controls or reading');
      assert(Math.abs(idleButton.getBoundingClientRect().top - position) < 1, 'Idle refresh shifted controls');
    }
    const actionError = panel().querySelector('[data-sim-action-error]');
    for (const state of ['busy', 'ready']) {
      await fetch('/sim-test/state/' + state, {method:'POST'});
      await fetch('/sim-test/tick', {method:'POST'});
      refresh();
      await wait(() => idleButton.disabled === (state === 'busy'));
      assert(doc.activeElement === actionError && actionError.getAttribute('aria-label') === 'SIM switch status', 'Passive poll lost the named focus destination');
      assert(switchPosts === 0, 'Passive poll sent a switch request');
    }
    for (const state of ['busy', 'denied', 'write-denied']) {
      await fetch('/sim-test/state/' + state, {method:'POST'});
      const observed = pollDone();
      idleButton.click();
      const message = state === 'busy' ? 'Modem is busy' : state === 'write-denied' ? 'Switch denied.' : 'read permissions';
      await wait(() => actionError.textContent.includes(message));
      await observed;
      await fetch('/sim-test/state/ready', {method:'POST'});
      await fetch('/sim-test/tick', {method:'POST'});
      const refreshed = pollDone();
      refresh();
      await refreshed;
      assert(!idleButton.disabled, 'Recovered modem still disabled');
      assert(state === 'busy' ? !actionError.textContent.trim() : actionError.textContent.includes('permissions'), 'Wrong error lifetime for ' + state + ': ' + actionError.textContent);
      if (state === 'write-denied') {
        assert(panel().textContent.split(actionError.textContent.trim()).length === 2, 'Write denial displayed more than once');
      }
    }
    for (const slot of ['2', '1']) {
      stage = 'requesting SIM ' + slot;
      const button = panel().querySelector('[name="slot"][value="' + slot + '"]');
      assert(!button.disabled, 'Switch unavailable');
      button.focus();
      const postsBefore = switchPosts;
      const simStatus = doc.querySelector('#sim-status');
      refresh();
      button.click();
      assert(pollSignal.aborted && !simStatus.hasAttribute('aria-busy'), 'Switch did not interrupt the active poll');
      assert(!simStatus.classList.contains('live-stale') && !panel().textContent.includes('Refresh failed'), 'Canceled poll reported a failure');
      button.click();
      refresh();
      const expectedFocus = slot === '2' ? actionError : doc.querySelector('#refresh-view');
      if (slot === '1') expectedFocus.focus();
      await wait(() => actionError.textContent.includes('Switch request accepted.'));
      assert(doc.activeElement === expectedFocus, 'Command response lost or stole keyboard focus');
      button.click(); // Acceptance arrived; the confirming status read is still in flight.
      await wait(() => panel().textContent.includes('Switching to SIM ' + slot));
      assert(switchPosts === postsBefore + 1 && actionError.textContent.includes('Switch request accepted.'), 'Missing acceptance or duplicate switch request');
      assert(indicatorDuringPost === true, 'Switch request missing progress indicator');
      assert([...panel().querySelectorAll('button')].every(button => button.disabled), 'Pending switch allows duplicate action');
      assert(panel().querySelector('[role="status"]'), 'Missing accessible status');
      assert((await fetch('/sim-test/tick', {method:'POST'})).ok, 'Observation failed');
      stage = 'confirming SIM ' + slot;
      refresh();
      await wait(() => panel().textContent.includes('SIM ' + slot + ' was active and default.'));
      assert(panel().textContent.includes('Active SIM: SIM ' + slot), 'Active label not refreshed');
      assert(doc.activeElement === expectedFocus, 'Verification moved keyboard focus');
    }
    // A pre-upgrade tab submits to the status region while its form sits outside it.
    const oldForm = panel().querySelector('form');
    oldForm.setAttribute('data-region', '#sim-status');
    const reloaded = new Promise(resolve => frame.onload = resolve);
    stage = 'legacy form reload';
    oldForm.querySelector('[value="2"]').click();
    await reloaded;
    await wait(() => {
      const status = frame.contentDocument.querySelector('#sim-status');
      status?.scrollIntoView({block: 'center'});
      return status?.textContent.includes('Active SIM: SIM 1');
    });
    assert(frame.contentDocument.querySelector('#sim-control form').getAttribute('data-region') === '#sim-command', 'Legacy form survived reload');
    document.querySelector('#browser-result').textContent = 'PASS';
  } catch (error) {
    document.querySelector('#browser-result').textContent = 'FAIL: ' + error.message;
  }
})();`
