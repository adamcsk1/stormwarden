package app

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestResponsivePagesBrowser(t *testing.T) {
	if os.Getenv("CHROME_BIN") == "" {
		t.Skip("CHROME_BIN is not set")
	}
	a := newTestApp(t)
	a.cfg.BaseHref = "/stormwarden/"
	a.device = newTeltonikaClient(fixtureRouterConfig{URL: "https://example.test", Password: "test-password"})
	ctx := context.Background()
	if err := setSetting(ctx, a.db, recoverySettingsKey, `{"enabled":true,"cooldown_minutes":30}`); err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	a.recovery = recoveryMonitor{ModemSafe: true, CarrierKnown: true, LastCheck: now, LastModem: now, LastNetwork: now, Network: "healthy", FallbackSince: now.Add(-4 * time.Minute)}
	for _, s := range []Sample{
		{CreatedAt: time.Now().Add(-2 * time.Minute), ProbeType: "aggregate", Target: "internet", Success: true, Severity: Info},
		{CreatedAt: time.Now(), ProbeType: "http", Target: strings.Repeat("long-target-", 35), Severity: Warning},
	} {
		if err := insertSample(ctx, a.db, s); err != nil {
			t.Fatal(err)
		}
	}
	signal := -80.0
	if err := insertModemSample(ctx, a.db, ModemSample{CreatedAt: time.Now(), RSRP: &signal, NetworkType: "5G (NSA)", Band: "LTE B3", CellID: strings.Repeat("12345", 20)}); err != nil {
		t.Fatal(err)
	}
	for i := range 52 {
		stamp := dbTime(time.Now().Add(-time.Duration(i) * time.Minute))
		if _, err := a.db.Exec(`INSERT INTO incidents(started_at, ended_at, severity, category, summary, evidence) VALUES (?, ?, 'warning', 'test', ?, '')`, stamp, stamp, "Recovered problem "+strings.Repeat("detail ", 20)); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := a.db.Exec(`INSERT INTO incidents(started_at, severity, category, summary, evidence) VALUES (?, 'error', 'test', 'Active test problem', 'test evidence')`, dbTime(time.Now())); err != nil {
		t.Fatal(err)
	}
	var failSummary atomic.Bool
	var failSettings, failReports atomic.Bool
	var failRecovery atomic.Bool
	var summaries atomic.Int32
	comparisonHolds := make(chan string, 1)
	comparisonGates := map[string]struct{ started, release chan struct{} }{}
	for _, name := range []string{"refresh-first", "selection-first", "superseded-failure", "selection-failure", "superseded-drop", "selection-drop", "superseded-timeout", "selection-timeout"} {
		comparisonGates[name] = struct{ started, release chan struct{} }{make(chan struct{}), make(chan struct{})}
	}
	app := a.Handler()
	mux := http.NewServeMux()
	mux.HandleFunc("GET /layout-test", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		_, _ = io.WriteString(w, `<!doctype html><html><body><p id="browser-result">RUNNING</p><script>`+layoutBrowserScript+`</script></body></html>`)
	})
	mux.HandleFunc("POST /layout-control/fail", func(w http.ResponseWriter, r *http.Request) { failSummary.Store(true) })
	mux.HandleFunc("POST /layout-control/recover", func(w http.ResponseWriter, r *http.Request) { failSummary.Store(false) })
	mux.HandleFunc("POST /layout-control/recovery/{state}", func(w http.ResponseWriter, r *http.Request) {
		failRecovery.Store(r.PathValue("state") == "fail")
	})
	mux.HandleFunc("POST /layout-control/carriers/{state}", func(w http.ResponseWriter, r *http.Request) {
		raw := strings.Replace(recoveryLTE, "4G (LTE)", "5G (NSA)", 1)
		switch r.PathValue("state") {
		case "nr":
			raw = recovery5G
		case "unknown":
			raw = strings.Replace(raw, `"band":"LTE B3",`, "", 1)
		}
		status, err := parseRecoveryModemStatus([]byte(raw))
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		now := time.Now()
		a.observeRecoveryNetwork(recoverySamples(true), now)
		a.observeRecoveryModem(status, nil, now)
	})
	mux.HandleFunc("POST /layout-control/initial/{kind}/{state}", func(w http.ResponseWriter, r *http.Request) {
		if r.PathValue("kind") == "settings" {
			failSettings.Store(r.PathValue("state") == "fail")
		} else {
			failReports.Store(r.PathValue("state") == "fail")
		}
	})
	mux.HandleFunc("GET /layout-control/count", func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, strings.Repeat("x", int(summaries.Load())))
	})
	mux.HandleFunc("POST /layout-control/comparison/{name}/hold", func(w http.ResponseWriter, r *http.Request) {
		comparisonHolds <- r.PathValue("name")
	})
	mux.HandleFunc("GET /layout-control/comparison/{name}/started", func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-comparisonGates[r.PathValue("name")].started:
		case <-r.Context().Done():
		}
	})
	mux.HandleFunc("POST /layout-control/comparison/{name}/release", func(w http.ResponseWriter, r *http.Request) {
		close(comparisonGates[r.PathValue("name")].release)
	})
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if failRecovery.Load() && (r.URL.Path == "/stormwarden/ui/modem" || r.URL.Path == "/stormwarden/ui/modem-recovery") {
			http.Error(w, "test recovery status outage", http.StatusServiceUnavailable)
			return
		}
		if r.URL.Path == "/stormwarden/ui/compare" {
			select {
			case name := <-comparisonHolds:
				gate := comparisonGates[name]
				close(gate.started)
				select {
				case <-gate.release:
				case <-r.Context().Done():
					return
				}
				if strings.HasSuffix(name, "drop") {
					conn, _, err := w.(http.Hijacker).Hijack()
					if err != nil {
						http.Error(w, "test connection hijack failed", http.StatusInternalServerError)
						return
					}
					_, _ = conn.Write([]byte("HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: 100\r\n\r\nincomplete"))
					_ = conn.Close()
					return
				}
				if strings.HasSuffix(name, "timeout") {
					<-r.Context().Done()
					return
				}
				if strings.HasSuffix(name, "failure") {
					http.Error(w, "test comparison failure", http.StatusServiceUnavailable)
					return
				}
			default:
			}
		}
		if r.URL.Path == "/stormwarden/ui/settings" && failSettings.Load() || r.URL.Path == "/stormwarden/ui/exports" && r.URL.Query().Get("list") == "" && failReports.Load() {
			http.Error(w, "test initial load outage", http.StatusServiceUnavailable)
			return
		}
		if r.URL.Path == "/stormwarden/ui/settings" && r.URL.Query().Get("test-delay") == "1" {
			time.Sleep(100 * time.Millisecond)
		}
		if r.URL.Path == "/stormwarden/ui/summary" {
			summaries.Add(1)
			if failSummary.Load() {
				http.Error(w, "test outage", http.StatusBadGateway)
				return
			}
		}
		result := httptest.NewRecorder()
		app.ServeHTTP(result, r)
		for name, values := range result.Header() {
			if name != "X-Frame-Options" { // The test alone embeds real pages to exercise viewport widths.
				w.Header()[name] = values
			}
		}
		w.WriteHeader(result.Code)
		_, _ = w.Write(result.Body.Bytes())
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()
	runChromeWorkerTest(t, srv.URL+"/layout-test")
}

const layoutBrowserScript = `
(async () => {
  const assert = (ok, message) => { if (!ok) throw new Error(message); };
  const sleep = ms => new Promise(resolve => setTimeout(resolve, ms));
  const until = async (condition, message) => { for (let i = 0; i < 150; i++) { if (condition()) return; await sleep(20); } throw new Error(message); };
  const stage = name => document.querySelector('#browser-result').dataset.stage = name;
  const frame = document.createElement('iframe');
  frame.height = 1000;
  document.body.append(frame);
  const open = async (path, width = 360) => {
    stage(path + ' at ' + width);
    frame.width = width;
    const loaded = new Promise(resolve => frame.onload = resolve);
    frame.src = '/stormwarden/' + path;
    await loaded;
    const d = frame.contentDocument;
    await until(() => !d.querySelector('.loading'), 'Page fragments did not load: ' + path);
    return d;
  };
  const refreshed = async (d, selector) => {
    const target = d.querySelector(selector);
    await new Promise(resolve => {
      const done = event => { if (event.detail.elt !== target) return; d.removeEventListener('htmx:afterRequest', done); resolve(); };
      d.addEventListener('htmx:afterRequest', done);
      frame.contentWindow.htmx.trigger(target, 'refresh-view');
    });
    await sleep(50);
  };
  try {
    let login = await open('login');
    for (const password of ['wrong-password', 'correct-password']) {
      const input = login.querySelector('input[autocomplete="current-password"]');
      input.value = password;
      const loaded = new Promise(resolve => frame.onload = resolve);
      input.form.requestSubmit();
      await loaded;
      login = frame.contentDocument;
      if (password === 'wrong-password') {
        const invalid = login.querySelector('input[aria-invalid="true"]');
        assert(invalid && login.getElementById(invalid.getAttribute('aria-describedby'))?.textContent === 'Incorrect password.', 'Missing password error description');
      }
    }
    assert(login.querySelector('.overview-page'), 'Sign in did not open Overview');
    for (const width of [360, 768, 1280]) {
      for (const path of ['', 'diagnostics', 'history', 'settings']) {
        const d = await open(path, width);
        assert(d.documentElement.scrollWidth <= d.documentElement.clientWidth + 1, 'Horizontal page overflow: ' + path + ' at ' + width);
        for (const button of d.querySelectorAll('button')) {
          if (button.getClientRects().length) assert(button.getBoundingClientRect().height >= 44, 'Button touch target too short: ' + button.textContent);
        }
        for (const card of d.querySelectorAll('.panel')) {
          assert(card.getBoundingClientRect().height > 50 && card.scrollHeight <= card.clientHeight + 1, 'Card collapsed or clipped: ' + path + ' at ' + width);
        }
        assert(d.querySelectorAll('.page-nav a').length === 4 && d.querySelectorAll('[aria-current="page"]').length === 1, 'Navigation missing current page');
        d.querySelector('.skip-link').click();
        assert(d.activeElement === d.querySelector('main'), 'Skip link did not focus main content');
        for (const link of d.querySelectorAll('.page-nav a')) {
          const box = link.getBoundingClientRect();
          assert(box.height >= 44 && box.width >= 44, 'Navigation touch target too small');
        }
        if (width === 360) {
          const controls = [...d.querySelectorAll('.app-bar a[href], .app-bar button')].filter(el => el.getClientRects().length);
          assert(controls.length === 5 && controls[0].form === d.querySelector('#signout'), 'Mobile sign out must precede navigation and submit the logout form');
          for (let i = 0; i < controls.length; i++) {
            assert(controls[i].tabIndex === 0, 'Header control is outside natural tab order');
            if (i > 0) {
              const previous = controls[i-1].getBoundingClientRect();
              const current = controls[i].getBoundingClientRect();
              assert(current.top >= previous.bottom || current.left >= previous.right && current.bottom > previous.top, 'Mobile tab order goes backwards');
            }
          }
        }
        assert(!d.querySelector('[data-live] form input[type="date"]'), 'Live refresh contains report form');
        if (path === '') {
          const healthTop = d.querySelector('section[aria-label="Network health"]').getBoundingClientRect().top;
          assert(healthTop <= (width >= 768 ? 110 : 160), 'Header pushes Overview below compact layout target: ' + healthTop);
          assert(d.querySelector('#incidents-list').textContent.includes('Active test problem') && !d.querySelector('#incidents-list').textContent.includes('Recovered problem'), 'Overview includes recovered incidents');
          assert(!d.querySelector('[data-stale-badge]').hidden, 'Old sample presented as fresh');
          assert(!d.querySelector('#probe-settings'), 'Overview still contains settings');
          const countdown = d.querySelector('[data-recovery-countdown]');
          assert(countdown && countdown.textContent.includes('minutes remaining') && d.body.textContent.includes('5G fallback detected:'), 'Overview recovery timing missing');
          for (const [seconds, text] of [[90, 'about 2 minutes remaining'], [30, 'less than 1 minute remaining'], [-1, 'Threshold reached; waiting for final checks.']]) {
            countdown.dataset.recoveryCountdown = new Date(Date.now() + seconds * 1000).toISOString();
            d.dispatchEvent(new frame.contentWindow.CustomEvent('htmx:afterSwap'));
            assert(countdown.textContent === text, 'Recovery countdown incorrect: ' + seconds);
          }
        }
        if (path === '' || path === 'diagnostics') {
          assert(d.body.textContent.includes('Observed carriers: LTE') && d.body.textContent.includes('Router-reported mode: 5G (NSA)'), 'Reported NSA mode hid LTE-only carrier evidence');
        }
        if (path === 'settings') assert(d.querySelector('#modem-recovery [data-recovery-countdown]'), 'Settings recovery timing missing');
        if (path === 'diagnostics' && width === 360) {
          assert(getComputedStyle(d.querySelector('.measurements tr')).display === 'grid', 'Mobile measurements not stacked');
        }
      }
    }
    stage('initial fragment retries');
    for (const [kind, page, content] of [['settings', 'settings', '#probe-settings'], ['reports', 'history', '[name="from"]']]) {
      await fetch('/layout-control/initial/' + kind + '/fail', {method: 'POST'});
      const d = await open(page);
      const retry = d.querySelector('[data-retry-fragment]');
      assert(retry && d.body.textContent.includes('Could not load this section'), 'Initial failure has no retry: ' + kind);
      assert(!d.querySelector(content), 'Failed initial section unexpectedly loaded: ' + kind);
      await fetch('/layout-control/initial/' + kind + '/recover', {method: 'POST'});
      retry.click();
      await until(() => d.querySelector(content), 'Initial retry failed: ' + kind);
      assert(!d.querySelector('[data-retry-fragment]'), 'Retry error was not cleared: ' + kind);
    }
    let d = await open('history');
    stage('history state');
    const list = d.querySelector('#incidents-list');
    const details = list.querySelector('details');
    details.open = true;
    frame.contentWindow.htmx.trigger(list, 'refresh-view');
    await sleep(100);
    assert(list.querySelector('details') === details && details.open, 'Refresh replaced open incident');
    details.open = false;
    d.querySelector('#refresh-view').focus();
    const older = [...list.querySelectorAll('.pagination button')].find(button => button.textContent === 'Older');
    older.click();
    await until(() => list.querySelector('[data-history-page="1"]'), 'Older page not selected');
    frame.contentWindow.htmx.trigger(d.body, 'refresh-view');
    await sleep(100);
    assert(list.querySelector('[data-history-page="1"]'), 'Refresh reset pagination');
    for (const name of ['refresh-first', 'selection-first', 'superseded-failure', 'selection-failure', 'superseded-drop', 'selection-drop', 'superseded-timeout', 'selection-timeout']) {
      d = await open('history');
      stage('comparison ' + name);
      const comparison = d.querySelector('#compare-panel');
      await until(() => !comparison.classList.contains('htmx-settling') && !comparison.hasAttribute('aria-busy'), 'Comparison did not finish loading');
      const range = comparison.querySelector('[aria-pressed="false"]');
      const selectionFirst = name.startsWith('selection-');
      const currentFailure = selectionFirst && name !== 'selection-first';
      const source = selectionFirst ? range : comparison;
      const control = '/layout-control/comparison/' + name;
      await fetch(control + '/hold', {method: 'POST'});
      let transportError = false;
      const comparisonFinished = new Promise(resolve => {
        const started = event => {
          if (event.detail.elt !== source) return;
          d.removeEventListener('htmx:beforeSend', started);
          if (name.endsWith('timeout')) event.detail.xhr.timeout = 1500;
          if (name.endsWith('drop') || name.endsWith('timeout')) {
            event.detail.xhr.addEventListener(name.endsWith('drop') ? 'error' : 'timeout', () => { transportError = true; }, {once: true});
          }
          event.detail.xhr.addEventListener('loadend', resolve, {once: true});
        };
        d.addEventListener('htmx:beforeSend', started);
      });
      let sent = 0;
      const count = event => { if (event.detail.target === comparison) sent++; };
      d.addEventListener('htmx:beforeSend', count);
      if (selectionFirst) range.click();
      else frame.contentWindow.htmx.trigger(comparison, 'refresh-view');
      stage('comparison ' + name + ' waiting for server');
      await fetch(control + '/started');
      if (selectionFirst) {
        d.querySelector('#refresh-view').focus();
        d.querySelector('#refresh-view').click();
      } else {
        range.click();
        await until(() => d.querySelector('[data-compare-range="week"]'), 'Comparison week not selected: ' + name);
      }
      stage('comparison ' + name + ' releasing');
      await fetch(control + '/release', {method: 'POST'});
      stage('comparison ' + name + ' waiting for completion');
      await comparisonFinished;
      await sleep(50);
      d.removeEventListener('htmx:beforeSend', count);
      if (name.endsWith('drop') || name.endsWith('timeout')) assert(transportError, 'Transport failure was not exercised: ' + name);
      if (selectionFirst) assert(sent === 1, 'Refresh started while comparison selection was pending');
      if (currentFailure) {
        assert(!comparison.hasAttribute('aria-busy'), 'Failed selection remained busy');
        assert(comparison.classList.contains('live-stale') && comparison.nextElementSibling.textContent.includes('Refresh failed'), 'Current selection failure was hidden');
        assert(!d.querySelector('#connection-status').hidden, 'Current selection failure did not show an outage: ' + name);
        range.click();
        await until(() => d.querySelector('[data-compare-range="week"]') && !comparison.classList.contains('live-stale'), 'Comparison did not recover after failed selection');
      }
      assert(d.querySelector('[data-compare-range="week"]'), 'Comparison ordering reset selected period: ' + name);
      assert(!comparison.hasAttribute('aria-busy'), 'Comparison remained busy: ' + name);
      assert(!comparison.classList.contains('live-stale'), 'Comparison ordering produced a false refresh failure: ' + name);
      if (!currentFailure) assert(d.querySelector('#connection-status').hidden, 'Superseded comparison failure showed an outage: ' + name);
    }
    const from = d.querySelector('[name="from"]');
    from.value = '2026-01-02';
    from.dispatchEvent(new frame.contentWindow.Event('input', {bubbles: true}));
    d.querySelector('#refresh-view').click();
    await sleep(100);
    assert(from === d.querySelector('[name="from"]') && from.value === '2026-01-02', 'Report draft was reset');
    assert(d.querySelector('[data-compare-range="week"]'), 'View refresh reset comparison range');
    d = await open('settings');
    stage('settings draft');
    const note = d.querySelector('[name="note"]');
    const pendingSettings = frame.contentWindow.htmx.ajax('GET', '/stormwarden/ui/settings?test-delay=1', {target: '.settings-content', swap: 'outerHTML'});
    note.value = 'unsaved note';
    note.dispatchEvent(new frame.contentWindow.Event('input', {bubbles: true}));
    await pendingSettings;
    assert(note === d.querySelector('[name="note"]') && note.value === 'unsaved note', 'In-flight GET overwrote settings draft');
    await frame.contentWindow.htmx.ajax('GET', '/stormwarden/ui/settings', {target: '.settings-content', swap: 'outerHTML'});
    assert(note === d.querySelector('[name="note"]') && note.value === 'unsaved note', 'GET overwrote settings draft');
    for (const page of ['', 'settings']) {
      d = await open(page);
      stage('recovery countdown outage: ' + page);
      await until(() => !d.querySelector('.htmx-settling'), 'Recovery status did not finish loading');
      const countdown = d.querySelector('[data-recovery-countdown]');
      assert(countdown, 'Recovery countdown missing before outage');
      const panel = countdown.closest('[data-live]');
      panel.id = 'recovery-timing-test';
      await fetch('/layout-control/recovery/fail', {method: 'POST'});
      await refreshed(d, '#recovery-timing-test');
      const unavailable = 'Recovery status unavailable; refresh required.';
      assert(panel.classList.contains('live-stale') && countdown === panel.querySelector('[data-recovery-countdown]'), 'Failed recovery refresh did not retain stale data');
      assert(countdown.textContent === unavailable, 'Failed recovery refresh kept an active countdown');
      countdown.dataset.recoveryCountdown = new Date(Date.now() - 60000).toISOString();
      d.dispatchEvent(new frame.contentWindow.CustomEvent('htmx:afterSwap'));
      assert(countdown.textContent === unavailable, 'Stale recovery countdown advanced to final checks');
      await fetch('/layout-control/recovery/recover', {method: 'POST'});
      await refreshed(d, '#recovery-timing-test');
      const recovered = panel.querySelector('[data-recovery-countdown]');
      assert(!panel.classList.contains('live-stale') && recovered !== countdown, 'Recovery refresh did not replace stale timing');
      assert(recovered.textContent.includes('minutes remaining'), 'Successful refresh did not immediately restore countdown');
    }
    for (const page of ['', 'settings']) {
      d = await open(page);
      stage('carrier return resets recovery: ' + page);
      await until(() => !d.querySelector('.htmx-settling'), 'Recovery status did not finish loading');
      const panel = d.querySelector('[data-recovery-countdown]').closest('[data-live]');
      panel.id = 'recovery-carrier-test';
      for (const state of ['nr', 'lte', 'unknown', 'lte']) {
        await fetch('/layout-control/carriers/' + state, {method: 'POST'});
        await refreshed(d, '#recovery-carrier-test');
        const countdown = panel.querySelector('[data-recovery-countdown]');
        if (state === 'lte') {
          assert(countdown && countdown.textContent.includes('minutes remaining'), 'New LTE fallback countdown missing');
          const remaining = Date.parse(countdown.dataset.recoveryCountdown) - Date.now();
          assert(remaining > 9 * 60000 && remaining <= 10 * 60000, 'LTE resumed old timer instead of starting fresh');
        } else {
          assert(!countdown && !panel.textContent.includes('Earliest restart:'), 'Carrier return or unknown evidence kept pending restart');
          assert(panel.textContent.includes(state === 'nr' ? 'No active degradation' : 'Waiting for carrier evidence'), 'Cleared countdown has wrong explanation');
        }
      }
    }
    d = await open('');
    stage('visibility and outage');
    const count = async () => (await (await fetch('/layout-control/count')).text()).length;
    const before = await count();
    Object.defineProperty(d, 'hidden', {value: true, configurable: true});
    frame.contentWindow.htmx.trigger(d.body, 'refresh-view');
    await sleep(100);
    assert(await count() === before, 'Hidden document still polled');
    Object.defineProperty(d, 'hidden', {value: false, configurable: true});
    d.dispatchEvent(new frame.contentWindow.Event('visibilitychange'));
    await until(() => d.querySelector('#view-status').textContent.includes('View refreshed'), 'Visible document did not refresh');
    await until(() => d.querySelector('#summary').getAttribute('aria-busy') !== 'true', 'Visibility refresh did not finish');
    await sleep(50);
    await fetch('/layout-control/fail', {method: 'POST'});
    const old = d.querySelector('#summary .status-row');
    await refreshed(d, '#summary');
    assert(d.querySelector('#summary .status-row') === old && d.querySelector('#summary').classList.contains('live-stale'), 'Failed refresh lost data or stale warning');
    await fetch('/layout-control/recover', {method: 'POST'});
    await refreshed(d, '#summary');
    assert(!d.querySelector('#summary').classList.contains('live-stale'), 'Recovery did not clear failed refresh warning');
    stage('expired session');
    const settings = new DOMParser().parseFromString(await (await fetch('/stormwarden/ui/settings')).text(), 'text/html');
    const csrf = settings.querySelector('[name="csrf"]').value;
    await fetch('/stormwarden/logout', {method: 'POST', body: new URLSearchParams({csrf})});
    await refreshed(d, '#summary');
    assert(d.querySelector('#summary').nextElementSibling.textContent.includes('Session expired'), 'Expired session lacks sign-in instruction');
    document.querySelector('#browser-result').textContent = 'PASS';
  } catch (error) {
    document.querySelector('#browser-result').textContent = 'FAIL: ' + error.message;
  }
})();`
