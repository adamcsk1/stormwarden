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
	backup, _ := recoveryTestApp(t)
	provider := installTestDevice(t, backup, backup.device.(*teltonikaClient).baseURL)
	provider.ID, provider.Name = "backup", "Roof uplink"
	backup.host = a
	backup.cfg.BaseHref = "/stormwarden/devices/backup/"
	a.devices = map[string]*App{"backup": backup}
	a.device = newTeltonikaClient(fixtureRouterConfig{URL: "https://example.test", Password: "test-password"})
	ctx := context.Background()
	if err := setSetting(ctx, a.db, recoverySettingsKey, `{"enabled":true,"cooldown_minutes":30}`); err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	a.recovery = recoveryMonitor{ModemSafe: true, CarrierKnown: true, LastCheck: now, LastModem: now, LastNetwork: now, Network: "healthy", FallbackSince: now.Add(-4 * time.Minute)}
	for _, s := range []Sample{
		{CreatedAt: now, ProbeType: "tcp", Target: "wan-a", Success: true, Severity: Info, ConnectMS: 10, details: &probeDetails{Version: 1, Cycle: "test", ConnectRetries: new(uint32(0))}},
		{CreatedAt: now, ProbeType: "tcp", Target: "wan-b", Success: true, Severity: Info, ConnectMS: 20, details: newDetails("tcp")},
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
	var holdRadio atomic.Bool
	radioStarted := make(chan struct{}, 1)
	comparisonHolds := make(chan string, 1)
	comparisonGates := map[string]struct{ started, release chan struct{} }{}
	for _, name := range []string{"refresh-first", "selection-first", "superseded-failure", "selection-failure", "superseded-drop", "selection-drop", "superseded-timeout", "selection-timeout"} {
		comparisonGates[name] = struct{ started, release chan struct{} }{make(chan struct{}), make(chan struct{})}
	}
	app := a.Handler()
	mux := http.NewServeMux()
	mux.HandleFunc("GET /layout-control/helpers.js", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/javascript")
		io.WriteString(w, `import {loadPanel} from '/stormwarden`+dashboardAssetURLs["/static/panels.js"]+`'; import {updateAges} from '/stormwarden`+dashboardAssetURLs["/static/readings.js"]+`'; window.testView = {loadPanel, updateAges};`)
	})
	mux.HandleFunc("GET /layout-control/measurement", func(w http.ResponseWriter, r *http.Request) {
		t.Logf("first dashboard: %s", r.URL.RawQuery)
		w.WriteHeader(http.StatusNoContent)
	})
	mux.HandleFunc("GET /layout-test", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		_, _ = io.WriteString(w, `<!doctype html><html><body><p id="browser-result">RUNNING</p><script>`+layoutBrowserScript+`</script></body></html>`)
	})
	mux.HandleFunc("POST /layout-control/fail", func(w http.ResponseWriter, r *http.Request) { failSummary.Store(true) })
	mux.HandleFunc("POST /layout-control/radio/hold", func(w http.ResponseWriter, r *http.Request) { holdRadio.Store(true) })
	mux.HandleFunc("GET /layout-control/radio/started", func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-radioStarted:
		case <-r.Context().Done():
		}
	})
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
		if r.URL.Path == "/stormwarden/ui/modem" && holdRadio.Swap(false) {
			radioStarted <- struct{}{}
			select {
			case <-time.After(10 * time.Second):
			case <-r.Context().Done():
				return
			}
		}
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
		if strings.Contains(result.Body.String(), "</head>") {
			io.WriteString(w, strings.Replace(result.Body.String(), "</head>", `<script type="module" src="/layout-control/helpers.js"></script></head>`, 1))
		} else {
			_, _ = w.Write(result.Body.Bytes())
		}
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
    await until(() => {
      const lazy = d.querySelector('[data-load]');
      if (lazy) lazy.scrollIntoView();
      return !lazy && !d.querySelector('.loading');
    }, 'Page fragments did not load: ' + path);
    frame.contentWindow.scrollTo(0, 0);
    return d;
  };
  const refreshed = async (d, selector) => {
    const target = d.querySelector(selector);
    await frame.contentWindow.testView.loadPanel(target);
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
    await until(() => login.querySelector('#summary .status-row'), 'First summary did not load');
    const firstView = frame.contentWindow.performance;
    const resources = firstView.getEntriesByType('resource');
    await fetch('/layout-control/measurement?' + new URLSearchParams({
      summaryMs: Math.round(firstView.now()), requests: resources.length,
      transferredBytes: resources.reduce((sum, entry) => sum + entry.transferSize, 0)
    }));
    stage('navigation and browser history');
    frame.height = 400;
    frame.contentWindow.scrollTo(0, 180);
    const overviewScroll = frame.contentWindow.scrollY;
    assert(overviewScroll > 0, 'Overview must scroll for history test');
    login.querySelector('.page-nav a[href$="/settings"]').click();
    await until(() => frame.contentDocument?.querySelector('#probe-settings'), 'Settings navigation failed');
    assert(login.activeElement === login.querySelector('main h1'), 'Settings route did not focus the heading');
    frame.contentWindow.history.back();
    await until(() => frame.contentDocument?.querySelector('#summary .status-row'), 'Back did not restore Overview');
    await until(() => Math.abs(frame.contentWindow.scrollY - overviewScroll) <= 1, 'Back lost Overview scroll position');
    frame.contentWindow.history.forward();
    await until(() => frame.contentDocument?.querySelector('#probe-settings'), 'Forward did not restore Settings');
    assert(frame.contentDocument === login, 'Dashboard navigation reloaded the document');
    frame.height = 1000;
    await fetch('/layout-control/radio/hold', {method: 'POST'});
    login.querySelector('.page-nav a').click();
    await until(() => login.querySelector('#summary .status-row'), 'Slow radio blocked summary');
    login.querySelector('[data-source*="/ui/modem?compact"]').scrollIntoView();
    await fetch('/layout-control/radio/started');
    login.querySelector('.page-nav a[href$="/settings"]').click();
    assert(login.querySelector('main[aria-busy="true"] .loading'), 'Route selection missing immediate feedback');
    await until(() => login.querySelector('#probe-settings'), 'Navigation waited for slow modem');
    assert(!login.querySelector('#mobile-radio'), 'Previous route leaked into Settings');
    stage('mounted plugin health check');
    login.querySelector('a[href$="/devices/backup/diagnostics"]').click();
    await until(() => {
      login.querySelector('[data-source$="/ui/radio-health"]')?.scrollIntoView();
      return login.querySelector('#radio-health form');
    }, 'Missing device health card');
    const health = login.querySelector('#radio-health');
    const checkDeviceNav = d => {
      assert(d.querySelector('.page-nav [aria-current="page"]')?.pathname === '/stormwarden/diagnostics', 'Diagnostics section not current');
      assert(d.querySelector('nav[aria-label="Device diagnostics"] [aria-current="page"]')?.pathname === '/stormwarden/devices/backup/diagnostics', 'Backup device not current');
    };
    checkDeviceNav(login);
    const direct = new DOMParser().parseFromString(await (await fetch('/stormwarden/devices/backup/diagnostics')).text(), 'text/html');
    checkDeviceNav(direct);
    assert(health.textContent.includes('Roof uplink API'), 'Card did not use configured plugin name');
    assert(health.querySelector('form').action.endsWith('/devices/backup/ui/radio-health'), 'Health check escaped device mount');
    health.querySelector('button').click();
    await until(() => health.querySelector('button')?.textContent === 'Recheck', 'Device health result did not render');
    login.querySelector('.page-nav a[href$="/settings"]').click();
    await until(() => login.querySelector('#radio-health button'), 'Missing primary health card');
    assert(login.querySelector('#radio-health button').textContent === 'Check connection', 'Device check changed primary card');
    login.querySelector('.page-nav a').click();
    await until(() => login.querySelector('a[href$="#mobile-radio"]'), 'Missing radio jump');
    login.querySelector('a[href$="#mobile-radio"]').click();
    await until(() => login.activeElement === login.querySelector('#mobile-radio h2'), 'Radio link did not focus its destination');
    for (const width of [360, 768, 1280]) {
      for (const path of ['', 'diagnostics', 'history', 'settings']) {
        const d = await open(path, width);
        if (path === 'history' && width === 360) {
          const charts = d.getElementById('history-charts');
          const week = charts.querySelector('[data-source*="range=week"]');
          week.focus();
          assert(d.activeElement === week, 'Chart period is not keyboard focusable');
          week.click();
          await until(() => charts.querySelector('[data-source*="range=week"][aria-pressed=true]'), 'Chart period did not change');
          assert(d.activeElement === charts.querySelector('[aria-label="Chart period"] [aria-pressed=true]'), 'Chart period lost focus');
          const target = charts.querySelector('[aria-label="TCP target"] [aria-pressed=false]');
          target.focus();
          target.click();
          await until(() => !target.isConnected, 'Target selection did not render');
          assert(d.activeElement === charts.querySelector('[aria-label="TCP target"] [aria-pressed=true]') && d.activeElement.textContent === target.textContent, 'Chart target lost focus');
          const day = charts.querySelector('[data-focus-key="period:24h"]');
          const otherTarget = charts.querySelector('[aria-label="TCP target"] [aria-pressed=false]');
          day.focus();
          day.click();
          otherTarget.focus();
          await until(() => !day.isConnected, '24-hour chart did not render');
          assert(d.activeElement.dataset.focusKey === otherTarget.dataset.focusKey && d.activeElement.getAttribute('aria-pressed') === 'false', 'Refresh lost focus on the unselected target');
          const nextWeek = charts.querySelector('[data-focus-key="period:week"]');
          const outside = d.querySelector('.skip-link');
          nextWeek.focus();
          nextWeek.click();
          outside.focus();
          await until(() => !nextWeek.isConnected, 'Weekly chart did not render');
          assert(d.activeElement === outside, 'Chart refresh stole focus from outside its panel');
          const details = charts.querySelector('[data-focus-key="interval-data"]').closest('details');
          details.open = true;
          assert(details.querySelectorAll('tbody tr').length === 168, 'Missing hourly chart data');
          assert(d.documentElement.scrollWidth <= d.documentElement.clientWidth + 1, 'Chart table overflows mobile page');
          details.open = false;
          const hour = charts.querySelector('[data-focus-key="period:1h"]');
          hour.click();
          await until(() => !hour.isConnected, 'One-hour chart did not load');
          const slider = charts.querySelector('input[type="range"]');
          assert(slider.max === '239', 'One-hour inspection intervals missing');
          const plot = charts.querySelector('.trend [data-plot]');
          assert(slider.labels[0].textContent.includes('Interval starting') && !slider.hasAttribute('aria-label'), 'Slider label overridden');
          assert(charts.querySelector('.table-wrap[aria-label] caption') && charts.querySelector('.table-wrap th [tabindex="0"]'), 'Interval data has no keyboard entry point or table caption');
          const box = plot.getBoundingClientRect();
          plot.dispatchEvent(new PointerEvent('pointermove', {bubbles: true, clientX: box.left + box.width / 2}));
          const cursors = [...charts.querySelectorAll('.trend-cursor')];
          assert(cursors.length > 2 && cursors.every(c => c.getAttribute('x1') === cursors[0].getAttribute('x1')) &&
            Math.abs(Number(cursors[0].getAttribute('x1')) - 500) < 6, 'Chart cursors not synchronized');
          const middle = slider.value;
          plot.dispatchEvent(new PointerEvent('pointermove', {bubbles: true, pointerType: 'touch', clientX: box.left + 1}));
          assert(slider.value === middle, 'Touch scrolling changed the inspected interval');
          plot.dispatchEvent(new PointerEvent('click', {bubbles: true, pointerType: 'touch', clientX: box.left + 1}));
          plot.dispatchEvent(new PointerEvent('pointermove', {bubbles: true, clientX: box.right - 1}));
          assert(slider.value === '0' && charts.querySelector('[data-pin]').ariaPressed === 'true', 'Tap did not pin the reading');
          slider.focus();
          const reading = [...charts.querySelectorAll('tbody tr')].find(row => row.textContent.includes('20.00 @'));
          assert(reading, 'Second target missing from one-hour table');
          slider.value = reading.sectionRowIndex;
          slider.dispatchEvent(new Event('input', {bubbles: true}));
          assert(slider.getAttribute('aria-valuetext') === reading.querySelector('th').textContent &&
            [...charts.querySelectorAll('[data-column]')].some(b => b.textContent.includes('20.00 @')), 'Chart inspection did not read raw values');
          const marker = [...charts.querySelectorAll('[data-marker]')].at(-1);
          marker.dispatchEvent(new MouseEvent('click', {bubbles: true}));
          await until(() => charts.querySelector('#chart-detail .trend') && charts.querySelector('#chart-detail .timeline'), 'Incident marker did not open its timeline');
          assert(d.activeElement === charts.querySelector('#chart-detail h3'), 'Timeline heading did not receive focus');
          const log = charts.querySelector('#chart-detail .timeline');
          assert(log.scrollWidth <= log.clientWidth + 1 && log.querySelector('li'), 'Timeline text needs horizontal scrolling');
          assert(d.documentElement.scrollWidth <= d.documentElement.clientWidth + 1, 'Timeline overflowed the mobile page');
          charts.querySelector('[data-chart-back]').click();
          assert(d.activeElement === charts.querySelector('[data-open-marker][aria-current]'), 'Did not return to selected incident');
        }
        assert(d.documentElement.scrollWidth <= d.documentElement.clientWidth + 1, 'Horizontal page overflow: ' + path + ' at ' + width);
        for (const button of d.querySelectorAll('button')) {
          if (button.getClientRects().length) assert(button.getBoundingClientRect().height >= 44, 'Button touch target too short: ' + button.textContent);
        }
        for (const card of d.querySelectorAll('.panel')) {
          assert(card.getBoundingClientRect().height > 50 && card.scrollHeight <= card.clientHeight + 1, 'Card collapsed or clipped: ' + path + ' at ' + width);
        }
        assert(d.querySelectorAll('.page-nav a').length === 4 && d.querySelectorAll('.page-nav [aria-current="page"]').length === 1, 'Navigation missing current page');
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
          frame.contentWindow.scrollTo(0, 0);
          const healthTop = d.querySelector('section[aria-label="Network health"]').getBoundingClientRect().top;
          assert(healthTop <= (width >= 768 ? 110 : 160), 'Header pushes Overview below compact layout target: ' + healthTop);
          assert(d.querySelector('#incidents-list').textContent.includes('Active test problem') && !d.querySelector('#incidents-list').textContent.includes('Recovered problem'), 'Overview includes recovered incidents');
          assert(!d.querySelector('[data-stale-badge]').hidden, 'Old sample presented as fresh');
          assert(!d.querySelector('#probe-settings'), 'Overview still contains settings');
          const countdown = d.querySelector('[data-recovery-countdown]');
          assert(countdown && countdown.textContent.includes('minutes remaining') && d.body.textContent.includes('5G fallback detected:'), 'Overview recovery timing missing');
          for (const [seconds, text] of [[90, 'about 2 minutes remaining'], [30, 'less than 1 minute remaining'], [-1, 'Threshold reached; waiting for final checks.']]) {
            countdown.dataset.recoveryCountdown = new Date(Date.now() + seconds * 1000).toISOString();
            frame.contentWindow.testView.updateAges();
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
    d.querySelector('#refresh-view').click();
    await sleep(100);
    assert(list.querySelector('details') === details && details.open, 'Refresh replaced open incident');
    const closedRefresh = new Promise(resolve => {
      function complete(event) {
        if (event.detail.source !== list) return;
        d.removeEventListener('panel-complete', complete);
        resolve();
      }
      d.addEventListener('panel-complete', complete);
    });
    details.open = false;
    d.querySelector('#refresh-view').focus();
    await closedRefresh;
    const older = [...list.querySelectorAll('.pagination button')].find(button => button.textContent === 'Older');
    const fetchPage = frame.contentWindow.fetch.bind(frame.contentWindow);
    frame.contentWindow.fetch = (url, options) => {
      if (String(url) === new URL(older.dataset.source, d.baseURI).href) {
        frame.contentWindow.fetch = fetchPage;
        return Promise.resolve(new Response('test outage', {status: 503}));
      }
      return fetchPage(url, options);
    };
    older.click();
    await until(() => list.nextElementSibling?.querySelector('[data-retry-fragment]'), 'No retry for failed pagination');
    older.focus();
    await frame.contentWindow.testView.loadPanel(list);
    d.querySelector('#refresh-view').focus();
    await frame.contentWindow.testView.loadPanel(list);
    assert(list.nextElementSibling.querySelector('[data-retry-fragment]'), 'Polling discarded failed page selection');
    const retryPage = list.nextElementSibling.querySelector('[data-retry-fragment]');
    retryPage.focus();
    retryPage.click();
    await until(() => list.querySelector('[data-history-page="1"]'), 'Older page not selected');
    const pageVisible = number => {
      const heading = list.querySelector('h3');
      const box = heading.getBoundingClientRect();
      assert(d.activeElement === heading && heading.textContent.includes('Page ' + number) && box.top >= 0 && box.bottom <= frame.contentWindow.innerHeight && d.elementFromPoint(box.left + 5, box.top + 5) === heading, 'New incident page out of view or not focused');
    };
    pageVisible(2);
    d.querySelector('#refresh-view').click();
    await sleep(100);
    assert(list.querySelector('[data-history-page="1"]'), 'Refresh reset pagination');
    const newer = list.querySelector('.pagination button');
    newer.focus();
    newer.click();
    await until(() => list.querySelector('[data-history-page="0"]'), 'Newer page not selected');
    pageVisible(1);
    const compareWeek = d.querySelector('#compare-panel [data-focus-key="compare:week"]');
    compareWeek.focus();
    compareWeek.click();
    await until(() => d.querySelector('[data-compare-range="week"]'), 'Comparison did not change');
    assert(d.activeElement === d.querySelector('#compare-panel [aria-pressed=true]'), 'Comparison lost selected button focus');
    for (const name of ['refresh-first', 'selection-first', 'superseded-failure', 'selection-failure', 'superseded-drop', 'selection-drop', 'superseded-timeout', 'selection-timeout']) {
      d = await open('history');
      stage('comparison ' + name);
      const comparison = d.querySelector('#compare-panel');
      await until(() => !comparison.hasAttribute('aria-busy'), 'Comparison did not finish loading');
      const range = comparison.querySelector('[aria-pressed="false"]');
      const selectionFirst = name.startsWith('selection-');
      const currentFailure = selectionFirst && name !== 'selection-first';
      const control = '/layout-control/comparison/' + name;
      await fetch(control + '/hold', {method: 'POST'});
      let transportError = false;
      const comparisonFinished = new Promise(resolve => {
        const done = event => {
          if (event.detail.target !== comparison) return;
          d.removeEventListener('panel-complete', done);
          resolve();
        };
        d.addEventListener('panel-complete', done);
      });
      let sent = 0;
      const originalFetch = frame.contentWindow.fetch.bind(frame.contentWindow);
      frame.contentWindow.fetch = (url, options) => {
        if (String(url).includes('/ui/compare')) {
          sent++;
          if (sent === 1 && name.endsWith('timeout')) options.signal = AbortSignal.any([options.signal, AbortSignal.timeout(1200)]);
          options.signal.addEventListener('abort', () => { transportError = true; });
        }
        return originalFetch(url, options);
      };
      d.addEventListener('panel-error', () => { transportError = true; }, {once: true});
      if (selectionFirst) range.click();
      else d.querySelector('#refresh-view').click();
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
      frame.contentWindow.fetch = originalFetch;
      if (name.endsWith('drop') || name.endsWith('timeout')) assert(transportError, 'Transport failure was not exercised: ' + name);
      if (selectionFirst) assert(sent === 1, 'Refresh started while comparison selection was pending');
      if (currentFailure) {
        assert(!comparison.hasAttribute('aria-busy'), 'Failed selection remained busy');
        assert(comparison.classList.contains('live-stale') && comparison.nextElementSibling.textContent.includes('Refresh failed'), 'Current selection failure was hidden');
        assert(!d.querySelector('#connection-status').hidden, 'Current selection failure did not show an outage: ' + name);
        const retry = comparison.nextElementSibling.querySelector('[data-retry-fragment]');
        retry.focus();
        retry.click();
        await until(() => d.querySelector('[data-compare-range="week"]') && !comparison.classList.contains('live-stale'), 'Retry did not recover the selected week');
        assert(d.activeElement === comparison, 'Retry lost focus after replacing the selection button');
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
    const report = from.form;
    report.elements.range.value = 'custom';
    report.elements.to.value = '2026-01-01';
    report.querySelector('button').focus();
    report.requestSubmit();
    await until(() => report.querySelector('.alert.error')?.textContent.includes('on or after'), 'Missing report date validation');
    assert(d.activeElement === report.elements.to && report.elements.to.ariaInvalid === 'true', 'Wrong report correction point');
    const dateError = d.getElementById(report.elements.to.getAttribute('aria-errormessage'));
    assert(dateError === report.querySelector('.alert.error') && dateError.ariaLive === 'polite', 'Missing accessible date correction');
    const exportsList = d.querySelector('#exports-list');
    await frame.contentWindow.testView.loadPanel(exportsList);
    assert(report.querySelector('.alert.error')?.textContent.includes('on or after'), 'Polling cleared report validation');
    assert(!from.disabled && from.value === '2026-01-02' && report.elements.to.value === '2026-01-01', 'Invalid report dates not preserved for correction');
    report.elements.to.value = '2026-01-02';
    const queue = report.querySelector('button');
    queue.focus();
    queue.click();
    await until(() => d.querySelector('#action-status').textContent.includes('Report queued'), 'No report confirmation');
    assert(d.activeElement === queue && !report.querySelector('[aria-invalid]'), 'Queueing report lost focus or retained errors');
    const reportResult = d.querySelector('#report-result');
    assert(!reportResult.hidden && reportResult.textContent === 'Report queued.', 'Missing visible report confirmation');
    const removeReport = exportsList.querySelector('button');
    assert(removeReport.getAttribute('aria-label').includes('Delete custom report from'), 'Report deletion lacks context');
    frame.contentWindow.confirm = () => true;
    removeReport.focus();
    removeReport.click();
    await until(() => d.querySelector('#action-status').textContent === 'Report deleted.', 'No deletion confirmation');
    assert(d.activeElement === d.querySelector('#reports-heading') && !reportResult.hidden && reportResult.textContent === 'Report deleted.', 'Deletion lost focus or left stale feedback');
    d = await open('settings');
    stage('settings draft');
    const note = d.querySelector('[name="note"]');
    const reloadSettings = url => frame.contentWindow.testView.loadPanel(d.querySelector('.settings-content'), {url, replace: true});
    const pendingSettings = reloadSettings('/stormwarden/ui/settings?test-delay=1');
    note.value = 'unsaved note';
    note.dispatchEvent(new frame.contentWindow.Event('input', {bubbles: true}));
    await pendingSettings;
    assert(note === d.querySelector('[name="note"]') && note.value === 'unsaved note', 'In-flight GET overwrote settings draft');
    await reloadSettings('/stormwarden/ui/settings');
    assert(note === d.querySelector('[name="note"]') && note.value === 'unsaved note', 'GET overwrote settings draft');
    d.querySelector('.skip-link').click();
    await until(() => frame.contentWindow.location.hash === '#main', 'Skip link did not navigate');
    const back = new Promise(resolve => frame.contentWindow.addEventListener('popstate', resolve, {once: true}));
    frame.contentWindow.history.back();
    await back;
    assert(note === d.querySelector('[name="note"]') && note.value === 'unsaved note', 'Back from skip link replaced the draft');
    const mobileSignout = d.querySelector('.mobile-signout');
    assert(mobileSignout.getClientRects().length, 'Mobile sign-out test needs narrow viewport');
    const fetchBeforeLogout = frame.contentWindow.fetch;
    let finishLogout;
    let logoutRequests = 0;
    frame.contentWindow.fetch = () => {
      logoutRequests++;
      return new Promise(resolve => { finishLogout = resolve; });
    };
    mobileSignout.focus();
    mobileSignout.click();
    d.querySelector('#signout').requestSubmit();
    assert(logoutRequests === 1 && mobileSignout.disabled, 'Duplicate sign-out submitted while the first request was pending');
    finishLogout(new Response('', {status: 503}));
    const authStatus = d.querySelector('[data-auth-status]');
    await until(() => authStatus.textContent.includes('Request failed'), 'Missing sign-out failure');
    assert(authStatus.getClientRects().length && authStatus.getAttribute('role') === 'status' && !mobileSignout.disabled, 'Mobile sign-out failure hidden or control still disabled');
    assert(d.activeElement === mobileSignout, 'Failed mobile sign-out lost focus');
    frame.contentWindow.fetch = fetchBeforeLogout;
    stage('return during settings save');
    const profile = d.querySelector('#probe-settings [name="profile"]');
    const savedProfile = profile.value === 'minimal' ? 'low' : 'minimal';
    profile.value = savedProfile;
    let releaseSave;
    let earlyReads = 0;
    const gate = new Promise(resolve => { releaseSave = resolve; });
    frame.contentWindow.fetch = async (url, options) => {
      if (String(url).endsWith('/ui/settings')) {
        if (options.method === 'POST') await gate;
        else earlyReads++;
      }
      return fetchBeforeLogout.call(frame.contentWindow, url, options);
    };
    profile.form.requestSubmit();
    d.querySelector('.page-nav a[href$="/history"]').click();
    await until(() => d.querySelector('.history-page'), 'Could not leave during save');
    d.querySelector('.page-nav a[href$="/settings"]').click();
    await until(() => d.querySelector('[data-source$="/ui/settings"][aria-busy="true"]'), 'Remounted settings did not start loading');
    assert(earlyReads === 0, 'Settings fetched before pending save committed');
    releaseSave();
    await until(() => d.querySelector('#probe-settings [name="profile"]')?.value === savedProfile, 'Remounted settings showed the old profile');
    frame.contentWindow.fetch = fetchBeforeLogout;
    for (const page of ['', 'settings']) {
      d = await open(page);
      stage('recovery countdown outage: ' + page);
      await until(() => !d.querySelector('[aria-busy="true"]'), 'Recovery status did not finish loading');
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
      frame.contentWindow.testView.updateAges();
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
      await until(() => !d.querySelector('[aria-busy="true"]'), 'Recovery status did not finish loading');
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
    stage('paused readings and live recovery');
    const snapshot = d.querySelector('#summary .status-row');
    const radio = d.querySelector('.radio-summary');
    const warning = d.querySelector('.recovery-timing');
    d.querySelector('#pause-view').click();
    await frame.contentWindow.testView.loadPanel(d.querySelector('#summary'));
    await frame.contentWindow.testView.loadPanel(radio.closest('[data-live]'));
    assert(snapshot.isConnected && radio.isConnected && !warning.isConnected && d.querySelector('[data-recovery-countdown]'), 'Pause replaced readings or froze recovery');
    d.querySelector('#refresh-view').click();
    await until(() => d.querySelector('#action-status').textContent.includes('View refreshed'), 'Explicit refresh was not announced');
    assert(!snapshot.isConnected && d.querySelector('#view-status').textContent.includes('paused'), 'Refresh did not update the paused snapshot');
    await fetch('/layout-control/recovery/fail', {method: 'POST'});
    d = await open('');
    stage('paused recovery after a failed first load');
    const failedRadio = d.querySelector('[data-source*="/ui/modem?compact"]');
    const retryRadio = failedRadio.nextElementSibling.querySelector('button');
    retryRadio.focus();
    await frame.contentWindow.testView.loadPanel(failedRadio);
    assert(d.activeElement === retryRadio, 'Another failed poll lost focus on Retry');
    await fetch('/layout-control/recovery/recover', {method: 'POST'});
    await frame.contentWindow.testView.loadPanel(failedRadio);
    assert(failedRadio.querySelector('[data-recovery-countdown]') && !failedRadio.classList.contains('live-stale'), 'Paused card never recovered its live warning');
    const restored = failedRadio.querySelector('.recovery-timing');
    await frame.contentWindow.testView.loadPanel(failedRadio);
    assert(!restored.isConnected && d.activeElement === failedRadio, 'Restoring focus after Retry froze the next recovery warning');
    d = await open('settings');
    assert(d.querySelector('#pause-view').textContent === 'Resume live updates' && d.querySelector('#probe-settings'), 'Paused tab did not load Settings after a reload');
    d.querySelector('.page-nav a').click();
    await until(() => d.querySelector('#summary .status-row'), 'Paused navigation did not load Overview');
    assert(d.querySelector('#pause-view').textContent === 'Resume live updates', 'Navigation resumed background updates');
    d.querySelector('#pause-view').click();
    await until(() => !d.querySelector('[aria-busy]') && d.querySelector('#view-status').textContent.includes('View refreshed'), 'Resume did not refresh live data');
    stage('visibility and outage');
    const count = async () => (await (await fetch('/layout-control/count')).text()).length;
    const before = await count();
    Object.defineProperty(d, 'hidden', {value: true, configurable: true});
    d.querySelector('#refresh-view').click();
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
    d.querySelector('#refresh-view').click();
    await until(() => d.querySelector('#session-expiry a') && !d.querySelector('[aria-busy]'), 'Expired session lacks sign-in instruction');
    assert(d.querySelectorAll('a[href="' + d.location.href + '"]').length === 1 && d.querySelector('#session-expiry').textContent.includes('Session expired'), 'Session notice missing or duplicated');
    assert(d.querySelector('[data-recovery-countdown]').textContent.includes('unavailable'), 'Session expiry left a running countdown');
    await fetch('/stormwarden/login', {method: 'POST', body: new URLSearchParams({password: 'correct-password'})});
    d.querySelector('.page-nav a[href$="/settings"]').click();
    await until(() => frame.contentDocument?.querySelector('#probe-settings'), 'Navigation after signing in elsewhere kept the expired session');
    document.querySelector('#browser-result').textContent = 'PASS';
  } catch (error) {
    document.querySelector('#browser-result').textContent = 'FAIL: ' + document.querySelector('#browser-result').dataset.stage + ': ' + error.stack;
  }
})();`
