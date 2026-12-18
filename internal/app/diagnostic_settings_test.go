package app

import (
	"context"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"
)

const diagnosticPath = "/ui/settings/diagnostics"
const networkForm = "section=network&tcp_info_mode=auto&diag_pre_window=75&diag_post_window=45"

func diagnosticAppFromEnv(t *testing.T, dir string) (*App, error) {
	t.Helper()
	cfg, err := LoadConfig()
	if err != nil {
		return nil, err
	}
	cfg.DataPath, cfg.ExportDir = filepath.Join(dir, "test.db"), filepath.Join(dir, "exports")
	a, err := New(cfg, slog.Default())
	if err == nil {
		t.Cleanup(func() { _ = a.Close() })
	}
	return a, err
}

func saveDiagnostics(t *testing.T, a *App) func(string) {
	t.Helper()
	h, cookie := a.Handler(), login(t, a)
	s, _ := a.sessions.get(cookie.Value)
	return func(body string) {
		t.Helper()
		w := sessionRequest(h, "POST", diagnosticPath, "csrf="+s.CSRF+"&"+body, cookie)
		if w.Code != 200 || !strings.Contains(w.Body.String(), "saved.") {
			t.Errorf("save diagnostics: HTTP %d: %s", w.Code, w.Body.String())
		}
	}
}

func TestDiagnosticSettingsMigration(t *testing.T) {
	t.Setenv("APP_PASSWORD", "correct-password")
	t.Setenv("HTTP_PROBE_URL", "https://example.test/status")
	t.Setenv("LOCAL_DNS_ADDR", "127.0.0.1:53")
	t.Setenv("PUBLIC_DNS_ADDR", "[::1]:53")
	dir := t.TempDir()
	db, err := openDB(filepath.Join(dir, "test.db"))
	if err != nil {
		t.Fatal(err)
	}
	if err := setSetting(t.Context(), db, "profile", "minimal"); err != nil {
		t.Fatal(err)
	}
	db.Close()
	for name, value := range map[string]string{
		"PING_ENABLED": "false", "TRACEROUTE_ENABLED": "false", "ISP_HOP_AUTO": "false", "NIC_STATS_ENABLED": "false",
		"TCP_INFO_MODE": "off", "PUBLIC_DNS_TCP_ENABLED": "true", "DIAG_EXTENDED_ENABLED": "true", "HTTP_PAIR_ENABLED": "true",
		"MQTT_DIAGNOSTICS_ENABLED": "true", "DIAG_PRE_WINDOW": "90.5s", "DIAG_POST_WINDOW": "3m",
	} {
		t.Setenv(name, value)
	}
	start := func() *App {
		t.Helper()
		a, err := diagnosticAppFromEnv(t, dir)
		if err != nil {
			t.Fatal(err)
		}
		return a
	}
	a := start()
	s := a.currentDiagnostics()
	c := s.Diagnostics
	if s.PingEnabled || s.TracerouteEnabled || s.NICStatsEnabled || s.ISPHopAuto || !c.TCPOff || !c.PublicTCP || !c.Extended || !c.Pair || !c.MQTT || c.Pre != 90500*time.Millisecond || c.Post != 3*time.Minute {
		t.Fatalf("legacy settings lost: %+v", s)
	}
	a.Close()
	t.Setenv("TCP_INFO_MODE", "obsolete")
	t.Setenv("DIAG_POST_WINDOW", "invalid")
	t.Setenv("PING_ENABLED", "true")
	t.Setenv("DIAG_EXTENDED_CONCURRENCY", "1")
	a = start()
	if got := a.currentDiagnostics(); got.PingEnabled || !got.Diagnostics.TCPOff || got.Diagnostics.Post != 3*time.Minute || got.Diagnostics.Concurrency != 1 {
		t.Fatalf("wrong precedence: %+v", got)
	}
	saveDiagnostics(t, a)(networkForm + "&traceroute_enabled=on&nic_stats_enabled=on&isp_hop_auto=on")
	if err := a.clearRecordedData(t.Context()); err != nil {
		t.Fatal(err)
	}
	a.Close()
	t.Setenv("HTTP_PROBE_URL", "https://example.test/status?q=1")
	a = start()
	s = a.currentDiagnostics()
	c = s.Diagnostics
	if profile, _ := setting(t.Context(), a.db, "profile"); profile != "minimal" || s.PingEnabled || !s.TracerouteEnabled || !s.NICStatsEnabled || !s.ISPHopAuto || c.TCPOff || c.PublicTCP || c.Extended || c.Pair || !c.MQTT || c.Pre != 75*time.Second || c.Post != 45*time.Second {
		t.Fatalf("settings lost on clear/restart: profile=%s %+v", profile, s)
	}
	saveDiagnostics(t, a)(networkForm + "&public_dns_tcp_enabled=on")
	a.Close()
	t.Setenv("PUBLIC_DNS_ADDR", "resolver.test:53")
	if _, err := diagnosticAppFromEnv(t, dir); err == nil || !strings.Contains(err.Error(), "PUBLIC_DNS_ADDR") {
		t.Fatal("restart did not validate the saved collector against its target", err)
	}
}

func TestDiagnosticSettingsDefaultsAndInvalidStorage(t *testing.T) {
	t.Setenv("APP_PASSWORD", "correct-password")
	for _, name := range []string{"PING_ENABLED", "TRACEROUTE_ENABLED", "ISP_HOP_AUTO", "NIC_STATS_ENABLED", "TCP_INFO_MODE",
		"PUBLIC_DNS_TCP_ENABLED", "HTTP_PAIR_ENABLED", "DIAG_EXTENDED_ENABLED", "MQTT_DIAGNOSTICS_ENABLED", "DIAG_PRE_WINDOW", "DIAG_POST_WINDOW"} {
		t.Setenv(name, "")
	}
	a, err := diagnosticAppFromEnv(t, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	s := a.currentDiagnostics()
	c := s.Diagnostics
	if !s.PingEnabled || !s.TracerouteEnabled || !s.ISPHopAuto || !s.NICStatsEnabled || c.TCPOff || c.PublicTCP || c.Pair || c.Extended || c.MQTT || c.Pre != 90*time.Second || c.Post != time.Minute {
		t.Fatalf("unexpected defaults: %+v", s)
	}
	for _, invalid := range []string{`{`, `{"Diagnostics":{"Pre":90000000000}}`, `{"Diagnostics":{"Pre":90000000000,"Post":0}}`} {
		if err := setSetting(t.Context(), a.db, diagnosticSettingsKey, invalid); err != nil {
			t.Fatal(err)
		}
		cfg := a.cfg
		if err := cfg.initializeDiagnosticSettings(t.Context(), a.db); err == nil {
			t.Fatalf("accepted invalid stored preferences: %s", invalid)
		}
		if got, err := setting(t.Context(), a.db, diagnosticSettingsKey); err != nil || got != invalid {
			t.Fatal("invalid preferences were overwritten", err)
		}
	}
}

func TestDiagnosticSettingsValidation(t *testing.T) {
	a := newTestApp(t)
	a.cfg.HTTPURL, a.cfg.LocalDNSAddr = "https://user:private@example.test/status", "resolver.test:53"
	h, cookie := a.Handler(), login(t, a)
	s, _ := a.sessions.get(cookie.Value)
	if sessionRequest(h, "POST", diagnosticPath, networkForm).Code != 401 || sessionRequest(h, "POST", diagnosticPath, networkForm, cookie).Code != 403 {
		t.Fatal("missing authentication or CSRF protection")
	}
	post := func(body string) *httptest.ResponseRecorder {
		return sessionRequest(h, "POST", diagnosticPath, "csrf="+s.CSRF+"&"+body, cookie)
	}
	before, _ := setting(t.Context(), a.db, diagnosticSettingsKey)
	for _, invalid := range []string{
		"section=network", "section=wrong", "section=mqtt&mqtt_diagnostics_enabled=0", networkForm + "&ping_enabled=0",
		strings.Replace(networkForm, "auto", "force", 1), strings.Replace(networkForm, "75", "14", 1),
		strings.Replace(networkForm, "45", "301", 1), strings.Replace(networkForm, "45", "1m5", 1),
		networkForm + "&diag_pre_window=15", networkForm + "&http_pair_enabled=on", networkForm + "&diag_extended_enabled=on",
	} {
		if w := post(invalid); w.Code != 400 || strings.Contains(w.Body.String(), "private") {
			t.Errorf("invalid form %q: HTTP %d", invalid, w.Code)
		}
	}
	a.cfg.PublicDNS = "127.0.0.1:0"
	if w := post(networkForm + "&public_dns_tcp_enabled=on"); w.Code != 400 || w.Header().Get("X-Panel-Field") != "public_dns_tcp_enabled" {
		t.Error("invalid public DNS did not identify the affected setting")
	}
	if _, err := a.db.Exec(`CREATE TRIGGER reject_diagnostics BEFORE UPDATE OF value ON settings WHEN OLD.key='network_diagnostics' BEGIN SELECT RAISE(ABORT,'test'); END`); err != nil {
		t.Fatal(err)
	}
	if w := post(networkForm + "&ping_enabled=on"); w.Code != 500 {
		t.Error("failed save reported success")
	}
	if after, _ := setting(t.Context(), a.db, diagnosticSettingsKey); after != before || a.currentDiagnostics().PingEnabled || a.currentDiagnostics().Diagnostics.Post != time.Minute {
		t.Fatal("rejected save changed preferences")
	}
}

func TestDiagnosticSettingsDuringBurst(t *testing.T) {
	a := newTestApp(t)
	a.cfg.PingInternetAddr = "192.0.2.1"
	a.netInfo = NetInfo{}
	save := saveDiagnostics(t, a)
	save(networkForm + "&ping_enabled=on&traceroute_enabled=on")
	entered, resume := make(chan struct{}), make(chan struct{})
	a.ping = func(context.Context, string, int, time.Duration, time.Duration) Sample {
		close(entered)
		<-resume
		return Sample{ProbeType: "icmp-burst", Mbps: 50}
	}
	a.trace = func(context.Context, string, int) Sample { return Sample{ProbeType: "trace"} }
	ctx := a.measurementContext(t.Context())
	bad := []Sample{tcpSample("test", Error, 4000, false)}
	done := make(chan []Sample, 1)
	go func() { done <- a.maybeBurst(ctx, bad) }()
	select {
	case <-entered:
	case <-time.After(5 * time.Second):
		close(resume)
		t.Fatal("enabled ping did not start")
	}
	var wg sync.WaitGroup
	wg.Go(func() { save("section=mqtt&mqtt_diagnostics_enabled=on") })
	wg.Go(func() { save(strings.Replace(networkForm, "auto", "off", 1) + "&public_dns_tcp_enabled=on") })
	wg.Wait()
	close(resume)
	if got := <-done; len(got) != 2 || got[1].ProbeType != "trace" || a.measurements(a.measurementContext(ctx)).Diagnostics.TCPOff {
		t.Fatal("active batch mixed preferences")
	}
	child := &App{host: a}
	if !child.measurements(child.measurementContext(t.Context())).Diagnostics.TCPOff || len(a.forceDiag(t.Context())) != 0 {
		t.Fatal("new probes missed updated preferences")
	}
	for _, mqtt := range []bool{true, false} {
		if !mqtt {
			save("section=mqtt")
		}
		states, err := a.collectMQTT(t.Context(), &mqttWindow{})
		if err != nil || (states["state/diagnostics/tcp"] != nil) != mqtt || states["state/probes/dns/public-tcp"] == nil || states["state/probes/trace"] != nil || states["state/probes/icmp/internet"] != nil {
			t.Fatalf("incorrect inventory with MQTT summaries=%t: %v", mqtt, err)
		}
	}
}

func TestDiagnosticSettingsDiscovery(t *testing.T) {
	a := newTestApp(t)
	a.cfg.ISPHopAddr = ""
	save := saveDiagnostics(t, a)
	const auto = networkForm + "&traceroute_enabled=on&isp_hop_auto=on"
	started, stopped := make(chan struct{}), make(chan struct{})
	a.trace = func(ctx context.Context, _ string, _ int) Sample {
		close(started)
		<-ctx.Done()
		close(stopped)
		return traceSample(Sample{}, "2  192.0.2.1  1 ms", nil)
	}
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan struct{})
	go func() { defer close(done); a.discoverLoop(ctx) }()
	defer func() { cancel(); <-done }()
	save(auto)
	select {
	case <-started:
	case <-time.After(5 * time.Second):
		t.Fatal("discovery did not start after enabling")
	}
	a.netMu.Lock()
	a.ispHop, a.netInfo.ISPHop = "192.0.2.2", "192.0.2.2"
	a.netMu.Unlock()
	save(networkForm + "&isp_hop_auto=on")
	select {
	case <-stopped:
	case <-time.After(5 * time.Second):
		t.Fatal("disabling traceroute did not cancel discovery")
	}
	save(auto)
	cancel()
	<-done
	if a.ispHop != "" || a.netInfo.ISPHop != "" {
		t.Fatal("stale discovery survived disable and re-enable")
	}
	a.cfg.ISPHopAddr = "192.0.2.3"
	save(networkForm + "&ping_enabled=on")
	for _, target := range a.pingTargets(a.currentDiagnostics()) {
		if target.name == "isp_hop" && target.addr == a.cfg.ISPHopAddr {
			return
		}
	}
	t.Fatal("disabling discovery removed the fixed ISP target")
}

func TestDiagnosticSettingsDiscoveryRefresh(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		a := newTestApp(t)
		a.cfg.GatewayAddr = "192.0.2.1"
		a.netInfo.LANGateway = "192.0.2.99"
		traces := 0
		a.trace = func(context.Context, string, int) Sample {
			traces++
			return traceSample(Sample{}, "1  *\n2  192.0.2.1  1 ms\n3  192.0.2.2  2 ms", nil)
		}
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		go a.discoverLoop(ctx)
		time.Sleep(59 * time.Minute)
		save := saveDiagnostics(t, a)
		const auto = networkForm + "&ping_enabled=on&traceroute_enabled=on&isp_hop_auto=on"
		save(auto)
		synctest.Wait()
		if a.netInfo.LANGateway != a.cfg.GatewayAddr || a.netInfo.ISPHop != "192.0.2.2" {
			t.Errorf("discovery used stale routes: gateway=%q hop=%q", a.netInfo.LANGateway, a.netInfo.ISPHop)
		}
		if err := insertSample(ctx, a.db, Sample{CreatedAt: time.Now(), ProbeType: "icmp-burst", Target: "icmp:isp_hop", Message: "previous hop"}); err != nil {
			t.Fatal(err)
		}
		layers := func() string {
			w := httptest.NewRecorder()
			a.layersFragment(w, httptest.NewRequest("GET", "/ui/layers", nil))
			if w.Code != 200 {
				t.Fatal(w.Code, w.Body.String())
			}
			return w.Body.String()
		}
		if !strings.Contains(layers(), "previous hop") {
			t.Fatal("discovered hop missing from dashboard")
		}
		save(networkForm)
		save(auto)
		time.Sleep(time.Minute)
		synctest.Wait()
		if traces != 1 || a.netInfo.ISPHop != "" || strings.Contains(layers(), "previous hop") {
			t.Fatal("discovery retried early or dashboard showed the cleared hop")
		}
		time.Sleep(59 * time.Minute)
		synctest.Wait()
		if traces != 2 || a.netInfo.ISPHop != "192.0.2.2" {
			t.Fatal("discovery did not resume after the hourly limit")
		}
	})
}

func TestDiagnosticSettingsEvidenceWindows(t *testing.T) {
	a := newTestApp(t)
	save := saveDiagnostics(t, a)
	ctx := a.measurementContext(t.Context())
	save("section=network&tcp_info_mode=off&diag_pre_window=300&diag_post_window=15")
	at := time.Now()
	if err := a.pointWindow(ctx, a.db, at, "icmp_loss", "internet", "loss", 0); err != nil {
		t.Fatal(err)
	}
	if err := a.pointWindow(t.Context(), a.db, at, "device_change", "router", "change", 0); err != nil {
		t.Fatal(err)
	}
	// Point windows expire relative to detection, which can be later than the observation.
	now := time.Now().Add(15 * time.Second)
	if err := a.recordBatch(t.Context(), controlBatch(now, false), now, false); err != nil {
		t.Fatal(err)
	}
	var before, after, configs int
	err := a.db.QueryRow(`SELECT count(*) FILTER(WHERE scope='icmp_loss' AND pre_at=?),
		count(*) FILTER(WHERE scope='device_change' AND pre_at=? AND ended_at=?), count(DISTINCT config)
		FROM diagnostic_windows`, dbTime(at.Add(-90*time.Second)), dbTime(at.Add(-300*time.Second)), dbTime(now)).Scan(&before, &after, &configs)
	if err != nil || before != 1 || after != 1 || configs != 2 {
		t.Fatalf("look-back, expiry or fingerprint used stale settings: %d %d %d %v", before, after, configs, err)
	}
}

func TestDiagnosticSettingsPairBackoff(t *testing.T) {
	a := newTestApp(t)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(503) }))
	defer server.Close()
	a.cfg.HTTPURL = server.URL
	save := saveDiagnostics(t, a)
	const pair = networkForm + "&http_pair_enabled=on"
	save(pair)
	start := time.Now()
	run := func(now time.Time) bool {
		ch := a.startComparisons(a.measurementContext(t.Context()), now, "test")
		if ch == nil {
			return false
		}
		close(ch)
		a.evidence.workers.Wait()
		return true
	}
	if !run(start) {
		t.Fatal("pair not started")
	}
	save(strings.Replace(pair, "auto", "off", 1))
	if a.evidence.pair.client != nil || run(start.Add(time.Minute)) {
		t.Fatal("socket mode change reused the old client or reset backoff")
	}
	save(networkForm)
	if run(start.Add(2 * time.Minute)) {
		t.Fatal("pair started while disabled")
	}
	save(pair)
	if run(start.Add(time.Minute)) || !run(start.Add(2*time.Minute)) {
		t.Fatal("re-enabling pair lost its schedule")
	}
}

func TestDiagnosticSettingsScheduledDNS(t *testing.T) {
	a := newTestApp(t)
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	a.cfg.PublicDNS = listener.Addr().String()
	a.cfg.TCPControls = []TCPControl{{"skip-nonliteral", "example.test:443"}}
	a.cfg.Diagnostics.Duration = 100 * time.Millisecond
	udp, err := net.ListenPacket("udp4", a.cfg.PublicDNS)
	if err != nil {
		t.Fatal(err)
	}
	defer udp.Close()
	save := saveDiagnostics(t, a)
	save(networkForm + "&diag_extended_enabled=on")
	burst := a.measurementContext(t.Context())
	save(strings.Replace(networkForm, "auto", "off", 1) + "&diag_extended_enabled=on&public_dns_tcp_enabled=on")
	a.startComparisons(a.measurementContext(t.Context()), time.Now(), "enabled")
	listener.(*net.TCPListener).SetDeadline(time.Now().Add(5 * time.Second))
	conn, err := listener.Accept()
	if err != nil {
		t.Fatal(err)
	}
	conn.Close()
	a.evidence.workers.Wait()
	s, err := a.publicTCP(t.Context())
	if err != nil || s == nil || s.details == nil || s.details.SocketStatus != "disabled" {
		t.Fatal("scheduled DNS did not honor socket inspection mode", err, s)
	}
	// A burst already in progress must yield public TCP DNS to the new schedule.
	a.extendedRounds(burst, &episode{scope: "tcp"}, a.historyGeneration.Load())
	save(networkForm)
	a.startComparisons(a.measurementContext(t.Context()), time.Now(), "disabled")
	a.evidence.workers.Wait()
	var count int
	if err := a.db.QueryRow(`SELECT count(*) FROM diagnostic_observations WHERE source='public-tcp'`).Scan(&count); err != nil || count != 1 {
		t.Fatal("duplicate or disabled public DNS probes", count, err)
	}
}

func TestDiagnosticSettingsRadioDuringDisable(t *testing.T) {
	a := newTestApp(t)
	save := saveDiagnostics(t, a)
	save(networkForm + "&diag_extended_enabled=on")
	ctx := t.Context()
	a.recordRadioDetail(ctx, 0, "router", time.Now().Add(-time.Second), &radioDetail{NR: new(false)})

	// Pause the live save after SQLite commits but before the new snapshot is published.
	a.evidence.pair.mu.Lock()
	var wg sync.WaitGroup
	wg.Go(func() { save(networkForm) })
	defer wg.Wait()
	defer a.evidence.pair.mu.Unlock()
	wait, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	for {
		var enabled bool
		if err := a.db.QueryRowContext(wait, `SELECT json_extract(value,'$.Diagnostics.Extended') FROM settings WHERE key=?`, diagnosticSettingsKey).Scan(&enabled); err != nil {
			t.Fatal(err)
		}
		if !enabled {
			break
		}
		time.Sleep(time.Millisecond)
	}
	a.recordRadioDetail(ctx, 0, "router", time.Now(), &radioDetail{NR: new(true)})
	var state string
	if err := a.db.QueryRow(`SELECT collection FROM diagnostic_windows WHERE scope='device_change'`).Scan(&state); err != nil || state != "disabled" {
		t.Fatal("radio transition queued a follow-up after disable committed", state, err)
	}
}

func TestDiagnosticSettingsStopExtended(t *testing.T) {
	a := newTestApp(t)
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	a.cfg.LocalDNSAddr = listener.Addr().String()
	udp, err := net.ListenPacket("udp4", a.cfg.LocalDNSAddr)
	if err != nil {
		t.Fatal(err)
	}
	defer udp.Close()
	save := saveDiagnostics(t, a)
	const extended = networkForm + "&diag_extended_enabled=on"
	save(extended)
	ctx := a.measurementContext(t.Context())
	now := time.Now()
	batch := controlBatch(now, false)
	batch[0].Success, batch[0].Severity = false, Error
	if err := a.recordBatch(ctx, batch, now, false); err != nil {
		t.Fatal(err)
	}
	listener.(*net.TCPListener).SetDeadline(time.Now().Add(5 * time.Second))
	conn, err := listener.Accept()
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if err := a.pointWindow(ctx, a.db, time.Now(), "device_change", "router", "change", 0); err != nil {
		t.Fatal(err)
	}
	save(networkForm)
	save(extended)
	a.evidence.workers.Wait()
	if missed := a.evidence.deadlines.Load(); missed != 0 {
		t.Errorf("disabling a burst counted %d missed deadlines", missed)
	}
	if err := a.pointWindow(ctx, a.db, time.Now(), "icmp_loss", "internet", "late result", 0); err != nil {
		t.Fatal(err)
	}
	var disabled, starts int
	if err := a.db.QueryRow(`SELECT count(*),(SELECT count(*) FROM diagnostic_bursts) FROM diagnostic_windows WHERE collection='disabled'`).Scan(&disabled, &starts); err != nil || disabled != 3 || starts != 1 || a.evidence.burst.try() {
		t.Fatalf("disabled=%d starts=%d: %v", disabled, starts, err)
	}
	// A batch started before the toggle must leave newer requests for the next cycle.
	now = time.Now()
	if err := a.pointWindow(t.Context(), a.db, now, "device_change", "other", "new change", 0); err != nil {
		t.Fatal(err)
	}
	if err := a.recordBatch(ctx, controlBatch(now, false), now, false); err != nil {
		t.Fatal(err)
	}
	var state string
	if err := a.db.QueryRow(`SELECT collection FROM diagnostic_windows WHERE trigger='other'`).Scan(&state); err != nil || state != "pending" {
		t.Fatal("stale batch consumed a new follow-up", state, err)
	}
	now = now.Add(15 * time.Second)
	if err := a.recordBatch(t.Context(), controlBatch(now, false), now, false); err != nil {
		t.Fatal(err)
	}
	if err := a.db.QueryRow(`SELECT collection FROM diagnostic_windows WHERE trigger='other'`).Scan(&state); err != nil || state != "busy_or_cooldown" {
		t.Fatal("next batch did not check the new request against the cooldown", state, err)
	}
}
