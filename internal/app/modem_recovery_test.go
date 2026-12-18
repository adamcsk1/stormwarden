package app

import (
	"context"
	"database/sql"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

const recoveryLTE = `{"success":true,"data":[{"id":"1-1.4","active_sim":1,"conntype":"4G (LTE)","band":"LTE B3","data_conn_state":"Connected","is_busy":0,"mobile_stage":19}]}`
const recovery5G = `{"success":true,"data":[{"id":"1-1.4","active_sim":1,"conntype":"5G (NSA)","band":"LTE B3","cell_info":[{"earfcn":1850},{"nr-arfcn":427010}],"data_conn_state":"Connected","is_busy":0,"mobile_stage":19}]}`

type recoveryRouter struct {
	status        atomic.Value
	reads, writes atomic.Int32
	commandCode   atomic.Int32
	beforeWrite   atomic.Value
}

func recoveryTestApp(t *testing.T) (*App, *recoveryRouter) {
	t.Helper()
	a := newTestApp(t)
	router := &recoveryRouter{}
	router.status.Store(recoveryLTE)
	router.commandCode.Store(200)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/login":
			_, _ = w.Write([]byte(`{"success":true,"data":{"token":"test-token","expires":300}}`))
		case "/api/modems/status":
			router.reads.Add(1)
			_, _ = w.Write([]byte(router.status.Load().(string)))
		case "/api/modems/1-1.4/actions/restart_connection":
			if r.Method != http.MethodPost || r.Header.Get("Authorization") != "Bearer test-token" {
				t.Error("invalid restart request")
			}
			if beforeWrite := router.beforeWrite.Load(); beforeWrite != nil {
				beforeWrite.(func())()
			}
			router.writes.Add(1)
			w.WriteHeader(int(router.commandCode.Load()))
			_, _ = w.Write([]byte(`{"success":true}`))
		default:
			t.Errorf("unexpected router request: %s %s", r.Method, r.URL.Path)
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)
	a.device = newTeltonikaClient(fixtureRouterConfig{URL: srv.URL, Password: "test-password"})
	a.device.(*teltonikaClient).recordDiagnostic = a.recordDeviceDiagnostic
	a.recoveryProbe = func(context.Context) []Sample { return recoverySamples(false) }
	if err := setSetting(context.Background(), a.db, recoverySettingsKey, `{"enabled":true,"cooldown_minutes":30}`); err != nil {
		t.Fatal(err)
	}
	return a, router
}

func recoverySamples(healthy bool) []Sample {
	var out []Sample
	for _, c := range defaultTCPControls {
		out = append(out, Sample{ProbeType: "tcp", Target: tcpSampleTarget(c.Name), Success: healthy})
	}
	return append(out, Sample{ProbeType: "http", Target: "http", Success: healthy})
}

func sustainRecovery(a *App, now time.Time, reason string) {
	a.recoveryMu.Lock()
	defer a.recoveryMu.Unlock()
	a.recovery.ModemID, a.recovery.SIM = "1-1.4", "1"
	a.recovery.LastNetwork, a.recovery.LastModem = now, now.Add(-time.Minute)
	a.recovery.Network = "healthy"
	if reason == "5g_fallback" {
		a.recovery.FallbackSince = now.Add(-10 * time.Minute)
	} else {
		a.recovery.Network, a.recovery.OutageSince = "outage", now.Add(-2*time.Minute)
	}
}

func TestRecoverySettingsDefaultsAndValidation(t *testing.T) {
	a := newTestApp(t)
	s, err := loadRecoverySettings(context.Background(), a.db)
	if err != nil || s.Enabled || s.CooldownMinutes != 240 {
		t.Fatalf("settings=%+v err=%v", s, err)
	}
	for _, minutes := range []int{30, 60, 240, 480, 960, 1440} {
		if !(recoverySettings{CooldownMinutes: minutes}).valid() {
			t.Fatalf("rejected %d", minutes)
		}
	}
	for _, raw := range []string{`{`, `{"enabled":true,"cooldown_minutes":0}`, `{"cooldown_minutes":90}`} {
		_ = setSetting(context.Background(), a.db, recoverySettingsKey, raw)
		if _, err := loadRecoverySettings(context.Background(), a.db); err == nil {
			t.Fatalf("accepted %s", raw)
		}
	}
}

func TestRecoveryModemStatusSafety(t *testing.T) {
	for _, tc := range []struct {
		name, raw                        string
		safe, fiveG, fallback, wantError bool
	}{
		{"lte", recoveryLTE, true, false, true, false},
		{"NSA with NR", recovery5G, true, true, false, false},
		{"NSA with LTE only", strings.Replace(recoveryLTE, `4G (LTE)`, `5G (NSA)`, 1), true, false, true, false},
		{"bulk", `{"success":true,"data":[{"success":true,"data":[{"id":"1-1.4","active_sim":1,"conntype":"4G","band":"B3","data_conn_state":"Connected"}]},{"success":true,"data":[{"sim":"2"}]}]}`, true, false, true, false},
		{"no radio during outage", strings.Replace(recoveryLTE, `"band":"LTE B3",`, ``, 1), true, false, false, false},
		{"busy", strings.Replace(recoveryLTE, `"is_busy":0`, `"is_busy":1`, 1), false, false, true, false},
		{"SIM switching", strings.Replace(recoveryLTE, `"mobile_stage":19`, `"mobile_stage":13`, 1), false, false, true, false},
		{"SIM unknown", strings.Replace(recoveryLTE, `"active_sim":1`, `"active_sim":0`, 1), false, false, true, false},
		{"disabled", strings.Replace(recoveryLTE, `"is_busy":0`, `"disabled":"1"`, 1), false, false, true, false},
		{"malformed flag", strings.Replace(recoveryLTE, `"is_busy":0`, `"is_busy":{}`, 1), false, false, true, false},
		{"multiple modems", `{"success":true,"data":[{"id":"1-1"},{"id":"1-2"}]}`, false, false, false, true},
		{"partially failed bulk", `{"success":true,"data":[{"success":false},{"id":"1-1","active_sim":1,"conntype":"4G","data_conn_state":"Connected"}]}`, false, false, false, true},
		{"another modem missing id", `{"success":true,"data":[{"conntype":"4G"},{"id":"1-1","active_sim":1,"conntype":"4G","data_conn_state":"Connected"}]}`, false, false, false, true},
		{"missing id", `{"success":true,"data":[{"conntype":"4G","rsrp":-90}]}`, false, false, false, true},
		{"API rejected", `{"success":false,"data":[{"id":"1-1"}]}`, false, false, false, true},
		{"unknown envelope", `{"data":[{"id":"1-1"}]}`, false, false, false, true},
		{"unsafe id", strings.Replace(recoveryLTE, `1-1.4`, `../reboot`, 1), false, false, false, true},
		{"NR overrides mode", strings.Replace(recoveryLTE, `"is_busy":0`, `"cell_info":[{"nr-arfcn":427010}],"is_busy":0`, 1), true, true, false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s, err := parseRecoveryModemStatus([]byte(tc.raw))
			if (err != nil) != tc.wantError || s.Safe != tc.safe || s.FiveG != tc.fiveG || s.Fallback != tc.fallback {
				t.Fatalf("status=%+v err=%v", s, err)
			}
		})
	}
}

func TestRecoveryNetworkRequiresIndependentFailures(t *testing.T) {
	a := newTestApp(t)
	if got := a.recoveryNetworkState(recoverySamples(false)); got != "outage" {
		t.Fatalf("all failed: %s", got)
	}
	for _, tc := range []struct {
		name   string
		change func([]Sample) []Sample
	}{
		{"one TCP works", func(s []Sample) []Sample { s[0].Success = true; return s }},
		{"HTTP works", func(s []Sample) []Sample { s[len(s)-1].Success = true; return s }},
		{"HTTP error response", func(s []Sample) []Sample { s[len(s)-1].StatusCode = 500; return s }},
		{"missing control", func(s []Sample) []Sample { return s[1:] }},
		{"unknown control", func(s []Sample) []Sample { s[0].NetworkResult = networkUnknown; return s }},
		{"probe malfunction", func(s []Sample) []Sample { s[0].ProbeControl = probeCancellationTimeout; return s }},
		{"DNS only", func(s []Sample) []Sample {
			for i := range s {
				if s[i].ProbeType == "tcp" {
					s[i].Success = true
				}
			}
			return s
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := a.recoveryNetworkState(tc.change(recoverySamples(false))); got == "outage" {
				t.Fatal("false outage")
			}
		})
	}
	for _, controls := range [][]TCPControl{
		{{Name: "a", Address: "1.1.1.1:443"}},
		{{Name: "a", Address: "1.1.1.1:443"}, {Name: "b", Address: "1.1.1.1:80"}},
		{{Name: "a", Address: "192.168.1.1:443"}, {Name: "b", Address: "192.168.1.2:443"}},
		{{Name: "same", Address: "1.1.1.1:443"}, {Name: "same", Address: "8.8.8.8:443"}},
	} {
		a.cfg.TCPControls = controls
		if got := a.recoveryNetworkState(recoverySamples(false)); got == "outage" {
			t.Fatalf("unsafe controls %+v", controls)
		}
	}
}

func TestRecoverySustainedDetectionAndGaps(t *testing.T) {
	a := newTestApp(t)
	now := time.Now()
	for i := 0; i <= 8; i++ {
		a.observeRecoveryNetwork(recoverySamples(false), now.Add(time.Duration(i)*15*time.Second))
	}
	if got := a.recoveryReason(now.Add(2 * time.Minute)); got != "internet_outage" {
		t.Fatalf("reason=%s", got)
	}
	a.observeRecoveryNetwork(recoverySamples(true), now.Add(2*time.Minute+15*time.Second))
	if got := a.recoveryReason(now.Add(2*time.Minute + 15*time.Second)); got != "" {
		t.Fatalf("healthy reason=%s", got)
	}
	a.observeRecoveryNetwork(recoverySamples(false), now.Add(5*time.Minute))
	if got := a.recoveryReason(now.Add(5 * time.Minute)); got != "" {
		t.Fatalf("gap counted=%s", got)
	}
	status, _ := parseRecoveryModemStatus([]byte(recoveryLTE))
	for i := 0; i <= 10; i++ {
		at := now.Add(time.Duration(i) * time.Minute)
		a.observeRecoveryNetwork(recoverySamples(true), at)
		a.observeRecoveryModem(status, nil, at)
		got := a.recoveryReason(at)
		if (i == 10 && got != "5g_fallback") || (i < 10 && got != "") {
			t.Fatalf("minute=%d reason=%s", i, got)
		}
	}
	a.observeRecoveryModem(status, errors.New("unavailable"), now.Add(11*time.Minute))
	if got := a.recoveryReason(now.Add(11 * time.Minute)); got != "" {
		t.Fatalf("missing status counted=%s", got)
	}
}

func TestRecoveryReconnectAndPersistentCooldown(t *testing.T) {
	for _, reason := range []string{"5g_fallback", "internet_outage"} {
		t.Run(reason, func(t *testing.T) {
			a, router := recoveryTestApp(t)
			now := time.Now()
			sustainRecovery(a, now, reason)
			router.beforeWrite.Store(func() {
				event, err := latestRecoveryAttempt(context.Background(), a.db)
				if err != nil || event.ID == 0 || event.CommandResult != "unknown" || event.Reason != reason {
					t.Errorf("write before durable intent: %+v, %v", event, err)
				}
			})
			a.runModemRecovery(context.Background(), now)
			if router.writes.Load() != 1 {
				t.Fatalf("writes=%d", router.writes.Load())
			}
			last, err := latestRecoveryAttempt(context.Background(), a.db)
			if err != nil || last.CommandResult != "accepted" || last.Outcome != "" {
				t.Fatalf("attempt=%+v err=%v", last, err)
			}
			// A new monitor/process must consult durable cooldown, even after data is cleared.
			if err := a.clearRecordedData(context.Background()); err != nil {
				t.Fatal(err)
			}
			_ = setRecoveryOutcome(a.db, "not_recovered")
			path := a.cfg.DataPath
			if err := a.db.Close(); err != nil {
				t.Fatal(err)
			}
			a.db, err = openDB(path)
			if err != nil {
				t.Fatal(err)
			}
			sustainRecovery(a, now.Add(29*time.Minute), reason)
			a.recovery.LastCheck = time.Time{}
			a.runModemRecovery(context.Background(), now.Add(29*time.Minute))
			if router.writes.Load() != 1 {
				t.Fatal("cooldown lost after reopen/clear")
			}
			sustainRecovery(a, now.Add(30*time.Minute), reason)
			a.runModemRecovery(context.Background(), now.Add(30*time.Minute))
			if router.writes.Load() != 2 {
				t.Fatal("retry blocked at cooldown boundary")
			}
		})
	}
}

func setRecoveryOutcome(db *sql.DB, outcome string) error {
	_, err := db.Exec(`UPDATE modem_recovery_attempts SET outcome=?`, outcome)
	return err
}

func TestRecoveryPreflightAndFailClosed(t *testing.T) {
	for _, mode := range []string{"disabled", "busy", "5g returned", "fresh internet works", "SIM changed", "database write failed", "stale probes", "canceled"} {
		t.Run(mode, func(t *testing.T) {
			a, router := recoveryTestApp(t)
			now := time.Now()
			reason := "5g_fallback"
			if mode == "fresh internet works" {
				reason = "internet_outage"
			}
			sustainRecovery(a, now, reason)
			ctx := context.Background()
			switch mode {
			case "disabled":
				_ = setSetting(ctx, a.db, recoverySettingsKey, `{"enabled":false,"cooldown_minutes":30}`)
			case "busy":
				router.status.Store(strings.Replace(recoveryLTE, `"is_busy":0`, `"is_busy":1`, 1))
			case "5g returned":
				router.status.Store(recovery5G)
			case "fresh internet works":
				a.recoveryProbe = func(context.Context) []Sample { return recoverySamples(true) }
			case "SIM changed":
				a.recoveryProbe = func(context.Context) []Sample {
					router.status.Store(strings.Replace(recoveryLTE, `"active_sim":1`, `"active_sim":2`, 1))
					return recoverySamples(true)
				}
			case "database write failed":
				_, _ = a.db.Exec(`CREATE TRIGGER fail_recovery BEFORE INSERT ON modem_recovery_attempts BEGIN SELECT RAISE(ABORT,'test'); END`)
			case "stale probes":
				a.recovery.LastNetwork = now.Add(-time.Minute)
			case "canceled":
				var cancel context.CancelFunc
				ctx, cancel = context.WithCancel(ctx)
				cancel()
			}
			a.runModemRecovery(ctx, now)
			if router.writes.Load() != 0 {
				t.Fatal("unsafe reconnect")
			}
		})
	}
}

func TestRecoveryFailedCommandConsumesCooldownAndNotReplayed(t *testing.T) {
	a, router := recoveryTestApp(t)
	now := time.Now()
	router.commandCode.Store(401)
	sustainRecovery(a, now, "5g_fallback")
	a.runModemRecovery(context.Background(), now)
	last, err := latestRecoveryAttempt(context.Background(), a.db)
	if err != nil || last.CommandResult != "http_401" || router.writes.Load() != 1 {
		t.Fatalf("attempt=%+v err=%v writes=%d", last, err, router.writes.Load())
	}
	_ = setRecoveryOutcome(a.db, "unverified")
	sustainRecovery(a, now.Add(5*time.Minute), "5g_fallback")
	a.runModemRecovery(context.Background(), now.Add(5*time.Minute))
	if router.writes.Load() != 1 {
		t.Fatal("failed command replayed")
	}
}

func TestRecoveryObservationAndQueuedEmail(t *testing.T) {
	a, router := recoveryTestApp(t)
	now := time.Now()
	sustainRecovery(a, now, "5g_fallback")
	a.runModemRecovery(context.Background(), now)
	router.status.Store(recovery5G)
	a.observeRecoveryNetwork(recoverySamples(true), now.Add(5*time.Minute))
	a.runModemRecovery(context.Background(), now.Add(5*time.Minute))
	last, err := latestRecoveryAttempt(context.Background(), a.db)
	if err != nil || last.Outcome != "recovered" || router.writes.Load() != 1 {
		t.Fatalf("attempt=%+v err=%v", last, err)
	}
	a.cfg.SMTPHost, a.cfg.SMTPTo = "mail.test", "recipient@example.test"
	var sent int
	a.sendMail = func(subject, body string) error {
		sent++
		if !strings.Contains(body, "5g_fallback") || !strings.Contains(body, "recovered") || !strings.Contains(body, now.UTC().Format(mailTimeLayout)) {
			t.Errorf("mail missing action evidence: %s", body)
		}
		if sent == 1 {
			return errors.New("SMTP unavailable")
		}
		return nil
	}
	a.sendDueMail(context.Background(), now.Add(5*time.Minute))
	a.sendDueMail(context.Background(), now.Add(6*time.Minute))
	if sent != 1 {
		t.Fatalf("retry cooldown ignored: %d", sent)
	}
	a.sendDueMail(context.Background(), now.Add(20*time.Minute))
	a.sendDueMail(context.Background(), now.Add(21*time.Minute))
	if sent != 2 {
		t.Fatalf("queued email sends=%d", sent)
	}
}

func TestRecoveryConcurrentTicks(t *testing.T) {
	a, router := recoveryTestApp(t)
	now := time.Now()
	sustainRecovery(a, now, "5g_fallback")
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() { defer wg.Done(); a.runModemRecovery(context.Background(), now) }()
	}
	wg.Wait()
	if router.writes.Load() != 1 {
		t.Fatalf("writes=%d", router.writes.Load())
	}
}

func TestRecoveryUISettingsAndCSRF(t *testing.T) {
	a, _ := recoveryTestApp(t)
	cookie := login(t, a)
	session, _ := a.sessions.get(cookie.Value)
	post := func(form url.Values) *httptest.ResponseRecorder {
		r := httptest.NewRequest(http.MethodPost, "/ui/modem-recovery", strings.NewReader(form.Encode()))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		r.AddCookie(cookie)
		w := httptest.NewRecorder()
		a.Handler().ServeHTTP(w, r)
		return w
	}
	if w := post(url.Values{"cooldown_minutes": {"30"}}); w.Code != http.StatusForbidden {
		t.Fatalf("CSRF accepted: %d", w.Code)
	}
	if w := post(url.Values{"csrf": {session.CSRF}, "cooldown_minutes": {"90"}}); w.Code != http.StatusBadRequest {
		t.Fatalf("bad interval accepted: %d", w.Code)
	}
	for _, minutes := range []string{"30", "60", "240", "480", "960", "1440"} {
		w := post(url.Values{"csrf": {session.CSRF}, "enabled": {"on"}, "cooldown_minutes": {minutes}})
		if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `value="`+session.CSRF+`"`) {
			t.Fatalf("save %s status=%d body=%s", minutes, w.Code, w.Body.String())
		}
	}
	settings, _ := loadRecoverySettings(context.Background(), a.db)
	if !settings.Enabled || settings.CooldownMinutes != 1440 {
		t.Fatalf("settings=%+v", settings)
	}
}

func TestRecoveryAsyncSaveErrorsAreVisibleAndPreserveDraft(t *testing.T) {
	for _, failure := range []string{"router", "storage"} {
		t.Run(failure, func(t *testing.T) {
			a, router := recoveryTestApp(t)
			ctx := context.Background()
			if err := setSetting(ctx, a.db, recoverySettingsKey, `{"enabled":false,"cooldown_minutes":240}`); err != nil {
				t.Fatal(err)
			}
			if failure == "router" {
				router.status.Store(`{"success":false}`)
			} else {
				if _, err := a.db.Exec(`CREATE TRIGGER reject_recovery_save BEFORE UPDATE ON settings WHEN OLD.key='modem_recovery' BEGIN SELECT RAISE(ABORT,'test'); END`); err != nil {
					t.Fatal(err)
				}
			}
			cookie := login(t, a)
			s, _ := a.sessions.get(cookie.Value)
			form := url.Values{"csrf": {s.CSRF}, "enabled": {"on"}, "cooldown_minutes": {"60"}}
			r := httptest.NewRequest(http.MethodPost, "/ui/modem-recovery", strings.NewReader(form.Encode()))
			r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			r.Header.Set("X-Panel-Request", "true")
			r.AddCookie(cookie)
			w := httptest.NewRecorder()
			a.Handler().ServeHTTP(w, r)
			body := w.Body.String()
			for _, text := range []string{`id="modem-recovery"`, `data-save-error`, "Changes were not saved", `name="enabled" checked`, `value="60" selected`, "Saved state: Disabled"} {
				if w.Code != http.StatusOK || !strings.Contains(body, text) {
					t.Fatalf("missing %q: status=%d body=%s", text, w.Code, body)
				}
			}
			if strings.Contains(body, "Recovery settings saved.") {
				t.Fatal("failed save claimed success")
			}
			settings, err := loadRecoverySettings(ctx, a.db)
			if err != nil || settings.Enabled || settings.CooldownMinutes != 240 {
				t.Fatalf("failed save changed stored settings: %+v %v", settings, err)
			}
		})
	}
}

func TestRecoveryFreshTrafficResetsFailureTimers(t *testing.T) {
	for _, reason := range []string{"5g_fallback", "internet_outage"} {
		t.Run(reason, func(t *testing.T) {
			a, router := recoveryTestApp(t)
			now := time.Now()
			sustainRecovery(a, now, reason)
			a.recoveryProbe = func(context.Context) []Sample {
				if reason == "5g_fallback" {
					router.status.Store(recovery5G)
				}
				return recoverySamples(true)
			}
			a.runModemRecovery(context.Background(), now)
			if router.writes.Load() != 0 {
				t.Fatal("restarted after fresh recovery")
			}
			if (reason == "5g_fallback" && !a.recovery.FallbackSince.IsZero()) || (reason == "internet_outage" && !a.recovery.OutageSince.IsZero()) {
				t.Fatalf("failure timers retained after recovery: %+v", a.recovery)
			}
		})
	}
}

func TestRecoveryInterruptedObservationSurvivesDisabledIntegration(t *testing.T) {
	a, router := recoveryTestApp(t)
	now := time.Now()
	sustainRecovery(a, now, "5g_fallback")
	a.runModemRecovery(context.Background(), now)
	if router.writes.Load() != 1 {
		t.Fatal("attempt missing")
	}
	// Simulate restart before result persistence, then remove integration and corrupt settings.
	_, _ = a.db.Exec(`UPDATE modem_recovery_attempts SET command_result='unknown'`)
	a.device = nil
	_ = setSetting(context.Background(), a.db, recoverySettingsKey, `{`)
	a.recovery = recoveryMonitor{}
	a.runModemRecovery(context.Background(), now.Add(24*time.Hour))
	last, err := latestRecoveryAttempt(context.Background(), a.db)
	if err != nil || last.CommandResult != "unknown" || last.Outcome != "unverified" || !last.ObservedAt.Equal(now.Add(24*time.Hour)) {
		t.Fatalf("attempt=%+v err=%v", last, err)
	}
	a.cfg.SMTPHost, a.cfg.SMTPTo = "mail.test", "recipient@example.test"
	var sent int
	a.sendMail = func(subject, body string) error {
		sent++
		if !strings.Contains(body, "unknown") || !strings.Contains(body, "unverified") || !strings.Contains(body, now.Add(24*time.Hour).UTC().Format(mailTimeLayout)) {
			t.Errorf("incorrect interrupted recovery mail: %s", body)
		}
		return nil
	}
	a.sendDueMail(context.Background(), now.Add(24*time.Hour))
	if sent != 1 {
		t.Fatalf("interrupted attempt was never mailed: %d", sent)
	}
}

func TestRecoveryStatusRefreshDoesNotReplaceSettingsForm(t *testing.T) {
	a, _ := recoveryTestApp(t)
	cookie := login(t, a)
	r := httptest.NewRequest(http.MethodGet, "/ui/modem-recovery?status=1", nil)
	r.AddCookie(cookie)
	w := httptest.NewRecorder()
	a.Handler().ServeHTTP(w, r)
	if w.Code != 200 || strings.Contains(w.Body.String(), "<form") || !strings.Contains(w.Body.String(), "Enabled") {
		t.Fatalf("status includes settings form: %d %s", w.Code, w.Body.String())
	}
}

func TestRecoveryModemTransitionResetsOutageDetection(t *testing.T) {
	for _, transition := range []string{"SIM", "modem", "busy", "unknown"} {
		t.Run(transition, func(t *testing.T) {
			a := newTestApp(t)
			now := time.Now()
			sustainRecovery(a, now, "internet_outage")
			s, _ := parseRecoveryModemStatus([]byte(recoveryLTE))
			var err error
			switch transition {
			case "SIM":
				s.SIM = "2"
			case "modem":
				s.ID = "1-2"
			case "busy":
				s.Safe = false
			case "unknown":
				err = errors.New("status failed")
			}
			a.observeRecoveryModem(s, err, now)
			if got := a.recoveryReason(now); got != "" {
				t.Fatalf("restarted during transition: %s", got)
			}
		})
	}
}

func TestRecoveryOutcomeDoesNotFollowDifferentSIM(t *testing.T) {
	a, router := recoveryTestApp(t)
	now := time.Now()
	sustainRecovery(a, now, "5g_fallback")
	a.runModemRecovery(context.Background(), now)
	router.status.Store(strings.Replace(recovery5G, `"active_sim":1`, `"active_sim":2`, 1))
	a.observeRecoveryNetwork(recoverySamples(true), now.Add(5*time.Minute))
	a.runModemRecovery(context.Background(), now.Add(5*time.Minute))
	last, err := latestRecoveryAttempt(context.Background(), a.db)
	if err != nil || last.Outcome != "unverified" {
		t.Fatalf("wrong SIM counted as recovered: %+v %v", last, err)
	}
}

func TestRecoveryQueuedEmailSurvivesReopenAndCleanup(t *testing.T) {
	a := newTestApp(t)
	ctx := context.Background()
	now := time.Now()
	old := dbTime(now.Add(-40 * 24 * time.Hour))
	_, err := a.db.Exec(`INSERT INTO modem_recovery_attempts(created_at, reason, command_result, outcome, observed_at) VALUES (?, '5g_fallback', 'http_403', 'not_recovered', ?)`, old, old)
	if err != nil {
		t.Fatal(err)
	}
	_, err = a.db.Exec(`INSERT INTO modem_recovery_attempts(created_at, reason, command_result, outcome, observed_at, mailed_at) VALUES (?, '5g_fallback', 'accepted', 'recovered', ?, ?)`, old, old, old)
	if err != nil {
		t.Fatal(err)
	}
	if err := cleanup(ctx, a.db, 30*24*time.Hour); err != nil {
		t.Fatal(err)
	}
	var count int
	if err := a.db.QueryRow(`SELECT COUNT(*) FROM modem_recovery_attempts`).Scan(&count); err != nil || count != 2 {
		t.Fatalf("cleanup erased unsent email or latest attempt: count=%d err=%v", count, err)
	}
	if err := a.db.Close(); err != nil {
		t.Fatal(err)
	}
	a.db, err = openDB(a.cfg.DataPath)
	if err != nil {
		t.Fatal(err)
	}
	a.cfg.SMTPHost, a.cfg.SMTPTo = "mail.test", "recipient@example.test"
	var sent int
	a.sendMail = func(subject, body string) error {
		sent++
		if !strings.Contains(body, "http_403") || !strings.Contains(body, now.Add(-40*24*time.Hour).UTC().Format(mailTimeLayout)) {
			t.Errorf("lost original failure time/result: %s", body)
		}
		return nil
	}
	a.sendDueMail(ctx, now)
	a.sendDueMail(ctx, now.Add(time.Minute))
	if sent != 1 {
		t.Fatalf("queued mail sent %d times", sent)
	}
}

func TestReadOnlySecondaryCarrierMonitoring(t *testing.T) {
	host := newTestApp(t)
	device, router := recoveryTestApp(t)
	p := installTestDevice(t, device, device.device.(*teltonikaClient).baseURL)
	p.ID = "backup"
	p.Scripts = map[string]string{"read_modem_state": p.Scripts["read_modem_state"]}
	if device.supportsRecoveryMonitoring() {
		t.Fatal("read-only primary eligible for recovery")
	}
	device.host = host
	host.devices = map[string]*App{p.ID: device}
	ctx := context.Background()
	if v := device.modemRecoveryView(ctx); !v.Visible || v.Settings.Enabled {
		t.Fatal("secondary monitoring must be available before first sample")
	}
	cookie := login(t, host)
	session, _ := host.sessions.get(cookie.Value)
	form := url.Values{"csrf": {session.CSRF}, "enabled": {"on"}, "cooldown_minutes": {"30"}}
	r := httptest.NewRequest(http.MethodPost, "/devices/backup/ui/modem-recovery", strings.NewReader(form.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.AddCookie(cookie)
	w := httptest.NewRecorder()
	host.Handler().ServeHTTP(w, r)
	if w.Code != http.StatusOK || !device.modemRecoveryView(ctx).Settings.Enabled {
		t.Fatalf("enabling read-only monitoring failed: %d", w.Code)
	}
	device.runModemRecovery(ctx, time.Now())
	v := device.modemRecoveryView(ctx)
	if v.Degradation != "5G fallback" || v.Last.ID != 0 || router.writes.Load() != 0 {
		t.Fatalf("unexpected secondary monitoring state: %+v", v)
	}
}

func TestCarrierMonitoringDoesNotAuthorizeRecoveryAfterPromotion(t *testing.T) {
	fixture, router := recoveryTestApp(t)
	backup := installTestDevice(t, fixture, fixture.device.(*teltonikaClient).baseURL)
	backup.ID = "backup"
	cfg := fixture.cfg
	cfg.Plugins = []*devicePlugin{{ID: "primary", Managed: true}, backup}
	if err := fixture.Close(); err != nil {
		t.Fatal(err)
	}
	open := func(cfg Config) *App {
		t.Helper()
		a, err := New(cfg, fixture.logger)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { a.Close() })
		return a
	}
	enable := func(a *App, path string) {
		t.Helper()
		cookie := login(t, a)
		s, _ := a.sessions.get(cookie.Value)
		form := url.Values{"csrf": {s.CSRF}, "enabled": {"on"}, "cooldown_minutes": {"30"}}
		r := httptest.NewRequest(http.MethodPost, path, strings.NewReader(form.Encode()))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		r.AddCookie(cookie)
		w := httptest.NewRecorder()
		a.Handler().ServeHTTP(w, r)
		if w.Code != http.StatusOK {
			t.Fatalf("save %s: %d", path, w.Code)
		}
	}
	ctx := context.Background()
	host := open(cfg)
	enable(host, "/devices/backup/ui/modem-recovery")
	if !host.devices["backup"].modemRecoveryView(ctx).Settings.Enabled {
		t.Fatal("monitoring not saved")
	}
	if err := host.Close(); err != nil {
		t.Fatal(err)
	}
	cfg.Plugins = cfg.Plugins[1:]
	promoted := open(cfg)
	promoted.recoveryProbe = func(context.Context) []Sample { return recoverySamples(true) }
	now := time.Now()
	sustainRecovery(promoted, now, "5g_fallback")
	promoted.runModemRecovery(ctx, now)
	view := promoted.modemRecoveryView(ctx)
	if view.Settings.Enabled || view.Last.ID != 0 || router.writes.Load() != 0 {
		t.Fatal("monitoring became restart authorization")
	}
	enable(promoted, "/ui/modem-recovery")
	sustainRecovery(promoted, now, "5g_fallback")
	promoted.runModemRecovery(ctx, now)
	if router.writes.Load() != 1 {
		t.Fatal("explicit primary restart authorization not honored")
	}
}

func TestSharedSettingsDoNotAuthorizePromotedRouterOnUpgrade(t *testing.T) {
	a, router := recoveryTestApp(t)
	p := installTestDevice(t, a, a.device.(*teltonikaClient).baseURL)
	p.ID = "backup"
	cfg := a.cfg
	cfg.Plugins = []*devicePlugin{p}
	ctx := context.Background()
	if _, err := a.db.Exec(`DELETE FROM settings WHERE key='carrier_monitoring_migrated'`); err != nil {
		t.Fatal(err)
	}
	const enabled = `{"enabled":true,"cooldown_minutes":60}`
	for _, key := range []string{recoverySettingsKey, "modem_recovery:backup"} {
		if err := setSetting(ctx, a.db, key, enabled); err != nil {
			t.Fatal(err)
		}
	}
	if err := a.Close(); err != nil {
		t.Fatal(err)
	}
	promoted, err := New(cfg, a.logger)
	if err != nil {
		t.Fatal(err)
	}
	defer promoted.Close()
	promoted.recoveryProbe = func(context.Context) []Sample { return recoverySamples(true) }
	now := time.Now()
	sustainRecovery(promoted, now, "5g_fallback")
	promoted.runModemRecovery(ctx, now)
	if v := promoted.modemRecoveryView(ctx); v.Settings.Enabled || v.Last.ID != 0 || router.writes.Load() != 0 {
		t.Fatal("upgrade authorized a restart")
	}
	for key, want := range map[string]bool{recoverySettingsKey: false, "carrier_monitoring:teltonika": true, "carrier_monitoring:backup": true, "modem_recovery:backup": false} {
		s, err := readRecoverySettings(ctx, promoted.db, key)
		if err != nil || s.Enabled != want || (want && s.CooldownMinutes != 60) {
			t.Fatalf("%s: %+v, %v", key, s, err)
		}
	}
}

func TestPrePluginDatabasePreservesRecoveryAuthorization(t *testing.T) {
	a := newTestApp(t)
	if _, err := a.db.Exec(`DROP TABLE plugin_records; DELETE FROM settings WHERE key='carrier_monitoring_migrated'; INSERT OR REPLACE INTO settings VALUES ('modem_recovery','{"enabled":true,"cooldown_minutes":60}')`); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if err := migrate(a.db); err != nil {
			t.Fatal(err)
		}
		s, err := loadRecoverySettings(context.Background(), a.db)
		if err != nil || !s.Enabled || s.CooldownMinutes != 60 {
			t.Fatalf("lost legacy authorization: %+v, %v", s, err)
		}
	}
}

func TestVersionOneRecoveryRepairRequiresFreshConsent(t *testing.T) {
	a, router := recoveryTestApp(t)
	ctx := context.Background()
	const enabled = `{"enabled":true,"cooldown_minutes":60}`
	for key, raw := range map[string]string{
		"carrier_monitoring_migrated": "1", recoverySettingsKey: enabled,
		"modem_recovery:backup": enabled, "carrier_monitoring:backup": enabled,
	} {
		if err := setSetting(ctx, a.db, key, raw); err != nil {
			t.Fatal(err)
		}
	}
	if err := migrate(a.db); err != nil {
		t.Fatal(err)
	}
	for key, want := range map[string]bool{recoverySettingsKey: false, "modem_recovery:backup": false, "carrier_monitoring:backup": true} {
		s, err := readRecoverySettings(ctx, a.db, key)
		if err != nil || s.Enabled != want || s.CooldownMinutes != 60 {
			t.Fatalf("%s: %+v, %v", key, s, err)
		}
	}
	now := time.Now()
	sustainRecovery(a, now, "5g_fallback")
	a.runModemRecovery(ctx, now)
	if router.writes.Load() != 0 || a.modemRecoveryView(ctx).Last.ID != 0 {
		t.Fatal("old grant authorized a restart")
	}
	if err := setSetting(ctx, a.db, recoverySettingsKey, enabled); err != nil {
		t.Fatal(err)
	}
	if err := migrate(a.db); err != nil {
		t.Fatal(err)
	}
	a.runModemRecovery(ctx, now)
	if router.writes.Load() != 1 {
		t.Fatal("fresh consent lost after migration reran")
	}
}

func TestRecoveryUIHiddenUntilConnected(t *testing.T) {
	a := newTestApp(t)
	if a.modemRecoveryView(context.Background()).Visible {
		t.Fatal("visible without Teltonika")
	}
	cookie := login(t, a)
	requestSettings := func() *httptest.ResponseRecorder {
		r := httptest.NewRequest(http.MethodGet, "/ui/settings", nil)
		r.AddCookie(cookie)
		w := httptest.NewRecorder()
		a.Handler().ServeHTTP(w, r)
		return w
	}
	if w := requestSettings(); w.Code != 200 || !strings.Contains(w.Body.String(), `id="modem-recovery" hidden data-source=`) || !strings.Contains(w.Body.String(), `id="maintenance-actions"`) {
		t.Fatal("unconfigured Settings must hide the recovery refresh target and retain Maintenance")
	}
	a.device = newTeltonikaClient(fixtureRouterConfig{URL: "https://example.test"})
	if a.modemRecoveryView(context.Background()).Visible {
		t.Fatal("visible before connected")
	}
	signal := -80.0
	_ = insertModemSample(context.Background(), a.db, ModemSample{CreatedAt: time.Now(), RSRP: &signal})
	if !a.modemRecoveryView(context.Background()).Visible {
		t.Fatal("hidden after connected")
	}
	s, _ := a.sessions.get(cookie.Value)
	w := requestSettings()
	if w.Code != 200 || strings.Contains(w.Body.String(), `id="modem-recovery" hidden`) || !strings.Contains(w.Body.String(), "Teltonika degradation recovery") || !strings.Contains(w.Body.String(), `name="csrf" value="`+s.CSRF+`"`) {
		t.Fatalf("settings status=%d body=%s", w.Code, w.Body.String())
	}
}
