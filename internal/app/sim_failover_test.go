package app

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"
)

func postFailover(a *App, form url.Values) *httptest.ResponseRecorder {
	form.Set("csrf", "test")
	r := httptest.NewRequest(http.MethodPost, "/ui/sim-failover", strings.NewReader(form.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r = r.WithContext(context.WithValue(r.Context(), sessionContextKey, session{CSRF: "test"}))
	w := httptest.NewRecorder()
	a.saveFailover(w, r)
	return w
}

func TestSIMFailoverTrialRollbackAndReturn(t *testing.T) {
	ctx := context.Background()
	a, router := simTestApp(t)
	form := url.Values{"main": {"1"}, "secondary": {"2"}, "outage": {"1"}, "cooldown": {"2"}, "enabled": {"on"}, "switch_back": {"on"}}
	if w := postFailover(a, form); w.Code != 404 {
		t.Fatal("unconfigured automation endpoint enabled")
	}
	installTestDevice(t, a, a.device.(*teltonikaClient).baseURL)
	if p, err := a.simPolicy(ctx); err != nil || p.Enabled {
		t.Fatal("failover enabled by default")
	}
	if w := postFailover(a, form); w.Code != 303 {
		t.Fatal(w.Code, w.Body.String())
	}
	first := time.Now().Truncate(time.Second).Add(time.Second)
	evidence := func(state string, since, now time.Time) {
		a.failoverEvidence = simNetworkEvidence{State: state, Since: since, Last: now}
	}
	tick := func(now time.Time) simEvent {
		t.Helper()
		s, err := a.device.recoveryStatus(ctx)
		if err != nil {
			t.Fatal(err)
		}
		e, err := a.pendingSIM(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if err := a.automaticSIM(ctx, now, s, true, e); err != nil {
			t.Fatal(err)
		}
		e, err = a.pendingSIM(ctx)
		if err != nil {
			t.Fatal(err)
		}
		return e
	}
	evidence("outage", first, first.Add(59*time.Second))
	if e := tick(first.Add(59 * time.Second)); e.ID != 0 {
		t.Fatal("switched before threshold")
	}
	at := first.Add(time.Minute)
	evidence("outage", first, at)
	if e := tick(at); e.Kind != "Failover" || router.active != "2" {
		t.Fatal(e)
	}
	if e := tick(at.Add(time.Second)); e.ActiveSince == 0 {
		t.Fatal("missing active observation")
	}
	evidence("healthy", at.Add(time.Second), at.Add(35*time.Second))
	if e := tick(at.Add(35 * time.Second)); e.ID != 0 {
		t.Fatal("secondary not confirmed")
	}
	at = at.Add(35*time.Second + 2*time.Minute)
	evidence("healthy", at.Add(-time.Minute), at)
	if e := tick(at.Add(-time.Second)); e.ID != 0 {
		t.Fatal("ignored cooldown")
	}
	a.cfg.SMTPHost, a.cfg.SMTPTo = "smtp.example", "test@example.invalid"
	a.mailMu.Lock() // Deliver deterministically below rather than starting the mail worker.
	defer a.mailMu.Unlock()
	trial := tick(at)
	if trial.Kind != "Return trial" || router.active != "1" {
		t.Fatal(trial)
	}
	// Reconcile the same persistent intent after loss of all in-memory monitoring state.
	a.failoverEvidence = simNetworkEvidence{}
	if err := a.reconcileSIMConfiguration(); err != nil {
		t.Fatal(err)
	}
	tick(at.Add(time.Second))
	at = at.Add(simSwitchTimeout)
	evidence("outage", at.Add(-time.Minute), at)
	rollback := tick(at)
	if rollback.Parent != trial.ID || rollback.Kind != "Rollback" || router.active != "2" {
		t.Fatal(rollback)
	}
	tick(at.Add(time.Second))
	evidence("healthy", at.Add(time.Second), at.Add(35*time.Second))
	tick(at.Add(35 * time.Second))
	a.cfg.SMTPHost = ""
	at = at.Add(35*time.Second + 2*time.Minute)
	evidence("healthy", at.Add(-time.Minute), at)
	tick(at)
	tick(at.Add(time.Second))
	evidence("healthy", at.Add(time.Second), at.Add(35*time.Second))
	if e := tick(at.Add(35 * time.Second)); e.ID != 0 || router.active != "1" || router.primary != "1" || router.defaults != 0 || router.switches != 4 {
		t.Fatalf("pending=%+v router=%+v", e, router)
	}

	// Retry an undelivered rollback summary and acknowledge only successful SMTP submission.
	var sent []string
	a.sendMail = func(_, body string) error {
		sent = append(sent, body)
		if len(sent) == 1 {
			return errors.New("offline")
		}
		return nil
	}
	a.sendSIMMail(ctx, at)
	a.sendSIMMail(ctx, at)
	at = at.Add(time.Duration(mailRetrySecs+1) * time.Second)
	a.sendSIMMail(ctx, at)
	a.sendSIMMail(ctx, at)
	if len(sent) != 2 || !strings.Contains(sent[1], "Return trial at") || !strings.Contains(sent[1], "Rollback") {
		t.Fatal(sent)
	}
}

func TestSIMFailoverManualPauseAndReplacement(t *testing.T) {
	a, _ := simTestApp(t)
	p := installTestDevice(t, a, a.device.(*teltonikaClient).baseURL)
	ctx := context.Background()
	form := url.Values{"main": {"1"}, "secondary": {"2"}, "enabled": {"on"}, "outage": {"1"}, "cooldown": {"1"}}
	if w := postFailover(a, form); w.Code != 303 {
		t.Fatal(w.Code, w.Body.String())
	}
	if err := a.startSIMSwitch(ctx, "2"); err != nil {
		t.Fatal(err)
	}
	policy, err := a.simPolicy(ctx)
	if err != nil || !policy.Paused || policy.SwitchBack {
		t.Fatal(policy, err)
	}
	a.pollSIMStatus(ctx, time.Now())
	a.pollSIMStatus(ctx, time.Now())
	w := httptest.NewRecorder()
	a.simHistory(w, httptest.NewRequest("GET", "/ui/sim-history", nil))
	if !strings.Contains(w.Body.String(), "Manual") || !strings.Contains(w.Body.String(), "active and default") {
		t.Fatal(w.Body.String())
	}
	form.Set("resume", "on")
	if w := postFailover(a, form); w.Code != 303 {
		t.Fatal(w.Code, w.Body.String())
	}
	p.env = append(p.env, "STORMWARDEN_PLUGIN_TARGET_URL=https://replacement.example")
	if err := a.reconcileSIMConfiguration(); err != nil {
		t.Fatal(err)
	}
	if policy, err = a.simPolicy(ctx); err != nil || policy.Enabled {
		t.Fatal("replacement inherited authorization", err)
	}
}

func TestSIMFailoverEvidence(t *testing.T) {
	a, _ := simTestApp(t)
	installTestDevice(t, a, a.device.(*teltonikaClient).baseURL)
	now := time.Now()
	samples := []Sample{{ProbeType: "http", Target: "http", Success: true}}
	for _, c := range a.cfg.tcpControls() {
		samples = append(samples, Sample{ProbeType: "tcp", Target: tcpSampleTarget(c.Name), Success: true, DurationMS: 1200})
	}
	a.observeSIMNetwork(samples, now)
	if a.failoverEvidence.State != "degraded" {
		t.Fatal(a.failoverEvidence)
	}
	a.observeSIMNetwork(samples[:1], now.Add(time.Second))
	if a.failoverEvidence.State == "degraded" {
		t.Fatal("single target triggered poor quality")
	}
	samples[0].Success = false
	for i := range samples {
		samples[i].Success = false
	}
	a.observeSIMNetwork(samples, now.Add(time.Minute))
	if a.failoverEvidence.State != "outage" {
		t.Fatal(a.failoverEvidence)
	}
	now = now.Add(10 * time.Minute)
	a.observeSIMNetwork(samples, now)
	if a.failoverEvidence.Since != now {
		t.Fatal("missing cycles counted as sustained outage")
	}
}

func TestSIMFailoverGuards(t *testing.T) {
	ctx := context.Background()
	a, router := simTestApp(t)
	p := installTestDevice(t, a, a.device.(*teltonikaClient).baseURL)
	form := url.Values{"main": {"1"}, "secondary": {"1"}, "enabled": {"on"}, "outage": {"1"}, "cooldown": {"1"}}
	if w := postFailover(a, form); w.Code != 400 {
		t.Fatal("same main and secondary accepted")
	}
	form.Set("secondary", "2")
	if w := postFailover(a, form); w.Code != 303 {
		t.Fatal(w.Code, w.Body.String())
	}
	status, err := a.device.recoveryStatus(ctx)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().Add(10 * time.Minute)
	a.failoverEvidence = simNetworkEvidence{State: "degraded", Since: now.Add(-3 * time.Minute), Last: now}
	if err := a.automaticSIM(ctx, now, status, true, simEvent{}); err != nil || router.switches != 0 {
		t.Fatal("poor quality triggered without opt-in", err)
	}
	form.Set("quality", "on")
	if w := postFailover(a, form); w.Code != 303 {
		t.Fatal(w.Code, w.Body.String())
	}
	if err := a.automaticSIM(ctx, now, status, true, simEvent{}); err != nil || router.switches != 1 {
		t.Fatal("degradation did not trigger with opt-in", err)
	}
	e, err := a.pendingSIM(ctx)
	if err != nil || e.Kind != "Failover" {
		t.Fatal(e, err)
	}
	// No network recovery: record the active slot accurately without claiming internet service.
	status.SIM = "2"
	if err := a.automaticSIM(ctx, now.Add(time.Second), status, true, e); err != nil {
		t.Fatal(err)
	}
	e, _ = a.pendingSIM(ctx)
	now = now.Add(simSwitchTimeout + time.Second)
	if err := a.automaticSIM(ctx, now, status, true, e); err != nil {
		t.Fatal(err)
	}
	e, err = scanSIMEvent(a.db.QueryRowContext(ctx, `SELECT `+simEventCols+` FROM sim_switches WHERE id=?`, e.ID))
	if err != nil || !strings.Contains(e.Outcome, "internet recovery not verified") {
		t.Fatal(e, err)
	}
	now = now.Add(time.Hour)
	a.failoverEvidence = simNetworkEvidence{State: "healthy", Since: now.Add(-time.Minute), Last: now}
	if err := a.automaticSIM(ctx, now, status, true, simEvent{}); err != nil || router.switches != 1 {
		t.Fatal("return trial while switch-back disabled", err)
	}
	status.HardwareID = "replacement"
	if err := a.automaticSIM(ctx, now, status, true, simEvent{}); err != nil {
		t.Fatal(err)
	}
	policy, err := a.simPolicy(ctx)
	if err != nil || policy.Enabled {
		t.Fatal("replacement modem inherited policy", err)
	}
	delete(p.Scripts, "activate_sim")
	if a.canFailover() || a.failoverView(ctx) != nil {
		t.Fatal("missing capability still exposes automation")
	}
}

func TestManualPendingSIMAfterRestart(t *testing.T) {
	a, router := simTestApp(t)
	installTestDevice(t, a, a.device.(*teltonikaClient).baseURL)
	ctx := context.Background()
	router.delayActivation = true
	if err := a.startSIMSwitch(ctx, "2"); err != nil {
		t.Fatal(err)
	}
	e, err := a.pendingSIM(ctx)
	if err != nil || e.ID == 0 {
		t.Fatal(e, err)
	}
	reopened, err := New(a.cfg, a.logger)
	if err != nil {
		t.Fatal(err)
	}
	defer reopened.Close()
	reopened.pollSIMStatus(ctx, time.Unix(e.Started, 0).Add(simSwitchTimeout+time.Second))
	e, err = scanSIMEvent(a.db.QueryRowContext(ctx, `SELECT `+simEventCols+` FROM sim_switches WHERE id=?`, e.ID))
	if err != nil || e.Finished == 0 || !strings.Contains(e.Outcome, "not be confirmed") || router.switches != 1 || router.defaults != 0 {
		t.Fatal(e, err)
	}
}
