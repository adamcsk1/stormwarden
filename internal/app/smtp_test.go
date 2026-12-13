package app

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"net/textproto"
	"net/url"
	"strings"
	"testing"
	"time"
)

func queuedRecoveryMailApp(t *testing.T) (*App, time.Time) {
	t.Helper()
	a := newTestApp(t)
	now := time.Now()
	_, err := a.db.Exec(`INSERT INTO modem_recovery_attempts(created_at, reason, command_result, outcome, observed_at) VALUES (?, '5g_fallback', 'accepted', 'recovered', ?)`, dbTime(now.Add(-10*time.Minute)), dbTime(now.Add(-5*time.Minute)))
	if err != nil {
		t.Fatal(err)
	}
	a.cfg.SMTPHost, a.cfg.SMTPTo = "smtp.example", "ops@example.test"
	return a, now
}

func TestIncidentDeliveryDeadlineDoesNotConsumeRecoveryBudget(t *testing.T) {
	a, now := queuedRecoveryMailApp(t)
	if err := openIncident(context.Background(), a.db, Sample{ProbeType: "aggregate", Target: "local_dns", Severity: Error, Message: "test DNS failure"}); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	incidentSent, recoverySent := 0, 0
	a.sendMail = func(subject, body string) error {
		if strings.Contains(subject, "connection recovery") {
			recoverySent++
		} else {
			incidentSent++
			// Simulate a successful slow incident send exhausting its caller's deadline.
			cancel()
		}
		return nil
	}
	a.sendDueMail(ctx, now)
	state, err := loadMailState(context.Background(), a.db)
	if err != nil || state.Issues["local_dns"].Sent != 1 {
		t.Fatalf("incident delivery not acknowledged: %+v %v", state, err)
	}
	var mailed string
	if err := a.db.QueryRow(`SELECT mailed_at FROM modem_recovery_attempts`).Scan(&mailed); err != nil || mailed == "" {
		t.Fatalf("recovery mail not acknowledged: %q %v", mailed, err)
	}
	a.sendDueMail(context.Background(), now.Add(time.Minute))
	if incidentSent != 1 || recoverySent != 1 {
		t.Fatalf("incident sends=%d recovery sends=%d", incidentSent, recoverySent)
	}
}

func TestRecoveryDeliveryAcknowledgedAfterCallerDeadline(t *testing.T) {
	a, now := queuedRecoveryMailApp(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	sent := 0
	a.sendMail = func(subject, body string) error { sent++; cancel(); return nil }
	a.sendRecoveryMail(ctx, now)
	var mailed string
	if err := a.db.QueryRow(`SELECT mailed_at FROM modem_recovery_attempts`).Scan(&mailed); err != nil || mailed == "" {
		t.Fatalf("delivered email left queued: %q %v", mailed, err)
	}
	a.sendRecoveryMail(context.Background(), now.Add(16*time.Minute))
	if sent != 1 {
		t.Fatalf("delivered email retried: %d sends", sent)
	}
}

func TestSMTPHonorsCancellationAndDeadline(t *testing.T) {
	for _, mode := range []string{"cancel", "deadline"} {
		t.Run(mode, func(t *testing.T) {
			listener, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer listener.Close()
			ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
			defer cancel()
			accepted := make(chan net.Conn, 1)
			go func() { conn, _ := listener.Accept(); accepted <- conn }()
			result := make(chan error, 1)
			go func() {
				result <- sendSMTP(ctx, Config{SMTPHost: "127.0.0.1", SMTPPort: listener.Addr().(*net.TCPAddr).Port, SMTPTo: "ops@example.test"}, "test", "test")
			}()
			select {
			case conn := <-accepted:
				if conn == nil {
					t.Fatal("SMTP connection failed")
				}
				defer conn.Close()
			case <-time.After(time.Second):
				t.Fatal("SMTP never connected")
			}
			if mode == "cancel" {
				cancel()
			}
			select {
			case err := <-result:
				if err == nil {
					t.Fatal("SMTP succeeded without a server greeting")
				}
			case <-time.After(time.Second):
				t.Fatal("SMTP ignored cancellation or deadline")
			}
		})
	}
}

func TestSyncMailStateCadence(t *testing.T) {
	current := map[string]mailIssue{"local_dns": {Summary: "Pi-hole failed"}}
	t0 := int64(1_000_000)
	due, state := syncMailState(current, mailState{}, t0)
	if len(due) != 1 || due[0] != "local_dns" {
		t.Fatalf("first seen due=%v", due)
	}
	markMailSent(&state, due, t0)

	due, state = syncMailState(current, state, t0+3600)
	if len(due) != 0 {
		t.Fatalf("hour later due=%v", due)
	}

	due, state = syncMailState(current, state, t0+8*3600)
	if len(due) != 1 {
		t.Fatalf("shot 2 due=%v", due)
	}
	markMailSent(&state, due, t0+8*3600)

	due, state = syncMailState(current, state, t0+8*3600+3600)
	if len(due) != 0 {
		t.Fatalf("hour after shot 2 due=%v", due)
	}

	t3 := t0 + 12*3600
	due, state = syncMailState(current, state, t3)
	if len(due) != 1 {
		t.Fatalf("shot 3 due=%v", due)
	}
	markMailSent(&state, due, t3)

	due, state = syncMailState(current, state, t3+3600)
	if len(due) != 0 {
		t.Fatalf("hour after shot 3 due=%v", due)
	}

	due, state = syncMailState(current, state, t3+24*3600)
	if len(due) != 1 {
		t.Fatalf("daily due=%v", due)
	}
	markMailSent(&state, due, t3+24*3600)

	due, state = syncMailState(map[string]mailIssue{}, state, t3+25*3600)
	if len(due) != 0 || len(state.Issues) != 0 {
		t.Fatalf("cleared due=%v issues=%v", due, state.Issues)
	}

	due, _ = syncMailState(current, state, t3+26*3600)
	if len(due) != 1 {
		t.Fatalf("reopened due=%v", due)
	}
}

func TestSyncMailStateKeepsUnsentAfterClear(t *testing.T) {
	t0 := int64(1_700_000_000)
	current := map[string]mailIssue{"internet_outage": {Summary: "WAN down", StartedAt: t0}}
	due, state := syncMailState(current, mailState{}, t0)
	if len(due) != 1 {
		t.Fatalf("due=%v", due)
	}
	markMailAttempt(&state, due, t0)

	due, state = syncMailState(map[string]mailIssue{}, state, t0+60)
	if len(due) != 1 || len(state.Issues) != 1 || state.Issues["internet_outage"].Summary != "WAN down" {
		t.Fatalf("dropped unsent due=%v issues=%v", due, state.Issues)
	}

	due, state = syncMailState(map[string]mailIssue{"internet_outage": {Summary: "WAN down", StartedAt: t0 + 120}}, state, t0+120)
	rec := state.Issues["internet_outage"]
	if len(due) != 1 || rec.Sent != 0 || len(rec.Times) != 2 {
		t.Fatalf("flap due=%v rec=%+v", due, rec)
	}
}

func TestMarkMailSentSkipsPassedCadence(t *testing.T) {
	t0 := int64(1_700_000_000)
	state := mailState{Issues: map[string]mailShot{"internet_outage": {FirstSeen: t0, Summary: "WAN down"}}}
	markMailSent(&state, []string{"internet_outage"}, t0+10*3600)
	rec := state.Issues["internet_outage"]
	if rec.Sent < 2 {
		t.Fatalf("did not skip passed shot: %+v", rec)
	}
	due, _ := syncMailState(map[string]mailIssue{"internet_outage": {Summary: "WAN down", StartedAt: t0}}, state, t0+10*3600+60)
	if len(due) != 0 {
		t.Fatalf("immediate extra mail due=%v rec=%+v", due, rec)
	}
}

func TestFormatMailDelayedProblemTime(t *testing.T) {
	state := mailState{Issues: map[string]mailShot{
		"internet_outage": {FirstSeen: 100, Summary: "WAN down", Times: []int64{100, 250}},
		"local_dns":       {FirstSeen: 100, Summary: "down"},
	}}
	live := formatMail("host", time.Unix(100, 0).UTC(), state, []string{"local_dns"}, nil)
	if strings.Contains(live, "Problem time") || !strings.Contains(live, "local_dns: down") {
		t.Fatalf("live body=%s", live)
	}
	one := formatMail("host", time.Unix(200, 0).UTC(), state, []string{"internet_outage"}, []string{"internet_outage"})
	if !strings.Contains(one, "Problem time was 1970-01-01 00:01:40 UTC.") || !strings.Contains(one, "Happened:") || !strings.Contains(one, "1970-01-01 00:04:10 UTC") {
		t.Fatalf("delayed body=%s", one)
	}
	many := formatMail("host", time.Unix(200, 0).UTC(), state, []string{"internet_outage", "local_dns"}, []string{"internet_outage", "local_dns"})
	if !strings.Contains(many, "Problem times:") || !strings.Contains(many, "internet_outage: 1970-01-01 00:01:40 UTC, 1970-01-01 00:04:10 UTC") || !strings.Contains(many, "local_dns: 1970-01-01 00:01:40 UTC") {
		t.Fatalf("multi body=%s", many)
	}
	mixed := formatMail("host", time.Unix(200, 0).UTC(), state, []string{"internet_outage", "local_dns"}, []string{"internet_outage"})
	if strings.Contains(mixed, "Problem time was") || !strings.Contains(mixed, "Problem times:") || !strings.Contains(mixed, "internet_outage: 1970-01-01 00:01:40 UTC, 1970-01-01 00:04:10 UTC") {
		t.Fatalf("mixed body=%s", mixed)
	}
}

func TestFilterMailRetryAfterFail(t *testing.T) {
	now := int64(1_000_000)
	state := mailState{Issues: map[string]mailShot{"local_dns": {FirstSeen: now, LastAttempt: now}}}
	due := filterMailRetry([]string{"local_dns"}, state, now+60)
	if len(due) != 0 {
		t.Fatalf("retry too soon: %v", due)
	}
	due = filterMailRetry([]string{"local_dns"}, state, now+mailRetrySecs)
	if len(due) != 1 {
		t.Fatalf("retry after cooldown: %v", due)
	}
}

func TestMailKeyFilters(t *testing.T) {
	if key := mailKey(Incident{Severity: Error, Category: "local_dns"}); key != "local_dns" {
		t.Fatalf("local_dns=%q", key)
	}
	if key := mailKey(Incident{Severity: Warning, Category: "local_dns"}); key != "" {
		t.Fatalf("warning mailed: %q", key)
	}
	if key := mailKey(Incident{Severity: Error, Category: "gateway_or_router"}); key != "" {
		t.Fatalf("gateway mailed: %q", key)
	}
	evidence, _ := json.Marshal(incidentEvidenceDoc{Classification: "dns_resolution_failure"})
	if key := mailKey(Incident{Severity: Error, Category: "tcp_connect", Evidence: string(evidence)}); key != "dns_resolution_failure" {
		t.Fatalf("diagnosis key=%q", key)
	}
	if key := mailKey(Incident{Severity: Error, Category: "slow_ttfb"}); key != "" {
		t.Fatalf("http mailed: %q", key)
	}
}

func TestSendDueMailAndFailDoesNotAdvance(t *testing.T) {
	a := newTestApp(t)
	ctx := context.Background()
	now := time.Unix(1_000_000, 0).UTC()
	issue := Sample{ProbeType: "aggregate", Target: "local_dns", Severity: Error, Message: "Pi-hole failed"}
	a.updateIncident(ctx, issue)
	a.updateIncident(ctx, issue)
	a.cfg.SMTPHost = "smtp.example"
	a.cfg.SMTPTo = "ops@example"

	var sent int
	a.sendMail = func(subject, body string) error {
		sent++
		if !strings.Contains(subject, "1 issue") || !strings.Contains(body, "local_dns") {
			t.Fatalf("mail subject=%q body=%q", subject, body)
		}
		return errors.New("dial tcp: i/o timeout")
	}
	a.sendDueMail(ctx, now)
	if sent != 1 {
		t.Fatalf("sends=%d", sent)
	}
	state, err := loadMailState(ctx, a.db)
	if err != nil {
		t.Fatal(err)
	}
	rec := state.Issues["local_dns"]
	if rec.Sent != 0 || rec.LastAttempt != now.Unix() {
		t.Fatalf("fail advanced shots: %+v", rec)
	}

	a.sendDueMail(ctx, now.Add(time.Minute))
	if sent != 1 {
		t.Fatalf("retried inside cooldown sends=%d", sent)
	}

	a.sendMail = func(subject, body string) error {
		sent++
		return nil
	}
	a.sendDueMail(ctx, now.Add(15*time.Minute))
	if sent != 2 {
		t.Fatalf("success after cooldown sends=%d", sent)
	}
	state, err = loadMailState(ctx, a.db)
	if err != nil {
		t.Fatal(err)
	}
	rec = state.Issues["local_dns"]
	if rec.Sent != 1 {
		t.Fatalf("success did not count: %+v", rec)
	}

	a.sendDueMail(ctx, now.Add(16*time.Minute))
	if sent != 2 {
		t.Fatalf("duplicate first shot sends=%d", sent)
	}
}

func TestSendDueMailQueuedAfterClear(t *testing.T) {
	a := newTestApp(t)
	ctx := context.Background()
	now := time.Unix(1_700_000_000, 0).UTC()
	issue := Sample{ProbeType: "aggregate", Target: "internet_outage", Severity: Error, Message: "WAN down"}
	a.updateIncident(ctx, issue)
	a.updateIncident(ctx, issue)
	a.cfg.SMTPHost = "smtp.example"
	a.cfg.SMTPTo = "ops@example"

	a.sendMail = func(subject, body string) error {
		return errors.New("dial tcp: i/o timeout")
	}
	a.sendDueMail(ctx, now)

	active, err := activeIncidents(ctx, a.db)
	if err != nil || len(active) != 1 {
		t.Fatalf("active=%d err=%v", len(active), err)
	}
	started := active[0].StartedAt.UTC().Format(mailTimeLayout)
	if err := closeIncident(ctx, a.db, active[0].ID); err != nil {
		t.Fatal(err)
	}

	var bodies []string
	a.sendMail = func(subject, body string) error {
		bodies = append(bodies, body)
		return nil
	}
	a.sendDueMail(ctx, now.Add(time.Minute))
	if len(bodies) != 0 {
		t.Fatalf("sent inside cooldown: %d", len(bodies))
	}
	a.sendDueMail(ctx, now.Add(time.Duration(mailRetrySecs)*time.Second))
	if len(bodies) != 1 || !strings.Contains(bodies[0], "Problem time was "+started+".") || !strings.Contains(bodies[0], "internet_outage: WAN down") {
		t.Fatalf("bodies=%v", bodies)
	}
	state, err := loadMailState(ctx, a.db)
	if err != nil || len(state.Issues) != 0 {
		t.Fatalf("queued shot kept after send: %+v err=%v", state.Issues, err)
	}
	a.sendDueMail(ctx, now.Add(time.Duration(mailRetrySecs)*time.Second+time.Minute))
	if len(bodies) != 1 {
		t.Fatalf("duplicate sends=%d", len(bodies))
	}

	if err := openIncident(ctx, a.db, issue); err != nil {
		t.Fatal(err)
	}
	a.sendDueMail(ctx, now.Add(time.Duration(mailRetrySecs)*time.Second+2*time.Minute))
	if len(bodies) != 2 || strings.Contains(bodies[1], "Problem time was") {
		t.Fatalf("reopen bodies=%v", bodies)
	}
}

func TestSendDueMailDisabledAndUnlisted(t *testing.T) {
	a := newTestApp(t)
	ctx := context.Background()
	sent := 0
	a.sendMail = func(subject, body string) error {
		sent++
		return nil
	}
	warn := Sample{ProbeType: "aggregate", Target: "slow_ttfb", Severity: Warning, Message: "slow"}
	a.updateIncident(ctx, warn)
	a.updateIncident(ctx, warn)
	a.cfg.SMTPHost = "smtp.example"
	a.cfg.SMTPTo = "ops@example"
	a.sendDueMail(ctx, time.Now())
	if sent != 0 {
		t.Fatal("unlisted category mailed")
	}

	a.cfg.SMTPHost, a.cfg.SMTPTo = "", ""
	issue := Sample{ProbeType: "aggregate", Target: "local_dns", Severity: Error, Message: "down"}
	a.updateIncident(ctx, issue)
	a.updateIncident(ctx, issue)
	a.sendDueMail(ctx, time.Now())
	if sent != 0 {
		t.Fatal("disabled SMTP mailed")
	}
}

func TestLoadConfigSMTP(t *testing.T) {
	t.Setenv("APP_PASSWORD", "test-password")
	t.Setenv("SMTP_HOST", "smtp.example")
	t.Setenv("SMTP_TO", "")
	if _, err := LoadConfig(); err == nil {
		t.Fatal("partial SMTP accepted")
	}
	t.Setenv("SMTP_TO", "ops@example, other@example")
	t.Setenv("SMTP_PORT", "587")
	t.Setenv("SMTP_STARTTLS", "1")
	t.Setenv("SMTP_SSL", "0")
	cfg, err := LoadConfig()
	if err != nil {
		t.Fatal(err)
	}
	if !cfg.smtpEnabled() || cfg.SMTPPort != 587 || !cfg.SMTPStartTLS || cfg.SMTPSSL || len(smtpRecipients(cfg.SMTPTo)) != 2 {
		t.Fatalf("cfg=%+v", cfg)
	}
	t.Setenv("SMTP_PORT", "65536")
	if _, err := LoadConfig(); err == nil {
		t.Fatal("bad SMTP_PORT accepted")
	}
}

func TestRadioMailKeepsInstanceIdentity(t *testing.T) {
	issues := collectMailIssues([]Incident{
		{Category: "radio_poor", Severity: Error},
		{Category: "radio_poor:backup", Severity: Error},
		{Category: "radio_poor:third", Severity: Warning},
	})
	if len(issues) != 2 {
		t.Fatal(issues)
	}
	for _, key := range []string{"radio_poor", "radio_poor:backup"} {
		if _, ok := issues[key]; !ok {
			t.Fatal("missing alert", key)
		}
	}
}

func TestSMTPHealthUnconfigured(t *testing.T) {
	a := newTestApp(t)
	cookie := login(t, a)
	request := httptest.NewRequest(http.MethodGet, "/ui/settings", nil)
	request.AddCookie(cookie)
	result := httptest.NewRecorder()
	a.Handler().ServeHTTP(result, request)
	body := result.Body.String()
	if result.Code != http.StatusOK || !strings.Contains(body, ">SMTP<") || !strings.Contains(body, "SMTP_HOST") || !strings.Contains(body, "action=\"/ui/smtp-health\"") || !strings.Contains(body, "disabled") {
		t.Fatalf("unconfigured smtp health status=%d body=%s", result.Code, body)
	}
}

func TestSMTPHealthRequiresCSRF(t *testing.T) {
	a := newTestApp(t)
	a.cfg.SMTPHost, a.cfg.SMTPTo = "smtp.example", "ops@example"
	cookie := login(t, a)
	request := httptest.NewRequest(http.MethodPost, "/ui/smtp-health", nil)
	request.AddCookie(cookie)
	result := httptest.NewRecorder()
	a.Handler().ServeHTTP(result, request)
	if result.Code != http.StatusForbidden {
		t.Fatalf("CSRF status=%d", result.Code)
	}
}

func TestDigestSettings(t *testing.T) {
	a := newTestApp(t)
	h := a.Handler()
	cookie := login(t, a)
	s, _ := a.sessions.get(cookie.Value)
	post := func(mode, csrf string) int {
		form := url.Values{"cadence": {mode}, "csrf": {csrf}}
		return sessionRequest(h, "POST", "/ui/settings/digests", form.Encode(), cookie).Code
	}
	page := func() string {
		t.Helper()
		w := sessionRequest(h, "GET", "/ui/settings", "", cookie)
		if w.Code != http.StatusOK {
			t.Fatal(w.Code)
		}
		return w.Body.String()
	}
	if strings.Contains(page(), `id="digest-settings"`) || post("off", s.CSRF) != http.StatusNotFound {
		t.Fatal("digest settings exposed without SMTP")
	}
	a.cfg.SMTPHost, a.cfg.SMTPTo = "smtp.example", "ops@example"
	if !strings.Contains(page(), `value="both" selected`) {
		t.Fatal("both digests should default on")
	}
	for _, name := range []string{"incidents", "recovery", "sim"} {
		if !strings.Contains(page(), `name="`+name+`" checked`) {
			t.Fatal("missing default", name)
		}
	}
	form := url.Values{"csrf": {s.CSRF}, "email_preferences": {"1"}, "incidents": {"on"}, "cadence": {"weekly"}}
	if w := sessionRequest(h, "POST", "/ui/settings/digests", form.Encode(), cookie); w.Code != http.StatusOK {
		t.Fatal(w.Code, w.Body.String())
	}
	if post("off", "") != http.StatusForbidden || post("daily", s.CSRF) != http.StatusBadRequest {
		t.Fatal("accepted invalid request")
	}
	for _, mode := range []string{"weekly", "monthly", "both", "off"} {
		if post(mode, s.CSRF) != http.StatusOK || !strings.Contains(page(), `value="`+mode+`" selected`) {
			t.Fatal("did not save", mode)
		}
	}
	if err := migrate(a.db); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(page(), `value="off" selected`) {
		t.Fatal("startup reset saved preference")
	}
	body := page()
	if !strings.Contains(body, `name="incidents" checked`) || strings.Contains(body, `name="recovery" checked`) || strings.Contains(body, `name="sim" checked`) {
		t.Fatal("lost saved notification choices")
	}
	a.sendMail = func(subject, body string) error { t.Fatal("disabled digest sent"); return nil }
	a.sendDigests(context.Background(), time.Date(2027, 11, 1, 8, 0, 0, 0, time.UTC))
}

func TestMuteWinsBeforeNotificationClaim(t *testing.T) {
	for _, kind := range []string{"recovery", "sim"} {
		t.Run(kind, func(t *testing.T) {
			a, now := queuedRecoveryMailApp(t)
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			if _, err := a.db.Exec(`INSERT INTO sim_switches(source,binding,modem,started,previous,target,kind,reason,finished,mail) VALUES('wan','binding','modem',1,'1','2','Manual','test',2,1)`); err != nil {
				t.Fatal(err)
			}
			mute, err := a.db.BeginTx(ctx, nil)
			if err != nil {
				t.Fatal(err)
			}
			defer mute.Rollback()
			for _, q := range []string{`UPDATE email_preferences SET recovery=0, sim=0`, `UPDATE modem_recovery_attempts SET mail_suppressed=1`, `UPDATE sim_switches SET mail=0`} {
				if _, err := mute.ExecContext(ctx, q); err != nil {
					t.Fatal(err)
				}
			}
			// A separate WAL reader can still see the queued event, but cannot
			// acquire the write lock for its claim until this mute commits.
			sent := false
			a.sendMail = func(_, _ string) error { sent = true; return nil }
			done := make(chan struct{})
			go func() {
				defer close(done)
				if kind == "sim" {
					a.sendSIMMail(ctx, now)
				} else {
					a.sendRecoveryMail(ctx, now)
				}
			}()
			for a.db.Stats().InUse < 2 {
				select {
				case <-ctx.Done():
					t.Fatal("worker did not attempt claim")
				case <-done:
					t.Fatal("worker returned before mute committed")
				case <-time.After(time.Millisecond):
				}
			}
			if err := mute.Commit(); err != nil {
				t.Fatal(err)
			}
			<-done
			if sent {
				t.Fatal("sent a notification after mute won the claim")
			}
		})
	}
}

func TestEmailNotificationDelivery(t *testing.T) {
	ctx := context.Background()
	for _, tc := range []struct {
		name                     string
		incidents, recovery, sim bool
		subject                  string
	}{
		{"incident", true, false, false, "issue(s)"}, {"recovery", false, true, false, "connection recovery"}, {"sim", false, false, true, "SIM Manual"}, {"all off", false, false, false, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a, now := queuedRecoveryMailApp(t)
			if err := openIncident(ctx, a.db, Sample{ProbeType: "aggregate", Target: "local_dns", Severity: Error}); err != nil {
				t.Fatal(err)
			}
			if _, err := a.db.Exec(`INSERT INTO sim_switches(source,binding,modem,started,previous,target,kind,reason,finished,mail) VALUES('wan','binding','modem',1,'1','2','Manual','test',2,1)`); err != nil {
				t.Fatal(err)
			}
			var sent []string
			a.sendMail = func(subject, _ string) error { sent = append(sent, subject); return errors.New("offline") }
			a.sendDueMail(ctx, now)
			if len(sent) != 3 {
				t.Fatal("expected a failed send of each type", sent)
			}
			if err := a.saveEmailPreferences(ctx, emailPreferences{Digest: "off", Incidents: tc.incidents, Recovery: tc.recovery, SIM: tc.sim}); err != nil {
				t.Fatal(err)
			}
			db, err := openDB(a.cfg.DataPath)
			if err != nil {
				t.Fatal(err)
			}
			defer db.Close()
			worker := &App{db: db, cfg: a.cfg, logger: a.logger}
			sent = nil
			worker.sendMail = func(subject, _ string) error { sent = append(sent, subject); return nil }
			worker.sendDueMail(ctx, now.Add(time.Hour))
			if tc.subject != "" {
				if len(sent) != 1 || !strings.Contains(sent[0], tc.subject) {
					t.Fatal(sent)
				}
				return
			}
			if len(sent) != 0 {
				t.Fatal(sent)
			}
			if err := worker.sendTestMail(); err != nil || len(sent) != 1 || !strings.Contains(sent[0], "test email") {
				t.Fatal(sent, err)
			}
			sent = nil
			if err := worker.saveEmailPreferences(ctx, emailPreferences{Digest: "off", Incidents: true, Recovery: true, SIM: true}); err != nil {
				t.Fatal(err)
			}
			worker.sendDueMail(ctx, now.Add(2*time.Hour))
			if len(sent) != 1 || !strings.Contains(sent[0], "issue(s)") {
				t.Fatal("expected only the still-open incident", sent)
			}
		})
	}
}

func TestNotificationUpgradeAndMutedOutcomes(t *testing.T) {
	a, now := queuedRecoveryMailApp(t)
	ctx := context.Background()
	// Simulate the digest-only installation's saved frequency.
	if _, err := a.db.Exec(`DROP TABLE email_preferences; UPDATE settings SET value='monthly' WHERE key='mail_digest'`); err != nil {
		t.Fatal(err)
	}
	if err := migrate(a.db); err != nil {
		t.Fatal(err)
	}
	var p emailPreferences
	if err := a.loadEmailPreferences(ctx, &p); err != nil || p != (emailPreferences{Digest: "monthly", Incidents: true, Recovery: true, SIM: true}) {
		t.Fatal(p, err)
	}
	if err := a.saveEmailPreferences(ctx, emailPreferences{Digest: "monthly"}); err != nil {
		t.Fatal(err)
	}
	if _, err := a.db.Exec(`INSERT INTO modem_recovery_attempts(source,created_at,reason) VALUES('removed',?,'internet_outage')`, dbTime(now.Add(-time.Hour))); err != nil {
		t.Fatal(err)
	}
	result, err := a.db.Exec(`INSERT INTO sim_switches(source,binding,modem,started,previous,target,kind,reason) VALUES('wan','binding','modem',1,'1','2','Manual','test')`)
	if err != nil {
		t.Fatal(err)
	}
	id, err := result.LastInsertId()
	if err != nil {
		t.Fatal(err)
	}
	// Drive the delivery pass explicitly rather than starting a background worker.
	a.mailMu.Lock()
	defer a.mailMu.Unlock()
	if err := a.finishSIM(ctx, id, "internet_confirmed", simInternetConfirmed, now); err != nil {
		t.Fatal(err)
	}
	a.runModemRecovery(ctx, now)
	var outcome string
	if err := a.db.QueryRow(`SELECT outcome FROM modem_recovery_attempts WHERE source='removed'`).Scan(&outcome); err != nil || outcome != "unverified" {
		t.Fatal(outcome, err)
	}
	if err := a.saveEmailPreferences(ctx, p); err != nil {
		t.Fatal(err)
	}
	a.sendMail = func(subject, _ string) error { t.Fatal("replayed muted outcome", subject); return nil }
	a.sendDueMail(ctx, now.Add(time.Hour))
}

func TestSMTPHealthSendAndRedact(t *testing.T) {
	a := newTestApp(t)
	ctx := context.Background()
	a.cfg.SMTPHost, a.cfg.SMTPTo, a.cfg.SMTPPassword = "smtp.example", "ops@example", "Secret1a"
	var gotSubject, gotBody string
	a.sendMail = func(subject, body string) error {
		gotSubject, gotBody = subject, body
		return nil
	}
	cookie := login(t, a)
	s, _ := a.sessions.get(cookie.Value)
	form := url.Values{"csrf": {s.CSRF}}
	request := httptest.NewRequest(http.MethodPost, "/ui/smtp-health", strings.NewReader(form.Encode()))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.AddCookie(cookie)
	result := httptest.NewRecorder()
	a.Handler().ServeHTTP(result, request)
	body := result.Body.String()
	if result.Code != http.StatusOK || !strings.Contains(body, ">Sent<") || !strings.Contains(body, "Test email accepted") || gotSubject != "[stormwarden] test email" || !strings.Contains(gotBody, "SMTP test") {
		t.Fatalf("send status=%d body=%s subject=%q mail=%q", result.Code, body, gotSubject, gotBody)
	}
	state, err := loadMailState(ctx, a.db)
	if err != nil || len(state.Issues) != 0 {
		t.Fatalf("cadence mutated: %+v err=%v", state, err)
	}
	a.sendMail = func(subject, body string) error {
		return errors.New("535 auth failed Secret1a")
	}
	fail := httptest.NewRequest(http.MethodPost, "/ui/smtp-health", strings.NewReader(form.Encode()))
	fail.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	fail.AddCookie(cookie)
	failResult := httptest.NewRecorder()
	a.Handler().ServeHTTP(failResult, fail)
	failBody := failResult.Body.String()
	if failResult.Code != http.StatusOK || !strings.Contains(failBody, ">Failed<") || strings.Contains(failBody, "Secret1a") || !strings.Contains(failBody, "***") {
		t.Fatalf("fail status=%d body=%s", failResult.Code, failBody)
	}
}

func TestRedactSMTPErr(t *testing.T) {
	err := errors.New("auth failed secret-pass")
	got := redactSMTPErr(err, "secret-pass")
	if strings.Contains(got, "secret-pass") || !strings.Contains(got, "***") {
		t.Fatalf("leaked: %q", got)
	}
}

func TestFormatSMTPMessageStripsHeaders(t *testing.T) {
	raw, err := formatSMTPMessage("a@x", "b@x", "sub\r\nX-Inject: 1", "body", nil)
	if err != nil {
		t.Fatal(err)
	}
	msg := string(raw)
	if strings.Contains(msg, "\nX-Inject") || strings.Contains(msg, "\rX-Inject") {
		t.Fatalf("header inject: %q", msg)
	}
}

func TestStartupChecksPopulateDNSAndSMTPWithoutSendingMail(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	go func() {
		conn, err := listener.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
		server := textproto.NewConn(conn)
		_ = server.PrintfLine("220 localhost")
		for {
			line, err := server.ReadLine()
			if err != nil {
				return
			}
			switch {
			case strings.HasPrefix(line, "EHLO "), line == "NOOP":
				_ = server.PrintfLine("250 OK")
			case line == "QUIT":
				_ = server.PrintfLine("221 goodbye")
				return
			default:
				_ = server.PrintfLine("500 unexpected command")
				return
			}
		}
	}()
	dns := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/auth":
			_, _ = w.Write([]byte(`{"session":{"valid":true,"sid":null}}`))
		case "/api/info/ftl":
			_, _ = w.Write([]byte(`{"ftl":{"pid":12,"uptime":1000}}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer dns.Close()
	a := newTestApp(t)
	a.dnsAPI = testDNSClient(t, dns.URL+"/api", "unused")
	a.cfg.SMTPHost, a.cfg.SMTPPort, a.cfg.SMTPTo = "127.0.0.1", listener.Addr().(*net.TCPAddr).Port, "ops@example.test"
	h, cookie := a.Handler(), login(t, a)
	cards := []string{"dns-health", "smtp-health"}
	read := func(card string) string {
		return sessionRequest(h, "GET", "/ui/connections/"+card, "", cookie).Body.String()
	}
	for _, card := range cards {
		if body := read(card); !strings.Contains(body, `data-poll="2"`) || !strings.Contains(body, `data-source="/ui/connections/`+card+`"`) {
			t.Fatalf("missing pending refresh: %s", body)
		}
	}
	if body := read("smtp-health"); !strings.Contains(body, ">Checking<") || !strings.Contains(body, ">Send test email<") {
		t.Fatalf("unexpected pending SMTP card: %s", body)
	}
	// Keep unrelated scheduled network probes out of this loopback test.
	a.probeMu.Lock()
	defer a.probeMu.Unlock()
	a.lastAssetProbe = time.Now()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	a.Start(ctx)
	for _, card := range cards {
		for {
			body := read(card)
			if strings.Contains(body, ">Healthy<") && strings.Contains(body, "Last checked:") && !strings.Contains(body, "data-poll") {
				break
			}
			select {
			case <-ctx.Done():
				t.Fatalf("startup result missing for %s: %s", card, body)
			case <-time.After(10 * time.Millisecond):
			}
		}
	}
}

func TestSMTPTransmitsMultipartMessage(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	captured := make(chan []byte, 1)
	serverErr := make(chan error, 1)
	go func() {
		conn, err := listener.Accept()
		if err != nil {
			serverErr <- err
			return
		}
		defer conn.Close()
		_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
		server := textproto.NewConn(conn)
		if err := server.PrintfLine("220 localhost test SMTP"); err != nil {
			serverErr <- err
			return
		}
		for {
			line, err := server.ReadLine()
			if err != nil {
				serverErr <- err
				return
			}
			switch {
			case line == "DATA":
				if err := server.PrintfLine("354 send message"); err != nil {
					serverErr <- err
					return
				}
				body, err := server.ReadDotBytes()
				if err != nil {
					serverErr <- err
					return
				}
				captured <- body
			case line == "QUIT":
				serverErr <- server.PrintfLine("221 goodbye")
				return
			}
			if err := server.PrintfLine("250 accepted"); err != nil {
				serverErr <- err
				return
			}
		}
	}()
	cfg := Config{SMTPHost: "127.0.0.1", SMTPPort: listener.Addr().(*net.TCPAddr).Port, SMTPTo: "ops@example.test"}
	if err := sendSMTP(context.Background(), cfg, "[stormwarden] test email", "SMTP test.\n"); err != nil {
		t.Fatal(err)
	}
	if err := <-serverErr; err != nil {
		t.Fatal(err)
	}
	message := string(<-captured)
	if !strings.Contains(message, "multipart/related") || !strings.Contains(message, "multipart/alternative") || !strings.Contains(message, "Content-ID: <stormwarden-logo>") || !strings.Contains(message, "From: ops@example.test") {
		t.Fatal("SMTP did not transmit the branded multipart message")
	}
}
