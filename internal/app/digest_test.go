package app

import (
	"context"
	"database/sql"
	"errors"
	"strings"
	"testing"
	"time"
)

func TestDigestCalendarBoundaries(t *testing.T) {
	loc, err := time.LoadLocation("Europe/Budapest")
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		end     string
		cadence string
		hours   int
	}{
		{"2026-03-30", "weekly", 167}, {"2026-10-26", "weekly", 169},
		{"2024-03-01", "monthly", 29 * 24}, {"2027-01-01", "monthly", 31 * 24},
	} {
		end, err := time.ParseInLocation(time.DateOnly, tc.end, loc)
		if err != nil {
			t.Fatal(err)
		}
		start := shiftDigestPeriod(end, tc.cadence, -1)
		if end.Sub(start) != time.Duration(tc.hours)*time.Hour || start.Hour() != 0 || !shiftDigestPeriod(start, tc.cadence, 1).Equal(end) {
			t.Fatal(tc, start, end)
		}
	}
}

func TestDigestCalendarAndRetry(t *testing.T) {
	a := newTestApp(t)
	loc, err := time.LoadLocation("Europe/Budapest")
	if err != nil {
		t.Fatal(err)
	}
	// November 1, 2027 is both a Monday and the first, just after the DST change.
	due := time.Date(2027, 11, 1, 8, 0, 0, 0, loc)
	ctx := context.Background()
	a.cfg.Timezone, a.cfg.SMTPHost, a.cfg.SMTPTo = loc, "test", "ops@example.invalid"
	var messages []string
	a.sendMail = func(subject, body string) error {
		messages = append(messages, subject+"\n"+body)
		return errors.New("offline")
	}
	a.sendDigests(ctx, due.AddDate(0, 0, -1))
	a.sendDigests(ctx, due.Add(-time.Second))
	if len(messages) != 0 {
		t.Fatal("sent before 08:00 local")
	}
	a.sendDigests(ctx, due)
	if len(messages) != 2 || !strings.Contains(messages[0], "25 Oct 2027 – 31 Oct 2027") || !strings.Contains(messages[1], "1 Oct 2027 – 31 Oct 2027") || !strings.Contains(messages[0], "Coverage incomplete") {
		t.Fatal(messages)
	}
	// Change the underlying history: a restarted worker must replay the original digest.
	if _, err := a.db.Exec(`INSERT INTO incidents(started_at,severity,category,summary) VALUES(?,'critical','internet_outage','test')`, dbTime(due.AddDate(0, 0, -1))); err != nil {
		t.Fatal(err)
	}
	restarted := &App{cfg: a.cfg, db: a.db, logger: a.logger}
	restarted.sendMail = func(subject, body string) error {
		messages = append(messages, subject+"\n"+body)
		return nil
	}
	restarted.sendDigests(ctx, due.Add(14*time.Minute))
	if len(messages) != 2 {
		t.Fatal("early retry")
	}
	restarted.sendDigests(ctx, due.Add(15*time.Minute))
	restarted.sendDigests(ctx, due.Add(time.Hour))
	if len(messages) != 4 || messages[0] != messages[2] || messages[1] != messages[3] {
		t.Fatal(messages)
	}
}

func TestDigestPeriodFactsAndHTML(t *testing.T) {
	a := newTestApp(t)
	ctx := context.Background()
	end := time.Date(2026, 12, 14, 0, 0, 0, 0, time.UTC)
	start := end.AddDate(0, 0, -7)
	build := func() mailDigest {
		t.Helper()
		tx, err := a.db.BeginTx(ctx, nil)
		if err != nil {
			t.Fatal(err)
		}
		defer tx.Rollback()
		d, err := buildDigest(ctx, tx, "weekly", end)
		if err != nil {
			t.Fatal(err)
		}
		return d
	}
	if _, err := a.db.Exec(`WITH RECURSIVE ticks(t) AS (SELECT ? UNION ALL SELECT t+900 FROM ticks WHERE t+900<?)
INSERT INTO quarter_hour_rollups_v2 SELECT strftime('%Y-%m-%dT%H:%M:%S.000000000Z',t,'unixepoch'),'aggregate','internet',1,1,0,0,0,0,0,0,0,0,0 FROM ticks`, start.Unix(), end.Add(-15*time.Minute).Unix()); err != nil {
		t.Fatal(err)
	}
	if !build().Incomplete {
		t.Fatal("missing interval not detected")
	}
	if err := insertSample(ctx, a.db, Sample{CreatedAt: end.Add(-time.Minute), ProbeType: "aggregate", Target: "internet", Success: true}); err != nil {
		t.Fatal(err)
	}
	quiet := build()
	if quiet.Incomplete || len(quiet.Metrics) != 2 || len(quiet.Details) != 0 || !strings.Contains(quiet.Status, "No incidents were recorded") {
		t.Fatal(quiet)
	}
	add := func(category, severity string, at time.Time, closed any) {
		t.Helper()
		if _, err := a.db.Exec(`INSERT INTO incidents(category,severity,started_at,ended_at,summary) VALUES(?,?,?,?,'private evidence')`, category, severity, dbTime(at), closed); err != nil {
			t.Fatal(err)
		}
	}
	add("internet_outage", "critical", start.Add(-time.Hour), dbTime(start.Add(18*time.Minute)))
	add("local_dns", "warning", end.Add(-time.Hour), nil)
	add("pihole_udp_path", "warning", start, dbTime(start.Add(time.Minute)))
	add("annotation", "warning", start, nil)
	add("excluded", "critical", end, nil)
	// DNS escalates at midnight. Its longer duration would win if the digest
	// used the lifetime peak rather than Sunday's observed warning.
	var dnsID, outageID int64
	if err := a.db.QueryRow(`SELECT id FROM incidents WHERE category='local_dns'`).Scan(&dnsID); err != nil {
		t.Fatal(err)
	}
	if err := a.db.QueryRow(`SELECT id FROM incidents WHERE category='internet_outage'`).Scan(&outageID); err != nil {
		t.Fatal(err)
	}
	err := writeIncident(ctx, a.db, func(tx *sql.Tx) error {
		if err := recordIncidentSeverity(ctx, tx, outageID, Sample{CreatedAt: start, Severity: Critical}); err != nil {
			return err
		}
		if err := updateIncident(ctx, tx, dnsID, Sample{CreatedAt: end.Add(-time.Hour), Target: "local_dns", Severity: Warning}, Warning, false); err != nil {
			return err
		}
		return updateIncident(ctx, tx, dnsID, Sample{CreatedAt: end, Target: "local_dns", Severity: Critical}, Critical, true)
	})
	if err != nil {
		t.Fatal(err)
	}
	d := build()
	if d.Metrics[0].Value != "2" || d.Metrics[1].Value != "1h 00m" || d.Metrics[2].Value != "1" || !d.NeedsAttention || d.Incomplete {
		t.Fatal(d)
	}
	for _, s := range []string{"2 · DNS resolution", "critical severity", "18 min"} {
		if !strings.Contains(d.text(), s) {
			t.Fatalf("missing %s: %s", s, d.text())
		}
	}
	html, err := renderMailHTML(d.Title, d.text(), &d)
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range []string{"What happened", "font-size:24px", "Still open", "2 · DNS resolution", "cid:stormwarden-logo"} {
		if !strings.Contains(string(html), s) {
			t.Fatal(s)
		}
	}
	if strings.Contains(string(html), "private evidence") {
		t.Fatal("digest leaked incident notes")
	}

	// This incident started before the upgrade, so only its later warning has
	// a severity bucket. Its earlier critical peak still belongs to this week.
	add("slow_transfer", "critical", start.Add(24*time.Hour), dbTime(start.Add(48*time.Hour)))
	if _, err := a.db.Exec(`INSERT INTO incident_severity_peaks(incident_id,bucket,rank)
SELECT id,?,? FROM incidents WHERE category='slow_transfer'`, start.Add(36*time.Hour).Unix(), severityRank(Warning)); err != nil {
		t.Fatal(err)
	}
	if text := build().text(); !strings.Contains(text, "Web and transfer · critical severity") {
		t.Fatal(text)
	}
	// A peak observed before the period, before the incident was confirmed,
	// must not override its in-period warning.
	if _, err := a.db.Exec(`INSERT INTO incident_severity_peaks(incident_id,bucket,rank)
SELECT id,?,? FROM incidents WHERE category='slow_transfer'`, start.Add(-15*time.Minute).Unix(), severityRank(Critical)); err != nil {
		t.Fatal(err)
	}
	if text := build().text(); !strings.Contains(text, "Internet connectivity · critical severity") {
		t.Fatal(text)
	}
}

func TestDigestDisabledDuringWeeklyDelivery(t *testing.T) {
	a := newTestApp(t)
	a.cfg.SMTPHost, a.cfg.SMTPTo = "test", "ops@example.invalid"
	ctx := context.Background()
	var sent []string
	a.sendMail = func(subject, _ string) error {
		sent = append(sent, subject)
		return setSetting(ctx, a.db, "mail_digest", "off")
	}
	// A Monday that is also the first of the month makes both deliveries due.
	a.sendDigests(ctx, time.Date(2027, 11, 1, 8, 0, 0, 0, time.UTC))
	if len(sent) != 1 || !strings.Contains(sent[0], "Weekly summary") {
		t.Fatal(sent)
	}
}

func TestMonthlyDigestAfterRecoveryCleanupAndClear(t *testing.T) {
	a := newTestApp(t)
	ctx := context.Background()
	loc, err := time.LoadLocation("Europe/Budapest")
	if err != nil {
		t.Fatal(err)
	}
	end := time.Date(2025, 8, 1, 0, 0, 0, 0, loc)
	start := end.AddDate(0, -1, 0)
	for _, at := range []time.Time{start.Add(-time.Minute), start, start.AddDate(0, 0, 19), end} {
		when := dbTime(at)
		if _, err := a.db.Exec(`INSERT INTO modem_recovery_attempts(created_at,reason,outcome,observed_at,mailed_at) VALUES(?,'internet_outage','recovered',?,?)`, when, when, when); err != nil {
			t.Fatal(err)
		}
	}
	// Advance the retention cutoff to the one used on August 1 at delivery.
	cutoff := end.Add(8*time.Hour - 30*24*time.Hour)
	for i := 0; i < 2; i++ {
		if err := cleanup(ctx, a.db, time.Since(cutoff)); err != nil {
			t.Fatal(err)
		}
	}
	var retained int
	if err := a.db.QueryRow(`SELECT count(*) FROM modem_recovery_attempts WHERE observed_at>=? AND observed_at<?`, dbTime(start), dbTime(end)).Scan(&retained); err != nil || retained != 1 {
		t.Fatal(retained, err)
	}
	if err := a.clearRecordedData(ctx); err != nil {
		t.Fatal(err)
	}
	tx, err := a.db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	d, err := buildDigest(ctx, tx, "monthly", end)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(d.text(), "2 · Confirmed modem recovery") {
		t.Fatal(d.text())
	}
}

func TestDigestCarriedOverBreakdown(t *testing.T) {
	a := newTestApp(t)
	ctx := context.Background()
	end := time.Date(2026, 12, 14, 0, 0, 0, 0, time.UTC)
	start := end.AddDate(0, 0, -7)
	for _, category := range []string{"local_dns", "internet_outage"} {
		if _, err := a.db.Exec(`INSERT INTO incidents(started_at,severity,category,summary) VALUES(?,'error',?,'test')`, dbTime(start.Add(-time.Hour)), category); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := a.db.Exec(`INSERT INTO incidents(started_at,ended_at,severity,category,summary) VALUES(?,?,'warning','external_dns','test')`, dbTime(start), dbTime(start.Add(time.Hour))); err != nil {
		t.Fatal(err)
	}
	tx, err := a.db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	d, err := buildDigest(ctx, tx, "weekly", end)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"1 · New incidents", "2 · Still open", "2 · DNS resolution\n1 new, 1 carried over.", "1 · Internet connectivity\n0 new, 1 carried over."} {
		if !strings.Contains(d.text(), want) {
			t.Fatalf("missing %q: %s", want, d.text())
		}
	}
}

func TestIncidentUpdateWaitsForConcurrentWriter(t *testing.T) {
	a := newTestApp(t)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	issue := Sample{Severity: Critical, Target: "local_dns", CreatedAt: time.Now()}
	if err := openIncident(ctx, a.db, issue); err != nil {
		t.Fatal(err)
	}
	var id int64
	if err := a.db.QueryRowContext(ctx, `SELECT id FROM incidents`).Scan(&id); err != nil {
		t.Fatal(err)
	}
	writer, err := a.db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer writer.Rollback()
	if _, err := writer.ExecContext(ctx, `UPDATE incidents SET evidence='concurrent evidence' WHERE id=?`, id); err != nil {
		t.Fatal(err)
	}
	started := make(chan struct{})
	done := make(chan error, 1)
	go func() {
		done <- writeIncident(ctx, a.db, func(tx *sql.Tx) error {
			close(started)
			return updateIncident(ctx, tx, id, issue, Critical, false)
		})
	}()
	select {
	case <-started:
	case err := <-done:
		t.Fatal(err)
	}
	select {
	case err := <-done:
		t.Fatalf("incident update returned while other writer held lock: %v", err)
	case <-time.After(100 * time.Millisecond):
	}
	if err := writer.Commit(); err != nil {
		t.Fatal(err)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	var evidence string
	if err := a.db.QueryRowContext(ctx, `SELECT evidence FROM incidents WHERE id=?`, id).Scan(&evidence); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(evidence, "concurrent evidence") || !strings.Contains(evidence, "event_severity=critical") {
		t.Fatal(evidence)
	}
}

func TestClearHistoryInvalidatesDigestRetry(t *testing.T) {
	a := newTestApp(t)
	ctx := context.Background()
	due := time.Date(2026, 12, 14, 8, 0, 0, 0, time.UTC)
	a.cfg.SMTPHost, a.cfg.SMTPTo = "test", "ops@example.invalid"
	if err := setSetting(ctx, a.db, "mail_digest", "weekly"); err != nil {
		t.Fatal(err)
	}
	if _, err := a.db.Exec(`INSERT INTO incidents(started_at,severity,category,summary) VALUES(?,'error','local_dns','test')`, dbTime(due.AddDate(0, 0, -1))); err != nil {
		t.Fatal(err)
	}
	var sent []string
	a.sendMail = func(_, body string) error { sent = append(sent, body); return errors.New("offline") }
	a.sendDigests(ctx, due)
	if len(sent) != 1 || !strings.Contains(sent[0], "DNS resolution") {
		t.Fatal(sent)
	}
	if err := a.clearRecordedData(ctx); err != nil {
		t.Fatal(err)
	}
	if mode, err := setting(ctx, a.db, "mail_digest"); err != nil || mode != "weekly" {
		t.Fatal(mode, err)
	}
	a.sendDigests(ctx, due.Add(15*time.Minute))
	for _, body := range sent[1:] {
		if strings.Contains(body, "DNS resolution") {
			t.Fatal("retried cleared history")
		}
	}
}
