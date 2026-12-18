package app

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"time"
)

func (a *App) failoverView(ctx context.Context) map[string]any {
	if !a.canFailover() {
		return nil
	}
	p, err := a.simPolicy(ctx)
	if err != nil {
		return map[string]any{"Error": "SIM failover policy unavailable."}
	}
	a.simMu.Lock()
	s := a.sim
	a.simMu.Unlock()
	slot := "Unknown"
	if s.Error == "" && time.Since(s.CheckedAt) < time.Minute && (s.Status.SIM == "1" || s.Status.SIM == "2") {
		slot = s.Status.SIM
	}
	var unavailable string
	if slot == "Unknown" {
		unavailable = "Waiting for a fresh active SIM reading. Refresh Settings to check again."
	} else if s.Status.HardwareID == "" {
		unavailable = "Router does not report a stable modem identity. Automatic switching is unavailable."
	}
	var last string
	err = a.db.QueryRowContext(ctx, `SELECT kind||': '||reason||' — '||CASE WHEN finished=0 THEN 'verifying' ELSE outcome END FROM sim_switches WHERE source=? ORDER BY id DESC LIMIT 1`, a.deviceID()).Scan(&last)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		last = "History unavailable"
	}
	var next string
	if p.Enabled && !p.Paused && p.SwitchBack && slot == otherSIM(p.Main) && p.Next > 0 {
		next = time.Unix(p.Next, 0).UTC().Format(time.RFC3339)
	}
	session, _ := ctx.Value(sessionContextKey).(session)
	return map[string]any{"CSRF": session.CSRF, "Router": a.DisplayName(), "Policy": p, "Active": slot, "Last": last, "Next": next, "Unavailable": unavailable}
}

func (a *App) saveFailover(w http.ResponseWriter, r *http.Request) {
	if !a.canFailover() {
		http.NotFound(w, r)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 2048)
	if err := r.ParseForm(); err != nil || !a.validCSRF(r) {
		http.Error(w, "Invalid request", http.StatusForbidden)
		return
	}
	saveError := func(message string, status int) {
		if r.Header.Get("X-Panel-Request") != "true" {
			http.Error(w, message, status)
			return
		}
		w.Header().Set("X-Panel-Target", "#sim-save-status")
		a.render(w, "sim-save-error.html", message)
	}
	main, secondary := r.PostFormValue("main"), r.PostFormValue("secondary")
	outage, err1 := strconv.Atoi(r.PostFormValue("outage"))
	cooldown, err2 := strconv.Atoi(r.PostFormValue("cooldown"))
	switch {
	case main != "1" && main != "2":
		w.Header().Set("X-Panel-Field", "main")
		saveError("Choose a main SIM.", 400)
		return
	case secondary != otherSIM(main):
		w.Header().Set("X-Panel-Field", "secondary")
		saveError("Choose a secondary SIM different from the main SIM.", 400)
		return
	case err1 != nil || outage < 1 || outage > 1440:
		w.Header().Set("X-Panel-Field", "outage")
		saveError("Enter 1 to 1440 whole minutes for the outage.", 400)
		return
	case err2 != nil || cooldown < 1 || cooldown > 10080:
		w.Header().Set("X-Panel-Field", "cooldown")
		saveError("Enter 1 to 10080 whole minutes for the retry cooldown.", 400)
		return
	}
	a.recoveryActionMu.Lock()
	defer a.recoveryActionMu.Unlock()
	ctx := r.Context()
	p, err := a.simPolicy(ctx)
	if err != nil {
		saveError("Policy unavailable", 500)
		return
	}
	enabled := r.PostFormValue("enabled") == "on"
	paused := p.Paused && enabled && r.PostFormValue("resume") != "on"
	now := time.Now()
	next := int64(0)
	if enabled {
		pending, err := a.pendingSIM(ctx)
		if err != nil || pending.ID != 0 {
			saveError("Wait for SIM verification before changing the enabled policy.", 409)
			return
		}
		status, err := a.readModemStatus(ctx, now)
		if err != nil || !status.SwitchSafe || (status.SIM != "1" && status.SIM != "2") {
			saveError("Cannot verify the active SIM.", 409)
			return
		}
		cards, err := a.device.simCards(ctx, status.ID)
		if err != nil || cards[0].Position != "1" || cards[1].Position != "2" {
			saveError("Cannot verify both physical SIM slots.", 409)
			return
		}
		if status.HardwareID == "" {
			saveError("Router does not report a stable modem identity. Automatic switching is unavailable.", 409)
			return
		}
		p.Modem = status.HardwareID
		if status.SIM != main {
			next = now.Add(time.Duration(cooldown) * time.Minute).Unix()
		}
	}
	_, err = a.db.ExecContext(ctx, `INSERT INTO sim_failover(source,binding,modem,main,enabled,paused,quality,switch_back,outage_min,cooldown_min,changed,next_try) VALUES(?,?,?,?,?,?,?,?,?,?,?,?) ON CONFLICT(source) DO UPDATE SET binding=excluded.binding,modem=excluded.modem,main=excluded.main,enabled=excluded.enabled,paused=excluded.paused,quality=excluded.quality,switch_back=excluded.switch_back,outage_min=excluded.outage_min,cooldown_min=excluded.cooldown_min,changed=excluded.changed,next_try=excluded.next_try`, a.deviceID(), a.simBinding(), p.Modem, main, enabled, paused, r.PostFormValue("quality") == "on", r.PostFormValue("switch_back") == "on", outage, cooldown, now.Unix(), next)
	if err != nil {
		saveError("Could not save policy.", 500)
		return
	}
	if r.Header.Get("X-Panel-Request") == "true" {
		view := a.failoverView(ctx)
		view["Saved"] = true
		a.render(w, "sim-failover.html", view)
		return
	}
	http.Redirect(w, r, a.withBase("/settings#sim-failover"), http.StatusSeeOther)
}

func (a *App) simHistory(w http.ResponseWriter, r *http.Request) {
	rows, err := a.db.QueryContext(r.Context(), `SELECT `+simEventCols+` FROM sim_switches ORDER BY id DESC LIMIT 100`)
	if err != nil {
		http.Error(w, "SIM history unavailable", 500)
		return
	}
	defer rows.Close()
	var events []simEvent
	for rows.Next() {
		e, err := scanSIMEvent(rows)
		if err != nil {
			http.Error(w, "SIM history unavailable", 500)
			return
		}
		events = append(events, e)
	}
	if rows.Err() != nil {
		http.Error(w, "SIM history unavailable", 500)
		return
	}
	a.render(w, "sim-switch-history.html", events)
}

func (e simEvent) Time() string { return time.Unix(e.Started, 0).UTC().Format(time.RFC3339) }

func (a *App) sendSIMMail(ctx context.Context, now time.Time) {
	e, err := scanSIMEvent(a.db.QueryRowContext(ctx, `UPDATE sim_switches SET last_mail=?
WHERE id=(SELECT id FROM sim_switches WHERE mail=1 AND last_mail<=? ORDER BY id LIMIT 1)
RETURNING `+simEventCols, now.Unix(), now.Unix()-int64(mailRetrySecs)))
	if errors.Is(err, sql.ErrNoRows) {
		return
	}
	if err != nil {
		a.logger.Error("SIM notification claim failed", "error", err)
		return
	}
	body := fmt.Sprintf("%s · %s\nEvent time: %s\nSIM %s to SIM %s\nReason: %s\nOutcome: %s", a.deviceName(e.Source), e.Kind, e.Time(), e.Previous, e.Target, e.Reason, e.Outcome)
	if e.Parent != 0 {
		trial, err := scanSIMEvent(a.db.QueryRowContext(ctx, `SELECT `+simEventCols+` FROM sim_switches WHERE id=?`, e.Parent))
		if err != nil {
			return
		}
		body = fmt.Sprintf("Return trial at %s: SIM %s to SIM %s. %s\n\n%s", trial.Time(), trial.Previous, trial.Target, trial.Outcome, body)
	}
	subject := "[stormwarden] " + a.deviceName(e.Source) + " SIM " + e.Kind
	if a.sendMail != nil {
		err = a.sendMail(subject, body)
	} else {
		err = sendSMTP(ctx, a.cfg, subject, body)
	}
	if err != nil {
		a.logger.Warn("SIM notification delivery failed")
		return
	}
	if _, err = a.db.ExecContext(context.WithoutCancel(ctx), `UPDATE sim_switches SET mail=0 WHERE id=?`, e.ID); err != nil {
		a.logger.Error("SIM notification acknowledgement failed")
	}
}
