package app

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"strconv"
	"time"
)

const (
	recoverySettingsKey      = "modem_recovery"
	recoveryOutageDelay      = 2 * time.Minute
	recoveryFallbackDelay    = 10 * time.Minute
	recoveryObserveDelay     = 5 * time.Minute
	recoveryStatusInterval   = time.Minute
	recoveryNetworkFreshness = 45 * time.Second
)

type recoverySettings struct {
	Enabled         bool `json:"enabled"`
	CooldownMinutes int  `json:"cooldown_minutes"`
}

func (s recoverySettings) valid() bool {
	switch s.CooldownMinutes {
	case 30, 60, 240, 480, 960, 1440:
		return true
	}
	return false
}

func sourceRecoveryKey(ids []string) string {
	if id := sourceID(ids); id != "teltonika" {
		return recoverySettingsKey + ":" + id
	}
	return recoverySettingsKey
}
func loadRecoverySettings(ctx context.Context, db *sql.DB, source ...string) (recoverySettings, error) {
	return readRecoverySettings(ctx, db, sourceRecoveryKey(source))
}

func (a *App) recoveryPolicyKey() string {
	if a.host != nil {
		return "carrier_monitoring:" + a.deviceID()
	}
	return sourceRecoveryKey([]string{a.deviceID()})
}

// Older plugin configurations shared one setting for monitoring and restarts.
// Only the pre-plugin schema proves that modem_recovery authorized restarts.
func migrateCarrierMonitoring(db *sql.DB) error {
	tx, err := db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.Exec(`CREATE TABLE IF NOT EXISTS settings (key TEXT PRIMARY KEY, value TEXT NOT NULL)`); err != nil {
		return err
	}
	result, err := tx.Exec(`INSERT OR IGNORE INTO settings(key,value) VALUES('carrier_monitoring_migrated','2')`)
	if err != nil {
		return err
	}
	n, err := result.RowsAffected()
	if err != nil {
		return err
	}
	if n != 0 {
		_, err = tx.Exec(`UPDATE settings
			SET key='carrier_monitoring:' || CASE WHEN key='modem_recovery' THEN 'teltonika' ELSE substr(key,length('modem_recovery:')+1) END
			WHERE key GLOB 'modem_recovery:*' OR (key='modem_recovery' AND EXISTS (
				SELECT 1 FROM sqlite_schema WHERE type='table' AND name='plugin_records'
			))`)
		if err != nil {
			return err
		}
	} else {
		// Version 1 could keep a monitoring-only grant as restart authorization.
		// Its records cannot distinguish that grant from a later explicit opt-in.
		result, err := tx.Exec(`UPDATE settings SET value='2' WHERE key='carrier_monitoring_migrated' AND value='1'`)
		if err != nil {
			return err
		}
		repaired, err := result.RowsAffected()
		if err != nil {
			return err
		}
		if repaired != 0 {
			_, err = tx.Exec(`UPDATE settings SET value=json_set(value,'$.enabled',json('false'))
				WHERE (key='modem_recovery' OR key GLOB 'modem_recovery:*') AND json_valid(value)`)
			if err != nil {
				return err
			}
		}
	}
	return tx.Commit()
}

func readRecoverySettings(ctx context.Context, db *sql.DB, key string) (recoverySettings, error) {
	s := recoverySettings{CooldownMinutes: 240}
	raw, err := setting(ctx, db, key)
	if errors.Is(err, sql.ErrNoRows) {
		return s, nil
	}
	if err != nil {
		return s, err
	}
	if err := json.Unmarshal([]byte(raw), &s); err != nil {
		return s, err
	}
	if !s.valid() {
		return s, errors.New("invalid recovery cooldown")
	}
	return s, nil
}

type recoveryMonitor struct {
	OutageSince, LastNetwork            time.Time
	Network                             string
	FallbackSince, LastModem, LastCheck time.Time
	ModemID, SIM, Message               string
	ModemSafe                           bool
	LastCheckFailed                     bool
	CarrierKnown                        bool
}

// Only independent public IP failures count. DNS, ICMP and one bad site cannot trigger a restart.
func (a *App) recoveryNetworkState(samples []Sample) string {
	httpFailed := false
	for _, s := range samples {
		if s.ProbeType == "http" && s.Target == "http" {
			if s.Success || s.StatusCode > 0 {
				return "healthy"
			}
			httpFailed = confirmedNetworkFailure(s)
		}
	}
	hosts, names := map[string]bool{}, map[string]bool{}
	allFailed := true
	for _, c := range a.cfg.tcpControls() {
		host := hostOnly(c.Address)
		ip := net.ParseIP(host)
		if ip == nil || !ip.IsGlobalUnicast() || ip.IsPrivate() {
			continue
		}
		if hosts[ip.String()] || names[c.Name] {
			return "unknown"
		}
		hosts[ip.String()], names[c.Name] = true, true
		found := false
		for _, s := range samples {
			if s.ProbeType != "tcp" || s.Target != tcpSampleTarget(c.Name) {
				continue
			}
			if s.Success {
				return "healthy"
			}
			if found || !confirmedNetworkFailure(s) {
				allFailed = false
			}
			found = true
		}
		if !found {
			allFailed = false
		}
	}
	if len(hosts) >= 2 && allFailed && httpFailed {
		return "outage"
	}
	return "unknown"
}

func (a *App) observeRecoveryNetwork(samples []Sample, now time.Time) {
	if a.host != nil {
		return
	} // Host probes only measure the primary managed router's route.
	state := a.recoveryNetworkState(samples)
	a.recoveryMu.Lock()
	defer a.recoveryMu.Unlock()
	m := &a.recovery
	if now.Before(m.LastNetwork) {
		return
	}
	if state != "outage" || now.Sub(m.LastNetwork) > recoveryNetworkFreshness {
		m.OutageSince = time.Time{}
	}
	if state == "outage" && m.OutageSince.IsZero() {
		m.OutageSince = now
	}
	m.LastNetwork, m.Network = now, state
}

func (a *App) observeRecoveryModem(s recoveryModemStatus, err error, now time.Time) {
	a.recoveryMu.Lock()
	defer a.recoveryMu.Unlock()
	m := &a.recovery
	m.LastCheck = now
	m.LastCheckFailed = err != nil
	if err != nil {
		m.FallbackSince = time.Time{}
		m.OutageSince = time.Time{}
		m.Message = a.DisplayName() + " unavailable: " + deviceErrorCategory(err)
		return
	}
	if !s.Safe || m.ModemID != s.ID || m.SIM != s.SIM || now.Sub(m.LastModem) > 2*recoveryStatusInterval {
		m.FallbackSince = time.Time{}
		m.OutageSince = time.Time{}
	}
	if !s.Fallback {
		m.FallbackSince = time.Time{}
	}
	if s.Safe && s.Fallback && m.FallbackSince.IsZero() {
		m.FallbackSince = now
	}
	m.LastModem, m.ModemID, m.SIM = now, s.ID, s.SIM
	m.ModemSafe, m.CarrierKnown = s.Safe, s.FiveG || s.Fallback
	switch {
	case !s.Safe:
		m.Message = "Waiting: modem busy, disabled, or connection state unknown."
	case s.FiveG:
		m.Message = "5G NR carrier observed; fallback timer cleared."
	case s.Fallback:
		m.Message = "LTE only observed; waiting for sustained 5G fallback."
	default:
		m.Message = "Waiting: carrier evidence unavailable; fallback timer cleared."
	}
}

func (a *App) recoveryReason(now time.Time) string {
	a.recoveryMu.Lock()
	defer a.recoveryMu.Unlock()
	m := a.recovery
	if a.host == nil && now.Sub(m.LastNetwork) > recoveryNetworkFreshness {
		return ""
	}
	if a.host == nil && m.Network == "outage" && !m.OutageSince.IsZero() && now.Sub(m.OutageSince) >= recoveryOutageDelay {
		return "internet_outage"
	}
	if !m.FallbackSince.IsZero() && now.Sub(m.FallbackSince) >= recoveryFallbackDelay {
		return "5g_fallback"
	}
	return ""
}

type recoveryAttempt struct {
	ID                             int64
	CreatedAt                      time.Time
	ObservedAt                     time.Time
	Reason, CommandResult, Outcome string
	ModemID, SIM                   string
}

func latestRecoveryAttempt(ctx context.Context, db *sql.DB, source ...string) (recoveryAttempt, error) {
	var event recoveryAttempt
	var created, observed string
	err := db.QueryRowContext(ctx, `SELECT id, created_at, reason, command_result, outcome, observed_at, modem_id, sim FROM modem_recovery_attempts WHERE source=? ORDER BY id DESC LIMIT 1`, sourceID(source)).Scan(&event.ID, &created, &event.Reason, &event.CommandResult, &event.Outcome, &observed, &event.ModemID, &event.SIM)
	if errors.Is(err, sql.ErrNoRows) {
		return event, nil
	}
	if err != nil {
		return event, err
	}
	event.CreatedAt, err = parseDBTime(created)
	if err == nil && observed != "" {
		event.ObservedAt, err = parseDBTime(observed)
	}
	return event, err
}

func (a *App) modemRecoveryLoop(ctx context.Context) {
	a.runModemRecovery(ctx, time.Now())
	ticker := time.NewTicker(30 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case now := <-ticker.C:
			a.runModemRecovery(ctx, now)
		}
	}
}

func (a *App) runModemRecovery(ctx context.Context, now time.Time) {
	if ctx.Err() != nil || !a.recoveryActionMu.TryLock() {
		return
	}
	defer a.recoveryActionMu.Unlock()
	// A removed device can no longer be observed. Finish its pending notification
	// without treating a different router as evidence or issuing another command.
	if a.host == nil {
		ids := []string{a.deviceID()}
		for id := range a.devices {
			ids = append(ids, id)
		}
		sources, _ := json.Marshal(ids)
		result, err := a.db.ExecContext(ctx, `UPDATE modem_recovery_attempts SET outcome='unverified',observed_at=?,mail_suppressed=(SELECT NOT recovery FROM email_preferences WHERE id=1) WHERE outcome='' AND created_at<=? AND source NOT IN (SELECT value FROM json_each(?))`, dbTime(now), dbTime(now.Add(-recoveryObserveDelay)), string(sources))
		if err != nil {
			a.logger.Error("removed device recovery lookup failed")
			return
		}
		if n, _ := result.RowsAffected(); n > 0 {
			a.queueMail()
		}
	}
	a.simMu.Lock()
	switching := a.sim.Target != ""
	a.simMu.Unlock()
	if switching {
		return
	}
	if pending, err := a.pendingSIM(ctx); err != nil || pending.ID != 0 {
		return
	}
	last, err := latestRecoveryAttempt(ctx, a.db, a.deviceID())
	if err != nil {
		a.logger.Error("modem recovery state unavailable")
		return
	}
	observing := last.ID != 0 && last.Outcome == ""
	settings, settingsErr := readRecoverySettings(ctx, a.db, a.recoveryPolicyKey())
	if settingsErr != nil {
		a.logger.Error("modem recovery settings invalid")
		if !observing {
			return
		}
	}
	if !settings.Enabled && !observing {
		return
	}
	a.recoveryMu.Lock()
	lastCheck := a.recovery.LastCheck
	a.recoveryMu.Unlock()
	if now.Sub(lastCheck) < recoveryStatusInterval {
		return
	}
	var status recoveryModemStatus
	statusErr := errors.New("device not configured")
	if a.device != nil {
		statusCtx, cancel := context.WithTimeout(ctx, deviceTimeout)
		status, statusErr = a.readModemStatus(statusCtx, now)
		cancel()
	}
	a.observeRecoveryModem(status, statusErr, now)
	if observing {
		if now.Sub(last.CreatedAt) >= recoveryObserveDelay {
			a.recoveryMu.Lock()
			m := a.recovery
			a.recoveryMu.Unlock()
			outcome := "not_recovered"
			needsNetwork := a.host == nil || last.Reason == "internet_outage"
			if statusErr != nil || !status.Safe || status.ID != last.ModemID || status.SIM != last.SIM || (needsNetwork && (now.Sub(m.LastNetwork) > recoveryNetworkFreshness || m.Network == "unknown")) || (last.Reason == "5g_fallback" && !status.FiveG && !status.Fallback) {
				outcome = "unverified"
			} else if (!needsNetwork || m.Network == "healthy") && status.Connected && (last.Reason != "5g_fallback" || status.FiveG) {
				outcome = "recovered"
			}
			if _, err := a.db.ExecContext(ctx, `UPDATE modem_recovery_attempts SET outcome=?, observed_at=?,mail_suppressed=(SELECT NOT recovery FROM email_preferences WHERE id=1) WHERE id=? AND outcome=''`, outcome, dbTime(now), last.ID); err != nil {
				a.logger.Error("modem recovery outcome save failed")
			}
			a.queueMail()
		}
		return
	}
	// Host traffic cannot wake an idle NSA carrier on a secondary router.
	if a.host != nil || settingsErr != nil || !settings.Enabled || statusErr != nil || !status.Safe || !a.supportsDevice("restart_connection") {
		return
	}
	if last.ID != 0 && now.Sub(last.CreatedAt) < time.Duration(settings.CooldownMinutes)*time.Minute {
		return
	}
	reason := a.recoveryReason(now)
	if reason == "" {
		return
	}
	probe := a.recoveryProbe
	if probe == nil {
		probe = a.runRecoveryProbes
	}
	samples := probe(ctx)
	if ctx.Err() != nil {
		return
	}
	a.observeRecoveryNetwork(samples, now)
	if reason == "internet_outage" && a.recoveryNetworkState(samples) != "outage" {
		return
	}
	// Traffic can wake an idle NSA carrier. Recheck the same modem and SIM afterwards.
	statusCtx, cancel := context.WithTimeout(ctx, deviceTimeout)
	confirmed, err := a.readModemStatus(statusCtx, time.Now())
	cancel()
	a.observeRecoveryModem(confirmed, err, now)
	if err != nil || !confirmed.Safe || confirmed.ID != status.ID || confirmed.SIM != status.SIM || (reason == "5g_fallback" && !confirmed.Fallback) {
		return
	}
	if reason == "internet_outage" && a.recoveryReason(now) != reason {
		return
	}
	if ctx.Err() != nil {
		return
	}
	// Persist intent before the write. Failed or ambiguous commands consume the cooldown too.
	result, err := a.db.ExecContext(ctx, `INSERT INTO modem_recovery_attempts(created_at, reason, modem_id, sim,source) VALUES (?, ?, ?, ?,?)`, dbTime(now), reason, confirmed.ID, confirmed.SIM, a.deviceID())
	if err != nil {
		a.logger.Error("modem recovery intent save failed; restart blocked")
		return
	}
	id, err := result.LastInsertId()
	if err != nil {
		return
	}
	commandCtx, cancel := context.WithTimeout(ctx, deviceTimeout)
	err = a.device.restartConnection(commandCtx, confirmed.ID)
	cancel()
	commandResult := "accepted"
	if err != nil {
		commandResult = deviceErrorCategory(err)
	}
	saveCtx, saveCancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer saveCancel()
	if _, err := a.db.ExecContext(saveCtx, `UPDATE modem_recovery_attempts SET command_result=? WHERE id=?`, commandResult, id); err != nil {
		a.logger.Error("modem recovery command result save failed")
	}
	a.recoveryMu.Lock()
	a.recovery.OutageSince, a.recovery.FallbackSince = time.Time{}, time.Time{}
	a.recoveryMu.Unlock()
	a.logger.Info("modem connection restart attempted", "reason", reason, "result", commandResult)
}

func (a *App) runRecoveryProbes(ctx context.Context) []Sample {
	ctx = a.measurementContext(ctx)
	probes := []probeFunc{{ProbeType: "http", Target: "http", Run: func(ctx context.Context) Sample {
		return probeHTTPStatusResolver(ctx, "http", a.cfg.HTTPURL, 512, a.cfg.HTTPExpectedStatus, a.cfg.HTTPDNSAddr)
	}}}
	for _, c := range a.cfg.tcpControls() {
		probes = append(probes, probeFunc{ProbeType: "tcp", Target: tcpSampleTarget(c.Name), Run: func(ctx context.Context) Sample { return probeTCP(ctx, tcpSampleTarget(c.Name), c.Address) }})
	}
	return runConcurrentProbes(ctx, 10*time.Second, probes)
}

func (a *App) sendRecoveryMail(ctx context.Context, now time.Time) {
	if !a.cfg.smtpEnabled() || ctx.Err() != nil {
		return
	}
	var event recoveryAttempt
	var created, observed, source string
	err := a.db.QueryRowContext(ctx, `UPDATE modem_recovery_attempts SET last_mail_attempt=?
WHERE id=(SELECT id FROM modem_recovery_attempts
  WHERE outcome<>'' AND mailed_at='' AND mail_suppressed=0 AND (SELECT recovery FROM email_preferences WHERE id=1)
  AND (last_mail_attempt='' OR last_mail_attempt<=?) ORDER BY id LIMIT 1)
RETURNING id,created_at,reason,command_result,outcome,observed_at,source`, dbTime(now), dbTime(now.Add(-time.Duration(mailRetrySecs)*time.Second))).Scan(&event.ID, &created, &event.Reason, &event.CommandResult, &event.Outcome, &observed, &source)
	if errors.Is(err, sql.ErrNoRows) {
		return
	}
	if err != nil {
		a.logger.Error("modem recovery mail claim failed", "error", err)
		return
	}
	started, err := parseDBTime(created)
	if err != nil {
		return
	}
	nextAllowed := "unavailable (recovery settings invalid)"
	if settings, err := loadRecoverySettings(ctx, a.db, source); err == nil {
		nextAllowed = started.Add(time.Duration(settings.CooldownMinutes) * time.Minute).UTC().Format(mailTimeLayout)
	}
	observedAt, err := parseDBTime(observed)
	if err != nil {
		observedAt = now
	}
	body := fmt.Sprintf("Stormwarden attempted a %s mobile connection restart.\n\nAttempt time: %s\nReason: %s\nRestart request: %s\nObservation time: %s\nObserved outcome: %s\nNext eligible attempt: %s\n\nThis was a connection restart, not a router reboot. Recovery is observed, not proof that the restart caused it.\n", a.deviceName(source), started.UTC().Format(mailTimeLayout), event.Reason, event.CommandResult, observedAt.UTC().Format(mailTimeLayout), event.Outcome, nextAllowed)
	send := a.sendMail
	if send == nil {
		send = func(subject, body string) error { return sendSMTP(ctx, a.cfg, subject, body) }
	}
	if err := send("[stormwarden] "+a.deviceName(source)+" connection recovery", body); err != nil {
		a.logger.Error("modem recovery email failed")
		return
	}
	// A successful SMTP submission must remain acknowledged if its request deadline expires.
	saveCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer cancel()
	if _, err := a.db.ExecContext(saveCtx, `UPDATE modem_recovery_attempts SET mailed_at=? WHERE id=?`, dbTime(now), event.ID); err != nil {
		a.logger.Error("modem recovery mail acknowledgement save failed")
	}
}

type recoveryView struct {
	CarrierOnly           bool
	Visible               bool
	Settings              recoverySettings
	SettingsKnown         bool
	FormSettings          recoverySettings
	Last                  recoveryAttempt
	NextAllowed           time.Time
	Message, Error, CSRF  string
	SaveError             string
	Saved                 bool
	SMTPEnabled           bool
	Degradation           string
	DetectedAt, RestartAt time.Time
	RestartStatus         string
}

func (v *recoveryView) setRecoveryTiming(m recoveryMonitor, configured bool, now time.Time) {
	switch {
	case v.Error != "":
		v.RestartStatus = v.Error
	case !v.Settings.Enabled:
		v.RestartStatus = "Automatic recovery is disabled; no restart is pending."
	case !configured:
		v.RestartStatus = "Device recovery is not configured; automatic restart is blocked."
	case v.Last.ID != 0 && v.Last.Outcome == "":
		v.RestartStatus = "Observing the previous restart; no new restart is pending."
	case m.LastCheck.IsZero():
		v.RestartStatus = "Waiting for the first recovery check."
	case m.LastCheckFailed || !m.ModemSafe || m.LastModem.IsZero() || now.Sub(m.LastCheck) > 2*recoveryStatusInterval || now.Sub(m.LastModem) > 2*recoveryStatusInterval:
		v.RestartStatus = "Modem status unavailable, stale, or unsafe; automatic restart is blocked."
	case !v.CarrierOnly && (m.LastNetwork.IsZero() || now.Sub(m.LastNetwork) > recoveryNetworkFreshness):
		v.RestartStatus = "Waiting for fresh network checks; automatic restart is blocked."
	default:
		if !m.FallbackSince.IsZero() {
			v.Degradation, v.DetectedAt = "5G fallback", m.FallbackSince
			v.RestartAt = m.FallbackSince.Add(recoveryFallbackDelay)
		}
		if !v.CarrierOnly && m.Network == "outage" && !m.OutageSince.IsZero() {
			outageAt := m.OutageSince.Add(recoveryOutageDelay)
			if v.RestartAt.IsZero() || outageAt.Before(v.RestartAt) || !now.Before(outageAt) {
				v.Degradation, v.DetectedAt, v.RestartAt = "Internet loss", m.OutageSince, outageAt
			}
		}
		if v.CarrierOnly {
			v.RestartAt = time.Time{}
			v.RestartStatus = "Monitoring only: automatic restart requires a traffic check through this device."
			return
		}
		if v.RestartAt.IsZero() {
			v.RestartStatus = "No active degradation; no restart is pending."
			if !m.CarrierKnown {
				v.RestartStatus = "Waiting for carrier evidence; fallback timer cleared."
			}
			return
		}
		v.RestartStatus = "The condition must persist and final checks must pass. Recovery checks run about once a minute."
		if now.Before(v.NextAllowed) {
			v.RestartStatus = "Cooldown active. " + v.RestartStatus
		}
		if v.NextAllowed.After(v.RestartAt) {
			v.RestartAt = v.NextAllowed
		}
	}
}

func (a *App) supportsRecoveryMonitoring() bool {
	return a.supportsDevice("read_modem_state") && (a.host != nil || a.supportsDevice("restart_connection"))
}

func (a *App) modemRecoveryView(ctx context.Context) recoveryView {
	v := recoveryView{SMTPEnabled: a.cfg.smtpEnabled(), CarrierOnly: a.host != nil}
	if s, ok := ctx.Value(sessionContextKey).(session); ok {
		v.CSRF = s.CSRF
	}
	var err error
	v.Settings, err = readRecoverySettings(ctx, a.db, a.recoveryPolicyKey())
	v.SettingsKnown = err == nil
	v.FormSettings = v.Settings
	if err != nil {
		v.Error = "Recovery settings unavailable; automatic restart is blocked."
	}
	v.Last, err = latestRecoveryAttempt(ctx, a.db, a.deviceID())
	if err != nil {
		v.Error = "Recovery state unavailable; automatic restart is blocked."
	}
	a.recoveryMu.Lock()
	m := a.recovery
	a.recoveryMu.Unlock()
	v.Message = m.Message
	sample, _ := latestModemSample(ctx, a.db, a.deviceID())
	v.Visible = a.supportsRecoveryMonitoring() && (v.CarrierOnly || !m.LastModem.IsZero() || sample != nil || v.Settings.Enabled || v.Last.ID != 0)
	if v.SettingsKnown && v.Last.ID != 0 {
		v.NextAllowed = v.Last.CreatedAt.Add(time.Duration(v.Settings.CooldownMinutes) * time.Minute)
	}
	v.setRecoveryTiming(m, a.device != nil, time.Now())
	return v
}

func (a *App) modemRecoveryFragment(w http.ResponseWriter, r *http.Request) {
	v := a.modemRecoveryView(r.Context())
	if r.URL.Query().Get("status") == "1" {
		a.render(w, "modem-recovery-status.html", v)
		return
	}
	a.render(w, "modem-recovery.html", v)
}

func (a *App) saveModemRecovery(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, 1024)
	if err := r.ParseForm(); err != nil || !a.validCSRF(r) {
		http.Error(w, "invalid request", http.StatusForbidden)
		return
	}
	minutes, err := strconv.Atoi(r.FormValue("cooldown_minutes"))
	s := recoverySettings{Enabled: r.FormValue("enabled") == "on", CooldownMinutes: minutes}
	if err != nil || !s.valid() {
		w.Header().Set("X-Panel-Field", "cooldown_minutes")
		a.recoverySaveError(w, r, s, "Choose a supported recovery cooldown. Changes were not saved.", http.StatusBadRequest)
		return
	}
	a.recoveryActionMu.Lock()
	defer a.recoveryActionMu.Unlock()
	if s.Enabled {
		if !a.supportsRecoveryMonitoring() {
			a.recoverySaveError(w, r, s, "Connection recovery is not configured for this device. Changes were not saved.", http.StatusBadRequest)
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), deviceTimeout)
		_, err := a.readModemStatus(ctx, time.Now())
		cancel()
		if err != nil {
			a.recoverySaveError(w, r, s, "Could not verify the "+a.DisplayName()+" connection. Changes were not saved; check the connection and retry.", http.StatusBadRequest)
			return
		}
	}
	raw, _ := json.Marshal(s)
	if err := setSetting(r.Context(), a.db, a.recoveryPolicyKey(), string(raw)); err != nil {
		a.recoverySaveError(w, r, s, "Could not save recovery settings. Changes were not saved; retry when storage is available.", http.StatusInternalServerError)
		return
	}
	a.recoveryMu.Lock()
	a.recovery = recoveryMonitor{}
	a.recoveryMu.Unlock()
	v := a.modemRecoveryView(r.Context())
	v.Saved, v.Visible = true, true
	a.render(w, "modem-recovery.html", v)
}

func (a *App) recoverySaveError(w http.ResponseWriter, r *http.Request, draft recoverySettings, message string, status int) {
	if r.Header.Get("X-Panel-Request") != "true" {
		http.Error(w, message, status)
		return
	}
	// Render validation feedback alongside the submitted values.
	v := a.modemRecoveryView(r.Context())
	v.Visible, v.SaveError, v.FormSettings = true, message, draft
	if !draft.valid() {
		v.FormSettings.CooldownMinutes = v.Settings.CooldownMinutes
	}
	a.render(w, "modem-recovery.html", v)
}

type recoveryModemStatus struct {
	observedAt                       time.Time
	detail                           *radioDetail
	ID, SIM, HardwareID              string
	Safe, Connected, FiveG, Fallback bool
	SwitchSafe                       bool
}

func validRecoveryModemID(id string) bool {
	if id == "" || len(id) > 64 || id == "." || id == ".." {
		return false
	}
	for _, r := range id {
		if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '-' || r == '_' || r == '.') {
			return false
		}
	}
	return true
}
