package app

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"strings"
	"time"
)

const diagnosticSettingsKey = "network_diagnostics"

func (cfg *Config) initializeDiagnosticSettings(ctx context.Context, db *sql.DB) error {
	raw, err := setting(ctx, db, diagnosticSettingsKey)
	if errors.Is(err, sql.ErrNoRows) {
		if cfg.seedDiagnosticsFromEnv {
			if err := cfg.seedFromEnv(); err != nil {
				return err
			}
		}
		if err := cfg.Diagnostics.validate(cfg); err != nil {
			return err
		}
		return cfg.diagnosticSettings.store(ctx, db)
	}
	if err != nil {
		return err
	}
	// Only preferences are decoded. Limits and the trusted WAN source come from this deployment.
	cfg.Diagnostics.Pre, cfg.Diagnostics.Post = 0, 0
	if err := json.Unmarshal([]byte(raw), &cfg.diagnosticSettings); err != nil {
		return errors.New("invalid stored network diagnostics")
	}
	return cfg.Diagnostics.validate(cfg)
}

func (s diagnosticSettings) store(ctx context.Context, db sampleWriter) error {
	raw, err := json.Marshal(s)
	if err != nil {
		return err
	}
	return setSetting(ctx, db, diagnosticSettingsKey, string(raw))
}

func (s diagnosticSettings) discoverHop() bool {
	return s.ISPHopAuto && s.TracerouteEnabled
}

func (a *App) currentDiagnostics() *diagnosticSettings {
	root := a.historyOwner()
	if s := root.evidence.settings.Load(); s != nil {
		return s
	}
	return &root.cfg.diagnosticSettings
}

type measurementKey struct{}

// Keep one immutable snapshot through a whole batch, including nested forced probes.
func (a *App) measurementContext(ctx context.Context) context.Context {
	if ctx.Value(measurementKey{}) != nil {
		return ctx
	}
	return context.WithValue(ctx, measurementKey{}, a.currentDiagnostics())
}

func (a *App) measurements(ctx context.Context) *diagnosticSettings {
	if s, ok := ctx.Value(measurementKey{}).(*diagnosticSettings); ok {
		return s
	}
	return a.currentDiagnostics()
}

// A batch from before an off/on cycle must not restart cancelled follow-ups.
func (a *App) extendedEnabled(batch *diagnosticSettings) bool {
	current := a.currentDiagnostics()
	return batch.Diagnostics.Extended && current.Diagnostics.Extended && batch.extendedGeneration == current.extendedGeneration
}

func (a *App) diagnosticSettingsView(ctx context.Context, csrf string, saved bool) map[string]any {
	view := map[string]any{
		"CSRF": csrf, "Saved": saved, "Settings": a.currentDiagnostics(),
		"FixedHop": a.cfg.ISPHopAddr != "", "EvidenceHealth": a.evidenceHealth(),
	}
	a.addWANView(ctx, view)
	return view
}

type diagnosticFieldError struct {
	field, message string
}

func (e diagnosticFieldError) Error() string { return e.message }

func (s *diagnosticSettings) readForm(form url.Values) error {
	c := &s.Diagnostics
	for name, values := range form {
		checkbox := strings.HasSuffix(name, "_enabled") || name == "isp_hop_auto"
		if len(values) != 1 || checkbox && values[0] != "on" {
			return errors.New("invalid diagnostic setting")
		}
	}
	switch form.Get("section") {
	case "mqtt":
		c.MQTT = form.Has("mqtt_diagnostics_enabled")
	case "network":
		switch form.Get("tcp_info_mode") {
		case "auto":
			c.TCPOff = false
		case "off":
			c.TCPOff = true
		default:
			return diagnosticFieldError{"tcp_info_mode", "Choose Automatic or Off for TCP socket evidence."}
		}
		s.PingEnabled = form.Has("ping_enabled")
		s.TracerouteEnabled = form.Has("traceroute_enabled")
		s.NICStatsEnabled = form.Has("nic_stats_enabled")
		s.ISPHopAuto = form.Has("isp_hop_auto")
		c.PublicTCP = form.Has("public_dns_tcp_enabled")
		c.Pair = form.Has("http_pair_enabled")
		c.Extended = form.Has("diag_extended_enabled")
		for name, dst := range map[string]*time.Duration{"diag_pre_window": &c.Pre, "diag_post_window": &c.Post} {
			seconds := form.Get(name)
			value, err := time.ParseDuration(seconds + "s")
			if err != nil || strings.Trim(seconds, "0123456789.") != "" {
				return diagnosticFieldError{name, "Enter evidence windows in seconds using decimal numbers."}
			}
			*dst = value
		}
	default:
		return errors.New("unknown diagnostic settings section")
	}
	return nil
}

func (a *App) saveDiagnosticSettings(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, 2048)
	if err := r.ParseForm(); err != nil || !a.validCSRF(r) {
		http.Error(w, "invalid request", http.StatusForbidden)
		return
	}
	// Both forms edit one row. Merge with the latest successful save, not the page's copy.
	d := &a.evidence
	d.settingsMu.Lock()
	old := a.currentDiagnostics()
	next := *old
	err := next.readForm(r.PostForm)
	if err == nil {
		err = next.Diagnostics.validate(&a.cfg)
	}
	if err != nil {
		d.settingsMu.Unlock()
		if field, ok := err.(diagnosticFieldError); ok {
			invalidField(w, field.field, field.message)
		} else {
			http.Error(w, err.Error(), http.StatusBadRequest)
		}
		return
	}
	if next != *old {
		err = a.replaceDiagnostics(r.Context(), old, &next)
	}
	d.settingsMu.Unlock()
	if err != nil {
		http.Error(w, "could not save diagnostic settings", http.StatusInternalServerError)
		return
	}
	name := "diagnostic-settings.html"
	if r.PostForm.Get("section") == "mqtt" {
		name = "mqtt-settings.html"
	}
	s := r.Context().Value(sessionContextKey).(session)
	a.render(w, name, a.diagnosticSettingsView(r.Context(), s.CSRF, true))
}

func (a *App) replaceDiagnostics(ctx context.Context, old, next *diagnosticSettings) error {
	tx, err := a.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if err = next.store(ctx, tx); err != nil {
		return err
	}
	stopExtended := old.Diagnostics.Extended && !next.Diagnostics.Extended
	if stopExtended {
		next.extendedGeneration++
		if _, err = tx.ExecContext(ctx, `UPDATE diagnostic_windows SET collection='disabled' WHERE ended_at IS NULL AND collection='pending'`); err != nil {
			return err
		}
	}
	if err = tx.Commit(); err != nil {
		return err
	}
	d := &a.evidence
	d.pair.mu.Lock()
	d.settings.Store(next)
	if old.Diagnostics.Pair && (!next.Diagnostics.Pair || old.Diagnostics.TCPOff != next.Diagnostics.TCPOff) {
		// Existing sockets retain their inspection mode. Keep the next eligible time.
		d.pair.reset()
	}
	d.pair.mu.Unlock()
	if stopExtended {
		d.mu.Lock()
		if d.cancelExtended != nil {
			d.cancelExtended()
		}
		d.mu.Unlock()
	}
	if a.cfg.ISPHopAddr == "" && old.discoverHop() != next.discoverHop() {
		if next.discoverHop() {
			select {
			case a.discoverISP <- struct{}{}:
			default:
			}
		} else {
			a.netMu.Lock()
			if a.cancelDiscovery != nil {
				a.cancelDiscovery()
				a.cancelDiscovery = nil
			}
			a.ispHop, a.netInfo.ISPHop = "", ""
			a.netMu.Unlock()
		}
	}
	return nil
}
