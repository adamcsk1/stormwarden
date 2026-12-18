package app

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"database/sql"
	"embed"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"html/template"
	"io/fs"
	"net"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

//go:embed web/templates/*.html web/static/*
var webFiles embed.FS

func randomToken() (string, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

type loginAttempt struct {
	failures                  int
	windowStart, blockedUntil time.Time
}
type loginLimiter struct {
	mu       sync.Mutex
	attempts map[string]loginAttempt
}

func newLoginLimiter() *loginLimiter { return &loginLimiter{attempts: make(map[string]loginAttempt)} }
func (l *loginLimiter) makeRoom(ip string) {
	if _, exists := l.attempts[ip]; exists || len(l.attempts) < 1000 {
		return
	}
	var oldestKey string
	var oldest time.Time
	for key, attempt := range l.attempts {
		if oldestKey == "" || attempt.windowStart.Before(oldest) {
			oldestKey, oldest = key, attempt.windowStart
		}
	}
	delete(l.attempts, oldestKey)
}
func (l *loginLimiter) allow(ip string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := time.Now()
	item := l.attempts[ip]
	if now.Sub(item.windowStart) > 10*time.Minute {
		delete(l.attempts, ip)
		return true
	}
	return !now.Before(item.blockedUntil)
}
func (l *loginLimiter) failure(ip string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.makeRoom(ip)
	now := time.Now()
	item := l.attempts[ip]
	if item.windowStart.IsZero() || now.Sub(item.windowStart) > 10*time.Minute {
		item = loginAttempt{windowStart: now}
	}
	item.failures++
	if item.failures >= 5 {
		shift := min(item.failures-5, 8)
		item.blockedUntil = now.Add(time.Second * time.Duration(1<<shift))
	}
	l.attempts[ip] = item
}
func (l *loginLimiter) success(ip string) { l.mu.Lock(); delete(l.attempts, ip); l.mu.Unlock() }
func clientIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err == nil {
		return host
	}
	return r.RemoteAddr
}

type contextKey string

const sessionContextKey contextKey = "session"

func (a *App) withBase(path string) string {
	return strings.TrimRight(a.cfg.BaseHref, "/") + path
}

func (a *App) routes() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("POST /api/v1/plugin-records", a.pushPluginRecord)
	mux.Handle("GET /ui/device-history", a.requireAuth(http.HandlerFunc(a.deviceHistoryFragment)))
	mux.Handle("GET /ui/sim-history", a.requireAuth(http.HandlerFunc(a.simHistory)))
	mux.Handle("POST /ui/sim-failover", a.requireAuth(http.HandlerFunc(a.saveFailover)))
	staticFS, _ := fs.Sub(webFiles, "web/static")
	mux.Handle("GET /static/", http.StripPrefix("/static/", http.FileServer(http.FS(staticFS))))
	mux.Handle("GET "+staticVersionPath, http.StripPrefix(staticVersionPath, http.FileServer(http.FS(staticFS))))
	mux.HandleFunc("GET /manifest.webmanifest", a.servePWAFile("/manifest.webmanifest", "application/manifest+json"))
	mux.HandleFunc("GET /offline.html", a.servePWAFile("/offline.html", "text/html; charset=utf-8"))
	mux.HandleFunc("GET /sw.js", a.serviceWorker)
	mux.HandleFunc("GET /healthz", a.health)
	mux.HandleFunc("GET /login", a.loginPage)
	mux.HandleFunc("POST /login", a.login)
	mux.Handle("GET /{$}", a.requireAuth(http.HandlerFunc(a.dashboard)))
	mux.Handle("GET /diagnostics", a.requireAuth(http.HandlerFunc(a.dashboard)))
	mux.Handle("GET /history", a.requireAuth(http.HandlerFunc(a.dashboard)))
	mux.Handle("GET /settings", a.requireAuth(http.HandlerFunc(a.dashboard)))
	mux.Handle("POST /logout", a.requireAuth(http.HandlerFunc(a.logout)))
	mux.Handle("GET /ui/summary", a.requireAuth(http.HandlerFunc(a.summaryFragment)))
	mux.Handle("GET /ui/metrics", a.requireAuth(http.HandlerFunc(a.metricsFragment)))
	mux.Handle("GET /ui/dns-paths", a.requireAuth(http.HandlerFunc(a.dnsPathsFragment)))
	mux.Handle("GET /ui/assets", a.requireAuth(http.HandlerFunc(a.assetsFragment)))
	mux.Handle("GET /ui/incidents", a.requireAuth(http.HandlerFunc(a.incidentsFragment)))
	mux.Handle("GET /ui/incidents/{id}", a.requireAuth(http.HandlerFunc(a.incidentDetailFragment)))
	mux.Handle("GET /ui/windows/{id}", a.requireAuth(http.HandlerFunc(a.windowDetailFragment)))
	mux.Handle("GET /ui/layers", a.requireAuth(http.HandlerFunc(a.layersFragment)))
	mux.Handle("GET /ui/modem", a.requireAuth(http.HandlerFunc(a.modemFragment)))
	mux.Handle("POST /ui/modem/fetch", a.requireAuth(http.HandlerFunc(a.fetchModem)))
	mux.Handle("GET /ui/modem/sim", a.requireAuth(http.HandlerFunc(a.simFragment)))
	mux.Handle("POST /ui/modem/sim", a.requireAuth(http.HandlerFunc(a.switchSIM)))
	mux.Handle("POST /ui/force-probes", a.requireAuth(http.HandlerFunc(a.forceProbes)))
	mux.Handle("GET /ui/compare", a.requireAuth(http.HandlerFunc(a.compareFragment)))
	mux.Handle("GET /ui/history-charts", a.requireAuth(http.HandlerFunc(a.chartFragment)))
	mux.Handle("GET /ui/radio-chart", a.requireAuth(http.HandlerFunc(a.chartFragment)))
	mux.Handle("POST /ui/annotations", a.requireAuth(http.HandlerFunc(a.createAnnotation)))
	mux.Handle("GET /ui/settings", a.requireAuth(http.HandlerFunc(a.settingsFragment)))
	mux.Handle("GET /ui/connections/{card}", a.requireAuth(http.HandlerFunc(a.connectionCard)))
	mux.Handle("POST /ui/settings", a.requireAuth(http.HandlerFunc(a.saveSettings)))
	mux.Handle("POST /ui/settings/diagnostics", a.requireAuth(http.HandlerFunc(a.saveDiagnosticSettings)))
	mux.Handle("POST /ui/settings/digests", a.requireAuth(http.HandlerFunc(a.saveDigestSettings)))
	mux.Handle("POST /ui/modem-recovery", a.requireAuth(http.HandlerFunc(a.saveModemRecovery)))
	mux.Handle("GET /ui/modem-recovery", a.requireAuth(http.HandlerFunc(a.modemRecoveryFragment)))
	mux.Handle("POST /ui/clear-data", a.requireAuth(http.HandlerFunc(a.clearData)))
	mux.Handle("POST /ui/pihole-api-health", a.requireAuth(http.HandlerFunc(a.checkDNSHealth)))
	mux.Handle("POST /ui/dns-health", a.requireAuth(http.HandlerFunc(a.checkDNSHealth)))
	mux.Handle("POST /ui/teltonika-health", a.requireAuth(http.HandlerFunc(a.checkRadioHealth)))
	mux.Handle("POST /ui/radio-health", a.requireAuth(http.HandlerFunc(a.checkRadioHealth)))
	mux.Handle("POST /ui/smtp-health", a.requireAuth(http.HandlerFunc(a.checkSMTPHealth)))
	mux.Handle("POST /ui/mqtt-health", a.requireAuth(http.HandlerFunc(a.checkMQTTHealth)))
	mux.Handle("GET /ui/exports", a.requireAuth(http.HandlerFunc(a.exportsFragment)))
	mux.Handle("POST /ui/exports", a.requireAuth(http.HandlerFunc(a.createExport)))
	mux.Handle("POST /ui/exports/{id}/delete", a.requireAuth(http.HandlerFunc(a.deleteExport)))
	mux.Handle("GET /exports/{id}/download", a.requireAuth(http.HandlerFunc(a.downloadExport)))
	for id, device := range a.devices {
		prefix := "/devices/" + id
		panel := http.NewServeMux()
		panel.HandleFunc("GET /diagnostics", device.dashboard)
		panel.HandleFunc("GET /ui/modem", device.modemFragment)
		panel.HandleFunc("GET /ui/radio-chart", device.chartFragment)
		panel.HandleFunc("POST /ui/modem/fetch", device.fetchModem)
		panel.HandleFunc("GET /ui/modem/sim", device.simFragment)
		panel.HandleFunc("POST /ui/modem/sim", device.switchSIM)
		panel.HandleFunc("GET /ui/modem-recovery", device.modemRecoveryFragment)
		panel.HandleFunc("POST /ui/modem-recovery", device.saveModemRecovery)
		panel.HandleFunc("POST /ui/teltonika-health", device.checkRadioHealth)
		panel.HandleFunc("POST /ui/radio-health", device.checkRadioHealth)
		panel.HandleFunc("GET /ui/teltonika-health", device.radioHealthPanel)
		panel.HandleFunc("GET /ui/radio-health", device.radioHealthPanel)
		panel.HandleFunc("GET /ui/connections/radio-health", device.radioHealthPanel)
		mux.Handle(prefix+"/", a.requireAuth(http.StripPrefix(prefix, panel)))
	}
	if prefix := a.withBase(""); prefix != "" {
		root := http.NewServeMux()
		root.HandleFunc("GET /healthz", a.health)
		root.Handle(prefix+"/", http.StripPrefix(prefix, mux))
		return a.securityHeaders(root)
	}
	return a.securityHeaders(mux)
}

func (a *App) securityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("Referrer-Policy", "no-referrer")
		w.Header().Set("Content-Security-Policy", "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:")
		if !strings.HasPrefix(r.URL.Path, a.withBase("/static/")) {
			w.Header().Set("Cache-Control", "no-store")
		}
		next.ServeHTTP(w, r)
	})
}

func (a *App) health(w http.ResponseWriter, r *http.Request) {
	if err := a.db.PingContext(r.Context()); err != nil {
		http.Error(w, "database unavailable", http.StatusServiceUnavailable)
		return
	}
	a.healthMu.RLock()
	lastPersist, persistErr := a.lastPersist, a.lastPersistErr
	a.healthMu.RUnlock()
	if time.Since(a.startedAt) > time.Minute && (lastPersist.IsZero() || time.Since(lastPersist) > time.Minute) {
		message := "probe scheduler has not persisted a cycle recently"
		if persistErr != nil {
			message += ": " + persistErr.Error()
		}
		http.Error(w, message, http.StatusServiceUnavailable)
		return
	}
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	_, _ = w.Write([]byte("ok\n"))
}

func (a *App) loginPage(w http.ResponseWriter, r *http.Request) {
	if _, err := a.requestSession(w, r); err == nil {
		http.Redirect(w, r, a.withBase("/"), http.StatusSeeOther)
		return
	} else if !errors.Is(err, sql.ErrNoRows) {
		http.Error(w, "session unavailable", http.StatusServiceUnavailable)
		return
	}
	a.render(w, "login.html", map[string]any{"Error": r.URL.Query().Get("error") != ""})
}

func (a *App) login(w http.ResponseWriter, r *http.Request) {
	ip := clientIP(r)
	if !a.loginLimiter.allow(ip) {
		w.Header().Set("Retry-After", "2")
		http.Error(w, "too many login attempts", http.StatusTooManyRequests)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 4096)
	if err := r.ParseForm(); err != nil {
		http.Error(w, "invalid form", http.StatusBadRequest)
		return
	}
	want, got := sha256.Sum256([]byte(a.cfg.Password)), sha256.Sum256([]byte(r.FormValue("password")))
	if subtle.ConstantTimeCompare(want[:], got[:]) != 1 {
		a.loginLimiter.failure(ip)
		authRedirect(w, r, a.withBase("/login?error=1"))
		return
	}
	err := a.startSession(w, r)
	if err != nil {
		http.Error(w, "secure session creation failed", http.StatusInternalServerError)
		return
	}
	a.loginLimiter.success(ip)
	authRedirect(w, r, a.withBase("/"))
}

func authRedirect(w http.ResponseWriter, r *http.Request, destination string) {
	if r.Header.Get("Accept") == "application/json" {
		w.Header().Set("Location", destination)
		w.WriteHeader(http.StatusNoContent)
		return
	}
	http.Redirect(w, r, destination, http.StatusSeeOther)
}

func (a *App) logout(w http.ResponseWriter, r *http.Request) {
	if !a.validCSRF(r) {
		http.Error(w, "invalid CSRF token", http.StatusForbidden)
		return
	}
	s := r.Context().Value(sessionContextKey).(session)
	if _, err := a.db.ExecContext(r.Context(), `DELETE FROM refresh_sessions WHERE id=?`, s.ID); err != nil {
		http.Error(w, "logout failed", http.StatusServiceUnavailable)
		return
	}
	a.sessionCookie(w, "ia_session", "", -1)
	a.sessionCookie(w, "ia_refresh", "", -1)
	authRedirect(w, r, a.withBase("/login"))
}

func (a *App) requireAuth(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s, err := a.requestSession(w, r)
		if err != nil {
			if !errors.Is(err, sql.ErrNoRows) {
				http.Error(w, "session unavailable", http.StatusServiceUnavailable)
				return
			}
			if r.Header.Get("X-Panel-Request") == "true" || strings.HasPrefix(r.URL.Path, "/ui/") {
				http.Error(w, "session expired", http.StatusUnauthorized)
			} else {
				http.Redirect(w, r, a.withBase("/login"), http.StatusSeeOther)
			}
			return
		}
		// An open pre-SPA tab cannot interpret the new fragments or their confirmations.
		if r.Header.Get("HX-Request") == "true" {
			w.Header().Set("HX-Refresh", "true")
			w.WriteHeader(http.StatusOK)
			return
		}
		next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), sessionContextKey, s)))
	})
}

func (a *App) validCSRF(r *http.Request) bool {
	s, ok := r.Context().Value(sessionContextKey).(session)
	if !ok {
		return false
	}
	want, got := sha256.Sum256([]byte(s.CSRF)), sha256.Sum256([]byte(r.FormValue("csrf")))
	return subtle.ConstantTimeCompare(want[:], got[:]) == 1
}

func (a *App) dashboard(w http.ResponseWriter, r *http.Request) {
	s := r.Context().Value(sessionContextKey).(session)
	page, title := "overview", "Overview"
	switch r.URL.Path {
	case "/diagnostics":
		page, title = "diagnostics", "Diagnostics"
	case "/history":
		page, title = "history", "History"
	case "/settings":
		page, title = "settings", "Settings"
	}
	root := a
	if a.host != nil {
		root = a.host
		title = a.deviceName(a.deviceID()) + " diagnostics"
	}
	view := "dashboard.html"
	if r.Header.Get("X-Page-View") == "main" {
		view = "page-main.html"
	}
	a.render(w, view, map[string]any{"CSRF": s.CSRF, "Modem": a.device != nil, "Page": page, "Title": title, "DeviceView": a.host != nil, "DeviceID": a.deviceID(), "Plugins": len(a.cfg.Plugins) > 0, "DeviceLinks": root.devices, "Root": root.withBase(""), "PrimaryName": root.deviceName(root.deviceID())})
}

func (a *App) summaryFragment(w http.ResponseWriter, r *http.Request) {
	summary, err := a.dashboardSummary(r.Context())
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	a.render(w, "summary.html", summary)
}

func (a *App) windowSummary(ctx context.Context) (DashboardSummary, int, error) {
	s := DashboardSummary{Severity: Info, Status: "Collecting data"}
	cutoff := dbTime(time.Now().Add(-24 * time.Hour))
	var total, successful int
	err := a.db.QueryRowContext(ctx, `SELECT COUNT(*), COALESCE(SUM(success),0)
FROM samples WHERE probe_type='aggregate' AND forced=0 AND created_at >= ?`, cutoff).Scan(&total, &successful)
	if err != nil {
		return s, 0, err
	}
	if total > 0 {
		s.Availability24 = float64(successful) * 100 / float64(total)
	}
	err = a.db.QueryRowContext(ctx, `SELECT COALESCE(SUM(severity='warning'),0), COALESCE(SUM(severity='error'),0), COALESCE(SUM(severity='critical'),0)
FROM incidents WHERE started_at>=? OR ended_at IS NULL OR ended_at>=?`, cutoff, cutoff).Scan(&s.Warnings24, &s.Errors24, &s.Critical24)
	return s, total, err
}

func (a *App) latestNetwork(ctx context.Context, s *DashboardSummary) error {
	var last string
	var severity Severity
	if err := a.db.QueryRowContext(ctx, `SELECT created_at, severity FROM samples WHERE probe_type='aggregate' ORDER BY created_at DESC,id DESC LIMIT 1`).Scan(&last, &severity); err == nil {
		s.LastSampleAt, err = parseDBTime(last)
		if err != nil {
			return err
		}
		s.Severity, s.Status = severity, "Internet healthy"
	} else if !errors.Is(err, sql.ErrNoRows) {
		return err
	}
	return nil
}

func (a *App) dashboardSummary(ctx context.Context) (DashboardSummary, error) {
	s, total, err := a.windowSummary(ctx)
	if err != nil {
		return s, err
	}
	s.Cycles24 = total
	if err := a.latestNetwork(ctx, &s); err != nil {
		return s, err
	}
	s.ActiveIncident, err = activeIncident(ctx, a.db)
	if s.ActiveIncident != nil {
		s.Severity, s.Status = s.ActiveIncident.Severity, s.ActiveIncident.Summary
	}
	return s, err
}

func (a *App) metricsFragment(w http.ResponseWriter, r *http.Request) {
	samples, err := recentDegradedSamples(r.Context(), a.db, time.Now().Add(-24*time.Hour), 100)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	a.render(w, "metrics.html", map[string]any{"Samples": samples})
}

type dnsPathView struct {
	Label  string
	Sample *Sample
	Stale  bool
}

func (a *App) dnsPathsFragment(w http.ResponseWriter, r *http.Request) {
	definitions := []struct{ kind, target, label string }{
		{"dns", "pihole", "Local DNS TCP"},
		{"dns", "pihole-udp", "Local DNS UDP"},
		{"dns", "public-dns", "Direct UDP"},
		{"doh", "direct-doh", "Direct DoH"},
	}
	paths := make([]dnsPathView, 0, len(definitions))
	for _, definition := range definitions {
		sample, err := latestSampleByTarget(r.Context(), a.db, definition.kind, definition.target)
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		paths = append(paths, dnsPathView{Label: definition.label, Sample: sample, Stale: sample != nil && time.Since(sample.CreatedAt) > 45*time.Second})
	}
	if a.currentDiagnostics().Diagnostics.PublicTCP {
		s, err := a.publicTCP(r.Context())
		if err != nil {
			http.Error(w, "DNS control unavailable", http.StatusInternalServerError)
			return
		}
		paths = append(paths, dnsPathView{Label: "Direct TCP (diagnostic)", Sample: s, Stale: s != nil && time.Since(s.CreatedAt) > 45*time.Second})
	}
	a.render(w, "dns-paths.html", map[string]any{"Paths": paths})
}

type assetPathView struct {
	Name     string
	Interval string
	Sample   *Sample
	Stale    bool
}

func (a *App) assetsFragment(w http.ResponseWriter, r *http.Request) {
	configured, _ := setting(r.Context(), a.db, "asset_targets")
	targets, err := parseAssetTargets(configured)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	assets := make([]assetPathView, 0, len(targets))
	for _, target := range targets {
		sample, err := latestSampleByTarget(r.Context(), a.db, "asset", assetSampleTarget(target))
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		interval, staleAfter := "every 30s", 75*time.Second
		if target.CacheBust {
			interval, staleAfter = "every 5m · cache-busted", 11*time.Minute
		}
		assets = append(assets, assetPathView{Name: target.Name, Interval: interval, Sample: sample, Stale: sample != nil && time.Since(sample.CreatedAt) > staleAfter})
	}
	a.render(w, "assets.html", map[string]any{"Assets": assets})
}

func (a *App) incidentsFragment(w http.ResponseWriter, r *http.Request) {
	page, _ := strconv.Atoi(r.URL.Query().Get("page"))
	if page < 0 {
		page = 0
	}
	active := r.URL.Query().Get("active") == "1"
	var incidents []Incident
	var hasMore bool
	var err error
	if active {
		page = 0
		incidents, err = activeIncidents(r.Context(), a.db)
	} else {
		incidents, hasMore, err = incidentPage(r.Context(), a.db, 50, page*50)
	}
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	if active {
		sort.SliceStable(incidents, func(i, j int) bool { return severityRank(incidents[i].Severity) > severityRank(incidents[j].Severity) })
	}
	views := make([]incidentView, 0, len(incidents))
	for _, incident := range incidents {
		views = append(views, a.toIncidentView(incident, false))
	}
	var windows []windowSummary
	if !active && page == 0 {
		windows = a.recentWindows(r.Context())
	}
	a.render(w, "incidents.html", map[string]any{"Windows": windows, "Incidents": views, "ActiveOnly": active, "Page": page, "DisplayPage": page + 1, "Previous": !active && page > 0, "PreviousPage": max(page-1, 0), "Next": hasMore, "NextPage": page + 1})
}

type incidentView struct {
	Incident
	Classification         string
	WindowID               int64
	EvidenceItems          []string
	ContradictionItems     []string
	Events                 string
	Timeline               []string
	Boundaries             []string
	Chart                  *chartView
	PreviousPage, NextPage int
	HasPrevious, HasNext   bool
}

func (a *App) toIncidentView(incident Incident, withTimeline bool) incidentView {
	view := incidentView{Incident: incident}
	doc := parseEvidenceDoc(incident.Evidence)
	view.Classification = doc.Classification
	view.EvidenceItems, view.ContradictionItems = doc.Evidence, doc.Contradictions
	if len(doc.Contradictions) == 0 && incident.Contradictions != "" {
		view.ContradictionItems = strings.Split(incident.Contradictions, "\n")
	}
	view.Events = strings.Join(doc.Events, "\n")
	if view.Events == "" && doc.Classification == "" {
		view.Events = incident.Evidence
	}
	if withTimeline {
		a.incidentTimeline(context.Background(), &view, 0)
	}
	return view
}

type timelineEntry struct {
	at   time.Time
	line string
}

func formatIncidentTimeline(samples []Sample, modem []ModemSample, loc *time.Location, events ...timelineEntry) []string {
	if loc == nil {
		loc = time.UTC
	}
	entries := make([]timelineEntry, 0, len(samples)+len(modem))
	entries = append(entries, events...)
	for _, s := range samples {
		state := strings.ToUpper(string(s.Severity))
		if s.Success && s.Severity == Info {
			state = "OK"
		}
		if s.ProbeType == "icmp-burst" && s.Mbps > 0 {
			state = "LOSS"
		}
		detail := "-"
		if s.ProbeType == "icmp-burst" && s.Bytes > 0 {
			detail = fmt.Sprintf("%.0f%% loss", s.Mbps)
		} else if s.HasDuration() {
			detail = fmt.Sprintf("%.0f ms", s.DurationMS)
		}
		if s.ProbeStage != "" {
			detail += "  " + s.ProbeStage + " " + s.NetworkResult
		}
		if s.ID > 0 {
			detail += fmt.Sprintf("  #%d", s.ID)
		}
		if ev := s.connectEvidence(); ev == retryConfirmed || ev == retrySuspected {
			detail += "  " + string(ev)
		}
		if s.details != nil && s.details.Forced {
			detail += " forced"
		}
		if d := s.details; d != nil && d.Version > 0 {
			if d.Peer != "" {
				detail += fmt.Sprintf(" %s IPv%d", d.Peer, d.Family)
			}
			if d.Protocol != "" {
				detail += " " + d.Protocol
			}
			if d.SocketStatus != "" {
				detail += " tcp_info=" + d.SocketStatus
			}
			if d.ConnectRetries != nil {
				detail += fmt.Sprintf(" connect retries %d", *d.ConnectRetries)
			}
			if s.TLSMS > 0 {
				detail += fmt.Sprintf(" TLS %.1f ms", s.TLSMS)
			}
			if s.TTFBMS > 0 {
				detail += fmt.Sprintf(" TTFB %.1f ms", s.TTFBMS)
			}
			if s.ConnectMS > 0 {
				detail += fmt.Sprintf(" connect %.1f ms", s.ConnectMS)
			}
			if d.ResolveMS != nil {
				detail += fmt.Sprintf(" resolution %.1f ms", *d.ResolveMS)
			}
			if d.WriteMS != nil {
				detail += fmt.Sprintf(" write %.1f ms", *d.WriteMS)
			}
			if d.ReadMS != nil {
				detail += fmt.Sprintf(" read %.1f ms", *d.ReadMS)
			}
			if d.BodyMS != nil {
				detail += fmt.Sprintf(" body %.1f ms", *d.BodyMS)
			}
			if d.DataRetries != nil && *d.DataRetries > 0 {
				detail += fmt.Sprintf(" established retransmissions %d", *d.DataRetries)
			}
		}
		entries = append(entries, timelineEntry{at: s.CreatedAt, line: fmt.Sprintf("%-22s %-8s %s", s.Target, state, detail)})
	}
	for _, s := range modem {
		line := s.evidenceLine()
		if line == "" {
			line = s.Message
		}
		if line == "" {
			line = "no radio metrics"
		}
		if s.Source != "" {
			line += " [" + s.Source + "]"
		}
		entries = append(entries, timelineEntry{at: s.CreatedAt, line: "mobile radio           INFO     " + line})
	}
	sort.SliceStable(entries, func(i, j int) bool { return entries[i].at.Before(entries[j].at) })
	lines := make([]string, 0, len(entries))
	for _, entry := range entries {
		lines = append(lines, fmt.Sprintf("%s  %s", entry.at.In(loc).Format("15:04:05.000"), entry.line))
	}
	return lines
}

func (a *App) incidentDetailFragment(w http.ResponseWriter, r *http.Request) {
	id, _ := strconv.ParseInt(r.PathValue("id"), 10, 64)
	incident, err := incidentByID(r.Context(), a.db, id)
	if err != nil || incident == nil {
		http.Error(w, "incident not found", http.StatusNotFound)
		return
	}
	a.renderTimeline(w, r, a.toIncidentView(*incident, false))
}

func (a *App) windowDetailFragment(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id < 1 {
		http.NotFound(w, r)
		return
	}
	a.renderTimeline(w, r, incidentView{WindowID: id})
}

func (a *App) renderTimeline(w http.ResponseWriter, r *http.Request, view incidentView) {
	page, _ := strconv.Atoi(r.URL.Query().Get("page"))
	a.incidentTimeline(r.Context(), &view, max(0, min(page, 100000)))
	if view.WindowID != 0 && len(view.Boundaries) == 0 {
		http.NotFound(w, r)
		return
	}
	a.render(w, "incident-detail.html", view)
}

func (a *App) layersFragment(w http.ResponseWriter, r *http.Request) {
	settings := a.currentDiagnostics()
	a.netMu.RLock()
	info := a.netInfo
	a.netMu.RUnlock()
	hasISPHop := a.cfg.ISPHopAddr != "" || settings.discoverHop() && info.ISPHop != ""
	type layer struct {
		Label  string
		Sample *Sample
		Stale  bool
	}
	defs := []struct{ target, label string }{
		{"icmp:pihole", "Local resolver ping"},
		{"icmp:gateway", "Gateway ping"},
		{"icmp:isp_hop", "ISP hop ping"},
		{"icmp:internet", "Internet ping"},
	}
	layers := make([]layer, 0, len(defs)+6)
	for _, def := range defs {
		if !settings.PingEnabled || def.target == "icmp:isp_hop" && !hasISPHop {
			continue
		}
		sample, err := latestSampleByTarget(r.Context(), a.db, "icmp-burst", def.target)
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		layers = append(layers, layer{Label: def.label, Sample: sample, Stale: sample != nil && time.Since(sample.CreatedAt) > 10*time.Minute})
	}
	for _, control := range a.cfg.tcpControls() {
		sample, err := latestSampleByTarget(r.Context(), a.db, "tcp", tcpSampleTarget(control.Name))
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		if sample != nil && sample.details != nil && sample.details.Version > 0 {
			d := sample.details
			sample.Message += fmt.Sprintf(" · %s · %s", d.Peer, sample.connectEvidence())
			if d.SocketStatus != "" {
				sample.Message += " · TCP_INFO " + d.SocketStatus
			}
		}
		layers = append(layers, layer{Label: "TCP " + control.Name, Sample: sample, Stale: sample != nil && time.Since(sample.CreatedAt) > 45*time.Second})
	}
	if settings.Diagnostics.Pair {
		var raw string
		var m measuredSample
		if a.db.QueryRowContext(r.Context(), `SELECT record FROM diagnostic_observations WHERE kind='pair' AND source='http' ORDER BY created_at DESC,id DESC LIMIT 1`).Scan(&raw) == nil && json.Unmarshal([]byte(raw), &m) == nil {
			m.Message = m.Comparison + " · " + m.NetworkLabel()
			if m.IsProbeHealth() {
				m.Message = m.Comparison + " · " + m.ControlLabel()
			}
			layers = append(layers, layer{Label: "Persistent HTTP (diagnostic)", Sample: &m.Sample, Stale: time.Since(m.CreatedAt) > time.Minute})
		}
	}
	view := map[string]any{"Layers": layers, "Net": info}
	a.addWANView(r.Context(), view)
	a.render(w, "layers.html", view)
}

func (a *App) addWANView(ctx context.Context, view map[string]any) {
	if source := a.cfg.Diagnostics.WANSource; source != "" {
		view["WANSource"] = source
		view["WAN"] = "No WAN observation available"
		if detail, at, err := latestWANDetail(ctx, a.db, source); err == nil {
			view["WAN"], view["WANTime"], view["WANStale"] = detail.summary(), at, time.Since(at) > a.wanFreshness(source, detail)
		}
	}
}

func radioText(v *float64, unit string, prec int) string {
	if v == nil {
		return "-"
	}
	return strconv.FormatFloat(*v, 'f', prec, 64) + " " + unit
}

func nullRadio(n sql.NullFloat64, unit string, prec int) string {
	if !n.Valid {
		return "-"
	}
	v := n.Float64
	return radioText(&v, unit, prec)
}

func (a *App) modemFragment(w http.ResponseWriter, r *http.Request) {
	a.writeModem(w, r, "")
}

func (a *App) fetchModem(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, 1024)
	if err := r.ParseForm(); err != nil || !a.validCSRF(r) {
		http.Error(w, "invalid request", http.StatusForbidden)
		return
	}
	if !a.supportsDevice("read_radio") {
		http.Error(w, "This device does not support fetching radio statistics.", http.StatusBadRequest)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 2*deviceTimeout+2*time.Second)
	defer cancel()
	sample, skipped, err := a.takeModemSample(ctx, true)
	fetchErr := ""
	if err != nil {
		fetchErr = "Fetch failed: " + deviceErrorCategory(err)
	} else if !skipped {
		a.updateRadioIncident(ctx, sample)
	}
	a.writeModem(w, r, fetchErr)
}

func (a *App) forceProbes(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, 1024)
	if err := r.ParseForm(); err != nil || !a.validCSRF(r) {
		http.Error(w, "invalid request", http.StatusForbidden)
		return
	}
	mode := r.FormValue("mode")
	if mode != "all" && mode != "gated" && mode != "icmp" {
		http.Error(w, "invalid request", http.StatusBadRequest)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Minute)
	defer cancel()
	msg, err := a.runForced(ctx, mode)
	style := "muted"
	if err != nil {
		msg = err.Error()
		style = "alert error"
	}
	w.Header().Set("X-Panel-Event", "refresh-probes")
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	fmt.Fprintf(w, `<span class="%s">%s</span>`, style, template.HTMLEscapeString(msg))
}

func (a *App) writeModem(w http.ResponseWriter, r *http.Request, fetchErr string) {
	templateName := "modem.html"
	if r.URL.Query().Get("compact") == "1" {
		templateName = "modem-summary.html"
	}
	if a.device == nil {
		a.render(w, templateName, map[string]any{"Configured": false, "Error": fetchErr})
		return
	}
	sample, err := latestModemSample(r.Context(), a.db, a.deviceID())
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	stats, err := modemStatsSince(r.Context(), a.db, time.Now().Add(-24*time.Hour), a.deviceID())
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	view := map[string]any{"Configured": true, "Samples24": stats.Samples, "Error": fetchErr}
	if templateName == "modem-summary.html" {
		view["Recovery"] = a.modemRecoveryView(r.Context())
	} else if detail, at, err := latestRadioDetail(r.Context(), a.db, a.deviceID()); err == nil {
		view["Carriers"] = detail.Carriers
		if detail.Status == "carrier_only" && a.historyOwner().cfg.Diagnostics.WANSource == a.deviceID() {
			view["RadioDetail"], view["RadioTime"], view["RadioStale"] = detail.summary(), at, time.Since(at) > a.wanFreshness(a.deviceID(), detail)
			detail, at, err = radioDetailAt(r.Context(), a.db, a.deviceID(), at, true)
		}
		if err == nil {
			view["WAN"], view["WANTime"], view["WANStale"] = detail.summary(), at, time.Since(at) > a.wanFreshness(a.deviceID(), detail)
		}
	}
	if sample != nil {
		view["Sample"] = sample
		view["RSSI"] = radioText(sample.RSSI, "dBm", 0)
		view["RSRP"] = radioText(sample.RSRP, "dBm", 0)
		view["RSRQ"] = radioText(sample.RSRQ, "dB", 0)
		view["SINR"] = radioText(sample.SINR, "dB", 1)
		if sample.RSCP != nil {
			view["RSCP"] = radioText(sample.RSCP, "dBm", 0)
		}
		if sample.EcIo != nil {
			view["EcIo"] = radioText(sample.EcIo, "dB", 1)
		}
		view["MinRSRP"] = nullRadio(stats.MinRSRP, "dBm", 0)
		view["MaxRSRP"] = nullRadio(stats.MaxRSRP, "dBm", 0)
		view["MinSINR"] = nullRadio(stats.MinSINR, "dB", 1)
		view["MaxSINR"] = nullRadio(stats.MaxSINR, "dB", 1)
		grade := radioGrade(*sample)
		view["Grade"] = grade
		view["Stale"] = time.Since(sample.CreatedAt) > 2*devicePollInterval
		switch grade {
		case "poor":
			view["GradeSeverity"] = "error"
		case "fair":
			view["GradeSeverity"] = "warning"
		default:
			view["GradeSeverity"] = "info"
		}
	}
	a.render(w, templateName, view)
}

func (a *App) compareFragment(w http.ResponseWriter, r *http.Request) {
	slot := a.historyOwner().reportSlot
	select {
	case slot <- struct{}{}:
		defer func() { <-slot }()
	default:
		w.Header().Set("Retry-After", "5")
		http.Error(w, "Another report is running. Please retry shortly.", http.StatusTooManyRequests)
		return
	}
	now := time.Now()
	rangeName := r.URL.Query().Get("range")
	var aFrom, aTo, bFrom, bTo time.Time
	labelA, labelB := "last 24h", "previous 24h"
	switch rangeName {
	case "week":
		aFrom, aTo = now.Add(-7*24*time.Hour), now
		bFrom, bTo = now.Add(-14*24*time.Hour), now.Add(-7*24*time.Hour)
		labelA, labelB = "this week", "previous week"
	default:
		rangeName = "24h"
		aFrom, aTo = now.Add(-24*time.Hour), now
		bFrom, bTo = now.Add(-48*time.Hour), now.Add(-24*time.Hour)
	}
	ctx := r.Context()
	tx, err := a.db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		http.Error(w, "Comparison unavailable", http.StatusServiceUnavailable)
		return
	}
	defer tx.Rollback()
	name := "compare.html"
	var data map[string]any
	if r.URL.Query().Get("evidence") == "1" {
		name = "comparison-evidence.html"
		data = map[string]any{
			"LabelA": labelA, "LabelB": labelB,
			"A": networkReport(ctx, tx, aFrom, aTo),
			"B": networkReport(ctx, tx, bFrom, bTo),
		}
	} else {
		left, right := periodStats(ctx, tx, aFrom, aTo), periodStats(ctx, tx, bFrom, bTo)
		left.Label, right.Label = labelA, labelB
		data = map[string]any{"A": left, "B": right, "Range": rangeName}
	}
	if err := tx.Commit(); err != nil {
		http.Error(w, "Comparison unavailable", http.StatusServiceUnavailable)
		return
	}
	a.render(w, name, data)
}

func invalidField(w http.ResponseWriter, name, message string) {
	w.Header().Set("X-Panel-Field", name)
	http.Error(w, message, http.StatusBadRequest)
}

func (a *App) createAnnotation(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, 4096)
	if err := r.ParseForm(); err != nil || !a.validCSRF(r) {
		http.Error(w, "invalid request", http.StatusForbidden)
		return
	}
	if kind := r.FormValue("kind"); kind != "" {
		start, e1 := time.Parse(time.RFC3339, r.FormValue("start"))
		end, e2 := time.Parse(time.RFC3339, r.FormValue("end"))
		note := strings.TrimSpace(r.FormValue("note"))
		switch {
		case note == "" || len([]rune(note)) > 500:
			invalidField(w, "note", "Enter a network change note of 1 to 500 characters.")
			return
		case kind != "maintenance" && kind != "power_loss" && kind != "experiment" && kind != "planned_change":
			invalidField(w, "kind", "Choose a network change type.")
			return
		case e1 != nil:
			invalidField(w, "start", "Enter a start time with a time zone, for example 2026-01-02T10:00:00+01:00.")
			return
		case e2 != nil:
			invalidField(w, "end", "Enter an end time with a time zone, for example 2026-01-02T11:00:00+01:00.")
			return
		case !start.Before(end):
			invalidField(w, "end", "Choose an end time after the start time.")
			return
		}
		if _, err := a.db.ExecContext(r.Context(), `INSERT INTO diagnostic_intervals(start_at,end_at,kind,label) VALUES(?,?,?,?)`, dbTime(start), dbTime(end), kind, note); err != nil {
			http.Error(w, "could not save network interval", http.StatusInternalServerError)
			return
		}
	} else if err := insertAnnotation(r.Context(), a.db, r.FormValue("note")); err != nil {
		if errors.Is(err, errAnnotationRequired) || errors.Is(err, errAnnotationTooLong) {
			invalidField(w, "note", err.Error())
		} else {
			a.logger.Error("save network annotation", "error", err)
			http.Error(w, "could not save network note", http.StatusInternalServerError)
		}
		return
	}
	r.URL.RawQuery = "saved=1"
	a.renderSettings(w, r, "network-changes.html")
}

func (a *App) settingsFragment(w http.ResponseWriter, r *http.Request) {
	a.renderSettings(w, r, "settings.html")
}

func (a *App) renderSettings(w http.ResponseWriter, r *http.Request, templateName string) {
	profile, _ := setting(r.Context(), a.db, "profile")
	assetTargets, _ := setting(r.Context(), a.db, "asset_targets")
	s := r.Context().Value(sessionContextKey).(session)
	a.netMu.RLock()
	info := a.netInfo
	a.netMu.RUnlock()
	notes, _ := recentAnnotations(r.Context(), a.db, 8)
	periods, _ := intervals(r.Context(), a.db, time.Time{}, time.Date(9999, 12, 31, 23, 59, 59, 0, time.UTC))
	periods = periods[max(0, len(periods)-8):]
	var cards []healthCardView
	if dns := a.dnsHealthView(s.CSRF); dns.Configured {
		cards = append(cards, dns)
	}
	cards = append(cards, a.radioHealthView(s.CSRF))
	var mail emailPreferences
	if a.cfg.smtpEnabled() && templateName == "settings.html" {
		if err := a.loadEmailPreferences(r.Context(), &mail); err != nil {
			http.Error(w, "email settings unavailable", http.StatusInternalServerError)
			return
		}
	}
	view := map[string]any{"Intervals": periods, "Failover": a.failoverView(r.Context()), "Profile": profile, "AssetTargets": assetTargets, "CSRF": s.CSRF, "Mail": mail, "Saved": r.URL.Query().Get("saved") != "", "Cleared": r.URL.Query().Get("cleared") != "", "PluginHealth": cards, "SMTPHealth": a.smtpHealthView(s.CSRF), "MQTTHealth": a.mqttHealthView(s.CSRF), "Recovery": a.modemRecoveryView(r.Context()), "Net": info, "Annotations": notes}
	if templateName == "settings.html" {
		view["DiagnosticSettings"] = a.diagnosticSettingsView(r.Context(), s.CSRF, false)
	}
	a.render(w, templateName, view)
}

type emailPreferences struct {
	Digest                   string
	Incidents, Recovery, SIM bool
}

func (a *App) loadEmailPreferences(ctx context.Context, p *emailPreferences) error {
	return a.db.QueryRowContext(ctx, `SELECT value,incidents,recovery,sim FROM settings,email_preferences WHERE key='mail_digest' AND id=1`).Scan(&p.Digest, &p.Incidents, &p.Recovery, &p.SIM)
}

func (a *App) saveEmailPreferences(ctx context.Context, p emailPreferences) error {
	// A running incident send must finish updating its cadence before we clear it.
	a.incidentMailMu.Lock()
	defer a.incidentMailMu.Unlock()
	tx, err := a.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(ctx, `UPDATE email_preferences SET incidents=?, recovery=?, sim=? WHERE id=1`, p.Incidents, p.Recovery, p.SIM); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `UPDATE settings SET value=? WHERE key='mail_digest'`, p.Digest); err != nil {
		return err
	}
	if !p.Incidents {
		if _, err := tx.ExecContext(ctx, `DELETE FROM settings WHERE key=?`, mailCadenceKey); err != nil {
			return err
		}
	}
	if !p.Recovery {
		if _, err := tx.ExecContext(ctx, `UPDATE modem_recovery_attempts SET mail_suppressed=1 WHERE outcome<>'' AND mailed_at='' AND mail_suppressed=0`); err != nil {
			return err
		}
	}
	if !p.SIM {
		if _, err := tx.ExecContext(ctx, `UPDATE sim_switches SET mail=0 WHERE mail=1`); err != nil {
			return err
		}
	}
	return tx.Commit()
}

func (a *App) saveDigestSettings(w http.ResponseWriter, r *http.Request) {
	if !a.cfg.smtpEnabled() {
		http.NotFound(w, r)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 1024)
	if err := r.ParseForm(); err != nil || !a.validCSRF(r) {
		http.Error(w, "invalid request", http.StatusForbidden)
		return
	}
	mode := r.PostForm.Get("cadence")
	switch mode {
	case "off", "weekly", "monthly", "both":
	default:
		invalidField(w, "cadence", "Choose a digest frequency.")
		return
	}
	p := emailPreferences{Digest: mode, Incidents: r.PostForm.Has("incidents"), Recovery: r.PostForm.Has("recovery"), SIM: r.PostForm.Has("sim")}
	var err error
	if r.PostForm.Has("email_preferences") {
		err = a.saveEmailPreferences(r.Context(), p)
	} else {
		// An already-open digest-only form must not disable the new checkboxes.
		err = setSetting(r.Context(), a.db, "mail_digest", mode)
		if err == nil {
			err = a.loadEmailPreferences(r.Context(), &p)
		}
	}
	if err != nil {
		http.Error(w, "could not save email preferences", http.StatusInternalServerError)
		return
	}
	s := r.Context().Value(sessionContextKey).(session)
	a.render(w, "digest-settings.html", map[string]any{"Mail": p, "CSRF": s.CSRF, "DigestSaved": true})
}

func (a *App) clearData(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, 1024)
	if err := r.ParseForm(); err != nil || !a.validCSRF(r) {
		http.Error(w, "invalid request", http.StatusForbidden)
		return
	}
	if err := a.clearRecordedData(r.Context()); err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	r.URL.RawQuery = "cleared=1"
	w.Header().Set("X-Panel-Event", "refresh-probes")
	a.renderSettings(w, r, "maintenance-actions.html")
}

type healthCardView struct {
	PanelID    string
	Action     string
	Name       string
	Configured bool
	State      string
	Severity   string
	Message    string
	CheckedAt  time.Time
	HasChecked bool
	Checking   bool
	CSRF       string
}

func (a *App) dnsHealthView(csrf string) healthCardView {
	view := healthCardView{PanelID: "dns-health", Action: a.withBase("/ui/dns-health"), CSRF: csrf}
	if a.dnsAPI == nil || a.dnsAPI.plugin.Scripts["check_dns_health"] == "" {
		view.State, view.Severity, view.Message = "Not configured", "warning", "No DNS API health provider configured."
		return view
	}
	a.dnsHealthMu.RLock()
	status := a.dnsHealth
	a.dnsHealthMu.RUnlock()
	return a.dnsHealthViewForStatus(csrf, status)
}

func (a *App) dnsHealthViewForStatus(csrf string, status healthCheckStatus) healthCardView {
	view := healthCardView{PanelID: "dns-health", Action: a.withBase("/ui/dns-health"), Name: a.dnsAPI.plugin.Name, Configured: true, CSRF: csrf}
	view.CheckedAt, view.HasChecked = status.CheckedAt, !status.CheckedAt.IsZero()
	switch status.State {
	case "checking":
		view.Checking = true
		view.State, view.Severity, view.Message = "Checking", "warning", "Contacting "+view.Name+" API..."
	case "healthy":
		view.State, view.Severity, view.Message = "Healthy", "info", status.Message
	case "failed":
		view.State, view.Severity, view.Message = "Failed", "error", status.Message
	default:
		view.State, view.Severity, view.Message = "Not checked", "info", "Run a manual check to verify DNS provider health."
	}
	return view
}

func (a *App) checkDNSHealth(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, 1024)
	if err := r.ParseForm(); err != nil || !a.validCSRF(r) {
		http.Error(w, "invalid request", http.StatusForbidden)
		return
	}
	s := r.Context().Value(sessionContextKey).(session)
	if a.dnsAPI == nil || a.dnsAPI.plugin.Scripts["check_dns_health"] == "" {
		a.render(w, "plugin-health-content.html", a.dnsHealthView(s.CSRF))
		return
	}
	// A disconnected browser must not cancel a shared check for other waiters.
	status := a.refreshDNSHealth(context.WithoutCancel(r.Context()), r.Context())
	if status.State != "" {
		a.render(w, "plugin-health-content.html", a.dnsHealthViewForStatus(s.CSRF, status))
	}
}

func (a *App) connectionCard(w http.ResponseWriter, r *http.Request) {
	csrf := r.Context().Value(sessionContextKey).(session).CSRF
	switch r.PathValue("card") {
	case "dns-health":
		a.render(w, "plugin-health.html", a.dnsHealthView(csrf))
	case "radio-health":
		a.render(w, "plugin-health.html", a.radioHealthView(csrf))
	case "smtp-health":
		a.render(w, "smtp-health.html", a.smtpHealthView(csrf))
	case "mqtt-health":
		a.render(w, "mqtt-health.html", a.mqttHealthView(csrf))
	default:
		http.NotFound(w, r)
	}
}

func (a *App) refreshDNSHealth(ctx, waitCtx context.Context) healthCheckStatus {
	a.dnsHealthMu.Lock()
	if a.dnsCheck != nil {
		check := a.dnsCheck
		check.waiters++
		a.dnsHealthMu.Unlock()
		defer func() {
			a.dnsHealthMu.Lock()
			check.waiters--
			a.dnsHealthMu.Unlock()
		}()
		select {
		case <-waitCtx.Done():
			return healthCheckStatus{}
		case <-check.done:
			return check.status
		}
	}
	check := &dnsHealthCheck{done: make(chan struct{})}
	a.dnsCheck = check
	a.dnsHealth.State, a.dnsHealth.Message = "checking", ""
	a.dnsHealthMu.Unlock()
	checkCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	message, err := a.dnsAPI.checkHealth(checkCtx)
	checkedAt := time.Now()
	status := healthCheckStatus{State: "healthy", Message: message, CheckedAt: checkedAt}
	if err != nil {
		status.State, status.Message = "failed", a.dnsAPI.plugin.Name+" API check failed: "+err.Error()
	}
	a.dnsHealthMu.Lock()
	a.dnsHealth = status
	check.status = status
	a.dnsCheck = nil
	close(check.done)
	a.dnsHealthMu.Unlock()
	return status
}

func (a *App) radioHealthPanel(w http.ResponseWriter, r *http.Request) {
	a.render(w, "plugin-health.html", a.radioHealthView(r.Context().Value(sessionContextKey).(session).CSRF))
}

func (a *App) radioHealthView(csrf string) healthCardView {
	if !a.supportsDevice("read_radio") {
		view := a.radioHealthCard(csrf)
		view.State, view.Severity, view.Message = "Not configured", "warning", "Configure a managed device with read_radio using STORMWARDEN_PLUGINS_FILE or STORMWARDEN_PLUGINS_DIR."
		return view
	}
	a.radioHealthMu.RLock()
	status := a.radioHealth
	a.radioHealthMu.RUnlock()
	return a.radioHealthViewForStatus(csrf, status)
}

func (a *App) radioHealthCard(csrf string) healthCardView {
	name := "Radio"
	if p := a.cfg.managedDevice(); p != nil {
		name = p.Name
	}
	return healthCardView{PanelID: "radio-health", Action: a.withBase("/ui/radio-health"), Name: name, CSRF: csrf}
}

func (a *App) radioHealthViewForStatus(csrf string, status healthCheckStatus) healthCardView {
	view := a.radioHealthCard(csrf)
	view.Configured = true
	view.CheckedAt, view.HasChecked = status.CheckedAt, !status.CheckedAt.IsZero()
	switch status.State {
	case "checking":
		view.Checking = true
		view.State, view.Severity, view.Message = "Checking", "warning", "Contacting "+a.DisplayName()+"..."
	case "healthy":
		view.State, view.Severity, view.Message = "Healthy", "info", status.Message
	case "failed":
		view.State, view.Severity, view.Message = "Failed", "error", status.Message
	default:
		view.State, view.Severity, view.Message = "Checking", "info", "Waiting for the first radio reading."
	}
	return view
}

func (a *App) runRadioHealth(ctx context.Context) (string, error) {
	if a.device == nil {
		return "", errors.New("not configured")
	}
	sample, skipped, err := a.takeModemSample(ctx, true)
	if err != nil {
		return "", err
	}
	if skipped && !sample.hasRadio() {
		return "", errors.New("not configured")
	}
	if !skipped {
		a.updateRadioIncident(ctx, sample)
	}
	return radioHealthMessage(sample), nil
}

func radioHealthMessage(sample ModemSample) string {
	line := sample.evidenceLine()
	if line == "" {
		return "Device check succeeded; no radio metrics yet"
	}
	return line
}

func (a *App) checkRadioHealth(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, 1024)
	if err := r.ParseForm(); err != nil || !a.validCSRF(r) {
		http.Error(w, "invalid request", http.StatusForbidden)
		return
	}
	s := r.Context().Value(sessionContextKey).(session)
	if !a.supportsDevice("read_radio") {
		a.render(w, "plugin-health-content.html", a.radioHealthView(s.CSRF))
		return
	}
	checkCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	message, err := a.runRadioHealth(checkCtx)
	status := a.radioCheckResult(message, err)
	a.radioHealthMu.Lock()
	a.radioHealth = status
	a.radioHealthMu.Unlock()
	w.Header().Set("X-Panel-Event", "radio-checked")
	a.render(w, "plugin-health-content.html", a.radioHealthViewForStatus(s.CSRF, status))
}

func (a *App) radioCheckResult(message string, err error) healthCheckStatus {
	status := healthCheckStatus{State: "healthy", Message: message, CheckedAt: time.Now()}
	if err != nil {
		status.State, status.Message = "failed", a.DisplayName()+" check failed: "+deviceErrorCategory(err)
	}
	return status
}

type mqttCardView struct {
	healthCardView
	ConnectionAt    time.Time
	ConnectionError string
}

func (a *App) mqttHealthView(csrf string) mqttCardView {
	a.mqttHealthMu.RLock()
	defer a.mqttHealthMu.RUnlock()
	view := healthCardView{Configured: a.cfg.MQTT.broker != "", CSRF: csrf, Message: a.mqttHealth.Message, CheckedAt: a.mqttHealth.CheckedAt, HasChecked: !a.mqttHealth.CheckedAt.IsZero()}
	switch {
	case a.mqttClient != nil && a.mqttClient.IsConnectionOpen():
		view.State, view.Severity = "Connected", "info"
	case !a.mqttConnectionAt.IsZero():
		view.State, view.Severity = "Disconnected", "error"
	default:
		view.State, view.Severity = "Connecting", "info"
	}
	return mqttCardView{view, a.mqttConnectionAt, a.mqttConnectError}
}

func (a *App) checkMQTTHealth(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, 1024)
	if err := r.ParseForm(); err != nil || !a.validCSRF(r) {
		http.Error(w, "invalid request", http.StatusForbidden)
		return
	}
	if a.cfg.MQTT.broker == "" {
		http.NotFound(w, r)
		return
	}
	a.mqttHealthMu.RLock()
	client := a.mqttClient
	a.mqttHealthMu.RUnlock()
	message := "Publisher disconnected. No test message sent."
	if client != nil && client.IsConnectionOpen() {
		err := publishMQTT(r.Context(), client, a.cfg.MQTT.prefix+"/diagnostics/test", false, []byte(`{"version":1,"test":true}`))
		message = "Broker acknowledged test publish."
		if err != nil {
			if r.Context().Err() != nil {
				return
			}
			message = "Test publish was not acknowledged."
		}
	}
	a.mqttHealthMu.Lock()
	a.mqttHealth = healthCheckStatus{Message: message, CheckedAt: time.Now()}
	a.mqttHealthMu.Unlock()
	s := r.Context().Value(sessionContextKey).(session)
	a.render(w, "mqtt-health-content.html", a.mqttHealthView(s.CSRF))
}

func (a *App) smtpHealthView(csrf string) healthCardView {
	view := healthCardView{CSRF: csrf}
	if !a.cfg.smtpEnabled() {
		view.State, view.Severity, view.Message = "Not configured", "warning", "Set SMTP_HOST and SMTP_TO, then restart Stormwarden."
		return view
	}
	a.smtpHealthMu.RLock()
	status := a.smtpHealth
	a.smtpHealthMu.RUnlock()
	return a.smtpHealthViewForStatus(csrf, status)
}

func (a *App) smtpHealthViewForStatus(csrf string, status healthCheckStatus) healthCardView {
	view := healthCardView{Configured: true, CSRF: csrf}
	view.CheckedAt, view.HasChecked = status.CheckedAt, !status.CheckedAt.IsZero()
	switch status.State {
	case "connected":
		view.State, view.Severity, view.Message = "Healthy", "info", status.Message
	case "healthy":
		view.State, view.Severity, view.Message = "Sent", "info", status.Message
	case "failed":
		view.State, view.Severity, view.Message = "Failed", "error", status.Message
	default:
		view.State, view.Severity, view.Message = "Checking", "info", "Checking the SMTP connection without sending email."
	}
	return view
}

func (a *App) checkSMTPHealth(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, 1024)
	if err := r.ParseForm(); err != nil || !a.validCSRF(r) {
		http.Error(w, "invalid request", http.StatusForbidden)
		return
	}
	s := r.Context().Value(sessionContextKey).(session)
	if !a.cfg.smtpEnabled() {
		a.render(w, "smtp-health-content.html", a.smtpHealthView(s.CSRF))
		return
	}
	err := a.sendTestMail()
	status := healthCheckStatus{State: "healthy", Message: "Test email accepted.", CheckedAt: time.Now()}
	if err != nil {
		status.State, status.Message = "failed", "SMTP test failed: "+redactSMTPErr(err, a.cfg.SMTPPassword)
	}
	a.smtpHealthMu.Lock()
	a.smtpHealth = status
	a.smtpHealthMu.Unlock()
	a.render(w, "smtp-health-content.html", a.smtpHealthViewForStatus(s.CSRF, status))
}

func (a *App) saveSettings(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, 32*1024)
	if err := r.ParseForm(); err != nil || !a.validCSRF(r) {
		http.Error(w, "invalid request", http.StatusForbidden)
		return
	}
	profile := r.FormValue("profile")
	if profile != "minimal" && profile != "low" && profile != "detailed" {
		invalidField(w, "profile", "Choose a traffic profile.")
		return
	}
	assetTargets := strings.TrimSpace(r.FormValue("asset_targets"))
	if _, err := parseAssetTargets(assetTargets); err != nil {
		invalidField(w, "asset_targets", err.Error())
		return
	}
	a.assetMu.Lock()
	a.incidentMu.Lock()
	defer a.assetMu.Unlock()
	defer a.incidentMu.Unlock()
	incidents, err := activeIncidents(r.Context(), a.db)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	configured, _ := parseAssetTargets(assetTargets)
	retained := make(map[string]bool, len(configured))
	for _, target := range configured {
		retained[assetIncidentCategory(target)] = true
	}
	tx, err := a.db.BeginTx(r.Context(), nil)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	defer tx.Rollback()
	for key, value := range map[string]string{"profile": profile, "asset_targets": assetTargets} {
		if _, err := tx.ExecContext(r.Context(), `INSERT INTO settings(key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value=excluded.value`, key, value); err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
	}
	for _, incident := range incidents {
		if isAssetIncidentCategory(incident.Category) && !retained[incident.Category] {
			if _, err := tx.ExecContext(r.Context(), `UPDATE incidents SET ended_at=? WHERE id=? AND ended_at IS NULL`, dbTime(time.Now()), incident.ID); err != nil {
				http.Error(w, err.Error(), http.StatusInternalServerError)
				return
			}
		}
	}
	if err := tx.Commit(); err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	for category := range a.incidentStates {
		if isAssetIncidentCategory(category) && !retained[category] {
			delete(a.incidentStates, category)
		}
	}
	r.URL.RawQuery = "saved=1"
	a.renderSettings(w, r, "probe-settings.html")
}

func (a *App) render(w http.ResponseWriter, name string, data any) {
	root := a
	if a.host != nil {
		root = a.host
	}
	funcs := template.FuncMap{
		"supportsDevice": a.supportsDevice,
		"deviceName":     func() string { return a.deviceName(a.deviceID()) },
		"dashboardAsset": func(path string) string { return root.withBase(dashboardAssetURLs[path]) },
		"appRoot":        func() string { return root.withBase("") },
		"base":           func() string { return a.withBase("") },
		"isoTime":        func(t time.Time) string { return t.UTC().Format(time.RFC3339) },
		"localTime": func(t time.Time) string {
			if t.IsZero() {
				return "Waiting for first probe"
			}
			return t.In(a.cfg.Timezone).Format("2006-01-02 15:04:05")
		},
		"duration": func(start time.Time) string { return time.Since(start).Round(time.Second).String() },
		"f1":       func(value float64) string { return strconv.FormatFloat(value, 'f', 1, 64) },
		"observed": formatObserved,
	}
	t, err := template.New("").Funcs(funcs).ParseFS(webFiles, "web/templates/*.html")
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	if err := t.ExecuteTemplate(w, name, data); err != nil {
		a.logger.Error("template rendering failed", "template", name, "error", err)
	}
}
