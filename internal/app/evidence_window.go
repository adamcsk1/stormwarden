package app

import (
	"cmp"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const diagnosticSchema = `
CREATE TABLE IF NOT EXISTS diagnostic_windows(
 id INTEGER PRIMARY KEY AUTOINCREMENT, scope TEXT NOT NULL, pre_at TEXT NOT NULL,
 onset_at TEXT NOT NULL, detected_at TEXT NOT NULL, last_failure TEXT NOT NULL,
 recovered_at TEXT, ended_at TEXT, trigger_sample INTEGER, trigger TEXT NOT NULL,
 affected TEXT NOT NULL, interrupted INTEGER NOT NULL DEFAULT 0,
 collection TEXT NOT NULL DEFAULT 'disabled', expired INTEGER NOT NULL DEFAULT 0,
 config TEXT NOT NULL, finding TEXT NOT NULL);
CREATE INDEX IF NOT EXISTS diagnostic_time ON diagnostic_windows(onset_at);
CREATE INDEX IF NOT EXISTS diagnostic_open ON diagnostic_windows(ended_at);
CREATE INDEX IF NOT EXISTS diagnostic_unexpired ON diagnostic_windows(pre_at) WHERE expired=0;
CREATE TABLE IF NOT EXISTS diagnostic_bursts(started_at TEXT PRIMARY KEY) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS diagnostic_membership(
 window_id INTEGER NOT NULL REFERENCES diagnostic_windows(id) ON DELETE CASCADE,
 incident_id INTEGER NOT NULL, PRIMARY KEY(window_id,incident_id)) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS diagnostic_incident ON diagnostic_membership(incident_id);
CREATE TABLE IF NOT EXISTS diagnostic_observations(
 id INTEGER PRIMARY KEY AUTOINCREMENT, created_at TEXT NOT NULL, window_id INTEGER,
 sample_id INTEGER, kind TEXT NOT NULL, source TEXT NOT NULL, record TEXT NOT NULL);
CREATE INDEX IF NOT EXISTS diagnostic_observation_time ON diagnostic_observations(created_at);
CREATE INDEX IF NOT EXISTS diagnostic_observation_window ON diagnostic_observations(window_id,created_at);
CREATE INDEX IF NOT EXISTS diagnostic_source ON diagnostic_observations(kind,source,created_at DESC,id DESC);
CREATE TABLE IF NOT EXISTS diagnostic_intervals(
 id INTEGER PRIMARY KEY, start_at TEXT NOT NULL, end_at TEXT NOT NULL, kind TEXT NOT NULL, label TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS diagnostic_expired(kind TEXT,source TEXT,PRIMARY KEY(kind,source)) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS diagnostic_budget(id INTEGER PRIMARY KEY CHECK(id=1),used INTEGER NOT NULL);
INSERT OR IGNORE INTO diagnostic_budget VALUES(1,0);
CREATE TRIGGER IF NOT EXISTS diagnostic_added AFTER INSERT ON diagnostic_observations BEGIN
 UPDATE diagnostic_budget SET used=used+length(CAST(new.record AS BLOB))+length(new.source)+128;
END;
CREATE TRIGGER IF NOT EXISTS diagnostic_revised AFTER UPDATE OF record ON diagnostic_observations BEGIN
 UPDATE diagnostic_budget SET used=used+length(CAST(new.record AS BLOB))-length(CAST(old.record AS BLOB));
END;
CREATE TRIGGER IF NOT EXISTS diagnostic_removed AFTER DELETE ON diagnostic_observations BEGIN
 UPDATE diagnostic_budget SET used=used-length(CAST(old.record AS BLOB))-length(old.source)-128;
 UPDATE diagnostic_windows SET expired=1 WHERE expired=0 AND pre_at<=old.created_at
  AND (ended_at IS NULL OR ended_at>old.created_at);
 INSERT OR IGNORE INTO diagnostic_expired SELECT old.kind,old.source WHERE old.kind IN ('public-tcp','wan');
END;`

func (c *diagnosticConfig) defaults() {
	if c.Pre == 0 {
		c.Pre = 90 * time.Second
	}
	if c.Post == 0 {
		c.Post = time.Minute
	}
	if c.Duration == 0 {
		c.Duration = 20 * time.Second
	}
	if c.Interval == 0 {
		c.Interval = 5 * time.Second
	}
	if c.Retention == 0 {
		c.Retention = 7 * 24 * time.Hour
	}
	if c.MaxBytes == 0 {
		c.MaxBytes = 64 << 20
	}
	if c.Concurrency == 0 {
		c.Concurrency = 2
	}
}

type diagnosticState struct {
	settingsMu                                         sync.Mutex
	settings                                           atomic.Pointer[diagnosticSettings]
	cancelExtended                                     context.CancelFunc
	mu                                                 sync.Mutex
	workers                                            sync.WaitGroup
	cancel                                             context.CancelFunc
	ctx                                                context.Context
	pair                                               connectionPair
	ring                                               []socketRecord
	size                                               int
	burst                                              *burstLimiter
	skipped, dropped, lag, deadlines, active, lastGood atomic.Int64
	deviations                                         map[string]bool
	wan                                                wanHistory
}

func (a *App) initDiagnostics() error {
	d := &a.evidence
	d.ctx, d.cancel = context.WithCancel(context.Background())
	d.burst = newBurstLimiter(2 * time.Minute)
	tx, err := a.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.Exec(`UPDATE diagnostic_windows SET interrupted=1,collection=CASE WHEN collection IN ('running','pending') THEN 'interrupted' ELSE collection END WHERE ended_at IS NULL`); err != nil {
		return err
	}
	ctx := context.Background()
	open, err := openEpisodes(ctx, tx)
	if err != nil {
		return err
	}
	for _, e := range open {
		binding := a.controlBinding(e.targets)
		if binding == "" {
			continue
		}
		// The old global fingerprint did not cover all HTTP and DoH settings.
		compatible := binding == e.finding.ControlBinding
		if e.finding.ControlBinding == "" && !slices.Contains(e.targets, "http") && !slices.Contains(e.targets, "direct-doh") {
			compatible = e.config == a.evidenceConfig(a.currentDiagnostics().Diagnostics)
		}
		if binding != "missing" && compatible {
			continue
		}
		if _, err := tx.ExecContext(ctx, `UPDATE diagnostic_windows SET ended_at=? WHERE id=?`, dbTime(time.Now()), e.id); err != nil {
			return err
		}
	}
	if err := expireDiagnostics(ctx, tx, dbTime(time.Now().Add(-a.cfg.Diagnostics.Retention))); err != nil {
		return err
	}
	if err := a.trimEvidence(ctx, tx); err != nil {
		return err
	}
	return tx.Commit()
}

func (d *diagnosticState) stop() {
	d.mu.Lock()
	if d.cancel != nil {
		d.cancel()
	}
	d.mu.Unlock()
	d.workers.Wait()
	d.pair.close()
}

func (d *diagnosticState) clear() {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.cancel != nil {
		d.cancel()
	}
	d.ctx, d.cancel = context.WithCancel(context.Background())
	d.ring, d.size, d.deviations = nil, 0, nil
	d.lastGood.Store(0)
	d.wan.clear()
	d.pair.close()
}

func (d *diagnosticState) launch(parent context.Context, run func(context.Context)) bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.ctx == nil || d.ctx.Err() != nil {
		return false
	}
	ctx, cancel := context.WithCancel(parent)
	stop := context.AfterFunc(d.ctx, cancel)
	d.workers.Add(1)
	d.active.Add(1)
	go func() {
		defer d.workers.Done()
		defer d.active.Add(-1)
		defer cancel()
		defer stop()
		run(ctx)
	}()
	return true
}

func expireDiagnostics(ctx context.Context, db sampleWriter, cutoff string) error {
	_, err := db.ExecContext(ctx, `DELETE FROM diagnostic_observations WHERE created_at<?`, cutoff)
	return err
}

func linkWindows(ctx context.Context, tx *sql.Tx, incident int64, issues ...Sample) error {
	var ids []int64
	for _, issue := range issues {
		ids = append(ids, issue.windowID)
		ids = append(ids, issue.relatedWindows...)
	}
	slices.Sort(ids)
	for _, id := range slices.Compact(ids) {
		if id != 0 {
			if _, err := tx.ExecContext(ctx, `INSERT OR IGNORE INTO diagnostic_membership VALUES(?,?)`, id, incident); err != nil {
				return err
			}
		}
	}
	return nil
}

func (a *App) saveObservation(ctx context.Context, tx *sql.Tx, at time.Time, window, sample int64, kind, source string, raw []byte) error {
	if len(raw) > a.cfg.Diagnostics.MaxBytes-256 {
		a.evidence.dropped.Add(1)
		return nil
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO diagnostic_observations(created_at,window_id,sample_id,kind,source,record) VALUES(?,NULLIF(?,0),NULLIF(?,0),?,?,?)`, dbTime(at), window, sample, kind, source, string(raw)); err != nil {
		return err
	}
	return a.trimEvidence(ctx, tx)
}

func (a *App) trimEvidence(ctx context.Context, tx *sql.Tx) error {
	for {
		var used int
		if err := tx.QueryRowContext(ctx, `SELECT used FROM diagnostic_budget`).Scan(&used); err != nil {
			return err
		}
		if used <= a.cfg.Diagnostics.MaxBytes {
			return nil
		}
		res, err := tx.ExecContext(ctx, `DELETE FROM diagnostic_observations WHERE id IN (SELECT id FROM diagnostic_observations ORDER BY created_at,id LIMIT ?)`, min(512, 1+(used-a.cfg.Diagnostics.MaxBytes)/1024))
		if err != nil {
			return err
		}
		n, err := res.RowsAffected()
		if err != nil || n == 0 {
			return fmt.Errorf("diagnostic budget could not be enforced")
		}
		a.evidence.dropped.Add(n)
	}
}

func (a *App) recordObservation(ctx context.Context, generation uint64, at time.Time, window, sample int64, kind, source string, v any) {
	raw, err := json.Marshal(v)
	if err != nil {
		a.evidence.dropped.Add(1)
		return
	}
	a.dataMu.RLock()
	defer a.dataMu.RUnlock()
	if generation != a.historyGeneration.Load() || ctx.Err() != nil {
		return
	}
	tx, err := a.db.BeginTx(ctx, nil)
	if err == nil {
		defer tx.Rollback()
		err = a.saveObservation(ctx, tx, at, window, sample, kind, source, raw)
		if err == nil {
			err = tx.Commit()
		}
	}
	if err != nil {
		a.evidence.dropped.Add(1)
		a.logger.Warn("diagnostic write failed", "kind", kind)
	}
}

type socketRecord struct {
	at     time.Time
	id     int64
	target string
	raw    []byte
}

func (d *diagnosticState) remember(samples []Sample, from time.Time) {
	for _, s := range samples {
		if len(s.sockets) == 0 || s.ID == 0 {
			continue
		}
		raw, err := json.Marshal(s.sockets)
		if err != nil {
			continue
		}
		d.ring = append(d.ring, socketRecord{s.CreatedAt, s.ID, s.ProbeType, raw})
		d.size += cap(raw) + 128
	}
	for len(d.ring) > 0 && (d.ring[0].at.Before(from) || d.size > 2<<20) {
		if d.size > 2<<20 {
			d.dropped.Add(1)
		}
		d.size -= cap(d.ring[0].raw) + 128
		d.ring[0] = socketRecord{}
		d.ring = d.ring[1:]
	}
}

type windowFinding struct {
	Observation    string             `json:"observation"`
	Hypothesis     string             `json:"hypothesis"`
	Confidence     string             `json:"confidence"`
	Support        []int64            `json:"support"`
	Controls       []int64            `json:"healthy_controls"`
	Missing        []string           `json:"missing,omitempty"`
	Radio          []radioReference   `json:"radio,omitempty"`
	ControlBinding string             `json:"control_binding,omitempty"`
	HTTPPhase      string             `json:"http_phase,omitempty"`
	HTTPHop        string             `json:"http_hop,omitempty"`
	RecoveredAt    map[string]string  `json:"control_recovered_at,omitempty"`
	Deviations     map[string]float64 `json:"tcp_deviation_p95_ms,omitempty"`
}

type radioReference struct {
	Source string  `json:"source"`
	ID     int64   `json:"modem_sample_id"`
	Age    float64 `json:"age_s"`
}

func (a *App) windowContext(ctx context.Context, tx *sql.Tx, at time.Time, f *windowFinding) error {
	rows, err := tx.QueryContext(ctx, `SELECT source,id,created_at FROM modem_samples WHERE id=(SELECT id FROM modem_samples m WHERE m.source=modem_samples.source AND m.created_at<=? ORDER BY m.created_at DESC,m.id DESC LIMIT 1) AND created_at>=? LIMIT 32`, dbTime(at), dbTime(at.Add(-24*time.Hour)))
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var v radioReference
		var stamp string
		if err := rows.Scan(&v.Source, &v.ID, &stamp); err != nil {
			return err
		}
		t, err := parseDBTime(stamp)
		if err != nil {
			return err
		}
		v.Age = at.Sub(t).Seconds()
		f.Radio = append(f.Radio, v)
	}
	if len(f.Radio) == 0 {
		f.Missing = append(f.Missing, "prior radio (24 h)")
	}
	return rows.Err()
}

func (a *App) evidenceConfig(c diagnosticConfig) string {
	hash := sha256.Sum256([]byte(fmt.Sprintf("%v/%v/%s/%s/%s/%s", a.cfg.tcpControls(), c, a.cfg.LocalDNSAddr, a.cfg.PublicDNS, redactURL(a.cfg.HTTPURL), redactURL(a.cfg.DoHURL))))
	return fmt.Sprintf("%x", hash[:8])
}

// Bind only affected controls. Changing a different target or a collector budget
// must not split an episode, and a replacement endpoint cannot prove recovery.
func (a *App) controlBinding(targets []string) string {
	var controls []any
	configured := a.cfg.tcpControls()
	for _, name := range targets {
		switch name {
		case "pihole", "pihole-udp":
			controls = append(controls, []string{name, a.cfg.LocalDNSAddr})
		case "public-dns":
			controls = append(controls, []string{name, a.cfg.PublicDNS})
		case "direct-doh":
			controls = append(controls, []string{name, a.cfg.DoHURL})
		case "http":
			controls = append(controls, []any{name, a.cfg.HTTPURL, a.cfg.HTTPDNSAddr, a.cfg.HTTPExpectedStatus})
		default:
			i := slices.IndexFunc(configured, func(c TCPControl) bool { return tcpSampleTarget(c.Name) == name })
			if i < 0 {
				return "missing"
			}
			// Preserve the fingerprint of existing TCP-only windows.
			controls = append(controls, configured[i])
		}
	}
	if len(controls) == 0 {
		return ""
	}
	raw, _ := json.Marshal(controls)
	hash := sha256.Sum256(raw)
	return fmt.Sprintf("%x", hash[:8])
}

type episode struct {
	id, root                 int64
	scope                    string
	targets                  []string
	pre, detected, recovered string
	collection, config       string
	finding                  windowFinding
	bad                      []*Sample
	httpPeer                 string
}

func (e *episode) point() bool {
	return e.scope == "device_change" || e.scope == "icmp_loss"
}

func controlName(s Sample) string {
	if s.ProbeType == "http" {
		return "http"
	}
	return s.Target
}

func validObservation(s Sample) bool {
	return !probeHealthIssue(s) && s.NetworkResult != networkParentCancelled && s.NetworkResult != networkUnknown
}

func (s Sample) diagnosticSymptom() bool {
	return pathDegraded(s) || s.connectEvidence() == retryConfirmed || s.sustainedTCPDeviation() ||
		s.ProbeType == "http" && (s.ConnectMS > 250 || s.tlsSymptom())
}

// A dependent HTTP observation only implicates the path up to this phase.
func httpPathPhase(s Sample) string {
	switch {
	case s.ProbeStage == stageDNS && !s.Success:
		return stageDNS
	case s.ProbeStage == stageConnect || s.connectFailed || s.ConnectMS > 250 || s.connectEvidence() == retryConfirmed:
		return stageConnect
	case s.tlsSymptom():
		return stageTLS
	}
	return ""
}

func (s Sample) redirectHop() string {
	if s.details == nil {
		return ""
	}
	return s.details.RedirectHop
}

func (f *windowFinding) httpRecovered(s Sample) bool {
	if s.ProbeType != "http" || !validObservation(s) {
		return false
	}
	phase, hop := f.HTTPPhase, f.HTTPHop
	if phase == "" {
		// An intermediate redirect cannot prove that the expected response returned.
		return (hop == "" || s.redirectHop() == hop) && s.Success && !s.diagnosticSymptom()
	}
	if s.redirectHop() != hop {
		for _, prior := range slices.Backward(s.priorHTTP) {
			if prior.redirectHop() == hop {
				s = prior
				break
			}
		}
		if s.redirectHop() != hop {
			return false
		}
	}
	switch phase {
	case stageTLS:
		return !s.tlsSymptom() && (s.TLSMS > 0 || s.details != nil && s.details.Resumed != nil)
	case stageConnect:
		if symptom := httpPathPhase(s); symptom == stageDNS || symptom == stageConnect {
			return false
		}
	}
	switch s.ProbeStage {
	case stageTLS, stageWrite, stageRequest, stageTTFB, stageHeaders, "status", stageBody:
		return true
	case stageConnect:
		// GetConn runs before DNS, and the attempt list can include earlier hops.
		return phase == stageDNS && (s.ConnectMS > 0 || s.connectFailed || s.details != nil && s.details.Redirects == 0 && len(s.details.Attempts) > 0)
	}
	return s.Success || s.StatusCode > 0
}

func (e *episode) waitingForRedirect() bool {
	return e.finding.HTTPHop != "" && e.finding.RecoveredAt["http"] == "" && len(e.finding.RecoveredAt)+1 == len(e.targets)
}

func (e *episode) recordRecovery(ctx context.Context, tx *sql.Tx, samples []Sample, healthy map[string]bool, now time.Time) error {
	// A continuing peer or missing redirect must not keep a recovered control's
	// threshold active. Keep its original finding and configuration binding.
	shared := len(e.targets) > 1 && (e.scope == "tcp" || e.scope == "tcp_dial" || e.finding.HTTPHop != "")
	if !shared && len(e.bad) > 0 {
		return nil
	}
	before := len(e.finding.RecoveredAt)
	all := true
	for _, key := range e.targets {
		if e.finding.RecoveredAt[key] != "" {
			continue
		}
		ok := healthy[key]
		if key == "http" {
			ok = slices.ContainsFunc(samples, e.finding.httpRecovered)
		} else if strings.HasPrefix(key, "tcp:") {
			ok = slices.ContainsFunc(samples, func(s Sample) bool {
				if s.ProbeType != "tcp" || s.Target != key || !validObservation(s) {
					return false
				}
				if e.scope == "tcp_dial" {
					return s.Success && s.Severity == Info
				}
				return s.tcpConnectHealthy() && (s.ConnectMS > 0 || e.finding.Deviations[key] == 0)
			})
		}
		if !ok {
			all = false
		} else if shared {
			if e.finding.RecoveredAt == nil {
				e.finding.RecoveredAt = make(map[string]string)
			}
			e.finding.RecoveredAt[key] = dbTime(now)
		}
	}
	if all {
		e.recovered = dbTime(now)
	} else if len(e.finding.RecoveredAt) == before {
		return nil
	}
	if !shared {
		_, err := tx.ExecContext(ctx, `UPDATE diagnostic_windows SET recovered_at=? WHERE id=?`, e.recovered, e.id)
		return err
	}
	times, err := json.Marshal(e.finding.RecoveredAt)
	if err != nil {
		return err
	}
	_, err = tx.ExecContext(ctx, `UPDATE diagnostic_windows SET finding=json_set(finding,'$.control_recovered_at',json(?)),
		recovered_at=NULLIF(?,'') WHERE id=?`, string(times), e.recovered, e.id)
	return err
}

func (s Sample) observationText() string {
	if s.ProbeType == "tcp" && validObservation(s) && s.slowDialFastConnect() {
		return s.dialTiming()
	}
	text := strings.TrimSpace(s.ProbeStage + " " + s.NetworkLabel())
	if probeHealthIssue(s) {
		text += " (" + s.ControlLabel() + ")"
	}
	if s.HasDuration() {
		text += fmt.Sprintf(" %.1f ms", s.DurationMS)
	}
	if s.ProbeType == "http" && s.TLSMS > slowTLSMS {
		text += fmt.Sprintf(" · slow TLS handshake %.1f ms", s.TLSMS)
	}
	if s.sustainedTCPDeviation() {
		text += fmt.Sprintf(" · sustained TCP deviation (connect %.1f ms, baseline p95 %.1f ms)", s.ConnectMS, s.details.DeviationP95MS)
	}
	return text
}

// New deviations require consecutive measurements. An active window keeps its
// original threshold across missing measurements, baseline refreshes and restarts.
func (a *App) markDeviations(ctx context.Context, samples []Sample, episodes []*episode) map[string]bool {
	candidate := func(s Sample) bool {
		return s.ProbeType == "tcp" && s.ConnectMS > 100 && validObservation(s)
	}
	// Keep the baseline refresh after persistence unless this batch needs it.
	if !slices.ContainsFunc(samples, candidate) {
		return nil
	}
	baseline := a.currentBaseline(ctx, nil)
	high := map[string]bool{}
	for i := range samples {
		s := &samples[i]
		if !candidate(*s) {
			continue
		}
		var p95 float64
		for _, e := range episodes {
			if e.recovered == "" && e.finding.RecoveredAt[s.Target] == "" && e.finding.Deviations[s.Target] > 0 {
				p95 = e.finding.Deviations[s.Target]
				break
			}
		}
		active := p95 > 0
		if !active && baseline != nil {
			p95 = baseline.TCPP95
		}
		if p95 <= 0 || s.ConnectMS <= p95*3 {
			continue
		}
		high[s.Target] = true
		if active || a.evidence.deviations[s.Target] {
			if s.details == nil {
				s.details = newDetails("tcp")
			}
			s.details.DeviationP95MS = p95
		}
	}
	return high
}

func (a *App) episodeGroups(samples []Sample) (map[string][]*Sample, map[string]bool) {
	groups := map[string][]*Sample{}
	healthy := map[string]bool{}
	peers := map[string]bool{}
	for i := range samples {
		s := &samples[i]
		if !validObservation(*s) {
			continue
		}
		name := controlName(*s)
		bad := s.diagnosticSymptom()
		healthy[name] = s.Success && !bad
		if !bad {
			continue
		}
		scope := name
		switch {
		case name == "pihole" || name == "pihole-udp":
			scope = "local_dns"
		case s.ProbeType == "dns" || s.ProbeType == "doh":
			scope = "public_dns"
		case s.ProbeType == "tcp":
			scope = "tcp"
			if s.slowDialFastConnect() || s.ProbeStage == stageDNS {
				scope = "tcp_dial"
			} else if dest := s.destination(); dest != "" {
				peers[dest] = true
			}
		}
		groups[scope] = append(groups[scope], s)
	}
	http := groups["http"]
	// One request can measure both symptoms, even when its connect joins a
	// multi-peer TCP window. Keep the same sample ID for both phase histories.
	if len(http) == 1 && httpPathPhase(*http[0]) == stageConnect && http[0].tlsSymptom() {
		groups["http_tls"] = http
	}
	if len(http) == 1 && http[0].ProbeStage == stageDNS && !http[0].Success &&
		a.cfg.HTTPDNSAddr != "" && a.cfg.HTTPDNSAddr == a.cfg.LocalDNSAddr &&
		healthy["public-dns"] && healthy["direct-doh"] && len(groups["tcp"]) == 0 &&
		slices.ContainsFunc(groups["local_dns"], func(s *Sample) bool { return confirmedNetworkFailure(*s) }) {
		groups["local_dns"] = append(groups["local_dns"], http...)
		delete(groups, "http")
	}
	// Only corroborating path failures share an episode. A slow HTTP body is independent.
	if len(peers) >= 2 {
		if http := groups["http"]; len(http) > 0 && httpPathPhase(*http[0]) == stageConnect {
			groups["tcp"] = append(groups["tcp"], http...)
			delete(groups, "http")
		}
		if len(groups["public_dns"]) == 2 && confirmedNetworkFailure(*groups["public_dns"][0]) && confirmedNetworkFailure(*groups["public_dns"][1]) {
			groups["tcp"] = append(groups["tcp"], groups["public_dns"]...)
			delete(groups, "public_dns")
			if len(groups["local_dns"]) == 2 && confirmedNetworkFailure(*groups["local_dns"][0]) && confirmedNetworkFailure(*groups["local_dns"][1]) {
				groups["tcp"] = append(groups["tcp"], groups["local_dns"]...)
				delete(groups, "local_dns")
				if http := groups["http"]; len(http) > 0 && http[0].ProbeStage == stageDNS {
					groups["tcp"] = append(groups["tcp"], http...)
					delete(groups, "http")
				}
			}
		}
	}
	return groups, healthy
}

func (a *App) recordBatch(ctx context.Context, samples []Sample, now time.Time, force bool) (err error) {
	// Incidents still use the observations after a failed batch. SQLite can
	// immediately reuse any IDs assigned by the rolled-back transaction.
	defer func() {
		if err != nil {
			if !force {
				a.evidence.deviations = nil
			}
			for i := range samples {
				samples[i].ID = 0
			}
		}
	}()
	var deviations map[string]bool
	var episodes []*episode
	var windowErr error
	if !force {
		episodes, windowErr = openEpisodes(ctx, a.db)
		deviations = a.markDeviations(ctx, samples, episodes)
	}
	tx, err := a.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	for i := range samples {
		if err := storeSample(ctx, tx, &samples[i]); err != nil {
			return err
		}
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	if !force {
		a.evidence.deviations = deviations
		// Optional evidence must not invalidate committed probes or incident writes.
		if windowErr == nil {
			windowErr = a.recordWindows(ctx, samples, now, episodes)
		}
		if windowErr != nil {
			a.evidence.dropped.Add(1)
			a.logger.Warn("evidence window persistence failed", "error", windowErr)
			for i := range samples {
				samples[i].windowID = 0
				samples[i].relatedWindows = nil
			}
		}
	}
	return nil
}

func openEpisodes(ctx context.Context, db queryDB) ([]*episode, error) {
	rows, err := db.QueryContext(ctx, `SELECT id,COALESCE(episode_id,id),scope,affected,pre_at,detected_at,COALESCE(recovered_at,''),collection,config,
		finding,COALESCE(json_extract(finding,'$.tcp_binding'),'')
		FROM diagnostic_windows WHERE ended_at IS NULL ORDER BY id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var episodes []*episode
	for rows.Next() {
		e := &episode{}
		var affected, finding, legacyBinding string
		if err := rows.Scan(&e.id, &e.root, &e.scope, &affected, &e.pre, &e.detected, &e.recovered, &e.collection, &e.config, &finding, &legacyBinding); err != nil {
			return nil, err
		}
		if err := json.Unmarshal([]byte(affected), &e.targets); err != nil {
			return nil, err
		}
		if err := json.Unmarshal([]byte(finding), &e.finding); err != nil {
			return nil, err
		}
		if e.finding.ControlBinding == "" {
			e.finding.ControlBinding = legacyBinding
		}
		if e.finding.HTTPPhase == "" && slices.Contains(e.targets, "http") {
			// Earlier windows recorded only the parent scope.
			switch e.scope {
			case "local_dns":
				e.finding.HTTPPhase = stageDNS
			case "tcp":
				e.finding.HTTPPhase = stageConnect
			}
		}
		episodes = append(episodes, e)
	}
	return episodes, rows.Err()
}

// Keep each window's control history and recovery independent. Only the
// episode count shares the earliest trigger when failures later corroborate.
func joinEpisodes(ctx context.Context, tx *sql.Tx, episodes []*episode, first, second int64) error {
	var root int64
	if err := tx.QueryRowContext(ctx, `SELECT id FROM diagnostic_windows WHERE id IN (?,?) ORDER BY onset_at,id LIMIT 1`, first, second).Scan(&root); err != nil {
		return err
	}
	other := first
	if root == first {
		other = second
	}
	if _, err := tx.ExecContext(ctx, `UPDATE diagnostic_windows SET episode_id=?1 WHERE id=?2 OR episode_id=?2`, root, other); err != nil {
		return err
	}
	for _, e := range episodes {
		if e.root == other {
			e.root = root
		}
	}
	return nil
}

func (a *App) recordWindows(ctx context.Context, samples []Sample, now time.Time, episodes []*episode) error {
	settings := a.measurements(ctx)
	c := settings.Diagnostics
	d := &a.evidence
	from := now
	for _, s := range samples {
		if s.CreatedAt.Before(from) {
			from = s.CreatedAt
		}
	}
	// Point observations arrive between batches. Keep their look-back until
	// the first batch can flush the ring, even if the post-window has elapsed.
	cutoff := from.Add(-c.Pre)
	for _, e := range episodes {
		if e.point() {
			if pre, err := parseDBTime(e.pre); err == nil && pre.Before(cutoff) {
				cutoff = pre
			}
		}
	}
	d.remember(samples, cutoff)
	groups, healthy := a.episodeGroups(samples)
	if len(samples) > 0 && len(healthy) == len(samples) && len(groups) == 0 {
		d.lastGood.Store(now.Unix())
	}
	if len(episodes) == 0 && len(groups) == 0 {
		return nil
	}
	tx, err := a.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	// Acquire the writer before looking up context; WAL read transactions cannot
	// upgrade if a concurrent plugin has committed in the meantime.
	if _, err = tx.ExecContext(ctx, `UPDATE diagnostic_windows SET expired=expired WHERE 0`); err != nil {
		return err
	}
	for _, scope := range []string{"tcp", "public_dns", "http", "local_dns", "tcp_dial", "http_tls"} {
		bad := groups[scope]
		if len(bad) == 0 {
			continue
		}
		var httpPhase string
		if scope == "http_tls" {
			scope, httpPhase = "http", stageTLS
		}
		var match, owner *episode
		var unassigned []*Sample
		for _, s := range bad {
			found := false
			key := controlName(*s)
			if s.ProbeType == "http" && httpPhase == "" {
				httpPhase = httpPathPhase(*s)
			}
			for _, e := range episodes {
				if e.recovered != "" || e.finding.RecoveredAt[key] != "" {
					continue
				}
				waiting := e.waitingForRedirect()
				if e.scope == scope && (scope == "local_dns" || scope == "public_dns") && !waiting {
					owner = e
				}
				// A slow dial can be the first healthy connect for this same target.
				if s.ProbeType == "tcp" && e.scope != scope {
					continue
				}
				if !slices.Contains(e.targets, key) || s.ProbeType == "http" &&
					(httpPhase != e.finding.HTTPPhase || s.redirectHop() != e.finding.HTTPHop) {
					continue
				}
				found = true
				e.bad = append(e.bad, s)
				if waiting && len(e.targets) > 1 {
					// Only the old HTTP dependency is continuing, not the new path outage.
					continue
				}
				if e.scope == scope {
					owner = e
				}
				if match == nil {
					match = e
				} else if e.root != match.root {
					if err := joinEpisodes(ctx, tx, episodes, match.root, e.root); err != nil {
						return err
					}
				}
			}
			if !found {
				unassigned = append(unassigned, s)
			}
		}
		if len(unassigned) == 0 {
			continue
		}
		// A nonmatching hop or a previously recovered control needs its own window.
		if owner != nil && slices.ContainsFunc(unassigned, func(s *Sample) bool { return slices.Contains(owner.targets, controlName(*s)) }) {
			owner = nil
		}
		if owner == nil {
			owner = &episode{scope: scope}
			if match != nil {
				owner.root = match.root
			}
			episodes = append(episodes, owner)
		}
		for _, s := range unassigned {
			if s.ProbeType == "http" {
				owner.finding.HTTPPhase, owner.finding.HTTPHop = httpPhase, s.redirectHop()
			}
		}
		owner.bad = append(owner.bad, unassigned...)
	}
	extended := a.extendedEnabled(settings)
	var collect *episode
	var httpRoot int64
	var waitingRedirects, waitingShared []int64
	capture := false
	for _, e := range episodes {
		if e.point() {
			// A transition is a point in time, not an outage with a presumed recovery.
			capture = true
			if extended && e.collection == "pending" {
				switch {
				case e.detected < dbTime(now.Add(-30*time.Second)):
					_, err = tx.ExecContext(ctx, `UPDATE diagnostic_windows SET collection='missed_deadline' WHERE id=?`, e.id)
					d.deadlines.Add(1)
				case collect == nil:
					collect = e
				default:
					_, err = tx.ExecContext(ctx, `UPDATE diagnostic_windows SET collection='coalesced' WHERE id=?`, e.id)
				}
				if err != nil {
					return err
				}
			}
			if e.detected <= dbTime(now.Add(-c.Post)) && collect != e && e.collection != "running" {
				if _, err = tx.ExecContext(ctx, `UPDATE diagnostic_windows SET ended_at=? WHERE id=?`, dbTime(now), e.id); err != nil {
					return err
				}
			}
			continue
		}
		if len(e.bad) > 0 {
			before := len(e.targets)
			f := &e.finding
			previousDeviations := len(f.Deviations)
			last := e.bad[0].CreatedAt
			for _, s := range e.bad {
				if s.CreatedAt.After(last) {
					last = s.CreatedAt
				}
				if key := controlName(*s); !slices.Contains(e.targets, key) {
					e.targets = append(e.targets, key)
				}
				// Both phases of the same request are one episode, with separate
				// recovery times. Expanding it must not request another burst.
				if s.ProbeType == "http" && httpRoot != 0 && httpRoot != e.root {
					if e.root == 0 {
						e.root = httpRoot
					} else if err := joinEpisodes(ctx, tx, episodes, httpRoot, e.root); err != nil {
						return err
					}
				}
				if s.sustainedTCPDeviation() {
					if f.Deviations == nil {
						f.Deviations = make(map[string]float64)
					}
					f.Deviations[s.Target] = s.details.DeviationP95MS
				}
			}
			targets, _ := json.Marshal(e.targets)
			if e.id == 0 {
				trigger := e.bad[0]
				for _, s := range e.bad {
					if s.CreatedAt.Before(trigger.CreatedAt) {
						trigger = s
					}
				}
				f.Observation, f.Hypothesis, f.Confidence = trigger.observationText(), "cause undetermined", "low"
				f.Missing = []string{"gateway at trigger", "verified egress"}
				f.ControlBinding = a.controlBinding(e.targets)
				if err := a.windowContext(ctx, tx, trigger.CreatedAt, f); err != nil {
					return err
				}
				if e.scope == "local_dns" && healthy["public-dns"] && healthy["direct-doh"] {
					f.Hypothesis = "local resolver path; public DNS controls responded"
					f.Confidence = "medium"
				}
				if e.scope == "tcp" && slices.ContainsFunc(e.bad, func(s *Sample) bool {
					return s.ProbeType == "tcp" && (s.ConnectMS > 250 || s.ProbeStage == stageConnect && !s.Success || s.connectEvidence() == retryConfirmed)
				}) {
					f.Hypothesis = "TCP establishment; location unknown"
				}
				for _, s := range e.bad {
					f.Support = append(f.Support, s.ID)
				}
				for _, s := range samples {
					if healthy[controlName(s)] {
						f.Controls = append(f.Controls, s.ID)
					}
				}
				finding, _ := json.Marshal(f)
				e.detected = dbTime(now)
				result, err := tx.ExecContext(ctx, `INSERT INTO diagnostic_windows(scope,pre_at,onset_at,detected_at,last_failure,trigger_sample,trigger,affected,config,finding,episode_id) VALUES(?,?,?,?,?,?,?,?,?,?,NULLIF(?,0))`, e.scope, dbTime(trigger.CreatedAt.Add(-c.Pre)), dbTime(trigger.CreatedAt), e.detected, dbTime(last), trigger.ID, controlName(*trigger), string(targets), a.evidenceConfig(c), string(finding), e.root)
				if err != nil {
					return err
				}
				e.id, err = result.LastInsertId()
				if err != nil {
					return err
				}
				if extended && collect == nil && e.root == 0 {
					collect = e
				} else if extended {
					if _, err = tx.ExecContext(ctx, `UPDATE diagnostic_windows SET collection='coalesced' WHERE id=?`, e.id); err != nil {
						return err
					}
				}
			} else if len(e.targets) != before || len(f.Deviations) != previousDeviations {
				f.ControlBinding = a.controlBinding(e.targets)
				finding, err := json.Marshal(f)
				if err != nil {
					return err
				}
				if _, err = tx.ExecContext(ctx, `UPDATE diagnostic_windows SET affected=?,last_failure=?,finding=? WHERE id=?`, string(targets), dbTime(last), string(finding), e.id); err != nil {
					return err
				}
			} else if _, err = tx.ExecContext(ctx, `UPDATE diagnostic_windows SET last_failure=? WHERE id=?`, dbTime(last), e.id); err != nil {
				return err
			}
			for _, s := range e.bad {
				if s.ProbeType == "http" && len(groups["http_tls"]) != 0 {
					httpRoot = cmp.Or(e.root, e.id)
				}
				if s.windowID == 0 {
					s.windowID = e.id
				} else if s.windowID != e.id {
					s.relatedWindows = append(s.relatedWindows, e.id)
				}
			}
		}
		if e.recovered == "" {
			if err := e.recordRecovery(ctx, tx, samples, healthy, now); err != nil {
				return err
			}
			if _, observed := healthy["http"]; observed && len(e.bad) == 0 && e.recovered == "" && e.waitingForRedirect() {
				if len(e.targets) == 1 {
					waitingRedirects = append(waitingRedirects, e.id)
				} else {
					waitingShared = append(waitingShared, e.id)
				}
			}
		} else if e.recovered <= dbTime(now.Add(-c.Post)) && !slices.ContainsFunc(e.targets, func(key string) bool { _, observed := healthy[key]; return !observed }) {
			if _, err = tx.ExecContext(ctx, `UPDATE diagnostic_windows SET ended_at=? WHERE id=?`, dbTime(now), e.id); err != nil {
				return err
			}
		}
		if e.detected >= dbTime(now.Add(-c.Duration)) || e.recovered >= dbTime(now.Add(-c.Post)) {
			capture = true
		}
	}
	// Rotating HTTP-only failures must not displace shared path evidence.
	// Bound both queues once only the redirect remains unresolved.
	const maxWaitingRedirects = 10
	for _, waiting := range [][]int64{waitingRedirects, waitingShared} {
		for len(waiting) > maxWaitingRedirects {
			if _, err = tx.ExecContext(ctx, `UPDATE diagnostic_windows SET ended_at=?,interrupted=1 WHERE id=?`, dbTime(now), waiting[0]); err != nil {
				return err
			}
			waiting = waiting[1:]
		}
	}
	if capture {
		// The sample and time identify a snapshot shared by all overlapping windows.
		for _, r := range d.ring {
			if err := a.saveObservation(ctx, tx, r.at, 0, r.id, "socket", r.target, r.raw); err != nil {
				return err
			}
		}
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	if capture {
		d.ring, d.size = nil, 0
	}
	if collect != nil {
		for _, s := range samples {
			if s.ProbeType == "http" && s.details != nil && s.details.Redirects == 0 {
				collect.httpPeer = s.details.Peer
			}
		}
		a.startExtended(ctx, collect)
	}
	return nil
}

func (a *App) pointWindow(ctx context.Context, db sampleWriter, at time.Time, scope, source, change string, sample int64) error {
	if at.Before(a.startedAt) || time.Since(at) > 30*time.Second {
		return nil
	}
	settings := a.measurements(ctx)
	c := settings.Diagnostics
	// Serialize standalone ICMP inserts across off/on cycles. Radio transactions
	// already hold the SQLite writer, so they cannot take settingsMu.
	if db == a.db && c.Extended {
		a.evidence.settingsMu.Lock()
		defer a.evidence.settingsMu.Unlock()
	}
	finding, _ := json.Marshal(windowFinding{Observation: change, Hypothesis: "impact unknown", Confidence: "low", Missing: []string{"verified egress"}})
	// A radio transition can arrive after a disable commits but before its snapshot is published.
	_, err := db.ExecContext(ctx, `INSERT INTO diagnostic_windows(scope,pre_at,onset_at,detected_at,last_failure,trigger_sample,trigger,affected,config,finding,collection)
		SELECT ?,?,?,?,?,NULLIF(?,0),?,'[]',?,?,
			CASE WHEN ? AND (SELECT json_extract(value,'$.Diagnostics.Extended') FROM settings WHERE key=?)
				THEN 'pending' ELSE 'disabled' END
		WHERE NOT EXISTS (SELECT 1 FROM diagnostic_windows WHERE scope=? AND trigger=? AND ended_at IS NULL)`,
		scope, dbTime(at.Add(-c.Pre)), dbTime(at), dbTime(time.Now()), dbTime(at), sample, source, a.evidenceConfig(c), string(finding),
		a.extendedEnabled(settings), diagnosticSettingsKey, scope, source)
	return err
}

func (a *App) evidenceHealth() string {
	d := &a.evidence
	last := "not observed"
	if at := d.lastGood.Load(); at != 0 {
		last = time.Unix(at, 0).In(a.cfg.Timezone).Format(time.RFC3339)
	}
	return fmt.Sprintf("Active jobs: %d · queued: 0 · skipped: %d · drops/evictions: %d · deadline misses: %d · schedule lag: %d ms · last healthy batch: %s", d.active.Load(), d.skipped.Load(), d.dropped.Load(), d.deadlines.Load(), d.lag.Load(), last)
}

type windowSummary struct {
	ID   int64
	Text string
}

func (a *App) recentWindows(ctx context.Context) []windowSummary {
	rows, err := a.db.QueryContext(ctx, `SELECT id,onset_at,scope,trigger,COALESCE(recovered_at,''),collection,interrupted,expired FROM diagnostic_windows ORDER BY onset_at DESC LIMIT 10`)
	if err != nil {
		return nil
	}
	defer rows.Close()
	var lines []windowSummary
	for rows.Next() {
		var id int64
		var onset, scope, trigger, recovery, collection string
		var gap, expired bool
		if rows.Scan(&id, &onset, &scope, &trigger, &recovery, &collection, &gap, &expired) != nil {
			break
		}
		at, _ := parseDBTime(onset)
		status := "recovery not observed"
		if scope == "device_change" || scope == "icmp_loss" {
			status = "point observation"
		}
		if recovery != "" {
			end, _ := parseDBTime(recovery)
			status = "recovered " + end.In(a.cfg.Timezone).Format(time.RFC3339)
		}
		if gap {
			status += " · interrupted"
		}
		if expired {
			status += " · detail expired"
		}
		lines = append(lines, windowSummary{id, fmt.Sprintf("#%d %s · %s (%s) · %s · burst %s", id, at.In(a.cfg.Timezone).Format(time.RFC3339), strings.ReplaceAll(scope, "_", " "), trigger, status, collection)})
	}
	return lines
}
