package app

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"database/sql"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"time"
)

type pluginRecord struct {
	receivedAt time.Time // Local receipt time, excluded from the payload and replay hash.
	Version    int       `json:"version"`
	Type       string    `json:"type"`
	ObservedAt time.Time `json:"observed_at"`
	ID         string    `json:"id,omitempty"`
	Event      string    `json:"event,omitempty"`
	Message    string    `json:"message,omitempty"`
	radioFields
	Diagnostics *radioDetail `json:"diagnostics,omitempty"`
}

type radioFields struct {
	RSSI        *float64 `json:"rssi_dbm,omitempty"`
	RSRP        *float64 `json:"rsrp_dbm,omitempty"`
	RSRQ        *float64 `json:"rsrq_db,omitempty"`
	SINR        *float64 `json:"sinr_db,omitempty"`
	RSCP        *float64 `json:"rscp_dbm,omitempty"`
	EcIo        *float64 `json:"ecio_db,omitempty"`
	Band        string   `json:"band,omitempty"`
	CABands     string   `json:"ca_bands,omitempty"`
	CACount     *int     `json:"ca_count,omitempty"`
	Operator    string   `json:"operator,omitempty"`
	NetworkType string   `json:"network_type,omitempty"`
	CellID      string   `json:"cell_id,omitempty"`
	TAC         string   `json:"tac,omitempty"`
	LTEPCI      string   `json:"lte_pci,omitempty"`
	NRPCI       string   `json:"nr_pci,omitempty"`
	EARFCN      string   `json:"earfcn,omitempty"`
	NRARFCN     string   `json:"nr_arfcn,omitempty"`
	MCC         string   `json:"mcc,omitempty"`
	MNC         string   `json:"mnc,omitempty"`
}

func (r pluginRecord) sample() ModemSample {
	var caCount int
	if r.CACount != nil {
		caCount = *r.CACount
	}
	return ModemSample{
		caCountReported: r.CACount != nil,
		CreatedAt:       r.ObservedAt, RSSI: r.RSSI, RSRP: r.RSRP, RSRQ: r.RSRQ,
		SINR: r.SINR, RSCP: r.RSCP, EcIo: r.EcIo, Band: r.Band,
		CABands: r.CABands, CACount: caCount, Operator: r.Operator,
		NetworkType: r.NetworkType, CellID: r.CellID, TAC: r.TAC,
		LTEPCI: r.LTEPCI, NRPCI: r.NRPCI, EARFCN: r.EARFCN, NRARFCN: r.NRARFCN,
		MCC: r.MCC, MNC: r.MNC,
	}
}

var errPluginRecord = errors.New("invalid plugin record")
var errRecordConflict = errors.New("record ID already used for different content")

func decodePluginRecord(raw []byte, push bool) (pluginRecord, error) {
	var r pluginRecord
	received := time.Now()
	if len(raw) > pluginLimit || strictJSON(raw, &r) != nil || r.Version != 1 || r.ObservedAt.IsZero() || r.ObservedAt.After(received.Add(time.Minute)) || ((push || r.ID != "") && !validRecoveryModemID(r.ID)) || r.Diagnostics != nil && !r.Diagnostics.valid() {
		return r, errPluginRecord
	}
	if push {
		r.receivedAt = received
	}
	switch r.Type {
	case "device_event":
		if !validRecoveryModemID(r.Event) || len(r.Message) > 1024 || r.radioFields != (radioFields{}) || r.Diagnostics != nil {
			return r, errPluginRecord
		}
	case "radio_sample":
		if !r.sample().hasRadio() || r.Event != "" || r.Message != "" || (r.CACount != nil && *r.CACount < 0) {
			return r, errPluginRecord
		}
	case "wan_sample":
		if !push || r.Diagnostics == nil || r.Diagnostics.Counters == nil || len(r.Diagnostics.Carriers) > 0 || r.radioFields != (radioFields{}) || r.Message != "" || r.Event != "" {
			return r, errPluginRecord
		}
	default:
		return r, errPluginRecord
	}
	return r, nil
}

func (a *App) storePluginRecord(ctx context.Context, p *devicePlugin, r pluginRecord) error {
	if r.receivedAt.IsZero() {
		r.receivedAt = time.Now()
	}
	_, err := a.persistPluginRecord(ctx, p, r, true)
	return err
}

func (a *App) persistPluginRecord(ctx context.Context, p *devicePlugin, r pluginRecord, push bool) (bool, error) {
	// A managed radio poll can break continuity without duplicating the
	// status feed or issuing a replay receipt for discarded details.
	var poll *radioDetail
	if !push && p.hasManagedStatus() {
		poll, r.Diagnostics = r.Diagnostics, nil
	}
	raw, err := json.Marshal(r)
	if err != nil {
		return false, err
	}
	// Keep push replay detection after the shorter-lived detail has expired.
	var hash []byte
	if r.Diagnostics != nil {
		if r.ID != "" {
			sum := sha256.Sum256(raw)
			hash = sum[:]
		}
		base := r
		base.Diagnostics = nil
		raw, err = json.Marshal(base)
		if err != nil {
			return false, err
		}
	}
	tx, err := a.db.BeginTx(ctx, nil)
	if err != nil {
		return false, err
	}
	defer tx.Rollback()
	result, err := tx.ExecContext(ctx, `INSERT INTO plugin_records(source,observed_at,record_id,record,preserves_zero,detail_hash) VALUES(?,?,NULLIF(?,''),?,1,?) ON CONFLICT(source,record_id) DO NOTHING`, p.ID, dbTime(r.ObservedAt), r.ID, string(raw), hash)
	if err != nil {
		return false, err
	}
	count, err := result.RowsAffected()
	if err != nil {
		return false, err
	}
	if count == 0 {
		var previous string
		var preservesZero bool
		var previousHash []byte
		if err := tx.QueryRowContext(ctx, `SELECT record,preserves_zero,detail_hash FROM plugin_records WHERE source=? AND record_id=?`, p.ID, r.ID).Scan(&previous, &preservesZero, &previousHash); err != nil {
			return false, err
		}
		// A poll with discarded details can repeat its base reading. An
		// upload must match the receipt for the full diagnostic payload.
		if !bytes.Equal(previousHash, hash) && (push || len(previousHash) != 0) {
			return false, errRecordConflict
		}
		if previous != string(raw) {
			// Older versions omitted an explicitly reported zero in the stored JSON.
			if preservesZero || r.CACount == nil || *r.CACount != 0 {
				return false, errRecordConflict
			}
			r.CACount = nil
			legacy, err := json.Marshal(r)
			if err != nil || previous != string(legacy) {
				return false, errRecordConflict
			}
		}
		return false, tx.Commit()
	}
	// Validate new uploads after replay detection so expiry cannot break retries.
	if push && r.Diagnostics != nil && (r.ObservedAt.Sub(r.receivedAt) > radioClockSkew ||
		r.Diagnostics.Counters != nil && p.ID != a.cfg.Diagnostics.WANSource) {
		return false, errPluginRecord
	}
	if r.Diagnostics != nil {
		if err := a.saveRadioDetail(ctx, tx, p.ID, r.ObservedAt, r.Diagnostics, r.ID, false); err != nil {
			return false, err
		}
	}
	if r.Diagnostics != nil && (push || r.ID != "") {
		// A backfill can be evicted immediately, and unselected counters
		// are stripped even if the rest of the observation is retained.
		var retained bool
		if err := tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM diagnostic_observations
			WHERE kind='wan' AND source=? AND created_at=? AND json_extract(record,'$.record_id')=?
			AND (NOT ? OR json_type(record,'$.counters')='object'))`, p.ID, dbTime(r.ObservedAt), r.ID, r.Diagnostics.Counters != nil).Scan(&retained); err != nil {
			return false, err
		}
		if !retained {
			if push {
				return false, errPluginRecord
			}
			if _, err := tx.ExecContext(ctx, `UPDATE plugin_records SET detail_hash=NULL WHERE source=? AND record_id=?`, p.ID, r.ID); err != nil {
				return false, err
			}
		}
	}
	var changed bool
	if r.Type == "radio_sample" {
		s := r.sample()
		s.Source, s.Message = p.ID, s.evidenceLine()
		if err = insertModemSample(ctx, tx, s); err != nil {
			return false, err
		}
		changed, err = gradeRadioEvidence(ctx, tx, p, s)
		if err != nil {
			return false, err
		}
	}
	root := a.historyOwner()
	var h *wanHistory
	if poll.hasWANData() && root.validRadioTime(r.ObservedAt) {
		h = &a.evidence.wan
	} else if r.Diagnostics.hasWANData() && p.hasManagedStatus() && !r.Diagnostics.clockOverlap {
		h = root.wanHistory(p.ID)
	}
	if err := h.commitReading(tx, r.ObservedAt, poll); err != nil {
		return false, err
	}
	if changed {
		a.queueMail()
	}
	return true, nil
}

func gradeRadioEvidence(ctx context.Context, tx *sql.Tx, p *devicePlugin, s ModemSample) (bool, error) {
	grade := radioGrade(s)
	if grade == "" || time.Since(s.CreatedAt) > 2*devicePollInterval {
		return false, nil
	}
	at := dbTime(s.CreatedAt)
	var newer bool
	if err := tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM modem_samples WHERE source=? AND created_at>?)`, p.ID, at).Scan(&newer); err != nil || newer {
		return false, err
	}
	var last, counted, first string
	var wasPoor bool
	var cycles int
	err := tx.QueryRowContext(ctx, `SELECT observed_at,counted_at,poor,cycles,first_evidence FROM radio_evidence WHERE source=?`, p.ID).Scan(&last, &counted, &wasPoor, &cycles, &first)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return false, err
	}
	if at <= last {
		return false, nil
	}
	poor := grade == "poor"
	switch {
	case cycles == 0 || poor != wasPoor || last < dbTime(s.CreatedAt.Add(-2*devicePollInterval)):
		counted, cycles, first = at, 1, s.Message
	case counted <= dbTime(s.CreatedAt.Add(-devicePollInterval)):
		counted, cycles = at, min(cycles+1, 3)
	default:
		_, err = tx.ExecContext(ctx, `UPDATE radio_evidence SET observed_at=? WHERE source=?`, at, p.ID)
		return false, err
	}
	_, err = tx.ExecContext(ctx, `INSERT INTO radio_evidence(source,observed_at,counted_at,poor,cycles,first_evidence) VALUES(?,?,?,?,?,?) ON CONFLICT(source) DO UPDATE SET observed_at=excluded.observed_at,counted_at=excluded.counted_at,poor=excluded.poor,cycles=excluded.cycles,first_evidence=excluded.first_evidence`, p.ID, at, counted, poor, cycles, first)
	if err != nil {
		return false, err
	}
	category := radioIncidentCategory(p.ID)
	var id int64
	err = tx.QueryRowContext(ctx, `SELECT id FROM incidents WHERE category=? AND ended_at IS NULL`, category).Scan(&id)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return false, err
	}
	if !poor {
		if id != 0 && cycles >= 3 {
			return true, closeIncident(ctx, tx, id)
		}
		return false, nil
	}
	prefix := p.Name + " radio poor: "
	issue := Sample{CreatedAt: s.CreatedAt, ProbeType: "aggregate", Target: category, Severity: Error, Message: prefix + s.Message, incidentContext: s.Message}
	if id != 0 {
		return true, updateIncident(ctx, tx, id, issue, Error, false)
	}
	if cycles < 2 {
		return false, nil
	}
	peak := issue
	peak.Message, peak.incidentContext = prefix+first, first
	return true, openIncidentWithPeak(ctx, tx, issue, peak)
}

func (a *App) pushPluginRecord(w http.ResponseWriter, r *http.Request) {
	token, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	digest := sha256.Sum256([]byte(token))
	var source *devicePlugin
	for _, p := range a.cfg.Plugins {
		if ok && p.PushTokenEnv != "" && subtle.ConstantTimeCompare(digest[:], p.token[:]) == 1 {
			source = p
		}
	}
	if source == nil {
		http.Error(w, "unauthorized", 401)
		return
	}
	generation := a.historyGeneration.Load()
	raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, pluginLimit))
	if err != nil {
		http.Error(w, "invalid request body", 400)
		return
	}
	record, err := decodePluginRecord(raw, true)
	if err != nil {
		http.Error(w, "invalid record", 400)
		return
	}
	if record.Diagnostics.hasWANData() && source.hasManagedStatus() {
		if h := a.wanHistory(source.ID); h != nil {
			record.Diagnostics.clockOverlap = h.waitForUpload(r.Context(), record.receivedAt, record.ObservedAt)
		}
	}
	a.dataMu.RLock()
	if generation != a.historyGeneration.Load() {
		a.dataMu.RUnlock()
		http.Error(w, "history cleared during upload", http.StatusConflict)
		return
	}
	err = a.storePluginRecord(r.Context(), source, record)
	a.dataMu.RUnlock()
	if err != nil {
		if errors.Is(err, errPluginRecord) {
			http.Error(w, "invalid WAN source or diagnostic observation outside retention limits", http.StatusBadRequest)
			return
		}
		if errors.Is(err, errRecordConflict) {
			http.Error(w, "conflicting record ID", 409)
			return
		}
		http.Error(w, "storage unavailable", 503)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (a *App) pollPlugin(ctx context.Context, p *devicePlugin, op string) {
	t := time.NewTicker(devicePollInterval)
	defer t.Stop()
	for {
		generation := a.historyGeneration.Load()
		raw, err := p.run(ctx, op, nil)
		if err == nil {
			a.dataMu.RLock()
			if generation == a.historyGeneration.Load() {
				err = a.ingestPoll(ctx, p, op, raw)
			}
			a.dataMu.RUnlock()
		}
		if err != nil && ctx.Err() == nil {
			a.logger.Error("device plugin poll failed", "source", p.ID)
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}
func (a *App) ingestPoll(ctx context.Context, p *devicePlugin, op string, raw []byte) error {
	records := []json.RawMessage{raw}
	if op == "read_events" && bytes.HasPrefix(bytes.TrimSpace(raw), []byte("[")) {
		if err := strictJSON(raw, &records); err != nil {
			return errPluginRecord
		}
	}
	for _, item := range records {
		r, err := decodePluginRecord(item, op == "read_events")
		if err != nil || (op == "read_events" && r.Type != "device_event") || (op == "read_radio" && r.Type != "radio_sample") {
			return errPluginRecord
		}
		if _, err := a.persistPluginRecord(ctx, p, r, false); err != nil {
			return err
		}
	}
	return nil
}

type pluginHistoryItem struct {
	Source string       `json:"source"`
	Name   string       `json:"-"`
	Record pluginRecord `json:"record"`
}

func (a *App) pluginHistory(ctx context.Context, from, to time.Time, limit int) ([]pluginHistoryItem, error) {
	return a.recordHistory(ctx, from, to, limit, false, "")
}
func (a *App) recordHistory(ctx context.Context, from, to time.Time, limit int, eventsOnly bool, source string) ([]pluginHistoryItem, error) {
	query := `SELECT source,record FROM plugin_records WHERE observed_at>=? AND observed_at<?`
	args := []any{dbTime(from), dbTime(to)}
	if source != "" {
		query += ` AND source=?`
		args = append(args, source)
	}
	if eventsOnly {
		query += ` AND json_extract(record,'$.type')='device_event'`
	}
	rows, err := a.db.QueryContext(ctx, query+` ORDER BY observed_at DESC,rowid DESC LIMIT ?`, append(args, limit)...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var items []pluginHistoryItem
	for rows.Next() {
		var item pluginHistoryItem
		var raw string
		if err := rows.Scan(&item.Source, &raw); err != nil {
			return nil, err
		}
		if err := json.Unmarshal([]byte(raw), &item.Record); err != nil {
			return nil, err
		}
		item.Name = a.deviceName(item.Source)
		items = append(items, item)
	}
	return items, rows.Err()
}
func (a *App) deviceHistoryFragment(w http.ResponseWriter, r *http.Request) {
	items, err := a.pluginHistory(r.Context(), time.Time{}, time.Now().Add(time.Minute), 50)
	if err != nil {
		http.Error(w, "device history unavailable", 503)
		return
	}
	a.render(w, "plugin-history.html", items)
}
func (r pluginRecord) Summary() string {
	if r.Type == "wan_sample" {
		return "Passive WAN counters"
	}
	if r.Type == "device_event" {
		return strings.TrimSpace(r.Event + " " + r.Message)
	}
	return r.sample().evidenceLine()
}
func zipPluginHistory(ctx context.Context, tx *sql.Tx, zw *zip.Writer, from, to string) error {
	w, err := zw.Create("device-records.jsonl")
	if err != nil {
		return err
	}
	rows, err := tx.QueryContext(ctx, `SELECT source,record FROM plugin_records WHERE observed_at>=? AND observed_at<? ORDER BY observed_at,rowid`, from, to)
	if err != nil {
		return err
	}
	defer rows.Close()
	enc := json.NewEncoder(w)
	for rows.Next() {
		var source, raw string
		if err := rows.Scan(&source, &raw); err != nil {
			return err
		}
		if err := enc.Encode(map[string]any{"source": source, "record": json.RawMessage(raw)}); err != nil {
			return err
		}
	}
	return rows.Err()
}
