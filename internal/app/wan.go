package app

import (
	"cmp"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"regexp"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"
)

type componentCarrier struct {
	Key       string   `json:"key"`
	RAT       string   `json:"rat,omitempty"`
	Role      string   `json:"role,omitempty"`
	Band      string   `json:"band,omitempty"`
	Channel   *uint32  `json:"channel,omitempty"`
	PCI       *uint16  `json:"pci,omitempty"`
	Cell      *uint64  `json:"cell_id,omitempty"`
	TAC       *uint32  `json:"tac,omitempty"`
	Bandwidth *float64 `json:"bandwidth_mhz,omitempty"`
	RSRP      *float64 `json:"rsrp_dbm,omitempty"`
	RSRQ      *float64 `json:"rsrq_db,omitempty"`
	RSSI      *float64 `json:"rssi_dbm,omitempty"`
	SINR      *float64 `json:"sinr_db,omitempty"`
}

type wanCounters struct {
	Point      string  `json:"point"`
	Profile    string  `json:"profile,omitempty"`
	Generation *uint32 `json:"generation,omitempty"`
	RX         *uint64 `json:"rx_bytes"`
	TX         *uint64 `json:"tx_bytes"`
	RXPackets  *uint64 `json:"rx_packets,omitempty"`
	TXPackets  *uint64 `json:"tx_packets,omitempty"`
	Drops      *uint64 `json:"drops,omitempty"`
	Errors     *uint64 `json:"errors,omitempty"`
}

type radioDetail struct {
	clockOverlap  bool               // A managed check overtook this upload during the allowed clock skew.
	Carriers      []componentCarrier `json:"carriers,omitempty"`
	Counters      *wanCounters       `json:"counters,omitempty"`
	Mode          string             `json:"mode,omitempty"`
	PLMN          string             `json:"plmn,omitempty"`
	DataState     string             `json:"data_state,omitempty"`
	Registration  *uint32            `json:"netstate_id,omitempty"`
	OperatorState *uint32            `json:"operator_state_id,omitempty"`
	Uptime        *uint32            `json:"uptime_s,omitempty"`
	Reconnects    *uint32            `json:"reconnects,omitempty"`
	CA            *bool              `json:"ca_active,omitempty"`
	ENDC          *bool              `json:"endc,omitempty"`
	NR            *bool              `json:"nr_active,omitempty"`
}

var bandPattern = regexp.MustCompile(`(?i)^(?:(?:LTE|NR|5G NR) )?[bn]?[1-9][0-9]{0,2}$`)
var plmnPattern = regexp.MustCompile(`^[0-9]{5,6}$`)
var componentPattern = regexp.MustCompile(`^(cell_info|ca_signal|component)-[0-9]{1,3}$`)
var profilePattern = regexp.MustCompile(`^link-[0-9]{1,3}$`)

func metricRange(v *float64, low, high float64) bool {
	return v == nil || !math.IsNaN(*v) && *v >= low && *v <= high
}

func (d radioDetail) valid() bool {
	if len(d.Carriers) > 32 || !slices.Contains([]string{"", "Connected", "Disconnected", "Unknown"}, d.DataState) ||
		!slices.Contains([]string{"", "LTE", "4G", "5G", "5G (NSA)", "5G (SA)"}, d.Mode) || d.PLMN != "" && !plmnPattern.MatchString(d.PLMN) {
		return false
	}
	if v := d.Counters; v != nil && (v.RX == nil || v.TX == nil || !slices.Contains([]string{"modem", "uplink", "gateway"}, v.Point) || v.Profile != "" && !profilePattern.MatchString(v.Profile)) {
		return false
	}
	keys := map[string]bool{}
	for _, v := range d.Carriers {
		if !componentPattern.MatchString(v.Key) || keys[v.Key] || !slices.Contains([]string{"", "NR", "LTE"}, v.RAT) ||
			!slices.Contains([]string{"", "primary", "secondary"}, v.Role) || v.Band != "" && !bandPattern.MatchString(v.Band) ||
			v.Band == "" && v.Channel == nil || v.Channel != nil && (*v.Channel > 3279165 || v.RAT == "LTE" && *v.Channel > 262143 || v.RAT == "NR" && *v.Channel == 0) ||
			v.PCI != nil && *v.PCI > 1007 || v.Cell != nil && *v.Cell >= 1<<36 || v.TAC != nil && *v.TAC >= 1<<24 ||
			!metricRange(v.Bandwidth, 0.001, 400) || !metricRange(v.RSRP, -160, 0) || !metricRange(v.RSSI, -160, 0) ||
			!metricRange(v.RSRQ, -50, 20) || !metricRange(v.SINR, -50, 80) {
			return false
		}
		keys[v.Key] = true
	}
	return true
}

type wanRates struct {
	RX        float64  `json:"rx_mbps"`
	TX        float64  `json:"tx_mbps"`
	Seconds   float64  `json:"interval_s"`
	Point     string   `json:"measurement_point"`
	RXPackets *float64 `json:"rx_packets_s,omitempty"`
	TXPackets *float64 `json:"tx_packets_s,omitempty"`
}

func (r wanRates) duration() time.Duration {
	return time.Duration(math.Round(r.Seconds * float64(time.Second)))
}

type radioObservation struct {
	radioDetail
	wanReferences
	RecordID         string    `json:"record_id,omitempty"`
	Rates            *wanRates `json:"rates,omitempty"`
	FreshnessSeconds int       `json:"freshness_s,omitempty"`
	Status           string    `json:"status"`
	Transition       string    `json:"transition,omitempty"`
}

// Missing fields can carry comparison evidence, never a new measurement.
type wanReferences struct {
	PriorUptime        *uint32   `json:"prior_uptime_s,omitempty"`
	PriorUptimeAt      time.Time `json:"prior_uptime_at,omitzero"`
	UptimeMissingSince time.Time `json:"uptime_missing_since,omitzero"`
	PriorReconnects    *uint32   `json:"prior_reconnects,omitempty"`
	PriorReconnectsAt  time.Time `json:"prior_reconnects_at,omitzero"`
	PriorDataState     string    `json:"prior_data_state,omitempty"`
	PriorDataStateAt   time.Time `json:"prior_data_state_at,omitzero"`
}

func (r *wanReferences) record(d radioDetail, at time.Time) {
	if d.Uptime != nil {
		r.PriorUptime, r.PriorUptimeAt = d.Uptime, at
		r.UptimeMissingSince = time.Time{}
	} else if r.UptimeMissingSince.IsZero() {
		r.UptimeMissingSince = at
	}
	if d.Reconnects != nil {
		r.PriorReconnects, r.PriorReconnectsAt = d.Reconnects, at
	}
	if d.DataState != "" {
		r.PriorDataState, r.PriorDataStateAt = d.DataState, at
	}
}

const (
	maxWANChecks         = 64
	wanTransitionHorizon = 2 * devicePollInterval
)

// Only stored readings define intervals. Keep intervening checks in observation
// order because uploads and deferred status writes can precede the latest check.
type wanHistory struct {
	mu               sync.Mutex
	pending          map[chan struct{}]time.Time
	checks           []recoveryModemStatus
	discardedThrough time.Time
	storedThrough    time.Time
}

// Each managed device needs its own identity history even when rates are disabled.
func (a *App) wanHistory(source string) *wanHistory {
	if device := a.devices[source]; device != nil {
		return &device.evidence.wan
	}
	if source == a.deviceID() {
		return &a.evidence.wan
	}
	return nil
}

func (h *wanHistory) clear() {
	h.mu.Lock()
	defer h.mu.Unlock()
	for done := range h.pending {
		close(done)
	}
	clear(h.pending)
	h.checks, h.discardedThrough, h.storedThrough = nil, time.Time{}, time.Time{}
}

// Make a committed poll or its consumed checks visible to the next SQLite
// writer. A failed transaction must leave both untouched.
func (h *wanHistory) commitReading(tx *sql.Tx, at time.Time, poll *radioDetail) error {
	if h == nil {
		return tx.Commit()
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if err := tx.Commit(); err != nil {
		return err
	}
	if poll != nil {
		h.add(recoveryModemStatus{observedAt: at.UTC(), detail: poll})
	} else if at.After(h.storedThrough) {
		h.storedThrough = at
	}
	return nil
}

// Register before modem I/O. The start time bounds pending reads only.
func (h *wanHistory) begin(at time.Time) chan struct{} {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.pending == nil {
		h.pending = make(map[chan struct{}]time.Time)
	}
	done := make(chan struct{})
	h.pending[done] = at
	return done
}

func (h *wanHistory) finish(done chan struct{}, status *recoveryModemStatus) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if _, active := h.pending[done]; !active { // History was cleared during the read.
		return
	}
	if status != nil {
		h.add(*status)
	}
	delete(h.pending, done)
	close(done)
}

// The caller holds h.mu.
func (h *wanHistory) pendingThrough(at time.Time) chan struct{} {
	for done, started := range h.pending {
		if !started.After(at) {
			return done
		}
	}
	return nil
}

// Wait before acquiring dataMu or a SQLite connection: a radio poll needs
// both to commit its evidence, and a history clear must be able to proceed.
func (h *wanHistory) wait(ctx context.Context, at time.Time) {
	for {
		h.mu.Lock()
		done := h.pendingThrough(at)
		h.mu.Unlock()
		if done == nil {
			return
		}
		select {
		case <-done:
		case <-ctx.Done():
			return
		}
	}
}

// Wait out permitted clock skew before taking any history or database locks.
// A check between receipt and the reported time makes the order ambiguous.
func (h *wanHistory) waitForUpload(ctx context.Context, received, at time.Time) (overlap bool) {
	ahead := at.Sub(received)
	if ahead <= 0 {
		h.wait(ctx, at)
		return false
	}
	if ahead > radioClockSkew {
		return false // Storage validates new records after replay detection.
	}
	select {
	case <-time.After(time.Until(at) + time.Nanosecond): // Include checks at the same timestamp.
	case <-ctx.Done():
		return false
	}
	h.wait(ctx, at)
	h.mu.Lock()
	defer h.mu.Unlock()
	end := h.firstAfter(at)
	return !h.discardedThrough.Before(received) || end > 0 && !h.checks[end-1].observedAt.Before(received)
}

func (h *wanHistory) firstAfter(at time.Time) int {
	return sort.Search(len(h.checks), func(i int) bool { return h.checks[i].observedAt.After(at) })
}

// The caller holds h.mu.
func (h *wanHistory) add(status recoveryModemStatus) {
	at := status.observedAt
	if !at.After(h.discardedThrough) {
		return
	}
	var detail radioDetail
	if status.detail != nil {
		detail = *status.detail
		detail.Carriers = nil
	}
	status.detail = &detail
	h.checks = slices.Insert(h.checks, h.firstAfter(at), status)
	if len(h.checks) > maxWANChecks {
		h.discardedThrough = h.checks[0].observedAt
		h.checks = slices.Delete(h.checks, 0, 1)
	}
}

func (a *App) readModemStatus(ctx context.Context, at time.Time) (recoveryModemStatus, error) {
	h := &a.evidence.wan
	done := h.begin(at)
	status, err := a.device.recoveryStatus(ctx)
	if err != nil {
		h.finish(done, nil)
	} else {
		status.observedAt = cmp.Or(status.observedAt, at).UTC()
		h.finish(done, &status)
	}
	return status, err
}

type wanInterval struct {
	last                              radioDetail
	refs                              wanReferences
	since                             time.Time
	priorReset                        timeSpan
	reason                            string
	reboot, reconnected, stateChanged bool
	rxReset, txReset                  bool
}

func (h *wanHistory) checkInterval(to time.Time, interval *wanInterval) {
	h.mu.Lock()
	defer h.mu.Unlock()
	// A check can start between the wait and acquiring the SQLite writer.
	if h.pendingThrough(to) != nil {
		*interval = wanInterval{reason: "unavailable", since: to}
		return
	}
	from := interval.since
	if from.IsZero() {
		// Fresh checks can establish a transition before the first stored
		// reading. After eviction, skip those already used by a prior reading.
		from = to.Add(-wanTransitionHorizon - time.Nanosecond)
		if from.Before(h.storedThrough) {
			from = h.storedThrough
		}
		if !from.Before(to) {
			interval.reason = "out_of_order"
			return
		}
	}
	if from.Before(h.discardedThrough) {
		// The discarded checks may have included a hardware change.
		*interval = wanInterval{reason: "unavailable"}
	}
	start, end := h.firstAfter(from), h.firstAfter(to)
	// Uploads can rebase counters but cannot establish modem identity.
	var modem *recoveryModemStatus
	for i := start - 1; i >= 0; i-- {
		if h.checks[i].ID != "" {
			modem = &h.checks[i]
			break
		}
	}
	// Radio checks have no modem ID. Do not compare them across a known
	// replacement: the radio may already have sampled the new device.
	observeRadio := func(until int) {
		for _, radio := range h.checks[start:until] {
			interval.observe(*radio.detail, radio.observedAt, "")
		}
	}
	for i := start; i < len(h.checks); i++ {
		c := &h.checks[i]
		if c.ID == "" {
			continue
		}
		same := modem != nil && modem.ID == c.ID && modem.SIM == c.SIM && modem.HardwareID == c.HardwareID
		// The upload itself is unidentified, even with no intervening radio
		// poll. An identified endpoint is already on the correct side.
		if i >= end {
			if modem != nil && !same && modem.observedAt.Before(to) {
				interval.observe(radioDetail{}, to, "initial")
				return
			}
			break
		}
		var boundary string
		if !same {
			boundary = "initial"
		} else {
			observeRadio(i)
			if modem.Connected != c.Connected {
				boundary = "link_changed"
			}
		}
		interval.observe(*c.detail, c.observedAt, boundary)
		modem, start = c, i+1
	}
	observeRadio(end)
}

func (d *radioDetail) hasCounters() bool {
	return d != nil && d.Counters != nil && d.Counters.RX != nil && d.Counters.TX != nil
}

func (d *radioDetail) hasWANData() bool {
	return d != nil && (d.Counters != nil || d.DataState != "" || d.PLMN != "" || d.Uptime != nil || d.Reconnects != nil)
}

func (i *wanInterval) noteTransitions(cur radioDetail, at time.Time) (reboot, reconnect bool) {
	r := &i.refs
	cutoff := at.Add(-wanTransitionHorizon)
	if r.PriorUptimeAt.Before(cutoff) {
		r.PriorUptime, r.PriorUptimeAt = nil, time.Time{}
	}
	if r.PriorReconnectsAt.Before(cutoff) {
		r.PriorReconnects, r.PriorReconnectsAt = nil, time.Time{}
	}
	if r.PriorDataStateAt.Before(cutoff) {
		r.PriorDataState, r.PriorDataStateAt = "", time.Time{}
	}
	if cur.Uptime != nil {
		// Whole-second uptime places the restart in (boot-1s, boot].
		boot := at.Add(-time.Duration(*cur.Uptime) * time.Second)
		after := boot.Add(-time.Second)
		// The first uptime can also prove a reset since an earlier device check.
		anchor := cmp.Or(r.PriorUptimeAt, r.UptimeMissingSince, i.since)
		// If the range straddles a positive uptime reading, the device
		// was already running then. Only the part after it is possible.
		if after.Before(anchor) && boot.After(anchor) && r.PriorUptime != nil && *r.PriorUptime > 0 {
			after = anchor
		}
		if !after.Before(anchor) && !after.Before(cutoff) {
			reboot = boot.After(i.since)
			if after.Before(i.since) {
				i.priorReset = timeSpan{after, boot}
			}
		} else {
			reboot = r.PriorUptime != nil && *cur.Uptime < *r.PriorUptime
		}
	}
	reconnect = r.PriorReconnects != nil && cur.Reconnects != nil && *r.PriorReconnects != *cur.Reconnects
	i.reboot = i.reboot || reboot || !i.priorReset.end.IsZero()
	i.reconnected = i.reconnected || reconnect
	i.stateChanged = i.stateChanged || r.PriorDataState != "" && cur.DataState != "" && r.PriorDataState != cur.DataState
	r.record(cur, at)
	return reboot, reconnect
}

// Keep walking after a break: the same observations establish the transition
// labels and the new reference, even when this interval cannot yield a rate.
func (i *wanInterval) observe(cur radioDetail, at time.Time, boundary string) {
	if boundary == "initial" || i.since.IsZero() {
		i.last, i.since, i.refs = cur, at, wanReferences{}
		i.refs.record(cur, at)
		i.reason = cmp.Or(i.reason, boundary)
		return
	}
	prev := i.last
	reboot, reconnect := i.noteTransitions(cur, at)
	x, y := prev.Counters, cur.Counters
	switch {
	case boundary != "":
		// The managed connection state changed even if diagnostics were partial.
	case !prev.hasCounters() || !cur.hasCounters():
		boundary = "initial"
	case x.Point != y.Point || x.Profile != y.Profile || prev.DataState != cur.DataState || cur.DataState == "Disconnected" || cur.DataState == "Unknown" || prev.PLMN != cur.PLMN:
		boundary = "link_changed"
	case (x.Generation == nil) != (y.Generation == nil) || x.Generation != nil && *x.Generation != *y.Generation:
		boundary = "generation_changed"
	case reboot:
		boundary = "reboot"
	case reconnect:
		boundary = "reconnected"
	case *y.RX < *x.RX || *y.TX < *x.TX:
		boundary = "counter_reset"
	default:
		i.rxReset = i.rxReset || x.RXPackets != nil && y.RXPackets != nil && *y.RXPackets < *x.RXPackets
		i.txReset = i.txReset || x.TXPackets != nil && y.TXPackets != nil && *y.TXPackets < *x.TXPackets
		if y.RXPackets == nil && x.RXPackets != nil || y.TXPackets == nil && x.TXPackets != nil {
			counters := *y
			counters.RXPackets = cmp.Or(y.RXPackets, x.RXPackets)
			counters.TXPackets = cmp.Or(y.TXPackets, x.TXPackets)
			cur.Counters = &counters
		}
	}
	i.reason = cmp.Or(i.reason, boundary)
	i.last = cur
}

func (h *wanHistory) measure(from, to time.Time, prev radioObservation, cur *radioObservation, freshness time.Duration) wanInterval {
	elapsed := to.Sub(from)
	var i wanInterval
	if !from.IsZero() && elapsed > 0 && elapsed <= wanTransitionHorizon {
		i.last, i.since, i.refs = prev.radioDetail, from, prev.wanReferences
		i.refs.record(prev.radioDetail, from)
	}
	if h != nil && elapsed > 0 {
		h.checkInterval(to, &i)
		if i.reason == "out_of_order" {
			cur.Status = i.reason
			return i
		}
	}
	i.observe(cur.radioDetail, to, "")
	if cur.Uptime == nil {
		cur.PriorUptime, cur.PriorUptimeAt = i.refs.PriorUptime, i.refs.PriorUptimeAt
		cur.UptimeMissingSince = i.refs.UptimeMissingSince
	}
	if cur.Reconnects == nil {
		cur.PriorReconnects, cur.PriorReconnectsAt = i.refs.PriorReconnects, i.refs.PriorReconnectsAt
	}
	if cur.DataState == "" {
		cur.PriorDataState, cur.PriorDataStateAt = i.refs.PriorDataState, i.refs.PriorDataStateAt
	}
	switch {
	case cur.Status == "disabled":
		return i
	case !cur.hasCounters():
		cur.Status = "unavailable"
	case !prev.hasCounters():
		cur.Status = "initial"
	case elapsed < time.Second || elapsed > freshness:
		cur.Status = "invalid_interval"
	case i.reason != "":
		cur.Status = i.reason
	default:
		cur.Status = "observed"
		cur.Rates = i.rates(prev.Counters, cur.Counters, elapsed.Seconds())
	}
	return i
}

func (i *wanInterval) rates(x, y *wanCounters, seconds float64) *wanRates {
	packets := func(before, after *uint64, reset bool) *float64 {
		if before == nil || after == nil || reset {
			return nil
		}
		return new(float64(*after-*before) / seconds)
	}
	return &wanRates{
		RX: float64(*y.RX-*x.RX) * 8 / seconds / 1e6, TX: float64(*y.TX-*x.TX) * 8 / seconds / 1e6,
		Seconds: seconds, Point: y.Point,
		RXPackets: packets(x.RXPackets, y.RXPackets, i.rxReset), TXPackets: packets(x.TXPackets, y.TXPackets, i.txReset),
	}
}

type queryDB interface {
	QueryRowContext(context.Context, string, ...any) *sql.Row
	QueryContext(context.Context, string, ...any) (*sql.Rows, error)
}

const radioClockSkew = time.Second

func latestRadioDetail(ctx context.Context, db queryDB, source string) (radioObservation, time.Time, error) {
	return radioDetailAt(ctx, db, source, time.Now(), false)
}

func latestWANDetail(ctx context.Context, db queryDB, source string) (radioObservation, time.Time, error) {
	// Keep the previous reading visible until a slightly fast source clock catches up.
	return radioDetailAt(ctx, db, source, time.Now(), true)
}

func radioDetailAt(ctx context.Context, db queryDB, source string, through time.Time, wanOnly bool) (radioObservation, time.Time, error) {
	var v radioObservation
	var at, raw string
	err := db.QueryRowContext(ctx, `SELECT created_at,record FROM diagnostic_observations WHERE kind='wan' AND source=? AND created_at<=?
		AND COALESCE(json_extract(record,'$.status'),'')!='out_of_order'
		AND (NOT ? OR COALESCE(json_extract(record,'$.status'),'')!='carrier_only')
		ORDER BY created_at DESC,id DESC LIMIT 1`, source, dbTime(through), wanOnly).Scan(&at, &raw)
	if err != nil {
		return v, time.Time{}, err
	}
	t, err := parseDBTime(at)
	if err == nil {
		err = json.Unmarshal([]byte(raw), &v)
	}
	return v, t, err
}

func (a *App) validRadioTime(at time.Time) bool {
	age := time.Since(at)
	return age >= -radioClockSkew && age <= a.cfg.Diagnostics.Retention
}

func carrierTransitions(ctx context.Context, tx *sql.Tx, source string, at, radioAt time.Time, radio, current radioDetail) ([]string, error) {
	var changes []string
	latest, stamp := dbTime(radioAt), dbTime(at)
	for _, flag := range []struct {
		path, change string
		before, now  *bool
	}{
		{"$.nr_active", "nr_state_changed", radio.NR, current.NR},
		{"$.ca_active", "ca_state_changed", radio.CA, current.CA},
	} {
		if flag.now == nil {
			continue
		}
		beforeAt := latest
		if flag.before == nil {
			// A partial upload can overtake a status read. Check the latest
			// observation of this flag, including any newer than the read.
			var previous bool
			err := tx.QueryRowContext(ctx, `SELECT created_at,json_extract(record,?1) FROM diagnostic_observations
				WHERE kind='wan' AND source=?2 AND created_at>=?3 AND created_at<=?4
				AND COALESCE(json_extract(record,'$.status'),'')!='out_of_order' AND json_extract(record,?1) IS NOT NULL
				ORDER BY created_at DESC,id DESC LIMIT 1`, flag.path, source, dbTime(at.Add(-wanTransitionHorizon)), latest).Scan(&beforeAt, &previous)
			if errors.Is(err, sql.ErrNoRows) {
				continue
			}
			if err != nil {
				return nil, err
			}
			flag.before = &previous
		}
		if beforeAt < stamp && *flag.before != *flag.now {
			changes = append(changes, flag.change)
		}
	}
	return changes, nil
}

func (a *App) saveRadioDetail(ctx context.Context, tx *sql.Tx, source string, at time.Time, d *radioDetail, recordID string, managedStatus bool) error {
	a = a.historyOwner()
	if !a.validRadioTime(at) {
		return nil
	}
	// Independent polls can omit their ID. Only a managed status read must
	// break counter continuity when it reports nothing but carrier data.
	carrierOnly := !managedStatus && !d.hasWANData()
	// Ordering and replay checks must still see pending observations.
	through := time.Now().Add(radioClockSkew)
	radio, radioAt, err := radioDetailAt(ctx, tx, source, through, false)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return err
	}
	prev, last := radio, radioAt
	if !carrierOnly && radio.Status == "carrier_only" {
		prev, last, err = radioDetailAt(ctx, tx, source, through, true)
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return err
		}
	}
	v := radioObservation{radioDetail: *d, RecordID: recordID}
	freshness := a.wanFreshness(source, v)
	v.FreshnessSeconds = int(freshness / time.Second)
	if a.cfg.Diagnostics.WANSource != source {
		v.Counters, v.Status = nil, "disabled"
	}
	var changes []string
	if d.clockOverlap || !at.After(last) {
		v.Status = "out_of_order"
	} else if carrierOnly {
		v.Status = "carrier_only"
	} else {
		if prev.Status == "disabled" || last.Before(a.startedAt) && !at.Before(a.startedAt) {
			prev.Counters = nil
		}
		interval := a.wanHistory(source).measure(last, at, prev, &v, freshness)
		if !interval.priorReset.end.IsZero() {
			if err := invalidateResetRates(ctx, tx, source, interval.priorReset, last); err != nil {
				return err
			}
		}
		if interval.reboot {
			changes = append(changes, "uptime_reset")
		}
		if interval.reconnected {
			changes = append(changes, "reconnect_count_changed")
		}
		if interval.stateChanged {
			changes = append(changes, "data_state_changed")
		}
	}
	if !radioAt.IsZero() && v.Status != "out_of_order" && at.Sub(radioAt) <= wanTransitionHorizon {
		carriers, err := carrierTransitions(ctx, tx, source, at, radioAt, radio.radioDetail, *d)
		if err != nil {
			return err
		}
		changes = append(changes, carriers...)
	}
	v.Transition = strings.Join(changes, ", ")
	raw, err := json.Marshal(v)
	if err != nil {
		return err
	}
	if v.Transition != "" {
		if err := a.pointWindow(ctx, tx, at, "device_change", source, v.Transition, 0); err != nil {
			return err
		}
	}
	return a.saveObservation(ctx, tx, at, 0, 0, "wan", source, raw)
}

// Rates are non-overlapping and at least a second long, so at most two can
// intersect the possible restart range. Their starting rows may already have expired.
func invalidateResetRates(ctx context.Context, tx *sql.Tx, source string, reset timeSpan, last time.Time) error {
	rows, err := tx.QueryContext(ctx, `SELECT id,created_at,json_extract(record,'$.rates.interval_s')
		FROM diagnostic_observations WHERE kind='wan' AND source=? AND created_at>? AND created_at<=?
		AND json_type(record,'$.rates')='object' ORDER BY created_at LIMIT 2`,
		source, dbTime(reset.start), dbTime(last))
	if err != nil {
		return err
	}
	defer rows.Close()
	var ids []int64
	for rows.Next() {
		var id int64
		var stamp string
		var rate wanRates
		if err := rows.Scan(&id, &stamp, &rate.Seconds); err != nil {
			return err
		}
		end, err := parseDBTime(stamp)
		if err != nil {
			return err
		}
		if end.Add(-rate.duration()).Before(reset.end) {
			ids = append(ids, id)
		}
	}
	if err := rows.Err(); err != nil {
		return err
	}
	for _, id := range ids {
		if _, err := tx.ExecContext(ctx, `UPDATE diagnostic_observations
			SET record=json_set(json_remove(record,'$.rates'),'$.status','reboot') WHERE id=?`, id); err != nil {
			return err
		}
	}
	return nil
}

func (a *App) recordRadioDetail(ctx context.Context, generation uint64, source string, at time.Time, d *radioDetail) {
	h := a.wanHistory(source)
	if h != nil {
		h.wait(ctx, at)
	}
	a.dataMu.RLock()
	defer a.dataMu.RUnlock()
	if generation != a.historyGeneration.Load() || !a.validRadioTime(at) {
		return
	}
	tx, err := a.db.BeginTx(ctx, nil)
	if err == nil {
		defer tx.Rollback()
		if _, err = tx.ExecContext(ctx, `UPDATE diagnostic_budget SET used=used WHERE 0`); err == nil {
			err = a.saveRadioDetail(ctx, tx, source, at, d, "", true)
		}
		if err == nil {
			err = h.commitReading(tx, at, nil)
		}
	}
	if err != nil {
		a.evidence.dropped.Add(1)
	}
}

func (a *App) wanFreshness(source string, v radioObservation) time.Duration {
	// Only new readings and older rows without a lifetime use today's configuration.
	if v.FreshnessSeconds > 0 {
		return time.Duration(v.FreshnessSeconds) * time.Second
	}
	for _, p := range a.cfg.Plugins {
		if p.ID == source && p.hasManagedStatus() {
			return time.Minute
		}
	}
	return 2 * devicePollInterval
}

func (v radioObservation) summary() string {
	text := "WAN: " + v.Status
	if v.Status == "carrier_only" {
		text = "Radio observation"
	}
	if r := v.Rates; r != nil {
		text = fmt.Sprintf("%s RX %.3f / TX %.3f Mbit/s over %.1f s", r.Point, r.RX, r.TX, r.Seconds)
	}
	if v.Transition != "" {
		text += " · " + v.Transition
	}
	return text
}
