package app

import (
	"archive/zip"
	"bufio"
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"maps"
	"math"
	"math/rand/v2"
	"slices"
	"sort"
	"strings"
	"time"
)

type evidenceInterval struct {
	ID    int64     `json:"id"`
	Start time.Time `json:"start"`
	End   time.Time `json:"end"`
	Kind  string    `json:"kind"`
	Label string    `json:"label"`
}

// Keep device action history separate from symptoms. Never select modem IDs,
// command arguments, SIM identifiers, free-form outcomes or credentials.
const actionHistory = `SELECT created_at,source,'connection_recovery' AS kind,id,outcome FROM modem_recovery_attempts
	WHERE created_at>=?1 AND created_at<?2
	UNION ALL SELECT strftime('%Y-%m-%dT%H:%M:%S.000000000Z',started,'unixepoch'),source,'sim_switch',id,outcome_code
	FROM sim_switches WHERE strftime('%Y-%m-%dT%H:%M:%S.000000000Z',started,'unixepoch')>=?1 AND strftime('%Y-%m-%dT%H:%M:%S.000000000Z',started,'unixepoch')<?2`

func intervals(ctx context.Context, db queryDB, from, to time.Time) ([]evidenceInterval, error) {
	rows, err := db.QueryContext(ctx, `SELECT id,start_at,end_at,kind,label FROM diagnostic_intervals WHERE end_at>? AND start_at<? ORDER BY start_at,id`, dbTime(from), dbTime(to))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []evidenceInterval{}
	for rows.Next() {
		var v evidenceInterval
		var start, end string
		if err := rows.Scan(&v.ID, &start, &end, &v.Kind, &v.Label); err != nil {
			return nil, err
		}
		if v.Start, err = parseDBTime(start); err != nil {
			return nil, err
		}
		if v.End, err = parseDBTime(end); err != nil {
			return nil, err
		}
		out = append(out, v)
	}
	return out, rows.Err()
}

func (a *App) zipNetworkEvidence(ctx context.Context, tx *sql.Tx, zw *zip.Writer, from, to time.Time) error {
	list, err := intervals(ctx, tx, from, to)
	if err != nil {
		return err
	}
	if err := zipJSON(zw, "experiments.json", list); err != nil {
		return err
	}
	if err := zipJSON(zw, "manifest.json", map[string]any{
		"version": 1, "from": from.UTC(), "to": to.UTC(), "range": "UTC [from,to); windows and incidents overlap; original boundaries preserved",
		"vantage": "monitor", "requested_path": "system_default", "verified_path": "unknown",
		"units":       "ms, seconds (_s), Mbit/s (_mbps), dB, dBm, bytes; absent optional fields are unknown. Ignore duration_ms when duration_missing is true.",
		"retention_s": a.cfg.Diagnostics.Retention.Seconds(), "raw_retention_days": 30,
		"references": "sample_id, trigger_sample, support and healthy_controls refer to measurements.id; pair sample_id is the fresh control. modem_sample_id refers to modem-samples.id. References outside the range or retention can be missing. Selected socket snapshots belong to every window covering their created_at in [pre_at,ended_at).",
		"coverage":   "Only observed routine slots contribute, up to 15 seconds each. Forced and auxiliary measurements are separate. See summary.md for gaps and exclusions.",
	}); err != nil {
		return err
	}
	for _, file := range []struct{ name, query string }{
		{"device-actions.jsonl", `SELECT json_object('created_at',created_at,'source',source,'kind',kind,'id',id,'outcome',NULLIF(outcome,'')) FROM (` + actionHistory + `) ORDER BY created_at,id`},
		{"diagnostic-windows.jsonl", `SELECT json_object('id',w.id,'episode_id',COALESCE(episode_id,w.id),'scope',scope,'pre_at',pre_at,'onset_at',onset_at,'detected_at',detected_at,
		'last_failure',last_failure,'recovered_at',recovered_at,'ended_at',ended_at,'trigger',trigger,'trigger_sample',trigger_sample,
		'affected',json(affected),'finding',json(finding),'collection',collection,'interrupted',interrupted,'config',config,
		'detail_expired',expired,'trigger_missing',trigger_sample IS NOT NULL AND NOT EXISTS(SELECT 1 FROM samples WHERE id=trigger_sample AND created_at>=?1 AND created_at<?2),
		'clipped_start',pre_at<?1,'clipped_end',ended_at IS NULL OR ended_at>?2,
		'incidents',json((SELECT json_group_array(incident_id) FROM diagnostic_membership WHERE window_id=w.id)))
		FROM diagnostic_windows w WHERE pre_at<?2 AND (ended_at IS NULL OR ended_at>?1) ORDER BY onset_at,id`},
		{"diagnostic-observations.jsonl", `SELECT json_object('id',id,'created_at',created_at,'window_id',window_id,'sample_id',sample_id,
		'sample_missing',sample_id IS NOT NULL AND NOT EXISTS(SELECT 1 FROM samples WHERE samples.id=sample_id AND samples.created_at>=?1 AND samples.created_at<?2),
		'kind',kind,'source',source,'record',json(record)) FROM diagnostic_observations WHERE created_at>=?1 AND created_at<?2 ORDER BY created_at,id`},
	} {
		w, err := zw.Create(file.name)
		if err != nil {
			return err
		}
		buffer := bufio.NewWriter(w)
		rows, err := tx.QueryContext(ctx, file.query, dbTime(from), dbTime(to))
		if err != nil {
			return err
		}
		for rows.Next() {
			var line string
			if err := rows.Scan(&line); err != nil {
				rows.Close()
				return err
			}
			if _, err := buffer.WriteString(line + "\n"); err != nil {
				rows.Close()
				return err
			}
		}
		if err := rows.Err(); err != nil {
			return err
		}
		if err := rows.Close(); err != nil {
			return err
		}
		if err := buffer.Flush(); err != nil {
			return err
		}
	}
	return nil
}

type timeSpan struct{ start, end time.Time }

// Both exclusions and symptoms arrive in start order. Merge overlaps once.
func appendSpan(spans []timeSpan, start, end time.Time) []timeSpan {
	if len(spans) == 0 || spans[len(spans)-1].end.Before(start) {
		return append(spans, timeSpan{start, end})
	}
	if last := &spans[len(spans)-1]; end.After(last.end) {
		last.end = end
	}
	return spans
}

func spansEndingAfter(spans []timeSpan, at time.Time) []timeSpan {
	i := sort.Search(len(spans), func(i int) bool { return spans[i].end.After(at) })
	return spans[i:]
}

func exclusions(list []evidenceInterval, from, to time.Time) []timeSpan {
	var out []timeSpan
	for _, v := range list {
		if v.Kind != "maintenance" && v.Kind != "power_loss" {
			continue
		}
		if v.Start.Before(from) {
			v.Start = from
		}
		if v.End.After(to) {
			v.End = to
		}
		if !v.End.After(v.Start) {
			continue
		}
		out = appendSpan(out, v.Start, v.End)
	}
	return out
}

func coveredDuration(start, end time.Time, exclude []timeSpan) time.Duration {
	total := end.Sub(start)
	for _, v := range spansEndingAfter(exclude, start) {
		if !v.start.Before(end) {
			break
		}
		if v.start.Before(start) {
			v.start = start
		}
		if v.end.After(end) {
			v.end = end
		}
		total -= v.end.Sub(v.start)
	}
	return max(0, total)
}

type phaseStats struct {
	observed, failed, measured int
	values                     []float64
	rng                        *rand.Rand
}

func (p *phaseStats) measure(value float64) {
	// A fixed seed makes large reports reproducible. Only percentiles use the reservoir.
	const limit = 65536
	p.measured++
	if p.measured <= limit {
		p.values = append(p.values, value)
		return
	}
	if p.rng == nil {
		p.rng = rand.New(rand.NewPCG(1, 2))
	}
	if i := p.rng.IntN(p.measured); i < limit {
		p.values[i] = value
	}
}

func (p *phaseStats) text() string {
	result := fmt.Sprintf("%d observed", p.observed)
	if p.observed > 0 && p.failed >= 0 {
		result += fmt.Sprintf(", %d failed (%.2f%%)", p.failed, 100*float64(p.failed)/float64(p.observed))
	}
	if len(p.values) > 0 {
		slices.Sort(p.values)
		q := func(n int) float64 { return p.values[(len(p.values)*n-1)/100] }
		result += fmt.Sprintf(", p50/p95/p99 %.2f/%.2f/%.2f (n=%d", q(50), q(95), q(99), p.measured)
		if p.measured > len(p.values) {
			result += fmt.Sprintf(", estimated from %d samples", len(p.values))
		}
		result += ")"
	}
	return result
}

func networkReport(ctx context.Context, db queryDB, from, to time.Time) string {
	const missing = "Evidence unavailable"
	const cadence = 15 * time.Second
	// Include the first valid probe even when its batch straddles the slot cutoff.
	lookback := from.Add(-cadence - routineProbeTimeout)
	list, err := intervals(ctx, db, lookback, to)
	if err != nil {
		return missing
	}
	exclude := exclusions(list, lookback, to)
	included := func(at time.Time) bool {
		spans := spansEndingAfter(exclude, at)
		return len(spans) == 0 || spans[0].start.After(at)
	}
	available := coveredDuration(from, to, exclude)
	var covered time.Duration
	var starts, carry, excluded, forced, confirmed, suspected, eligible, tcp, skipped, aux, comparable int
	var changed, excludedEpisodes, expiredStarts, retained, bursts, scheduled, pairs int
	var symptoms []timeSpan
	var routineCycles, versionedCycles int
	var lastCycle string
	var b strings.Builder
	prev := from
	phases := map[string]*phaseStats{}
	add := func(name string, v *float64, failed bool) {
		p := phases[name]
		if p == nil {
			p = &phaseStats{}
			phases[name] = p
		}
		p.observed++
		if failed {
			p.failed++
		}
		if v != nil {
			p.measure(*v)
		}
	}
	metric := func(name string, v *float64) {
		if v == nil {
			return
		}
		add(name, v, false)
		phases[name].failed = -1
	}
	// The optional MQTT index groups by probe type, forcing a temp sort of every row.
	rows, err := db.QueryContext(ctx, `SELECT `+sampleColumns+` FROM samples INDEXED BY idx_samples_created WHERE created_at>=? AND created_at<? AND probe_type IN ('aggregate','tcp','dns','doh','http') ORDER BY created_at`, dbTime(lookback), dbTime(to))
	if err != nil {
		return missing
	}
	for rows.Next() {
		s, err := scanSample(rows)
		if err != nil {
			rows.Close()
			return missing
		}
		d := s.details
		inRange := !s.CreatedAt.Before(from)
		if d != nil && d.Forced {
			if s.ProbeType != "aggregate" && inRange {
				forced++
			}
			continue
		}
		// New batches commit before optional work. A delayed aggregate is not a second slot.
		aggregate := s.ProbeType == "aggregate"
		hasCycle := d != nil && d.Cycle != ""
		valid := validObservation(s)
		if aggregate && !hasCycle || !aggregate && hasCycle && d.Cycle != lastCycle && valid {
			if hasCycle {
				lastCycle = d.Cycle
			}
			start, end := s.CreatedAt, s.CreatedAt.Add(cadence)
			if start.Before(prev) {
				start = prev
			}
			if end.After(to) {
				end = to
			}
			if end.After(start) {
				if slot := coveredDuration(start, end, exclude); slot > 0 {
					covered += slot
					routineCycles++
					if d != nil && d.Version > 0 {
						versionedCycles++
					}
				}
				prev = end
			}
		}
		if aggregate {
			continue
		}
		if !included(s.CreatedAt) {
			if inRange {
				excluded++
			}
			continue
		}
		// A stall can cross the report boundary. Keep point observations at
		// their timestamp when the elapsed time is missing or zero.
		if valid && s.diagnosticSymptom() {
			elapsed := max(time.Nanosecond, time.Duration(math.Round(s.DurationMS*float64(time.Millisecond))))
			symptoms = appendSpan(symptoms, s.CreatedAt, s.CreatedAt.Add(elapsed))
		}
		if !inRange {
			continue
		}
		if !valid {
			skipped++
			continue
		}
		if s.ProbeType == "tcp" {
			tcp++
			switch s.connectEvidence() {
			case retryConfirmed:
				eligible++
				confirmed++
			case retryNone:
				eligible++
			case retrySuspected:
				suspected++
			}
		}
		name := s.ProbeType
		if name == "dns" || name == "doh" {
			name = s.Target
		}
		var duration *float64
		if s.HasDuration() {
			duration = &s.DurationMS
		}
		add(name+" total ms", duration, !s.Success)
		if d == nil || d.Version == 0 {
			continue
		}
		phase := func(stage string, v *float64) {
			failed := !s.Success && (s.ProbeStage == stage || stage == stageRead && s.ProbeStage == stageReadLength || stage == stageTTFB && s.ProbeStage == stageRequest)
			if failed && stage == stageConnect {
				// Time to failure belongs in total duration, not successful connect latency.
				v = nil
			}
			if v != nil || failed {
				add(name+" "+stage+" ms", v, failed)
			}
		}
		phase(stageDNS, d.ResolveMS)
		phase(stageWrite, d.WriteMS)
		phase(stageRead, d.ReadMS)
		phase(stageBody, d.BodyMS)
		timing := func(stage string, value float64) {
			if value > 0 {
				phase(stage, &value)
			} else {
				phase(stage, nil)
			}
		}
		timing(stageConnect, s.ConnectMS)
		timing(stageTLS, s.TLSMS)
		timing(stageTTFB, s.TTFBMS)
		if s.ProbeStage == stageHeaders || s.StatusCode > 0 {
			add(name+" response headers", nil, s.ProbeStage == stageHeaders && !s.Success)
		}
		if s.ProbeStage == stageValidate || s.ProbeType == "http" && s.StatusCode > 0 || s.NetworkResult == networkHTTPStatusError {
			add(name+" response validation", nil, !s.Success && (s.ProbeStage == stageValidate || s.NetworkResult == networkHTTPStatusError))
		}
	}
	if rows.Err() != nil || rows.Close() != nil {
		return missing
	}
	rows, err = db.QueryContext(ctx, `SELECT onset_at,EXISTS(SELECT 1 FROM samples WHERE id=trigger_sample)
		FROM diagnostic_windows WHERE id IN (
			SELECT COALESCE(episode_id,id) FROM diagnostic_windows WHERE scope NOT IN ('device_change','icmp_loss')
			AND onset_at<?1 AND (recovered_at IS NULL OR recovered_at>?2) AND (ended_at IS NULL OR ended_at>?2)
		)`, dbTime(to), dbTime(from))
	if err != nil {
		return missing
	}
	for rows.Next() {
		var raw string
		var hasTrigger bool
		if rows.Scan(&raw, &hasTrigger) != nil {
			rows.Close()
			return missing
		}
		at, err := parseDBTime(raw)
		if err != nil {
			continue
		}
		if at.Before(from) {
			carry++
		} else if !included(at) {
			excludedEpisodes++
		} else if !hasTrigger {
			// Linked windows can outlive the raw cycles used for the denominator.
			expiredStarts++
		} else {
			starts++
		}
	}
	if rows.Err() != nil || rows.Close() != nil {
		return missing
	}
	// A WAN reading at the exclusive end can still describe a complete preceding interval.
	rows, err = db.QueryContext(ctx, `SELECT kind,source,created_at,record FROM diagnostic_observations
		WHERE created_at>=?1 AND created_at<=?2 AND kind IN ('pair','burst','public-tcp','wan')
		AND (kind='wan' OR created_at<?2)`, dbTime(from), dbTime(to))
	if err != nil {
		return missing
	}
	for rows.Next() {
		var kind, source, raw, stamp string
		if rows.Scan(&kind, &source, &stamp, &raw) != nil {
			rows.Close()
			return missing
		}
		if kind != "wan" {
			aux++
			switch kind {
			case "burst":
				bursts++
			case "pair":
				pairs++
			case "public-tcp":
				scheduled++
			}
			if kind == "pair" {
				var m measuredSample
				if json.Unmarshal([]byte(raw), &m) == nil && m.Comparison == "comparable_reuse" {
					comparable++
				}
			}
			continue
		}
		at, err := parseDBTime(stamp)
		if err != nil {
			continue
		}
		var v radioObservation
		if json.Unmarshal([]byte(raw), &v) != nil {
			continue
		}
		if r := v.Rates; r != nil {
			span := r.duration()
			start := at.Add(-span)
			if !start.Before(from) && coveredDuration(start, at, exclude) == span {
				retained++
				key := source + " " + r.Point
				metric(key+" RX Mbit/s", &r.RX)
				metric(key+" TX Mbit/s", &r.TX)
				metric(key+" interval s", &r.Seconds)
				metric(key+" RX packets/s", r.RXPackets)
				metric(key+" TX packets/s", r.TXPackets)
				if spans := spansEndingAfter(symptoms, start); len(spans) > 0 && spans[0].start.Before(at) {
					metric(key+" RX Mbit/s overlapping symptoms", &r.RX)
					metric(key+" TX Mbit/s overlapping symptoms", &r.TX)
				}
			}
		}
		if !at.Before(to) || !included(at) {
			continue
		}
		if v.Transition != "" {
			changed++
		}
		for _, c := range v.Carriers {
			if c.Channel == nil || c.RAT == "" || c.Cell == nil {
				continue
			}
			key := fmt.Sprintf("%s %s %s %s channel %d cell %d", source, v.PLMN, c.RAT, c.Band, *c.Channel, *c.Cell)
			metric(key+" RSRP dBm", c.RSRP)
			metric(key+" SINR dB", c.SINR)
			metric(key+" RSRQ dB", c.RSRQ)
			metric(key+" RSSI dBm", c.RSSI)
		}
	}
	if rows.Err() != nil || rows.Close() != nil {
		return missing
	}
	fmt.Fprintf(&b, "Routine coverage %.3f h; uncovered %.3f h; excluded %.3f h (%d merged intervals, %d attempts).\n", covered.Hours(), (available - covered).Hours(), (to.Sub(from) - available).Hours(), len(spansEndingAfter(exclude, from)), excluded)
	if covered > 0 && (versionedCycles > 0 || starts > 0) {
		fmt.Fprintf(&b, "Episodes: %d starts (%.3f/h), %d carried in, %d starts excluded.\n", starts, float64(starts)/covered.Hours(), carry, excludedEpisodes)
	} else {
		fmt.Fprintln(&b, "Episodes/hour unavailable: no covered evidence slots.")
	}
	if versionedCycles < routineCycles {
		fmt.Fprintln(&b, "Legacy cycles lack episode tracking. Rates over mixed history are lower bounds.")
	}
	if expiredStarts > 0 {
		fmt.Fprintf(&b, "Starts without retained trigger samples: %d (outside the rate).\n", expiredStarts)
	}
	fmt.Fprintf(&b, "Forced: %d; retained auxiliary: %d (%d burst, %d scheduled TCP DNS, %d persistent, %d comparable reused); monitor failures: %d.\n", forced, aux, bursts, scheduled, pairs, comparable, skipped)
	if retained > 0 || changed > 0 {
		fmt.Fprintf(&b, "WAN: %d complete load intervals, %d device transitions. Overlap is temporal only; interval averages may hide spikes.\n", retained, changed)
	}
	if tcp > 0 {
		fmt.Fprintf(&b, "TCP: %d/%d with socket evidence; %s confirmed; %d suspected only.\n", eligible, tcp, formatObserved(float64(confirmed), eligible, 0, ""), suspected)
	}
	for _, name := range slices.Sorted(maps.Keys(phases)) {
		fmt.Fprintf(&b, "%s: %s\n", name, phases[name].text())
	}
	return b.String()
}
