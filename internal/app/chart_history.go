package app

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"time"
)

type networkChart struct {
	*chartView
	failures, latency, retries, http []*chartSeries
	tcp, dns                         map[string]*chartSeries
	wan                              map[string][]*chartSeries
	traffic                          *chartPlot
	timings                          [][]float64
	episodes                         *chartSeries
}

func (v *chartView) networkLines(measured []string) *networkChart {
	c := &networkChart{chartView: v, tcp: map[string]*chartSeries{}, wan: map[string][]*chartSeries{}}
	failures := v.plot("Probe failures", "%", "Share of routine checks across targets. HTTP includes connections over 250 ms.",
		"DNS failures", "TCP failures", "HTTP failed or slow")
	failures.Bars = true
	c.failures = failures.Lines
	if !v.Focus {
		latency := v.plot("TCP connection latency", "ms", "Successful, separately timed connections to the selected target. P95 requires 20 readings per interval.",
			"TCP median", "TCP P95")
		latency.SelectTarget = true
		c.latency = latency.Lines
		c.timings = make([][]float64, len(v.Times))
	}
	targets := v.plot("TCP by destination", "ms", "Successful connections only. Compare the targets to see whether a slowdown affected more than one destination.")
	// Configuration allows six controls at a time, but the names can change.
	if len(measured) > 6 {
		names := slices.Clone(measured[:6])
		if slices.Contains(measured[6:], v.Target) {
			names[5] = v.Target
		}
		measured = names
		targets.Note += " Showing six destinations from this period."
	}
	for _, name := range measured {
		c.tcp[name] = v.line(targets, name)
	}
	retries := v.plot("TCP connection retries", "attempts", "Each check counts once. Confirmed uses socket counters; suspected uses timing alone. Coverage shows checks with usable counters.",
		"Confirmed", "Suspected")
	retries.Bars = true
	c.retries = retries.Lines
	c.traffic = v.plot("WAN traffic", "Mbit/s", "Rates are weighted by measured time. Peaks are interval rates, not link capacity.")
	dns := v.plot("DNS latency by path", "ms", "Successful lookups. Direct DoH includes a fresh HTTPS connection.",
		"Local TCP", "Local UDP", "Public UDP", "Direct DoH", "Public TCP")
	c.dns = map[string]*chartSeries{
		"pihole": dns.Lines[0], "pihole-udp": dns.Lines[1], "public-dns": dns.Lines[2],
		"direct-doh": dns.Lines[3], "public-tcp": dns.Lines[4],
	}
	c.http = v.plot("HTTP timing", "ms", "Measured phases of successful fresh requests. First byte starts after the request was written.",
		"DNS lookup", "TCP connect", "TLS handshake", "First byte").Lines
	if !v.Focus {
		episodes := v.plot("Short disruptions and longer episodes", "starts", "Related symptoms count once, even without an alert. Device changes and ICMP observations are markers only.", "Episode starts")
		episodes.Bars = true
		c.episodes = episodes.Lines[0]
	}
	return c
}

func chartTCPReading(s Sample) bool {
	return s.Success && s.ConnectMS > 0 && s.details != nil && s.details.Version == 1 && !s.details.Forced && validObservation(s)
}

func (c *networkChart) probe(s Sample) {
	i := c.bucket(s.CreatedAt)
	if i < 0 || !validObservation(s) || s.details != nil && s.details.Forced {
		return
	}
	versioned := s.details != nil && s.details.Version == 1
	if c.episodes != nil && versioned && s.details.Cycle != "" {
		c.episodes.Values[i].Count = 1
	}
	var failure *chartSeries
	switch s.ProbeType {
	case "tcp":
		failure = c.failures[1]
		if chartTCPReading(s) {
			if line := c.tcp[s.Target]; line != nil {
				c.measure(line, s.CreatedAt, s.ConnectMS)
			}
			if !c.Focus && s.Target == c.Target {
				c.timings[i] = append(c.timings[i], s.ConnectMS)
			}
		}
		if versioned && (s.ConnectMS > 0 || s.details.ConnectRetries != nil) {
			confirmed, suspected := &c.retries[0].Values[i], &c.retries[1].Values[i]
			suspected.Count++
			switch s.connectEvidence() {
			case retryConfirmed:
				confirmed.Count++
				confirmed.Value++
			case retryNone:
				confirmed.Count++
			case retrySuspected:
				suspected.Value++
			}
		}
	case "dns", "doh":
		if line := c.dns[s.Target]; line != nil && s.Success && s.HasDuration() {
			c.measure(line, s.CreatedAt, s.DurationMS)
		}
		if s.ProbeType == "doh" {
			return // Preserve the DNS failure denominator shared with A/B comparisons.
		}
		failure = c.failures[0]
	case "http":
		failure = c.failures[2]
		if versioned && s.Success {
			if ms := s.details.ResolveMS; ms != nil {
				c.measure(c.http[0], s.CreatedAt, *ms)
			}
			for j, ms := range [...]float64{s.ConnectMS, s.TLSMS, s.TTFBMS} {
				if ms > 0 {
					c.measure(c.http[j+1], s.CreatedAt, ms)
				}
			}
		}
	default:
		return
	}
	p := &failure.Values[i]
	p.Count++
	if !s.Success || s.ProbeType == "http" && s.ConnectMS > 250 {
		p.Value++
	}
}

func (c *networkChart) summarize() {
	for i := range c.Times {
		for _, line := range c.failures {
			p := &line.Values[i]
			if p.Count > 0 {
				p.Label = fmt.Sprintf("%.0f of %d", p.Value, p.Count)
				p.Value = 100 * p.Value / float64(p.Count)
			}
		}
		confirmed, suspected := &c.retries[0].Values[i], &c.retries[1].Values[i]
		if suspected.Count > 0 {
			confirmed.Label = fmt.Sprintf("of %d checked", confirmed.Count)
			// Legacy dials and failed lookups count as checks but supply no socket evidence.
			suspected.Label = fmt.Sprintf("· coverage %d/%d", confirmed.Count, c.failures[1].Values[i].Count)
		}
		if !c.Focus {
			values := c.timings[i]
			if len(values) > 0 {
				c.latency[0].Values[i] = chartValue{Value: median(values), Count: len(values)}
			}
			if len(values) >= 20 {
				c.latency[1].Values[i] = chartValue{Value: percentile(values, 95), Count: len(values)}
			}
		}
	}
}

// Each counter delta describes the interval ending at the observation. Weight
// by covered seconds only; a reset or an expired record contributes no traffic.
func (c *networkChart) rates(source string, at time.Time, r *wanRates) {
	if r == nil || r.Seconds < 1 || r.Seconds > wanTransitionHorizon.Seconds() {
		return
	}
	start := at.Add(-r.duration())
	if start.Before(c.from) {
		start = c.from
	}
	if at.After(c.to) {
		at = c.to
	}
	if !start.Before(at) {
		return
	}
	lines := c.wan[r.Point]
	if lines == nil {
		plot := c.traffic
		if len(c.wan) > 0 {
			plot = c.plot("WAN traffic", "Mbit/s", c.traffic.Note)
		}
		plot.Title += " · " + source
		lines = []*chartSeries{c.line(plot, "Receive · "+r.Point), c.line(plot, "Send · "+r.Point)}
		c.wan[r.Point] = lines
	}
	for start.Before(at) {
		i := c.bucket(start)
		end := c.from.Add(time.Duration(i+1) * c.step)
		if end.After(at) {
			end = at
		}
		weight := end.Sub(start).Seconds()
		lines[0].Values[i].add(r.RX, weight)
		lines[1].Values[i].add(r.TX, weight)
		start = end
	}
}

func (v *chartView) networkHistory(ctx context.Context, db queryDB, target, wanSource string) error {
	from, until := dbTime(v.from), dbTime(v.to)
	// Keep failed destinations selectable without using up any of the six plotted lines.
	rows, err := db.QueryContext(ctx, `SELECT DISTINCT target,probe_control,network_result,
		COALESCE(success=1 AND connect_ms>0 AND `+measuredConnect+`,0)
		FROM samples WHERE probe_type='tcp' AND `+observedProbeWindow+` ORDER BY target`, from, until)
	if err != nil {
		return err
	}
	defer rows.Close()
	var measured []string
	for rows.Next() {
		var s Sample
		var timed bool
		if err := rows.Scan(&s.Target, &s.ProbeControl, &s.NetworkResult, &timed); err != nil {
			return err
		}
		if validObservation(s) {
			v.Targets = append(v.Targets, s.Target)
			if timed {
				measured = append(measured, s.Target)
			}
		}
	}
	if err := rows.Err(); err != nil {
		return err
	}
	v.Targets = slices.Compact(v.Targets)
	measured = slices.Compact(measured)
	switch {
	case slices.Contains(v.Targets, target):
		v.Target = target
	case len(measured) > 0:
		v.Target = measured[0]
	case len(v.Targets) > 0:
		v.Target = v.Targets[0]
	}
	c := v.networkLines(measured)
	// A full week contains over 300,000 records. Project only chart fields;
	// decoding DNS questions, socket attempts and peer details dwarfs the plots.
	rows, err = db.QueryContext(ctx, `SELECT created_at,probe_type,target,success,duration_ms,connect_ms,tls_ms,ttfb_ms,
		probe_control,network_result,COALESCE(json_extract(detail,'$.v'),0),COALESCE(json_extract(detail,'$.cycle'),''),
		CASE WHEN probe_type='tcp' THEN json_extract(detail,'$.connect_retrans') END,
		CASE WHEN probe_type='tcp' THEN json_extract(detail,'$.reused') END,
		CASE WHEN probe_type='http' THEN json_extract(detail,'$.resolve_ms') END
		FROM (SELECT *,NULLIF(probe_details,'') AS detail FROM samples INDEXED BY idx_samples_created
			WHERE `+observedProbeWindow+` AND probe_type IN ('dns','doh','tcp','http')) ORDER BY created_at`, from, until)
	if err != nil {
		return err
	}
	defer rows.Close()
	var stamp string
	var d probeDetails
	s := Sample{details: &d}
	for rows.Next() {
		if err := rows.Scan(&stamp, &s.ProbeType, &s.Target, &s.Success, &s.DurationMS, &s.ConnectMS, &s.TLSMS, &s.TTFBMS,
			&s.ProbeControl, &s.NetworkResult, &d.Version, &d.Cycle, &d.ConnectRetries, &d.Reused, &d.ResolveMS); err != nil {
			return err
		}
		if s.CreatedAt, err = parseDBTime(stamp); err != nil {
			return err
		}
		c.probe(s)
	}
	if err := rows.Err(); err != nil {
		return err
	}
	c.summarize()
	rows, err = db.QueryContext(ctx, `SELECT created_at,kind,
		CASE WHEN kind='wan' THEN COALESCE(json_extract(record,'$.rates'),'null') ELSE record END FROM diagnostic_observations
		WHERE (kind='wan' AND source=?1 AND created_at>?2 AND created_at<=?3)
		   OR (kind='public-tcp' AND source='public-tcp' AND created_at>=?2 AND created_at<?3)
		ORDER BY created_at`, wanSource, from, until)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var stamp, kind, raw string
		if err := rows.Scan(&stamp, &kind, &raw); err != nil {
			return err
		}
		at, err := parseDBTime(stamp)
		if err != nil {
			return err
		}
		if kind == "wan" {
			var r *wanRates
			if wanSource != "" && json.Unmarshal([]byte(raw), &r) == nil {
				c.rates(wanSource, at, r)
			}
		} else {
			var m measuredSample
			if json.Unmarshal([]byte(raw), &m) == nil {
				c.publicDNS(at, m)
			}
		}
	}
	if err := rows.Err(); err != nil {
		return err
	}
	return c.windows(ctx, db)
}

func (c *networkChart) publicDNS(at time.Time, m measuredSample) {
	if m.Success && validObservation(m.Sample) && !m.DurationMissing {
		c.measure(c.dns["public-tcp"], at, m.DurationMS)
	}
}

func (c *networkChart) windows(ctx context.Context, db queryDB) error {
	const markerLimit = 100
	rows, err := db.QueryContext(ctx, `SELECT id,onset_at,scope,trigger,
		COALESCE(episode_id,id)=id AND scope NOT IN ('device_change','icmp_loss'),
		CASE WHEN scope='device_change' THEN COALESCE(json_extract(finding,'$.observation'),'') ELSE '' END FROM diagnostic_windows
		WHERE onset_at>=? AND onset_at<? ORDER BY onset_at DESC,id DESC`,
		dbTime(c.from), dbTime(c.to))
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var id int64
		var raw, scope, trigger, change string
		var startsEpisode bool
		if err := rows.Scan(&id, &raw, &scope, &trigger, &startsEpisode, &change); err != nil {
			return err
		}
		at, err := parseDBTime(raw)
		if err != nil {
			return err
		}
		if i := c.bucket(at); startsEpisode && i >= 0 {
			p := &c.episodes.Values[i]
			p.Count = 1
			p.Value++
		}
		if len(c.Events) >= markerLimit {
			c.OmittedWindows++
			continue
		}
		label := fmt.Sprintf("%s #%d · %s", strings.ReplaceAll(scope, "_", " "), id, trigger)
		if change != "" {
			label += " · " + strings.ReplaceAll(change, "_", " ")
		}
		c.mark(at, label, fmt.Sprintf("windows/%d", id))
	}
	return rows.Err()
}

func (v *chartView) mark(at time.Time, label, link string) {
	if !at.Before(v.from) && at.Before(v.to) {
		v.Events = append(v.Events, chartEvent{Label: label, Start: v.label(at), Link: link, X: v.position(at), at: at})
	}
}

func (v *chartView) chartEvents(ctx context.Context, db queryDB) error {
	// SIM timestamps are whole seconds. Round both bounds up to retain [start, end).
	ceilSecond := func(t time.Time) int64 {
		if t.Nanosecond() != 0 {
			return t.Unix() + 1
		}
		return t.Unix()
	}
	rows, err := db.QueryContext(ctx, `SELECT started_at,ended_at,'Incident: '||summary,id FROM incidents
WHERE category<>'annotation' AND started_at<? AND (ended_at IS NULL OR ended_at>?)
UNION ALL SELECT created_at,NULL,'Recovery · '||source||': '||CASE WHEN outcome='' THEN 'pending' ELSE outcome END,0
FROM modem_recovery_attempts WHERE created_at>=? AND created_at<?
UNION ALL SELECT strftime('%Y-%m-%dT%H:%M:%SZ',started,'unixepoch'),NULL,'SIM · '||source||' · '||previous||' to '||target||': '||CASE WHEN outcome='' THEN 'pending' ELSE outcome END,0
FROM sim_switches WHERE started>=? AND started<?`, dbTime(v.to), dbTime(v.from), dbTime(v.from), dbTime(v.to), ceilSecond(v.from), ceilSecond(v.to))
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var stamp string
		var finish sql.NullString
		var id int64
		var e chartEvent
		if err := rows.Scan(&stamp, &finish, &e.Label, &id); err != nil {
			return err
		}
		at, err := parseDBTime(stamp)
		if err != nil {
			return err
		}
		e.Start, e.X, e.at = v.label(at), v.position(at), at
		if id != 0 {
			e.Link = fmt.Sprintf("incidents/%d", id)
			stop := v.to
			e.End = "still open"
			if finish.Valid {
				stop, err = parseDBTime(finish.String)
				if err != nil {
					return err
				}
				e.End = v.label(stop)
			}
			e.Width = v.position(stop) - e.X
		}
		v.Events = append(v.Events, e)
	}
	v.sortEvents()
	return rows.Err()
}

func (v *chartView) sortEvents() {
	slices.SortStableFunc(v.Events, func(a, b chartEvent) int { return a.at.Compare(b.at) })
}
