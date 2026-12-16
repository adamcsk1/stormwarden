package app

import (
	"context"
	"database/sql"
	"fmt"
	"math"
	"slices"
	"sort"
	"time"
)

type Baseline struct {
	TCPMedian, TCPP95     float64
	DNSMedian             float64
	GatewayRTT            float64
	PiholeRTT             float64
	PublicRTT             float64
	TLSMedian, TTFBMedian float64
	ComputedAt            time.Time
}

func (b *Baseline) note(e extracted) string {
	if b == nil || b.TCPMedian <= 0 {
		return ""
	}
	worst := 0.0
	for _, t := range e.tcp {
		if t.ConnectMS > worst {
			worst = t.ConnectMS
		}
	}
	if worst <= 0 {
		return ""
	}
	return fmt.Sprintf("TCP connect = %.0f ms, normal median = %.0f ms.", worst, b.TCPMedian)
}

func seedsTCPBaseline(s Sample) bool {
	return s.ID != 0 && s.ProbeType == "tcp" && s.Success && s.Severity == Info && s.ConnectMS > 0 &&
		s.details != nil && s.details.Version == 1 && !s.details.Forced
}

func (a *App) currentBaseline(ctx context.Context, batch []Sample) *Baseline {
	a.baseMu.Lock()
	defer a.baseMu.Unlock()
	cached := a.baseline
	if cached != nil && time.Since(cached.ComputedAt) < 15*time.Minute {
		// During an outage, reuse the DNS baseline until a stored connect can seed TCP.
		if cached.TCPP95 > 0 || !slices.ContainsFunc(batch, seedsTCPBaseline) {
			return cached
		}
	}
	b, err := loadBaseline(ctx, a.db)
	if err != nil {
		return cached
	}
	// A nil batch requests history before persistence. Let diagnosis cache the first batch.
	if batch != nil || b.TCPP95 > 0 {
		a.baseline = b
	}
	return b
}

// Older TCP probes stored the whole dial, including DNS, in connect_ms.
const measuredConnect = `json_extract(NULLIF(probe_details,''),'$.v')=1`

func loadBaseline(ctx context.Context, db *sql.DB) (*Baseline, error) {
	since := dbTime(time.Now().Add(-24 * time.Hour))
	b := &Baseline{ComputedAt: time.Now()}
	tcp, err := columnValues(ctx, db, `SELECT connect_ms FROM samples WHERE forced=0 AND probe_type='tcp' AND success=1 AND severity='info' AND created_at>=? AND connect_ms>0 AND `+measuredConnect, since)
	if err != nil {
		return nil, err
	}
	b.TCPMedian, b.TCPP95 = median(tcp), percentile(tcp, 95)
	dns, err := columnValues(ctx, db, `SELECT duration_ms FROM samples WHERE forced=0 AND probe_type IN ('dns','doh') AND success=1 AND severity='info' AND created_at>=? AND duration_ms>0`, since)
	if err != nil {
		return nil, err
	}
	b.DNSMedian = median(dns)
	return b, nil
}

func columnValues(ctx context.Context, db queryDB, query string, args ...any) ([]float64, error) {
	rows, err := db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var values []float64
	for rows.Next() {
		var v float64
		if err := rows.Scan(&v); err != nil {
			return nil, err
		}
		values = append(values, v)
	}
	return values, rows.Err()
}

func median(values []float64) float64 { return percentile(values, 50) }

func percentile(values []float64, p float64) float64 {
	if len(values) == 0 {
		return 0
	}
	sorted := append([]float64(nil), values...)
	sort.Float64s(sorted)
	if p <= 0 {
		return sorted[0]
	}
	if p >= 100 {
		return sorted[len(sorted)-1]
	}
	idx := int(math.Ceil(p/100*float64(len(sorted)))) - 1
	if idx < 0 {
		idx = 0
	}
	if idx >= len(sorted) {
		idx = len(sorted) - 1
	}
	return sorted[idx]
}

func mad(values []float64) float64 {
	if len(values) == 0 {
		return 0
	}
	m := median(values)
	dev := make([]float64, len(values))
	for i, v := range values {
		dev[i] = math.Abs(v - m)
	}
	return median(dev)
}

type coverageInfo struct {
	RequestedFrom, RequestedTo time.Time
	FirstSample, LastSample    time.Time
	Expected, Actual           int
	Percent                    float64
	Gaps                       []string
	Uptime                     string
}

func computeCoverage(ctx context.Context, db queryDB, from, to, started time.Time) coverageInfo {
	info := coverageInfo{RequestedFrom: from, RequestedTo: to, Uptime: time.Since(started).Round(time.Second).String()}
	var first, last string
	_ = db.QueryRowContext(ctx, `SELECT MIN(created_at), MAX(created_at), COUNT(*) FROM samples WHERE probe_type='aggregate' AND forced=0 AND created_at>=? AND created_at<?`, dbTime(from), dbTime(to)).Scan(&first, &last, &info.Actual)
	info.FirstSample, _ = parseDBTime(first)
	info.LastSample, _ = parseDBTime(last)
	const cadence = 15 * time.Second
	if span := to.Sub(from); span > 0 {
		info.Expected = 1 + int((span-1)/cadence)
	}
	if info.Expected > 0 {
		info.Percent = float64(info.Actual) * 100 / float64(info.Expected)
		if info.Percent > 100 {
			info.Percent = 100
		}
	}
	info.Gaps = monitoringGaps(ctx, db, from, to, true)
	return info
}

func monitoringGaps(ctx context.Context, db queryDB, from, to time.Time, includeTrailing bool) []string {
	rows, err := db.QueryContext(ctx, `SELECT created_at FROM samples WHERE probe_type='aggregate' AND forced=0 AND created_at>=? AND created_at<? ORDER BY created_at`, dbTime(from), dbTime(to))
	if err != nil {
		return nil
	}
	defer rows.Close()
	prev := from
	var gaps []string
	check := func(at time.Time) {
		if at.Sub(prev) > 2*time.Minute {
			gaps = append(gaps, fmt.Sprintf("%s to %s (%.0f min)", prev.UTC().Format(time.RFC3339), at.UTC().Format(time.RFC3339), at.Sub(prev).Minutes()))
		}
		prev = at
	}
	for rows.Next() {
		var raw string
		if err := rows.Scan(&raw); err != nil {
			return gaps
		}
		at, err := parseDBTime(raw)
		if err != nil {
			continue
		}
		check(at)
	}
	if includeTrailing && rows.Err() == nil {
		check(to)
	}
	return gaps
}

type dayCount struct {
	Day   string
	Count int
}

func dailyAnomalyCounts(ctx context.Context, db queryDB, from, to time.Time, loc *time.Location) []dayCount {
	rows, err := db.QueryContext(ctx, `SELECT started_at FROM incidents WHERE started_at>=? AND started_at<? AND category IN ('tcp_connect','tcp_connect_establishment','wan_or_isp_packet_loss','destination_or_route_specific','internet_outage')`, dbTime(from), dbTime(to))
	if err != nil {
		return nil
	}
	defer rows.Close()
	counts := map[string]int{}
	var days []string
	for rows.Next() {
		var raw string
		if err := rows.Scan(&raw); err != nil {
			return nil
		}
		at, err := parseDBTime(raw)
		if err != nil {
			continue
		}
		day := at.In(loc).Format("2006-01-02")
		if counts[day] == 0 {
			days = append(days, day)
		}
		counts[day]++
	}
	sort.Strings(days)
	out := make([]dayCount, 0, len(days))
	for _, day := range days {
		out = append(out, dayCount{Day: day, Count: counts[day]})
	}
	return out
}

func rateShift(current, previous []float64) string {
	if len(current) == 0 || len(previous) == 0 {
		return ""
	}
	c, p := median(current), median(previous)
	if p <= 0 {
		return ""
	}
	spread := mad(previous)
	if spread < 1 {
		spread = 1
	}
	if math.Abs(c-p) < 3*spread {
		return ""
	}
	return fmt.Sprintf("TCP connectivity anomaly rate changed from %.0f/day to %.0f/day versus the previous period.", p, c)
}

type compareStats struct {
	Evidence                          string
	Label                             string
	Anomalies                         int
	TCPMedian, TCPP95, TCPP99         float64
	DNSFailPct                        float64
	HTTPConnectFailPct                float64
	TCPTimings, DNSChecks, HTTPChecks int
	CategoryCounts, DiagnosisCounts   map[string]int
}

const observedProbeWindow = `created_at>=? AND created_at<? AND forced=0 AND probe_control NOT IN ('cancellation_timeout','internal_error')`

func formatObserved(value float64, checks, precision int, unit string) string {
	if checks == 0 {
		return "No observations"
	}
	return fmt.Sprintf("%.*f%s", precision, value, unit)
}

func periodStats(ctx context.Context, db queryDB, from, to time.Time) compareStats {
	var s compareStats
	tcp, _ := columnValues(ctx, db, `SELECT connect_ms FROM samples WHERE probe_type='tcp' AND success=1 AND connect_ms>0 AND `+observedProbeWindow+` AND `+measuredConnect, dbTime(from), dbTime(to))
	s.TCPTimings = len(tcp)
	if len(tcp) > 0 {
		sort.Float64s(tcp)
		s.TCPMedian, s.TCPP95, s.TCPP99 = tcp[(len(tcp)-1)/2], tcp[(len(tcp)*95-1)/100], tcp[(len(tcp)*99-1)/100]
	}
	var dnsFail, httpFail int
	_ = db.QueryRowContext(ctx, `SELECT COUNT(*), COALESCE(SUM(success=0),0) FROM samples WHERE probe_type='dns' AND `+observedProbeWindow, dbTime(from), dbTime(to)).Scan(&s.DNSChecks, &dnsFail)
	_ = db.QueryRowContext(ctx, `SELECT COUNT(*), COALESCE(SUM(success=0 OR connect_ms>250),0) FROM samples WHERE probe_type='http' AND `+observedProbeWindow, dbTime(from), dbTime(to)).Scan(&s.HTTPChecks, &httpFail)
	if s.DNSChecks > 0 {
		s.DNSFailPct = float64(dnsFail) * 100 / float64(s.DNSChecks)
	}
	if s.HTTPChecks > 0 {
		s.HTTPConnectFailPct = float64(httpFail) * 100 / float64(s.HTTPChecks)
	}
	_ = db.QueryRowContext(ctx, `SELECT COUNT(*) FROM incidents WHERE started_at>=? AND started_at<?`, dbTime(from), dbTime(to)).Scan(&s.Anomalies)
	return s
}
