package app

import (
	"context"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestChartObservationsAndEvents(t *testing.T) {
	a := newTestApp(t)
	end := time.Date(2026, 1, 3, 12, 0, 0, 0, time.UTC)
	start := end.Add(-24 * time.Hour)
	run := func(query string, args ...any) {
		t.Helper()
		if _, err := a.db.Exec(query, args...); err != nil {
			t.Fatal(err)
		}
	}
	view := func(radio bool) chartView {
		t.Helper()
		v, err := a.chartData(context.Background(), end, "24h", "wan&2", radio)
		if err != nil {
			t.Fatal(err)
		}
		return v
	}
	quiet := view(false)
	if len(quiet.Events) != 0 || quiet.Series[0].Count != 0 || len(quiet.Times) != 96 {
		t.Fatal("unexpected empty window")
	}
	sample := func(kind, target string, ok bool, ms int, at time.Time) {
		run(`INSERT INTO samples(created_at,probe_type,target,success,severity,connect_ms,probe_details) VALUES(?,?,?,?,'info',?,'{"v":1}')`, dbTime(at), kind, target, ok, ms)
	}
	sample("dns", "wan", false, 0, start)
	sample("dns", "wan", true, 0, start)
	sample("http", "wan", true, 251, start)
	sample("http", "wan", true, 250, start)
	sample("dns", "wan", false, 0, end)
	for ms := 1; ms <= 20; ms++ {
		sample("tcp", "wan&2", true, ms, start)
	}
	sample("tcp", "wan&2", false, 999, start)
	sample("tcp", "other", true, 999, start)
	sample("tcp", "wan&2", true, 40, start.Add(time.Hour))
	run(`INSERT INTO incidents(started_at,ended_at,severity,category,summary) VALUES(?,NULL,'warning','wan','ongoing'),(?,?,'warning','dns','brief')`, dbTime(start.Add(-time.Hour)), dbTime(start), dbTime(start.Add(time.Hour)))
	run(`INSERT INTO sim_switches(source,binding,modem,started,previous,target,kind,reason,outcome) VALUES('backup','','',?,'1','2','Manual','test','confirmed')`, start.Add(2*time.Hour).Unix())
	run(`INSERT INTO modem_recovery_attempts(created_at,reason,outcome) VALUES(?,'test','recovered')`, dbTime(start.Add(3*time.Hour)))
	v := view(false)
	if v.Target != "wan&2" || v.Series[0].Values[0].Label != "1 of 2" || v.Series[2].Values[0].Value != 50 {
		t.Fatal(v.Target, v.Series[0].Values[0], v.Series[2].Values[0])
	}
	if v.Series[3].Values[0].Value != 10 || v.Series[4].Values[0].Value != 19 || v.Series[4].Values[4].Count != 0 || strings.Count(v.Series[3].Path, "M") != 2 {
		t.Fatal("invalid latency or gap", v.Series[3].Path)
	}
	if len(v.Events) != 4 || v.Events[0].X != 0 || v.Events[0].Width != 1000 || v.Events[0].End != "still open" || !strings.Contains(v.Events[2].Label, "confirmed") {
		t.Fatal(v.Events)
	}
	for _, s := range []struct {
		id     string
		at     time.Time
		signal int
	}{{a.deviceID(), start, -90}, {a.deviceID(), start, -80}, {"other", start, -20}, {a.deviceID(), start.Add(time.Hour), -100}} {
		run(`INSERT INTO modem_samples(source,created_at,rsrp) VALUES(?,?,?)`, s.id, dbTime(s.at), s.signal)
	}
	r := view(true)
	if r.Series[0].Values[0].Value != -85 || r.Series[0].Count != 3 || strings.Count(r.Series[0].Path, "M") != 2 || r.Series[1].Count != 0 {
		t.Fatal(r.Series[0].Path)
	}
	w := httptest.NewRecorder()
	a.render(w, "charts.html", v)
	for _, text := range []string{"<svg", "wan%262", "1 of 2", "still open", "Interval data"} {
		if !strings.Contains(w.Body.String(), text) {
			t.Errorf("missing %q", text)
		}
	}
}

func TestPopulatedWeekCharts(t *testing.T) {
	a := newTestApp(t)
	end := time.Now().UTC().Truncate(time.Second)
	start := end.Add(-7 * 24 * time.Hour)
	// A TCP check every 15 seconds for a full week.
	_, err := a.db.Exec(`WITH RECURSIVE ticks(i) AS (VALUES(0) UNION ALL SELECT i+1 FROM ticks WHERE i<40319)
INSERT INTO samples(created_at,probe_type,target,success,severity,connect_ms,probe_details)
SELECT strftime('%Y-%m-%dT%H:%M:%S',?+15*i,'unixepoch')||'.000000000Z','tcp','wan',1,'info',20,'{"v":1}' FROM ticks`, start.Unix())
	if err != nil {
		t.Fatal(err)
	}
	before := time.Now()
	v, err := a.chartData(context.Background(), end, "week", "", false)
	if err != nil || len(v.Times) != 168 || v.Series[4].Count != 40320 {
		t.Fatal(err, "missing week of TCP observations")
	}
	t.Logf("40,320 observations: %s", time.Since(before))
}

func TestChartProbeMalfunctionsAreNotObservations(t *testing.T) {
	a := newTestApp(t)
	start := time.Now().UTC().Truncate(time.Hour)
	for _, s := range []Sample{
		{CreatedAt: start, ProbeType: "dns", Success: true},
		{CreatedAt: start, ProbeType: "dns", ProbeControl: probeCancellationTimeout},
		{CreatedAt: start.Add(15 * time.Minute), ProbeType: "dns", ProbeControl: probeInternalError},
		{CreatedAt: start, ProbeType: "tcp", Target: "unknown", ProbeControl: probeInternalError},
		{CreatedAt: start, ProbeType: "http", Success: true, ConnectMS: 251},
		{CreatedAt: start, ProbeType: "http", Success: true, ConnectMS: 250},
		{CreatedAt: start, ProbeType: "http", ProbeControl: probeInternalError},
	} {
		if err := insertSample(context.Background(), a.db, s); err != nil {
			t.Fatal(err)
		}
	}
	v, err := a.chartData(context.Background(), start.Add(24*time.Hour), "24h", "", false)
	if err != nil {
		t.Fatal(err)
	}
	dns := v.Series[0]
	if dns.Values[0].Label != "0 of 1" || dns.Values[1].Count != 0 || dns.Count != 1 {
		t.Fatalf("unexpected DNS buckets: %+v", dns.Values[:2])
	}
	if v.Series[1].Count != 0 || len(v.Targets) != 0 {
		t.Fatal("malfunction contributed a TCP observation")
	}
	stats := periodStats(context.Background(), a.db, start, start.Add(24*time.Hour))
	if stats.DNSFailPct != dns.Values[0].Value || stats.HTTPConnectFailPct != 50 || stats.HTTPConnectFailPct != v.Series[2].Values[0].Value {
		t.Fatalf("comparison and charts disagree: DNS %.1f%%, HTTP %.1f%%", stats.DNSFailPct, stats.HTTPConnectFailPct)
	}
}

func TestTCPConnectStatisticsExcludeLegacyDials(t *testing.T) {
	a := newTestApp(t)
	ctx := t.Context()
	end := time.Now().UTC()
	start := end.Add(-time.Hour)
	for i, detail := range []*probeDetails{nil, {}, newDetails("tcp")} {
		s := tcpSample("one", Info, 200, true)
		s.CreatedAt, s.details = start.Add(time.Duration(i)*time.Second), detail
		if i == 2 {
			s.ConnectMS = 10
		}
		if err := insertSample(ctx, a.db, s); err != nil {
			t.Fatal(err)
		}
	}
	b, err := loadBaseline(ctx, a.db)
	if err != nil || b.TCPMedian != 10 || b.TCPP95 != 10 {
		t.Errorf("whole-dial history distorted connect baseline: %+v, %v", b, err)
	}
	if s := periodStats(ctx, a.db, start, end); s.TCPTimings != 1 || s.TCPMedian != 10 || s.TCPP95 != 10 || s.TCPP99 != 10 {
		t.Errorf("mixed connect statistics: %+v", s)
	}
	if s := periodStats(ctx, a.db, start, start.Add(2*time.Second)); s.TCPTimings != 0 {
		t.Error("legacy-only period claimed a measured connect time")
	}
	v, err := a.chartData(ctx, end, "24h", "tcp:one", false)
	if err != nil {
		t.Fatal(err)
	}
	if v.Series[1].Count != 3 || v.Series[3].Count != 1 || v.Series[3].High != 10 {
		t.Fatalf("expected three checks but only one measured connect: checks=%d timings=%d high=%v", v.Series[1].Count, v.Series[3].Count, v.Series[3].High)
	}
}

func TestComparisonDistinguishesUnobservedFromHealthy(t *testing.T) {
	a := newTestApp(t)
	ctx := context.Background()
	start := time.Date(2026, 1, 3, 0, 0, 0, 0, time.UTC)
	previous := start.Add(-24 * time.Hour)
	end := start.Add(24 * time.Hour)
	for _, sample := range []Sample{
		{CreatedAt: start, ProbeType: "dns", ProbeControl: probeCancellationTimeout},
		{CreatedAt: start, ProbeType: "http", Success: true, ConnectMS: 20},
		{CreatedAt: previous, ProbeType: "dns", Success: true},
		{CreatedAt: previous, ProbeType: "http", ProbeControl: probeInternalError},
		{CreatedAt: start, ProbeType: "tcp", Success: false, ConnectMS: 999, details: newDetails("tcp")},
		{CreatedAt: previous, ProbeType: "tcp", Success: true, ConnectMS: 12, details: newDetails("tcp")},
	} {
		if err := insertSample(ctx, a.db, sample); err != nil {
			t.Fatal(err)
		}
	}
	current, prior := periodStats(ctx, a.db, start, end), periodStats(ctx, a.db, previous, start)
	w := httptest.NewRecorder()
	a.render(w, "compare.html", map[string]any{"A": current, "B": prior, "Range": "24h"})
	for _, row := range []string{
		"DNS fail</td><td>No observations</td><td>0.0%", "HTTP failed or connect &gt;250 ms</td><td>0.0%</td><td>No observations",
		"TCP median</td><td>No observations</td><td>12.0 ms", "TCP P95</td><td>No observations</td><td>12.0 ms", "TCP P99</td><td>No observations</td><td>12.0 ms",
	} {
		if !strings.Contains(w.Body.String(), row) {
			t.Errorf("comparison missing %q", row)
		}
	}
	report := buildExportSummary(time.UTC, start, end, "", 0, 0, 0, 0, 0, 0, 0, coverageInfo{}, nil, current, prior, nil)
	for _, line := range []string{
		"DNS fail: No observations vs 0.00%", "HTTP failed or connect >250 ms: 0.00% vs No observations",
		"TCP median: No observations vs 12 ms", "TCP P95: No observations vs 12 ms",
	} {
		if !strings.Contains(report, line) {
			t.Errorf("export missing %q", line)
		}
	}
}

func TestChartSIMWindowEdges(t *testing.T) {
	a := newTestApp(t)
	start := time.Now().UTC().Truncate(time.Second)
	end := start.Add(time.Hour)
	for _, stamp := range []int64{start.Unix(), start.Unix() + 1, end.Unix(), end.Unix() + 1} {
		if _, err := a.db.Exec(`INSERT INTO sim_switches(source,binding,modem,started,previous,target,kind,reason,finished) VALUES('wan','','',?,'1','2','Manual','test',?)`, stamp, stamp+1); err != nil {
			t.Fatal(err)
		}
	}
	for _, offset := range []time.Duration{0, 500 * time.Millisecond} {
		var v chartView
		if err := a.chartEvents(context.Background(), &v, start.Add(offset), end.Add(offset)); err != nil {
			t.Fatal(err)
		}
		first, last := start, start.Add(time.Second)
		if offset != 0 {
			first, last = start.Add(time.Second), end
		}
		format := func(at time.Time) string { return at.In(a.cfg.Timezone).Format("Jan 02 15:04:05 MST") }
		if len(v.Events) != 2 || v.Events[0].Start != format(first) || v.Events[1].Start != format(last) {
			t.Fatalf("offset %v: %+v", offset, v.Events)
		}
	}
}
