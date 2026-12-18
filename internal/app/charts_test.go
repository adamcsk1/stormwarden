package app

import (
	"context"
	"errors"
	"net/http/httptest"
	"strings"
	"testing"
	"testing/synctest"
	"time"
)

func chartLine(t *testing.T, chart *chartView, name string) *chartSeries {
	t.Helper()
	for _, line := range chart.Series {
		if line.Name == name {
			return line
		}
	}
	t.Fatalf("missing series %s", name)
	return nil
}

func TestChartProbeEvidence(t *testing.T) {
	a := newTestApp(t)
	ctx := t.Context()
	end := time.Now().UTC().Truncate(time.Minute).Add(900 * time.Millisecond)
	start := end.Add(-time.Hour)
	for _, s := range []Sample{
		{CreatedAt: start, ProbeType: "tcp", Target: "peer", Success: true, ConnectMS: 20, details: &probeDetails{Version: 1, Cycle: "first", ConnectRetries: new(uint32(0))}},
		{CreatedAt: start.Add(14600 * time.Millisecond), ProbeType: "tcp", Target: "peer", Success: true, ConnectMS: 1000, details: &probeDetails{Version: 1, ConnectRetries: new(uint32(2))}},
		{CreatedAt: start, ProbeType: "tcp", Target: "other", Success: true, ConnectMS: 1002, details: newDetails("tcp")},
		{CreatedAt: start, ProbeType: "tcp", Target: "other", ConnectMS: 4000, ProbeControl: probeCollectionDeadline, details: newDetails("tcp")},
		{CreatedAt: start, ProbeType: "tcp", Target: "peer", ConnectMS: 4000, details: &probeDetails{Version: 1, Forced: true}},
		{CreatedAt: start.Add(time.Minute), ProbeType: "tcp", Target: "peer", ConnectMS: 1000, details: newDetails("tcp")},
		{CreatedAt: start, ProbeType: "dns", Target: "pihole", Success: true, DurationMS: 0},
		{CreatedAt: start, ProbeType: "dns", Target: "pihole-udp", Success: true, DurationMS: 7},
		{CreatedAt: start, ProbeType: "dns", Target: "public-dns", Success: true, DurationMS: 13},
		{CreatedAt: start, ProbeType: "doh", Target: "direct-doh", Success: true, DurationMS: 51},
		{CreatedAt: start, ProbeType: "http", Success: true, ConnectMS: 10, TLSMS: 20, TTFBMS: 30, details: &probeDetails{Version: 1, ResolveMS: new(0.0)}},
		{CreatedAt: start, ProbeType: "http", ConnectMS: 4000, ProbeStage: stageConnect, details: newDetails("tcp")},
	} {
		if err := insertSample(ctx, a.db, s); err != nil {
			t.Fatal(err)
		}
	}
	a.recordObservation(ctx, 0, start, 0, 0, "public-tcp", "public-tcp", projectSample(Sample{Success: true, DurationMS: 35}))
	a.recordObservation(ctx, 0, start, 0, 0, "burst", "public-tcp", projectSample(Sample{Success: true, DurationMS: 999}))
	hour, err := a.chartData(ctx, end, "1h", "peer", false)
	if err != nil {
		t.Fatal(err)
	}
	for name, want := range map[string]float64{
		"Local TCP": 0, "Local UDP": 7, "Public UDP": 13, "Direct DoH": 51, "Public TCP": 35,
		"DNS lookup": 0, "TCP connect": 10, "TLS handshake": 20, "First byte": 30, "other": 1002,
	} {
		if p := chartLine(t, &hour, name).Values[0]; p.Count != 1 || p.Value != want {
			t.Errorf("%s: expected one reading of %g; got %+v", name, want, p)
		}
	}
	confirmed := chartLine(t, &hour, "Confirmed").Values
	suspected := chartLine(t, &hour, "Suspected").Values
	if confirmed[0].Count != 2 || confirmed[0].Value != 1 || suspected[0].Value != 1 || suspected[0].Count != 3 ||
		confirmed[4].Count != 0 || suspected[4].Value != 1 || suspected[5].Count != 0 {
		t.Fatalf("lost distinction between retries, coverage and gaps: %+v %+v", confirmed[:5], suspected[:5])
	}
	raw := chartLine(t, &hour, "peer")
	if len(hour.Times) != 240 || len(raw.Values[0].points) != 2 || raw.Values[0].points[0].x >= raw.Values[0].points[1].x {
		t.Fatal("individual measurements merged in the one-hour view")
	}
	if !strings.Contains(raw.Values[0].Text(raw.Unit), ":15.500") || !strings.Contains(hour.Times[1], ":15.900") {
		t.Fatal("inspection must show why the reading precedes the next interval", raw.Values[0].Label, hour.Times[1])
	}
	six, err := a.chartData(ctx, end, "6h", "peer", false)
	if err != nil {
		t.Fatal(err)
	}
	line := chartLine(t, &six, "peer")
	if len(six.Times) != 360 || line.Values[300].Peak != 1000 || line.Values[300].Value != 510 || line.Peaks == "" || line.Values[301].Count != 0 {
		t.Fatal("peak, mean or timeout gap lost")
	}
}

func TestChartRetriesRequireConnectEvidence(t *testing.T) {
	a := newTestApp(t)
	end := time.Now().UTC()
	at := end.Add(-time.Hour)
	for _, s := range []Sample{
		{CreatedAt: at, ProbeType: "tcp", Target: "tcp:host", ProbeStage: stageDNS, NetworkResult: "resolution_timeout", DurationMS: 4000, details: newDetails("tcp")},
		{CreatedAt: at.Add(15 * time.Second), ProbeType: "tcp", Target: "tcp:host", ProbeStage: stageDNS, NetworkResult: "resolution_timeout", DurationMS: 4000, details: newDetails("tcp")},
		{CreatedAt: at.Add(15 * time.Second), ProbeType: "tcp", Target: "tcp:peer", Success: true, ConnectMS: 20, details: &probeDetails{Version: 1, ConnectRetries: new(uint32(0))}},
		{CreatedAt: at.Add(30 * time.Second), ProbeType: "tcp", Target: "tcp:peer", Success: true, ConnectMS: 20, details: newDetails("tcp")},
	} {
		if err := insertSample(t.Context(), a.db, s); err != nil {
			t.Fatal(err)
		}
	}
	v, err := a.chartData(t.Context(), end, "1h", "", false)
	if err != nil {
		t.Fatal(err)
	}
	confirmed := chartLine(t, &v, "Confirmed").Values
	suspected := chartLine(t, &v, "Suspected").Values
	if chartLine(t, &v, "TCP failures").Values[0].Value != 100 || confirmed[0].Count != 0 || suspected[0].Count != 0 {
		t.Errorf("DNS-only failure should leave a retry gap, got %s", suspected[0].Text("attempts"))
	}
	if confirmed[1].Count != 1 || suspected[1].Text("attempts") != "0 · coverage 1/2" ||
		confirmed[2].Count != 0 || suspected[2].Text("attempts") != "0 · coverage 0/1" {
		t.Error("lost valid checks from coverage or measured zero retries")
	}
}

func TestChartTCPDestinationEligibility(t *testing.T) {
	a := newTestApp(t)
	end := time.Now().UTC()
	add := func(name string, ok bool, ms float64, details *probeDetails) {
		t.Helper()
		s := tcpSample(name, Info, ms, ok)
		s.CreatedAt, s.details = end.Add(-time.Minute), details
		if err := insertSample(t.Context(), a.db, s); err != nil {
			t.Fatal(err)
		}
	}
	view := func(target string) chartView {
		t.Helper()
		v, err := a.chartData(t.Context(), end, "1h", target, false)
		if err != nil {
			t.Fatal(err)
		}
		return v
	}
	for _, name := range []string{"a", "b", "c", "d", "e", "f"} {
		add(name, false, 4000, newDetails("tcp"))
	}
	add("legacy", true, 1200, nil)
	if v := view(""); v.Target != "tcp:a" || chartLine(t, &v, "TCP median").Count != 0 {
		t.Error("failed and legacy checks should stay selectable without providing latency")
	}
	add("z", true, 1002, newDetails("tcp"))
	v := view("")
	if v.Target != "tcp:z" || chartLine(t, &v, "TCP median").High != 1002 || chartLine(t, &v, "tcp:z").High != 1002 {
		t.Errorf("expected the only measured destination by default, got %q", v.Target)
	}
	if got := chartLine(t, &v, "TCP failures").Count; got != 8 {
		t.Errorf("destination filtering lost checks: got %d, want 8", got)
	}

	for _, name := range []string{"g", "h", "i", "j", "k", "l"} {
		add(name, true, 20, newDetails("tcp"))
	}
	add("g", false, 4000, newDetails("tcp"))
	for target, timings := range map[string]int{"tcp:a": 0, "tcp:z": 1} {
		v := view(target)
		if len(v.Targets) != 14 {
			t.Errorf("wanted each destination once, got %v", v.Targets)
		}
		if v.Target != target || chartLine(t, &v, "TCP median").Count != timings {
			t.Errorf("selection %s did not retain its own timing availability", target)
		}
		for _, plot := range v.Plots {
			if plot.Title != "TCP by destination" {
				continue
			}
			if len(plot.Lines) != 6 || !plot.HasData {
				t.Errorf("expected six measured destinations for %s", target)
			}
			for _, line := range plot.Lines {
				if line.Count == 0 {
					t.Errorf("%s took a slot without measurements", line.Name)
				}
			}
		}
		if target == "tcp:z" && chartLine(t, &v, target).High != 1002 {
			t.Error("selected destination was lost at the six-line limit")
		}
	}
}

func TestChartSmallReadingsStayDistinctFromZero(t *testing.T) {
	start := time.Now().UTC()
	v := newChart(start, start.Add(time.Minute), 15*time.Second, time.UTC)
	c := v.networkLines(nil)
	c.rates("router", start.Add(5*time.Second), &wanRates{Point: "modem", Seconds: 5, RX: 0.0024})
	c.rates("router", start.Add(15*time.Second), &wanRates{Point: "modem", Seconds: 10})
	c.probe(Sample{CreatedAt: start, ProbeType: "dns", Target: "pihole", Success: true, DurationMS: 0.003})
	for name, want := range map[string]string{
		"Receive · modem": "0.0008 · peak 0.0024", "Send · modem": "0.00 (n=2)", "Local TCP": "0.003 @",
	} {
		line := chartLine(t, v, name)
		if got := line.Values[0].Text(line.Unit); !strings.HasPrefix(got, want) {
			t.Errorf("%s: got %q; want %q", name, got, want)
		}
	}
}

func TestChartWANIntervalsAndWindows(t *testing.T) {
	a := newTestApp(t)
	a.cfg.Diagnostics.WANSource = "router"
	ctx := t.Context()
	end := time.Now().UTC().Truncate(time.Second)
	start := end.Add(-6 * time.Hour)
	rate := func(source string, offset, seconds, rx float64) {
		a.recordObservation(ctx, 0, start.Add(time.Duration(offset)*time.Second), 0, 0, "wan", source,
			radioObservation{Rates: &wanRates{RX: rx, Point: "modem", Seconds: seconds}})
	}
	rate("router", 10, 30, 0)
	rate("router", 70, 60, 12)
	rate("other", 75, 5, 800)
	rate("router", 21600, 30, 4)
	a.recordObservation(ctx, 0, start.Add(130*time.Second), 0, 0, "wan", "router", radioObservation{Status: "counter_reset"})
	a.recordObservation(ctx, 0, start.Add(150*time.Second), 0, 0, "wan", "router", radioObservation{
		Rates: &wanRates{Point: "gateway", Seconds: 15, RX: 42},
	})
	for _, s := range []string{"tcp", "http", "device_change", "icmp_loss"} {
		at := start
		if s == "http" {
			at = start.Add(time.Minute)
		}
		_, err := a.db.Exec(`INSERT INTO diagnostic_windows(scope,pre_at,onset_at,detected_at,last_failure,trigger,affected,config,finding,episode_id)
			VALUES(?1,?2,?2,?2,?2,'peer','[]','{}','{}',CASE WHEN ?1='http' THEN 1 END)`, s, dbTime(at))
		if err != nil {
			t.Fatal(err)
		}
	}
	v, err := a.chartData(ctx, end, "6h", "", false)
	if err != nil {
		t.Fatal(err)
	}
	rx := chartLine(t, &v, "Receive · modem").Values
	if rx[0].Value != 10 || rx[0].Peak != 12 || rx[1].Value != 12 || rx[2].Count != 0 || rx[359].Value != 4 ||
		chartLine(t, &v, "Send · modem").Values[0].Count != 2 || chartLine(t, &v, "Receive · gateway").Values[2].Value != 42 {
		t.Fatalf("bad interval split or invalid source: %+v", rx[:3])
	}
	starts := chartLine(t, &v, "Episode starts").Values
	if starts[0].Value != 1 || starts[1].Count != 0 || len(v.Events) != 4 {
		t.Fatal("expected four window markers but only one episode start", v.Events)
	}
	v, err = a.chartData(ctx, end.Add(time.Minute), "6h", "", false)
	if err != nil {
		t.Fatal(err)
	}
	if len(v.Events) != 1 || v.Events[0].Link != "windows/2" || chartLine(t, &v, "Episode starts").Count != 0 {
		t.Fatal("a joined window needs its own marker even when its episode started before the range", v.Events)
	}
}

func TestTimelineChartRadioSourceAndDeviceEvents(t *testing.T) {
	a := newTestApp(t)
	a.cfg.Diagnostics.WANSource = "gateway"
	ctx := t.Context()
	now := time.Now().UTC()
	if err := a.pointWindow(ctx, a.db, now, "device_change", "backup", "nr_state_changed", 0); err != nil {
		t.Fatal(err)
	}
	var window incidentView
	if err := a.db.QueryRow(`SELECT id FROM diagnostic_windows WHERE scope='device_change'`).Scan(&window.WindowID); err != nil {
		t.Fatal(err)
	}
	event := pluginRecord{Type: "device_event", Version: 1, ObservedAt: now.Add(-time.Second), Event: "wan_failover", Message: "backup selected"}
	if err := a.storePluginRecord(ctx, &devicePlugin{ID: "backup"}, event); err != nil {
		t.Fatal(err)
	}
	add := func(source string, at time.Time, signal float64) {
		t.Helper()
		if err := insertModemSample(ctx, a.db, ModemSample{CreatedAt: at, Source: source, RSRP: &signal}); err != nil {
			t.Fatal(err)
		}
	}
	at := now.Add(-time.Minute)
	add(a.deviceID(), at, -80)
	for i := range 20 {
		add("backup", at.Add(time.Duration(i+1)*time.Second), -110)
	}
	incident := a.toIncidentView(Incident{StartedAt: at}, true)
	if line := chartLine(t, incident.Chart, "RSRP"); line.Count != 1 || line.Low != -80 || !strings.Contains(strings.Join(incident.Timeline, "\n"), "[backup]") {
		t.Fatal("newer backup readings displaced primary radio data or disappeared from the text timeline")
	}
	for i := range 20 {
		add(a.deviceID(), at.Add(time.Duration(i+21)*time.Second), -75)
	}
	a.recordObservation(ctx, 0, at.Add(30*time.Second), 0, 0, "wan", "gateway", radioObservation{
		Rates: &wanRates{Point: "uplink", Seconds: 15, TX: 7}, Transition: "uptime_reset",
	})
	a.recordObservation(ctx, 0, at.Add(45*time.Second), 0, 0, "wan", "backup", radioObservation{
		Rates: &wanRates{Point: "uplink", Seconds: 15, TX: 200},
	})
	a.incidentTimeline(ctx, &window, 0)
	if line := chartLine(t, window.Chart, "RSRP"); line.Count != 20 || line.High != -110 {
		t.Fatal("device-change chart did not isolate backup readings", line.Count, line.High)
	}
	markers := window.Chart.Events
	if len(markers) != 2 || !markers[0].at.Equal(event.ObservedAt) || !strings.Contains(markers[0].Label, event.Event) ||
		!strings.Contains(strings.Join(window.Timeline, "\n"), event.Message) {
		t.Fatal("missing device event marker or text detail", markers)
	}
	if line := chartLine(t, window.Chart, "Send · uplink"); line.Low != 7 || line.High != 7 || strings.Contains(strings.Join(window.Timeline, "\n"), "uptime_reset") {
		t.Fatal("expected only configured gateway traffic and only backup device events", line.Low, line.High)
	}
}

func TestTimelineChartDenseRadio(t *testing.T) {
	a := newTestApp(t)
	start := time.Now().UTC().Add(-2 * time.Minute)
	from := start.Add(-a.currentDiagnostics().Diagnostics.Pre)
	for i := -1; i <= 20; i++ {
		rsrp, sinr := -80.0, 14.0
		if i == 0 {
			rsrp, sinr = -132, -7
		}
		s := ModemSample{CreatedAt: from.Add(time.Duration(i) * 5 * time.Second), Source: "backup", RSRP: &rsrp, SINR: &sinr}
		if err := insertModemSample(t.Context(), a.db, s); err != nil {
			t.Fatal(err)
		}
	}
	v := a.toIncidentView(Incident{StartedAt: start, Category: "radio_poor:backup"}, true)
	if strings.Count(strings.Join(v.Timeline, "\n"), "mobile radio") != 20 {
		t.Fatal("radio text must stay bounded")
	}
	for name, low := range map[string]float64{"RSRP": -132, "SINR": -7} {
		if line := chartLine(t, v.Chart, name); line.Count != 21 || line.Low != low {
			t.Errorf("%s: got %d readings, minimum %g; want 21 readings, minimum %g", name, line.Count, line.Low, low)
		}
	}
}

func TestChartRadioLows(t *testing.T) {
	a := newTestApp(t)
	end := time.Now().UTC()
	for _, s := range []ModemSample{
		{CreatedAt: end.Add(-time.Hour), RSRP: new(-80.0), SINR: new(12.0)},
		{CreatedAt: end.Add(-55 * time.Minute), RSRP: new(-116.0), SINR: new(-6.0)},
	} {
		if err := insertModemSample(t.Context(), a.db, s); err != nil {
			t.Fatal(err)
		}
	}
	v, err := a.chartData(t.Context(), end, "week", "", false)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []struct {
		name            string
		low, mean, high float64
		readout         string
	}{
		{"RSRP", -116, -98, -80, "min -116.00"},
		{"SINR", -6, 3, 12, "min -6.00"},
	} {
		line := chartLine(t, &v, want.name)
		p := line.Values[v.Last()]
		if line.Low != want.low || p.Value != want.mean || line.High != want.high || line.Peaks == "" || !strings.Contains(p.Text(line.Unit), want.readout) {
			t.Errorf("%s lost its range: %v to %v, %s", want.name, line.Low, line.High, p.Text(line.Unit))
		}
	}
}

func TestWindowChartMatchesTimeline(t *testing.T) {
	a := newTestApp(t)
	a.cfg.Diagnostics.WANSource = a.deviceID()
	now := time.Now().UTC().Add(-4 * time.Minute)
	var window int64
	for i := range 3 {
		at := now.Add(time.Duration(i-1) * 15 * time.Second)
		batch := controlBatch(at, i == 1)
		if err := a.recordBatch(t.Context(), batch, at.Add(time.Second), false); err != nil {
			t.Fatal(err)
		}
		if i == 1 {
			window = batch[4].windowID
		}
	}
	if window == 0 {
		t.Fatal("no TCP window")
	}
	a.recordObservation(t.Context(), 0, now, 0, 0, "wan", a.deviceID(), radioObservation{
		Rates: &wanRates{Point: "modem", Seconds: 15, RX: 4, TX: 5}, Transition: "nr_state_changed",
	})
	if err := insertModemSample(t.Context(), a.db, ModemSample{CreatedAt: now, SINR: new(-4.0)}); err != nil {
		t.Fatal(err)
	}
	v := incidentView{WindowID: window}
	a.incidentTimeline(t.Context(), &v, 0)
	if v.Chart == nil || !v.Chart.Focus || len(v.Chart.Events) < 3 || len(v.Timeline) == 0 {
		t.Fatalf("window context missing: %+v", v.Boundaries)
	}
	w := httptest.NewRecorder()
	a.render(w, "incident-detail.html", v)
	for _, want := range []string{"First symptom", "Observed recovery", "nr_state_changed", "WAN traffic", "SINR", "Confirmed", `class="timeline"`} {
		if !strings.Contains(w.Body.String(), want) {
			t.Errorf("missing timeline detail: %s", want)
		}
	}
	if got := chartLine(t, v.Chart, "Confirmed").Values[v.Chart.bucket(now)]; got.Value != 2 {
		t.Errorf("unexpected symptom at onset: %+v", got)
	}
}

func TestTimelineChartPrioritizesAffectedTCPControls(t *testing.T) {
	a := newTestApp(t)
	ctx := t.Context()
	at := time.Now().UTC().Add(-time.Minute)
	// A restart changed all six controls during the window's look-back.
	for _, name := range []string{"a", "b", "c", "d", "e", "f"} {
		s := tcpSample(name, Info, 20, true)
		s.CreatedAt, s.details = at.Add(-15*time.Second), newDetails("tcp")
		if err := insertSample(ctx, a.db, s); err != nil {
			t.Fatal(err)
		}
	}
	batch := controlBatch(at, true)
	if err := a.recordBatch(ctx, batch, at.Add(time.Second), false); err != nil {
		t.Fatal(err)
	}
	window := batch[4].windowID
	if _, err := a.db.Exec(`INSERT INTO diagnostic_membership(window_id,incident_id) VALUES(?,42)`, window); err != nil {
		t.Fatal(err)
	}
	for _, v := range []incidentView{{WindowID: window}, {Incident: Incident{ID: 42, StartedAt: at}}} {
		a.incidentTimeline(ctx, &v, 0)
		for _, name := range []string{"tcp:one", "tcp:two"} {
			if line := chartLine(t, v.Chart, name); line.High != 1002 {
				t.Errorf("missing slowdown on %s", name)
			}
		}
		for _, plot := range v.Chart.Plots {
			if plot.Title == "TCP by destination" && len(plot.Lines) != 6 {
				t.Errorf("got %d destinations, want six", len(plot.Lines))
			}
		}
	}
}

func TestTimelineChartBeyondTextLimit(t *testing.T) {
	a := newTestApp(t)
	a.cfg.Diagnostics.WANSource = "router"
	ctx := t.Context()
	start := time.Now().UTC().Truncate(time.Second).Add(-10 * time.Minute)
	stop := start.Add(3 * time.Minute)
	for i := 1; i <= 150; i++ {
		r := radioObservation{Rates: &wanRates{Point: "uplink", Seconds: 1, TX: 1}}
		if i == 135 {
			r.Rates.TX, r.Transition = 80, "nr_state_changed"
		}
		a.recordObservation(ctx, 0, start.Add(time.Duration(i)*time.Second), 0, 0, "wan", "router", r)
	}
	a.recordObservation(ctx, 0, stop, 0, 0, "public-tcp", "public-tcp", projectSample(Sample{Success: true, DurationMS: 35}))
	v := a.toIncidentView(Incident{StartedAt: start, EndedAt: &stop}, true)
	if strings.Count(strings.Join(v.Timeline, "\n"), "router uplink") != 120 ||
		strings.Count(strings.Join(v.Boundaries, "\n"), "More diagnostic observations") != 1 {
		t.Fatal("text timeline must stay bounded and report omissions")
	}
	line := chartLine(t, v.Chart, "Send · uplink")
	var seconds float64
	for _, p := range line.Values {
		seconds += p.weight
	}
	if seconds != 150 || line.High != 80 {
		t.Errorf("WAN coverage %.1f s, peak %.1f Mbit/s; want 150 s and 80 Mbit/s", seconds, line.High)
	}
	if dns := chartLine(t, v.Chart, "Public TCP"); dns.Count != 1 || dns.High != 35 {
		t.Error("public TCP DNS reading lost after the text limit")
	}
	if len(v.Chart.Events) != 3 || v.Chart.Events[1].Label != "router · nr_state_changed" {
		t.Error("missing or duplicate transition marker", v.Chart.Events)
	}
}

func TestChartClipsWANAtTimelineBoundary(t *testing.T) {
	a := newTestApp(t)
	a.cfg.Diagnostics.WANSource = "router"
	stop := time.Now().UTC().Add(-10 * time.Minute)
	at := stop.Add(a.currentDiagnostics().Diagnostics.Post)
	if err := insertSample(t.Context(), a.db, Sample{CreatedAt: stop, ProbeType: "tcp", Success: true}); err != nil {
		t.Fatal(err)
	}
	a.recordObservation(t.Context(), 0, at.Add(15*time.Second), 0, 0, "wan", "router", radioObservation{
		Rates: &wanRates{Point: "modem", Seconds: 30, TX: 7}, Transition: "ca_state_changed",
	})
	for _, category := range []string{"", "radio_poor:backup"} {
		v := a.toIncidentView(Incident{Category: category, StartedAt: stop.Add(-time.Minute), EndedAt: &stop}, true)
		line := chartLine(t, v.Chart, "Send · modem")
		if last := line.Values[len(line.Values)-1]; last.Value != 7 || last.weight != 15 || strings.Contains(strings.Join(v.Timeline, "\n"), "ca_state_changed") {
			t.Fatalf("the chart should include only the overlapping rate, not the later change: %+v", last)
		}
	}
}

func TestTimelineChartProbeCadence(t *testing.T) {
	a := newTestApp(t)
	from := time.Now().UTC()
	end := from.Add(151 * time.Second)
	check := func(samples []Sample, wantSegments int) {
		t.Helper()
		chart := a.timelineChart(from, end, samples, nil)
		chart.draw()
		line := chartLine(t, chart.chartView, "Local TCP")
		if got := strings.Count(line.Path, "M"); got != wantSegments || line.Count != len(samples) {
			t.Errorf("readings: got %d, want %d; segments: got %d, want %d", line.Count, len(samples), got, wantSegments)
		}
		if chart.Cursor() <= chart.position(end.Add(-time.Second)) || chart.Cursor() >= 1000 {
			t.Errorf("cursor %g outside the last second of the page", chart.Cursor())
		}
	}
	for _, offset := range []time.Duration{0, 8 * time.Second} {
		var samples []Sample
		for at := from.Add(offset); at.Before(end); at = at.Add(15 * time.Second) {
			samples = append(samples, Sample{CreatedAt: at, ProbeType: "dns", Target: "pihole", Success: true, DurationMS: 4})
		}
		check(samples, 1)
		check(append(samples[:1], samples[2:]...), 2)
	}
}

func TestChartTiedProbesAcrossTimelinePages(t *testing.T) {
	a := newTestApp(t)
	at := time.Now().UTC().Add(-time.Minute)
	// Force one page with identical start/end times. Each probe must appear
	// exactly once, with the incident marker on the last page only.
	_, err := a.db.Exec(`WITH RECURSIVE n(i) AS (VALUES(1) UNION ALL SELECT i+1 FROM n WHERE i<241)
		INSERT INTO samples(created_at,probe_type,target,success,severity,connect_ms,probe_details)
		SELECT ?,'tcp','peer',1,'info',i,'{"v":1}' FROM n`, dbTime(at))
	if err != nil {
		t.Fatal(err)
	}
	for page, want := range []struct{ readings, markers int }{{120, 0}, {120, 0}, {1, 1}} {
		v := incidentView{Incident: Incident{StartedAt: at}}
		a.incidentTimeline(t.Context(), &v, page)
		line := chartLine(t, v.Chart, "peer")
		if line.Count != want.readings || strings.Contains(line.Path, "NaN") || len(v.Chart.Events) != want.markers {
			t.Fatalf("page %d: got %d readings and %d markers", page, line.Count, len(v.Chart.Events))
		}
	}
}

func TestHistoryChartSharesReportingSlot(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		a := newTestApp(t)
		a.db.SetMaxOpenConns(1)
		a.reportSlot <- struct{}{}
		done := make(chan error, 2)
		read := func(ctx context.Context) {
			_, err := a.chartData(ctx, time.Now(), "week", "", false)
			done <- err
		}
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		go read(ctx)
		go read(t.Context())
		synctest.Wait()
		if len(done) != 0 || a.db.Stats().InUse != 0 {
			t.Fatal("chart read started before the export released the slot")
		}
		cancel()
		synctest.Wait()
		if len(done) != 1 || !errors.Is(<-done, context.Canceled) || len(a.reportSlot) != 1 {
			t.Fatal("canceling a queued chart disturbed the export or the other chart")
		}
		<-a.reportSlot
		if err := <-done; err != nil || len(a.reportSlot) != 0 || a.db.Stats().InUse != 0 {
			t.Fatal("chart did not resume and release its snapshot and reporting slot", err)
		}
	})
}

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
	if len(quiet.Events) != 0 || quiet.Series[0].Count != 0 || len(quiet.Times) != 288 {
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
	if v.Series[3].Values[0].Value != 10 || v.Series[4].Values[0].Value != 19 || v.Series[4].Values[12].Count != 0 || strings.Count(v.Series[3].Path, "M") != 2 {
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

// Include the full routine mix: a TCP-only fixture hides the cost of decoding
// unrelated per-probe evidence on the busiest chart request.
func BenchmarkNetworkHistoryWeek(b *testing.B) {
	a := newTestApp(b)
	end := time.Now().UTC().Truncate(time.Second)
	_, err := a.db.Exec(`WITH RECURSIVE ticks(i) AS (SELECT 1 UNION ALL SELECT i+1 FROM ticks WHERE i<40320),
		paths(kind,target) AS (VALUES ('dns','pihole'),('dns','pihole-udp'),('dns','public-dns'),('doh','direct-doh'),
		('http','http'),('tcp','tcp:google'),('tcp','tcp:quad9'),('tcp','tcp:cloudflare'))
		INSERT INTO samples(created_at,probe_type,target,severity,success,duration_ms,connect_ms,tls_ms,ttfb_ms,probe_details)
		SELECT strftime('%Y-%m-%dT%H:%M:%S',?-15*i,'unixepoch')||'.000000000Z',kind,target,'info',1,80+i%20,10+i%10,30,20,
		json_object('v',1,'cycle',CAST(i AS TEXT),'transport',kind,'read_ms',2.5,'resolve_ms',3,'connect_retrans',0,
			'connect_attempts',json_array(json_object('peer','192.0.2.1:443','ms',10,'result','success'))) FROM ticks CROSS JOIN paths`, end.Unix())
	if err != nil {
		b.Fatal(err)
	}
	b.ResetTimer()
	for range b.N {
		v, err := a.chartData(b.Context(), end, "week", "", false)
		if err != nil {
			b.Fatal(err)
		}
		w := httptest.NewRecorder()
		a.render(w, "charts.html", v)
		b.ReportMetric(float64(w.Body.Len()), "bytes/response")
	}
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
			s.details.ConnectRetries = new(uint32(0))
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
	if got := chartLine(t, &v, "Suspected").Values[v.bucket(start)].Text("attempts"); got != "0 · coverage 1/3" {
		t.Errorf("legacy checks must count toward socket coverage: %s", got)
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
		`<th scope="row">DNS fail</th><td>No observations</td><td>0.0%</td>`,
		`<th scope="row">HTTP failed or connect &gt;250 ms</th><td>0.0%</td><td>No observations</td>`,
		`<th scope="row">TCP median</th><td>No observations</td><td>12.0 ms</td>`,
		`<th scope="row">TCP P95</th><td>No observations</td><td>12.0 ms</td>`,
		`<th scope="row">TCP P99</th><td>No observations</td><td>12.0 ms</td>`,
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
		v := newChart(start.Add(offset), end.Add(offset), time.Minute, a.cfg.Timezone)
		if err := v.chartEvents(context.Background(), a.db); err != nil {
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
