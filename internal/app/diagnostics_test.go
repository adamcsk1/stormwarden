package app

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"
)

func controlBatch(at time.Time, bad bool) []Sample {
	b := append(healthyDNS(), tcpSample("one", Info, 12, true), tcpSample("two", Info, 13, true))
	for i := range b {
		s := &b[i]
		s.CreatedAt = at
		s.details = newDetails("udp")
		if s.ProbeType == "tcp" {
			s.details.Transport = "tcp"
			s.details.setPeer(fmt.Sprintf("192.0.2.%d:443", i))
			s.ProbeStage = stageConnect
			s.details.ConnectRetries = new(uint32(0))
			if bad {
				s.Severity, s.ConnectMS, s.DurationMS = Warning, 1002, 1002
				s.details.ConnectRetries = new(uint32(1))
			}
		}
		s.details.Cycle = dbTime(at)
	}
	return b
}

func TestDiagnosticWindowLifecycle(t *testing.T) {
	a := newTestApp(t)
	a.cfg.TCPControls = []TCPControl{{"one", "192.0.2.4:443"}, {"two", "192.0.2.5:443"}}
	ctx := t.Context()
	start := time.Now().UTC().Add(-5 * time.Minute)
	if err := insertModemSample(ctx, a.db, ModemSample{CreatedAt: start.Add(-4 * time.Minute), Source: "router", RSRP: new(-93.0)}); err != nil {
		t.Fatal(err)
	}
	batch := func(at time.Time, samples []Sample) {
		t.Helper()
		if err := a.recordBatch(ctx, samples, at.Add(time.Second), false); err != nil {
			t.Fatal(err)
		}
		if err := insertSample(ctx, a.db, Sample{CreatedAt: at, ProbeType: "aggregate", Success: true, Severity: Info}); err != nil {
			t.Fatal(err)
		}
	}
	pre := controlBatch(start.Add(-15*time.Second), false)
	pre[4].sockets = []tcpSnapshot{{At: pre[4].CreatedAt, Total: new(uint32(0))}}
	batch(pre[0].CreatedAt, pre)
	b := controlBatch(start, true)
	b[0].Success, b[0].Severity, b[0].ProbeStage, b[0].NetworkResult = false, Error, stageReadLength, networkTCPReadTimeout
	batch(start, b)
	if b[4].windowID == 0 || b[4].windowID != b[5].windowID || b[0].windowID == b[4].windowID || b[0].windowID == 0 {
		t.Fatal("unrelated DNS and multi-peer TCP symptoms grouped incorrectly")
	}
	var record string
	if err := a.db.QueryRow(`SELECT finding FROM diagnostic_windows WHERE trigger_sample=?`, b[4].ID).Scan(&record); err != nil || !strings.Contains(record, `"age_s":240`) {
		t.Fatal(record, err)
	}
	if err := a.db.QueryRow(`SELECT record FROM diagnostic_observations WHERE sample_id=? AND kind='socket' AND window_id IS NULL`, pre[4].ID).Scan(&record); err != nil || !strings.Contains(record, `"total_retrans":0`) {
		t.Fatal(record, err)
	}
	var count int
	if err := a.db.QueryRow("SELECT COUNT(*) FROM incidents").Scan(&count); err != nil || count != 0 {
		t.Fatal("window opened an alert", err)
	}
	path := fmt.Sprintf("/ui/windows/%d", b[0].windowID)
	handler := a.Handler()
	unauth := httptest.NewRecorder()
	handler.ServeHTTP(unauth, httptest.NewRequest("GET", path, nil))
	if unauth.Code == 200 {
		t.Fatal("evidence was public")
	}
	page := sessionRequest(handler, "GET", path, "", login(t, a))
	if page.Code != 200 || !strings.Contains(page.Body.String(), "tcp_read_timeout") || strings.Contains(page.Body.String(), "Formal opening") {
		t.Fatal("unlinked window is not reconstructible", page.Code, page.Body.String())
	}
	_, issues, seen := a.diagnoseSamples(b)
	a.updateIncidents(ctx, issues, seen)
	next := controlBatch(start.Add(15*time.Second), true)
	batch(next[0].CreatedAt, next)
	if next[4].windowID != b[4].windowID {
		t.Fatal("duplicate episode")
	}
	_, issues, seen = a.diagnoseSamples(next)
	a.updateIncidents(ctx, issues, seen)
	// Local DNS has recovered; the legacy alert needs two cycles in its own category.
	next = controlBatch(start.Add(30*time.Second), true)
	batch(next[0].CreatedAt, next)
	_, issues, seen = a.diagnoseSamples(next)
	a.updateIncidents(ctx, issues, seen)
	var incidentID int64
	if err := a.db.QueryRow(`SELECT count(*),max(incident_id) FROM diagnostic_membership JOIN incidents ON incidents.id=incident_id WHERE window_id=? AND category='wan_or_isp_packet_loss'`, b[4].windowID).Scan(&count, &incidentID); err != nil || count != 1 {
		t.Fatalf("missing legacy incident link: %d %v %+v", count, err, issues)
	}
	a.evidence.stop()
	if err := a.initDiagnostics(); err != nil {
		t.Fatal(err)
	}
	partial := controlBatch(start.Add(time.Minute), false)
	partial[4].ProbeControl = probeInternalError
	batch(partial[0].CreatedAt, partial)
	if err := a.db.QueryRow(`SELECT count(*) FROM diagnostic_windows WHERE interrupted=1 AND recovered_at IS NULL`).Scan(&count); err != nil || count != 1 {
		t.Fatal("missing data treated as recovery", err, count)
	}
	for _, sec := range []int{75, 135} {
		at := start.Add(time.Duration(sec) * time.Second)
		batch(at, controlBatch(at, false))
	}
	if err := a.db.QueryRow(`SELECT count(*) FROM diagnostic_windows WHERE ended_at IS NOT NULL AND recovered_at IS NOT NULL`).Scan(&count); err != nil || count != 2 {
		t.Fatal(err, count)
	}
	a.recordObservation(ctx, 0, start, b[4].windowID, 0, "burst", "public-tcp", projectSample(Sample{CreatedAt: start, ProbeType: "dns", Severity: Error, NetworkResult: networkUnknown, ProbeControl: probeInternalError}))
	view := incidentView{WindowID: b[4].windowID}
	a.incidentTimeline(ctx, &view, 0)
	if text := strings.Join(view.Timeline, "\n"); !strings.Contains(text, "burst public-tcp unknown (internal error)") || strings.Contains(text, "internal error) 0.0 ms") {
		t.Fatal("missing diagnostic duration misreported", text)
	}
	var buf bytes.Buffer
	writer := zip.NewWriter(&buf)
	if err := a.writeExport(ctx, writer, start.Add(-time.Minute), time.Now().Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	z, err := zip.NewReader(bytes.NewReader(buf.Bytes()), int64(buf.Len()))
	if err != nil {
		t.Fatal(err)
	}
	for name, want := range map[string]string{
		"manifest.json": `"system_default"`, "diagnostic-windows.jsonl": `"interrupted":1`,
		"measurements.jsonl": `"connect_evidence":"tcp_retransmission_confirmed"`, "diagnostic-observations.jsonl": `"kind":"burst"`,
		"summary.md": "Episodes: 2 starts", "experiments.json": "[]",
	} {
		f, err := z.Open(name)
		if err != nil {
			t.Fatal(err)
		}
		raw, err := io.ReadAll(f)
		f.Close()
		if err != nil || !bytes.Contains(raw, []byte(want)) {
			t.Errorf("%s missing %s: %v", name, want, err)
		}
		if name == "diagnostic-windows.jsonl" {
			links := map[int64][]int64{}
			for line := range bytes.Lines(raw) {
				var window struct {
					ID        int64
					Incidents []int64
				}
				if err := json.Unmarshal(line, &window); err != nil {
					t.Fatal(err)
				}
				links[window.ID] = window.Incidents
			}
			if !reflect.DeepEqual(links, map[int64][]int64{b[0].windowID: {}, b[4].windowID: {incidentID}}) {
				t.Error("wrong exported incident IDs", links)
			}
		}
		if name == "diagnostic-observations.jsonl" && !bytes.Contains(raw, []byte(`"duration_missing":true`)) {
			t.Error("missing burst duration indistinguishable from measured zero")
		}
	}
	// Only the shared pre-trigger snapshot expires; the later burst is still available.
	if err := expireDiagnostics(ctx, a.db, dbTime(start)); err != nil {
		t.Fatal(err)
	}
	if err := a.db.QueryRow(`SELECT count(*) FROM diagnostic_windows WHERE expired=1`).Scan(&count); err != nil || count != 2 {
		t.Fatal(err, count)
	}
	gen := a.historyGeneration.Load()
	if err := a.clearRecordedData(ctx); err != nil {
		t.Fatal(err)
	}
	a.recordObservation(ctx, gen, start, 0, 0, "pair", "http", struct{}{})
	if err := a.db.QueryRow(`SELECT used+(SELECT count(*) FROM diagnostic_windows)+(SELECT count(*) FROM diagnostic_observations) FROM diagnostic_budget`).Scan(&count); err != nil || count != 0 || len(a.evidence.ring) != 0 {
		t.Fatal("history resurrected", err, count)
	}
}

func TestDiagnosticRestartReconcilesAffectedControls(t *testing.T) {
	for _, change := range []string{"removed", "renamed", "remapped", "unrelated"} {
		t.Run(change, func(t *testing.T) {
			a := newTestApp(t)
			ctx := t.Context()
			a.cfg.TCPControls = []TCPControl{{"one", "192.0.2.4:443"}, {"two", "192.0.2.5:443"}}
			at := time.Now().Add(-time.Minute)
			b := controlBatch(at, false)
			b[4].Severity, b[4].ConnectMS = Warning, 500
			if err := a.recordBatch(ctx, b, at, false); err != nil {
				t.Fatal(err)
			}
			a.evidence.stop()
			switch change {
			case "removed":
				a.cfg.TCPControls = a.cfg.TCPControls[1:]
			case "renamed":
				a.cfg.TCPControls[0].Name = "new"
			case "remapped":
				a.cfg.TCPControls[0].Address = "192.0.2.4:8443"
			case "unrelated":
				a.cfg.TCPControls[1].Address = "192.0.2.10:443"
				a.cfg.Diagnostics.MaxBytes /= 2
			}
			if err := a.initDiagnostics(); err != nil {
				t.Fatal(err)
			}
			now := time.Now()
			healthy := controlBatch(now, false)[:4]
			for _, c := range a.cfg.TCPControls {
				s := tcpSample(c.Name, Info, 12, true)
				s.CreatedAt, s.details = now, &probeDetails{Version: 1, Peer: c.Address, Cycle: dbTime(now)}
				healthy = append(healthy, s)
			}
			if err := a.recordBatch(ctx, healthy, now, false); err != nil {
				t.Fatal(err)
			}
			var interrupted, ended, recovered bool
			if err := a.db.QueryRow(`SELECT interrupted,ended_at IS NOT NULL,recovered_at IS NOT NULL FROM diagnostic_windows WHERE id=?`, b[4].windowID).Scan(&interrupted, &ended, &recovered); err != nil {
				t.Fatal(err)
			}
			if !interrupted || ended != (change != "unrelated") || recovered != (change == "unrelated") {
				t.Fatalf("interrupted=%t ended=%t recovered=%t", interrupted, ended, recovered)
			}
			if text := networkReport(ctx, a.db, now, now.Add(15*time.Second)); !strings.Contains(text, "0 carried in") {
				t.Fatal(text)
			}
		})
	}
}

func TestDiagnosticRestartBindsDNSAndHTTP(t *testing.T) {
	for _, tc := range []struct {
		name   string
		index  int
		change func(*Config)
	}{
		{"local_tcp", 0, func(c *Config) { c.LocalDNSAddr = "192.0.2.2:53" }},
		{"local_udp", 1, func(c *Config) { c.LocalDNSAddr = "192.0.2.1:5353" }},
		{"public_udp", 2, func(c *Config) { c.PublicDNS = "192.0.2.3:53" }},
		{"doh", 3, func(c *Config) { c.DoHURL = "https://dns.test/query?profile=other" }},
		{"http", 6, func(c *Config) { c.HTTPURL = "https://other.test" }},
		{"http_resolver", 6, func(c *Config) { c.HTTPDNSAddr = "192.0.2.3:53" }},
		{"http_status", 6, func(c *Config) { c.HTTPExpectedStatus = 200 }},
		{"unrelated", 6, func(c *Config) { c.PublicDNS = "192.0.2.3:53" }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a := newTestApp(t)
			ctx := t.Context()
			a.cfg.DoHURL, a.cfg.HTTPDNSAddr = "https://dns.test/query?profile=test", a.cfg.LocalDNSAddr
			batch := func(at time.Time) []Sample {
				return append(controlBatch(at, false), Sample{CreatedAt: at, ProbeType: "http", Target: a.cfg.HTTPURL, Success: true, Severity: Info})
			}
			at := time.Now().Add(-time.Minute)
			b := batch(at)
			b[tc.index].Success, b[tc.index].Severity = false, Error
			if err := a.recordBatch(ctx, b, at, false); err != nil {
				t.Fatal(err)
			}
			a.evidence.stop()
			tc.change(&a.cfg)
			a.cfg.Diagnostics.MaxBytes /= 2
			if err := a.initDiagnostics(); err != nil {
				t.Fatal(err)
			}
			now := time.Now()
			if err := a.recordBatch(ctx, batch(now), now, false); err != nil {
				t.Fatal(err)
			}
			var ended, recovered bool
			if err := a.db.QueryRow(`SELECT ended_at IS NOT NULL,recovered_at IS NOT NULL FROM diagnostic_windows WHERE id=? AND interrupted=1`, b[tc.index].windowID).Scan(&ended, &recovered); err != nil {
				t.Fatal(err)
			}
			if ended != (tc.name != "unrelated") || recovered != (tc.name == "unrelated") {
				t.Fatalf("ended=%t recovered=%t", ended, recovered)
			}
		})
	}
}

func TestDiagnosticSharedPeerIncident(t *testing.T) {
	a := newTestApp(t)
	ctx := t.Context()
	if err := configureMQTTStore(a.db, "test"); err != nil {
		t.Fatal(err)
	}
	a.cfg.TCPControls = []TCPControl{{"one", "192.0.2.4:443"}, {"two", "192.0.2.4:8443"}, {"three", "192.0.2.6:443"}}
	start := time.Now().UTC().Add(-3 * time.Minute)
	cycle := func(n int, slowTCP bool, httpSeverity Severity) {
		t.Helper()
		at := start.Add(time.Duration(n) * 15 * time.Second)
		b := controlBatch(at, slowTCP)
		b[5].details.setPeer(a.cfg.TCPControls[1].Address)
		good := tcpSample("three", Info, 10, true)
		good.CreatedAt, good.details = at, &probeDetails{Version: 1, Peer: a.cfg.TCPControls[2].Address}
		web := Sample{CreatedAt: at, ProbeType: "http", Target: a.cfg.HTTPURL, Severity: httpSeverity, Success: true, ConnectMS: 20, StatusCode: 204}
		switch httpSeverity {
		case Warning:
			web.TTFBMS = 1200
		case Error:
			web.Success, web.StatusCode, web.ProbeStage, web.NetworkResult = false, 503, "status", networkHTTPStatusError
		}
		b = append(b, good, web)
		if err := a.recordBatch(ctx, b, at, false); err != nil {
			t.Fatal(err)
		}
		_, issues, seen := a.diagnoseSamples(b)
		a.updateIncidents(ctx, issues, seen)
	}
	check := func(windows int, diagnosis string) {
		t.Helper()
		states, err := a.mqttSnapshot(ctx)
		if err != nil {
			t.Fatal(err)
		}
		active := states["state/incidents"].(telemetryFields)["active"].([]telemetryFields)
		if len(active) != 1 || active[0]["category"] != "http_or_server" || active[0]["severity"] != Error || active[0]["classification"] != diagnosis {
			t.Fatal("legacy MQTT incident split or diagnosis lost", active)
		}
		var count int
		if err := a.db.QueryRow(`SELECT COUNT(*) FROM diagnostic_membership WHERE incident_id=?`, active[0]["id"]).Scan(&count); err != nil || count != windows {
			t.Fatal("lost contributing windows", err, count)
		}
	}
	// TCP recovers before opening. The HTTP error replaces the peak warning.
	cycle(0, true, Warning)
	cycle(1, false, Error)
	check(2, "http_or_server")
	cycle(2, true, Error)
	cycle(3, true, Error)
	check(3, "destination_or_route_specific")

	page := sessionRequest(a.Handler(), "GET", "/ui/incidents?active=1", "", login(t, a))
	for _, want := range []string{"Alert category: http_or_server", "Diagnosis: destination_or_route_specific (high confidence)"} {
		if page.Code != 200 || !strings.Contains(page.Body.String(), want) {
			t.Fatal("ambiguous alert and diagnosis", page.Code, page.Body.String())
		}
	}
	var buf bytes.Buffer
	writer := zip.NewWriter(&buf)
	if err := a.writeExport(ctx, writer, start, time.Now().Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	z, err := zip.NewReader(bytes.NewReader(buf.Bytes()), int64(buf.Len()))
	if err != nil {
		t.Fatal(err)
	}
	for name, fields := range map[string][]string{
		"summary.md":      {"## Alert categories\n\n- http_or_server: 1", "## Diagnoses (where recorded)\n\n- destination_or_route_specific (high confidence): 1"},
		"incidents.jsonl": {`"category":"http_or_server"`, `"classification":"destination_or_route_specific"`, `"confidence":"high"`},
	} {
		f, err := z.Open(name)
		if err != nil {
			t.Fatal(err)
		}
		raw, err := io.ReadAll(f)
		f.Close()
		for _, want := range fields {
			if err != nil || !bytes.Contains(raw, []byte(want)) {
				t.Fatalf("%s missing %s: %v", name, want, err)
			}
		}
	}
	for i := 4; i <= 6; i++ {
		cycle(i, false, Info)
	}
	var transitions string
	if err := a.db.QueryRow(`SELECT group_concat(json_extract(data,'$.category')||':'||json_extract(data,'$.transition') ORDER BY seq)
		FROM mqtt_outbox WHERE topic='events/incidents'`).Scan(&transitions); err != nil || transitions != "http_or_server:opened,http_or_server:closed" {
		t.Fatal("unexpected MQTT transitions", transitions, err)
	}
}

func TestDiagnosticTCPIncidentMembership(t *testing.T) {
	a := newTestApp(t)
	ctx := t.Context()
	start := time.Now().Add(-time.Minute)
	var first, second int64
	for i := range 4 {
		at := start.Add(time.Duration(i) * 15 * time.Second)
		b := controlBatch(at, true)
		switch i {
		case 0:
			b[5] = controlBatch(at, false)[5]
		case 1:
			// The first control is missing when the second starts failing.
			b[4] = Sample{CreatedAt: at, ProbeType: "tcp", Target: b[4].Target, Severity: Warning,
				DurationMS: 10000, NetworkResult: networkUnknown, ProbeControl: probeCancellationTimeout}
		}
		if err := a.recordBatch(ctx, b, at, false); err != nil {
			t.Fatal(err)
		}
		switch i {
		case 0:
			first = b[4].windowID
		case 1:
			second = b[5].windowID
		default:
			if first == 0 || second == 0 || first == second || b[4].windowID != first || b[5].windowID != second {
				t.Fatal("expected two continuing TCP windows", first, second)
			}
		}
		_, issues, seen := a.diagnoseSamples(b)
		a.updateIncidents(ctx, issues, seen)
	}
	active, err := activeIncidents(ctx, a.db)
	if err != nil || len(active) != 1 || active[0].Category != "wan_or_isp_packet_loss" {
		t.Fatal("unexpected legacy alert", active, err)
	}
	var linked int
	if err := a.db.QueryRow(`SELECT COUNT(*) FROM diagnostic_membership WHERE incident_id=? AND window_id IN (?,?)`,
		active[0].ID, first, second).Scan(&linked); err != nil || linked != 2 {
		t.Fatalf("incident linked %d of 2 contributing TCP windows: %v", linked, err)
	}
}

func TestCompositeIncidentWindowMembership(t *testing.T) {
	a := newTestApp(t)
	ctx := t.Context()
	start := time.Now().Add(-2 * time.Minute)
	var local, public, tcp int64
	for i := range 5 {
		at := start.Add(time.Duration(i) * 15 * time.Second)
		// With only one TCP destination there is no multi-peer corroboration.
		b := controlBatch(at, false)[:5]
		for j := range b {
			if j < 4 || i >= 2 {
				b[j].Success, b[j].Severity, b[j].NetworkResult = false, Error, networkTransportError
			}
		}
		if err := a.recordBatch(ctx, b, at, false); err != nil {
			t.Fatal(err)
		}
		local, public, tcp = b[0].windowID, b[2].windowID, b[4].windowID
		_, issues, seen := a.diagnoseSamples(b)
		a.updateIncidents(ctx, issues, seen)
	}
	if report := networkReport(ctx, a.db, start, time.Now()); !strings.Contains(report, "Episodes: 3 starts") {
		t.Error("overlap alone merged independent windows", report)
	}
	for category, want := range map[string][]int64{
		"external_dns":    {local, public},
		"internet_outage": {local, public, tcp},
	} {
		var count int
		if err := a.db.QueryRow(`SELECT count(*) FROM diagnostic_membership JOIN incidents ON incidents.id=incident_id WHERE category=?`, category).Scan(&count); err != nil || count != len(want) {
			t.Errorf("%s: linked %d windows, want %v (%v)", category, count, want, err)
		}
		for _, id := range want {
			var linked bool
			if err := a.db.QueryRow(`SELECT EXISTS(SELECT 1 FROM diagnostic_membership JOIN incidents ON incidents.id=incident_id WHERE category=? AND window_id=?)`, category, id).Scan(&linked); err != nil || !linked {
				t.Errorf("%s missing window %d: %v", category, id, err)
			}
		}
	}
}

func TestDiagnosticExpandingOutage(t *testing.T) {
	a := newTestApp(t)
	ctx := t.Context()
	a.cfg.TCPControls = []TCPControl{{"one", "192.0.2.4:443"}, {"two", "192.0.2.5:443"}}
	start := time.Now().Add(-2 * time.Minute)
	var local, public, tcp int64
	for i := range 5 {
		at := start.Add(time.Duration(i) * 15 * time.Second)
		b := controlBatch(at, false)
		for j := range b {
			if j < 2 || j < 4 && i >= 1 || i >= 2 {
				b[j].Success, b[j].Severity, b[j].NetworkResult = false, Error, networkTransportError
			}
		}
		if err := a.recordBatch(ctx, b, at, false); err != nil {
			t.Fatal(err)
		}
		if i == 0 {
			local = b[0].windowID
			continue
		}
		if i == 1 {
			public = b[2].windowID
			if local == 0 || public == 0 || local == public {
				t.Fatal("expected independent DNS symptoms", local, public)
			}
			// Upgrade an existing database while both symptoms are active.
			if _, err := a.db.Exec(`DROP INDEX diagnostic_episode; ALTER TABLE diagnostic_windows DROP COLUMN episode_id`); err != nil {
				t.Fatal(err)
			}
			if err := migrate(a.db); err != nil {
				t.Fatal(err)
			}
			// A continuation must not request another burst. Block admission
			// so even an accidental request cannot start real probes.
			a.cfg.Diagnostics.Extended = true
			if !a.evidence.burst.try() {
				t.Fatal("could not reserve worker")
			}
			defer a.evidence.burst.release()
		}
		if i == 2 {
			tcp = b[4].windowID
			if tcp == 0 || tcp == local || tcp == public || b[5].windowID != tcp {
				t.Errorf("new TCP failures changed DNS scope: %d / %d / %d", local, public, tcp)
			}
			var collection string
			if err := a.db.QueryRow(`SELECT collection FROM diagnostic_windows WHERE id=?`, tcp).Scan(&collection); err != nil || collection != "coalesced" {
				t.Fatal("expansion requested a new burst", collection, err)
			}
			a.cfg.Diagnostics.Extended = false
			a.evidence.stop()
			if err := a.initDiagnostics(); err != nil {
				t.Fatal(err)
			}
		}
		if b[0].windowID != local || b[2].windowID != public {
			t.Errorf("cycle %d reassigned DNS windows: %d / %d", i, b[0].windowID, b[2].windowID)
		}
		_, issues, seen := a.diagnoseSamples(b)
		a.updateIncidents(ctx, issues, seen)
	}
	var n int
	if err := a.db.QueryRow(`SELECT count(*) FROM diagnostic_windows w JOIN diagnostic_membership ON window_id=w.id
		JOIN incidents i ON i.id=incident_id WHERE i.category='internet_outage' AND w.id IN (?,?,?) AND last_failure=?`,
		local, public, tcp, dbTime(start.Add(time.Minute))).Scan(&n); err != nil || n != 3 {
		t.Errorf("outage lost a contributing window or its last failure: %d, %v", n, err)
	}
	for _, seconds := range []int{75, 90} {
		at := start.Add(time.Duration(seconds) * time.Second)
		if err := a.recordBatch(ctx, controlBatch(at, seconds == 75), at, false); err != nil {
			t.Fatal(err)
		}
	}
	if err := a.db.QueryRow(`SELECT count(*) FROM diagnostic_windows WHERE recovered_at=CASE WHEN scope='tcp' THEN ? ELSE ? END`,
		dbTime(start.Add(90*time.Second)), dbTime(start.Add(75*time.Second))).Scan(&n); err != nil || n != 3 {
		t.Error("DNS recovery waited for TCP", n, err)
	}
	if report := networkReport(ctx, a.db, start, time.Now()); !strings.Contains(report, "Episodes: 1 starts") {
		t.Error("corroborated outage counted more than once", report)
	}
	if report := networkReport(ctx, a.db, start.Add(80*time.Second), time.Now()); !strings.Contains(report, "1 carried in") {
		t.Error("partial recovery lost the original onset", report)
	}
}

func TestDiagnosticSlowTLSAndBaselineOverlap(t *testing.T) {
	for _, symptom := range []string{"tls", "baseline"} {
		t.Run(symptom, func(t *testing.T) {
			a := newTestApp(t)
			ctx := t.Context()
			start := time.Now().Add(-2 * time.Minute)
			a.baseline = &Baseline{TCPP95: 20, ComputedAt: time.Now()}
			var id int64
			for i := range 4 {
				at := start.Add(time.Duration(i) * 15 * time.Second)
				b := append(controlBatch(at, false), Sample{CreatedAt: at, ProbeType: "http", Severity: Info,
					Success: true, StatusCode: 204, ProbeStage: stageBody, ConnectMS: 20, TLSMS: 40, TTFBMS: 25, details: newDetails("https")})
				if i < 3 {
					if symptom == "tls" {
						b[6].TLSMS = 2000
					} else {
						b[4].ConnectMS, b[4].DurationMS = 150, 150
					}
				}
				if err := a.recordBatch(ctx, b, at, false); err != nil {
					t.Fatal(err)
				}
				agg, issues, _ := a.diagnoseSamples(b)
				if !agg.Success || agg.Severity != Info || len(issues) != 0 {
					t.Fatal("diagnostic symptom changed availability or alerts", agg, issues)
				}
				if i == 3 {
					break
				}
				got := b[4].windowID
				if symptom == "tls" {
					got = b[6].windowID
					if d := classify(Snapshot{Samples: b}); d.Classification != "tls_or_remote_service" {
						t.Errorf("missed slow successful handshake: %+v", d)
					}
					if alert, _ := extractControls(b, false).legacyAlert(); alert != "unknown" {
						t.Fatal("slow successful handshake changed alert routing", alert)
					}
				} else if i == 0 {
					if got != 0 {
						t.Fatal("first deviation started a window")
					}
					continue
				}
				if got == 0 || id != 0 && got != id {
					t.Errorf("cycle %d: unexpected window %d, previous %d", i, got, id)
				}
				id = got
			}
			var last, recovered string
			if err := a.db.QueryRow("SELECT last_failure,recovered_at FROM diagnostic_windows WHERE id=?", id).Scan(&last, &recovered); err != nil || last != dbTime(start.Add(30*time.Second)) || recovered != dbTime(start.Add(45*time.Second)) {
				t.Error("incorrect symptom boundaries", last, recovered, err)
			}
			// A later baseline must not change which historical intervals overlapped.
			a.baseline = &Baseline{TCPP95: 300, ComputedAt: time.Now()}
			for i := 1; i <= 4; i++ {
				a.recordObservation(ctx, 0, start.Add(time.Duration(i)*15*time.Second), 0, 0, "wan", "router",
					radioObservation{Rates: &wanRates{Point: "modem", Seconds: 15, RX: 1}})
			}
			want := map[string]int{"tls": 3, "baseline": 2}[symptom]
			if report := networkReport(ctx, a.db, start, time.Now()); !strings.Contains(report, fmt.Sprintf("RX Mbit/s overlapping symptoms: %d observed", want)) {
				t.Error("wrong load overlap", report)
			}
		})
	}
}

func TestDiagnosticWANOverlapAcrossIntervals(t *testing.T) {
	a := newTestApp(t)
	ctx := t.Context()
	start := time.Now().UTC().Add(-3 * time.Minute)
	// A shorter, concurrent failure must not hide the rest of the first stall.
	for _, v := range []struct {
		offset time.Duration
		ms     float64
	}{{29 * time.Second, 4000}, {29002 * time.Millisecond, 20}, {86 * time.Second, 4000}, {120 * time.Second, 4000}} {
		s := tcpSample("one", Error, v.ms, false)
		s.CreatedAt, s.ProbeStage, s.details = start.Add(v.offset), stageConnect, newDetails("tcp")
		if err := insertSample(ctx, a.db, s); err != nil {
			t.Fatal(err)
		}
	}
	for i := 1; i <= 4; i++ {
		a.recordObservation(ctx, 0, start.Add(time.Duration(i)*30*time.Second), 0, 0, "wan", "router",
			radioObservation{Rates: &wanRates{Point: "modem", Seconds: 30, RX: float64(i)}})
	}
	for _, tc := range []struct{ from, want int }{{0, 3}, {30, 2}, {90, 0}} {
		report := networkReport(ctx, a.db, start.Add(time.Duration(tc.from)*time.Second), start.Add(121*time.Second))
		if tc.want == 0 && strings.Contains(report, "overlapping symptoms") ||
			tc.want > 0 && !strings.Contains(report, fmt.Sprintf("RX Mbit/s overlapping symptoms: %d observed", tc.want)) {
			t.Errorf("from %ds: expected %d overlapping intervals, got %s", tc.from, tc.want, report)
		}
	}
	// Shifting the report start past maintenance must not bring excluded probes back.
	from := start.Add(30 * time.Second)
	if _, err := a.db.Exec(`INSERT INTO diagnostic_intervals(start_at,end_at,kind,label) VALUES (?,?,'maintenance','test')`, dbTime(start.Add(28*time.Second)), dbTime(from)); err != nil {
		t.Fatal(err)
	}
	report := networkReport(ctx, a.db, from, start.Add(121*time.Second))
	if !strings.Contains(report, "RX Mbit/s overlapping symptoms: 1 observed") || !strings.Contains(report, "0 merged intervals, 0 attempts") {
		t.Error("maintenance outside the report affected in-range results", report)
	}
}

func TestDiagnosticWANSymptomBoundary(t *testing.T) {
	start := time.Now().UTC().Add(-time.Minute)
	end := start.Add(30 * time.Second)
	// Converting 256.001 ms back to nanoseconds by truncation loses one nanosecond.
	const elapsed = 256001 * time.Microsecond
	for _, overlap := range []time.Duration{-time.Nanosecond, 0, time.Nanosecond} {
		a := newTestApp(t)
		s := tcpSample("one", Warning, ms(elapsed), true)
		s.CreatedAt, s.ProbeStage, s.details = start.Add(-elapsed+overlap), stageConnect, newDetails("tcp")
		if err := insertSample(t.Context(), a.db, s); err != nil {
			t.Fatal(err)
		}
		a.recordObservation(t.Context(), 0, end, 0, 0, "wan", "router",
			radioObservation{Rates: &wanRates{Point: "modem", Seconds: 30, RX: 1}})
		report := networkReport(t.Context(), a.db, start, end)
		if !strings.Contains(report, "1 complete load intervals") || strings.Contains(report, "overlapping symptoms") != (overlap > 0) {
			t.Errorf("symptom ended %s relative to WAN start: %s", overlap, report)
		}
	}
}

func TestDiagnosticWANReportBoundaries(t *testing.T) {
	a := newTestApp(t)
	ctx := t.Context()
	at := time.Now().UTC().Add(-time.Minute)
	// This interval rounds just below its exact nanosecond count in floating point.
	from, to := at.Add(-32*time.Second-time.Nanosecond), at.Add(30*time.Second)
	s := tcpSample("one", Error, 4000, false)
	s.CreatedAt, s.ProbeStage, s.details = at.Add(-time.Second), stageConnect, newDetails("tcp")
	if err := insertSample(ctx, a.db, s); err != nil {
		t.Fatal(err)
	}
	a.recordObservation(ctx, 0, at, 0, 0, "wan", "router", radioObservation{
		Rates:      &wanRates{Point: "modem", Seconds: at.Sub(from).Seconds(), RX: 1},
		Transition: "nr_state_changed",
		radioDetail: radioDetail{Carriers: []componentCarrier{{
			RAT: "LTE", Channel: new(uint32(100)), Cell: new(uint64(42)), RSRP: new(-90.0),
		}}},
	})
	a.recordObservation(ctx, 0, at, 0, 0, "public-tcp", "public-tcp", measuredSample{})

	checkRateOnly := func(end time.Time) {
		t.Helper()
		report := networkReport(ctx, a.db, from, end)
		if !strings.Contains(report, "1 complete load intervals, 0 device transitions") ||
			!strings.Contains(report, "RX Mbit/s overlapping symptoms: 1 observed") || strings.Contains(report, "RSRP dBm") {
			t.Error("expected only the preceding WAN interval", report)
		}
		if end.Equal(at) && !strings.Contains(report, "retained auxiliary: 0") {
			t.Error("scheduled probe counted at exclusive end", report)
		}
	}
	checkRateOnly(at)
	if report := networkReport(ctx, a.db, from.Add(time.Nanosecond), to); strings.Contains(report, "RX Mbit/s") {
		t.Error("counted an interval starting before the report", report)
	}
	next := networkReport(ctx, a.db, at, to)
	if !strings.Contains(next, "0 complete load intervals, 1 device transitions") ||
		!strings.Contains(next, "RSRP dBm: 1 observed") || !strings.Contains(next, "retained auxiliary: 1") {
		t.Error("adjacent period must contain only the point readings", next)
	}
	if _, err := a.db.Exec(`INSERT INTO diagnostic_intervals(start_at,end_at,kind,label) VALUES (?,?,'maintenance','test')`, dbTime(at), dbTime(to)); err != nil {
		t.Fatal(err)
	}
	checkRateOnly(to)
	if _, err := a.db.Exec(`INSERT INTO diagnostic_intervals(start_at,end_at,kind,label) VALUES (?,?,'power_loss','test')`, dbTime(at.Add(-time.Nanosecond)), dbTime(at)); err != nil {
		t.Fatal(err)
	}
	if report := networkReport(ctx, a.db, from, to); strings.Contains(report, "RX Mbit/s") {
		t.Error("counted an interval partially covered by power loss", report)
	}
}

func TestDiagnosticFirstDeviationAfterRestart(t *testing.T) {
	a := newTestApp(t)
	ctx := t.Context()
	start := time.Now().Add(-time.Minute)
	normal := tcpSample("one", Info, 20, true)
	normal.CreatedAt, normal.details = start.Add(-time.Minute), newDetails("tcp")
	if err := insertSample(ctx, a.db, normal); err != nil {
		t.Fatal(err)
	}
	cfg, logger := a.cfg, a.logger
	if err := a.Close(); err != nil {
		t.Fatal(err)
	}
	a, err := New(cfg, logger)
	if err != nil {
		t.Fatal(err)
	}
	defer a.Close()
	for i := range 2 {
		at := start.Add(time.Duration(i) * 15 * time.Second)
		b := controlBatch(at, false)
		b[4].ConnectMS, b[4].DurationMS = 150, 150
		if err := a.recordBatch(ctx, b, at, false); err != nil {
			t.Fatal(err)
		}
		a.diagnoseSamples(b)
		if i == 0 && b[4].windowID != 0 {
			t.Fatal("one slow connection opened a window")
		}
		if i == 1 && (b[4].windowID == 0 || b[4].details.DeviationP95MS != 20) {
			t.Fatalf("missed first two slow connections after restart: window %d, p95 %v", b[4].windowID, b[4].details.DeviationP95MS)
		}
	}
}

func TestDiagnosticFirstBatchSeedsBaseline(t *testing.T) {
	a := newTestApp(t)
	at := time.Now()
	b := controlBatch(at, false)
	b[4].ConnectMS, b[4].DurationMS = 120, 120
	if err := a.recordBatch(t.Context(), b, at, false); err != nil {
		t.Fatal(err)
	}
	a.diagnoseSamples(b)
	if a.baseline == nil || a.baseline.TCPP95 != 120 || a.baseline.DNSMedian != 12 {
		t.Fatalf("cached empty history instead of the first batch: %+v", a.baseline)
	}
}

func TestDiagnosticBaselineAfterInitialFailure(t *testing.T) {
	a := newTestApp(t)
	start := time.Now().Add(-time.Minute)
	for i, connect := range []float64{4000, 20, 150, 150} {
		at := start.Add(time.Duration(i) * 15 * time.Second)
		b := controlBatch(at, false)[:5]
		s := &b[4]
		s.ConnectMS, s.DurationMS = connect, connect
		if i == 0 {
			s.Success, s.Severity, s.NetworkResult = false, Error, networkTCPConnectTimeout
		}
		if err := a.recordBatch(t.Context(), b, at, false); err != nil {
			t.Fatal(err)
		}
		a.diagnoseSamples(b)
		if i == 1 && (a.baseline == nil || a.baseline.TCPP95 != 20) {
			t.Errorf("first healthy connection did not seed baseline: %+v", a.baseline)
		}
		if i == 3 && (s.windowID == 0 || s.details.DeviationP95MS != 20) {
			t.Error("missed sustained deviation after initial timeout", s.windowID, s.details.DeviationP95MS)
		}
	}
}

func TestDiagnosticDeviationAfterRollback(t *testing.T) {
	for _, forced := range []bool{false, true} {
		t.Run(fmt.Sprintf("forced=%t", forced), func(t *testing.T) {
			a := newTestApp(t)
			a.baseline = &Baseline{TCPP95: 20, ComputedAt: time.Now()}
			if _, err := a.db.Exec(`CREATE TRIGGER reject_normal BEFORE INSERT ON samples
				WHEN new.target='tcp:one' AND new.connect_ms=20 BEGIN SELECT RAISE(ABORT,'write failed'); END`); err != nil {
				t.Fatal(err)
			}
			start := time.Now().Add(-time.Minute)
			for i, connect := range []float64{150, 20, 150, 150} {
				at := start.Add(time.Duration(i) * 15 * time.Second)
				b := controlBatch(at, false)
				b[4].ConnectMS, b[4].DurationMS = connect, connect
				err := a.recordBatch(t.Context(), b, at, forced && i == 1)
				if (err != nil) != (i == 1) {
					t.Fatalf("unexpected persistence result at cycle %d: %v", i, err)
				}
				want := i == 3 || i == 2 && forced
				if (b[4].windowID != 0) != want || (b[4].details.DeviationP95MS != 0) != want {
					t.Fatalf("cycle %d: unexpected deviation: window %d, p95 %v", i, b[4].windowID, b[4].details.DeviationP95MS)
				}
			}
		})
	}
}

func TestDiagnosticTCPDeviationClassification(t *testing.T) {
	a := newTestApp(t)
	a.baseline = &Baseline{TCPP95: 20, ComputedAt: time.Now()}
	start := time.Now().Add(-time.Minute)
	for i := range 3 {
		at := start.Add(time.Duration(i) * 15 * time.Second)
		b := controlBatch(at, false)
		third := tcpSample("three", Info, 12, true)
		third.CreatedAt, third.details = at, newDetails("tcp")
		third.details.Cycle = b[4].details.Cycle
		third.details.setPeer("192.0.2.6:443")
		b = append(b, third)
		b[5].ConnectMS, b[5].DurationMS = 150, 150
		if i < 2 {
			b[4].Severity, b[4].ConnectMS, b[4].DurationMS = Warning, 300, 300
			b[6].ConnectMS, b[6].DurationMS = 150, 150
		}
		if err := a.recordBatch(t.Context(), b, at, false); err != nil {
			t.Fatal(err)
		}
		aggregate, issues, _ := a.diagnoseSamples(b)
		if i < 2 {
			if !aggregate.Success || aggregate.Severity != Warning || len(issues) != 1 || issues[0].Target != "destination_or_route_specific" {
				t.Fatal("baseline deviations changed alert routing or availability", aggregate, issues)
			}
			d := issues[0].diagnosis
			if d == nil {
				t.Fatal("missing TCP diagnosis")
			}
			if i == 0 && d.Classification != "destination_or_route_specific" {
				t.Error("one elevated reading counted as a sustained deviation", d)
			}
			if i == 1 && (d.Classification != "tcp_connect_establishment" || !containsAll(d.Evidence, "3 TCP control(s) degraded")) {
				t.Error("sustained deviations counted as healthy peers", d)
			}
			continue
		}
		// Only the sub-250 ms deviation remains. Name it without opening an alert.
		d := classify(Snapshot{Samples: b})
		if len(issues) != 0 || !aggregate.Success || d.Classification != "destination_or_route_specific" || !strings.Contains(strings.Join(d.Evidence, " "), "tcp:two") {
			t.Error("wrong remaining TCP destination or alert", d, issues)
		}
	}
}

func TestDiagnosticSustainedDeviationRecovery(t *testing.T) {
	for _, gap := range []string{"missing", "restart", "baseline_changed"} {
		t.Run(gap, func(t *testing.T) {
			a := newTestApp(t)
			a.cfg.TCPControls = []TCPControl{{"one", "192.0.2.4:443"}, {"two", "192.0.2.5:443"}}
			a.baseline = &Baseline{TCPP95: 20, ComputedAt: time.Now()}
			ctx := t.Context()
			start := time.Now().Add(-3 * time.Minute)
			batch := func(i int, connect float64, control string) Sample {
				t.Helper()
				at := start.Add(time.Duration(i) * 15 * time.Second)
				b := controlBatch(at, false)
				b[4].DurationMS, b[4].ConnectMS, b[4].ProbeControl = connect, connect, control
				if err := a.recordBatch(ctx, b, at, false); err != nil {
					t.Fatal(err)
				}
				return b[4]
			}
			batch(0, 150, probeCompleted)
			batch(1, 0, probeInternalError)
			if first := batch(2, 150, probeCompleted); first.windowID != 0 {
				t.Fatal("gap counted toward a new deviation")
			}
			id := batch(3, 150, probeCompleted).windowID
			if id == 0 {
				t.Fatal("sustained deviation did not open a window")
			}
			switch gap {
			case "missing":
				batch(4, 0, probeInternalError)
				batch(5, 0, probeCompleted) // No connect timing.
			case "restart":
				cfg, logger := a.cfg, a.logger
				if err := a.Close(); err != nil {
					t.Fatal(err)
				}
				var err error
				a, err = New(cfg, logger)
				if err != nil {
					t.Fatal(err)
				}
				defer a.Close()
			case "baseline_changed":
				a.baseline = &Baseline{TCPP95: 150, ComputedAt: time.Now()}
			}
			for _, i := range []int{6, 7} {
				s := batch(i, 150, probeCompleted)
				if s.windowID != id || s.details.DeviationP95MS != 20 {
					t.Errorf("cycle %d lost active deviation: window %d, p95 %v", i, s.windowID, s.details.DeviationP95MS)
				}
			}
			ok := batch(8, 100, probeCompleted)
			var recovered string
			if err := a.db.QueryRow(`SELECT recovered_at FROM diagnostic_windows WHERE id=?`, id).Scan(&recovered); err != nil || recovered != dbTime(ok.CreatedAt) {
				t.Error("recovery requires a measured normal connection", recovered, err)
			}
			if report := networkReport(ctx, a.db, start, time.Now()); !strings.Contains(report, "Episodes: 1 starts") {
				t.Error("split sustained deviation", report)
			}
		})
	}
}

func TestDiagnosticTLSRecovery(t *testing.T) {
	a := newTestApp(t)
	ctx := t.Context()
	start := time.Now().Add(-2 * time.Minute)
	var tlsWindow int64
	for i, web := range []Sample{
		{Severity: Info, Success: true, ProbeStage: stageBody, ConnectMS: 20, TLSMS: 2000},
		{Severity: Error, ProbeStage: stageConnect, NetworkResult: networkTCPRefused},
		{Severity: Info, Success: true, ProbeStage: stageBody, ConnectMS: 20}, // no measured handshake
		{Severity: Error, ProbeStage: stageTLS, ConnectMS: 20, TLSMS: 30, NetworkResult: networkTransportError},
		{Severity: Error, ProbeStage: "status", ConnectMS: 20, TLSMS: 1500, StatusCode: 503, NetworkResult: networkHTTPStatusError},
	} {
		at := start.Add(time.Duration(i) * 15 * time.Second)
		web.CreatedAt, web.ProbeType = at, "http"
		b := append(controlBatch(at, i == 0), web)
		if err := a.recordBatch(ctx, b, at, false); err != nil {
			t.Fatal(err)
		}
		if i == 0 {
			tlsWindow = b[6].windowID
			if tlsWindow == 0 || tlsWindow == b[4].windowID {
				t.Fatal("slow TLS merged with independent TCP symptoms")
			}
			if d := classify(Snapshot{Samples: b}); d.Classification != "tcp_connect_establishment" {
				t.Error("successful HTTP request hid multi-peer TCP retries", d)
			}
		}
		if i == 4 && (b[6].windowID == 0 || b[6].windowID == tlsWindow) {
			t.Fatal("HTTP status failure lost after TLS recovered")
		}
	}
	var last, recovered string
	if err := a.db.QueryRow(`SELECT last_failure,recovered_at FROM diagnostic_windows WHERE id=?`, tlsWindow).Scan(&last, &recovered); err != nil ||
		last != dbTime(start.Add(45*time.Second)) || recovered != dbTime(start.Add(time.Minute)) {
		t.Fatal("TLS recovery requires a measured healthy handshake", last, recovered, err)
	}
}

func TestDiagnosticOverlappingHTTPPhases(t *testing.T) {
	for _, tc := range []struct {
		name                   string
		firstConnect, firstTLS float64
		failTLS, shared        bool
	}{
		{"continuing slow TLS", 250, 1900, false, false},
		{"continuing failed TLS", 20, 30, true, true},
		{"simultaneous onset", 310, 1900, false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a := newTestApp(t)
			ctx := t.Context()
			start := time.Now().UTC().Add(-2 * time.Minute)
			batch := func(i int, connect, tls float64) Sample {
				t.Helper()
				at := start.Add(time.Duration(i) * 15 * time.Second)
				web := Sample{CreatedAt: at, ProbeType: "http", Severity: Info, Success: true, ProbeStage: stageBody,
					StatusCode: 204, ConnectMS: connect, TLSMS: tls, DurationMS: connect + tls, NetworkResult: networkSuccess,
					details: &probeDetails{Version: 1, Redirects: 1, RedirectHop: "affected", Cycle: dbTime(at)}}
				if tc.failTLS && i < 2 {
					web.Success, web.Severity, web.ProbeStage, web.StatusCode, web.NetworkResult = false, Error, stageTLS, 0, networkTransportError
				}
				b := append(controlBatch(at, tc.shared && i == 1), web)
				if err := a.recordBatch(ctx, b, at.Add(3*time.Second), false); err != nil {
					t.Fatal(err)
				}
				if !tc.failTLS {
					if aggregate, issues, _ := a.diagnoseSamples(b); !aggregate.Success || aggregate.Severity != Info || len(issues) != 0 {
						t.Fatal("timing symptoms changed alert policy", issues)
					}
				}
				return b[6]
			}
			batch(0, tc.firstConnect, tc.firstTLS)
			// Block real probes and detect any attempt to start a second burst.
			if !a.evidence.burst.try() {
				t.Fatal("could not reserve worker")
			}
			defer a.evidence.burst.release()
			a.cfg.Diagnostics.Extended = true
			both := batch(1, 250.001, tc.firstTLS)
			if a.evidence.skipped.Load() != 0 {
				t.Error("overlapping phases requested another burst")
			}
			if err := openIncident(ctx, a.db, incidentSample(both, "tls_handshake")); err != nil {
				t.Fatal(err)
			}
			// A healthy handshake can recover TLS while the connection stays slow.
			batch(2, 310, 1500)
			batch(3, 10, 30)
			for _, phase := range []string{stageTLS, stageConnect} {
				var onset, last, recovery string
				err := a.db.QueryRow(`SELECT onset_at,last_failure,recovered_at FROM diagnostic_windows
					WHERE json_extract(finding,'$.http_phase')=? AND json_extract(finding,'$.http_hop')='affected'
					AND id IN (SELECT window_id FROM diagnostic_membership)`, phase).Scan(&onset, &last, &recovery)
				first, final := 0, 1
				if phase == stageConnect {
					final = 2
					if tc.firstConnect <= 250 {
						first = 1
					}
				}
				if err != nil || onset != dbTime(start.Add(time.Duration(first)*15*time.Second)) ||
					last != dbTime(start.Add(time.Duration(final)*15*time.Second)) ||
					recovery != dbTime(start.Add(time.Duration(final+1)*15*time.Second+3*time.Second)) {
					t.Errorf("%s window: onset %s, last symptom %s, recovery %s: %v", phase, onset, last, recovery, err)
				}
			}
			if report := networkReport(ctx, a.db, start, time.Now()); !strings.Contains(report, "Episodes: 1 starts") {
				t.Error("one HTTP attempt counted as separate episodes", report)
			}
		})
	}
}

func TestDiagnosticConvergingHTTPPhases(t *testing.T) {
	a := newTestApp(t)
	start := time.Now().UTC().Add(-2 * time.Minute)
	// A refused connection leaves the previous TLS symptom unresolved.
	// A subsequent request confirms a retry and measures another slow handshake.
	for i, web := range []Sample{
		{Severity: Info, Success: true, ProbeStage: stageBody, ConnectMS: 20, TLSMS: 1900},
		{Severity: Error, ProbeStage: stageConnect, NetworkResult: networkTCPRefused},
		{Severity: Info, Success: true, ProbeStage: stageBody, ConnectMS: 80, TLSMS: 1900, details: &probeDetails{Version: 1, ConnectRetries: new(uint32(1))}},
		{Severity: Error, ProbeStage: stageTLS, ConnectMS: 10, TLSMS: 30, NetworkResult: networkTransportError},
		{Severity: Info, Success: true, ProbeStage: stageBody, ConnectMS: 10, TLSMS: 30},
	} {
		at := start.Add(time.Duration(i) * 15 * time.Second)
		web.CreatedAt, web.ProbeType = at, "http"
		b := append(controlBatch(at, false), web)
		if err := a.recordBatch(t.Context(), b, at, false); err != nil {
			t.Fatal(err)
		}
	}
	windows, err := openEpisodes(t.Context(), a.db)
	if err != nil || len(windows) != 2 {
		t.Fatal("expected separate TLS and connect histories", len(windows), err)
	}
	tls, connect := windows[0], windows[1]
	if tls.finding.HTTPPhase != stageTLS || connect.finding.HTTPPhase != stageConnect || connect.root != tls.id ||
		connect.recovered != dbTime(start.Add(45*time.Second)) || tls.recovered != dbTime(start.Add(time.Minute)) {
		t.Errorf("expected one episode with connect recovering before TLS: %+v / %+v", tls, connect)
	}
}

func TestDiagnosticJoinedEpisodeRetention(t *testing.T) {
	a := newTestApp(t)
	ctx := t.Context()
	start := time.Now().Add(-32 * 24 * time.Hour)
	for i := range 4 {
		at := start.Add(time.Duration(i) * time.Minute)
		b := controlBatch(at, i == 1)
		if i < 2 {
			for j := range 4 {
				b[j].Success, b[j].Severity, b[j].NetworkResult = false, Error, networkTransportError
			}
		}
		if err := a.recordBatch(ctx, b, at, false); err != nil {
			t.Fatal(err)
		}
		if i == 1 {
			if err := openIncident(ctx, a.db, incidentSample(b[4], "tcp_connect")); err != nil {
				t.Fatal(err)
			}
		}
	}
	if err := cleanup(ctx, a.db, 30*24*time.Hour); err != nil {
		t.Fatal(err)
	}
	var count int
	if err := a.db.QueryRow("SELECT count(*) FROM diagnostic_windows").Scan(&count); err != nil || count != 2 {
		t.Fatal("expected only the linked TCP window and its original trigger window", count, err)
	}
	if report := networkReport(ctx, a.db, start, time.Now()); !strings.Contains(report, "Starts without retained trigger samples: 1") {
		t.Error("expired episode trigger counted incorrectly", report)
	}
}

func TestDiagnosticTransferAndAssetExportIDs(t *testing.T) {
	a := newTestApp(t)
	ctx := t.Context()
	start := time.Now().Add(-time.Second)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/scheduled" {
			w.WriteHeader(http.StatusBadGateway)
			return
		}
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer srv.Close()
	a.cfg.HTTPURL, a.cfg.DoHURL, a.cfg.TransferURL = srv.URL, srv.URL, srv.URL+"/scheduled"
	a.lastTransfer = time.Time{}
	a.cfg.LocalDNSAddr, a.cfg.PublicDNS = "127.0.0.1", "127.0.0.1" // missing ports fail locally
	a.cfg.TCPControls = []TCPControl{{"local", srv.Listener.Addr().String()}}
	if err := setSetting(ctx, a.db, "asset_targets", "Image|"+srv.URL); err != nil {
		t.Fatal(err)
	}
	a.runProbeCycle(ctx)
	a.cfg.TransferURL = srv.URL + "/forced"
	a.forceTransfer(ctx)
	for range 2 {
		a.runAssetProbeCycle(ctx)
	}
	var buf bytes.Buffer
	writer := zip.NewWriter(&buf)
	if err := a.writeExport(ctx, writer, start, time.Now().Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	z, err := zip.NewReader(bytes.NewReader(buf.Bytes()), int64(buf.Len()))
	if err != nil {
		t.Fatal(err)
	}
	incidents, err := fs.ReadFile(z, "incidents.jsonl")
	if err != nil {
		t.Fatal(err)
	}
	raw, err := fs.ReadFile(z, "measurements.jsonl")
	if err != nil {
		t.Fatal(err)
	}
	seen := map[string]bool{}
	for _, row := range bytes.Split(bytes.TrimSpace(raw), []byte("\n")) {
		var m measuredSample
		if err := json.Unmarshal(row, &m); err != nil {
			t.Fatal(err)
		}
		if m.ProbeType != "transfer" && m.ProbeType != "asset" {
			continue
		}
		if bytes.Contains(incidents, fmt.Appendf(nil, "sample_id=%d ", m.ID)) {
			seen[m.Target] = true
		}
	}
	if len(seen) != 3 {
		t.Errorf("missing scheduled transfer, forced transfer or asset ID: %v", seen)
	}
}

func TestRolledBackBatchCannotIdentifyAnotherSample(t *testing.T) {
	a := newTestApp(t)
	if _, err := a.db.Exec(`CREATE TRIGGER reject_tcp BEFORE INSERT ON samples WHEN new.probe_type='tcp' BEGIN SELECT RAISE(ABORT,'later insert failed'); END`); err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	b := controlBatch(now, false)
	b[0].Success, b[0].Severity = false, Error
	if err := a.recordBatch(t.Context(), b, now, false); err == nil {
		t.Fatal("expected batch rollback")
	}
	aggregate, issues, _ := a.diagnoseSamples(b)
	if err := insertSample(t.Context(), a.db, aggregate); err != nil {
		t.Fatal(err)
	}
	if len(issues) != 1 || strings.Contains(incidentEvidence(issues[0]), "sample_id=") {
		t.Fatal("incident references rolled-back sample", issues)
	}
	for _, s := range b {
		if s.ID != 0 || s.windowID != 0 {
			t.Fatalf("rolled-back IDs survived on %s: %d / %d", s.Target, s.ID, s.windowID)
		}
	}
}

func TestDiagnosticLinkedWindowBoundaries(t *testing.T) {
	a := newTestApp(t)
	at := time.Now().UTC().Add(-time.Hour)
	for i := 1; i <= 23; i++ {
		start := dbTime(at.Add(time.Duration(i) * time.Minute))
		end := dbTime(at.Add(time.Duration(i)*time.Minute + 15*time.Second))
		_, err := a.db.Exec(`INSERT INTO diagnostic_windows(id,scope,pre_at,onset_at,detected_at,last_failure,recovered_at,ended_at,trigger,affected,config,finding)
			VALUES(?1,'tcp',?2,?2,?2,?2,?3,?3,'tcp:one','[]','old','{}')`, i, start, end)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := a.db.Exec(`INSERT INTO diagnostic_membership VALUES(?,42)`, i); err != nil {
			t.Fatal(err)
		}
	}
	// Two early windows outlast all the more recently opened ones.
	recovery, end := at.Add(26*time.Minute), at.Add(28*time.Minute)
	if _, err := a.db.Exec(`UPDATE diagnostic_windows SET recovered_at=?,ended_at=? WHERE id=2`, dbTime(recovery), dbTime(recovery.Add(time.Minute))); err != nil {
		t.Fatal(err)
	}
	if _, err := a.db.Exec(`UPDATE diagnostic_windows SET ended_at=? WHERE id=3`, dbTime(end)); err != nil {
		t.Fatal(err)
	}
	if err := insertSample(t.Context(), a.db, Sample{CreatedAt: end.Add(-time.Second), ProbeType: "tcp", Target: "last-control", Severity: Info, Success: true}); err != nil {
		t.Fatal(err)
	}
	v := incidentView{Incident: Incident{ID: 42, StartedAt: at, EndedAt: new(at.Add(23 * time.Minute))}}
	a.incidentTimeline(t.Context(), &v, 0)
	text := strings.Join(v.Boundaries, " ")
	for _, want := range []string{"Window #1 ", "Window #23 ", "3 intermediate windows omitted", "recovery " + recovery.Format(time.RFC3339), "end " + end.Format(time.RFC3339)} {
		if !strings.Contains(text, want) || strings.Count(text, "Window #") != 20 {
			t.Fatal("missing boundary or unbounded timeline", want, text)
		}
	}
	if !strings.Contains(strings.Join(v.Timeline, " "), "last-control") {
		t.Fatal("missing recovery context", v.Timeline)
	}
}

func TestDiagnosticCustomExportDates(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		a := newTestApp(t)
		a.cfg.Timezone = time.FixedZone("UTC+12", 12*60*60)
		now := time.Now().In(a.cfg.Timezone)
		today := time.Date(now.Year(), now.Month(), now.Day(), 0, 0, 0, 0, now.Location())
		yesterday, tomorrow := today.AddDate(0, 0, -1), today.AddDate(0, 0, 1)
		cookie := login(t, a)
		s, _ := a.sessions.get(cookie.Value)
		for _, tc := range []struct{ dates, field, hint string }{
			{"", "from", "Enter a From date"},
			{"from=" + yesterday.Format(time.DateOnly), "to", "Enter a Through date"},
			{"from=" + today.Format(time.DateOnly) + "&to=" + yesterday.Format(time.DateOnly), "to", "on or after"},
		} {
			w := sessionRequest(a.Handler(), "POST", "/ui/exports", "csrf="+s.CSRF+"&range=custom&"+tc.dates, cookie)
			if w.Code != http.StatusBadRequest || w.Header().Get("X-Panel-Field") != tc.field || !strings.Contains(w.Body.String(), tc.hint) || len(a.exportJobs) != 0 {
				t.Errorf("missing correction for %s: %d %q", tc.field, w.Code, w.Body.String())
			}
		}
		for _, tc := range []struct{ from, through, end time.Time }{
			{yesterday, yesterday, today},
			{today, today, now},
			{today, tomorrow, now},
			{tomorrow, tomorrow, time.Time{}},
		} {
			dates := "from=" + tc.from.Format(time.DateOnly) + "&to=" + tc.through.Format(time.DateOnly)
			w := sessionRequest(a.Handler(), "POST", "/ui/exports", "csrf="+s.CSRF+"&range=custom&"+dates, cookie)
			if tc.end.IsZero() {
				if w.Code != http.StatusBadRequest || w.Header().Get("X-Panel-Field") != "from" || len(a.exportJobs) != 0 {
					t.Error("future-only export did not identify the start date", dates, w.Code)
				}
				continue
			}
			if w.Code != http.StatusOK || w.Header().Get("X-Panel-Message") != "Report queued." || len(a.exportJobs) != 1 {
				t.Fatal("export not queued", dates, w.Code)
			}
			job := <-a.exportJobs
			if !job.From.Equal(tc.from) || !job.To.Equal(tc.end) {
				t.Errorf("%s: got [%s, %s), want [%s, %s)", dates, job.From, job.To, tc.from, tc.end)
			}
		}
	})
}

func diagnosticExportSummary(t *testing.T, a *App, from, to time.Time) string {
	t.Helper()
	var buf bytes.Buffer
	w := zip.NewWriter(&buf)
	if err := a.writeExport(t.Context(), w, from, to); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	z, err := zip.NewReader(bytes.NewReader(buf.Bytes()), int64(buf.Len()))
	if err != nil {
		t.Fatal(err)
	}
	data, err := fs.ReadFile(z, "summary.md")
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

func TestDiagnosticAllHistoryCoverage(t *testing.T) {
	a := newTestApp(t)
	ctx := t.Context()
	now := time.Now().UTC()
	summary := func() string {
		t.Helper()
		text := diagnosticExportSummary(t, a, time.Unix(0, 0), now)
		if strings.Contains(text, "1970-") || strings.Contains(text, "Monitoring gaps") || strings.Contains(text, "previous equal window") || !strings.Contains(text, "uncovered 0.000 h") {
			t.Fatal(text)
		}
		return text
	}
	if text := summary(); !strings.Contains(text, "Data coverage: No observations") {
		t.Fatal(text)
	}
	s := Sample{CreatedAt: now.Add(-40 * 24 * time.Hour), ProbeType: "aggregate", Severity: Info, Success: true}
	if err := insertSample(ctx, a.db, s); err != nil {
		t.Fatal(err)
	}
	if err := cleanup(ctx, a.db, 30*24*time.Hour); err != nil {
		t.Fatal(err)
	}
	if text := summary(); !strings.Contains(text, "Health cycles: 1") || !strings.Contains(text, "Data coverage: No observations") {
		t.Fatal(text)
	}
	for _, age := range []time.Duration{30 * time.Second, 15 * time.Second} {
		s.CreatedAt = now.Add(-age)
		if err := insertSample(ctx, a.db, s); err != nil {
			t.Fatal(err)
		}
	}
	if text := summary(); !strings.Contains(text, "Health cycles: 3") || !strings.Contains(text, "100.0% (2/2 expected 15s cycles)") {
		t.Fatal(text)
	}
}

func TestDiagnosticExclusionsAndTimeline(t *testing.T) {
	a := newTestApp(t)
	start := time.Date(2026, 3, 29, 0, 59, 45, 0, time.UTC)
	ctx := t.Context()
	for i, kind := range []string{"maintenance", "power_loss", "experiment"} {
		_, err := a.db.Exec(`INSERT INTO diagnostic_intervals(start_at,end_at,kind,label) VALUES (?,?,?,'note')`, dbTime(start.Add(time.Duration(i)*5*time.Second)), dbTime(start.Add(time.Duration(i+2)*5*time.Second)), kind)
		if err != nil {
			t.Fatal(err)
		}
	}
	for i := range 3 {
		at := start.Add(time.Duration(i) * 15 * time.Second)
		if err := insertSample(ctx, a.db, Sample{CreatedAt: at, ProbeType: "aggregate", details: &probeDetails{Forced: i == 2}}); err != nil {
			t.Fatal(err)
		}
	}
	tx, err := a.db.Begin()
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	for i := range 130 {
		s := Sample{CreatedAt: start.Add(time.Duration(i) * time.Second), Target: fmt.Sprintf("path-%03d", i), ProbeType: "tcp", Success: true, Severity: Info, ConnectMS: 12, details: &probeDetails{Version: 1, Forced: i == 20}}
		if err := storeSample(ctx, tx, &s); err != nil {
			t.Fatal(err)
		}
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	text := networkReport(ctx, a.db, start, start.Add(45*time.Second))
	cover := computeCoverage(ctx, a.db, start.Add(-5*time.Minute), start.Add(5*time.Minute), a.startedAt)
	if cover.Expected != 40 || cover.Actual != 2 || cover.Percent != 5 || len(cover.Gaps) != 2 {
		t.Fatal("leading or trailing gap omitted", cover)
	}
	for _, s := range []string{"Routine coverage 0.004 h; uncovered 0.004 h; excluded 0.004 h (1 merged intervals, 15 attempts)", "Forced: 1", "tcp connect ms: 29 observed"} {
		if !strings.Contains(text, s) {
			t.Fatal(text)
		}
	}
	boundary := start.Add(120 * time.Second)
	p := &devicePlugin{ID: "router"}
	for i, name := range []string{"before_page", "at_page", "after_page"} {
		event := pluginRecord{Version: 1, Type: "device_event", ID: name, Event: name, ObservedAt: boundary.Add(time.Duration(i-1) * time.Nanosecond)}
		if err := a.storePluginRecord(ctx, p, event); err != nil {
			t.Fatal(err)
		}
	}
	v := incidentView{Incident: Incident{StartedAt: start}}
	a.incidentTimeline(ctx, &v, 0)
	text = strings.Join(v.Timeline, " ")
	if !v.HasNext || strings.Contains(text, "path-129") {
		t.Fatal("first page")
	}
	if !strings.Contains(text, "before_page") || strings.Contains(text, "at_page") || strings.Contains(text, "after_page") {
		t.Error("first page should contain only the event before the boundary")
	}
	a.incidentTimeline(ctx, &v, 1)
	text = strings.Join(v.Timeline, " ")
	if v.HasNext || !v.HasPrevious || !strings.Contains(text, "path-129") {
		t.Fatal("missing recovery page")
	}
	if strings.Contains(text, "before_page") || strings.Count(text, "at_page") != 1 || !strings.Contains(text, "after_page") {
		t.Error("second page should contain events at and after the boundary")
	}
}

func TestDiagnosticTimelineRadioContext(t *testing.T) {
	a := newTestApp(t)
	incident := Incident{StartedAt: time.Now().Add(-time.Minute)}
	from := incident.StartedAt.Add(-a.cfg.Diagnostics.Pre)
	for i := 20; i >= 0; i-- {
		rsrp := -90.0
		if i == 0 {
			rsrp = -137
		}
		sample := ModemSample{CreatedAt: from.Add(-time.Duration(i) * 30 * time.Second), RSRP: &rsrp}
		if err := insertModemSample(t.Context(), a.db, sample); err != nil {
			t.Fatal(err)
		}
	}
	v := a.toIncidentView(incident, true)
	text := strings.Join(v.Timeline, "\n")
	if !strings.Contains(text, "rsrp=-137dBm") || strings.Count(text, "mobile radio") != 20 || strings.Count(strings.Join(v.Boundaries, "\n"), "Earlier radio") != 19 {
		t.Fatal("earlier radio context displaced the current reading", text)
	}
}

func TestDiagnosticTimelineRecoveryGaps(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		a := newTestApp(t)
		a.cfg.Diagnostics.Post = 5 * time.Minute
		end := time.Now().Add(-15 * time.Second)
		incident := Incident{StartedAt: end.Add(-time.Minute), EndedAt: &end}
		for at := incident.StartedAt.Add(-a.cfg.Diagnostics.Pre); !at.After(end); at = at.Add(15 * time.Second) {
			if err := insertSample(t.Context(), a.db, Sample{CreatedAt: at, ProbeType: "aggregate", Severity: Info, Success: true}); err != nil {
				t.Fatal(err)
			}
		}
		if v := a.toIncidentView(incident, true); strings.Contains(strings.Join(v.Boundaries, "\n"), "Monitoring gap") {
			t.Error("future recovery context reported as a gap", v.Boundaries)
		}
		time.Sleep(3 * time.Minute)
		if v := a.toIncidentView(incident, true); !strings.Contains(strings.Join(v.Boundaries, "\n"), "Monitoring gap") {
			t.Error("missing real gap during recovery", v.Boundaries)
		}
	})
}

func timelineProbes(at time.Time) []Sample {
	b := append(controlBatch(at, false), Sample{ProbeType: "http"}, tcpSample("three", Info, 10, true))
	for i := range b {
		b[i].CreatedAt = at.Add(time.Duration(i) * time.Microsecond)
	}
	return b
}

func TestDiagnosticTimelinePageGaps(t *testing.T) {
	for _, gap := range []time.Duration{120 * time.Second, 120*time.Second + time.Nanosecond, 124 * time.Second, 128 * time.Second} {
		t.Run(gap.String(), func(t *testing.T) {
			a := newTestApp(t)
			ctx := t.Context()
			start := time.Now().UTC().Truncate(time.Second).Add(-10 * time.Minute)
			last := start.Add(211 * time.Second)
			next := last.Add(gap)
			// Fifteen batches fill page one. The next batch starts seven seconds
			// before its aggregate, splitting the interval between completions.
			for i := range 16 {
				at := start.Add(time.Duration(i) * 15 * time.Second)
				if i == 15 {
					at = next.Add(-7 * time.Second)
				}
				b := timelineProbes(at)
				if i < 15 {
					b = append(b, Sample{CreatedAt: at.Add(time.Second), ProbeType: "aggregate"})
				}
				for _, s := range b {
					if err := insertSample(ctx, a.db, s); err != nil {
						t.Fatal(err)
					}
				}
			}
			for _, s := range []Sample{
				{CreatedAt: last.Add(time.Minute), ProbeType: "aggregate", details: &probeDetails{Forced: true}},
				{CreatedAt: next, ProbeType: "aggregate"},
			} {
				if err := insertSample(ctx, a.db, s); err != nil {
					t.Fatal(err)
				}
			}
			incident := Incident{StartedAt: start.Add(a.cfg.Diagnostics.Pre), EndedAt: &next}
			want := computeCoverage(ctx, a.db, start, next.Add(a.cfg.Diagnostics.Post), a.startedAt).Gaps
			for page := range 2 {
				v := incidentView{Incident: incident}
				a.incidentTimeline(ctx, &v, page)
				text := strings.Join(v.Boundaries, "\n")
				if page == 0 || gap == 2*time.Minute {
					if strings.Contains(text, "Monitoring gap") {
						t.Error("unexpected or truncated gap", text)
					}
				} else if len(want) != 1 || strings.Count(text, "Monitoring gap") != 1 || !strings.Contains(text, "Monitoring gap "+want[0]) {
					t.Error("full gap missing on later page", want, text)
				}
			}
		})
	}
}

func TestDiagnosticDenseMonitoringGaps(t *testing.T) {
	a := newTestApp(t)
	ctx := t.Context()
	const gap = 124 * time.Second
	start := time.Now().UTC().Truncate(time.Second).Add(-time.Hour)
	last := start.Add(15*gap + time.Second)
	// Fifteen eight-probe batches fill the first page. The final gap crosses the cut.
	for i := range 16 {
		at := start.Add(time.Duration(i) * gap)
		for _, s := range append(timelineProbes(at), Sample{CreatedAt: at.Add(time.Second), ProbeType: "aggregate"}) {
			if err := insertSample(ctx, a.db, s); err != nil {
				t.Fatal(err)
			}
		}
	}
	incident := Incident{StartedAt: start.Add(a.cfg.Diagnostics.Pre), EndedAt: &last}
	summary := diagnosticExportSummary(t, a, start, last.Add(a.cfg.Diagnostics.Post))
	prev := start.Add(time.Second)
	for page, want := range []int{14, 1} {
		v := incidentView{Incident: incident}
		a.incidentTimeline(ctx, &v, page)
		text := strings.Join(v.Boundaries, "\n")
		if got := strings.Count(text, "Monitoring gap "); got != want {
			t.Errorf("page %d: got %d gaps, want %d", page+1, got, want)
		}
		for range want {
			next := prev.Add(gap)
			span := prev.Format(time.RFC3339) + " to " + next.Format(time.RFC3339)
			if strings.Count(text, "Monitoring gap "+span) != 1 {
				t.Errorf("expected gap exactly once on page %d: %s", page+1, span)
			}
			if strings.Count(summary, "- "+span) != 1 {
				t.Errorf("expected gap exactly once in ZIP: %s", span)
			}
			prev = next
		}
	}
}

func TestDiagnosticCoverageUsesObservationTime(t *testing.T) {
	a := newTestApp(t)
	start := time.Now().UTC().Add(-time.Minute)
	b := controlBatch(start, true)
	if err := a.recordBatch(t.Context(), b, start.Add(time.Second), false); err != nil {
		t.Fatal(err)
	}
	// A transfer delayed the aggregate across the boundary between two periods.
	end := start.Add(15 * time.Second)
	aggregate := Sample{CreatedAt: end.Add(time.Second), ProbeType: "aggregate", details: &probeDetails{Version: 1, Cycle: b[0].details.Cycle}}
	if err := insertSample(t.Context(), a.db, aggregate); err != nil {
		t.Fatal(err)
	}
	if report := networkReport(t.Context(), a.db, start, end); !strings.Contains(report, "Episodes: 1 starts (240.000/h)") {
		t.Fatal(report)
	}
	if report := networkReport(t.Context(), a.db, end, end.Add(15*time.Second)); !strings.Contains(report, "Routine coverage 0.000 h") || !strings.Contains(report, "Episodes/hour unavailable") {
		t.Fatal(report)
	}
}

func TestDiagnosticCoverageAcrossLookback(t *testing.T) {
	from := time.Now().UTC().Add(-time.Minute)
	cutoff := from.Add(-15 * time.Second)
	// Only a missing first probe lets the next probe contribute 1 ms of coverage.
	for _, tc := range []struct {
		firstMissing bool
		before, rate string
	}{
		{false, "Episodes/hour unavailable", "240.000/h"},
		{true, "Episodes: 0 starts", "239.984/h"},
	} {
		a := newTestApp(t)
		b := controlBatch(cutoff.Add(time.Millisecond), false)
		b[0].CreatedAt = cutoff.Add(-time.Millisecond)
		if tc.firstMissing {
			b[0].Success, b[0].NetworkResult, b[0].ProbeControl = false, networkUnknown, probeInternalError
		}
		if err := a.recordBatch(t.Context(), b, cutoff.Add(time.Second), false); err != nil {
			t.Fatal(err)
		}
		next := from.Add(15 * time.Second)
		if report := networkReport(t.Context(), a.db, from, next); !strings.Contains(report, tc.before) {
			t.Errorf("first probe missing=%t: %s", tc.firstMissing, report)
		}
		if err := a.recordBatch(t.Context(), controlBatch(next, true), next.Add(time.Second), false); err != nil {
			t.Fatal(err)
		}
		if report := networkReport(t.Context(), a.db, from, next.Add(15*time.Second)); !strings.Contains(report, tc.rate) {
			t.Errorf("first probe missing=%t, want %s: %s", tc.firstMissing, tc.rate, report)
		}
	}
}

func TestDiagnosticBurstLimits(t *testing.T) {
	a := newTestApp(t)
	now := time.Now()
	ctx := t.Context()
	id := int64(0)
	for i := range 7 {
		at := now.Add(time.Duration(i) * 3 * time.Minute)
		b := controlBatch(at, true)
		if err := a.recordBatch(ctx, b, at, false); err != nil {
			t.Fatal(err)
		}
		id = b[4].windowID
		if i == 1 && a.reserveBurst(ctx, id, now.Add(119*time.Second)) {
			t.Fatal("clear reset burst cooldown")
		}
		if got := a.reserveBurst(ctx, id, at); got != (i < 6) {
			t.Fatal("hourly budget", i, got)
		}
		if err := a.clearRecordedData(ctx); err != nil {
			t.Fatal(err)
		}
	}
	b := controlBatch(now, true)
	if err := a.recordBatch(ctx, b, now, false); err != nil {
		t.Fatal(err)
	}
	if !a.reserveBurst(ctx, b[4].windowID, now.Add(time.Hour)) {
		t.Fatal("budget did not recover")
	}
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	a.cfg.LocalDNSAddr = listener.Addr().String()
	udp, err := net.ListenPacket("udp4", a.cfg.LocalDNSAddr)
	if err != nil {
		t.Fatal(err)
	}
	defer udp.Close()
	go func() {
		if c, err := listener.Accept(); err == nil {
			c.Close()
		}
	}()
	go func() {
		p := make([]byte, 1024)
		if n, peer, err := udp.ReadFrom(p); err == nil {
			_, _ = udp.WriteTo(p[:n], peer)
		}
	}()
	a.cfg.Diagnostics.Duration = time.Second
	if got := a.extendedRounds(ctx, &episode{id: b[4].windowID, scope: "local_dns"}, a.historyGeneration.Load()); got != "completed" {
		t.Fatal(got)
	}
	var n int
	if err := a.db.QueryRow(`SELECT count(*) FROM diagnostic_observations WHERE kind='burst' AND source IN ('pihole','pihole-udp')`).Scan(&n); err != nil || n != 2 {
		t.Fatal(err, n)
	}
	if err := a.db.QueryRow(`SELECT count(*) FROM samples`).Scan(&n); err != nil || n != 6 {
		t.Fatal("burst leaked into routine data", err, n)
	}
	left, right := net.Pipe()
	defer left.Close()
	defer right.Close()
	m := measuredConn{Conn: left, limit: &byteLimit{}}
	m.limit.remaining.Store(2)
	if _, err := m.Write([]byte("oversize")); !errors.Is(err, errBudget) {
		t.Fatal(err)
	}
	if _, err := m.Read(make([]byte, 1)); !errors.Is(err, errBudget) {
		t.Fatal(err)
	}
}

func TestDiagnosticLocalResolutionFollowup(t *testing.T) {
	a := newTestApp(t)
	at := time.Now()
	b := controlBatch(at, false)
	for i := range 2 {
		b[i].Success, b[i].Severity, b[i].NetworkResult = false, Error, networkTransportError
	}
	b = append(b, Sample{CreatedAt: at, ProbeType: "http", Severity: Error, ProbeStage: stageDNS, NetworkResult: "resolution_timeout"})
	a.cfg.HTTPDNSAddr = a.cfg.PublicDNS
	if groups, _ := a.episodeGroups(b); len(groups) != 2 {
		t.Fatal("unrelated resolver failures were merged")
	}
	a.cfg.HTTPDNSAddr = a.cfg.LocalDNSAddr
	b[3].ProbeControl = probeInternalError
	if groups, _ := a.episodeGroups(b); len(groups) != 2 {
		t.Fatal("missing external measurement counted as healthy")
	}
	b[3].ProbeControl = probeCompleted
	if err := a.recordBatch(t.Context(), b, at, false); err != nil {
		t.Fatal(err)
	}
	if b[0].windowID == 0 || b[0].windowID != b[6].windowID {
		t.Fatal("local DNS and dependent HTTP resolution split")
	}
	var scope string
	if err := a.db.QueryRow(`SELECT scope FROM diagnostic_windows WHERE id=?`, b[6].windowID).Scan(&scope); err != nil || scope != "local_dns" {
		t.Fatal("external probes selected", err, scope)
	}
	resolver := b[0].windowID
	next := at.Add(15 * time.Second)
	missing := append(controlBatch(next, false), Sample{CreatedAt: next, ProbeType: "http", Severity: Error, ProbeStage: stageTLS, ProbeControl: probeInternalError})
	if err := a.recordBatch(t.Context(), missing, next, false); err != nil {
		t.Fatal(err)
	}
	next = next.Add(15 * time.Second)
	b = append(controlBatch(next, false), Sample{CreatedAt: next, ProbeType: "http", Severity: Error, ProbeStage: stageTLS, NetworkResult: networkTLSHandshakeTimeout})
	if err := a.recordBatch(t.Context(), b, next, false); err != nil {
		t.Fatal(err)
	}
	if err := a.db.QueryRow(`SELECT scope FROM diagnostic_windows WHERE id=?`, b[6].windowID).Scan(&scope); err != nil || scope != "http" {
		t.Fatal("unrelated HTTP failure hidden by prior resolver window", err, scope)
	}
	var recovered string
	if err := a.db.QueryRow(`SELECT recovered_at FROM diagnostic_windows WHERE id=?`, resolver).Scan(&recovered); err != nil || recovered != dbTime(next) {
		t.Fatal("resolver recovery must use the first measured post-DNS phase", recovered, err)
	}
}

func TestDiagnosticTCPRecoveryBeforeHTTPRecovery(t *testing.T) {
	for _, next := range []Sample{
		{ProbeStage: "status", StatusCode: 503, NetworkResult: networkHTTPStatusError},
		{ProbeStage: stageTLS, NetworkResult: networkTLSHandshakeTimeout},
	} {
		t.Run(next.ProbeStage, func(t *testing.T) {
			a := newTestApp(t)
			start := time.Now().Add(-time.Minute)
			batch := func(sec int, tcpBad bool, web Sample) []Sample {
				t.Helper()
				at := start.Add(time.Duration(sec) * time.Second)
				web.ProbeType, web.CreatedAt, web.Severity = "http", at, Error
				b := append(controlBatch(at, tcpBad), web)
				if err := a.recordBatch(t.Context(), b, at, false); err != nil {
					t.Fatal(err)
				}
				return b
			}
			connect := Sample{ProbeStage: stageConnect, NetworkResult: networkTCPRefused, connectFailed: true}
			first := batch(0, true, connect)
			id := first[4].windowID
			if id == 0 || first[6].windowID != id || batch(15, false, connect)[6].windowID != id {
				t.Fatal("corroborating HTTP connect failure lost")
			}
			batch(30, false, Sample{ProbeStage: stageTLS, ProbeControl: probeInternalError})
			next.ConnectMS = 12
			web := batch(45, false, next)[6]
			var recovered, last, scope string
			if err := a.db.QueryRow(`SELECT recovered_at,last_failure FROM diagnostic_windows WHERE id=?`, id).Scan(&recovered, &last); err != nil || recovered != dbTime(web.CreatedAt) || last != dbTime(start.Add(15*time.Second)) {
				t.Fatal("missing or late TCP recovery", recovered, last, err)
			}
			if err := a.db.QueryRow(`SELECT scope FROM diagnostic_windows WHERE id=?`, web.windowID).Scan(&scope); err != nil || scope != "http" {
				t.Fatal("missing independent HTTP symptom", scope, err)
			}
		})
	}
}

func TestDiagnosticPointCaptureAtExpiry(t *testing.T) {
	for _, tc := range []struct {
		name, state string
		age         time.Duration
	}{
		{"eligible", "busy_or_cooldown", 17 * time.Second},
		{"late", "missed_deadline", 31 * time.Second},
		{"passive", "disabled", 17 * time.Second},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a := newTestApp(t)
			ctx := t.Context()
			a.cfg.Diagnostics.Pre, a.cfg.Diagnostics.Post = 15*time.Second, 15*time.Second
			a.cfg.Diagnostics.Extended = tc.name != "passive"
			if err := a.cfg.diagnosticSettings.store(ctx, a.db); err != nil {
				t.Fatal(err)
			}
			// Occupy the worker to observe admission without starting any probes.
			if !a.evidence.burst.try() {
				t.Fatal("could not reserve worker")
			}
			defer a.evidence.burst.release()
			before := time.Now().Add(-time.Second)
			b := controlBatch(before, false)
			b[4].sockets = []tcpSnapshot{{At: before, Total: new(uint32)}}
			if err := a.recordBatch(ctx, b, before, false); err != nil {
				t.Fatal(err)
			}
			if err := a.pointWindow(ctx, a.db, time.Now(), "device_change", "router", "data_state_changed", 0); err != nil {
				t.Fatal(err)
			}
			now := time.Now().Add(tc.age)
			if err := a.recordBatch(ctx, controlBatch(now, false), now, false); err != nil {
				t.Fatal(err)
			}
			var state string
			var captured bool
			if err := a.db.QueryRow(`SELECT collection,EXISTS(SELECT 1 FROM diagnostic_observations WHERE kind='socket' AND sample_id=?) FROM diagnostic_windows WHERE scope='device_change'`, b[4].ID).Scan(&state, &captured); err != nil || !captured || state != tc.state {
				t.Fatalf("state=%s captured=%t: %v", state, captured, err)
			}
		})
	}
}

func TestDiagnosticBurstRoundDeadline(t *testing.T) {
	a := newTestApp(t)
	// Both local DNS transports accept traffic without replying.
	tcp, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer tcp.Close()
	a.cfg.LocalDNSAddr = tcp.Addr().String()
	udp, err := net.ListenPacket("udp4", a.cfg.LocalDNSAddr)
	if err != nil {
		t.Fatal(err)
	}
	defer udp.Close()
	c := &a.cfg.Diagnostics
	c.Extended, c.Interval, c.Duration = true, 150*time.Millisecond, 3*time.Second
	at := time.Now()
	b := controlBatch(at, false)
	b[0].Success, b[0].Severity = false, Error
	if err := a.recordBatch(t.Context(), b, at, false); err != nil {
		t.Fatal(err)
	}
	a.evidence.workers.Wait()
	var state string
	if err := a.db.QueryRow(`SELECT collection FROM diagnostic_windows WHERE id=?`, b[0].windowID).Scan(&state); err != nil || state != "incomplete" {
		t.Fatal("missed rounds reported as complete", state, err)
	}
	if a.evidence.deadlines.Load() == 0 {
		t.Fatal("timed-out rounds did not count toward missed deadlines")
	}
	var count, failed int
	if err := a.db.QueryRow(`SELECT count(*),sum(json_extract(record,'$.network_result')!='unknown' OR json_extract(record,'$.probe_control')!='collection_deadline'
		OR COALESCE(json_extract(record,'$.connect_evidence'),'unavailable')!='unavailable') FROM diagnostic_observations WHERE kind='burst'`).Scan(&count, &failed); err != nil || count == 0 || failed != 0 {
		t.Fatal("scheduler deadline counted as network evidence", err, count, failed)
	}
	// With one slot, TCP reaches its own four-second timeout. UDP only
	// gets the remainder of the five-second collection budget.
	c.Interval, c.Duration, c.Concurrency = 5*time.Second, 5*time.Second, 1
	if got := a.extendedRounds(t.Context(), &episode{scope: "local_dns", id: b[0].windowID}, a.historyGeneration.Load()); got == "completed" {
		t.Fatal("last round was truncated")
	}
	var total, genuine int
	if err := a.db.QueryRow(`SELECT count(*),sum(json_extract(record,'$.network_result')='tcp_read_timeout'
		AND json_extract(record,'$.probe_control')='completed') FROM diagnostic_observations WHERE kind='burst'`).Scan(&total, &genuine); err != nil || total != count+2 || genuine != 1 {
		t.Fatal("lost transport timeout or final probe", err, count, total, genuine)
	}
}

func TestDiagnosticBudgetAndConfig(t *testing.T) {
	t.Setenv("APP_PASSWORD", "correct-password")
	for key, value := range map[string]string{
		"DIAG_PRE_WINDOW": "310s", "DIAG_POST_WINDOW": "0", "DIAG_EXTENDED_INTERVAL": "4s",
		"DIAG_EXTENDED_CONCURRENCY": "3", "DIAG_EXTENDED_DURATION": "21s",
		"DIAG_EVIDENCE_RETENTION": "169h", "DIAG_EVIDENCE_MAX_BYTES": "67108865",
		"TCP_INFO_MODE": "force", "WAN_COUNTER_SOURCE": "not-a-plugin",
	} {
		t.Run(key, func(t *testing.T) {
			t.Setenv(key, value)
			if _, err := diagnosticAppFromEnv(t, t.TempDir()); err == nil || !strings.Contains(err.Error(), key) {
				t.Fatalf("expected %s validation, got %v", key, err)
			}
		})
	}
	a := newTestApp(t)
	ctx := t.Context()
	a.cfg.Diagnostics.MaxBytes = 65536
	now := time.Now()
	for i := range 10 {
		a.recordObservation(ctx, 0, now.Add(time.Duration(i-10)*time.Minute), 0, 0, "pair", "http", strings.Repeat("x", 8192))
	}
	var used, n int
	var latest string
	if err := a.db.QueryRow(`SELECT used,(SELECT count(*) FROM diagnostic_observations),(SELECT max(created_at) FROM diagnostic_observations) FROM diagnostic_budget`).Scan(&used, &n, &latest); err != nil || used > 65536 || n < 1 || n >= 10 || latest != dbTime(now.Add(-time.Minute)) || a.evidence.dropped.Load() != int64(10-n) {
		t.Fatal(used, n, latest, err)
	}
}

func TestDiagnosticEpisodeIsolationAndRetention(t *testing.T) {
	a := newTestApp(t)
	ctx := t.Context()
	start := time.Now().Add(-32 * 24 * time.Hour)
	bad := controlBatch(start, true)
	for i := range bad {
		bad[i].Success, bad[i].Severity = false, Error
		bad[i].NetworkResult = networkTransportError
	}
	bad = append(bad, Sample{CreatedAt: start, ProbeType: "http", Target: "http", Severity: Error, ProbeStage: stageDNS, NetworkResult: "resolution_timeout"})
	if err := a.recordBatch(ctx, bad, start, false); err != nil {
		t.Fatal(err)
	}
	for _, s := range bad {
		if s.windowID == 0 || s.windowID != bad[0].windowID {
			t.Fatal("single corroborated outage counted more than once", s.Target)
		}
	}
	for _, success := range []bool{true, false} {
		a.recordObservation(ctx, 0, start, bad[0].windowID, 0, "burst", "extra", projectSample(Sample{ProbeType: "tcp", Success: success}))
	}
	for _, delta := range []time.Duration{time.Minute, 2 * time.Minute} {
		now := start.Add(delta)
		ok := append(controlBatch(now, false), Sample{CreatedAt: now, ProbeType: "http", Target: "http", Success: true, Severity: Info})
		if err := a.recordBatch(ctx, ok, now, false); err != nil {
			t.Fatal(err)
		}
	}
	forced := controlBatch(start.Add(3*time.Minute), true)
	for _, s := range forced {
		s.details.Forced = true
	}
	if err := a.recordBatch(ctx, forced, start.Add(3*time.Minute), true); err != nil {
		t.Fatal(err)
	}
	var n int
	if err := a.db.QueryRow("SELECT count(*) FROM diagnostic_windows WHERE ended_at IS NOT NULL AND recovered_at IS NOT NULL").Scan(&n); err != nil || n != 1 {
		t.Fatal("missing recovery", err, n)
	}
	if err := cleanup(ctx, a.db, 30*24*time.Hour); err != nil {
		t.Fatal(err)
	}
	if err := a.db.QueryRow("SELECT sum(samples) FROM quarter_hour_rollups_v2 WHERE probe_type='tcp'").Scan(&n); err != nil || n != 6 {
		t.Fatal("auxiliary or forced measurements in routine rollups", err, n)
	}
	if err := a.db.QueryRow("SELECT used+(SELECT count(*) FROM diagnostic_windows) FROM diagnostic_budget").Scan(&n); err != nil || n != 0 {
		t.Fatal("unlinked evidence leaked past retention", err, n)
	}
}

func TestDiagnosticTCPConnectTimeoutStatistics(t *testing.T) {
	a := newTestApp(t)
	ctx := t.Context()
	start := time.Now().UTC().Add(-time.Minute)
	for i, s := range []Sample{tcpSample("one", Info, 10, true), tcpSample("one", Error, 4000, false)} {
		s.CreatedAt, s.ProbeStage, s.details = start.Add(time.Duration(i)*15*time.Second), stageConnect, newDetails("tcp")
		if !s.Success {
			s.NetworkResult = networkTCPConnectTimeout
		}
		if err := insertSample(ctx, a.db, s); err != nil {
			t.Fatal(err)
		}
	}
	end := start.Add(time.Minute)
	stats := periodStats(ctx, a.db, start, end)
	report := networkReport(ctx, a.db, start, end)
	if stats.TCPP95 != 10 || !strings.Contains(report, "tcp connect ms: 2 observed, 1 failed (50.00%), p50/p95/p99 10.00/10.00/10.00 (n=1)") ||
		!strings.Contains(report, "tcp total ms: 2 observed, 1 failed (50.00%), p50/p95/p99 10.00/4000.00/4000.00 (n=2)") {
		t.Errorf("inconsistent TCP statistics: %+v\n%s", stats, report)
	}
	if report := networkReport(ctx, a.db, start.Add(15*time.Second), end); !strings.Contains(report, "tcp connect ms: 1 observed, 1 failed (100.00%)\n") {
		t.Error("timeout alone produced connect percentiles", report)
	}
}

func TestDiagnosticRetainedEpisodeAndPhaseRates(t *testing.T) {
	a := newTestApp(t)
	ctx := t.Context()
	start := time.Now().UTC().Add(-32 * 24 * time.Hour)
	bad := controlBatch(start, true)
	if err := a.recordBatch(ctx, bad, start, false); err != nil {
		t.Fatal(err)
	}
	if err := openIncident(ctx, a.db, incidentSample(bad[4], "tcp_connect")); err != nil {
		t.Fatal(err)
	}
	if err := cleanup(ctx, a.db, 30*24*time.Hour); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	for _, s := range []Sample{
		{ProbeType: "aggregate", Success: true},
		{ProbeType: "http", ProbeStage: stageDNS, NetworkResult: "resolution_timeout"},
		{ProbeType: "http", ProbeStage: stageConnect, ConnectMS: 4000, NetworkResult: networkTCPConnectTimeout},
		{ProbeType: "http", ProbeStage: stageRequest, ConnectMS: 10, NetworkResult: networkResponseHeaderTimeout},
		{ProbeType: "http", ProbeStage: stageBody, ConnectMS: 12, TTFBMS: 50, StatusCode: 200, Success: true},
		{ProbeType: "http", ProbeStage: stageConnect, ProbeControl: probeCancellationTimeout},
	} {
		s.CreatedAt, s.details = now, &probeDetails{Version: 1}
		if err := insertSample(ctx, a.db, s); err != nil {
			t.Fatal(err)
		}
	}
	report := networkReport(ctx, a.db, start, now.Add(time.Minute))
	for _, want := range []string{
		"Episodes: 0 starts", "Starts without retained trigger samples: 1", "monitor failures: 1",
		"http total ms: 4 observed, 3 failed", "http connect ms: 3 observed, 1 failed (33.33%), p50/p95/p99 10.00/12.00/12.00 (n=2)",
		"http ttfb ms: 2 observed, 1 failed (50.00%)", "http response validation: 1 observed, 0 failed",
	} {
		if !strings.Contains(report, want) {
			t.Errorf("missing %q in %s", want, report)
		}
	}
}

func TestDiagnosticExportConcurrentWithCollection(t *testing.T) {
	a := newTestApp(t)
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	at := time.Now().UTC().Add(-time.Minute)
	if err := a.recordBatch(ctx, controlBatch(at, true), at, false); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 2)
	for range 2 {
		go func() {
			w := zip.NewWriter(io.Discard)
			done <- errors.Join(a.writeExport(ctx, w, at.Add(-time.Hour), at.Add(time.Hour)), w.Close())
		}()
	}
	for i := range 5 {
		a.recordObservation(ctx, 0, at.Add(time.Duration(i)*time.Second), 0, 0, "burst", "public-dns", projectSample(Sample{ProbeType: "dns"}))
	}
	for range 2 {
		if err := <-done; err != nil {
			t.Error(err)
		}
	}
	if ctx.Err() != nil || a.evidence.dropped.Load() != 0 {
		t.Fatal("exports blocked collection", ctx.Err())
	}
}

func TestDiagnosticReportingSlot(t *testing.T) {
	a := newTestApp(t)
	a.reportSlot <- struct{}{}
	for _, path := range []string{"/ui/compare?range=week", "/ui/compare?range=week&evidence=1"} {
		w := httptest.NewRecorder()
		a.compareFragment(w, httptest.NewRequest("GET", path, nil))
		if w.Code != http.StatusTooManyRequests || w.Header().Get("Retry-After") == "" {
			t.Fatalf("concurrent report admitted: %s (%d)", path, w.Code)
		}
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if err := a.writeExport(ctx, zip.NewWriter(io.Discard), time.Time{}, time.Now()); !errors.Is(err, context.Canceled) {
		t.Fatal("canceled export waited for the report slot", err)
	}
	<-a.reportSlot
	a.db.SetMaxOpenConns(1)
	for _, path := range []string{"/ui/compare?range=week", "/ui/compare?range=week&evidence=1"} {
		ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
		w := httptest.NewRecorder()
		a.compareFragment(w, httptest.NewRequestWithContext(ctx, "GET", path, nil))
		if w.Code != http.StatusOK || ctx.Err() != nil || a.db.Stats().InUse != 0 || strings.Contains(w.Body.String(), "Evidence unavailable") {
			t.Fatalf("comparison required another connection or leaked its snapshot: %s (%d)", path, w.Code)
		}
		cancel()
	}
	if err := a.db.Close(); err != nil {
		t.Fatal(err)
	}
	w := httptest.NewRecorder()
	a.compareFragment(w, httptest.NewRequest("GET", "/ui/compare", nil))
	if w.Code != http.StatusServiceUnavailable {
		t.Fatal("unavailable snapshot presented as empty periods", w.Code)
	}
}

func TestDiagnosticLargePhasePercentiles(t *testing.T) {
	var phase phaseStats
	for i := range 200000 {
		phase.measure(float64(i))
	}
	if len(phase.values) != 65536 || !strings.Contains(phase.text(), "n=200000, estimated from 65536 samples") || phase.values[32767] < 95000 || phase.values[32767] > 105000 {
		t.Fatal("large phase report did not sample the full range")
	}
}

// Run with -benchtime=1x. Accelerate the scheduler to expose brief stalls while
// a 30-day export holds a read snapshot. All inputs are synthetic, with no I/O to targets.
func BenchmarkDiagnosticFullRetentionExport(b *testing.B) {
	a := newTestApp(b)
	if err := configureMQTTStore(a.db, "site"); err != nil {
		b.Fatal(err)
	}
	_, err := a.db.Exec(`WITH RECURSIVE ticks(i) AS (SELECT 172800 UNION ALL SELECT i-1 FROM ticks WHERE i>1),
	paths(kind,target) AS (VALUES ('aggregate','internet'),('dns','pihole'),('dns','pihole-udp'),('dns','public-dns'),('doh','direct-doh'),('http','http'),('tcp','tcp:google'),('tcp','tcp:quad9'),('tcp','tcp:cloudflare'))
	INSERT INTO samples(created_at,probe_type,target,severity,success,duration_ms,connect_ms,probe_details)
	SELECT strftime('%Y-%m-%dT%H:%M:%f','now','-'||(i*15)||' seconds')||'000000Z',kind,target,'info',1,20+i%100,CASE WHEN kind IN ('tcp','http','doh') THEN 12+i%90 ELSE 0 END,
	json_object('v',1,'cycle',CAST(i AS TEXT),'transport',kind,'read_ms',2.5) FROM ticks CROSS JOIN paths`)
	if err != nil {
		b.Fatal(err)
	}
	ctx, to := b.Context(), time.Now()
	var lag, writes []float64
	b.ResetTimer()
	for range b.N {
		done := make(chan error, 1)
		go func() {
			w := zip.NewWriter(io.Discard)
			done <- errors.Join(a.writeExport(ctx, w, to.Add(-30*24*time.Hour), to), w.Close())
		}()
		tick := time.NewTicker(100 * time.Millisecond)
	collect:
		for {
			select {
			case err := <-done:
				tick.Stop()
				if err != nil {
					b.Fatal(err)
				}
				break collect
			case at := <-tick.C:
				start := time.Now()
				lag = append(lag, ms(start.Sub(at)))
				batch := append(controlBatch(start, false), tcpSample("three", Info, 15, true), Sample{ProbeType: "http", Success: true, Severity: Info})
				batch[6].CreatedAt, batch[7].CreatedAt = start, start
				if err := a.recordBatch(ctx, batch, start, false); err != nil {
					b.Fatal(err)
				}
				if err := insertSample(ctx, a.db, Sample{CreatedAt: start, ProbeType: "aggregate", Severity: Info, Success: true}); err != nil {
					b.Fatal(err)
				}
				writes = append(writes, ms(time.Since(start)))
			}
		}
	}
	b.StopTimer()
	b.ReportMetric(float64(len(lag)), "ticks")
	b.ReportMetric(percentile(lag, 95), "ms/lag-p95")
	b.ReportMetric(percentile(writes, 95), "ms/write-p95")
	b.ReportMetric(percentile(writes, 100), "ms/write-max")
}

func TestDiagnosticPairCancelledByClear(t *testing.T) {
	started := make(chan struct{})
	cancelled := make(chan struct{})
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		close(started)
		<-r.Context().Done()
		close(cancelled)
	}))
	defer server.Close()
	defer server.CloseClientConnections()
	a := newTestApp(t)
	a.cfg.Diagnostics.Pair = true
	a.cfg.HTTPURL = server.URL
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	ch := a.startComparisons(ctx, time.Now(), "before")
	select {
	case <-started:
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	if err := a.clearRecordedData(ctx); err != nil {
		t.Fatal(err)
	}
	close(ch)
	select {
	case <-cancelled:
	case <-ctx.Done():
		t.Fatal("history clear did not cancel persistent request")
	}
	a.evidence.workers.Wait()
	var count int
	if err := a.db.QueryRow("SELECT count(*) FROM diagnostic_observations").Scan(&count); err != nil || count != 0 || a.evidence.pair.client != nil {
		t.Fatal(err, count)
	}
}

func TestDiagnosticPairSurvivesFreshFailure(t *testing.T) {
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(204) }))
	// Stop accepting new connections without closing live sessions.
	ln := server.Listener
	server.Start()
	defer server.Close()
	client := smallClient("", true)
	defer client.CloseIdleConnections()
	warm := func() Sample { return measureHTTP(t.Context(), client, "http", server.URL, 512, 204) }
	first := warm()
	if !first.Success {
		t.Fatal(first)
	}
	if err := ln.Close(); err != nil {
		t.Fatal(err)
	}
	fresh := probeHTTP(t.Context(), "http", server.URL, 512)
	second := warm()
	if got := compareConnection(fresh, second, first.details.Connection); got != "fresh_connect_failed_reuse_ok_protocol_unverified" || fresh.NetworkResult != networkTCPRefused {
		t.Fatalf("%s fresh=%+v reused=%+v", got, fresh, second)
	}
}

func TestDiagnosticPairRejectsStoppedRedirect(t *testing.T) {
	var calls atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if calls.Add(1) == 1 {
			w.WriteHeader(204)
			return
		}
		http.Redirect(w, r, "/other", http.StatusFound)
	}))
	defer server.Close()
	client := smallClient("", true)
	defer client.CloseIdleConnections()
	warm := func() Sample { return measureHTTP(t.Context(), client, "http", server.URL, 512, 0) }
	first := warm()
	if err := server.Listener.Close(); err != nil {
		t.Fatal(err)
	}
	fresh, second := probeHTTP(t.Context(), "http", server.URL, 512), warm()
	got := compareConnection(fresh, second, first.details.Connection)
	if fresh.ProbeStage != stageConnect || second.StatusCode != 302 || second.details.Redirects != 1 || calls.Load() != 2 || got != "unmatched" {
		t.Fatalf("stopped redirect counted as successful reuse: %s, %+v", got, second.details)
	}
}

func TestDiagnosticPairFreshSurvivesReuseFailure(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Close {
			w.WriteHeader(204)
			return
		}
		// The initial response leaves the connection open. Only its next request stalls.
		if r.URL.Path == "/" {
			w.WriteHeader(204)
			return
		}
		<-r.Context().Done()
	}))
	defer server.Close()
	client := smallClient("", true)
	defer client.CloseIdleConnections()
	client.Transport.(*http.Transport).ResponseHeaderTimeout = 250 * time.Millisecond
	first := measureHTTP(t.Context(), client, "http", server.URL, 512, 204)
	fresh := probeHTTP(t.Context(), "http", server.URL+"/probe", 512)
	second := measureHTTP(t.Context(), client, "http", server.URL+"/probe", 512, 204)
	if got := compareConnection(fresh, second, first.details.Connection); got != "reuse_failed_fresh_ok_protocol_unverified" || second.NetworkResult != networkResponseHeaderTimeout {
		t.Fatalf("%s fresh=%+v reused=%+v", got, fresh, second)
	}
}

func TestDiagnosticPairResponseHeaderLimit(t *testing.T) {
	var calls atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if calls.Add(1) > 1 {
			w.Header().Set("X-Large", strings.Repeat("x", 9000))
		}
		w.WriteHeader(204)
	}))
	defer server.Close()
	client := smallClient("", true)
	defer client.CloseIdleConnections()
	warm := func() Sample { return measureHTTP(t.Context(), client, "http", server.URL, 512, 204) }
	first := warm()
	fresh := probeHTTP(t.Context(), "http", server.URL, 512)
	second := warm()
	if !first.Success || !fresh.Success || second.Success || second.details.Reused == nil || !*second.details.Reused || second.details.Connection != first.details.Connection {
		t.Fatalf("expected a rejected response on the original connection: %+v", second)
	}
	if got := compareConnection(fresh, second, first.details.Connection); got != "unmatched" || !second.details.Capped || second.ProbeControl != probeHeaderLimit || confirmedNetworkFailure(second) {
		t.Fatalf("local header limit reported as %s, capped=%t, control=%s, network=%s", got, second.details.Capped, second.ProbeControl, second.NetworkResult)
	}
}

func TestDiagnosticPairUnequalDeadlines(t *testing.T) {
	fresh := Sample{ProbeType: "http", Success: true, StatusCode: 204,
		details: &probeDetails{Peer: "192.0.2.1:443", Family: 4, Reused: new(false), Protocol: "HTTP/1.1"}}
	warm := Sample{CreatedAt: time.Now(), ProbeType: "http", NetworkResult: networkResponseHeaderTimeout, DurationMS: 5001,
		details: &probeDetails{Peer: fresh.details.Peer, Family: 4, Reused: new(true), Connection: "existing"}}
	for _, tc := range []struct {
		skew time.Duration
		ms   float64
		want string
	}{
		{0, 4999, "reuse_failed_fresh_ok_protocol_unverified"},
		{0, 5000, "unmatched"},
		{200 * time.Millisecond, 4900, "unmatched"},
		{-200 * time.Millisecond, 5100, "unmatched"},
		{0, 6000, "unmatched"},
	} {
		fresh.CreatedAt = warm.CreatedAt.Add(tc.skew)
		fresh.DurationMS = tc.ms
		if got := compareConnection(fresh, warm, "existing"); got != tc.want {
			t.Errorf("fresh response after %.0f ms (skew %s): got %s, want %s", tc.ms, tc.skew, got, tc.want)
		}
	}
	warm.details.Protocol, warm.StatusCode, warm.NetworkResult = fresh.details.Protocol, 204, networkResponseReadTimeout
	if got := compareConnection(fresh, warm, "existing"); got != "unmatched" {
		t.Error("unequal body deadlines", got)
	}
}

func TestDiagnosticPairLifetimeAndResponseCap(t *testing.T) {
	var calls atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if calls.Add(1) == 3 {
			_, _ = io.WriteString(w, strings.Repeat("x", 513))
			return
		}
		w.WriteHeader(204)
	}))
	defer server.Close()
	a := newTestApp(t)
	a.cfg.Diagnostics.Pair, a.cfg.HTTPURL, a.cfg.HTTPExpectedStatus = true, server.URL, 0
	start := time.Now()
	var previous string
	for _, elapsed := range []time.Duration{0, 10 * time.Minute, 11 * time.Minute} {
		ch := a.startComparisons(t.Context(), start.Add(elapsed), "test")
		if ch == nil {
			t.Fatal("comparison skipped", elapsed)
		}
		close(ch)
		a.evidence.workers.Wait()
		if elapsed == 10*time.Minute && a.evidence.pair.previous == previous {
			t.Fatal("socket survived maximum lifetime")
		}
		previous = a.evidence.pair.previous
	}
	if a.startComparisons(t.Context(), start.Add(12*time.Minute), "test") != nil || calls.Load() != 3 {
		t.Fatal("oversized response did not trigger backoff")
	}
}

func TestDiagnosticPairRetryAndBackoff(t *testing.T) {
	var calls atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		switch calls.Add(1) {
		case 2:
			conn, _, err := w.(http.Hijacker).Hijack()
			if err != nil {
				t.Error(err)
				return
			}
			conn.Close()
		case 3:
			w.Header().Set("Connection", "close")
			w.WriteHeader(204)
		case 4:
			w.WriteHeader(503)
		default:
			w.WriteHeader(204)
		}
	}))
	defer server.Close()
	a := newTestApp(t)
	a.cfg.Diagnostics.Pair = true
	a.cfg.HTTPURL = server.URL
	now := time.Now()
	for i, want := range []string{"warm_up", "retried", "reconnected"} {
		ch := a.startComparisons(t.Context(), now.Add(time.Duration(i)*30*time.Second), "a")
		if ch == nil {
			t.Fatal("missing scheduled comparison")
		}
		ch <- Sample{CreatedAt: now, ProbeType: "http", Success: true, details: newDetails("http")}
		close(ch)
		a.evidence.workers.Wait()
		var got string
		if err := a.db.QueryRow(`SELECT json_extract(record,'$.comparison') FROM diagnostic_observations ORDER BY id DESC LIMIT 1`).Scan(&got); err != nil || got != want {
			t.Fatal(got, want, err)
		}
	}
	if a.startComparisons(t.Context(), now.Add(90*time.Second), "b") != nil || calls.Load() != 4 {
		t.Fatal("failed endpoint did not back off")
	}
}

func TestDiagnosticPair(t *testing.T) {
	var calls atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if calls.Add(1) == 4 {
			w.Header().Set("Connection", "close")
		}
		w.Header().Set("Vary", "Accept-Encoding")
		_, _ = io.WriteString(w, "encoding="+r.Header.Get("Accept-Encoding"))
	}))
	defer server.Close()
	client := smallClient("", true)
	defer client.CloseIdleConnections()
	warm := func() Sample { return measureHTTP(t.Context(), client, "http", server.URL, 512, 200) }
	first := warm()
	fresh := probeHTTP(t.Context(), "http", server.URL, 512)
	second := warm()
	if compareConnection(fresh, first, "") != "warm_up" || compareConnection(fresh, second, first.details.Connection) != "comparable_reuse" || second.details.IdleMS == nil || second.ConnectMS != 0 {
		t.Fatalf("reuse %+v %+v", first.details, second.details)
	}
	fresh.bodyHash[0] ^= 1
	if compareConnection(fresh, second, first.details.Connection) != "unmatched" {
		t.Fatal("different response treated as equivalent")
	}
	fresh.Success, fresh.ProbeStage, fresh.details.Protocol = false, stageConnect, ""
	if got := compareConnection(fresh, second, first.details.Connection); got != "fresh_connect_failed_reuse_ok_protocol_unverified" {
		t.Fatal(got)
	}
	closed := warm()
	replaced := warm()
	if got := compareConnection(fresh, replaced, closed.details.Connection); got != "reconnected" {
		t.Fatal(got)
	}
}

func TestDiagnosticMQTTFixture(t *testing.T) {
	a := newTestApp(t)
	ctx := t.Context()
	at := time.Now().UTC()
	a.cfg.Plugins = []*devicePlugin{{ID: "north", PushTokenEnv: "TELEMETRY"}}
	c := &a.cfg.Diagnostics
	c.MQTT, c.PublicTCP, c.WANSource = true, true, "north"
	b := controlBatch(at, false)
	third := tcpSample("three", Warning, 1000, true)
	third.CreatedAt, third.details = at, &probeDetails{Version: 1, Cycle: b[4].details.Cycle, Transport: "tcp"}
	if err := a.recordBatch(ctx, append(b, third), at, false); err != nil {
		t.Fatal(err)
	}
	s := Sample{CreatedAt: at, Target: "public-tcp", ProbeType: "dns", DurationMS: 42, DNSMS: 42, Success: true, Severity: Info, NetworkResult: networkSuccess, ProbeControl: probeCompleted, ProbeStage: stageValidate, details: &probeDetails{Version: 1, Transport: "tcp", DNSRCode: new(3), AnswerCount: new(0), Peer: "192.0.2.1:53", Attempt: "private"}}
	a.recordObservation(ctx, 0, at, 0, 0, "public-tcp", "public-tcp", projectSample(s))
	a.recordObservation(ctx, 0, at, 0, 0, "wan", "north", radioObservation{Rates: &wanRates{TX: 1.5, Seconds: 30, Point: "modem"}})
	states, err := a.collectMQTT(ctx, &mqttWindow{})
	if err != nil {
		t.Fatal(err)
	}
	fixture, err := os.ReadFile("testdata/diagnostics_v1.json")
	if err != nil {
		t.Fatal(err)
	}
	var want, got map[string]any
	if err = json.Unmarshal(fixture, &want); err != nil {
		t.Fatal(err)
	}
	out := map[string]any{}
	for topic := range want {
		fields, ok := states[topic].(telemetryFields)
		if !ok || fields["observed_at"] != at {
			t.Fatal(topic, fields)
		}
		fields["observed_at"] = "2026-01-01T00:00:00Z"
		out[topic] = fields
	}
	raw, err := json.Marshal(out)
	if err != nil || json.Unmarshal(raw, &got) != nil || !reflect.DeepEqual(got, want) {
		t.Fatalf("publisher contract: %s (%v)", raw, err)
	}
	third.details.ConnectRetries = nil
	if _, ok := mqttTCPBatch([]Sample{third})["confirmed_attempts"]; ok {
		t.Fatal("fabricated zero with no coverage")
	}
	a.cfg.Plugins[0].Managed = true
	a.cfg.Plugins[0].Scripts = map[string]string{"read_modem_state": "status"}
	states, err = a.collectMQTT(ctx, &mqttWindow{})
	if err != nil {
		t.Fatal(err)
	}
	if fields := states["state/plugins/north/wan"].(telemetryFields); fields["freshness_s"] != 60 {
		t.Fatal("managed status requires shorter WAN lifetime", fields)
	}
	c.PublicTCP, c.MQTT = false, false
	states, err = a.collectMQTT(ctx, &mqttWindow{})
	if err != nil {
		t.Fatal(err)
	}
	for topic := range want {
		if _, ok := states[topic]; ok {
			t.Fatal("disabled", topic)
		}
	}
}

func TestDiagnosticMQTTTCPFreshness(t *testing.T) {
	a := newTestApp(t)
	ctx := t.Context()
	at := time.Now().UTC().Add(-50 * time.Second)
	controls := controlBatch(at, false)[4:]
	controls[0].CreatedAt = at.Add(-time.Millisecond)
	missing := Sample{CreatedAt: at.Add(10 * time.Second), ProbeType: "tcp", Target: "tcp:three",
		ProbeControl: probeCancellationTimeout, NetworkResult: networkUnknown,
		details: &probeDetails{Version: 1, Cycle: controls[0].details.Cycle}}
	if err := a.recordBatch(ctx, append(controls, missing), missing.CreatedAt, false); err != nil {
		t.Fatal(err)
	}
	if f := a.mqttTCP(ctx); f["observed_at"] != at || f["state"] != "stale" || f["attempts"] != 2 {
		t.Error("late cancellation refreshed older TCP measurements", f)
	}
	missing.CreatedAt = at.Add(25 * time.Second)
	missing.details.Cycle = dbTime(missing.CreatedAt)
	if err := insertSample(ctx, a.db, missing); err != nil {
		t.Fatal(err)
	}
	if f := a.mqttTCP(ctx); f["state"] != "unavailable" || f["attempts"] != nil {
		t.Error("unmeasured batch reused earlier TCP measurements", f)
	}
}

func TestDiagnosticMQTTInventoryLimit(t *testing.T) {
	a := newTestApp(t)
	if err := configureMQTTStore(a.db, "test"); err != nil {
		t.Fatal(err)
	}
	if _, err := a.db.Exec(`INSERT INTO mqtt_retained VALUES('test','state/previous')`); err != nil {
		t.Fatal(err)
	}
	a.cfg.Diagnostics.MQTT = true
	for i := range 170 {
		a.cfg.Plugins = append(a.cfg.Plugins, &devicePlugin{ID: fmt.Sprintf("p%d", i), PushTokenEnv: "TELEMETRY"})
	}
	// Each push source advertises two state topics and one event. Reject the
	// combined inventory before contacting the broker or pruning retained state.
	err := a.syncMQTT(t.Context(), nil, "test", map[string][]byte{}, &mqttWindow{})
	if err == nil || !strings.Contains(err.Error(), "inventory exceeds") {
		t.Fatal(err)
	}
	var n int
	if err := a.db.QueryRow(`SELECT COUNT(*) FROM mqtt_retained WHERE topic='state/previous'`).Scan(&n); err != nil || n != 1 {
		t.Fatal("retained inventory lost", err, n)
	}
}
