package app

import (
	"context"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"net/http/httptrace"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestRetryRequiresMeasuredTCPConnect(t *testing.T) {
	for _, kind := range []string{"aggregate", "nic", "icmp-burst", "dns", "http", "doh", "tcp"} {
		s := Sample{ProbeType: kind, DurationMS: 4000, TLSMS: 1000, TTFBMS: 1000}
		if kind == "aggregate" || kind == "nic" || kind == "icmp-burst" {
			s.ConnectMS = 1000
		}
		if strings.Contains(formatIncidentTimeline([]Sample{s}, nil, nil)[0], "retransmission") {
			t.Fatalf("false retry: %s", kind)
		}
	}
	d := classify(Snapshot{Samples: append(healthyDNS(), tcpSample("a", Warning, 1000, true), tcpSample("b", Warning, 2000, true))})
	if d.Classification != "tcp_connect_establishment" || d.Severity != Error || strings.Contains(d.Summary, "gateway look healthy") {
		t.Fatal(d)
	}
	s := Sample{ProbeType: "http", ConnectMS: 1000, details: &probeDetails{Version: 1, Reused: new(true)}}
	if s.connectEvidence() != retryUnknown {
		t.Fatal("prior dial attributed to a reused connection")
	}
	s.details.Reused, s.NetworkResult = nil, networkUnknown
	if s.connectEvidence() != retryUnknown {
		t.Fatal("missing outcome marked as retry")
	}
}

func TestFailedTCPConnectCanonicalPeer(t *testing.T) {
	for _, tc := range []struct {
		dial, peer string
		family     int
	}{
		{"[2001:0DB8:0:0:0:0:0:1]:443", "[2001:db8::1]:443", 6},
		{"[::ffff:192.0.2.1]:443", "192.0.2.1:443", 4},
	} {
		trace := newPhaseTrace(time.Now())
		trace.stage, trace.dialPeer = stageConnect, tc.dial
		trace.connections.attempts = []connectAttempt{{Peer: tc.peer, MS: 1000, Result: networkTCPConnectTimeout}}
		s := Sample{ProbeType: "tcp", NetworkResult: networkTCPConnectTimeout, details: newDetails("tcp")}
		trace.apply(&s)
		trace.finishSocket(&s)
		if s.details.Peer != tc.peer || s.details.Family != tc.family || s.ConnectMS != 1000 || s.connectEvidence() != retrySuspected {
			t.Errorf("%s: peer %s, family %d, connect %g ms, evidence %s", tc.dial, s.details.Peer, s.details.Family, s.ConnectMS, s.connectEvidence())
		}
	}
}

func TestSlowResolutionIsNotSlowEstablishment(t *testing.T) {
	a := newTestApp(t)
	b := controlBatch(time.Now(), false)
	s := &b[4]
	s.Severity, s.DurationMS, s.details.ResolveMS = Warning, 1012, new(1000.0)
	if d := classify(Snapshot{Samples: b}); d.Classification != "unknown" || !strings.Contains(d.Summary, "resolution") {
		t.Fatal("fast handshake blamed for slow DNS", d)
	}
	b[5].Severity, b[5].ConnectMS, b[5].DurationMS = Warning, 1000, 1000
	b = append(b, Sample{ProbeType: "http", ProbeStage: stageConnect, Severity: Error, NetworkResult: networkTCPRefused})
	d := classify(Snapshot{Samples: b})
	if d.Classification != "destination_or_route_specific" || !strings.Contains(strings.Join(d.Evidence, " "), "tcp:two") {
		t.Fatal("slow lookup hid the affected destination", d)
	}
	if groups, _ := a.episodeGroups(b); len(groups["http"]) != 1 {
		t.Fatal("slow lookup counted as independent TCP corroboration")
	}
	// Slow resolution can coincide with a sustained deviation in the measured connect.
	b[4].ConnectMS, b[4].DurationMS, b[4].details.DeviationP95MS = 150, 1150, 20
	if d := classify(Snapshot{Samples: b}); d.Classification != "tcp_connect_establishment" {
		t.Fatal("slow lookup hid a sustained TCP deviation", d)
	}
	if groups, _ := a.episodeGroups(b); len(groups["tcp"]) != 3 {
		t.Fatal("HTTP connect failure lost independent TCP corroboration")
	}
}

func TestDiagnosticSharedTCPPartialRecovery(t *testing.T) {
	a := newTestApp(t)
	a.baseline = &Baseline{TCPP95: 20, ComputedAt: time.Now()}
	start := time.Now().Add(-2 * time.Minute)
	batch := func(i int, one, two float64) []Sample {
		t.Helper()
		at := start.Add(time.Duration(i) * 15 * time.Second)
		b := controlBatch(at, false)
		for j, ms := range []float64{one, two} {
			s := &b[4+j]
			s.ConnectMS, s.DurationMS = ms, ms
			s.Severity, _ = classifyLatency(ms, "TCP dial")
		}
		if err := a.recordBatch(t.Context(), b, at, false); err != nil {
			t.Fatal(err)
		}
		return b
	}
	batch(0, 300, 150)
	first := batch(1, 300, 150)
	id := first[4].windowID
	if id == 0 || first[5].windowID != id {
		t.Fatal("expected a shared TCP window")
	}
	partial := batch(2, 300, 20)
	a.baseline = &Baseline{TCPP95: 40, ComputedAt: time.Now()}
	next := batch(3, 300, 150)
	d := classify(Snapshot{Samples: next})
	if next[5].windowID != 0 || next[5].sustainedTCPDeviation() || d.Classification != "destination_or_route_specific" {
		t.Error("one elevated reading after recovery counted as sustained", next[5].windowID, d)
	}
	again := batch(4, 300, 150)
	if again[4].windowID != id || again[4].details.DeviationP95MS != 20 ||
		again[5].windowID == 0 || again[5].windowID == id || again[5].details.DeviationP95MS != 40 {
		t.Error("continuing and recurring deviations must use their own windows and baselines")
	}
	last := batch(5, 20, 150)
	var two, recovered string
	if err := a.db.QueryRow(`SELECT json_extract(finding,'$.control_recovered_at."tcp:two"'),recovered_at
		FROM diagnostic_windows WHERE id=?`, id).Scan(&two, &recovered); err != nil ||
		two != dbTime(partial[5].CreatedAt) || recovered != dbTime(last[4].CreatedAt) {
		t.Error("recurrence delayed original recovery", two, recovered, err)
	}
}

func TestDiagnosticTCPRecoveryDuringSlowDial(t *testing.T) {
	a := newTestApp(t)
	a.baseline = &Baseline{TCPP95: 20, ComputedAt: time.Now()}
	start := time.Now().Add(-2 * time.Minute)
	batch := func(i int, connect, resolve float64) []Sample {
		t.Helper()
		at := start.Add(time.Duration(i) * 15 * time.Second)
		b := controlBatch(at, false)
		s := &b[4]
		s.ConnectMS, s.DurationMS, s.details.ResolveMS = connect, connect+resolve, &resolve
		s.Severity, _ = classifyLatency(s.DurationMS, "TCP dial")
		if err := a.recordBatch(t.Context(), b, at, false); err != nil {
			t.Fatal(err)
		}
		return b
	}
	batch(0, 150, 0)
	first := batch(1, 150, 0)[4]
	slow := batch(2, 20, 1000)
	dial := slow[4]
	var failure, recovery string
	if err := a.db.QueryRow(`SELECT last_failure,recovered_at FROM diagnostic_windows WHERE id=?`, first.windowID).Scan(&failure, &recovery); err != nil ||
		failure != dbTime(first.CreatedAt) || recovery != dbTime(dial.CreatedAt) {
		t.Error("slow resolution prolonged TCP degradation", failure, recovery, err)
	}
	aggregate, issues, _ := a.diagnoseSamples(slow)
	if !aggregate.Success || len(issues) != 1 || issues[0].Target != "destination_or_route_specific" || issues[0].windowID != dial.windowID {
		t.Fatal("lost whole-dial alert or evidence", aggregate, issues)
	}
	next := batch(3, 150, 0)[4]
	if next.windowID != 0 || next.sustainedTCPDeviation() {
		t.Error("slow resolution kept the previous deviation active")
	}
	var scope, observation string
	if err := a.db.QueryRow(`SELECT scope,json_extract(finding,'$.observation'),recovered_at FROM diagnostic_windows WHERE id=?`,
		dial.windowID).Scan(&scope, &observation, &recovery); err != nil || scope != "tcp_dial" ||
		!strings.Contains(observation, "resolution") || recovery != dbTime(next.CreatedAt) {
		t.Error("slow dial must retain independent evidence and recovery", scope, observation, recovery, err)
	}
	again := batch(4, 150, 1000)[4]
	if !again.sustainedTCPDeviation() || again.windowID == 0 || again.windowID == first.windowID {
		t.Fatal("slow resolution hid a new sustained deviation")
	}
	// Failed resolution never reached TCP. It proves neither failure nor recovery there.
	at := start.Add(75 * time.Second)
	missing := controlBatch(at, false)
	missing[4] = Sample{CreatedAt: at, ProbeType: "tcp", Target: again.Target, Severity: Error,
		ProbeStage: stageDNS, NetworkResult: "resolution_timeout", DurationMS: 4000, details: newDetails("tcp")}
	if err := a.recordBatch(t.Context(), missing, at, false); err != nil {
		t.Fatal(err)
	}
	if err := a.db.QueryRow(`SELECT last_failure FROM diagnostic_windows WHERE id=? AND recovered_at IS NULL`,
		again.windowID).Scan(&failure); err != nil || failure != dbTime(again.CreatedAt) || missing[4].windowID == 0 || missing[4].windowID == again.windowID {
		t.Error("failed resolution changed the TCP window", failure, err)
	}
}

func TestLegacyAlertRoutingIsIndependentOfTCPDiagnosis(t *testing.T) {
	for _, tc := range []struct {
		name, finding string
	}{
		{"shared_ip", "destination_or_route_specific"},
		{"slow_resolution", "unknown"},
		{"zero_retries", "tcp_connect_establishment"},
		{"timing_only", "tcp_connect_establishment"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a := newTestApp(t)
			b := controlBatch(time.Now(), true)
			for i := 4; i <= 5; i++ {
				b[i].details.ConnectRetries = new(uint32(0))
				switch tc.name {
				case "shared_ip":
					b[i].details.setPeer("192.0.2.1:443")
				case "slow_resolution":
					b[i].ConnectMS, b[i].details.ResolveMS = 2, new(1000.0)
				case "timing_only":
					b[i].details.ConnectRetries = nil
				}
			}
			good := tcpSample("third", Info, 10, true)
			good.details = &probeDetails{Version: 1, Peer: "192.0.2.3:443"}
			_, issues, seen := a.diagnoseSamples(append(b, good))
			if len(issues) != 1 || issues[0].diagnosis == nil || issues[0].diagnosis.Classification != tc.finding {
				t.Fatalf("diagnosis changed: %+v", issues)
			}
			s := issues[0]
			for range 2 {
				a.updateIncidents(t.Context(), issues, seen)
			}
			active, err := activeIncidents(t.Context(), a.db)
			if err != nil || len(active) != 1 || mailKey(active[0]) != "wan_or_isp_packet_loss" || !wantsModemEvidence(s) {
				t.Fatalf("lost legacy mail key: %s (%s)", s.Target, s.Severity)
			}
			if strings.Contains(s.Message, "packet loss") || tc.name != "timing_only" && strings.Contains(s.Message, "retransmission") {
				t.Fatal("alert policy leaked into diagnosis", s.Message)
			}
		})
	}
	a := newTestApp(t)
	b := controlBatch(time.Now(), false)
	b[4].Severity, b[4].ConnectMS, b[4].DurationMS = Warning, 1000, 1000
	_, issues, _ := a.diagnoseSamples(b)
	if len(issues) != 1 || issues[0].Target != "destination_or_route_specific" || issues[0].Severity != Warning {
		t.Fatalf("single control promoted to WAN error: %+v", issues)
	}
}

func TestLegacyAlertEligibilityThroughPersistence(t *testing.T) {
	for _, tc := range []struct {
		name, category, diagnosis, mail string
		severity                        Severity
	}{
		{"split_dial", "tcp_connect_establishment", "tcp_connect_establishment", "", Warning},
		{"shared_peer_loss", "destination_or_route_specific", "wan_or_isp_packet_loss", "", Error},
		{"http_fallback", "internet_connectivity", "unknown", "wan_or_isp_packet_loss", Error},
		{"fast_tls_failure", "http_or_server", "tls_or_remote_service", "", Error},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a := newTestApp(t)
			ctx := t.Context()
			b := controlBatch(time.Now(), false)
			switch tc.name {
			case "split_dial":
				for i := 4; i <= 5; i++ {
					b[i].Severity, b[i].DurationMS, b[i].ConnectMS = Warning, 1400, 1000
					b[i].details.ResolveMS, b[i].details.ConnectRetries = new(400.0), nil
				}
			case "shared_peer_loss":
				b[4].Success, b[4].Severity, b[4].NetworkResult = false, Error, networkTCPRefused
				b[5].details.setPeer("192.0.2.4:8443")
				b = append(b, burst("gateway", 0), burst("internet", 30))
			case "http_fallback":
				b = append(b, burst("internet", 30), Sample{ProbeType: "http", Severity: Error, ProbeStage: stageConnect, NetworkResult: networkTCPRefused, connectFailed: true})
			case "fast_tls_failure":
				b = append(b, Sample{ProbeType: "http", Severity: Error, ProbeStage: stageTLS, ConnectMS: 20, TLSMS: 30, NetworkResult: networkTransportError})
			}
			aggregate, issues, seen := a.diagnoseSamples(b)
			if len(issues) != 1 || issues[0].Target != tc.category || aggregate.Severity != tc.severity || wantsModemEvidence(issues[0]) != (tc.mail != "") {
				t.Fatalf("alert or modem eligibility changed: %+v", issues)
			}
			for cycle := range 3 {
				a.updateIncidents(ctx, issues, seen)
				if cycle == 0 {
					continue
				}
				active, err := activeIncidents(ctx, a.db)
				if err != nil || len(active) != 1 || active[0].Category != tc.category || active[0].Severity != tc.severity {
					t.Fatal("wrong persisted alert", active, err)
				}
				doc := parseEvidenceDoc(active[0].Evidence)
				if doc.Classification != tc.diagnosis || doc.AlertClass == "" {
					t.Fatal("diagnosis or routing missing", doc)
				}
				mail := collectMailIssues(active)
				if _, ok := mail[tc.mail]; tc.mail == "" && len(mail) != 0 || tc.mail != "" && !ok {
					t.Fatal("unexpected mail eligibility", mail)
				}
			}
		})
	}
}

func TestLegacyAlertDNSFallback(t *testing.T) {
	a := newTestApp(t)
	b := controlBatch(time.Now(), false)
	for _, i := range []int{2, 3} {
		b[i].Success, b[i].Severity = false, Error
	}
	b[4].Severity, b[4].DurationMS, b[4].ConnectMS = Warning, 400, 400
	_, issues, seen := a.diagnoseSamples(b)
	for range 2 {
		a.updateIncidents(t.Context(), issues, seen)
	}
	active, err := activeIncidents(t.Context(), a.db)
	if err != nil {
		t.Fatal(err)
	}
	mail := collectMailIssues(active)
	if _, ok := mail["dns_resolution_failure"]; !ok || len(mail) != 1 {
		t.Fatal("lost DNS alert routing", mail)
	}
	for _, issue := range issues {
		if issue.Target == "tcp_connect" && wantsModemEvidence(issue) {
			return
		}
	}
	t.Fatal("DNS alert no longer requests modem evidence")
}

func TestLegacyAlertAfterRedirectDNSFailure(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "http://redirect.invalid/", http.StatusFound)
	}))
	defer server.Close()
	tr := probeTransport("")
	dial := tr.DialContext
	tr.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
		if addr == server.Listener.Addr().String() {
			// A loopback connect can round to zero on coarse system clocks.
			ctx = httptrace.WithClientTrace(ctx, &httptrace.ClientTrace{
				ConnectDone: func(string, string, error) { time.Sleep(3 * time.Millisecond) },
			})
			return dial(ctx, network, addr)
		}
		trace := httptrace.ContextClientTrace(ctx)
		err := &net.DNSError{Name: "redirect.invalid", Err: "no such host", IsNotFound: true}
		trace.DNSStart(httptrace.DNSStartInfo{Host: err.Name})
		trace.DNSDone(httptrace.DNSDoneInfo{Err: err})
		return nil, err
	}
	s := measureHTTP(t.Context(), &http.Client{Transport: tr}, "http", server.URL, 512, 204)
	if s.Success || s.ProbeStage != stageDNS || s.details.Redirects != 1 || s.ConnectMS != 0 || s.TTFBMS != 0 {
		t.Fatal("prior hop leaked into the failed lookup", s, s.details)
	}
	a := newTestApp(t)
	b := append(controlBatch(time.Now(), true), s)
	_, issues, seen := a.diagnoseSamples(b)
	if len(issues) != 2 || issues[1].ConnectMS != 0 || issues[1].diagnosis.Classification != "tcp_connect_establishment" {
		t.Fatal("wrong final-attempt evidence", issues)
	}
	for _, issue := range issues {
		if issue.Target != "http_or_server" || wantsModemEvidence(issue) {
			t.Fatalf("redirect changed routing: %s (%s), timings=%+v connect failure=%t", issue.Target, issue.alertClass, s.alertHTTP, s.connectFailed)
		}
	}
	for range 2 {
		a.updateIncidents(t.Context(), issues, seen)
	}
	active, err := activeIncidents(t.Context(), a.db)
	if err != nil || len(active) != 1 || len(collectMailIssues(active)) != 0 {
		t.Fatal("redirect enabled WAN mail", active, err)
	}
}

func TestDiagnosticRedirectRecovery(t *testing.T) {
	a := newTestApp(t)
	ctx := t.Context()
	var cycle atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Host == "first.invalid":
			http.Redirect(w, r, "http://final.invalid/", http.StatusFound)
		case r.Host == "final.invalid":
			w.WriteHeader(204)
		case cycle.Load() == 1:
			w.WriteHeader(503)
		case cycle.Load() == 2:
			http.Redirect(w, r, "http://other.invalid/", http.StatusFound)
		default:
			http.Redirect(w, r, "http://first.invalid/?private=hidden", http.StatusFound)
		}
	}))
	defer server.Close()
	a.cfg.HTTPURL = server.URL
	tr := probeTransport("")
	dial := tr.DialContext
	tr.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
		if addr != server.Listener.Addr().String() {
			trace := httptrace.ContextClientTrace(ctx)
			trace.DNSStart(httptrace.DNSStartInfo{Host: hostOnly(addr)})
			if cycle.Load() < 4 {
				err := &net.DNSError{Name: hostOnly(addr), Err: "no such host", IsNotFound: true}
				trace.DNSDone(httptrace.DNSDoneInfo{Err: err})
				return nil, err
			}
			trace.DNSDone(httptrace.DNSDoneInfo{Addrs: []net.IPAddr{{IP: net.IPv4(127, 0, 0, 1)}}})
		}
		return dial(ctx, network, server.Listener.Addr().String())
	}
	var id int64
	for i := range 5 {
		cycle.Store(int32(i))
		s := measureHTTP(ctx, &http.Client{Transport: tr}, "http", server.URL, 512, 204)
		if i == 1 && s.StatusCode != 503 || i == 4 && !s.Success || i != 1 && i != 4 && s.ProbeStage != stageDNS {
			t.Fatalf("unexpected probe at cycle %d: %+v", i, s)
		}
		b := append(controlBatch(s.CreatedAt, false), s)
		if err := a.recordBatch(ctx, b, s.CreatedAt, false); err != nil {
			t.Fatal(err)
		}
		if i == 0 {
			id = b[6].windowID
			a.evidence.stop()
			if err := a.initDiagnostics(); err != nil {
				t.Fatal(err)
			}
		}
		if i == 2 && b[6].windowID == id || i == 3 && b[6].windowID != id {
			t.Errorf("cycle %d associated the wrong redirect destination: %d / %d", i, id, b[6].windowID)
		}
		var recovered, finding string
		if err := a.db.QueryRow(`SELECT COALESCE(recovered_at,''),finding FROM diagnostic_windows WHERE id=?`, id).Scan(&recovered, &finding); err != nil {
			t.Fatal(err)
		}
		if i < 4 && recovered != "" || i == 4 && recovered != dbTime(s.CreatedAt) {
			t.Errorf("cycle %d: incorrect redirect recovery %q", i, recovered)
		}
		if strings.Contains(finding, "first.invalid") || strings.Contains(finding, "hidden") {
			t.Fatal("stored raw redirect target")
		}
	}
}

func TestDiagnosticRedirectRecoveryRequiresMatchingAuthority(t *testing.T) {
	for _, stage := range []string{stageConnect, stageTLS, "status"} {
		t.Run(stage, func(t *testing.T) {
			a := newTestApp(t)
			start := time.Now().Add(-time.Minute)
			var id int64
			for i, hop := range []string{"affected", "different", "affected"} {
				at := start.Add(time.Duration(i) * 15 * time.Second)
				web := Sample{CreatedAt: at, ProbeType: "http", Severity: Info, Success: true, StatusCode: 204,
					ProbeStage: stageBody, ConnectMS: 15, TLSMS: 30, details: &probeDetails{Redirects: 1, RedirectHop: hop}}
				if i == 0 {
					web.Severity, web.Success, web.ProbeStage, web.StatusCode = Error, false, stage, 0
					switch stage {
					case stageConnect:
						web.TLSMS, web.NetworkResult = 0, networkTCPRefused
					case stageTLS:
						web.NetworkResult = networkTransportError
					case "status":
						web.StatusCode, web.NetworkResult = 503, networkHTTPStatusError
					}
				}
				b := append(controlBatch(at, false), web)
				if err := a.recordBatch(t.Context(), b, at, false); err != nil {
					t.Fatal(err)
				}
				if i == 0 {
					id = b[6].windowID
				}
			}
			var recovered string
			if err := a.db.QueryRow(`SELECT recovered_at FROM diagnostic_windows WHERE id=?`, id).Scan(&recovered); err != nil || recovered != dbTime(start.Add(30*time.Second)) {
				t.Fatal("expected recovery only on the affected redirect", recovered, err)
			}
		})
	}
}

func TestDiagnosticSharedRedirectReleasesControls(t *testing.T) {
	for _, path := range []string{"tcp", "local_dns"} {
		t.Run(path, func(t *testing.T) {
			a := newTestApp(t)
			a.cfg.TCPControls = []TCPControl{{"one", "192.0.2.4:443"}, {"two", "192.0.2.5:443"}}
			a.cfg.HTTPDNSAddr = a.cfg.LocalDNSAddr
			start := time.Now().Add(-2 * time.Minute)
			control := 4
			if path == "local_dns" {
				control = 0
			}
			batch := func(i int, bad bool, hop string) []Sample {
				t.Helper()
				at := start.Add(time.Duration(i) * 15 * time.Second)
				b := controlBatch(at, bad && path == "tcp")
				if bad && path == "local_dns" {
					for j := range 2 {
						b[j].Success, b[j].Severity, b[j].NetworkResult = false, Error, networkTransportError
					}
				}
				web := Sample{CreatedAt: at, ProbeType: "http", Severity: Info, Success: true, ProbeStage: stageBody,
					StatusCode: 204, ConnectMS: 10, details: &probeDetails{Redirects: 1, RedirectHop: hop}}
				if i == 0 {
					web.Severity, web.Success, web.StatusCode, web.ConnectMS = Error, false, 0, 0
					web.ProbeStage, web.NetworkResult = stageConnect, networkTCPRefused
					if path == "local_dns" {
						web.ProbeStage, web.NetworkResult = stageDNS, "resolution_timeout"
					}
				}
				b = append(b, web)
				if err := a.recordBatch(t.Context(), b, at, false); err != nil {
					t.Fatal(err)
				}
				return b
			}
			first := batch(0, true, "original")
			id := first[control].windowID
			if id == 0 || first[6].windowID != id {
				t.Fatal("expected a shared redirect window")
			}
			batch(1, false, "replacement")
			a.evidence.stop()
			if err := a.initDiagnostics(); err != nil {
				t.Fatal(err)
			}
			// Observe burst admission without running any follow-up probes.
			if !a.evidence.burst.try() {
				t.Fatal("could not reserve worker")
			}
			defer a.evidence.burst.release()
			a.cfg.Diagnostics.Extended = true
			second := batch(2, true, "replacement")[control].windowID
			if second == 0 || second == id {
				t.Fatalf("new outage reused the unresolved redirect: windows %d, %d", id, second)
			}
			var state string
			if err := a.db.QueryRow(`SELECT collection FROM diagnostic_windows WHERE id=? AND episode_id IS NULL`, second).Scan(&state); err != nil || state != "busy_or_cooldown" {
				t.Fatal("new outage did not request its own burst", state, err)
			}
			// The original destination returns while the new outage continues.
			last := batch(3, true, "original")
			var failure, recovered string
			if err := a.db.QueryRow(`SELECT last_failure,recovered_at FROM diagnostic_windows WHERE id=?`, id).Scan(&failure, &recovered); err != nil ||
				failure != dbTime(start) || recovered != dbTime(last[6].CreatedAt) || last[control].windowID != second {
				t.Fatal("redirect and new outage did not recover independently", failure, recovered, err)
			}
			if report := networkReport(t.Context(), a.db, start, time.Now()); !strings.Contains(report, "Episodes: 2 starts") {
				t.Fatal(report)
			}
		})
	}
}

func TestDiagnosticSharedRedirectPartialRecovery(t *testing.T) {
	a := newTestApp(t)
	a.baseline = &Baseline{TCPP95: 20, ComputedAt: time.Now()}
	start := time.Now().Add(-2 * time.Minute)
	batch := func(i int, one, two float64) []Sample {
		t.Helper()
		at := start.Add(time.Duration(i) * 15 * time.Second)
		b := controlBatch(at, false)
		b[4].ConnectMS, b[4].DurationMS = one, one
		b[5].ConnectMS, b[5].DurationMS = two, two
		if i > 0 {
			b = append(b, Sample{CreatedAt: at, ProbeType: "http", Severity: Error, ProbeStage: stageConnect,
				NetworkResult: networkTCPRefused, details: &probeDetails{Redirects: 1, RedirectHop: "original"}})
		}
		if err := a.recordBatch(t.Context(), b, at, false); err != nil {
			t.Fatal(err)
		}
		return b
	}
	batch(0, 150, 150)
	first := batch(1, 150, 150)
	id := first[6].windowID
	if id == 0 || first[4].windowID != id || first[5].windowID != id {
		t.Fatal("expected a shared deviation and redirect window")
	}
	partial := batch(2, 10, 0) // The second control has no measured connection time.
	a.baseline = &Baseline{TCPP95: 60, ComputedAt: time.Now()}
	next := batch(3, 150, 150)
	if next[4].windowID != 0 || next[5].windowID != id || next[5].details.DeviationP95MS != 20 {
		t.Fatal("only the unmeasured control should retain the original threshold")
	}
	view := incidentView{WindowID: id}
	a.incidentTimeline(t.Context(), &view, 0)
	text := strings.Join(view.Boundaries, "\n")
	if !strings.Contains(text, "tcp:one recovered "+partial[4].CreatedAt.UTC().Format(time.RFC3339)) || strings.Contains(text, "tcp:two recovered") {
		t.Fatal("incorrect partial recovery in timeline", text)
	}
	batch(4, 10, 10)
	if b := batch(5, 200, 200); b[4].windowID != 0 || b[5].windowID != 0 {
		t.Fatal("new deviation needs two measurements")
	}
	again := batch(6, 200, 200)
	if again[6].windowID != id || again[4].windowID == 0 || again[4].windowID == id || again[4].windowID != again[5].windowID || again[4].details.DeviationP95MS != 60 {
		t.Fatal("continuing redirect failure absorbed a new path outage")
	}
	if report := networkReport(t.Context(), a.db, start, time.Now()); !strings.Contains(report, "Episodes: 2 starts") {
		t.Fatal(report)
	}
}

func TestDiagnosticRotatingSharedRedirects(t *testing.T) {
	a := newTestApp(t)
	start := time.Now().Add(-7 * time.Minute)
	for i := range 24 {
		at := start.Add(time.Duration(i) * 15 * time.Second)
		bad := i%2 == 0
		web := Sample{CreatedAt: at, ProbeType: "http", Severity: Info, Success: true, ProbeStage: stageBody,
			details: &probeDetails{Redirects: 1, RedirectHop: observationID()}}
		if bad {
			web.Severity, web.Success, web.ProbeStage, web.NetworkResult = Error, false, stageConnect, networkTCPRefused
		}
		if err := a.recordBatch(t.Context(), append(controlBatch(at, bad), web), at, false); err != nil {
			t.Fatal(err)
		}
	}
	var waiting, interrupted, recovered int
	if err := a.db.QueryRow(`SELECT COUNT(*) FILTER(WHERE ended_at IS NULL),
		COUNT(*) FILTER(WHERE interrupted AND ended_at IS NOT NULL),COUNT(recovered_at)
		FROM diagnostic_windows`).Scan(&waiting, &interrupted, &recovered); err != nil || waiting != 10 || interrupted != 2 || recovered != 0 {
		t.Fatal("rotating shared redirects must be bounded without claiming HTTP recovery", waiting, interrupted, recovered, err)
	}
}

func TestDiagnosticRotatingRedirects(t *testing.T) {
	a := newTestApp(t)
	start := time.Now().Add(-4 * time.Minute)
	var shared int64
	for i := range 14 {
		at := start.Add(time.Duration(i) * 15 * time.Second)
		web := Sample{CreatedAt: at, ProbeType: "http", Severity: Error, ProbeStage: stageDNS, NetworkResult: "resolution_timeout",
			details: &probeDetails{Redirects: 1, RedirectHop: observationID()}}
		if i == 0 {
			web.ProbeStage, web.NetworkResult = stageConnect, networkTCPRefused
		}
		b := append(controlBatch(at, i == 0), web)
		if err := a.recordBatch(t.Context(), b, at, false); err != nil {
			t.Fatal(err)
		}
		if i == 0 {
			shared = b[4].windowID
			if shared == 0 || shared != b[6].windowID {
				t.Fatal("expected a shared TCP and redirect window")
			}
		}
	}
	var waiting, interrupted, recovered int
	if err := a.db.QueryRow(`SELECT COUNT(*) FILTER(WHERE ended_at IS NULL AND id!=?),
		COUNT(*) FILTER(WHERE interrupted AND ended_at IS NOT NULL),COUNT(recovered_at)
		FROM diagnostic_windows`, shared).Scan(&waiting, &interrupted, &recovered); err != nil {
		t.Fatal(err)
	}
	if waiting != 11 || interrupted != 2 || recovered != 0 {
		t.Fatal("expected current failure plus ten waiting redirects and no false recovery", waiting, interrupted, recovered)
	}
}

func TestHTTPProbeConfigWithoutPair(t *testing.T) {
	t.Setenv("APP_PASSWORD", "test")
	t.Setenv("HTTP_PAIR_ENABLED", "false")
	for _, raw := range []string{"http://example.test/%zz", "/relative", "https://:443", "ftp://example.test/", "http://example.test:65536"} {
		t.Setenv("HTTP_PROBE_URL", raw)
		if _, err := LoadConfig(); err == nil || !strings.Contains(err.Error(), "HTTP_PROBE_URL") {
			t.Errorf("expected HTTP_PROBE_URL validation for %q, got %v", raw, err)
		}
	}
	t.Setenv("HTTP_PROBE_URL", "https://example.test/probe?q=1")
	if _, err := diagnosticAppFromEnv(t, t.TempDir()); err != nil {
		t.Fatal("routine probe rejected a query", err)
	}
	t.Setenv("HTTP_PAIR_ENABLED", "true")
	if _, err := diagnosticAppFromEnv(t, t.TempDir()); err == nil || !strings.Contains(err.Error(), "HTTP_PAIR_ENABLED") {
		t.Fatal("comparison accepted a query", err)
	}
}

func TestHTTPPhasesMissingOnHeaderTimeout(t *testing.T) {
	s := Sample{ProbeType: "http", ConnectMS: 12, Severity: Error, ProbeStage: stageRequest, NetworkResult: networkResponseHeaderTimeout}
	line := incidentEvidence(incidentSample(s, "http_or_server"))
	if !strings.Contains(line, "connect=12") || !strings.Contains(line, "response_header_timeout") || strings.Contains(line, "tls=") || strings.Contains(line, "ttfb=") || strings.Contains(line, "throughput=") {
		t.Fatal(line)
	}
	d := classify(Snapshot{Samples: append(healthyDNS(), s)})
	text := strings.Join(d.Evidence, " ") + d.Summary
	if !strings.Contains(text, "response header timeout") || strings.Contains(text, "TLS") || strings.Contains(text, "TTFB") || strings.Contains(text, "status 0") {
		t.Fatal(text)
	}
}

func TestHTTPPhasesPartialHeaders(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c, buf, err := w.(http.Hijacker).Hijack()
		if err != nil {
			t.Error(err)
			return
		}
		defer c.Close()
		// Leave time for the independent request-write hook before the first byte.
		time.Sleep(15 * time.Millisecond)
		buf.WriteString("HTTP/1.1 200 OK\r\nContent-Length:")
		buf.Flush()
		_ = c.SetReadDeadline(time.Now().Add(2 * time.Second))
		_, _ = buf.ReadByte()
	}))
	defer server.Close()
	ctx, cancel := context.WithTimeout(t.Context(), 250*time.Millisecond)
	defer cancel()
	s := probeHTTP(ctx, "http", server.URL, 512)
	if s.ProbeStage != stageHeaders || s.TTFBMS <= 0 || s.NetworkResult != networkResponseHeaderTimeout || s.StatusCode != 0 {
		t.Fatalf("partial headers: %+v", s)
	}
	a := newTestApp(t)
	if err := insertSample(t.Context(), a.db, s); err != nil {
		t.Fatal(err)
	}
	r := networkReport(t.Context(), a.db, s.CreatedAt, time.Now())
	if !strings.Contains(r, "http ttfb ms: 1 observed, 0 failed") || !strings.Contains(r, "http response headers: 1 observed, 1 failed") || strings.Contains(r, "response validation") {
		t.Fatal(r)
	}
}

func TestLocalDNSReadStall(t *testing.T) {
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 150*time.Millisecond)
	defer cancel()
	go func() {
		if conn, err := ln.Accept(); err == nil {
			defer conn.Close()
			<-ctx.Done()
		}
	}()
	s := probeDNSTCP(ctx, "pihole", ln.Addr().String())
	if s.NetworkResult != "tcp_read_timeout" || s.ProbeStage != "read_length" || s.ConnectMS >= s.DurationMS {
		t.Fatalf("%+v", s)
	}
}

func TestHTTPPhasesAndWireBoundary(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/" {
			http.Redirect(w, r, "/small", 302)
			return
		}
		time.Sleep(15 * time.Millisecond)
		w.(http.Flusher).Flush()
		time.Sleep(15 * time.Millisecond)
		_, _ = w.Write([]byte("abcd"))
	}))
	defer server.Close()
	s := probeHTTP(t.Context(), "http", server.URL, 3)
	if !s.Success || s.TTFBMS < 10 || s.details.BodyMS == nil || *s.details.BodyMS < 10 || !s.details.Capped || s.details.Redirects != 1 {
		t.Fatalf("%+v %+v", s, s.details)
	}
	zero := 0
	s.details.DNSRCode = &zero
	raw, err := json.Marshal(mqttSample(s, 0)["details"])
	if err != nil || string(raw) != `{"dns_rcode":0}` {
		t.Fatalf("wire details: %s %v", raw, err)
	}
}
