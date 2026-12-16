package app

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"
)

func TestFailedTraceMeasurements(t *testing.T) {
	s := Sample{CreatedAt: time.Now(), ProbeType: "trace", Target: "192.0.2.2"}
	failure := errors.New("exit status 1")
	for _, diagnostic := range []string{"", "traceroute: Operation not permitted"} {
		got := traceSample(s, diagnostic, failure)
		if got.Severity != Error || !strings.HasPrefix(got.Message, "trace_unavailable:") || mqttSample(got, 0)["hop_count"] != nil {
			t.Fatalf("command failure published a measurement: %+v", got)
		}
		got.details = &probeDetails{Forced: true}
		if mqttSample(got, 0)["hop_count"] != nil {
			t.Fatal("forced trace failure published a hop count")
		}
	}
	got := traceSample(s, "1  192.0.2.1  1.0 ms\ntraceroute: interrupted", failure)
	if got.Success || got.Severity != Warning || mqttSample(got, 0)["hop_count"] != 1 || got.details.Hops[0].Addr != "192.0.2.1" {
		t.Fatalf("partial trace lost: %+v", got)
	}
}

func TestDiscoverISPHopUsesMeasuredHops(t *testing.T) {
	a := newTestApp(t)
	a.cfg.ISPHopAuto, a.cfg.TracerouteEnabled, a.cfg.ISPHopAddr = true, true, ""
	a.ispHop = "192.0.2.9"
	for _, tc := range []struct{ output, want string }{
		{"traceroute: Operation not permitted", "192.0.2.9"},
		{"1  *\n2  192.0.2.1  1 ms", "192.0.2.1"},
	} {
		a.netInfo.LANGateway = ""
		a.trace = func(_ context.Context, addr string, _ int) Sample {
			return traceSample(Sample{Target: addr}, tc.output, errors.New("exit status 1"))
		}
		a.discoverISPHop(context.Background())
		if a.ispHop != tc.want {
			t.Fatalf("trace %q: got ISP hop %q, want %q", tc.output, a.ispHop, tc.want)
		}
	}
}

func TestLatestICMPByTarget(t *testing.T) {
	a := newTestApp(t)
	ctx := t.Context()
	now := time.Now().UTC()
	earlier := now.Add(-time.Minute)
	for _, s := range []Sample{
		{CreatedAt: now, ProbeType: "icmp-burst", Target: "icmp:gateway"},
		{CreatedAt: earlier, ProbeType: "icmp-burst", Target: "icmp:gateway"},
		{CreatedAt: now, ProbeType: "icmp-burst", Target: "icmp:internet"},
		{CreatedAt: now, ProbeType: "nic", Target: "icmp:gateway"},
	} {
		if err := insertSample(ctx, a.db, s); err != nil {
			t.Fatal(err)
		}
	}
	for _, destination := range []string{"", "test"} {
		if err := configureMQTTStore(a.db, destination); err != nil {
			t.Fatal(err)
		}
		got, err := latestSampleByTarget(ctx, a.db, "icmp-burst", "icmp:gateway")
		if err != nil || got == nil || !got.CreatedAt.Equal(earlier) {
			t.Fatalf("expected last inserted gateway ping, got %+v, %v", got, err)
		}
		if got, err := latestSampleByTarget(ctx, a.db, "icmp-burst", "icmp:isp_hop"); err != nil || got != nil {
			t.Fatalf("unexpected ISP hop ping: %+v, %v", got, err)
		}
	}
}

func TestBurstLimiterCooldown(t *testing.T) {
	now := time.Now()
	b := &burstLimiter{cooldown: 2 * time.Minute, now: func() time.Time { return now }}
	if !b.try() {
		t.Fatal("first burst blocked")
	}
	if b.try() {
		t.Fatal("in-flight burst allowed")
	}
	b.done()
	if b.try() {
		t.Fatal("cooldown ignored")
	}
	now = now.Add(2 * time.Minute)
	if !b.try() {
		t.Fatal("burst after cooldown blocked")
	}
	b.done()
}

func TestForcedBurstKeepsAutomaticCooldown(t *testing.T) {
	now := time.Now()
	b := &burstLimiter{cooldown: time.Minute, now: func() time.Time { return now }}
	if !b.try() {
		t.Fatal("first burst blocked")
	}
	b.done()
	now = now.Add(30 * time.Second)
	if !b.force() {
		t.Fatal("manual burst blocked by cooldown")
	}
	b.release()
	if b.try() {
		t.Fatal("manual burst cleared automatic cooldown")
	}
	now = now.Add(30 * time.Second)
	if !b.try() {
		t.Fatal("manual burst delayed automatic burst")
	}
	b.done()
}

func TestBurstLimiterContextCancelDoesNotMatter(t *testing.T) {
	a := newTestApp(t)
	a.cfg.PingEnabled = true
	a.cfg.BurstCount = 3
	a.cfg.BurstInterval = 10 * time.Millisecond
	a.cfg.BurstTimeout = time.Second
	a.cfg.PingInternetAddr = "192.0.2.1"
	a.cfg.PingPiholeAddr = ""
	a.cfg.GatewayAddr = ""
	a.cfg.ISPHopAddr = ""
	a.cfg.NICStatsEnabled = false
	a.cfg.TracerouteEnabled = false
	a.netMu.Lock()
	a.netInfo = NetInfo{}
	a.ispHop = ""
	a.netMu.Unlock()
	a.burst = newBurstLimiter(time.Minute)
	calls := 0
	a.ping = func(ctx context.Context, addr string, count int, interval, perPacket time.Duration) Sample {
		calls++
		return Sample{ProbeType: "icmp-burst", Target: addr, Success: true, Message: "ok"}
	}
	extra := a.maybeBurst(context.Background(), []Sample{tcpSample("cloudflare", Error, 4000, false)})
	if calls != 1 || len(extra) != 1 {
		t.Fatalf("calls=%d extra=%d", calls, len(extra))
	}
	extra2 := a.maybeBurst(context.Background(), []Sample{tcpSample("cloudflare", Error, 4000, false)})
	if extra2 != nil {
		t.Fatal("cooldown failed to suppress second burst")
	}
}

func TestParsePingIncompleteWindowsLine(t *testing.T) {
	p := parsePing("Minimum = 1ms")
	if p.sent != 0 || p.rttMeasured {
		t.Fatalf("incomplete line supplied measurements: %+v", p)
	}
}

func TestWindowsEchoReplies(t *testing.T) {
	const bad = "Reply from 192.0.2.1: Destination host unreachable.\r\n"
	const good = "Reply from 192.0.2.2: bytes=32 time<1ms TTL=64\r\n"
	const summary = "Packets: Sent = 2, Received = 2, Lost = 0 (0% loss)"
	for _, tc := range []struct {
		text     string
		received int
		loss     float64
	}{{bad + bad, 0, 100}, {good + bad, 1, 50}, {good + good, 2, 0}} {
		s := pingSample(Sample{ProbeType: "icmp-burst"}, tc.text+summary, nil)
		f := mqttSample(s, 0)
		if s.Success != (tc.received > 0) || f["packets_received"] != tc.received || f["loss_pct"] != tc.loss {
			t.Fatal(f)
		}
	}
}

func TestNICDeltaRequiresCompleteCounters(t *testing.T) {
	before := map[string]int64{"rx_errors": 0, "tx_errors": 0, "rx_dropped": 0, "tx_dropped": 0}
	after := map[string]int64{"rx_errors": 850, "tx_errors": 0, "rx_dropped": 0, "tx_dropped": 0}
	if s := nicDeltaSample("test", before, after); s == nil || s.Bytes != 850 {
		t.Fatal(s)
	}
	before["tx_dropped"] = 5
	if s := nicDeltaSample("test", before, after); s != nil {
		t.Fatalf("published delta across counter reset: %+v", s)
	}
	before["tx_dropped"] = 0
	before["rx_packets"], after["rx_packets"] = 5000, 20
	if s := nicDeltaSample("test", before, after); s != nil {
		t.Fatalf("published error increase across packet counter reset: %+v", s)
	}
	delete(before, "rx_packets")
	if s := nicDeltaSample("test", before, after); s == nil || s.Bytes != 850 {
		t.Fatal("missing optional packet counter suppressed valid delta")
	}
	delete(before, "rx_errors")
	if s := nicDeltaSample("test", before, after); s != nil {
		t.Fatal(s)
	}
	before["rx_errors"] = 0
	delete(after, "tx_errors")
	if s := nicDeltaSample("test", before, after); s != nil {
		t.Fatal(s)
	}
}

func TestParsePingLinux(t *testing.T) {
	text := `PING 1.1.1.1 (1.1.1.1) 56(84) bytes of data.
10 packets transmitted, 7 received, 30% packet loss, time 1351ms
rtt min/avg/max/mdev = 1.200/2.400/5.000/0.800 ms`
	s := pingSample(Sample{}, text, nil)
	if s.Bytes != 10 || s.StatusCode != 7 || s.Mbps != 30 || s.DNSMS != 1.2 || s.DurationMS != 2.4 || s.ConnectMS != 5 || s.TLSMS != 0.8 {
		t.Fatalf("parsed %+v", s)
	}
}

func TestParseTraceAndISPHop(t *testing.T) {
	text := ` 1  192.168.88.1  0.4 ms
 2  10.50.0.1  8 ms
 3  1.1.1.1  12 ms`
	hops := parseTrace(text)
	if len(hops) != 3 || hops[0].Addr != "192.168.88.1" {
		t.Fatalf("hops=%+v", hops)
	}
	if got := pickISPHop(hops, "192.168.88.1"); got != "10.50.0.1" {
		t.Fatalf("isp hop=%s", got)
	}
	hops = parseTrace("1  *\n2  2001:db8::1\n3  2001:db8::2")
	if got := pickISPHop(hops, "2001:0db8:0:0:0:0:0:1"); got != "2001:db8::2" {
		t.Fatalf("IPv6 ISP hop=%s", got)
	}
}

func TestTraceDestination(t *testing.T) {
	for _, tc := range []struct {
		target, output string
		reached        bool
	}{
		{"2001:0db8:0:0:0:0:0:1", "1  2001:db8::1  1 ms", true},
		{"router.example", "traceroute to router.example (192.0.2.1), 30 hops max\n1  192.0.2.1  1 ms", true},
		{"router.example", "Tracing route to router.example [192.0.2.1]\n1  <1 ms  <1 ms  <1 ms  192.0.2.1", true},
		{"localhost", "Tracing route to workstation [127.0.0.1]\n1  <1 ms  <1 ms  <1 ms  127.0.0.1", true},
		{"router-alias", "Tracing route to canonical.example [192.0.2.1]\n1  <1 ms  <1 ms  <1 ms  192.0.2.2", false},
		{"router.example", "traceroute to router.example (192.0.2.1), 30 hops max\n1  192.0.2.2  1 ms\n2  *", false},
		{"router.example", "1  *", false},
	} {
		s := traceSample(Sample{Target: tc.target}, tc.output, nil)
		if s.Success != tc.reached {
			t.Errorf("%s: got success=%t for %q", tc.target, s.Success, tc.output)
		}
	}
}

func TestDockerLikeGateway(t *testing.T) {
	if !dockerLike("172.23.0.1") || dockerLike("192.168.88.1") {
		t.Fatal("docker gateway detection")
	}
}

func TestRefreshNetInfoNoteWhenGatewayConfigured(t *testing.T) {
	a := newTestApp(t)
	a.cfg.GatewayAddr = "192.168.88.1"
	a.refreshNetInfo()
	a.netMu.RLock()
	note := a.netInfo.Note
	src := a.netInfo.LANGatewaySource
	a.netMu.RUnlock()
	if src != "config" {
		t.Fatalf("source=%s", src)
	}
	if strings.Contains(note, "Set GATEWAY_ADDR") {
		t.Fatalf("still nags for GATEWAY_ADDR: %s", note)
	}
}

func TestIsAnomaly(t *testing.T) {
	if isAnomaly([]Sample{{ProbeType: "tcp", Severity: Info, Success: true}}) {
		t.Fatal("healthy TCP is anomaly")
	}
	if !isAnomaly([]Sample{{ProbeType: "tcp", Severity: Warning, Success: true, ConnectMS: 1040}}) {
		t.Fatal("slow TCP not anomaly")
	}
}

func TestFormatHopsSkipsClaimingStarIsBroken(t *testing.T) {
	msg := formatHops([]traceHop{{N: 2, Addr: "*"}})
	if strings.Contains(strings.ToLower(msg), "broken") || strings.Contains(strings.ToLower(msg), "fault") {
		t.Fatalf("star hop over-interpreted: %s", msg)
	}
}
