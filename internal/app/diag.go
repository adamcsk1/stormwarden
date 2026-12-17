package app

import (
	"bufio"
	"context"
	"encoding/hex"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
)

type burstLimiter struct {
	mu       sync.Mutex
	inFlight bool
	last     time.Time
	cooldown time.Duration
	now      func() time.Time
}

func newBurstLimiter(cooldown time.Duration) *burstLimiter {
	return &burstLimiter{cooldown: cooldown, now: time.Now}
}

func (b *burstLimiter) force() bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.inFlight {
		return false
	}
	b.inFlight = true
	return true
}

func (b *burstLimiter) try() bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	now := b.now()
	if b.inFlight {
		return false
	}
	if !b.last.IsZero() && now.Sub(b.last) < b.cooldown {
		return false
	}
	b.inFlight = true
	return true
}

func (b *burstLimiter) done() {
	b.mu.Lock()
	b.inFlight = false
	b.last = b.now()
	b.mu.Unlock()
}

func (b *burstLimiter) release() {
	b.mu.Lock()
	b.inFlight = false
	b.mu.Unlock()
}

type pingFn func(ctx context.Context, addr string, count int, interval, perPacket time.Duration) Sample
type traceFn func(ctx context.Context, addr string, maxHops int) Sample

func (a *App) pingTargets(settings *diagnosticSettings) []struct{ name, addr string } {
	a.netMu.RLock()
	gateway := a.cfg.GatewayAddr
	if gateway == "" {
		gateway = a.netInfo.LANGateway
	}
	isp := a.cfg.ISPHopAddr
	if isp == "" && settings.discoverHop() {
		isp = a.ispHop
	}
	a.netMu.RUnlock()
	targets := []struct{ name, addr string }{
		{"pihole", a.cfg.PingPiholeAddr},
		{"gateway", gateway},
		{"isp_hop", isp},
		{"internet", a.cfg.PingInternetAddr},
	}
	var out []struct{ name, addr string }
	for _, t := range targets {
		if t.addr != "" {
			out = append(out, t)
		}
	}
	return out
}

func isAnomaly(samples []Sample) bool {
	for _, s := range samples {
		switch s.ProbeType {
		case "tcp":
			if s.Severity != Info {
				return true
			}
		case "dns", "doh":
			if !s.Success || s.Severity == Error {
				return true
			}
		case "http", "transfer", "asset":
			if !s.Success || s.Severity == Error || s.connectFailed || s.ConnectMS > 250 {
				return true
			}
		}
	}
	return false
}

func (a *App) maybeBurst(ctx context.Context, samples []Sample) []Sample {
	settings := a.measurements(ctx)
	if !settings.PingEnabled || !isAnomaly(samples) {
		return nil
	}
	if !a.diagMu.TryLock() {
		return nil
	}
	defer a.diagMu.Unlock()
	if a.burst == nil || !a.burst.try() {
		return nil
	}
	defer a.burst.done()
	burstCtx, cancel := context.WithTimeout(ctx, a.cfg.BurstTimeout)
	defer cancel()
	a.netMu.RLock()
	iface := a.netInfo.DefaultIface
	a.netMu.RUnlock()
	var nicBefore map[string]int64
	if settings.NICStatsEnabled {
		nicBefore = readNIC(iface)
	}
	extra := a.runPingBursts(burstCtx)
	if settings.NICStatsEnabled {
		after := readNIC(iface)
		if len(after) > 0 && a.cfg.MQTT.broker != "" {
			a.netMu.Lock()
			a.nicObservedAt, a.nicInterface, a.nicCounters = time.Now(), iface, after
			a.netMu.Unlock()
		}
		if delta := nicDeltaSample(iface, nicBefore, after); delta != nil {
			extra = append(extra, *delta)
		}
	}
	if settings.TracerouteEnabled && shouldTrace(samples, extra) {
		extra = append(extra, a.maybeTrace(burstCtx)...)
	}
	return extra
}

func (a *App) runPingBursts(ctx context.Context) []Sample {
	targets := a.pingTargets(a.measurements(ctx))
	if len(targets) == 0 {
		return nil
	}
	ping := a.ping
	if ping == nil {
		ping = execPing
	}
	out := make([]Sample, len(targets))
	var wg sync.WaitGroup
	for i, t := range targets {
		wg.Add(1)
		go func() {
			defer wg.Done()
			out[i] = ping(ctx, t.addr, a.cfg.BurstCount, a.cfg.BurstInterval, time.Second)
			out[i].Target = "icmp:" + t.name
		}()
	}
	wg.Wait()
	return out
}

func shouldTrace(probes, extra []Sample) bool {
	badTCP := 0
	for _, s := range probes {
		if s.ProbeType == "tcp" && s.Severity != Info {
			badTCP++
		}
	}
	upstream := false
	for _, s := range extra {
		if s.ProbeType == "icmp-burst" && (strings.HasSuffix(s.Target, "internet") || strings.HasSuffix(s.Target, "isp_hop")) && s.Mbps > 0 {
			upstream = true
		}
	}
	return badTCP >= 2 || upstream
}

func (a *App) forceDiag(ctx context.Context) []Sample {
	var extra []Sample
	settings := a.measurements(ctx)
	if settings.PingEnabled && a.burst != nil && a.burst.force() {
		extra = append(extra, a.runPingOrdered(ctx)...)
		a.burst.release()
	}
	if ctx.Err() == nil && settings.TracerouteEnabled {
		extra = append(extra, a.forceTrace(ctx)...)
	}
	return extra
}

func (a *App) runPingOrdered(ctx context.Context) []Sample {
	ping := a.ping
	if ping == nil {
		ping = execPing
	}
	var out []Sample
	for _, t := range a.pingTargets(a.measurements(ctx)) {
		if ctx.Err() != nil {
			break
		}
		tctx, cancel := context.WithTimeout(ctx, a.cfg.BurstTimeout)
		sample := ping(tctx, t.addr, a.cfg.BurstCount, a.cfg.BurstInterval, time.Second)
		cancel()
		sample.Target = "icmp:" + t.name
		out = append(out, sample)
	}
	return out
}

func (a *App) forceTrace(ctx context.Context) []Sample {
	if a.traceLimit == nil || !a.traceLimit.force() {
		return nil
	}
	defer a.traceLimit.release()
	trace := a.trace
	if trace == nil {
		trace = execTrace
	}
	addr := a.cfg.PingInternetAddr
	if addr == "" {
		addr = "1.1.1.1"
	}
	tctx, cancel := context.WithTimeout(ctx, time.Duration(3*a.cfg.TracerouteMaxHops+5)*time.Second)
	defer cancel()
	return []Sample{trace(tctx, addr, a.cfg.TracerouteMaxHops)}
}

func (a *App) maybeTrace(ctx context.Context) []Sample {
	if a.traceLimit == nil || !a.traceLimit.try() {
		return nil
	}
	defer a.traceLimit.done()
	trace := a.trace
	if trace == nil {
		trace = execTrace
	}
	addr := a.cfg.PingInternetAddr
	if addr == "" {
		addr = "1.1.1.1"
	}
	sample := trace(ctx, addr, a.cfg.TracerouteMaxHops)
	return []Sample{sample}
}

func execPing(ctx context.Context, addr string, count int, interval, perPacket time.Duration) Sample {
	s := Sample{CreatedAt: time.Now(), ProbeType: "icmp-burst", Target: addr, Severity: Info}
	if addr == "" {
		s.Severity, s.Message = Error, "icmp_unavailable: empty address"
		return s
	}
	args := pingArgs(addr, count, interval, perPacket)
	cmd := exec.CommandContext(ctx, args[0], args[1:]...)
	out, err := cmd.CombinedOutput()
	return pingSample(s, string(out), err)
}

func pingSample(s Sample, text string, err error) Sample {
	p := parsePing(text)
	if p.sent == 0 {
		s.Severity, s.Message = Error, "icmp_unavailable: missing packet summary"
		if err != nil {
			s.Message = "icmp_unavailable: " + trimErr(err, text)
		}
		return s
	}
	sent, recv := p.sent, p.received
	loss := float64(sent-recv) * 100 / float64(sent)
	s.details = &probeDetails{JitterMeasured: p.jitterMeasured, RTTMeasured: &p.rttMeasured}
	s.Bytes, s.StatusCode = int64(sent), recv
	s.Mbps, s.DNSMS, s.DurationMS, s.ConnectMS, s.TLSMS = loss, p.min, p.mean, p.max, p.jitter
	s.Success = recv > 0 && loss < 100
	switch {
	case recv == 0:
		s.Severity, s.Message = Error, fmt.Sprintf("%d sent, 0 recv, 100%% loss", sent)
	case loss > 0:
		s.Severity, s.Message = Warning, fmt.Sprintf("%d sent, %d recv, %.0f%% loss", sent, recv, loss)
	default:
		s.Message = fmt.Sprintf("%d sent, %d recv, 0%% loss", sent, recv)
	}
	if recv > 0 && p.rttMeasured {
		s.Message += fmt.Sprintf(", avg %.0fms", p.mean)
	}
	return s
}

func pingArgs(addr string, count int, interval, perPacket time.Duration) []string {
	timeoutSec := int(perPacket.Seconds())
	if timeoutSec < 1 {
		timeoutSec = 1
	}
	if os.PathSeparator == '\\' {
		return []string{"ping", "-n", strconv.Itoa(count), "-w", strconv.Itoa(timeoutSec * 1000), addr}
	}
	intervalSec := interval.Seconds()
	if intervalSec < 0.05 {
		intervalSec = 0.15
	}
	return []string{"ping", "-n", "-c", strconv.Itoa(count), "-i", strconv.FormatFloat(intervalSec, 'f', 2, 64), "-W", strconv.Itoa(timeoutSec), addr}
}

type pingResult struct {
	sent, received              int
	min, mean, max, jitter      float64
	rttMeasured, jitterMeasured bool
}

var unixPingCounts = regexp.MustCompile(`^(\d+) packets transmitted,\s*(\d+) (?:packets )?received\b`)
var windowsPingCounts = regexp.MustCompile(`^Packets:\s*Sent = (\d+),\s*Received = (\d+),`)
var windowsPingRTT = regexp.MustCompile(`^Minimum = (\d+)ms,\s*Maximum = (\d+)ms,\s*Average = (\d+)ms`)
var windowsEchoReply = regexp.MustCompile(`(?i)^Reply from .+: (?:bytes=\d+\s+)?time[=<]\d+ms\b`)

func parsePing(text string) (p pingResult) {
	echoes := 0
	for _, line := range strings.Split(text, "\n") {
		line = strings.TrimSpace(line)
		if windowsEchoReply.MatchString(line) {
			echoes++
		}
		counts := unixPingCounts.FindStringSubmatch(line)
		windows := counts == nil
		if counts == nil {
			counts = windowsPingCounts.FindStringSubmatch(line)
		}
		if counts != nil {
			sent, e1 := strconv.Atoi(counts[1])
			received, e2 := strconv.Atoi(counts[2])
			if e1 == nil && e2 == nil && sent > 0 && received <= sent {
				if windows {
					// Windows counts ICMP error replies as received. Count only echo replies.
					received = min(received, echoes)
				}
				p.sent, p.received = sent, received
			}
		}
		if strings.Contains(line, "rtt min/avg/max") || strings.Contains(line, "round-trip") {
			_, values, _ := strings.Cut(line, "=")
			fields := strings.Fields(values)
			if len(fields) > 0 {
				numbers := strings.Split(fields[0], "/")
				if len(numbers) >= 3 {
					p.setRTT(numbers[0], numbers[1], numbers[2])
				}
				if len(numbers) == 4 {
					var err error
					p.jitter, err = strconv.ParseFloat(numbers[3], 64)
					p.jitterMeasured = err == nil
				}
			}
		}
		if r := windowsPingRTT.FindStringSubmatch(line); r != nil {
			p.setRTT(r[1], r[3], r[2])
		}
	}
	return
}

func (p *pingResult) setRTT(minimum, mean, maximum string) {
	var e1, e2, e3 error
	p.min, e1 = strconv.ParseFloat(minimum, 64)
	p.mean, e2 = strconv.ParseFloat(mean, 64)
	p.max, e3 = strconv.ParseFloat(maximum, 64)
	p.rttMeasured = e1 == nil && e2 == nil && e3 == nil
}

func execTrace(ctx context.Context, addr string, maxHops int) Sample {
	s := Sample{CreatedAt: time.Now(), ProbeType: "trace", Target: addr, Severity: Info}
	bin := "traceroute"
	args := []string{"-n", "-w", "1", "-q", "1", "-m", strconv.Itoa(maxHops), addr}
	if os.PathSeparator == '\\' {
		bin, args = "tracert", []string{"-d", "-h", strconv.Itoa(maxHops), "-w", "1000", addr}
	}
	cmd := exec.CommandContext(ctx, bin, args...)
	out, err := cmd.CombinedOutput()
	return traceSample(s, string(out), err)
}

func traceSample(s Sample, text string, err error) Sample {
	hops := parseTrace(text)
	if err != nil && len(hops) == 0 {
		s.Severity, s.Message = Error, "trace_unavailable: "+trimErr(err, text)
		return s
	}
	s.Message = formatHops(hops)
	s.details = &probeDetails{Hops: hops}
	s.StatusCode = len(hops)
	s.Success = reached(hops, s.Target, text)
	if !s.Success {
		s.Severity = Warning
	}
	return s
}

type traceHop struct {
	N    int    `json:"hop"`
	Addr string `json:"address"`
	RTT  string `json:"-"`
}

func parseTrace(text string) []traceHop {
	var hops []traceHop
	for _, line := range strings.Split(text, "\n") {
		line = strings.TrimSpace(line)
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		n, err := strconv.Atoi(fields[0])
		if err != nil {
			continue
		}
		hop := traceHop{N: n, Addr: "*"}
		for _, f := range fields[1:] {
			if ip := net.ParseIP(f); ip != nil {
				hop.Addr = ip.String()
				break
			}
		}
		hops = append(hops, hop)
	}
	return hops
}

func formatHops(hops []traceHop) string {
	if len(hops) == 0 {
		return "no hops recorded"
	}
	parts := make([]string, 0, len(hops))
	for _, h := range hops {
		parts = append(parts, fmt.Sprintf("%d %s", h.N, h.Addr))
	}
	return strings.Join(parts, " | ")
}

func reached(hops []traceHop, dest, output string) bool {
	ip := net.ParseIP(dest)
	if ip == nil {
		// traceroute and tracert include their resolved destination in the heading.
		heading, _, _ := strings.Cut(strings.TrimSpace(output), "\n")
		words := strings.Fields(heading)
		for _, word := range words {
			// Windows may print a canonical hostname instead of the requested alias.
			if strings.HasPrefix(word, "[") || strings.HasPrefix(word, "(") {
				ip = net.ParseIP(strings.Trim(word, "[](),"))
				if ip == nil {
					continue
				}
				break
			}
		}
	}
	if ip == nil {
		return false
	}
	for _, h := range hops {
		if ip.Equal(net.ParseIP(h.Addr)) {
			return true
		}
	}
	return false
}

func pickISPHop(hops []traceHop, gateway string) string {
	if ip := net.ParseIP(gateway); ip != nil {
		gateway = ip.String()
	}
	after := gateway == ""
	for _, h := range hops {
		if h.Addr == "" || h.Addr == "*" {
			continue
		}
		if gateway != "" && h.Addr == gateway {
			after = true
			continue
		}
		if after {
			return h.Addr
		}
	}
	for _, h := range hops {
		if h.N >= 2 && h.Addr != "" && h.Addr != "*" && h.Addr != gateway {
			return h.Addr
		}
	}
	return ""
}

func discoverGateway() (gw, iface string, err error) {
	f, err := os.Open("/proc/net/route")
	if err != nil {
		return "", "", err
	}
	defer f.Close()
	scanner := bufio.NewScanner(f)
	if scanner.Scan() {
		_ = scanner.Text()
	}
	for scanner.Scan() {
		fields := strings.Fields(scanner.Text())
		if len(fields) < 8 || fields[1] != "00000000" {
			continue
		}
		raw, err := hex.DecodeString(fields[2])
		if err != nil || len(raw) != 4 {
			continue
		}
		ip := net.IPv4(raw[3], raw[2], raw[1], raw[0])
		return ip.String(), fields[0], nil
	}
	return "", "", scanner.Err()
}

func dockerLike(ip string) bool {
	parsed := net.ParseIP(ip)
	if parsed == nil {
		return false
	}
	_, d1, _ := net.ParseCIDR("172.16.0.0/12")
	_, d2, _ := net.ParseCIDR("10.0.0.0/8")
	return d1.Contains(parsed) || (d2.Contains(parsed) && strings.HasPrefix(ip, "172."))
}

func localIPs() string {
	addrs, _ := net.InterfaceAddrs()
	var ips []string
	for _, a := range addrs {
		n, ok := a.(*net.IPNet)
		if !ok || n.IP.IsLoopback() || n.IP.To4() == nil {
			continue
		}
		ips = append(ips, n.IP.String())
	}
	return strings.Join(ips, ",")
}

func (a *App) refreshNetInfo() {
	info := NetInfo{ContainerIP: localIPs(), HostNetwork: true}
	gw, iface, err := discoverGateway()
	if err == nil {
		info.DefaultGateway, info.DefaultIface = gw, iface
		if dockerLike(gw) {
			info.DockerGateway = gw
			info.HostNetwork = false
			if a.cfg.GatewayAddr == "" {
				info.Note = "Docker bridge is the container default route. Set GATEWAY_ADDR to the LAN router."
			} else {
				info.Note = "Container default route is the Docker bridge; LAN gateway is from GATEWAY_ADDR."
			}
		}
	} else {
		info.Note = "Gateway auto-discover unavailable: " + err.Error()
		info.HostNetwork = false
	}
	if a.cfg.GatewayAddr != "" {
		info.LANGateway, info.LANGatewaySource = a.cfg.GatewayAddr, "config"
	} else if info.DockerGateway == "" && info.DefaultGateway != "" {
		info.LANGateway, info.LANGatewaySource = info.DefaultGateway, "auto"
	} else if a.cfg.GatewayAddr == "" && info.DockerGateway != "" {
		info.Note = "Docker bridge gateway detected; set GATEWAY_ADDR to the LAN router."
	}
	a.netMu.Lock()
	if a.cfg.ISPHopAddr != "" {
		info.ISPHop = a.cfg.ISPHopAddr
	} else {
		info.ISPHop = a.ispHop
	}
	a.netInfo = info
	a.netObservedAt = time.Now()
	a.netMu.Unlock()
}

func readNIC(iface string) map[string]int64 {
	out := map[string]int64{}
	if iface == "" {
		return out
	}
	base := filepath.Join("/sys/class/net", iface, "statistics")
	for _, name := range []string{"rx_packets", "tx_packets", "rx_errors", "tx_errors", "rx_dropped", "tx_dropped"} {
		b, err := os.ReadFile(filepath.Join(base, name))
		if err != nil {
			continue
		}
		if n, err := strconv.ParseInt(strings.TrimSpace(string(b)), 10, 64); err == nil && n >= 0 {
			out[name] = n
		}
	}
	return out
}

func nicDeltaSample(iface string, before, after map[string]int64) *Sample {
	for _, key := range []string{"rx_packets", "tx_packets"} {
		start, haveBefore := before[key]
		end, haveAfter := after[key]
		if haveBefore && haveAfter && end < start {
			return nil
		}
	}
	for _, key := range []string{"rx_errors", "tx_errors", "rx_dropped", "tx_dropped"} {
		start, haveBefore := before[key]
		end, haveAfter := after[key]
		if !haveBefore || !haveAfter || end < start {
			return nil
		}
	}
	rxE := after["rx_errors"] - before["rx_errors"]
	txE := after["tx_errors"] - before["tx_errors"]
	rxD := after["rx_dropped"] - before["rx_dropped"]
	txD := after["tx_dropped"] - before["tx_dropped"]
	if rxE == 0 && txE == 0 && rxD == 0 && txD == 0 {
		return nil
	}
	msg := fmt.Sprintf("Interface %s: errors RX +%d, TX +%d; drops RX +%d, TX +%d.", iface, rxE, txE, rxD, txD)
	return &Sample{CreatedAt: time.Now(), ProbeType: "nic", Target: iface, Severity: Warning, Bytes: rxE, StatusCode: int(txE), DNSMS: float64(rxD), ConnectMS: float64(txD), Message: msg}
}

func trimErr(err error, out string) string {
	msg := err.Error()
	if out != "" {
		msg += ": " + strings.TrimSpace(out)
	}
	if len(msg) > 240 {
		msg = msg[:240]
	}
	return msg
}
