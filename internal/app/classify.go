package app

import (
	"fmt"
	"math"
	"strings"
)

const (
	retransmissionWindowMS = 150
	slowTLSMS              = 1500
)

func retransmissionSuspected(ms float64) bool {
	if ms <= 0 {
		return false
	}
	for _, center := range []float64{1000, 2000, 3000} {
		if math.Abs(ms-center) <= retransmissionWindowMS {
			return true
		}
	}
	return ms >= 3850
}

func retransmissionNote() string {
	return "TCP connection timing is consistent with SYN/SYN-ACK retransmission behavior."
}

type Snapshot struct {
	Samples  []Sample
	Baseline *Baseline
}

type extracted struct {
	byTarget                                   map[string]Sample
	tcp                                        []Sample
	http                                       Sample
	hasHTTP                                    bool
	bursts                                     map[string]Sample
	nic                                        *Sample
	baseline                                   *Baseline
	pihole, piholeUDP                          Sample
	publicDNS, doh                             Sample
	hasPihole, hasPiholeUDP, hasPublic, hasDoH bool
}

func extract(s Snapshot) extracted {
	e := extractControls(s.Samples, true)
	e.baseline = s.Baseline
	return e
}

func extractControls(samples []Sample, measuredOnly bool) extracted {
	e := extracted{byTarget: map[string]Sample{}, bursts: map[string]Sample{}}
	for _, sample := range samples {
		if measuredOnly && !validObservation(sample) {
			continue
		}
		switch sample.ProbeType {
		case "dns", "doh":
			e.byTarget[sample.Target] = sample
		case "tcp":
			e.tcp = append(e.tcp, sample)
		case "http":
			e.http, e.hasHTTP = sample, true
		case "icmp-burst":
			e.bursts[strings.TrimPrefix(sample.Target, "icmp:")] = sample
		case "nic":
			copy := sample
			e.nic = &copy
		}
	}
	e.pihole, e.hasPihole = e.byTarget["pihole"]
	e.piholeUDP, e.hasPiholeUDP = e.byTarget["pihole-udp"]
	e.publicDNS, e.hasPublic = e.byTarget["public-dns"]
	e.doh, e.hasDoH = e.byTarget["direct-doh"]
	return e
}

func classify(s Snapshot) Diagnosis {
	return extract(s).classify()
}

// Local, resolver and gateway rules take precedence in both policies.
func (e extracted) localDiagnosis() Diagnosis {
	if e.nicRising() && e.loss("gateway") > 0 && e.loss("pihole") > 0 {
		return e.finish(Diagnosis{
			Classification: "host_or_nic", Confidence: "high", Severity: Error,
			Evidence: e.collect("NIC counters increased during this incident", "gateway packet loss "+e.lossText("gateway"), "pihole packet loss "+e.lossText("pihole")),
			Summary:  "Local NIC or host path likely: interface error/drop counters rose while LAN pings also lost packets.",
		})
	}

	if e.hasPihole && e.hasPiholeUDP && !e.pihole.Success && !e.piholeUDP.Success && e.publicOK() && e.dohOK() {
		conf, extra := "medium", []string{}
		if e.layerOK("gateway") && e.layerOK("internet") {
			conf = "high"
		}
		if !e.layerOK("gateway") && e.hasBurst("gateway") {
			extra = append(extra, "gateway probe was not healthy")
		}
		return e.finish(Diagnosis{
			Classification: "local_dns", Confidence: conf, Severity: Error,
			Evidence:       e.collect("Local DNS TCP failed", "Local DNS UDP failed", "external DNS controls succeeded"),
			Contradictions: extra,
			Summary:        "Local DNS failed while public DNS and DoH succeeded.",
		})
	}

	if e.tcpIPHealthy() && e.layerOKOrUnknown("internet") && e.dnsFailed() {
		return e.finish(Diagnosis{
			Classification: "dns_resolution_failure", Confidence: "high", Severity: Error,
			Evidence: e.collect("TCP-to-IP controls succeeded", "DNS controls failed"),
			Summary:  "IP connectivity works; DNS resolution failed.",
		})
	}

	if e.hasBurst("gateway") && e.hasBurst("pihole") && e.loss("gateway") > 0 && e.loss("pihole") > 0 {
		return e.finish(Diagnosis{
			Classification: "local_network_or_host", Confidence: "high", Severity: Error,
			Evidence: e.collect("gateway packet loss "+e.lossText("gateway"), "pihole packet loss "+e.lossText("pihole")),
			Summary:  "Packet loss to both gateway and local resolver. Host, cable, or LAN switching likely. Not distinguished further.",
		})
	}

	if e.hasBurst("gateway") && e.loss("gateway") >= 100 {
		return e.finish(Diagnosis{
			Classification: "gateway_or_router", Confidence: "medium", Severity: Critical,
			Evidence:       e.collect("gateway unreachable (100% packet loss)"),
			Contradictions: e.contradictIf(e.layerOK("pihole"), "local resolver ping remained healthy"),
			Summary:        "Default gateway did not answer ICMP. ICMP can be blocked; treat as supporting evidence only.",
		})
	}

	if e.hasBurst("gateway") && e.loss("gateway") > 0 && e.layerOK("pihole") {
		return e.finish(Diagnosis{
			Classification: "gateway_or_router", Confidence: "medium", Severity: Error,
			Evidence: e.collect("gateway packet loss "+e.lossText("gateway"), "pihole ping healthy"),
			Summary:  "Gateway ICMP loss with a healthy local resolver ping. Router or WAN-facing LAN port possible. ICMP is not proof.",
		})
	}

	return Diagnosis{}
}

func (e extracted) classify() Diagnosis {
	if local := e.localDiagnosis(); local.Classification != "" {
		return local
	}
	badTCP, goodTCP, retransTCP, badName := e.tcpCounts()
	if badTCP == 1 && goodTCP >= 1 && e.layerOKOrUnknown("gateway") && e.dnsMostlyOK() {
		return e.finish(Diagnosis{
			Classification: "destination_or_route_specific", Confidence: "high", Severity: Warning,
			Evidence: e.collect(fmt.Sprintf("1/%d TCP controls degraded (%s)", badTCP+goodTCP, badName), fmt.Sprintf("%d independent TCP controls healthy", goodTCP)),
			Summary:  "One TCP destination degraded while others stayed healthy. A destination or path-specific issue is possible.",
		})
	}

	upstreamLoss := e.upstreamLoss()
	observedLoss := e.layerOK("gateway") && e.piholeHealthy() && upstreamLoss > 0
	// A slow but otherwise healthy request must not displace independent path failures.
	if e.httpTLSOnly() && (e.http.Severity != Info || badTCP == 0 && !observedLoss) {
		ev := e.collect("TCP connect healthy")
		if !e.http.Success && e.http.ProbeStage == stageTLS {
			ev = append(ev, "TLS handshake failed")
		}
		if e.http.TLSMS > 0 {
			ev = append(ev, fmt.Sprintf("TLS handshake %.0fms", e.http.TLSMS))
		}
		return e.finish(Diagnosis{
			Classification: "tls_or_remote_service", Confidence: "high", Severity: Warning,
			Evidence: ev,
			Summary:  "TLS handshake was slow or failed after a healthy TCP connect. Remote service or TLS path more likely than local WAN loss.",
		})
	}

	if e.httpServerOnly() {
		ev := e.collect("TCP connect healthy")
		if e.http.TLSMS > 0 {
			ev = append(ev, fmt.Sprintf("TLS handshake %.0fms", e.http.TLSMS))
		}
		if e.http.TTFBMS > 0 {
			ev = append(ev, fmt.Sprintf("TTFB %.0fms", e.http.TTFBMS))
		}
		if e.http.StatusCode > 0 {
			ev = append(ev, fmt.Sprintf("HTTP status %d", e.http.StatusCode))
		}
		if !e.http.Success && e.http.ProbeStage != "" {
			ev = append(ev, e.http.ProbeStage+": "+e.http.NetworkLabel())
		}
		return e.finish(Diagnosis{
			Classification: "http_or_server", Confidence: "medium", Severity: Warning,
			Evidence: ev,
			Summary:  "HTTP request degraded after a healthy TCP connect.",
		})
	}

	if observedLoss {
		conf := "medium"
		if badTCP >= 2 || retransTCP >= 1 {
			conf = "high"
		}
		ev := e.collect("gateway packet loss "+e.lossTextOr("gateway", "not sampled"), "pihole remained healthy")
		ev = append(ev, fmt.Sprintf("internet/ISP target packet loss %.0f%%", upstreamLoss))
		if badTCP > 0 {
			ev = append(ev, fmt.Sprintf("%d/%d tcp controls exceeded threshold", badTCP, badTCP+goodTCP))
		}
		ev = append(ev, e.retryNotes()...)
		if e.dnsMostlyOK() {
			ev = append(ev, "dns controls remained healthy")
		}
		contra := []string{}
		if e.layerOK("isp_hop") && upstreamLoss > 0 && e.loss("internet") > 0 {
			contra = append(contra, "isp first-hop probe remained healthy")
		}
		sev := Warning
		if badTCP >= 2 || upstreamLoss >= 20 || retransTCP >= 2 {
			sev = Error
		}
		return e.finish(Diagnosis{
			Classification: "wan_or_isp_packet_loss", Confidence: conf, Severity: sev,
			Evidence: ev, Contradictions: contra,
			Summary: fmt.Sprintf("Gateway replied. Upstream ICMP loss %.0f%%; this does not locate the loss.", upstreamLoss),
		})
	}

	if retransTCP > 0 && (e.dnsMostlyOK() || badTCP >= 2) {
		sev := Warning
		if badTCP >= 2 {
			sev = Error
		}
		ev := e.retryNotes()
		if e.dnsMostlyOK() {
			ev = append(ev, "most DNS controls succeeded")
		}
		return e.finish(Diagnosis{
			Classification: "tcp_connect_establishment", Confidence: "medium", Severity: sev,
			Evidence:       ev,
			Contradictions: e.contradictIf(!e.hasBurst("gateway"), "gateway not sampled"),
			Summary:        fmt.Sprintf("TCP establishment degraded on %d destination(s). %s. Cause undetermined.", badTCP, ev[0]),
		})
	}

	if badTCP > 0 && e.dnsMostlyOK() {
		return e.finish(Diagnosis{
			Classification: "tcp_connect_establishment", Confidence: "low", Severity: Warning,
			Evidence:       e.collect(fmt.Sprintf("%d TCP control(s) degraded", badTCP)),
			Contradictions: e.contradictIf(!e.hasBurst("gateway"), "gateway not sampled"),
			Summary:        "TCP connection degraded. Not enough independent evidence to locate the layer.",
		})
	}

	d := Diagnosis{Classification: "unknown", Confidence: "low", Severity: Warning, Summary: "Insufficient evidence to locate the failure."}
	if badTCP == 0 {
		for _, t := range e.tcp {
			if t.slowDialFastConnect() {
				d.Summary = t.dialTiming()
				break
			}
		}
	}
	return e.finish(d)
}

func (e extracted) retryNotes() []string {
	var confirmed, suspected int
	for _, s := range e.tcp {
		switch s.connectEvidence() {
		case retryConfirmed:
			confirmed++
		case retrySuspected:
			suspected++
		}
	}
	var notes []string
	if confirmed > 0 {
		notes = append(notes, fmt.Sprintf("kernel confirmed retransmissions on %d connect(s)", confirmed))
	}
	if suspected > 0 {
		notes = append(notes, "tcp connect times clustered near retransmission intervals (suspected only)")
	}
	return notes
}

func (e extracted) finish(d Diagnosis) Diagnosis {
	if e.nicRising() && e.nic != nil && d.Classification != "host_or_nic" {
		d.Evidence = append(d.Evidence, e.nic.Message)
	}
	if e.baseline != nil && d.Classification != "unknown" {
		if note := e.baseline.note(e); note != "" {
			d.Evidence = append(d.Evidence, note)
		}
	}
	if d.Summary == "" {
		d.Summary = d.Classification
	}
	return d
}

func (e extracted) collect(parts ...string) []string {
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		if p != "" {
			out = append(out, p)
		}
	}
	return out
}

func (e extracted) contradictIf(cond bool, text string) []string {
	if cond {
		return []string{text}
	}
	return nil
}

func (e extracted) hasBurst(name string) bool {
	s, ok := e.bursts[name]
	return ok && !strings.Contains(s.Message, "icmp_unavailable")
}

func (e extracted) loss(name string) float64 {
	s, ok := e.bursts[name]
	if !ok || strings.Contains(s.Message, "icmp_unavailable") {
		return 0
	}
	return s.Mbps
}

func (e extracted) lossText(name string) string {
	return fmt.Sprintf("%.0f%%", e.loss(name))
}

func (e extracted) lossTextOr(name, missing string) string {
	if !e.hasBurst(name) {
		return missing
	}
	return e.lossText(name)
}

func (e extracted) layerOK(name string) bool {
	return e.hasBurst(name) && e.loss(name) == 0 && e.bursts[name].Success
}

func (e extracted) layerOKOrUnknown(name string) bool {
	if !e.hasBurst(name) {
		return true
	}
	return e.layerOK(name)
}

func (e extracted) upstreamLoss() float64 {
	return max(e.loss("internet"), e.loss("isp_hop"))
}

func (e extracted) publicOK() bool { return e.hasPublic && e.publicDNS.Success }
func (e extracted) dohOK() bool    { return e.hasDoH && e.doh.Success }

func (e extracted) dnsMostlyOK() bool {
	ok := 0
	n := 0
	for _, pair := range []struct {
		has bool
		s   Sample
	}{{e.hasPihole, e.pihole}, {e.hasPiholeUDP, e.piholeUDP}, {e.hasPublic, e.publicDNS}, {e.hasDoH, e.doh}} {
		if !pair.has || (probeHealthIssue(pair.s) && !confirmedNetworkFailure(pair.s)) {
			continue
		}
		n++
		if pair.s.Success && pair.s.Severity != Error {
			ok++
		}
	}
	return n > 0 && ok*2 >= n
}

func (e extracted) dnsFailed() bool {
	fails := 0
	n := 0
	for _, pair := range []struct {
		has bool
		s   Sample
	}{{e.hasPihole, e.pihole}, {e.hasPiholeUDP, e.piholeUDP}, {e.hasPublic, e.publicDNS}, {e.hasDoH, e.doh}} {
		if !pair.has || (probeHealthIssue(pair.s) && !confirmedNetworkFailure(pair.s)) {
			continue
		}
		n++
		if confirmedNetworkFailure(pair.s) || !pair.s.Success {
			fails++
		}
	}
	return n > 0 && fails*2 >= n
}

func (e extracted) piholeHealthy() bool {
	if e.hasBurst("pihole") {
		return e.layerOK("pihole")
	}
	return (e.hasPihole || e.hasPiholeUDP) && (!e.hasPihole || e.pihole.Success) && (!e.hasPiholeUDP || e.piholeUDP.Success)
}

func (e extracted) tcpIPHealthy() bool {
	if len(e.tcp) == 0 {
		return false
	}
	for _, t := range e.tcp {
		if !t.Success || t.Severity == Error {
			return false
		}
	}
	return true
}

func (s Sample) sustainedTCPDeviation() bool {
	return s.ProbeType == "tcp" && s.details != nil && s.details.DeviationP95MS > 0
}

// A hostname dial also includes resolution and possibly other address attempts.
func (s Sample) slowDialFastConnect() bool {
	return s.Success && s.DurationMS > 250 && s.ConnectMS > 0 && s.ConnectMS <= 250 &&
		!s.sustainedTCPDeviation() && s.connectEvidence() != retryConfirmed
}

func (s Sample) tcpConnectHealthy() bool {
	return s.Success && (!s.diagnosticSymptom() || s.slowDialFastConnect())
}

func (s Sample) dialTiming() string {
	text := fmt.Sprintf("TCP dial %.1f ms; successful connect %.1f ms.", s.DurationMS, s.ConnectMS)
	if s.details != nil && s.details.ResolveMS != nil {
		text += fmt.Sprintf(" Name resolution took %.1f ms.", *s.details.ResolveMS)
	}
	return text
}

func (e extracted) tcpCounts() (bad, good, retrans int, badName string) {
	peers := map[string]bool{}
	retries := map[string]bool{}
	for _, t := range e.tcp {
		key := t.destination()
		if key == "" || probeHealthIssue(t) || t.NetworkResult == networkParentCancelled {
			continue
		}
		if t.tcpConnectHealthy() {
			if _, ok := peers[key]; !ok {
				peers[key] = true
			}
			continue
		}
		peers[key] = false
		if badName == "" {
			badName = t.Target
		}
		if ev := t.connectEvidence(); ev == retrySuspected || ev == retryConfirmed {
			retries[key] = true
		}
	}
	for _, ok := range peers {
		if ok {
			good++
		} else {
			bad++
		}
	}
	return bad, good, len(retries), badName
}

type httpAlertTiming struct{ connect, tls, ttfb float64 }

func (s Sample) forHTTPAlert() Sample {
	if t := s.alertHTTP; t != nil {
		s.ConnectMS, s.TLSMS, s.TTFBMS = t.connect, t.tls, t.ttfb
	}
	return s
}

// Alert keys and mail thresholds predate peer deduplication and TCP_INFO.
// Count named controls and whole dials here only, never as evidence of loss.
func (e extracted) legacyAlert() (string, Severity) {
	if local := e.localDiagnosis(); local.Classification != "" {
		return local.Classification, local.Severity
	}
	bad, good := 0, 0
	timing := false
	for _, s := range e.tcp {
		if s.Severity == Info && s.Success {
			good++
			continue
		}
		bad++
		timing = timing || retransmissionSuspected(s.DurationMS)
	}
	if bad == 1 && good > 0 && e.layerOKOrUnknown("gateway") && e.dnsMostlyOK() {
		return "destination_or_route_specific", Warning
	}
	e.http = e.http.forHTTPAlert()
	// Fast TLS failures used to follow the generic HTTP failure rule.
	if e.http.Severity != Info && e.http.TLSMS > slowTLSMS && e.httpTLSOnly() {
		return "tls_or_remote_service", Warning
	}
	if e.httpServerOnly() {
		return "http_or_server", Warning
	}
	loss := e.upstreamLoss()
	localOK := e.piholeHealthy() || !e.hasPihole && !e.hasPiholeUDP && !e.hasBurst("pihole")
	if e.layerOKOrUnknown("gateway") && localOK && (loss > 0 || timing && (bad >= 2 || good == 0 && e.httpConnectSlow())) {
		if bad >= 2 || loss >= 20 {
			return "wan_or_isp_packet_loss", Error
		}
		return "wan_or_isp_packet_loss", Warning
	}
	if bad > 0 && e.dnsMostlyOK() {
		return "tcp_connect_establishment", Warning
	}
	return "unknown", Warning
}

func (e extracted) httpConnectSlow() bool {
	return e.hasHTTP && (e.http.connectFailed || e.http.ConnectMS > 250)
}

func (e extracted) httpTLSOnly() bool {
	if !e.hasHTTP || !e.http.tlsSymptom() {
		return false
	}
	connectOK := e.http.ConnectMS > 0 && e.http.ConnectMS <= 250 && !e.http.connectFailed
	return connectOK && e.dnsMostlyOK()
}

func (s Sample) tlsSymptom() bool {
	return s.TLSMS > slowTLSMS || !s.Success && s.ProbeStage == stageTLS
}

func (e extracted) httpServerOnly() bool {
	if !e.hasHTTP || e.http.Severity == Info {
		return false
	}
	connectOK := e.http.ConnectMS > 0 && e.http.ConnectMS <= 250 && !e.http.connectFailed
	tlsOK := e.http.TLSMS <= slowTLSMS
	return connectOK && tlsOK && e.dnsMostlyOK() && (e.http.TTFBMS > 1000 || e.http.StatusCode >= 400 || !e.http.Success)
}

func (e extracted) nicRising() bool {
	return e.nic != nil && (e.nic.Bytes > 0 || e.nic.StatusCode > 0 || e.nic.DNSMS > 0 || e.nic.ConnectMS > 0)
}
