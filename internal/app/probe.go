package app

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"mime"
	"net"
	"net/http"
	"net/http/httptrace"
	"net/url"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

const maxDNSMessageSize = 65535
const probeCleanupMargin = 500 * time.Millisecond

var (
	probeCancellationTotal        atomic.Int64
	probeCancellationTimeoutTotal atomic.Int64
	probeInternalErrorTotal       atomic.Int64
)

// sharedDoHClient is a long-lived Direct DoH client. DisableKeepAlives is
// intentional: this probe measures a fresh TCP/TLS control path (SYN/TLS),
// not keep-alive application DoH. Phase timeouts are bounded; the probe
// context remains the overall deadline. Do not set Client.Timeout.
var sharedDoHClient = &http.Client{Transport: &http.Transport{
	DialContext:           measuredDialer(net.Dialer{Timeout: 4 * time.Second}),
	ForceAttemptHTTP2:     true,
	MaxIdleConns:          4,
	IdleConnTimeout:       90 * time.Second,
	TLSHandshakeTimeout:   4 * time.Second,
	ResponseHeaderTimeout: 4 * time.Second,
	ExpectContinueTimeout: 1 * time.Second,
	DisableKeepAlives:     true,
}}

type connectionTrace struct {
	mu        sync.Mutex
	started   map[string]time.Time
	attempts  []connectAttempt
	connected bool
	alertMS   float64
}

func newConnectionTrace() *connectionTrace {
	return &connectionTrace{started: make(map[string]time.Time)}
}

func (t *connectionTrace) start(network, address string) {
	t.mu.Lock()
	t.started[network+"\x00"+address] = time.Now()
	t.mu.Unlock()
}

func (t *connectionTrace) done(network, address string, err error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	key := network + "\x00" + address
	started := t.started[key]
	delete(t.started, key)
	if started.IsZero() {
		return
	}
	duration := ms(time.Since(started))
	result := networkSuccess
	if err != nil {
		result = transportFailure(err, stageConnect)
		if !t.connected {
			t.alertMS = max(t.alertMS, duration)
		}
	} else {
		t.connected, t.alertMS = true, duration
	}
	if len(t.attempts) < 12 {
		t.attempts = append(t.attempts, connectAttempt{address, duration, result})
	}
}

type phaseTrace struct {
	mu                           sync.Mutex
	stage                        string
	connections                  *connectionTrace
	probeStart                   time.Time
	dnsStart, tlsStart           time.Time
	wroteRequest                 time.Time
	dnsMS, tlsMS, ttfbMS         float64
	alertTLSMS, alertTTFBMS      float64
	conn                         *measuredConn
	dialPeer, connection, status string
	snapshots                    []tcpSnapshot
	resumed, reused              *bool
	age, idle, writeMS           *float64
	writeStart                   time.Time
	priorHTTP                    []Sample
	redirectHop                  string
	reconnects                   int
	attemptStart                 int
}

func newPhaseTrace(started time.Time) *phaseTrace {
	return &phaseTrace{connections: newConnectionTrace(), probeStart: started}
}

func (t *phaseTrace) context(ctx context.Context) context.Context {
	return httptrace.WithClientTrace(context.WithValue(ctx, phaseKey{}, t), t.clientTrace())
}

func (t *phaseTrace) setStage(stage string) {
	t.mu.Lock()
	t.stage = stage
	t.mu.Unlock()
}

func (t *phaseTrace) apply(s *Sample) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.applyLocked(s)
	s.priorHTTP = t.priorHTTP
}

func (t *phaseTrace) applyLocked(s *Sample) {
	s.ProbeStage = t.stage
	s.DNSMS = t.dnsMS
	s.TLSMS = t.tlsMS
	s.TTFBMS = t.ttfbMS
	d := s.details
	d.setPeer(t.dialPeer)
	d.Reused, d.Resumed, d.AgeMS, d.IdleMS, d.WriteMS = t.reused, t.resumed, t.age, t.idle, t.writeMS
	d.Redirects, d.RedirectHop, d.Reconnects = len(t.priorHTTP), t.redirectHop, t.reconnects
	if t.dnsMS > 0 {
		d.ResolveMS = new(t.dnsMS)
	}
	t.connections.mu.Lock()
	defer t.connections.mu.Unlock()
	attempts := t.connections.attempts
	if s.ProbeType == "http" && (d.Redirects > 0 || len(attempts) > 1) {
		// Legacy routing used the last successful dial (or longest failure)
		// and last completed phases, even if the next hop failed during DNS.
		s.alertHTTP = &httpAlertTiming{t.connections.alertMS, t.alertTLSMS, t.alertTTFBMS}
	}
	if len(attempts) > 1 {
		d.Attempts = append([]connectAttempt(nil), attempts...)
	}
	if t.stage == stageDNS || t.reused != nil && *t.reused {
		return
	}
	// A redirect or transparent retry may dial the same peer as a previous request.
	attempts = attempts[t.attemptStart:]
	for _, attempt := range attempts {
		if attempt.Peer == d.Peer && (attempt.Result == networkSuccess || len(attempts) == 1) {
			s.ConnectMS = attempt.MS
		}
	}
	if len(attempts) == 1 && d.Peer == "" && t.dialPeer != "" {
		d.setPeer(attempts[0].Peer)
		s.ConnectMS = attempts[0].MS
	}
}

func (t *phaseTrace) clientTrace() *httptrace.ClientTrace {
	return &httptrace.ClientTrace{
		GetConn: func(hostPort string) {
			t.mu.Lock()
			defer t.mu.Unlock()
			if t.reused != nil {
				if t.stage == stageHeaders || t.stage == stageBody {
					// A later hop can fail after this one recovered. Keep completed
					// phases in memory, and identify the next authority even if DNS fails.
					prior := Sample{ProbeType: "http", Success: true, Severity: Info, details: &probeDetails{}}
					t.applyLocked(&prior)
					if len(t.snapshots) > 0 && t.snapshots[0].Phase == "connect" {
						prior.details.ConnectRetries = t.snapshots[0].Total
					}
					t.priorHTTP = append(t.priorHTTP, prior)
					hash := sha256.Sum256([]byte(strings.ToLower(hostPort)))
					t.redirectHop = hex.EncodeToString(hash[:8])
				} else {
					t.reconnects++
				}
				t.reused, t.resumed, t.conn, t.age, t.idle, t.writeMS = nil, nil, nil, nil, nil, nil
				t.snapshots = nil
				t.connection, t.dialPeer, t.status = "", "", ""
				t.dnsMS, t.tlsMS, t.ttfbMS = 0, 0, 0
				t.wroteRequest = time.Time{}
				t.connections.mu.Lock()
				t.attemptStart = len(t.connections.attempts)
				t.connections.mu.Unlock()
			}
			t.stage = stageConnect
		},
		DNSStart: func(httptrace.DNSStartInfo) {
			t.mu.Lock()
			t.stage = stageDNS
			t.dnsStart = time.Now()
			t.mu.Unlock()
		},
		DNSDone: func(httptrace.DNSDoneInfo) {
			t.mu.Lock()
			if !t.dnsStart.IsZero() {
				t.dnsMS = ms(time.Since(t.dnsStart))
			}
			t.mu.Unlock()
		},
		ConnectStart: func(network, address string) {
			if !strings.HasPrefix(network, "tcp") {
				return
			}
			t.mu.Lock()
			if t.stage == stageDNS || t.stage == stageConnect {
				t.stage = stageConnect
			}
			t.connections.start(network, address)
			t.mu.Unlock()
		},
		ConnectDone: t.connections.done,
		TLSHandshakeStart: func() {
			t.mu.Lock()
			t.stage = stageTLS
			t.tlsStart = time.Now()
			t.mu.Unlock()
		},
		TLSHandshakeDone: func(state tls.ConnectionState, err error) {
			t.mu.Lock()
			if err == nil {
				t.resumed = &state.DidResume
			}
			if !t.tlsStart.IsZero() {
				t.tlsMS = ms(time.Since(t.tlsStart))
				t.alertTLSMS = t.tlsMS
			}
			t.mu.Unlock()
		},
		GotConn: t.gotConn,
		WroteRequest: func(info httptrace.WroteRequestInfo) {
			t.mu.Lock()
			if info.Err != nil {
				t.stage = stageWrite
			} else {
				if t.stage == stageWrite {
					t.stage = stageRequest
				}
				t.wroteRequest = time.Now()
				if !t.writeStart.IsZero() {
					t.writeMS = new(ms(t.wroteRequest.Sub(t.writeStart)))
				}
			}
			t.mu.Unlock()
		},
		GotFirstResponseByte: func() {
			t.mu.Lock()
			t.stage = stageHeaders
			if !t.wroteRequest.IsZero() {
				t.ttfbMS = ms(time.Since(t.wroteRequest))
				t.alertTTFBMS = t.ttfbMS
			} else {
				t.alertTTFBMS = ms(time.Since(t.probeStart))
			}
			t.mu.Unlock()
		},
	}
}

func probeWorkingTimeout(timeout time.Duration) time.Duration {
	if timeout > 2*probeCleanupMargin {
		return timeout - probeCleanupMargin
	}
	working := timeout * 3 / 4
	if working < time.Millisecond {
		return timeout
	}
	return working
}

func timeoutForStage(stage string) string {
	switch stage {
	case stageConnect:
		return networkTCPConnectTimeout
	case stageTLS:
		return networkTLSHandshakeTimeout
	case stageRequest, stageHeaders:
		return networkResponseHeaderTimeout
	case stageBody:
		return networkResponseReadTimeout
	case stageWrite:
		return "write_timeout"
	case stageDNS:
		return "resolution_timeout"
	case stageReadLength, stageRead:
		return networkTCPReadTimeout
	default:
		return networkRequestTimeout
	}
}

func transportFailure(err error, stage string) string {
	// Windows returns Winsock errors, not the portable syscall errno values.
	const wsaConnRefused, wsaConnReset = syscall.Errno(10061), syscall.Errno(10054)
	var netErr net.Error
	switch {
	case errors.Is(err, context.Canceled):
		return networkParentCancelled
	case errors.Is(err, syscall.ECONNREFUSED), runtime.GOOS == "windows" && errors.Is(err, wsaConnRefused):
		return networkTCPRefused
	case errors.Is(err, syscall.ECONNRESET), runtime.GOOS == "windows" && errors.Is(err, wsaConnReset):
		return networkTCPReset
	case errors.As(err, &netErr) && netErr.Timeout():
		return timeoutForStage(stage)
	}
	return networkTransportError
}

func (s *Sample) probeFailure(ctx context.Context, err error) {
	var netErr net.Error
	// A canceled read may return a closed-socket error instead of the context error.
	if ctx.Err() != nil && !errors.Is(err, context.Canceled) && !(errors.As(err, &netErr) && netErr.Timeout()) {
		err = ctx.Err()
	}
	s.NetworkResult = transportFailure(err, s.ProbeStage)
	s.ProbeControl = probeCompleted
	if s.NetworkResult == networkParentCancelled {
		s.ProbeControl = probeCancelledCleanly
	}
	// Even a nested transport error can include response headers or a redirect URL.
	s.Severity, s.Message = Error, s.NetworkLabel()
}

func countProbeControl(control string) {
	switch control {
	case probeCancelledCleanly:
		probeCancellationTotal.Add(1)
	case probeCancellationTimeout:
		probeCancellationTotal.Add(1)
		probeCancellationTimeoutTotal.Add(1)
	case probeInternalError:
		probeInternalErrorTotal.Add(1)
	}
}

func probeTCP(ctx context.Context, name, address string) Sample {
	started := time.Now()
	s := Sample{CreatedAt: started, ProbeType: "tcp", Target: name, Severity: Info, details: newDetails("tcp"), ProbeControl: probeCompleted}
	tr := newPhaseTrace(started)
	tr.setStage(stageConnect)
	conn, err := measuredDialer(net.Dialer{Timeout: 4 * time.Second})(tr.context(ctx), "tcp", address)
	s.DurationMS = ms(time.Since(started))
	tr.apply(&s)
	tr.finishSocket(&s)
	if err != nil {
		s.probeFailure(ctx, err)
		s.Message = fmt.Sprintf("TCP %s: %s", address, s.NetworkLabel())
		return s
	}
	_ = conn.Close()
	s.Success = true
	s.NetworkResult = networkSuccess
	s.Severity, s.Message = classifyLatency(s.DurationMS, "TCP dial")
	if s.Severity == Info {
		s.Message = fmt.Sprintf("TCP %s connected", address)
	} else if s.slowDialFastConnect() {
		s.Message = s.dialTiming()
	} else {
		s.Message += " to " + address
	}
	if s.connectEvidence() == retrySuspected {
		s.Message += " " + retransmissionNote()
	}
	if s.connectEvidence() == retryConfirmed {
		s.Message += " Kernel recorded a retransmission during connect."
	}
	return s
}

func probeDNS(ctx context.Context, target, address string) Sample {
	return probeResolver(ctx, target, address, "udp")
}

func probeDNSTCP(ctx context.Context, target, address string) Sample {
	return probeResolver(ctx, target, address, "tcp")
}

func (s *Sample) validateDNS(response, query []byte, id uint16) error {
	s.ProbeStage = stageValidate
	d, err := validateDNSResponse(response, query, id)
	if d != nil {
		s.details.DNSRCode, s.details.AnswerCount = d.DNSRCode, d.AnswerCount
	}
	return err
}

func probeResolver(ctx context.Context, target, address, network string) Sample {
	started := time.Now()
	s := Sample{CreatedAt: started, ProbeType: "dns", Target: target, Severity: Info, details: newDetails(network), ProbeControl: probeCompleted}
	s.details.Query = "randomized_a"
	id, queryName, query, err := newDNSQuery()
	if err != nil {
		s.Severity, s.Message = Error, err.Error()
		s.NetworkResult, s.ProbeControl = networkUnknown, probeInternalError
		return s
	}
	s.dnsQueryName = queryName
	s.dnsQueryAt = started
	response, err := exchangeDNS(ctx, network, address, query, &s)
	s.DurationMS = ms(time.Since(started))
	s.DNSMS = s.DurationMS
	if err != nil {
		s.probeFailure(ctx, err)
		if network == "udp" {
			switch s.NetworkResult {
			case networkTCPReadTimeout:
				s.NetworkResult = "udp_read_timeout"
			case networkTCPRefused, networkTCPReset:
				s.NetworkResult = "udp_transport_error"
			case networkTCPConnectTimeout:
				s.NetworkResult = "udp_dial_timeout"
			}
		}
		s.Message = s.ProbeStage + ": " + s.NetworkLabel()
		return s
	}
	err = s.validateDNS(response, query, id)
	if err != nil {
		s.Severity, s.Message = Error, err.Error()
		s.NetworkResult = networkDNSProtocolError
		return s
	}
	s.Success = true
	s.NetworkResult = networkSuccess
	s.Severity, s.Message = classifyLatency(s.DurationMS, "DNS response")
	if s.Severity == Info {
		s.Message = dnsSuccessMessage(response, network)
	}
	return s
}

func probeDoH(ctx context.Context, target, endpoint string) (s Sample) {
	started := time.Now()
	s = Sample{CreatedAt: started, ProbeType: "doh", Target: target, Severity: Info, ProbeControl: probeCompleted, details: newDetails("doh")}
	s.details.Query = "randomized_a"
	id, _, query, err := newDNSQuery()
	if err != nil {
		s.Severity, s.Message = Error, err.Error()
		s.NetworkResult, s.ProbeControl = networkUnknown, probeInternalError
		countProbeControl(s.ProbeControl)
		return s
	}
	phases := newPhaseTrace(started)
	req, err := http.NewRequestWithContext(phases.context(ctx), http.MethodPost, endpoint, bytes.NewReader(query))
	if err != nil {
		s.Severity, s.Message = Error, "invalid DoH request"
		s.NetworkResult, s.ProbeControl = networkUnknown, probeInternalError
		countProbeControl(s.ProbeControl)
		return s
	}
	req.Header.Set("Accept", "application/dns-message")
	req.Header.Set("Content-Type", "application/dns-message")
	req.Header.Set("User-Agent", "stormwarden/1.0")
	phases.setStage(stageConnect)
	resp, err := sharedDoHClient.Do(req)
	phases.apply(&s)
	defer phases.finishSocket(&s)
	s.DurationMS = ms(time.Since(started))
	s.DNSMS = s.DurationMS
	if err != nil {
		s.probeFailure(ctx, err)
		if s.ProbeControl == probeCancelledCleanly {
			s.Severity = Warning
		}
		countProbeControl(s.ProbeControl)
		return s
	}
	defer resp.Body.Close()
	s.details.Protocol = resp.Proto
	s.StatusCode = resp.StatusCode
	if resp.StatusCode != http.StatusOK {
		s.ProbeStage = "status"
		s.Severity, s.Message = Error, fmt.Sprintf("unexpected DoH status %d", resp.StatusCode)
		s.NetworkResult = networkHTTPStatusError
		return s
	}
	mediaType, _, err := mime.ParseMediaType(resp.Header.Get("Content-Type"))
	if err != nil || mediaType != "application/dns-message" {
		s.ProbeStage = stageValidate
		s.Severity, s.Message = Error, "invalid DoH content type"
		s.NetworkResult = networkDNSProtocolError
		return s
	}
	phases.setStage(stageBody)
	s.ProbeStage = stageBody
	bodyStarted := time.Now()
	response, err := io.ReadAll(io.LimitReader(resp.Body, maxDNSMessageSize+1))
	s.details.BodyMS = new(ms(time.Since(bodyStarted)))
	s.DurationMS = ms(time.Since(started))
	s.DNSMS = s.DurationMS
	if err != nil {
		s.probeFailure(ctx, err)
		if s.ProbeControl == probeCancelledCleanly {
			s.Severity = Warning
		}
		countProbeControl(s.ProbeControl)
		return s
	}
	if len(response) > maxDNSMessageSize {
		s.details.Capped = true
		s.Severity, s.Message = Error, "oversized DoH response"
		s.NetworkResult = networkDNSProtocolError
		return s
	}
	err = s.validateDNS(response, query, id)
	if err != nil {
		s.Severity, s.Message = Error, err.Error()
		s.NetworkResult = networkDNSProtocolError
		return s
	}
	s.Success = true
	s.NetworkResult = networkSuccess
	s.ProbeControl = probeCompleted
	s.Severity, s.Message = classifyLatency(s.DurationMS, "DoH response")
	if s.Severity == Info {
		s.Message = dnsSuccessMessage(response, "doh")
	}
	return s
}

func exchangeDNS(ctx context.Context, network, address string, query []byte, s *Sample) ([]byte, error) {
	tr := newPhaseTrace(s.CreatedAt)
	tr.setStage(stageConnect)
	conn, err := measuredDialer(net.Dialer{Timeout: 4 * time.Second})(tr.context(ctx), network, address)
	tr.apply(s)
	if network == "tcp" {
		tr.mu.Lock()
		tr.conn = ownedConnection(conn)
		tr.mu.Unlock()
		defer tr.finishSocket(s)
	}
	if err != nil {
		return nil, err
	}
	s.details.setPeer(conn.RemoteAddr().String())
	defer conn.Close()
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()
	deadline := time.Now().Add(4 * time.Second)
	if contextDeadline, ok := ctx.Deadline(); ok && contextDeadline.Before(deadline) {
		deadline = contextDeadline
	}
	if err := conn.SetDeadline(deadline); err != nil {
		return nil, err
	}
	packet := query
	if network == "tcp" {
		packet = make([]byte, len(query)+2)
		binary.BigEndian.PutUint16(packet, uint16(len(query)))
		copy(packet[2:], query)
	}
	s.ProbeStage = stageWrite
	start := time.Now()
	_, err = conn.Write(packet)
	s.details.WriteMS = new(ms(time.Since(start)))
	if err != nil {
		return nil, err
	}
	start = time.Now()
	defer func() { s.details.ReadMS = new(ms(time.Since(start))) }()
	if network == "udp" {
		s.ProbeStage = stageRead
		response := make([]byte, 4096)
		n, err := conn.Read(response)
		return response[:n], err
	}
	s.ProbeStage = stageReadLength
	reader := bufio.NewReader(conn)
	lengthBytes := make([]byte, 2)
	if _, err := io.ReadFull(reader, lengthBytes); err != nil {
		return nil, err
	}
	response := make([]byte, int(binary.BigEndian.Uint16(lengthBytes)))
	s.ProbeStage = stageRead
	_, err = io.ReadFull(reader, response)
	return response, err
}

func validateDNSResponse(response, query []byte, id uint16) (*probeDetails, error) {
	var queryMessage, responseMessage dnsmessage.Message
	if err := queryMessage.Unpack(query); err != nil {
		return nil, fmt.Errorf("invalid DNS query: %w", err)
	}
	if err := responseMessage.Unpack(response); err != nil {
		return nil, fmt.Errorf("invalid DNS response: %w", err)
	}
	if !responseMessage.Header.Response || responseMessage.Header.OpCode != 0 {
		return nil, errors.New("invalid DNS response flags")
	}
	if responseMessage.Header.ID != id {
		return nil, errors.New("DNS response ID mismatch")
	}
	if responseMessage.Header.Truncated {
		return nil, errors.New("DNS response was truncated")
	}
	if len(queryMessage.Questions) != 1 || len(responseMessage.Questions) != 1 {
		return nil, errors.New("DNS response question count mismatch")
	}
	want, got := queryMessage.Questions[0], responseMessage.Questions[0]
	if want.Name.String() != got.Name.String() || want.Type != got.Type || want.Class != got.Class {
		return nil, errors.New("DNS response question mismatch")
	}
	rcode, count := int(responseMessage.Header.RCode), len(responseMessage.Answers)
	details := &probeDetails{DNSRCode: &rcode, AnswerCount: &count}
	if responseMessage.Header.RCode != dnsmessage.RCodeSuccess && responseMessage.Header.RCode != dnsmessage.RCodeNameError {
		return details, fmt.Errorf("DNS response code %d", responseMessage.Header.RCode)
	}
	if !responseMessage.Header.RecursionAvailable {
		return details, errors.New("DNS recursion unavailable")
	}
	if len(responseMessage.Answers) > 0 {
		return details, nil
	}
	for _, authority := range responseMessage.Authorities {
		if authority.Header.Type == dnsmessage.TypeSOA {
			if _, ok := authority.Body.(*dnsmessage.SOAResource); ok {
				return details, nil
			}
		}
	}
	return details, errors.New("DNS negative response lacks SOA authority")
}

func newDNSQuery() (uint16, string, []byte, error) {
	random := make([]byte, 10)
	if _, err := rand.Read(random); err != nil {
		return 0, "", nil, err
	}
	id := binary.BigEndian.Uint16(random[:2])
	domain := hex.EncodeToString(random[2:]) + ".example.com"
	return id, domain, dnsQuery(id, domain), nil
}

func dnsSuccessMessage(response []byte, transport string) string {
	if len(response) >= 4 && response[3]&0x0f == 3 {
		return "healthy randomized NXDOMAIN over " + transport
	}
	if len(response) >= 8 && binary.BigEndian.Uint16(response[6:8]) == 0 {
		return "healthy randomized NODATA over " + transport
	}
	return "healthy randomized answer over " + transport
}

func dnsQuery(id uint16, domain string) []byte {
	packet := make([]byte, 12)
	binary.BigEndian.PutUint16(packet[0:2], id)
	binary.BigEndian.PutUint16(packet[2:4], 0x0100)
	binary.BigEndian.PutUint16(packet[4:6], 1)
	for _, label := range strings.Split(domain, ".") {
		packet = append(packet, byte(len(label)))
		packet = append(packet, label...)
	}
	packet = append(packet, 0, 0, 1, 0, 1)
	return packet
}

func probeHTTP(ctx context.Context, probeType, url string, limit int64) Sample {
	return probeHTTPStatus(ctx, probeType, url, limit, 0)
}

func probeHTTPStatus(ctx context.Context, probeType, url string, limit int64, expectedStatus int) Sample {
	return probeHTTPStatusResolver(ctx, probeType, url, limit, expectedStatus, "")
}

func probeHTTPStatusResolver(ctx context.Context, probeType, url string, limit int64, expectedStatus int, dnsAddress string) Sample {
	return measureHTTP(ctx, &http.Client{Transport: probeTransport(dnsAddress)}, probeType, url, limit, expectedStatus)
}

func probeTransport(dnsAddress string) *http.Transport {
	dialer := &net.Dialer{Timeout: 4 * time.Second}
	if dnsAddress != "" {
		dialer.Resolver = &net.Resolver{PreferGo: true, Dial: func(resolveCtx context.Context, network, _ string) (net.Conn, error) {
			if strings.HasPrefix(network, "udp") {
				network = "udp"
			} else {
				network = "tcp"
			}
			return (&net.Dialer{}).DialContext(resolveCtx, network, dnsAddress)
		}}
	}
	return &http.Transport{DisableKeepAlives: true, TLSHandshakeTimeout: 4 * time.Second, DialContext: measuredDialer(*dialer)}
}

func responseHeaderLimit(err error) bool {
	// net/http has no sentinel for MaxResponseHeaderBytes. Match the transport
	// error itself, not the URL or server text in a wrapping error.
	for cause := errors.Unwrap(err); cause != nil; cause = errors.Unwrap(cause) {
		if strings.HasPrefix(cause.Error(), "net/http: server response headers exceeded ") {
			return true
		}
	}
	return false
}

func measureHTTP(ctx context.Context, client *http.Client, probeType, url string, limit int64, expectedStatus int) (s Sample) {
	started := time.Now()
	s = Sample{CreatedAt: started, ProbeType: probeType, Target: redactURL(url), Severity: Info, ProbeControl: probeCompleted, details: newDetails("http")}
	phases := newPhaseTrace(started)
	req, err := http.NewRequestWithContext(phases.context(ctx), http.MethodGet, url, nil)
	if err != nil {
		s.Severity, s.Message, s.NetworkResult, s.ProbeControl = Error, "invalid HTTP request", networkUnknown, probeInternalError
		return s
	}
	req.Header.Set("User-Agent", "stormwarden/1.0")
	resp, err := client.Do(req)
	phases.apply(&s)
	defer phases.finishSocket(&s)
	if err != nil {
		s.connectFailed = isTCPConnectFailure(err)
		s.DurationMS = ms(time.Since(started))
		if tr, ok := client.Transport.(*http.Transport); ok && tr.MaxResponseHeaderBytes > 0 && responseHeaderLimit(err) {
			s.details.Capped = true
			s.Severity, s.NetworkResult, s.ProbeControl = Error, networkUnknown, probeHeaderLimit
			s.Message = s.ControlLabel()
			return s
		}
		s.probeFailure(ctx, err)
		return s
	}
	defer resp.Body.Close()
	s.details.Protocol = resp.Proto
	s.DurationMS = ms(time.Since(started))
	s.StatusCode = resp.StatusCode
	// A stopped redirect (or one without Location) has no next GetConn hook.
	switch resp.StatusCode {
	case http.StatusMovedPermanently, http.StatusFound, http.StatusSeeOther, http.StatusTemporaryRedirect, http.StatusPermanentRedirect:
		s.details.Redirects++
	}
	statusInvalid := expectedStatus > 0 && resp.StatusCode != expectedStatus
	if expectedStatus == 0 {
		statusInvalid = resp.StatusCode < 200 || resp.StatusCode >= 400
	}
	if statusInvalid {
		s.NetworkResult, s.ProbeStage = networkHTTPStatusError, "status"
		s.Severity, s.Message = Error, fmt.Sprintf("unexpected HTTP status %d", resp.StatusCode)
		return s
	}
	bodyReadStarted := time.Now()
	s.ProbeStage = stageBody
	s.details.BodyRead = true
	// Compare small responses without retaining payloads or exporting fingerprints.
	body := io.LimitReader(resp.Body, limit)
	if probeType == "http" && limit <= 512 {
		h := sha256.New()
		s.Bytes, err = io.Copy(h, body)
		copy(s.bodyHash[:], h.Sum(nil))
	} else {
		s.Bytes, err = io.Copy(io.Discard, body)
	}
	s.DurationMS = ms(time.Since(started))
	bodyDuration := time.Since(bodyReadStarted)
	s.details.BodyMS = new(ms(bodyDuration))
	s.details.Capped = s.Bytes == limit && resp.ContentLength != limit
	if err != nil {
		s.probeFailure(ctx, err)
		return s
	}
	s.Success = true
	s.NetworkResult = networkSuccess
	if (probeType == "transfer" || probeType == "asset") && s.Bytes > 0 {
		if bodyDuration <= 0 {
			bodyDuration = time.Microsecond
		}
		s.Mbps = float64(s.Bytes*8) / bodyDuration.Seconds() / 1_000_000
	}
	if probeType == "transfer" {
		if s.Bytes != limit {
			s.NetworkResult = "short_transfer"
			s.Success, s.Severity, s.Message = false, Error, fmt.Sprintf("short transfer: received %d of %d bytes", s.Bytes, limit)
			return s
		}
		if s.Mbps < 1 {
			s.Severity, s.Message = Error, "transfer below 1 Mbps"
			return s
		}
		if s.Mbps < 5 {
			s.Severity, s.Message = Warning, "transfer below 5 Mbps"
			return s
		}
	}
	if s.TTFBMS > 3000 {
		s.Severity, s.Message = Error, "TTFB above 3 seconds"
		return s
	}
	if s.TTFBMS > 1000 {
		s.Severity, s.Message = Warning, "TTFB above 1 second"
		return s
	}
	s.Severity, s.Message = Info, "healthy"
	return s
}

func isTCPConnectFailure(err error) bool {
	var dnsErr *net.DNSError
	if errors.As(err, &dnsErr) {
		return false
	}
	var networkErr *net.OpError
	return errors.As(err, &networkErr) && networkErr.Op == "dial"
}

func classifyLatency(value float64, label string) (Severity, string) {
	if value > 3000 {
		return Error, fmt.Sprintf("%s above 3 seconds", label)
	}
	if value > 250 {
		return Warning, fmt.Sprintf("%s above 250 ms", label)
	}
	return Info, "healthy"
}

func ms(d time.Duration) float64 { return float64(d.Microseconds()) / 1000 }

func transferURL(configured string, bytes int64) string {
	parsed, err := url.Parse(configured)
	if err != nil {
		return configured
	}
	query := parsed.Query()
	query.Set("bytes", fmt.Sprintf("%d", bytes))
	parsed.RawQuery = query.Encode()
	return parsed.String()
}

func redactURL(value string) string {
	parsed, err := url.Parse(value)
	if err != nil || parsed.Opaque != "" {
		return "invalid-url"
	}
	parsed.User = nil
	parsed.RawQuery = ""
	parsed.Fragment = ""
	return parsed.String()
}
