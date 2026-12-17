package app

import (
	"context"
	"crypto/tls"
	"net"
	"net/http/httptrace"
	"net/netip"
	"strconv"
	"sync"
	"sync/atomic"
	"time"
)

type retryEvidence string

const (
	retryConfirmed retryEvidence = "tcp_retransmission_confirmed"
	retrySuspected retryEvidence = "tcp_retransmission_suspected"
	retryNone      retryEvidence = "none_observed"
	retryUnknown   retryEvidence = "unavailable"
)

func (s Sample) connectEvidence() retryEvidence {
	if !validObservation(s) || s.details != nil && s.details.Reused != nil && *s.details.Reused {
		return retryUnknown
	}
	switch s.ProbeType {
	case "tcp", "http", "asset", "transfer", "doh":
	case "dns":
		if s.details == nil || s.details.Transport != "tcp" {
			return retryUnknown
		}
	default:
		return retryUnknown
	}
	if s.details != nil && s.details.ConnectRetries != nil {
		if *s.details.ConnectRetries > 0 {
			return retryConfirmed
		}
		return retryNone
	}
	if s.ID != 0 && (s.details == nil || s.details.Version == 0) {
		return retryUnknown
	}
	if retransmissionSuspected(s.ConnectMS) {
		return retrySuspected
	}
	return retryUnknown
}

type connectAttempt struct {
	Peer   string  `json:"peer"`
	MS     float64 `json:"ms"`
	Result string  `json:"result"`
}

type tcpSnapshot struct {
	At         time.Time `json:"at"`
	OffsetMS   float64   `json:"offset_ms"`
	Phase      string    `json:"phase"`
	Connection string    `json:"connection"`
	Source     string    `json:"source"`
	State      uint8     `json:"state"`
	Backoff    uint8     `json:"retransmits"`
	Lost       uint32    `json:"lost"`
	CWND       uint32    `json:"cwnd_segments"`
	RTT        *float64  `json:"rtt_ms,omitempty"`
	Variation  *float64  `json:"rttvar_ms,omitempty"`
	RTO        *float64  `json:"rto_ms,omitempty"`
	Total      *uint32   `json:"total_retrans,omitempty"`
}

var observationSequence atomic.Uint64
var processPrefix = strconv.FormatInt(time.Now().UnixNano(), 36)

func observationID() string {
	return processPrefix + "-" + strconv.FormatUint(observationSequence.Add(1), 36)
}

func newDetails(transport string) *probeDetails {
	return &probeDetails{Version: 1, Attempt: observationID(), Transport: transport}
}

func (d *probeDetails) setPeer(addr string) {
	if p, err := netip.ParseAddrPort(addr); err == nil {
		// Match net.TCPAddr.String as reported by the dial trace, including mapped IPv4.
		ip := p.Addr().Unmap()
		d.Peer = netip.AddrPortFrom(ip, p.Port()).String()
		d.Family = 6
		if ip.Is4() {
			d.Family = 4
		}
	}
}

func (s Sample) destination() string {
	if s.details != nil {
		if p, err := netip.ParseAddrPort(s.details.Peer); err == nil {
			return p.Addr().Unmap().String()
		}
		if s.details.Version != 0 {
			return ""
		}
	}
	return s.Target
}

type phaseKey struct{}

// Keep the socket identity on the connection, not on a request that may be retried.
type measuredConn struct {
	net.Conn
	limit   *byteLimit
	id      string
	created time.Time
	off     bool
	mu      sync.Mutex
	last    *tcpSnapshot
}

func (c *measuredConn) snapshot() (*tcpSnapshot, string) {
	if c.off {
		return nil, "disabled"
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.last != nil {
		v := *c.last
		return &v, ""
	}
	return socketInfo(c.Conn)
}

func (c *measuredConn) Close() error {
	if !c.off {
		c.mu.Lock()
		if c.last == nil {
			c.last, _ = socketInfo(c.Conn)
		}
		c.mu.Unlock()
	}
	return c.Conn.Close()
}

func ownedConnection(c net.Conn) *measuredConn {
	if tlsConn, ok := c.(*tls.Conn); ok {
		c = tlsConn.NetConn()
	}
	m, _ := c.(*measuredConn)
	return m
}

func measuredDialer(dialer net.Dialer) func(context.Context, string, string) (net.Conn, error) {
	return func(ctx context.Context, network, address string) (net.Conn, error) {
		limit, _ := ctx.Value(limitKey{}).(*byteLimit)
		t, _ := ctx.Value(phaseKey{}).(*phaseTrace)
		if network == "udp" && limit != nil {
			c, err := dialer.DialContext(ctx, network, address)
			if err != nil {
				return nil, err
			}
			return &measuredConn{Conn: c, limit: limit, off: true}, nil
		}
		if t == nil || network == "udp" {
			return dialer.DialContext(ctx, network, address)
		}
		d := dialer
		settings, _ := ctx.Value(measurementKey{}).(*diagnosticSettings)
		off := settings != nil && settings.Diagnostics.TCPOff
		_, literalErr := netip.ParseAddrPort(address)
		var retained failedSocket
		if !off && literalErr == nil {
			d.ControlContext = retained.hold
			defer retained.close()
		}
		conn, err := d.DialContext(ctx, network, address)
		m := &measuredConn{Conn: conn, id: observationID(), created: time.Now(), off: off, limit: limit}
		var snap *tcpSnapshot
		status := "disabled"
		if conn != nil {
			address = conn.RemoteAddr().String()
			snap, status = m.snapshot()
		} else if !off {
			snap, status = retained.info()
		}
		t.mu.Lock()
		// net/http may hand the request an idle socket while its dial is still running.
		if t.conn == nil {
			t.dialPeer = address
			t.connection = m.id
			t.status = status
			t.snapshots = nil
			t.addSnapshot(snap, "connect")
		}
		t.mu.Unlock()
		if err != nil {
			return nil, err
		}
		return m, nil
	}
}

func (t *phaseTrace) addSnapshot(s *tcpSnapshot, phase string) {
	if s == nil {
		return
	}
	s.Phase, s.Connection, s.OffsetMS = phase, t.connection, ms(s.At.Sub(t.probeStart))
	s.At = s.At.UTC()
	t.snapshots = append(t.snapshots, *s)
}

func (t *phaseTrace) gotConn(info httptrace.GotConnInfo) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.stage = stageWrite
	if t.reused != nil {
		t.reconnects++
	}
	t.reused = &info.Reused
	t.idle = nil
	if info.WasIdle {
		t.idle = new(ms(info.IdleTime))
	}
	t.conn = ownedConnection(info.Conn)
	t.dialPeer = info.Conn.RemoteAddr().String()
	if t.conn != nil {
		if t.connection != t.conn.id || info.Reused {
			t.snapshots = nil
		}
		t.connection = t.conn.id
		t.age = new(ms(time.Since(t.conn.created)))
		s, status := t.conn.snapshot()
		if info.Reused {
			t.status = status
		}
		t.addSnapshot(s, "request")
	}
	t.writeStart = time.Now()
}

func (t *phaseTrace) finishSocket(s *Sample) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.conn != nil {
		snap, _ := t.conn.snapshot()
		t.addSnapshot(snap, "end")
	}
	s.sockets = append([]tcpSnapshot(nil), t.snapshots...)
	d := s.details
	d.SocketStatus = t.status
	d.Connection = t.connection
	d.setPeer(t.dialPeer)
	if len(s.sockets) == 0 {
		if d.SocketStatus == "" {
			d.SocketStatus = "unavailable"
		}
		return
	}
	first := s.sockets[0]
	if first.Phase == "connect" {
		d.ConnectRetries = first.Total
		if first.Total == nil {
			d.SocketStatus = "partial"
		}
	}
	if len(s.sockets) < 2 || d.Reconnects > 0 {
		return
	}
	before, after := s.sockets[len(s.sockets)-2], s.sockets[len(s.sockets)-1]
	if after.Phase == "end" && before.Connection == after.Connection && before.Total != nil && after.Total != nil && *after.Total >= *before.Total {
		d.DataRetries = new(*after.Total - *before.Total)
	}
}
