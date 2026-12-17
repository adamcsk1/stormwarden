package app

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"sync"
	"time"
)

type measuredSample struct {
	Sample
	Details         *probeDetails `json:"details,omitempty"`
	Retry           retryEvidence `json:"connect_evidence,omitempty"`
	Sockets         []tcpSnapshot `json:"sockets,omitempty"`
	Comparison      string        `json:"comparison,omitempty"`
	DurationMissing bool          `json:"duration_missing,omitempty"`
}

func projectSample(s Sample) measuredSample {
	s.CreatedAt = s.CreatedAt.UTC()
	m := measuredSample{Sample: s, Details: s.details, Sockets: s.sockets, DurationMissing: !s.HasDuration()}
	if s.details != nil && s.details.Version > 0 && s.details.Transport != "" && s.details.Transport != "udp" {
		m.Retry = s.connectEvidence()
	}
	return m
}

type connectionPair struct {
	mu            sync.Mutex
	client        *http.Client
	created, next time.Time
	busy          bool
	previous      string
}

func (p *connectionPair) close() {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.reset()
	p.next = time.Time{}
}

func (p *connectionPair) reset() {
	if p.client != nil {
		p.client.CloseIdleConnections()
	}
	p.client = nil
	p.previous = ""
}

const smallRequestTimeout = 5 * time.Second

func smallClient(resolver string, persistent bool) *http.Client {
	tr := probeTransport(resolver)
	tr.DisableKeepAlives = !persistent
	// Match the routine request's gzip negotiation only for paired probes.
	tr.DisableCompression = !persistent
	tr.MaxConnsPerHost = 1
	tr.MaxIdleConns = 1
	tr.MaxIdleConnsPerHost = 1
	tr.IdleConnTimeout = 75 * time.Second
	tr.MaxResponseHeaderBytes = 8192
	return &http.Client{Transport: tr, Timeout: smallRequestTimeout, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
}

func compareConnection(fresh, warm Sample, previous string) string {
	f, w := fresh.details, warm.details
	if warm.ProbeControl == probeHeaderLimit {
		return "unmatched"
	}
	if f == nil || w == nil || !validObservation(fresh) || !validObservation(warm) {
		return "unavailable"
	}
	if f.Redirects != 0 || w.Redirects != 0 {
		return "unmatched"
	}
	if w.Reconnects > 0 {
		return "retried"
	}
	if previous == "" {
		return "warm_up"
	}
	if w.Reused == nil {
		return "unavailable"
	}
	if !*w.Reused || previous != w.Connection {
		return "reconnected"
	}
	skew := fresh.CreatedAt.Sub(warm.CreatedAt)
	if skew.Abs() > time.Second || f.Reconnects > 0 || f.Peer == "" || f.Peer != w.Peer || f.Family != w.Family || f.Reused != nil && *f.Reused || f.Capped || w.Capped {
		return "unmatched"
	}
	if !fresh.Success && fresh.ProbeStage == stageConnect && warm.Success {
		return "fresh_connect_failed_reuse_ok_protocol_unverified"
	}
	// A shared stall can outlast the persistent deadline. Require the fresh
	// response within five seconds of both starts before contrasting a timeout.
	if fresh.Success && strings.HasSuffix(warm.NetworkResult, "_timeout") && fresh.DurationMS >= ms(smallRequestTimeout-max(0, skew)) {
		return "unmatched"
	}
	if f.Protocol == "" || w.Protocol == "" {
		if fresh.Success && !warm.Success {
			return "reuse_failed_fresh_ok_protocol_unverified"
		}
		return "protocol_unverified"
	}
	if f.Reused == nil || f.Protocol != w.Protocol || fresh.StatusCode != warm.StatusCode || fresh.Success && warm.Success && (fresh.Bytes != warm.Bytes || fresh.bodyHash != warm.bodyHash) {
		return "unmatched"
	}
	if !warm.Success || !fresh.Success {
		return "transfer_failed"
	}
	return "comparable_reuse"
}

func (a *App) startComparisons(ctx context.Context, now time.Time, cycle string) chan Sample {
	c := a.measurements(ctx).Diagnostics
	d := &a.evidence
	gen := a.historyGeneration.Load()
	if c.PublicTCP {
		d.launch(ctx, func(ctx context.Context) {
			deadline, cancel := context.WithTimeout(ctx, 5*time.Second)
			defer cancel()
			s := probeDNSTCP(deadline, "public-tcp", a.cfg.PublicDNS)
			s.details.Cycle = cycle
			s.sockets = nil
			a.recordObservation(ctx, gen, s.CreatedAt, 0, 0, "public-tcp", "public-tcp", projectSample(s))
		})
	}
	if !c.Pair {
		return nil
	}
	p := &d.pair
	p.mu.Lock()
	current := a.currentDiagnostics().Diagnostics
	if !current.Pair || current.TCPOff != c.TCPOff || p.busy || now.Add(time.Second).Before(p.next) {
		p.mu.Unlock()
		return nil
	}
	if p.client == nil || now.Sub(p.created) >= 10*time.Minute {
		if p.client != nil {
			p.client.CloseIdleConnections()
		}
		p.client, p.created, p.previous = smallClient(a.cfg.HTTPDNSAddr, true), now, ""
	}
	client, previous := p.client, p.previous
	p.busy, p.next = true, now.Add(30*time.Second)
	p.mu.Unlock()
	fresh := make(chan Sample, 1)
	if !d.launch(ctx, func(ctx context.Context) {
		s := measureHTTP(ctx, client, "http", a.cfg.HTTPURL, 512, a.cfg.HTTPExpectedStatus)
		s.Target, s.Message = "http", ""
		s.details.Cycle = cycle
		p.mu.Lock()
		p.busy = false
		failed := !s.Success || s.details.Capped || s.details.Redirects != 0
		if failed && ctx.Err() == nil {
			p.next = now.Add(2 * time.Minute)
		}
		if p.client == client {
			p.previous = s.details.Connection
		}
		if failed || p.client != client {
			client.CloseIdleConnections()
		}
		p.mu.Unlock()
		select {
		case <-ctx.Done():
			return
		case peer, ok := <-fresh:
			if !ok {
				return
			}
			m := projectSample(s)
			m.Comparison = compareConnection(peer, s, previous)
			if peer.windowID == 0 && s.Success {
				m.Sockets = nil
			}
			a.recordObservation(ctx, gen, s.CreatedAt, peer.windowID, peer.ID, "pair", "http", m)
		}
	}) {
		p.mu.Lock()
		p.busy = false
		p.mu.Unlock()
		return nil
	}
	return fresh
}

func (a *App) publicTCP(ctx context.Context) (*Sample, error) {
	var raw string
	err := a.db.QueryRowContext(ctx, `SELECT record FROM diagnostic_observations WHERE kind='public-tcp' AND source='public-tcp' ORDER BY created_at DESC,id DESC LIMIT 1`).Scan(&raw)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var m measuredSample
	if err = json.Unmarshal([]byte(raw), &m); err != nil {
		return nil, err
	}
	m.Sample.details = m.Details
	return &m.Sample, nil
}
