package app

import (
	"context"
	"errors"
	"net"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

type limitKey struct{}
type byteLimit struct{ remaining atomic.Int64 }

// Reserve before I/O, including TLS and headers. Kernel overhead and retransmits are not application bytes.
func (b *byteLimit) reserve(n int) int {
	for {
		left := b.remaining.Load()
		take := min(int64(n), left)
		if b.remaining.CompareAndSwap(left, left-take) {
			return int(take)
		}
	}
}

var errBudget = errors.New("diagnostic byte limit reached")

func (c *measuredConn) Read(p []byte) (int, error) {
	if c.limit == nil {
		return c.Conn.Read(p)
	}
	n := c.limit.reserve(len(p))
	if n == 0 {
		return 0, errBudget
	}
	read, err := c.Conn.Read(p[:n])
	c.limit.remaining.Add(int64(n - read))
	return read, err
}

func (c *measuredConn) Write(p []byte) (int, error) {
	if c.limit != nil && c.limit.reserve(len(p)) != len(p) {
		return 0, errBudget
	}
	return c.Conn.Write(p)
}

func (a *App) startExtended(ctx context.Context, e *episode) {
	d := &a.evidence
	// Keep the eligibility check and the durable rate-limit reservation together.
	d.settingsMu.Lock()
	defer d.settingsMu.Unlock()
	set := func(state string) {
		if _, err := a.db.ExecContext(ctx, `UPDATE diagnostic_windows SET collection=? WHERE id=?`, state, e.id); err != nil {
			d.dropped.Add(1)
		}
	}
	settings := a.measurements(ctx)
	if !a.extendedEnabled(settings) {
		set("disabled")
		return
	}
	if !d.burst.try() {
		d.skipped.Add(1)
		set("busy_or_cooldown")
		return
	}
	if !a.reserveBurst(ctx, e.id, time.Now()) {
		d.burst.release()
		d.skipped.Add(1)
		set("rate_limited")
		return
	}
	gen := a.historyGeneration.Load()
	if !d.launch(ctx, func(worker context.Context) {
		defer d.burst.done()
		rounds, cancel := context.WithCancel(worker)
		defer cancel()
		d.mu.Lock()
		d.cancelExtended = cancel
		if !a.extendedEnabled(settings) {
			cancel()
		}
		d.mu.Unlock()
		state := a.extendedRounds(rounds, e, gen)
		d.mu.Lock()
		d.cancelExtended = nil
		d.mu.Unlock()
		if worker.Err() == nil && gen == a.historyGeneration.Load() {
			if rounds.Err() != nil {
				state = "disabled"
			}
			set(state)
		}
	}) {
		d.burst.release()
		set("interrupted")
	}
}

// Keep only start times for the safety limit, independent of evidence deletion.
func (a *App) reserveBurst(ctx context.Context, id int64, now time.Time) bool {
	tx, err := a.db.BeginTx(ctx, nil)
	if err != nil {
		return false
	}
	defer tx.Rollback()
	if _, err = tx.ExecContext(ctx, `DELETE FROM diagnostic_bursts WHERE started_at<=?`, dbTime(now.Add(-time.Hour))); err != nil {
		return false
	}
	result, err := tx.ExecContext(ctx, `INSERT INTO diagnostic_bursts SELECT ? WHERE (SELECT COUNT(*) FROM diagnostic_bursts)<6 AND NOT EXISTS(SELECT 1 FROM diagnostic_bursts WHERE started_at>?)`, dbTime(now), dbTime(now.Add(-2*time.Minute)))
	if err != nil {
		return false
	}
	if n, err := result.RowsAffected(); err != nil || n != 1 {
		return false
	}
	result, err = tx.ExecContext(ctx, `UPDATE diagnostic_windows SET collection='running' WHERE id=? AND collection IN ('disabled','pending')`, id)
	if err != nil {
		return false
	}
	n, err := result.RowsAffected()
	return err == nil && n == 1 && tx.Commit() == nil
}

func (a *App) extendedRounds(parent context.Context, e *episode, gen uint64) string {
	c := a.measurements(parent).Diagnostics
	start := time.Now()
	ctx, cancel := context.WithTimeout(parent, c.Duration)
	defer cancel()
	budget := &byteLimit{}
	budget.remaining.Store(256 << 10)
	ctx = context.WithValue(ctx, limitKey{}, budget)
	var probes []func(context.Context) Sample
	publicTCPIndex := -1
	if e.scope == "local_dns" {
		probes = []func(context.Context) Sample{
			func(ctx context.Context) Sample { return probeDNSTCP(ctx, "pihole", a.cfg.LocalDNSAddr) },
			func(ctx context.Context) Sample { return probeDNS(ctx, "pihole-udp", a.cfg.LocalDNSAddr) },
		}
	} else {
		for _, control := range a.cfg.tcpControls() {
			if net.ParseIP(hostOnly(control.Address)) == nil {
				continue
			}
			probes = append(probes, func(ctx context.Context) Sample { return probeTCP(ctx, tcpSampleTarget(control.Name), control.Address) })
			if len(probes) == 2 {
				break
			}
		}
		if !c.PublicTCP {
			publicTCPIndex = len(probes)
			probes = append(probes, func(ctx context.Context) Sample { return probeDNSTCP(ctx, "public-tcp", a.cfg.PublicDNS) })
		}
		probes = append(probes, func(ctx context.Context) Sample { return probeDNS(ctx, "public-dns", a.cfg.PublicDNS) })
		if e.httpPeer != "" && !strings.ContainsAny(a.cfg.HTTPURL, "?#@") {
			probes = append(probes, func(ctx context.Context) Sample {
				// Pin the routine peer without another DNS lookup. Keep HTTP authority and TLS SNI.
				client := smallClient("", false)
				tr := client.Transport.(*http.Transport)
				dial := tr.DialContext
				tr.DialContext = func(dialCtx context.Context, network, _ string) (net.Conn, error) {
					// net/http detaches dials from request cancellation, even for one-shot transports.
					dialCtx, cancel := context.WithCancel(dialCtx)
					defer cancel()
					stop := context.AfterFunc(ctx, cancel)
					defer stop()
					conn, err := dial(dialCtx, network, e.httpPeer)
					if err == nil {
						context.AfterFunc(ctx, func() { _ = conn.Close() })
					}
					return conn, err
				}
				s := measureHTTP(ctx, client, "http", a.cfg.HTTPURL, 512, a.cfg.HTTPExpectedStatus)
				s.Target = "http"
				return s
			})
		}
	}
	state := "completed"
	for round := 0; round < 4 && time.Duration(round)*c.Interval < c.Duration; round++ {
		if round > 0 {
			select {
			case <-ctx.Done():
				return "deadline"
			case <-time.After(time.Until(start.Add(time.Duration(round) * c.Interval))):
			}
		}
		roundCtx, stop := context.WithDeadline(ctx, start.Add(time.Duration(round+1)*c.Interval))
		deadline, _ := roundCtx.Deadline()
		missedDeadline := func() bool {
			// A socket can time out before the context timer fires. Cancellation is not a timeout.
			err := roundCtx.Err()
			return err == context.DeadlineExceeded || err == nil && !time.Now().Before(deadline)
		}
		var wg sync.WaitGroup
		slots := make(chan struct{}, c.Concurrency)
		for i, probe := range probes {
			select {
			case slots <- struct{}{}:
			case <-roundCtx.Done():
				a.evidence.skipped.Add(1)
				continue
			}
			if roundCtx.Err() != nil || budget.remaining.Load() <= 0 {
				<-slots
				a.evidence.skipped.Add(1)
				break
			}
			// Scheduled DNS may have been enabled while waiting for a slot.
			if i == publicTCPIndex && a.currentDiagnostics().Diagnostics.PublicTCP {
				<-slots
				continue
			}
			wg.Go(func() {
				defer func() { <-slots }()
				s := probe(roundCtx)
				s.Message = ""
				if budget.remaining.Load() <= 0 {
					s.NetworkResult, s.ProbeControl = networkUnknown, probeInternalError
				} else if (s.NetworkResult == networkParentCancelled || strings.HasSuffix(s.NetworkResult, "_timeout")) && missedDeadline() {
					s.NetworkResult, s.ProbeControl = networkUnknown, probeCollectionDeadline
				}
				// The final round's deadline ends network I/O, not its own evidence write.
				a.recordObservation(parent, gen, s.CreatedAt, e.id, 0, "burst", s.Target, projectSample(s))
			})
		}
		wg.Wait()
		if missedDeadline() {
			a.evidence.deadlines.Add(1)
			state = "incomplete"
		}
		stop()
		if budget.remaining.Load() <= 0 {
			return "byte_limit"
		}
		if ctx.Err() != nil {
			return "deadline"
		}
	}
	return state
}
