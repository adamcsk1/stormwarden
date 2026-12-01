package app

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestRecoveryTiming(t *testing.T) {
	now := time.Date(2026, 12, 1, 14, 32, 0, 0, time.UTC)
	for _, tc := range []struct {
		name   string
		change func(*recoveryView, *recoveryMonitor, *bool)
		reason string
		delay  time.Duration
		status string
	}{
		{"fallback", nil, "5G fallback", 6 * time.Minute, "condition must persist"},
		{"outage", func(v *recoveryView, m *recoveryMonitor, configured *bool) {
			m.Network, m.OutageSince = "outage", now.Add(-30*time.Second)
		}, "Internet loss", 90 * time.Second, "final checks must pass"},
		{"ready fallback before recent outage", func(v *recoveryView, m *recoveryMonitor, configured *bool) {
			m.FallbackSince, m.Network, m.OutageSince = now.Add(-11*time.Minute), "outage", now.Add(-time.Minute)
		}, "5G fallback", -time.Minute, "final checks must pass"},
		{"ready outage takes priority", func(v *recoveryView, m *recoveryMonitor, configured *bool) {
			m.FallbackSince, m.Network, m.OutageSince = now.Add(-11*time.Minute), "outage", now.Add(-3*time.Minute)
		}, "Internet loss", -time.Minute, "final checks must pass"},
		{"cooldown", func(v *recoveryView, m *recoveryMonitor, configured *bool) {
			v.NextAllowed = now.Add(20 * time.Minute)
		}, "5G fallback", 20 * time.Minute, "Cooldown active"},
		{"degradation threshold after cooldown", func(v *recoveryView, m *recoveryMonitor, configured *bool) {
			v.NextAllowed = now.Add(time.Minute)
		}, "5G fallback", 6 * time.Minute, "Cooldown active"},
		{"cleared", func(v *recoveryView, m *recoveryMonitor, configured *bool) {
			m.FallbackSince = time.Time{}
		}, "", 0, "No active degradation"},
		{"unknown carrier clears estimate", func(v *recoveryView, m *recoveryMonitor, configured *bool) {
			m.CarrierKnown, m.FallbackSince = false, time.Time{}
		}, "", 0, "Waiting for carrier evidence"},
		{"outage with unknown carrier", func(v *recoveryView, m *recoveryMonitor, configured *bool) {
			m.CarrierKnown, m.FallbackSince = false, time.Time{}
			m.Network, m.OutageSince = "outage", now.Add(-time.Minute)
		}, "Internet loss", time.Minute, "final checks must pass"},
		{"disabled", func(v *recoveryView, m *recoveryMonitor, configured *bool) {
			v.Settings.Enabled = false
		}, "", 0, "disabled"},
		{"not configured", func(v *recoveryView, m *recoveryMonitor, configured *bool) {
			*configured = false
		}, "", 0, "not configured"},
		{"storage failure", func(v *recoveryView, m *recoveryMonitor, configured *bool) {
			v.Error = "Recovery state unavailable; automatic restart is blocked."
		}, "", 0, "state unavailable"},
		{"first check pending", func(v *recoveryView, m *recoveryMonitor, configured *bool) {
			m.LastCheck = time.Time{}
		}, "", 0, "first recovery check"},
		{"unsafe modem", func(v *recoveryView, m *recoveryMonitor, configured *bool) {
			m.ModemSafe = false
		}, "", 0, "unsafe"},
		{"stale modem", func(v *recoveryView, m *recoveryMonitor, configured *bool) {
			m.LastModem = now.Add(-2*recoveryStatusInterval - time.Second)
		}, "", 0, "stale"},
		{"stale check", func(v *recoveryView, m *recoveryMonitor, configured *bool) {
			m.LastCheck = now.Add(-2*recoveryStatusInterval - time.Second)
		}, "", 0, "stale"},
		{"stale network", func(v *recoveryView, m *recoveryMonitor, configured *bool) {
			m.LastNetwork = now.Add(-recoveryNetworkFreshness - time.Second)
		}, "", 0, "fresh network checks"},
		{"freshness boundary", func(v *recoveryView, m *recoveryMonitor, configured *bool) {
			m.LastModem, m.LastNetwork = now.Add(-2*recoveryStatusInterval), now.Add(-recoveryNetworkFreshness)
		}, "5G fallback", 6 * time.Minute, "final checks must pass"},
		{"observing", func(v *recoveryView, m *recoveryMonitor, configured *bool) {
			v.Last = recoveryAttempt{ID: 1, CreatedAt: now.Add(-time.Minute)}
		}, "", 0, "Observing the previous restart"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			v := recoveryView{SettingsKnown: true, Settings: recoverySettings{Enabled: true, CooldownMinutes: 30}}
			m := recoveryMonitor{ModemSafe: true, CarrierKnown: true, LastModem: now, LastCheck: now, LastNetwork: now, Network: "healthy", FallbackSince: now.Add(-4 * time.Minute)}
			configured := true
			if tc.change != nil {
				tc.change(&v, &m, &configured)
			}
			v.setRecoveryTiming(m, configured, now)
			if v.Degradation != tc.reason || !strings.Contains(v.RestartStatus, tc.status) {
				t.Fatalf("timing=%+v", v)
			}
			if tc.reason == "" {
				if !v.RestartAt.IsZero() || !v.DetectedAt.IsZero() {
					t.Fatalf("blocked or cleared state has a restart estimate: %+v", v)
				}
			} else {
				if !v.RestartAt.Equal(now.Add(tc.delay)) {
					t.Fatalf("restart=%s want=%s", v.RestartAt, now.Add(tc.delay))
				}
				wantDetected := m.FallbackSince
				if tc.reason == "Internet loss" {
					wantDetected = m.OutageSince
				}
				if !v.DetectedAt.Equal(wantDetected) {
					t.Fatalf("detected=%s want=%s", v.DetectedAt, wantDetected)
				}
			}
		})
	}
}

func TestRecoveryTimingFragmentsAreReadOnly(t *testing.T) {
	a, router := recoveryTestApp(t)
	now := time.Now().UTC().Truncate(time.Second)
	a.observeRecoveryModem(recoveryModemStatus{ID: "1-1.4", SIM: "1", Safe: true, Fallback: true}, nil, now)
	a.recoveryMu.Lock()
	a.recovery.FallbackSince, a.recovery.LastNetwork = now.Add(-4*time.Minute), now
	a.recovery.Network = "healthy"
	a.recoveryMu.Unlock()
	cookie := login(t, a)
	for _, path := range []string{"/ui/modem?compact=1", "/ui/modem-recovery?status=1", "/ui/settings"} {
		r := httptest.NewRequest(http.MethodGet, path, nil)
		r.AddCookie(cookie)
		w := httptest.NewRecorder()
		a.Handler().ServeHTTP(w, r)
		for _, want := range []string{"5G fallback detected:", "Earliest restart:", now.Add(-4 * time.Minute).Format(time.RFC3339), `data-recovery-countdown="` + now.Add(6*time.Minute).Format(time.RFC3339), "condition must persist"} {
			if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), want) {
				t.Fatalf("%s missing %q: %d %s", path, want, w.Code, w.Body.String())
			}
		}
	}
	if router.reads.Load() != 0 || router.writes.Load() != 0 {
		t.Fatal("displaying recovery timing contacted the router")
	}
	if last, err := latestRecoveryAttempt(context.Background(), a.db); err != nil || last.ID != 0 {
		t.Fatalf("displaying recovery timing created an attempt: %+v %v", last, err)
	}
	a.observeRecoveryModem(recoveryModemStatus{}, errors.New("test unavailable"), now)
	if v := a.modemRecoveryView(context.Background()); !v.RestartAt.IsZero() || !strings.Contains(v.RestartStatus, "unsafe") {
		t.Fatalf("failed modem check left a restart countdown: %+v", v)
	}
}
