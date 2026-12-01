package app

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestRecoveryCarrierReturnClearsCountdownAndRestartsTimer(t *testing.T) {
	lteNSA := strings.Replace(recoveryLTE, "4G (LTE)", "5G (NSA)", 1)
	for _, tc := range []struct{ name, interruption, message, status string }{
		{"NR returns", recovery5G, "5G NR carrier observed; fallback timer cleared.", "No active degradation"},
		{"unknown carriers", strings.Replace(lteNSA, `"band":"LTE B3",`, "", 1), "carrier evidence unavailable", "Waiting for carrier evidence"},
		{"missing channels", strings.Replace(lteNSA, `"band":"LTE B3"`, `"cell_info":[{"earfcn":"N/A","nr-arfcn":"N/A"}]`, 1), "carrier evidence unavailable", "Waiting for carrier evidence"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a, router := recoveryTestApp(t)
			now := time.Now()
			router.status.Store(lteNSA)
			for minute := 0; minute <= 8; minute++ {
				at := now.Add(time.Duration(minute) * time.Minute)
				a.observeRecoveryNetwork(recoverySamples(true), at)
				a.runModemRecovery(context.Background(), at)
				if !a.recovery.FallbackSince.Equal(now) || router.writes.Load() != 0 {
					t.Fatalf("minute %d: timer=%s writes=%d", minute, a.recovery.FallbackSince, router.writes.Load())
				}
			}
			router.status.Store(tc.interruption)
			at := now.Add(9 * time.Minute)
			a.observeRecoveryNetwork(recoverySamples(true), at)
			a.runModemRecovery(context.Background(), at)
			if !a.recovery.FallbackSince.IsZero() || !strings.Contains(a.recovery.Message, tc.message) {
				t.Fatalf("interruption did not clear timer: %+v", a.recovery)
			}
			for _, path := range []string{"/ui/modem-recovery?status=1", "/ui/modem?compact=1"} {
				w := httptest.NewRecorder()
				r := httptest.NewRequest(http.MethodGet, path, nil)
				if strings.Contains(path, "modem-recovery") {
					a.modemRecoveryFragment(w, r)
				} else {
					a.modemFragment(w, r)
				}
				if w.Code != http.StatusOK || strings.Contains(w.Body.String(), "data-recovery-countdown") || !strings.Contains(w.Body.String(), tc.status) {
					t.Fatalf("%s retained canceled countdown: %d %s", path, w.Code, w.Body.String())
				}
			}
			router.status.Store(lteNSA)
			for minute := 10; minute <= 20; minute++ {
				at := now.Add(time.Duration(minute) * time.Minute)
				a.observeRecoveryNetwork(recoverySamples(true), at)
				a.runModemRecovery(context.Background(), at)
				wantWrites := int32(0)
				if minute == 20 {
					wantWrites = 1
				}
				if router.writes.Load() != wantWrites {
					t.Fatalf("minute %d: writes=%d want=%d", minute, router.writes.Load(), wantWrites)
				}
				if minute < 20 && !a.recovery.FallbackSince.Equal(now.Add(10*time.Minute)) {
					t.Fatalf("previous timer reused: %+v", a.recovery)
				}
			}
		})
	}
}

func TestRecoveryCarrierPreflightCancelsRestart(t *testing.T) {
	lteNSA := strings.Replace(recoveryLTE, "4G (LTE)", "5G (NSA)", 1)
	for _, tc := range []struct{ name, confirmed string }{
		{"NR returns under traffic", recovery5G},
		{"NR despite reported LTE", strings.Replace(recovery5G, "5G (NSA)", "4G (LTE)", 1)},
		{"missing carrier evidence", strings.Replace(lteNSA, `"band":"LTE B3",`, "", 1)},
		{"malformed NR without LTE", strings.Replace(lteNSA, `"band":"LTE B3"`, `"cell_info":[{"nr-arfcn":"unknown"}]`, 1)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a, router := recoveryTestApp(t)
			now := time.Now()
			sustainRecovery(a, now, "5g_fallback")
			router.status.Store(lteNSA)
			probes := 0
			a.recoveryProbe = func(context.Context) []Sample {
				probes++
				router.status.Store(tc.confirmed)
				return recoverySamples(true)
			}
			a.runModemRecovery(context.Background(), now)
			last, err := latestRecoveryAttempt(context.Background(), a.db)
			if err != nil || last.ID != 0 || router.writes.Load() != 0 || probes != 1 || router.reads.Load() != 2 || !a.recovery.FallbackSince.IsZero() {
				t.Fatalf("preflight failed: last=%+v error=%v writes=%d probes=%d reads=%d monitor=%+v", last, err, router.writes.Load(), probes, router.reads.Load(), a.recovery)
			}
		})
	}
}

func TestRecoveryNRReturnDuringCooldownDoesNotReuseOldTimer(t *testing.T) {
	a, router := recoveryTestApp(t)
	now := time.Now()
	sustainRecovery(a, now, "5g_fallback")
	a.runModemRecovery(context.Background(), now)
	if router.writes.Load() != 1 {
		t.Fatal("initial restart missing")
	}
	if err := setRecoveryOutcome(a.db, "not_recovered"); err != nil {
		t.Fatal(err)
	}
	lteNSA := strings.Replace(recoveryLTE, "4G (LTE)", "5G (NSA)", 1)
	for minute := 1; minute <= 39; minute++ {
		raw := lteNSA
		if minute == 28 {
			raw = recovery5G
		}
		router.status.Store(raw)
		at := now.Add(time.Duration(minute) * time.Minute)
		a.observeRecoveryNetwork(recoverySamples(true), at)
		a.runModemRecovery(context.Background(), at)
		wantWrites := int32(1)
		if minute == 39 {
			wantWrites = 2
		}
		if router.writes.Load() != wantWrites {
			t.Fatalf("minute %d: writes=%d want=%d", minute, router.writes.Load(), wantWrites)
		}
		if minute == 28 && !a.recovery.FallbackSince.IsZero() {
			t.Fatal("NR return during cooldown retained fallback timer")
		}
		if minute >= 29 && minute < 39 && !a.recovery.FallbackSince.Equal(now.Add(29*time.Minute)) {
			t.Fatal("cooldown reused fallback detected before NR return")
		}
	}
}

func TestRecoveryOutageIndependentOfCarrierEvidence(t *testing.T) {
	for _, tc := range []struct{ name, raw string }{
		{"NR present", recovery5G},
		{"carriers unavailable", strings.Replace(recoveryLTE, `"band":"LTE B3",`, "", 1)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a, router := recoveryTestApp(t)
			now := time.Now()
			sustainRecovery(a, now, "internet_outage")
			router.status.Store(tc.raw)
			a.runModemRecovery(context.Background(), now)
			last, err := latestRecoveryAttempt(context.Background(), a.db)
			if err != nil || last.Reason != "internet_outage" || router.writes.Load() != 1 {
				t.Fatalf("independent outage blocked: %+v %v writes=%d", last, err, router.writes.Load())
			}
		})
	}
}

func TestRecoveryObservationRequiresNRNotReportedMode(t *testing.T) {
	for _, tc := range []struct{ name, status, outcome string }{
		{"NR observed", recovery5G, "recovered"},
		{"NSA label but LTE only", strings.Replace(recoveryLTE, "4G (LTE)", "5G (NSA)", 1), "not_recovered"},
		{"no carrier evidence", strings.Replace(recoveryLTE, `"band":"LTE B3",`, "", 1), "unverified"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a, router := recoveryTestApp(t)
			now := time.Now()
			sustainRecovery(a, now, "5g_fallback")
			a.runModemRecovery(context.Background(), now)
			router.status.Store(tc.status)
			a.observeRecoveryNetwork(recoverySamples(true), now.Add(recoveryObserveDelay))
			a.runModemRecovery(context.Background(), now.Add(recoveryObserveDelay))
			last, err := latestRecoveryAttempt(context.Background(), a.db)
			if err != nil || last.Outcome != tc.outcome || router.writes.Load() != 1 {
				t.Fatalf("observation=%+v error=%v writes=%d", last, err, router.writes.Load())
			}
		})
	}
}
