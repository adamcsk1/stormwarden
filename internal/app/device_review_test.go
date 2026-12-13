package app

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"
)

func TestPluginRadioCadenceAndAtomicRetry(t *testing.T) {
	a := newTestApp(t)
	ctx := context.Background()
	p := &devicePlugin{ID: "router", Name: "Router"}
	at := time.Now().UTC().Add(-6 * time.Minute)
	poor := -110.0
	r := pluginRecord{Version: 1, Type: "radio_sample", radioFields: radioFields{RSRP: &poor}}
	send := func(id string, offset time.Duration) error {
		r.ID, r.ObservedAt = id, at.Add(offset)
		return a.storePluginRecord(ctx, p, r)
	}
	count := func(query string, want int) {
		t.Helper()
		var got int
		if err := a.db.QueryRow(query).Scan(&got); err != nil || got != want {
			t.Fatalf("%s: got %d want %d: %v", query, got, want, err)
		}
	}
	if err := send("first", 0); err != nil {
		t.Fatal(err)
	}
	if err := send("burst", time.Second); err != nil {
		t.Fatal(err)
	}
	count("SELECT COUNT(*) FROM incidents", 0)
	if _, err := a.db.Exec(`CREATE TRIGGER interrupt_grading BEFORE INSERT ON incidents BEGIN SELECT RAISE(ABORT,'interrupted'); END`); err != nil {
		t.Fatal(err)
	}
	if err := send("second", 5*time.Minute); err == nil {
		t.Fatal("acknowledged failed incident write")
	}
	count("SELECT COUNT(*) FROM plugin_records", 2)
	count("SELECT COUNT(*) FROM modem_samples", 2)
	count("SELECT cycles FROM radio_evidence", 1)
	if _, err := a.db.Exec("DROP TRIGGER interrupt_grading"); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if err := send("second", 5*time.Minute); err != nil {
			t.Fatal(err)
		}
	}
	count("SELECT COUNT(*) FROM incidents WHERE category='radio_poor:router' AND ended_at IS NULL", 1)
	count("SELECT COUNT(*) FROM plugin_records", 3)
}

func TestIncidentTimelineFiltersBeforeLimit(t *testing.T) {
	a := newTestApp(t)
	p := &devicePlugin{ID: "backup", Name: "Backup"}
	at := time.Now().Add(-time.Minute)
	r := pluginRecord{Type: "device_event", Version: 1, ObservedAt: at, Event: "wan_failover", Message: "backup selected"}
	if err := a.storePluginRecord(context.Background(), p, r); err != nil {
		t.Fatal(err)
	}
	value := -90.0
	for i := range 81 {
		r = pluginRecord{Type: "radio_sample", Version: 1, ID: fmt.Sprint(i), ObservedAt: at.Add(time.Duration(i+1) * time.Millisecond), radioFields: radioFields{RSRP: &value}}
		if err := a.storePluginRecord(context.Background(), p, r); err != nil {
			t.Fatal(err)
		}
	}
	v := a.toIncidentView(Incident{StartedAt: at}, true)
	if !strings.Contains(strings.Join(v.Timeline, "\n"), "wan_failover") {
		t.Fatal("later radio samples hid the failover")
	}
	// Backup readings already exceed the timeline limit. The legacy router's
	// later reading must still appear on its own incident.
	if err := insertModemSample(context.Background(), a.db, ModemSample{CreatedAt: at.Add(time.Second), Source: "teltonika", RSRP: &value}); err != nil {
		t.Fatal(err)
	}
	legacy := strings.Join(a.toIncidentView(Incident{StartedAt: at, Category: "radio_poor"}, true).Timeline, "\n")
	if !strings.Contains(legacy, "[teltonika]") || strings.Contains(legacy, "backup") {
		t.Fatal(legacy)
	}
	backup := strings.Join(a.toIncidentView(Incident{StartedAt: at, Category: "radio_poor:backup"}, true).Timeline, "\n")
	if !strings.Contains(backup, "[backup]") || !strings.Contains(backup, "wan_failover") || strings.Contains(backup, "[teltonika]") {
		t.Fatal(backup)
	}
}

func TestHostOutageDoesNotRestartSecondaryRouter(t *testing.T) {
	primary, router := recoveryTestApp(t)
	secondary, backup := recoveryTestApp(t)
	secondary.host = primary
	if err := setSetting(context.Background(), secondary.db, secondary.recoveryPolicyKey(), `{"enabled":true,"cooldown_minutes":30}`); err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	for _, a := range []*App{primary, secondary} {
		sustainRecovery(a, now, "internet_outage")
		a.observeRecoveryNetwork(recoverySamples(false), now)
		a.runModemRecovery(context.Background(), now)
	}
	if router.writes.Load() != 1 || backup.writes.Load() != 0 {
		t.Fatalf("outage restarts primary=%d backup=%d", router.writes.Load(), backup.writes.Load())
	}
	later := now.Add(15 * time.Minute)
	sustainRecovery(secondary, later, "5g_fallback")
	secondary.recovery.LastNetwork = time.Time{}
	secondary.runModemRecovery(context.Background(), later)
	view := secondary.modemRecoveryView(context.Background())
	if backup.writes.Load() != 0 || view.Last.ID != 0 || secondary.recovery.FallbackSince.IsZero() {
		t.Fatal("secondary fallback must be monitored without starting a recovery attempt")
	}
}
