package app

import (
	"context"
	"encoding/json"
	"fmt"
	"html"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	mqtt "github.com/eclipse/paho.mqtt.golang"
	"github.com/eclipse/paho.mqtt.golang/packets"
)

type unacknowledgedClient struct {
	mqtt.Client
	onPublish func()
}
type pendingPublish struct{ mqtt.Token }

func (unacknowledgedClient) IsConnectionOpen() bool { return true }
func (c unacknowledgedClient) Publish(string, byte, bool, interface{}) mqtt.Token {
	if c.onPublish != nil {
		c.onPublish()
	}
	return pendingPublish{}
}
func (pendingPublish) Done() <-chan struct{} { return nil }

func TestMQTTHealthSettings(t *testing.T) {
	a := newTestApp(t)
	h := a.Handler()
	cookie := login(t, a)
	s, _ := a.sessions.get(cookie.Value)
	page := func() string { return sessionRequest(h, "GET", "/ui/settings", "", cookie).Body.String() }
	post := func(body string) *httptest.ResponseRecorder {
		return sessionRequest(h, "POST", "/ui/mqtt-health", body, cookie)
	}
	form := "csrf=" + s.CSRF
	if body := page(); !strings.Contains(body, "MQTT telemetry") || strings.Contains(body, ">Test publish<") || post(form).Code != http.StatusNotFound {
		t.Fatal("wrong unconfigured MQTT controls")
	}
	a.cfg.MQTT.broker = "tcp://localhost:1883"
	if body := page(); !strings.Contains(body, ">Connecting<") || !strings.Contains(body, ">Test publish<") {
		t.Fatal("missing configured MQTT controls")
	}
	if post("").Code != http.StatusForbidden {
		t.Fatal("missing CSRF accepted")
	}
	a.recordMQTTConnectResult(nil, packets.ErrorRefusedBadUsernameOrPassword)
	if body := page(); !strings.Contains(body, ">Disconnected<") || !strings.Contains(body, "Last connection update:") || !strings.Contains(body, "Broker rejected authentication") {
		t.Fatal("missing broker connection result")
	}
	if res := post(form); res.Code != http.StatusOK || !strings.Contains(res.Body.String(), "Publisher disconnected") {
		t.Fatal(res.Body.String())
	}
	previous := a.mqttHealth
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	a.recordMQTTConnectResult(unacknowledgedClient{onPublish: cancel}, nil)
	if body := page(); !strings.Contains(body, ">Connected<") || strings.Contains(body, "Broker rejected authentication") {
		t.Fatal("reconnected publisher must clear the previous connection error")
	}
	if ctx.Err() != nil {
		t.Fatal("reading broker connection status must not publish")
	}
	req := httptest.NewRequestWithContext(ctx, http.MethodPost, "/ui/mqtt-health", strings.NewReader(form))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.AddCookie(cookie)
	h.ServeHTTP(httptest.NewRecorder(), req)
	if ctx.Err() == nil || a.mqttHealth != previous {
		t.Fatal("cancellation during publish must preserve the last completed check")
	}
	a.mqttClient = unacknowledgedClient{}
	if res := post(form); res.Code != http.StatusOK || !strings.Contains(res.Body.String(), "not acknowledged") {
		t.Fatal(res.Body.String())
	}
	if body := page(); !strings.Contains(body, "not acknowledged") || !strings.Contains(body, "Last checked:") {
		t.Fatal("test result lost on reload")
	}
}

func TestMQTTConnectionMessageDoesNotExposeRawErrors(t *testing.T) {
	msg := mqttConnectionMessage(fmt.Errorf("%w: sensitive endpoint", packets.ErrorNetworkError))
	if !strings.Contains(msg, "broker address") || strings.Contains(msg, "sensitive endpoint") || mqttConnectionMessage(nil) != "" {
		t.Fatal("expected a safe network failure message, cleared on success")
	}
}

func (a *App) mqttSnapshot(ctx context.Context) (map[string]any, error) {
	return a.collectMQTT(ctx, &mqttWindow{})
}

func TestTCPControlIdentity(t *testing.T) {
	if _, err := parseTCPControls("edge|192.0.2.1:443; edge |192.0.2.2:443"); err == nil {
		t.Fatal("duplicate names accepted")
	}
	if controls, err := parseTCPControls("east|192.0.2.1:443;west|192.0.2.1:443"); err != nil || len(controls) != 2 {
		t.Fatal(controls, err)
	}
}

func TestMQTTDoHLatency(t *testing.T) {
	s := Sample{ProbeType: "doh", DurationMS: 45, DNSMS: 45, ConnectMS: 10, TLSMS: 20}
	f := mqttSample(s, 0)
	if f["dns_ms"] != nil || f["duration_ms"] != 45.0 || f["connect_ms"] != 10.0 || f["tls_ms"] != 20.0 {
		t.Fatal(f)
	}
	s.ProbeType = "http"
	if got := mqttSample(s, 0)["dns_ms"]; got != 45.0 {
		t.Fatal("HTTP DNS phase lost", got)
	}
}

func TestMQTTProbeRetention(t *testing.T) {
	a := newTestApp(t)
	a.cfg.TracerouteEnabled = true
	ctx := context.Background()
	const trace = "state/probes/trace"
	state := func(topic string) telemetryFields {
		s, err := a.mqttSnapshot(ctx)
		if err != nil {
			t.Fatal(err)
		}
		return s[topic].(telemetryFields)
	}
	old := time.Now().Add(-31 * 24 * time.Hour)
	for _, s := range []Sample{{ProbeType: "trace", Target: "192.0.2.1", CreatedAt: old, StatusCode: 3}, {ProbeType: "dns", Target: "pihole", CreatedAt: old, ProbeControl: probeInternalError}} {
		if err := insertSample(ctx, a.db, s); err != nil {
			t.Fatal(err)
		}
	}
	if f := state(trace); f["state"] != "observed" || f["hop_count"] != 3 {
		t.Fatal(f)
	}
	if err := cleanup(ctx, a.db, 30*24*time.Hour); err != nil {
		t.Fatal(err)
	}
	for _, topic := range []string{trace, "state/probes/dns/local-tcp"} {
		if f := state(topic); f["state"] != "expired" || f["observed_at"] != nil || f["hop_count"] != nil {
			t.Fatal(topic, f)
		}
	}
	if f := state("state/probes/dns/local-udp"); f["state"] != "not_checked" {
		t.Fatal(f)
	}
	// Simulate upgrading history rolled up before expiry markers existed.
	if _, err := a.db.Exec(`DROP TABLE expired_probe_streams; DELETE FROM settings WHERE key='expired_probe_streams_v1'`); err != nil {
		t.Fatal(err)
	}
	if err := migrate(a.db); err != nil {
		t.Fatal(err)
	}
	if f := state(trace); f["state"] != "expired" {
		t.Fatal(f)
	}
	if err := insertSample(ctx, a.db, Sample{CreatedAt: time.Now(), ProbeType: "trace", StatusCode: 2}); err != nil {
		t.Fatal(err)
	}
	if f := state(trace); f["state"] != "observed" || f["hop_count"] != 2 {
		t.Fatal(f)
	}
	if err := a.clearRecordedData(ctx); err != nil {
		t.Fatal(err)
	}
	if f := state(trace); f["state"] != "not_checked" {
		t.Fatal(f)
	}
}

func TestMQTTDiagnosticConnectionReuse(t *testing.T) {
	a := newTestApp(t)
	a.cfg.Plugins = []*devicePlugin{{ID: "teltonika", Managed: true, Primary: true}}
	const at = "2026-01-01T00:00:00Z"
	for _, tc := range []struct{ operation, field, want string }{
		{"read_radio", "", ""},
		{"read_radio", `,"connection_reused":false`, "false"},
		{"read_radio", `,"connection_reused":true`, "true"},
		{"fetch", `,"connection_reused":false`, ""},
	} {
		raw := fmt.Sprintf(`{"created_at":%q,"operation":%q%s}`, at, tc.operation, tc.field)
		if _, err := a.db.Exec(`INSERT INTO teltonika_diagnostics(created_at,record) VALUES(?,?)`, at, raw); err != nil {
			t.Fatal(err)
		}
		states, err := a.mqttSnapshot(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		payload, err := json.Marshal(states["state/plugins/teltonika/diagnostic"])
		if err != nil {
			t.Fatal(err)
		}
		var topic struct{ Request map[string]json.RawMessage }
		if err := json.Unmarshal(payload, &topic); err != nil || topic.Request == nil {
			t.Fatalf("missing request: %s (%v)", payload, err)
		}
		if got := string(topic.Request["connection_reused"]); got != tc.want {
			t.Errorf("%s: got %q, want %q", raw, got, tc.want)
		}
	}
}

func TestMQTTPluginRetention(t *testing.T) {
	a := newTestApp(t)
	first := &devicePlugin{ID: "teltonika", Managed: true, Primary: true, PushTokenEnv: "FIRST"}
	second := &devicePlugin{ID: "backup", Managed: true, PushTokenEnv: "SECOND"}
	a.cfg.Plugins = []*devicePlugin{first, second}
	a.devices = map[string]*App{"backup": {cfg: Config{Plugins: []*devicePlugin{second}}, db: a.db, logger: a.logger}}
	ctx := context.Background()
	old := time.Now().Add(-31 * 24 * time.Hour)
	check := func(firstState, secondState string) {
		t.Helper()
		s, err := a.mqttSnapshot(ctx)
		if err != nil {
			t.Fatal(err)
		}
		for id, want := range map[string]string{"teltonika": firstState, "backup": secondState} {
			for _, kind := range []string{"device", "radio", "diagnostic"} {
				f := s["state/plugins/"+id+"/"+kind].(telemetryFields)
				if got := f["state"]; got != want && !(want == "observed" && kind == "radio" && got == "stale") {
					t.Fatal(id, kind, f)
				}
			}
		}
	}
	insert := func(at time.Time) {
		t.Helper()
		if err := a.storePluginRecord(ctx, first, pluginRecord{Version: 1, Type: "device_event", ObservedAt: at, Event: "ready"}); err != nil {
			t.Fatal(err)
		}
		if err := insertModemSample(ctx, a.db, ModemSample{CreatedAt: at, Source: first.ID}); err != nil {
			t.Fatal(err)
		}
		record, err := json.Marshal(deviceDiagnostic{CreatedAt: at})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := a.db.Exec(`INSERT INTO teltonika_diagnostics(created_at,record) VALUES(?,?)`, dbTime(at), string(record)); err != nil {
			t.Fatal(err)
		}
	}
	insert(old)
	check("observed", "not_checked")
	if err := cleanup(ctx, a.db, 30*24*time.Hour); err != nil {
		t.Fatal(err)
	}
	check("expired", "not_checked")
	if err := a.storePluginRecord(ctx, second, pluginRecord{Version: 1, Type: "device_event", ObservedAt: old, Event: "ready"}); err != nil {
		t.Fatal(err)
	}
	if err := cleanup(ctx, a.db, 30*24*time.Hour); err != nil {
		t.Fatal(err)
	}
	states, err := a.mqttSnapshot(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for kind, want := range map[string]string{"device": "expired", "radio": "not_checked", "diagnostic": "not_checked"} {
		if got := states["state/plugins/backup/"+kind].(telemetryFields)["state"]; got != want {
			t.Fatal(kind, got)
		}
	}
	insert(time.Now())
	states, err = a.mqttSnapshot(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, kind := range []string{"device", "radio", "diagnostic"} {
		if got := states["state/plugins/teltonika/"+kind].(telemetryFields)["state"]; got != "observed" {
			t.Fatal(kind, got)
		}
	}
	if err := a.clearRecordedData(ctx); err != nil {
		t.Fatal(err)
	}
	check("not_checked", "not_checked")
}

func TestMQTTMeasurementPresence(t *testing.T) {
	ctx := context.Background()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/reject" {
			w.WriteHeader(500)
		}
	}))
	defer server.Close()
	for _, path := range []string{"/empty", "/reject"} {
		s := probeAsset(ctx, AssetTarget{Name: "test", URL: server.URL + path}, "")
		n, ok := mqttSample(s, 0)["bytes"]
		if s.Success || ok != (path == "/empty") || ok && n != int64(0) {
			t.Fatal(path, n, ok, s.Success)
		}
	}
	for _, line := range []string{"rtt min/avg/max/mdev = 1/1/1/0 ms", "Minimum = 1ms, Maximum = 1ms, Average = 1ms"} {
		s := pingSample(Sample{ProbeType: "icmp-burst"}, "1 packets transmitted, 1 received\n"+line, nil)
		n, ok := mqttSample(s, 0)["jitter_ms"]
		if ok != strings.HasPrefix(line, "rtt") || ok && n != 0.0 {
			t.Fatal(line, n, ok)
		}
	}
	for _, text := range []string{"Packets: Sent = 4, Received = 0, Lost = 4 (100% loss)", "4 packets transmitted, 0 received, 100% packet loss", "ping: missing"} {
		fields := mqttSample(pingSample(Sample{ProbeType: "icmp-burst"}, text, context.DeadlineExceeded), 0)
		if text == "ping: missing" {
			if fields["packets_sent"] != nil || fields["loss_pct"] != nil {
				t.Fatal(fields)
			}
		} else if fields["loss_pct"] != 100.0 || fields["packets_received"] != 0 || fields["packets_sent"] != int64(4) {
			t.Fatal(fields)
		}
	}
}

func TestMQTTIndependentSeverity(t *testing.T) {
	a := newTestApp(t)
	ctx := context.Background()
	if err := configureMQTTStore(a.db, "test"); err != nil {
		t.Fatal(err)
	}
	if err := insertSample(ctx, a.db, Sample{ProbeType: "aggregate", Target: "internet", CreatedAt: time.Now(), Severity: Info, Success: true}); err != nil {
		t.Fatal(err)
	}
	if err := openIncident(ctx, a.db, Sample{Target: "radio", CreatedAt: time.Now(), Severity: Error}); err != nil {
		t.Fatal(err)
	}
	s, err := a.mqttSnapshot(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if s["state/network"].(telemetryFields)["severity"] != Info || s["state/incidents"].(telemetryFields)["active"].([]telemetryFields)[0]["severity"] != Error {
		t.Fatal("mixed severity")
	}
}

func TestMQTTRoutesExcludeNetworkModeGuesses(t *testing.T) {
	a := newTestApp(t)
	for _, tc := range []struct {
		gateway, configured string
		hostGuess           bool
	}{{"172.20.0.1", "", false}, {"10.42.0.1", "192.0.2.1", true}} {
		a.netInfo = NetInfo{DefaultGateway: tc.gateway, DefaultIface: "eth0", HostNetwork: tc.hostGuess, DockerGateway: tc.gateway, LANGateway: tc.gateway}
		a.cfg.GatewayAddr = tc.configured
		states, err := a.mqttSnapshot(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		r := states["state/network/routes"].(telemetryFields)
		if r["default_gateway"] != tc.gateway || r["interface"] != "eth0" || r["host_network"] != nil || r["bridge_gateway"] != nil {
			t.Fatal(r)
		}
		if tc.configured == "" && r["lan_gateway"] != nil || tc.configured != "" && r["lan_gateway"] != tc.configured {
			t.Fatal(r)
		}
	}
}

func TestMQTTNICInterfaceAfterRouteChange(t *testing.T) {
	a := newTestApp(t)
	a.cfg.NICStatsEnabled = true
	a.nicObservedAt, a.nicInterface, a.nicCounters = time.Now(), "eth0", map[string]int64{"rx_packets": 20}
	a.netInfo.DefaultIface = "wlan0"
	ctx := context.Background()
	if err := insertSample(ctx, a.db, Sample{CreatedAt: a.nicObservedAt, ProbeType: "nic", Target: "eth0", Bytes: 2}); err != nil {
		t.Fatal(err)
	}
	states, err := a.mqttSnapshot(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for topic, want := range map[string]string{"state/network/routes": "wlan0", "state/network/nic": "eth0", "state/probes/nic": "eth0"} {
		if got := states[topic].(telemetryFields)["interface"]; got != want {
			t.Errorf("%s interface = %v, want %s", topic, got, want)
		}
	}
}

func TestMQTTRTTPresence(t *testing.T) {
	ping := func(tuple string) Sample {
		return pingSample(Sample{ProbeType: "icmp-burst"}, "1 packets transmitted, 1 received\nrtt min/avg/max = "+tuple+" ms", nil)
	}
	for _, tc := range []struct {
		s       Sample
		present bool
	}{{ping("1/invalid/5"), false}, {ping("0/0/0"), true}, {Sample{ProbeType: "icmp-burst", StatusCode: 1, DurationMS: 2}, true}, {Sample{ProbeType: "icmp-burst", StatusCode: 1}, false}} {
		fields := mqttSample(tc.s, 0)
		for _, k := range []string{"min_ms", "mean_ms", "max_ms"} {
			if _, ok := fields[k]; ok != tc.present {
				t.Fatal(k, fields)
			}
		}
	}
}

func TestMQTTRecoveryObservation(t *testing.T) {
	a := newTestApp(t)
	a.device = &devicePlugin{}
	state := func() telemetryFields {
		states := map[string]any{}
		a.mqttDevice(context.Background(), states, "test/")
		return states["test/recovery"].(telemetryFields)
	}
	now := time.Now().UTC()
	a.observeRecoveryModem(recoveryModemStatus{}, context.DeadlineExceeded, now)
	if f := state(); f["modem_observed_at"] != nil || f["modem_check_succeeded"] != false {
		t.Fatal(f)
	}
	now = now.Add(time.Minute)
	a.observeRecoveryModem(recoveryModemStatus{Safe: true, FiveG: true}, nil, now)
	a.observeRecoveryModem(recoveryModemStatus{}, context.DeadlineExceeded, now.Add(time.Second))
	if f := state(); f["modem_observed_at"] != now || f["modem_safe"] != true || f["carrier_known"] != true || f["modem_check_succeeded"] != false {
		t.Fatal(f)
	}
	a.observeRecoveryModem(recoveryModemStatus{}, nil, now.Add(time.Minute))
	if _, err := a.db.Exec(`INSERT INTO modem_recovery_attempts(source,created_at,reason) VALUES('teltonika','broken','internet_outage')`); err != nil {
		t.Fatal(err)
	}
	if f := state(); f["modem_check_succeeded"] != true || f["modem_safe"] != false || f["last_attempt"].(telemetryFields)["state"] != "unavailable" {
		t.Fatal(f)
	}
}

func TestMQTTDNSDisplayPreservesTypes(t *testing.T) {
	a := newTestApp(t)
	a.dnsAPI = newDNSAPIClient(&devicePlugin{ID: "resolver"})
	if err := configureMQTTStore(a.db, "test"); err != nil {
		t.Fatal(err)
	}
	result := dnsResult{Types: []string{"", "DNSMASQ_WARN"}}
	if got := displayDiagnosticTypes(result.Types); got != "none,DNSMASQ_WARN" || result.Types[0] != "" {
		t.Fatal(got, result.Types)
	}
	a.observeDNS("correlation", result, nil)
	got := a.mqttDNS["state/plugins/resolver/dns/correlation"]["diagnostic_types"].([]string)
	if len(got) != 1 || got[0] != "DNSMASQ_WARN" {
		t.Fatal(got)
	}
}

func TestMQTTBaselineClearDuringRefresh(t *testing.T) {
	a := newTestApp(t)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := insertSample(ctx, a.db, Sample{CreatedAt: time.Now(), ProbeType: "tcp", Success: true, Severity: Info, ConnectMS: 42, details: newDetails("tcp")}); err != nil {
		t.Fatal(err)
	}

	// Reserve the only connection so the refresh pauses inside loadBaseline.
	a.db.SetMaxOpenConns(1)
	conn, err := a.db.Conn(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	waits := a.db.Stats().WaitCount
	waitForDB := func(count int64) {
		t.Helper()
		for a.db.Stats().WaitCount < count {
			if err := ctx.Err(); err != nil {
				t.Fatal(err)
			}
			time.Sleep(time.Millisecond)
		}
	}
	refreshed := make(chan struct{})
	go func() { defer close(refreshed); a.currentBaseline(ctx, nil) }()
	waitForDB(waits + 1)
	if a.baseMu.TryLock() {
		a.baseMu.Unlock()
		t.Fatal("baseline refresh released the cache lock before reading history")
	}
	cleared := make(chan error, 1)
	go func() { cleared <- a.clearRecordedData(ctx) }()
	waitForDB(waits + 2)
	if err := conn.Close(); err != nil {
		t.Fatal(err)
	}
	<-refreshed
	if err := <-cleared; err != nil {
		t.Fatal(err)
	}
	states, err := a.mqttSnapshot(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if baseline := states["state/baseline"].(telemetryFields); baseline["state"] != "not_checked" || baseline["tcp_median_ms"] != nil {
		t.Fatalf("cleared baseline published: %+v", baseline)
	}
}

func TestMQTTWindowAfterClear(t *testing.T) {
	a := newTestApp(t)
	ctx := context.Background()
	var window mqttWindow
	read := func() telemetryFields {
		states, err := a.collectMQTT(ctx, &window)
		if err != nil {
			t.Fatal(err)
		}
		return states["state/network"].(telemetryFields)
	}
	if err := insertSample(ctx, a.db, Sample{CreatedAt: time.Now(), ProbeType: "aggregate", Target: "internet", Success: true}); err != nil {
		t.Fatal(err)
	}
	if f := read(); f["availability_24h_pct"] == nil {
		t.Fatal(f)
	}
	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	if err := a.clearRecordedData(cancelled); err == nil || a.historyGeneration.Load() != window.generation {
		t.Fatal("failed clear invalidated cache", err)
	}
	// Force a refresh, then commit a clear after its query but before it installs the result.
	window.at = time.Time{}
	err := window.refresh(ctx, a.historyGeneration.Load, func(ctx context.Context) (DashboardSummary, int, error) {
		s, total, err := a.windowSummary(ctx)
		if err != nil || total != 1 {
			t.Fatalf("expected pre-clear history: total=%d error=%v", total, err)
		}
		if err := a.clearRecordedData(ctx); err != nil {
			t.Fatal(err)
		}
		return s, total, nil
	})
	if err != nil || !window.at.IsZero() {
		t.Fatalf("installed pre-clear summary: %+v error=%v", window, err)
	}
	if f := read(); f["availability_24h_pct"] != nil || f["state"] != "not_checked" {
		t.Fatal(f)
	}
}

func TestMQTTStorageAttempts(t *testing.T) {
	a := newTestApp(t)
	for i, err := range []error{context.DeadlineExceeded, nil, context.DeadlineExceeded} {
		at := time.Unix(int64(i+1), 0).UTC()
		a.recordPersistAttempt(at, err)
		s, errRead := a.mqttSnapshot(context.Background())
		if errRead != nil {
			t.Fatal(errRead)
		}
		f := s["state/integrations/storage"].(telemetryFields)
		if f["observed_at"] != at || f["last_write_success"] != (err == nil) || f["state"] != "observed" {
			t.Fatal(f)
		}
		if i == 0 && f["last_success_at"] != nil || i > 0 && f["last_success_at"] != time.Unix(2, 0).UTC() {
			t.Fatal(f)
		}
	}
}

func TestMQTTRejectCounterMigration(t *testing.T) {
	a := newTestApp(t)
	if err := configureMQTTStore(a.db, "original"); err != nil {
		t.Fatal(err)
	}
	if _, err := a.db.Exec(`ALTER TABLE mqtt_delivery DROP COLUMN rejected; UPDATE settings SET value='1' WHERE key='mqtt_schema_version';UPDATE mqtt_delivery SET dropped=17`); err != nil {
		t.Fatal(err)
	}
	if err := configureMQTTStore(a.db, "original"); err != nil {
		t.Fatal(err)
	}
	var dropped, rejected int64
	if err := a.db.QueryRow(`SELECT dropped,rejected FROM mqtt_delivery`).Scan(&dropped, &rejected); err != nil {
		t.Fatal(err)
	}
	if dropped != 17 || rejected != 0 {
		t.Fatal(dropped, rejected)
	}
}

func TestMQTTUpgradeEventProducers(t *testing.T) {
	a := newTestApp(t)
	if err := configureMQTTStore(a.db, "site"); err != nil {
		t.Fatal(err)
	}
	_, err := a.db.Exec(`DELETE FROM settings WHERE key='mqtt_schema_version';
	DROP TRIGGER mqtt_incident_open;
	CREATE TRIGGER mqtt_incident_open AFTER INSERT ON incidents BEGIN INSERT INTO mqtt_outbox(topic,data) VALUES('legacy','{}');END;
	INSERT INTO mqtt_outbox(event_id,topic,data) VALUES('pending','legacy','{}');
	INSERT INTO mqtt_retained VALUES('site','old/topic')`)
	if err != nil {
		t.Fatal(err)
	}
	if err := configureMQTTStore(a.db, "site"); err != nil {
		t.Fatal(err)
	}
	if err := openIncident(context.Background(), a.db, Sample{CreatedAt: time.Now(), Target: "network", Severity: Warning}); err != nil {
		t.Fatal(err)
	}
	var valid bool
	err = a.db.QueryRow(`SELECT (SELECT COUNT(*) FROM mqtt_retained WHERE destination='site' AND topic='old/topic')=1
	AND (SELECT COUNT(*) FROM mqtt_outbox WHERE event_id='pending' AND destination='site')=1
	AND (SELECT COUNT(*) FROM mqtt_outbox WHERE topic='events/incidents' AND json_extract(data,'$.transition')='opened')=1`).Scan(&valid)
	if err != nil || !valid {
		t.Fatal(valid, err)
	}
}

// One day at the collector's 15-second cadence. Overlap one real sample write
// with each snapshot to measure SQLite contention separately from snapshot time.
func BenchmarkMQTTDailyHistory(b *testing.B) {
	a := newTestApp(b)
	if err := configureMQTTStore(a.db, "site"); err != nil {
		b.Fatal(err)
	}
	_, err := a.db.Exec(`WITH RECURSIVE ticks(i) AS (SELECT 0 UNION ALL SELECT i+1 FROM ticks WHERE i<5759),
	paths(kind,target) AS (VALUES ('aggregate','internet'),('dns','pihole'),('dns','pihole-udp'),('dns','public-dns'),('doh','direct-doh'),('http','http'),('tcp','tcp:google'),('tcp','tcp:quad9'),('tcp','tcp:cloudflare'))
	INSERT INTO samples(created_at,probe_type,target,severity,success)
	SELECT strftime('%Y-%m-%dT%H:%M:%f','now','-'||(i*15)||' seconds')||'000000Z',kind,target,'info',1 FROM ticks CROSS JOIN paths`)
	if err != nil {
		b.Fatal(err)
	}
	for _, mode := range []string{"write_only", "full_snapshot", "cached_window"} {
		b.Run(mode, func(b *testing.B) {
			ctx := context.Background()
			var window mqttWindow
			if _, err := a.collectMQTT(ctx, &window); err != nil {
				b.Fatal(err)
			}
			var writes, reads time.Duration
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				done := make(chan error, 1)
				go func() {
					start := time.Now()
					err := insertSample(ctx, a.db, Sample{CreatedAt: start, ProbeType: "dns", Target: "pihole", Severity: Info, Success: true})
					writes += time.Since(start)
					done <- err
				}()
				if mode != "write_only" {
					if mode == "full_snapshot" {
						window.at = time.Time{}
					}
					start := time.Now()
					_, err := a.collectMQTT(ctx, &window)
					reads += time.Since(start)
					if err != nil {
						b.Fatal(err)
					}
				}
				if err := <-done; err != nil {
					b.Fatal(err)
				}
			}
			b.ReportMetric(float64(writes.Microseconds())/float64(b.N), "us/write")
			if mode != "write_only" {
				b.ReportMetric(float64(reads.Microseconds())/float64(b.N), "us/snapshot")
			}
		})
	}
}

func TestMQTTConfig(t *testing.T) {
	for _, name := range []string{"MQTT_BROKER", "MQTT_USER", "MQTT_PASSWORD", "MQTT_TOPIC_PREFIX", "MQTT_CA_FILE"} {
		t.Setenv(name, "")
	}
	c, err := loadMQTTConfig()
	if err != nil || c.broker != "" {
		t.Fatal(c, err)
	}
	for _, url := range []string{"ssl://example", "tcp://user:pass@example:1883", "http://example:80", "ssl://example:0", "tcp://example:1883/path", "tcp://example:1883?secret", "tcp://::1:1883"} {
		t.Setenv("MQTT_BROKER", url)
		if _, err := loadMQTTConfig(); err == nil {
			t.Fatalf("accepted %q", url)
		}
	}
	t.Setenv("MQTT_BROKER", "ssl://localhost:8883")
	c, err = loadMQTTConfig()
	if err != nil || c.tls == nil || c.tls.InsecureSkipVerify {
		t.Fatal(err)
	}
	t.Setenv("MQTT_TOPIC_PREFIX", "site/#")
	if _, err := loadMQTTConfig(); err == nil {
		t.Fatal("accepted wildcard")
	}
}

func TestMQTTOutbox(t *testing.T) {
	a := newTestApp(t)
	ctx := context.Background()
	if err := configureMQTTStore(a.db, "test"); err != nil {
		t.Fatal(err)
	}
	if err := openIncident(ctx, a.db, Sample{CreatedAt: time.Now(), Target: "local_dns", Severity: Warning, Message: "private text"}); err != nil {
		t.Fatal(err)
	}
	if _, err := a.db.Exec(`UPDATE incidents SET severity='error'; UPDATE incidents SET ended_at=started_at`); err != nil {
		t.Fatal(err)
	}
	rows, err := a.db.Query(`SELECT event_id,data FROM mqtt_outbox ORDER BY seq`)
	if err != nil {
		t.Fatal(err)
	}
	ids := map[string]bool{}
	for _, transition := range []string{"opened", "severity_changed", "closed"} {
		var id, data string
		if !rows.Next() || rows.Scan(&id, &data) != nil || ids[id] || !strings.Contains(data, transition) || strings.Contains(data, "private") {
			t.Fatalf("unexpected %s %s", id, data)
		}
		ids[id] = true
	}
	rows.Close()
	tx, err := a.db.Begin()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Exec(`UPDATE incidents SET severity='critical'`); err != nil {
		t.Fatal(err)
	}
	tx.Rollback()
	if _, err := a.db.Exec(`WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i+1 FROM n WHERE i<4096) INSERT INTO mqtt_outbox(topic,data) SELECT 'events/test','{}' FROM n`); err != nil {
		t.Fatal(err)
	}
	var count, dropped int
	if err := a.db.QueryRow(`SELECT (SELECT count(*) FROM mqtt_outbox),dropped FROM mqtt_delivery`).Scan(&count, &dropped); err != nil || count != 4096 || dropped != 3 {
		t.Fatal(count, dropped, err)
	}
}

func TestMQTTObservations(t *testing.T) {
	a := newTestApp(t)
	ctx := context.Background()
	if err := configureMQTTStore(a.db, "test"); err != nil {
		t.Fatal(err)
	}
	p := &devicePlugin{ID: "resolver1", Scripts: map[string]string{"check_dns_health": "privatepath", "correlate_dns_query": "privatepath"}}
	a.cfg.Plugins = []*devicePlugin{p}
	a.dnsAPI = newDNSAPIClient(p)
	snapshot, err := a.mqttSnapshot(ctx)
	if err != nil {
		t.Fatal(err)
	}
	topic := "state/plugins/resolver1/dns/health"
	if snapshot[topic].(telemetryFields)["state"] != "not_checked" {
		t.Fatal(snapshot[topic])
	}
	v := 0.0
	a.observeDNS("health", dnsResult{PID: 7, UptimeMS: &v}, nil)
	a.observeDNS("correlation", dnsResult{Query: "observed", Upstream: "https://privatepath/?token", ReplyTime: &v}, nil)
	if err := insertSample(ctx, a.db, Sample{CreatedAt: time.Now().Add(-time.Hour), Target: "pihole", ProbeType: "dns", DNSMS: 10, Message: "privatepath"}); err != nil {
		t.Fatal(err)
	}
	snapshot, err = a.mqttSnapshot(ctx)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(snapshot)
	if err != nil || strings.Contains(string(raw), "privatepath") {
		t.Fatal("private value in snapshot", err)
	}
	if snapshot[topic].(telemetryFields)["uptime_ms"] != 0.0 || snapshot["state/probes/dns/local-tcp"].(telemetryFields)["state"] != "stale" {
		t.Fatal("lost zero or freshness")
	}
}

func TestMQTTDeviceIsolation(t *testing.T) {
	a := newTestApp(t)
	ctx := context.Background()
	if err := configureMQTTStore(a.db, "test"); err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{"north", "south"} {
		p := &devicePlugin{ID: id, PushTokenEnv: "TEST_TOKEN"}
		a.cfg.Plugins = append(a.cfg.Plugins, p)
		if err := a.storePluginRecord(ctx, p, pluginRecord{Version: 1, Type: "device_event", Event: id + "_ready", ObservedAt: time.Now(), Message: "internal details", ID: "same-id"}); err != nil {
			t.Fatal(err)
		}
		rssi := -80.0
		if id == "south" {
			rssi = -100
		}
		if err := insertModemSample(ctx, a.db, ModemSample{CreatedAt: time.Now(), Source: id, RSSI: &rssi}); err != nil {
			t.Fatal(err)
		}
	}
	states, err := a.mqttSnapshot(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for id, want := range map[string]float64{"north": -80, "south": -100} {
		base := "state/plugins/" + id + "/"
		got := states[base+"radio"].(telemetryFields)["radio"].(radioFields)
		if got.RSSI == nil || *got.RSSI != want || states[base+"device"].(telemetryFields)["event"] != id+"_ready" {
			t.Fatalf("wrong source %s", id)
		}
		if _, ok := states[base+"sim"]; ok {
			t.Fatal("unconfigured SIM advertised")
		}
	}
	raw, _ := json.Marshal(states)
	if strings.Contains(string(raw), "internal details") || strings.Contains(string(raw), "/dns/health") {
		t.Fatal("private message or unsupported health")
	}
}

func TestMQTTDeviceTransitions(t *testing.T) {
	a := newTestApp(t)
	if err := configureMQTTStore(a.db, "test"); err != nil {
		t.Fatal(err)
	}
	if _, err := a.db.Exec(`
		INSERT INTO sim_failover VALUES('north','binding','modem','1',1,0,0,1,3,30,1,0);
		UPDATE sim_failover SET paused=1;
		INSERT INTO sim_switches(source,binding,modem,started,previous,target,kind,reason) VALUES('north','binding','modem',1,'1','2','Manual','private');
		UPDATE sim_switches SET finished=2,outcome='private',outcome_code='denied';
		INSERT INTO modem_recovery_attempts(source,created_at,reason) VALUES('south','2026-01-01T00:00:00Z','internet_outage');
		UPDATE modem_recovery_attempts SET command_result='accepted';
		UPDATE modem_recovery_attempts SET outcome='recovered';`); err != nil {
		t.Fatal(err)
	}
	rows, err := a.db.Query(`SELECT topic,data FROM mqtt_outbox ORDER BY seq`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	for _, want := range []struct{ topic, value string }{{"north/failover", `"enabled":true`}, {"north/failover", `"paused":true`}, {"north/sim", "started"}, {"north/sim", "denied"}, {"south/recovery", "started"}, {"south/recovery", "accepted"}, {"south/recovery", "recovered"}} {
		var topic, data string
		if !rows.Next() || rows.Scan(&topic, &data) != nil || topic != "events/plugins/"+want.topic || !strings.Contains(data, want.value) || strings.Contains(data, "private") {
			t.Fatalf("unexpected %s %s", topic, data)
		}
	}
}

func TestMQTTQueuedDestination(t *testing.T) {
	a := newTestApp(t)
	for _, dest := range []string{"original", "", "replacement", "original"} {
		if err := configureMQTTStore(a.db, dest); err != nil {
			t.Fatal(err)
		}
		if err := openIncident(context.Background(), a.db, Sample{CreatedAt: time.Now(), Target: "local_dns", Severity: Error}); err != nil {
			t.Fatal(err)
		}
		if _, err := a.db.Exec(`UPDATE incidents SET ended_at=started_at WHERE ended_at IS NULL`); err != nil {
			t.Fatal(err)
		}
	}
	for dest, want := range map[string]int{"original": 4, "replacement": 2, "": 0} {
		var count int
		if err := a.db.QueryRow(`SELECT COUNT(*) FROM mqtt_outbox WHERE destination=?`, dest).Scan(&count); err != nil || count != want {
			t.Fatal(dest, count, err)
		}
	}
}

func TestMQTTUsesMostRecentObservation(t *testing.T) {
	a := newTestApp(t)
	ctx := context.Background()
	if err := configureMQTTStore(a.db, "test"); err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	for _, s := range []Sample{
		{CreatedAt: now, ProbeType: "dns", Target: "pihole", Success: true},
		{CreatedAt: now.Add(-time.Hour), ProbeType: "dns", Target: "pihole", Success: false},
	} {
		if err := insertSample(ctx, a.db, s); err != nil {
			t.Fatal(err)
		}
	}
	states, err := a.mqttSnapshot(ctx)
	if err != nil {
		t.Fatal(err)
	}
	f := states["state/probes/dns/local-tcp"].(telemetryFields)
	if f["success"] != true || f["state"] != "observed" {
		t.Fatal(f)
	}
}

func TestRadioCountAfterUpgrade(t *testing.T) {
	a := newTestApp(t)
	p := &devicePlugin{ID: "router", Managed: true, Scripts: map[string]string{"read_radio": "unused"}}
	a.cfg.Plugins = []*devicePlugin{p}
	a.device = p
	ctx := context.Background()
	now := time.Now().UTC()
	if _, err := a.db.Exec(`ALTER TABLE modem_samples DROP COLUMN ca_count_reported`); err != nil {
		t.Fatal(err)
	}
	if _, err := a.db.Exec(`INSERT INTO modem_samples(created_at,source,rssi,band,ca_bands,ca_count) VALUES(?,'router',-78,'B3','B3+B7',2)`, dbTime(now)); err != nil {
		t.Fatal(err)
	}
	if err := migrate(a.db); err != nil {
		t.Fatal(err)
	}
	for i, tc := range []struct {
		count    int
		reported bool
	}{{2, false}, {2, true}, {0, true}, {-1, true}} {
		if tc.reported {
			rssi := -78.0
			s := ModemSample{CreatedAt: now.Add(time.Duration(i) * time.Second), Source: p.ID, RSSI: &rssi, Band: "B3", CABands: "B3+B7", CACount: tc.count, caCountReported: true}
			if err := insertModemSample(ctx, a.db, s); err != nil {
				t.Fatal(err)
			}
		}
		states, err := a.mqttSnapshot(ctx)
		if err != nil {
			t.Fatal(err)
		}
		r := states["state/plugins/router/radio"].(telemetryFields)["radio"].(radioFields)
		visible := tc.reported && tc.count >= 0
		if (r.CACount != nil) != visible || r.CACount != nil && *r.CACount != tc.count || r.CABands != "B3+B7" {
			t.Fatalf("MQTT radio: %+v", r)
		}
		evidence := a.modemEvidenceLine(ctx)
		if !strings.Contains(evidence, "bands=B3+B7") || strings.Contains(evidence, "ca=") != visible {
			t.Fatal(evidence)
		}
		for _, path := range []string{"/ui/modem", "/ui/modem?compact=1"} {
			w := httptest.NewRecorder()
			a.modemFragment(w, httptest.NewRequest(http.MethodGet, path, nil))
			body := html.UnescapeString(w.Body.String())
			if w.Code != 200 || !strings.Contains(body, "B3+B7") || strings.Contains(body, "CA ") != visible || visible && !strings.Contains(body, fmt.Sprintf("CA %d", tc.count)) {
				t.Fatalf("%s: %s", path, body)
			}
		}
	}
}

func TestMQTTRadioCountBelongsToSample(t *testing.T) {
	a := newTestApp(t)
	if err := configureMQTTStore(a.db, "test"); err != nil {
		t.Fatal(err)
	}
	p := &devicePlugin{ID: "router", PushTokenEnv: "RADIO"}
	a.cfg.Plugins = []*devicePlugin{p}
	ctx := context.Background()
	rssi := -80.0
	zero := 0
	r := pluginRecord{Version: 1, Type: "radio_sample", ID: "one", ObservedAt: time.Now(), radioFields: radioFields{RSSI: &rssi, CACount: &zero}}
	for _, id := range []string{"one", "two"} {
		r.ID = id
		if id == "two" {
			r.CACount = nil
		}
		if err := a.storePluginRecord(ctx, p, r); err != nil {
			t.Fatal(err)
		}
		states, err := a.mqttSnapshot(ctx)
		if err != nil {
			t.Fatal(err)
		}
		got := states["state/plugins/router/radio"].(telemetryFields)["radio"].(radioFields).CACount
		if (got == nil) != (r.CACount == nil) || got != nil && *got != 0 {
			t.Fatal("wrong count", got)
		}
	}
	r.CACount = &zero
	if err := a.storePluginRecord(ctx, p, r); err != errRecordConflict {
		t.Fatal("expected conflicting zero", err)
	}
	if _, err := a.db.Exec(`UPDATE plugin_records SET preserves_zero=0 WHERE record_id='two'`); err != nil {
		t.Fatal(err)
	}
	if err := a.storePluginRecord(ctx, p, r); err != nil {
		t.Fatal("legacy retry rejected", err)
	}
}

func TestMQTTInvalidRadioTimestamp(t *testing.T) {
	a := newTestApp(t)
	a.cfg.Plugins = []*devicePlugin{{ID: "router", PushTokenEnv: "RADIO"}, {ID: "backup", PushTokenEnv: "BACKUP"}}
	if _, err := a.db.Exec(`INSERT INTO modem_samples(created_at,source,rssi) VALUES('invalid','router',-80)`); err != nil {
		t.Fatal(err)
	}
	states, err := a.mqttSnapshot(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	for id, want := range map[string]string{"router": "unavailable", "backup": "not_checked"} {
		got := states["state/plugins/"+id+"/radio"].(telemetryFields)
		if got["state"] != want || got["radio"] != nil {
			t.Fatalf("%s: %+v", id, got)
		}
	}
}
