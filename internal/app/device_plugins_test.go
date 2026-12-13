package app

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestPluginDirectory(t *testing.T) {
	dir := t.TempDir()
	write := func(name, data string) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(dir, name), []byte(data), 0600); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("STORMWARDEN_PLUGIN_TARGET_URL", "https://router.example")
	t.Setenv("STORMWARDEN_PLUGIN_TARGET_TOKEN", "test-token")
	t.Setenv("DNS_TEST_URL", "https://dns.example/api")
	t.Setenv("DNS_TEST_PASSWORD", "test-password")
	write("ignored.py", "not a manifest")
	if err := os.Mkdir(filepath.Join(dir, "nested"), 0700); err != nil {
		t.Fatal(err)
	}
	write("nested/ignored.json", "invalid")
	if plugins, err := configuredPlugins("", dir); err != nil || len(plugins) != 0 {
		t.Fatalf("empty directory: %v, %v", plugins, err)
	}
	if _, err := configuredPlugins(bundledManifest, dir); err == nil {
		t.Fatal("accepted both selectors")
	}

	dns := `{"id":"dns","name":"Office","builtin":"pihole","target_env":{"URL":"DNS_TEST_URL","PASSWORD":"DNS_TEST_PASSWORD"}}`
	write("dns.json", dns)
	write("a-router.json", `{"id":"backup","builtin":"teltonika"}`)
	write("z-router.json", `{"id":"wan","builtin":"teltonika","managed":true,"primary":true}`)
	plugins, err := configuredPlugins("", dir)
	if err != nil {
		t.Fatal(err)
	}
	cfg := Config{Plugins: plugins}
	if len(plugins) != 3 || cfg.managedDevice().ID != "wan" || cfg.managedDevice().Scripts["restart_connection"] == "" {
		t.Fatal("incorrect router selection or capabilities")
	}
	if plugins[1].Name != "Office" || plugins[1].Scripts["check_dns_health"] == "" || len(plugins[1].env) != 2 || !slices.Contains(plugins[1].env, "STORMWARDEN_PLUGIN_TARGET_PASSWORD=test-password") {
		t.Fatal("incorrect DNS configuration")
	}
	for _, tc := range []struct{ manifest, want string }{
		{`{"id":"wan","builtin":"teltonika"}`, "mark one router primary"},
		{`{"id":"backup","builtin":"teltonika"}`, "duplicate plugin ID"},
		{strings.Replace(dns, `"id":"dns"`, `"id":"other"`, 1), "one non-managed provider"},
		{`{"id":"bad","builtin":"unknown"}`, "unknown builtin"},
		{`{"id":"bad","builtin":"teltonika","managed":false}`, `builtin "teltonika" requires managed=true`},
		{`{"id":"bad","builtin":"pihole","managed":true}`, `builtin "pihole" requires managed=false`},
		{`{"id":"bad","builtin":"pihole","scripts":{}}`, "choose builtin or scripts"},
		{`[]`, "invalid plugin manifest"},
	} {
		write("z-router.json", tc.manifest)
		_, err := configuredPlugins("", dir)
		if err == nil || !strings.Contains(err.Error(), "z-router.json") || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("expected filename and %q, got %v", tc.want, err)
		}
	}
}

func installTestDevice(t *testing.T, a *App, url string) *devicePlugin {
	t.Helper()
	t.Setenv("STORMWARDEN_PLUGIN_TARGET_URL", url)
	t.Setenv("STORMWARDEN_PLUGIN_TARGET_USERNAME", "operator")
	t.Setenv("STORMWARDEN_PLUGIN_TARGET_PASSWORD", "test")
	t.Setenv("STORMWARDEN_PLUGIN_TARGET_ALLOW_INSECURE_HTTP", "1")
	plugins, err := loadDevicePlugins(bundledManifest)
	if err != nil {
		t.Fatal(err)
	}
	p := plugins[0]
	p.state = t.TempDir()
	if err := p.prepareBundledScripts(); err != nil {
		t.Fatal(err)
	}
	p.gate = make(chan struct{}, 1)
	a.cfg.Plugins = []*devicePlugin{p}
	a.device = p
	p.record = a.recordDeviceDiagnostic
	return p
}

func TestDevicePluginSIMSwitch(t *testing.T) {
	a, router := simTestApp(t)
	installTestDevice(t, a, a.device.(*teltonikaClient).baseURL)
	ctx := context.Background()
	if err := a.startSIMSwitch(ctx, "2"); err != nil {
		t.Fatal(err)
	}
	a.pollSIMStatus(ctx, time.Now())
	a.pollSIMStatus(ctx, time.Now().Add(time.Second*5))
	if a.sim.Target != "" || router.switches != 1 || router.defaults != 1 {
		t.Fatalf("unverified SIM operation: %+v", a.sim)
	}
}

func TestDevicePluginRadioAndRestart(t *testing.T) {
	var logins, restarts atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/login":
			logins.Add(1)
			fmt.Fprint(w, `{"success":true,"data":{"token":"session","expires":300}}`)
		case "/api/modems/status":
			if r.Header.Get("Authorization") != "Bearer session" {
				t.Error("missing session")
			}
			fmt.Fprint(w, `{"success":true,"data":[{"id":"modem1","active_sim":1,"data_conn_state":"Connected","rsrp":"-89 dBm","conntype":"5G (NSA)","band":"LTE B3","cell_info":[{"earfcn":1850,"pcid":315},{"nr-arfcn":427010,"pcid":218}]}]}`)
		case "/api/modems/modem1/actions/restart_connection":
			restarts.Add(1)
			w.WriteHeader(401)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	a := newTestApp(t)
	p := installTestDevice(t, a, srv.URL)
	s, skip, err := a.takeModemSample(context.Background(), true)
	if err != nil || skip || s.RSRP == nil || *s.RSRP != -89 || s.NRPCI != "218" || s.LTEPCI != "315" {
		t.Fatalf("radio %+v, %v", s, err)
	}
	state, err := p.recoveryStatus(context.Background())
	if err != nil || !state.FiveG || !state.Safe {
		t.Fatalf("state %+v, %v", state, err)
	}
	if err = p.restartConnection(context.Background(), "modem1"); err == nil || restarts.Load() != 1 || logins.Load() != 1 {
		t.Fatalf("restart %v, writes %d, logins %d", err, restarts.Load(), logins.Load())
	}
}

func TestDevicePluginRadioPresence(t *testing.T) {
	for _, tc := range []struct {
		name, modem string
		reported    bool
		count       int
	}{
		{"missing count", `{"rssi":-78}`, false, 0},
		{"zero count with band", `{"rssi":-78,"band":"B3","ca_count":0}`, true, 0},
		{"explicit count", `{"rssi":-78,"band":"B3","ca_count":3}`, true, 3},
		{"EcIo only", `{"ecio":-9}`, false, 0},
		{"RSCP only", `{"rscp":-92}`, false, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch r.URL.Path {
				case "/api/login":
					fmt.Fprint(w, `{"success":true,"data":{"token":"session","expires":300}}`)
				case "/api/modems/status":
					fmt.Fprintf(w, `{"success":true,"data":[%s]}`, tc.modem)
				default:
					http.NotFound(w, r)
				}
			}))
			defer server.Close()
			a := newTestApp(t)
			p := installTestDevice(t, a, server.URL)
			if _, skip, err := a.takeModemSample(context.Background(), true); err != nil || skip {
				t.Fatalf("poll skipped=%t error=%v", skip, err)
			}
			states, err := a.mqttSnapshot(context.Background())
			if err != nil {
				t.Fatal(err)
			}
			r := states["state/plugins/"+p.ID+"/radio"].(telemetryFields)["radio"].(radioFields)
			if (r.CACount != nil) != tc.reported || r.CACount != nil && *r.CACount != tc.count {
				t.Fatal(r)
			}
			if tc.name == "EcIo only" && (r.EcIo == nil || *r.EcIo != -9) {
				t.Fatal(r)
			}
			if tc.name == "EcIo only" || tc.name == "RSCP only" {
				label, evidence, display := "Ec/Io", "Ec/Io: -9 dB", "-9.0 dB"
				if tc.name == "RSCP only" {
					label, evidence, display = "RSCP", "RSCP: -92 dBm", "-92 dBm"
				}
				line, err := a.runRadioHealth(context.Background())
				if err != nil || !strings.Contains(line, evidence) || strings.Contains(line, "grade=") {
					t.Fatal(line, err)
				}
				for _, path := range []string{"/ui/modem", "/ui/modem?compact=1"} {
					w := httptest.NewRecorder()
					a.modemFragment(w, httptest.NewRequest(http.MethodGet, path, nil))
					body := w.Body.String()
					if w.Code != http.StatusOK || !strings.Contains(body, label) || !strings.Contains(body, display) {
						t.Fatalf("%s: %s", path, body)
					}
				}
			}
		})
	}
}

func TestDevicePluginDeadlineRetainsDiagnostics(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/login" {
			fmt.Fprint(w, `{"success":true,"data":{"token":"private-session","expires":300}}`)
			return
		}
		<-r.Context().Done()
	}))
	defer srv.Close()
	p := installTestDevice(t, newTestApp(t), srv.URL)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	attempt := &deviceAttempt{trigger: "manual"}
	ctx = context.WithValue(ctx, deviceAttemptKey{}, attempt)
	_, err := p.run(ctx, "read_radio", nil)
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatal(err)
	}
	d := attempt.records
	if len(d) != 2 || d[0].Operation != "login" || d[0].Result != "ok" || d[0].ElapsedMS <= 0 || d[1].Operation != "read_radio" || d[1].Stage != "response_headers" || d[1].Result != "timeout" {
		t.Fatalf("incomplete deadline diagnostics: %+v", d)
	}
}

func TestDevicePluginReadReauthAndDiagnosticPrivacy(t *testing.T) {
	var logins, stats atomic.Int32
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/login":
			fmt.Fprintf(w, `{"success":true,"data":{"token":"private-session-%d","expires":300}}`, logins.Add(1))
		case "/api/modems/status":
			if stats.Add(1) == 1 {
				w.WriteHeader(401)
				return
			}
			fmt.Fprint(w, `{"success":true,"data":[{"rsrp":-95,"imsi":"private-subscriber"}]}`)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	a := newTestApp(t)
	p := installTestDevice(t, a, srv.URL)
	// Refuse the unknown certificate until the instance explicitly opts out.
	if _, _, err := a.takeModemSample(context.Background(), true); err == nil {
		t.Fatal("accepted untrusted certificate")
	}
	p.env = append(p.env, "STORMWARDEN_PLUGIN_TARGET_INSECURE_SKIP_VERIFY=true")
	if _, _, err := a.takeModemSample(context.Background(), true); err != nil || logins.Load() != 2 || stats.Load() != 2 {
		t.Fatal("read retry", err, logins.Load(), stats.Load())
	}
	rows, err := a.db.Query("SELECT record FROM teltonika_diagnostics")
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	found := false
	for rows.Next() {
		var raw string
		if err := rows.Scan(&raw); err != nil {
			t.Fatal(err)
		}
		if strings.Contains(raw, "private-") || strings.Contains(raw, srv.URL) {
			t.Fatal("sensitive diagnostic")
		}
		var d deviceDiagnostic
		if err := json.Unmarshal([]byte(raw), &d); err != nil {
			t.Fatal(err)
		}
		if d.Operation == "login" && d.Stage == "complete" && d.TCPMS != nil && d.TLSMS != nil && d.FirstByteMS != nil {
			found = true
		}
	}
	if err := rows.Err(); err != nil || !found {
		t.Fatal("missing request timings", err)
	}
}

func TestDevicePluginPushIsolation(t *testing.T) {
	a := newTestApp(t)
	a.cfg.BaseHref = "/monitor/"
	token := strings.Repeat("x", 32)
	a.cfg.Plugins = []*devicePlugin{{ID: "backup", Name: "Backup", PushTokenEnv: "BACKUP_TOKEN", token: sha256.Sum256([]byte(token))}}
	handler := a.Handler()
	send := func(bearer string, record pluginRecord) int {
		raw, _ := json.Marshal(record)
		req := httptest.NewRequest("POST", "/monitor/api/v1/plugin-records", strings.NewReader(string(raw)))
		req.Header.Set("Authorization", "Bearer "+bearer)
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, req)
		return w.Code
	}
	value := -97.0
	r := pluginRecord{Version: 1, Type: "radio_sample", ID: "reading-1", ObservedAt: time.Now().UTC(), radioFields: radioFields{RSRP: &value}}
	if send("wrong", r) != 401 || send(token, r) != 204 || send(token, r) != 204 {
		t.Fatal("authentication or retry failed")
	}
	conflict := r
	conflict.Band = "B3"
	if send(token, conflict) != 409 {
		t.Fatal("conflicting retry accepted")
	}
	r.ID = "late"
	r.ObservedAt = r.ObservedAt.Add(-time.Hour)
	count := -1
	r.CACount = &count
	if send(token, r) != 400 {
		t.Fatal("negative carrier count accepted")
	}
	count = 0
	if send(token, r) != 204 {
		t.Fatal("late observation rejected")
	}
	s, err := latestModemSample(context.Background(), a.db, "backup")
	if err != nil || s == nil || !s.CreatedAt.After(r.ObservedAt) {
		t.Fatal("stale reading replaced current reading")
	}
	var n int
	if err := a.db.QueryRow("SELECT count(*) FROM modem_samples WHERE source='backup'").Scan(&n); err != nil || n != 2 {
		t.Fatal("incorrect reading count", n, err)
	}
	ecio := -9.0
	r.ID, r.ObservedAt, r.radioFields = "ecio-only", time.Now().UTC(), radioFields{EcIo: &ecio}
	if send(token, r) != 204 {
		t.Fatal("Ec/Io-only push rejected")
	}
	s, err = latestModemSample(context.Background(), a.db, "backup")
	if err != nil || s == nil || s.EcIo == nil || *s.EcIo != ecio || radioGrade(*s) != "" {
		t.Fatal(s, err)
	}
	r.Type = "activate_sim"
	if send(token, r) != 400 {
		t.Fatal("accepted command on push endpoint")
	}
}

func TestExamplePushSender(t *testing.T) {
	a := newTestApp(t)
	a.cfg.BaseHref = "/storm/"
	token := strings.Repeat("x", 32)
	a.cfg.Plugins = []*devicePlugin{{ID: "router", PushTokenEnv: "TEST_TOKEN", token: sha256.Sum256([]byte(token))}}
	srv := httptest.NewTLSServer(a.Handler())
	defer srv.Close()
	cert := filepath.Join(t.TempDir(), "ca.pem")
	if err := os.WriteFile(cert, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw}), 0600); err != nil {
		t.Fatal(err)
	}
	python, err := pythonInterpreter()
	if err != nil {
		t.Fatal(err)
	}
	observed := time.Now().UTC().Format(time.RFC3339)
	for range 2 {
		cmd := exec.Command(python, "../../examples/plugins/push_event.py", srv.URL+"/storm/api/v1/plugin-records", "event-1", observed, "wan_failover", "Backup selected")
		cmd.Env = []string{"SSL_CERT_FILE=" + cert, "STORMWARDEN_PUSH_TOKEN=" + token}
		if output, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("sender failed: %v: %s", err, output)
		}
	}
	items, err := a.pluginHistory(context.Background(), time.Time{}, time.Now(), 10)
	if err != nil || len(items) != 1 || items[0].Source != "router" || items[0].Record.Event != "wan_failover" {
		t.Fatal("event history", items, err)
	}
}

func TestCustomDeviceScript(t *testing.T) {
	path, err := filepath.Abs("testdata/device-plugin/read_radio.py")
	if err != nil {
		t.Fatal(err)
	}
	data := filepath.Join(t.TempDir(), "status.json")
	if err := os.WriteFile(data, []byte(`{"cell":{"signal_tenths":-910}}`), 0600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("APP_PASSWORD", "must-not-inherit")
	p := &devicePlugin{Scripts: map[string]string{"read_radio": path}, env: []string{"STORMWARDEN_PLUGIN_TARGET_URL=" + data}, state: t.TempDir(), gate: make(chan struct{}, 1)}
	s, err := p.fetch(context.Background())
	if err != nil || s.RSRP == nil || *s.RSRP != -91 {
		t.Fatal(s, err)
	}
}

func TestDevicePluginUpgradeIsolation(t *testing.T) {
	a := newTestApp(t)
	ctx := context.Background()
	created := dbTime(time.Now().Add(-time.Minute))
	// Recreate the two pre-plugin table layouts, with an unfinished recovery.
	for _, query := range []string{"DROP INDEX idx_modem_samples_source_time", "ALTER TABLE modem_samples DROP COLUMN source", "ALTER TABLE modem_recovery_attempts DROP COLUMN source"} {
		if _, err := a.db.Exec(query); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := a.db.Exec("INSERT INTO modem_recovery_attempts(created_at,reason,modem_id,sim) VALUES (?,'internet_outage','modem1','1')", created); err != nil {
		t.Fatal(err)
	}
	if _, err := a.db.Exec("INSERT INTO modem_samples(created_at,rsrp) VALUES (?,-90)", created); err != nil {
		t.Fatal(err)
	}
	if err := setSetting(ctx, a.db, recoverySettingsKey, `{"enabled":true,"cooldown_minutes":60}`); err != nil {
		t.Fatal(err)
	}
	cfg := a.cfg
	if err := a.Close(); err != nil {
		t.Fatal(err)
	}
	cfg.Plugins = []*devicePlugin{{ID: "teltonika", Managed: true}, {ID: "second", Name: "Backup", Managed: true}}
	b, err := New(cfg, a.logger)
	if err != nil {
		t.Fatal(err)
	}
	defer b.Close()
	s, err := latestModemSample(ctx, b.db, "teltonika")
	if err != nil || s == nil || *s.RSRP != -90 {
		t.Fatal("lost history", s, err)
	}
	v := b.modemRecoveryView(ctx)
	if !v.Settings.Enabled || v.Last.ID == 0 || v.Last.Outcome != "" {
		t.Fatal("lost recovery state", v)
	}
	v = b.devices["second"].modemRecoveryView(ctx)
	if v.Settings.Enabled || v.Last.ID != 0 {
		t.Fatal("second device inherited recovery state", v)
	}
	if err := b.clearRecordedData(ctx); err != nil {
		t.Fatal(err)
	}
	v = b.modemRecoveryView(ctx)
	if v.Last.ID == 0 || !v.Settings.Enabled {
		t.Fatal("clear reset recovery")
	}
	if err := b.Close(); err != nil {
		t.Fatal(err)
	}
	cfg.Plugins = cfg.Plugins[1:]
	replacement, err := New(cfg, a.logger)
	if err != nil {
		t.Fatal(err)
	}
	defer replacement.Close()
	replacement.runModemRecovery(ctx, time.Now().Add(recoveryObserveDelay))
	last, err := latestRecoveryAttempt(ctx, replacement.db, "teltonika")
	if err != nil || last.Outcome != "unverified" {
		t.Fatal("removed device observation", last, err)
	}
}

func TestBundledProfileValidatesTargetSettings(t *testing.T) {
	const prefix = "STORMWARDEN_PLUGIN_TARGET_"
	for _, key := range []string{"URL", "TOKEN", "USERNAME", "PASSWORD", "ALLOW_INSECURE_HTTP", "INSECURE_SKIP_VERIFY"} {
		t.Setenv(prefix+key, "")
		if err := os.Unsetenv(prefix + key); err != nil {
			t.Fatal(err)
		}
	}
	for _, tc := range []struct {
		name      string
		settings  map[string]string
		wantError string
	}{
		{"missing URL", map[string]string{"TOKEN": "test"}, "TARGET_URL"},
		{"empty URL", map[string]string{"URL": "", "TOKEN": "test"}, "TARGET_URL"},
		{"missing scheme", map[string]string{"URL": "192.168.1.1", "TOKEN": "test"}, "TARGET_URL"},
		{"missing host", map[string]string{"URL": "https:///api", "TOKEN": "test"}, "TARGET_URL"},
		{"credentials in URL", map[string]string{"URL": "https://operator:private-value@router", "TOKEN": "test"}, "TARGET_URL"},
		{"unsupported scheme", map[string]string{"URL": "ftp://router", "TOKEN": "test"}, "TARGET_URL"},
		{"invalid port", map[string]string{"URL": "https://router:65536", "TOKEN": "test"}, "TARGET_URL"},
		{"query", map[string]string{"URL": "https://router?token=private-value", "TOKEN": "test"}, "TARGET_URL"},
		{"HTTP without opt-in", map[string]string{"URL": "http://router", "TOKEN": "test"}, "ALLOW_INSECURE_HTTP"},
		{"HTTP opted in", map[string]string{"URL": "http://router", "TOKEN": "test", "ALLOW_INSECURE_HTTP": "1"}, ""},
		{"missing credentials", map[string]string{"URL": "https://router"}, "TARGET_TOKEN"},
		{"empty credentials", map[string]string{"URL": "https://router", "TOKEN": "", "USERNAME": "", "PASSWORD": ""}, "TARGET_TOKEN"},
		{"missing password", map[string]string{"URL": "https://router", "USERNAME": "operator"}, "TARGET_PASSWORD"},
		{"missing username", map[string]string{"URL": "https://router", "PASSWORD": "test"}, "TARGET_USERNAME"},
		{"token alone", map[string]string{"URL": "https://router", "TOKEN": "test"}, ""},
		{"password login", map[string]string{"URL": "https://router", "USERNAME": "operator", "PASSWORD": "test"}, ""},
		{"invalid HTTP flag", map[string]string{"URL": "https://router", "TOKEN": "test", "ALLOW_INSECURE_HTTP": "typo"}, "ALLOW_INSECURE_HTTP"},
		{"invalid TLS flag", map[string]string{"URL": "https://router", "TOKEN": "test", "INSECURE_SKIP_VERIFY": "typo"}, "INSECURE_SKIP_VERIFY"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			for key, value := range tc.settings {
				t.Setenv(prefix+key, value)
			}
			_, err := loadDevicePlugins(bundledManifest)
			if err != nil && strings.Contains(err.Error(), "private-value") {
				t.Fatal("validation error exposed the configured URL")
			}
			if tc.wantError == "" {
				if err != nil {
					t.Fatal(err)
				}
			} else if err == nil || !strings.Contains(err.Error(), tc.wantError) {
				t.Fatalf("want error naming %s, got %v", tc.wantError, err)
			}
		})
	}
}

func TestMovedManifestValidatesOnlyShippedAdapter(t *testing.T) {
	dir := t.TempDir()
	customScript := filepath.Join(dir, "read_radio.py")
	if err := os.WriteFile(customScript, []byte("# custom reader\n"), 0600); err != nil {
		t.Fatal(err)
	}
	manifest := []devicePlugin{
		{ID: "router", Scripts: map[string]string{"read_radio": teltonikaScriptDir + "read_radio.py", "read_events": customScript}, TargetEnv: map[string]string{"URL": "ROUTER_URL", "TOKEN": "ROUTER_TOKEN", "INSECURE_SKIP_VERIFY": "ROUTER_TLS", "ALLOW_INSECURE_HTTP": "BACKUP_ALLOW_HTTP", "PASSWORD": "UNUSED_ROUTER_PASSWORD"}},
		{ID: "other", Scripts: map[string]string{"read_radio": customScript}, TargetEnv: map[string]string{"URL": "OTHER_SOURCE", "INSECURE_SKIP_VERIFY": "OTHER_TLS"}},
	}
	raw, err := json.Marshal(manifest)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "my-devices.json")
	if err := os.WriteFile(path, raw, 0600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("ROUTER_URL", "https://router")
	t.Setenv("ROUTER_TOKEN", "test")
	t.Setenv("ROUTER_TLS", "1")
	t.Setenv("OTHER_SOURCE", "local-file")
	t.Setenv("OTHER_TLS", "custom-value")
	plugins, err := loadDevicePlugins(path)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(plugins[0].env, "STORMWARDEN_PLUGIN_TARGET_INSECURE_SKIP_VERIFY=true") || !slices.Contains(plugins[1].env, "STORMWARDEN_PLUGIN_TARGET_INSECURE_SKIP_VERIFY=custom-value") {
		t.Fatal("incorrect per-adapter boolean handling")
	}
	plugins[0].state = dir
	if err := plugins[0].prepareBundledScripts(); err != nil {
		t.Fatal(err)
	}
	if plugins[0].Scripts["read_events"] != customScript {
		t.Fatal("custom script replaced by embedded copy")
	}
	for _, tc := range []struct{ variable, value, want string }{
		{"ROUTER_URL", "http://private-value", "BACKUP_ALLOW_HTTP"},
		{"ROUTER_URL", "https://private-value:99999", "ROUTER_URL"},
		{"ROUTER_URL", "private-value", "ROUTER_URL"},
		{"ROUTER_TLS", "private-value", "ROUTER_TLS"},
		{"ROUTER_TOKEN", "", "ROUTER_TOKEN or both an environment variable mapped by target_env.USERNAME and UNUSED_ROUTER_PASSWORD"},
	} {
		t.Run(tc.want, func(t *testing.T) {
			t.Setenv("BACKUP_ALLOW_HTTP", "false")
			t.Setenv(tc.variable, tc.value)
			_, err := loadDevicePlugins(path)
			if err == nil || !strings.Contains(err.Error(), `device "router"`) || !strings.Contains(err.Error(), tc.want) || strings.Contains(err.Error(), "private-value") {
				t.Fatalf("unexpected validation error: %v", err)
			}
		})
	}
}

func TestGenericConfigRunsBundledScripts(t *testing.T) {
	a := newTestApp(t)
	var count atomic.Int32
	srv := stubTeltonika(t, &count)
	defer srv.Close()
	cfg := a.cfg
	t.Setenv("APP_PASSWORD", "test-password")
	t.Setenv("STORMWARDEN_PLUGINS_FILE", bundledManifest)
	t.Setenv("STORMWARDEN_PLUGIN_TARGET_URL", srv.URL)
	t.Setenv("STORMWARDEN_PLUGIN_TARGET_TOKEN", "test")
	t.Setenv("STORMWARDEN_PLUGIN_TARGET_INSECURE_SKIP_VERIFY", "1")
	configured, err := LoadConfig()
	if err != nil {
		t.Fatal(err)
	}
	cfg.Plugins = configured.Plugins
	b, err := New(cfg, a.logger)
	if err != nil {
		t.Fatal(err)
	}
	defer b.Close()
	s, skip, err := b.takeModemSample(context.Background(), true)
	if err != nil || skip || !s.hasRadio() || s.Source != "teltonika" {
		t.Fatal("bundled migration", s, skip, err)
	}
}
