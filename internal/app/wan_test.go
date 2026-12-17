package app

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"
)

func TestWANClearDuringPush(t *testing.T) {
	a := newTestApp(t)
	a.cfg.Plugins = []*devicePlugin{{ID: "router", PushTokenEnv: "TELEMETRY", token: sha256.Sum256([]byte("test"))}}
	a.cfg.Diagnostics.WANSource = "router"
	body, writer := io.Pipe()
	defer body.Close()
	defer writer.Close()
	req := httptest.NewRequest("POST", "/api/v1/plugin-records", body)
	req.Header.Set("Authorization", "Bearer test")
	w := httptest.NewRecorder()
	done := make(chan struct{})
	go func() {
		defer close(done)
		defer body.Close()
		a.pushPluginRecord(w, req)
	}()
	if _, err := fmt.Fprintf(writer, `{"id":"late","observed_at":%q,`, dbTime(time.Now())); err != nil {
		t.Fatal(err)
	}
	if err := a.clearRecordedData(t.Context()); err != nil {
		t.Fatal(err)
	}
	if _, err := io.WriteString(writer, `"version":1,"type":"wan_sample","diagnostics":{"counters":{"point":"gateway","rx_bytes":1,"tx_bytes":2}}}`); err != nil {
		t.Fatal(err)
	}
	writer.Close()
	<-done
	var n int
	if err := a.db.QueryRow("SELECT (SELECT COUNT(*) FROM plugin_records)+(SELECT COUNT(*) FROM diagnostic_observations)").Scan(&n); err != nil || n != 0 || w.Code != http.StatusConflict {
		t.Fatal("late upload crossed history clear", err, n, w.Code)
	}
}

func TestWANClearDuringSecondaryRouterRead(t *testing.T) {
	a := newTestApp(t)
	router := &App{host: a, logger: a.logger, db: a.db}
	started := make(chan struct{})
	release := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/login" {
			fmt.Fprint(w, `{"success":true,"data":{"token":"session","expires":300}}`)
			return
		}
		close(started)
		select {
		case <-release:
			fmt.Fprint(w, `{"success":true,"data":[{"id":"modem1","rsrp":-89,"rxbytes":"0","txbytes":1024}]}`)
		case <-r.Context().Done():
		}
	}))
	defer srv.Close()
	defer srv.CloseClientConnections()
	installTestDevice(t, router, srv.URL)
	done := make(chan error, 1)
	go func() {
		_, _, err := router.takeModemSample(t.Context(), true)
		done <- err
	}()
	select {
	case <-started:
	case err := <-done:
		t.Fatal("router read never started", err)
	}
	err := a.clearRecordedData(t.Context())
	close(release)
	if readErr := <-done; readErr != nil || err != nil {
		t.Fatal(readErr, err)
	}
	var n int
	if err := a.db.QueryRow(`SELECT (SELECT COUNT(*) FROM teltonika_diagnostics)+(SELECT COUNT(*) FROM modem_samples)+(SELECT COUNT(*) FROM plugin_records)+(SELECT COUNT(*) FROM diagnostic_observations)`).Scan(&n); err != nil || n != 0 {
		t.Fatal("in-flight router read repopulated cleared history", n, err)
	}
}

func TestWANExistingStatus(t *testing.T) {
	a := newTestApp(t)
	var reads atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/login":
			fmt.Fprint(w, `{"success":true,"data":{"token":"session","expires":300}}`)
		case "/api/modems/status":
			if r.Method != "GET" {
				t.Error("unexpected operation")
			}
			reads.Add(1)
			fmt.Fprint(w, `{"success":true,"data":[{"id":"modem1","active_sim":1,"data_conn_state":"Connected","conntype":"5G (NSA)","imei":"123456789123456","iccid":"private-card","rsrp":-89,"rxbytes":"0","txbytes":1024,
			"cell_info":[{"nr-arfcn":0,"earfcn":0,"pcid":0,"cellid":"143857","rsrp":-94,"sinr":0},{"nr-arfcn":427010,"cellid":"125699","bandwidth":"20 MHz","rsrp":"-92 dB","sinr":"8 dBm","rsrq":"-12 dB","rssi":"-67 dBm"}],
			"ca_signal":[{"band":"B3","primary":true,"rsrp":-91,"frequency":1800},{"band":"B3","primary":false,"rsrp":-96,"sinr":"N/A"},{"band":"B3?token"},{"band":"N0"}]}]}`)
		default:
			t.Error("unexpected modem request")
		}
	}))
	defer srv.Close()
	p := installTestDevice(t, a, srv.URL)
	a.cfg.Diagnostics.WANSource = p.ID
	binding := a.simBinding()
	ctx := t.Context()
	a.pollSIMStatus(ctx, time.Now())
	a.pollSIMStatus(ctx, time.Now())
	v, _, err := latestRadioDetail(ctx, a.db, p.ID)
	if err != nil || v.Status != "initial" || len(v.Carriers) != 4 || v.Counters == nil || *v.Counters.RX != 0 {
		t.Fatal(err, v)
	}
	if v.Carriers[0].RAT != "LTE" || *v.Carriers[0].SINR != 0 || *v.Carriers[0].Channel != 0 || v.Carriers[1].RAT != "NR" || *v.Carriers[1].Bandwidth != 20 || v.Carriers[2].Channel != nil || v.Carriers[2].Role != "primary" || v.Carriers[3].Role != "secondary" || v.Carriers[3].SINR != nil || v.NR != nil || v.CA != nil {
		t.Fatalf("incorrect carrier attribution: %+v", v)
	}
	if c := v.Carriers[1]; c.RSRP != nil || c.SINR != nil || c.RSRQ == nil || *c.RSRQ != -12 || c.RSSI == nil || *c.RSSI != -67 {
		t.Errorf("carrier accepted conflicting units or dropped valid signals: %+v", c)
	}
	raw, _ := json.Marshal(v)
	if strings.Contains(string(raw), "private-card") || strings.Contains(string(raw), "123456789123456") || strings.Contains(string(raw), "modem1") || strings.Contains(string(raw), "token") || reads.Load() != 1 || a.simBinding() != binding || !a.sim.Status.Safe {
		t.Fatal("identity leak, extra request or authorization change")
	}
	var n int
	if err := a.db.QueryRow("SELECT count(*) FROM modem_samples").Scan(&n); err != nil || n != 0 {
		t.Fatal("status changed grading", err, n)
	}
}

func TestWANQueuedStatusUsesDeviceOrder(t *testing.T) {
	for _, radioRX := range []uint64{4_700_000, 0} {
		t.Run(fmt.Sprint(radioRX), func(t *testing.T) {
			a := newTestApp(t)
			ctx := t.Context()
			entered, release := make(chan struct{}), make(chan struct{})
			var reads atomic.Int32
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == "/api/login" {
					fmt.Fprint(w, `{"success":true,"data":{"token":"session","expires":300}}`)
					return
				}
				if r.Method != "GET" || r.URL.Path != "/api/modems/status" {
					t.Error("unexpected modem request")
					http.NotFound(w, r)
					return
				}
				rx := uint64(4_750_000)
				if reads.Add(1) == 1 {
					close(entered)
					select {
					case <-release:
					case <-r.Context().Done():
						return
					}
					rx = radioRX
				}
				fmt.Fprintf(w, `{"success":true,"data":[{"id":"modem1","active_sim":1,"data_conn_state":"Connected","rsrp":-89,"rxbytes":%d,"txbytes":0}]}`, rx)
			}))
			defer srv.Close()
			p := installTestDevice(t, a, srv.URL)
			a.cfg.Diagnostics.WANSource, a.cfg.Diagnostics.MQTT = p.ID, true
			start := time.Now().Add(-31 * time.Second)
			a.startedAt = start.Add(-time.Minute)
			d := &radioDetail{DataState: "Connected", Counters: &wanCounters{Point: "modem", Profile: "link-1", RX: new(uint64(1_000_000)), TX: new(uint64)}}
			a.device = finalSIMRead{read: func(context.Context) (recoveryModemStatus, error) {
				return recoveryModemStatus{ID: "modem1", SIM: "1", Connected: true, detail: d}, nil
			}}
			a.pollSIMStatus(ctx, start)
			// The status tick arrives while the radio plugin still owns the gate.
			a.device = finalSIMRead{deviceAdapter: p, read: func(ctx context.Context) (recoveryModemStatus, error) {
				close(release)
				return p.recoveryStatus(ctx)
			}}
			done := make(chan error, 1)
			var radio ModemSample
			go func() {
				var err error
				radio, _, err = a.takeModemSample(ctx, true)
				done <- err
			}()
			select {
			case <-entered:
			case err := <-done:
				t.Fatal("radio did not start", err)
			}
			a.pollSIMStatus(ctx, time.Now())
			if err := <-done; err != nil {
				t.Fatal(err)
			}
			v, stamp, err := latestWANDetail(ctx, a.db, p.ID)
			if err != nil || !stamp.After(radio.CreatedAt) || reads.Load() != 2 || (v.Rates == nil) != (radioRX == 0) {
				t.Fatalf("radio at %v, status %s at %v, rates %+v: %v", radio.CreatedAt, v.Status, stamp, v.Rates, err)
			}
			states, err := a.mqttSnapshot(ctx)
			if err != nil {
				t.Fatal(err)
			}
			if m := states["state/plugins/"+p.ID+"/wan"].(telemetryFields); (m["rx_mbps"] == nil) != (radioRX == 0) {
				t.Fatal("wrong queued rate", m)
			}
			next := radioObservation{radioDetail: v.radioDetail}
			counters := *v.Counters
			counters.RX = new(uint64(8_500_000))
			next.Counters = &counters
			a.evidence.wan.measure(stamp, stamp.Add(30*time.Second), v, &next, time.Minute)
			if next.Rates == nil || next.Rates.RX != 1 {
				t.Fatal("preceding radio check leaked into next interval", next)
			}
		})
	}
}

func TestWANMissingManagedStatusBreaksContinuity(t *testing.T) {
	for _, sim := range []string{"1", "2"} {
		t.Run("next_SIM_"+sim, func(t *testing.T) {
			a := newTestApp(t)
			p := &devicePlugin{ID: "router", Managed: true, Scripts: map[string]string{"read_modem_state": "status"}}
			a.cfg.Plugins, a.cfg.Diagnostics.WANSource = []*devicePlugin{p}, p.ID
			start := time.Now().UTC().Add(-90 * time.Second)
			a.startedAt = start.Add(-time.Minute)
			status := recoveryModemStatus{ID: "modem", SIM: "1"}
			reads := 0
			a.device = finalSIMRead{read: func(context.Context) (recoveryModemStatus, error) {
				reads++
				return status, nil
			}}
			for i, want := range []string{"initial", "unavailable", "initial", "observed"} {
				at := start.Add(time.Duration(i) * 30 * time.Second)
				status.detail = &radioDetail{Counters: &wanCounters{Point: "modem", RX: new(uint64(i * 3750000)), TX: new(uint64)}}
				if i == 1 {
					status.SIM, status.detail = sim, nil
				}
				a.pollSIMStatus(t.Context(), at)
				got, stamp, err := latestWANDetail(t.Context(), a.db, p.ID)
				if err != nil || got.Status != want || !stamp.Equal(at) || (got.Rates != nil) != (i == 3) || reads != i+1 {
					t.Fatalf("read %d: want %s at %s, got %+v at %s (%v)", reads, want, at, got, stamp, err)
				}
			}
		})
	}
}

func TestWANManualPreflightBreaksContinuity(t *testing.T) {
	for _, change := range []string{
		"same", "rapid", "sim", "modem", "hardware", "sim_and_back", "missing_counters",
		"reset_at_preflight", "reset_after_preflight", "tx_reset", "disconnected", "plmn_change",
		"generation_change", "profile_change", "reboot", "reconnected",
	} {
		t.Run(change, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				a := newTestApp(t)
				p := &devicePlugin{ID: "router", Managed: true, Scripts: map[string]string{
					"read_modem_state": "status", "read_sim_state": "cards", "set_default_sim": "default",
				}}
				a.cfg.Plugins, a.cfg.Diagnostics.WANSource, a.cfg.Diagnostics.MQTT = []*devicePlugin{p}, p.ID, true
				status := recoveryModemStatus{ID: "modem", SIM: "1", HardwareID: "first", Connected: true}
				start := time.Now()
				reads := 0
				a.device = finalSIMRead{read: func(context.Context) (recoveryModemStatus, error) {
					reads++
					// The two scheduled endpoints always look like a steady 1 Mbit/s.
					rx := 1_000_000 + uint64(time.Since(start).Seconds()*125_000)
					s := status
					s.detail = &radioDetail{
						Counters:  &wanCounters{Point: "modem", Profile: "link-1", Generation: new(uint32(1)), RX: &rx, TX: new(uint64(100))},
						DataState: "Connected", PLMN: "12345", Uptime: new(uint32(3600)), Reconnects: new(uint32(1)),
					}
					if reads == 2 {
						switch change {
						case "missing_counters":
							s.detail.Counters = nil
						case "reset_at_preflight":
							rx = 0
						case "reset_after_preflight":
							rx = 9_000_000
						case "tx_reset":
							*s.detail.Counters.TX = 0
						case "disconnected":
							s.Connected, s.detail.DataState = false, "Disconnected"
						case "plmn_change":
							s.detail.PLMN = "54321"
						case "generation_change":
							*s.detail.Counters.Generation = 2
						case "profile_change":
							s.detail.Counters.Profile = "link-2"
						case "reboot":
							*s.detail.Uptime = 0
						case "reconnected":
							*s.detail.Reconnects = 2
						}
					}
					return s, nil
				}}
				ctx := t.Context()
				a.pollSIMStatus(ctx, start)
				delay := 5 * time.Second
				if change == "rapid" {
					delay = 500 * time.Millisecond
				}
				time.Sleep(delay)
				switch change {
				case "sim", "sim_and_back":
					status.SIM = "2"
				case "modem":
					status.ID = "other"
				case "hardware":
					status.HardwareID = "second"
				}
				if err := a.startSIMSwitch(ctx, "1"); !errors.Is(err, errSIMNotReady) {
					t.Fatal("expected read-only preflight rejection", err)
				}
				if change == "sim_and_back" {
					status.SIM = "1"
				}
				time.Sleep(30 * time.Second)
				a.pollSIMStatus(ctx, time.Now())
				v, at, err := latestWANDetail(ctx, a.db, p.ID)
				steady := change == "same" || change == "rapid"
				if err != nil || !at.Equal(time.Now()) || (v.Rates != nil) != steady || reads != 3 {
					t.Errorf("invalid continuity after manual check: %s, %+v at %s, reads %d: %v", v.Status, v.Rates, at, reads, err)
				}
				states, err := a.mqttSnapshot(ctx)
				if err != nil {
					t.Fatal(err)
				}
				m := states["state/plugins/router/wan"].(telemetryFields)
				intervals := 1
				if steady {
					intervals++
					if m["state"] != "observed" || m["rx_mbps"] != 1.0 || m["interval_s"] != time.Since(start).Seconds() {
						t.Error("preflight replaced the scheduled reference", m)
					}
				} else if m["state"] != "unavailable" || m["rx_mbps"] != nil || m["tx_mbps"] != nil || m["interval_s"] != nil {
					t.Error("published a broken interval", m)
				}
				time.Sleep(30 * time.Second)
				a.pollSIMStatus(ctx, time.Now())
				v, _, err = latestWANDetail(ctx, a.db, p.ID)
				if err != nil || v.Rates == nil || v.Rates.Seconds != 30 || v.Rates.RX != 1 || reads != 4 {
					t.Fatal("stable counter pair failed to restore rates", v, reads, err)
				}
				if report := networkReport(ctx, a.db, start, time.Now()); !strings.Contains(report, fmt.Sprintf("WAN: %d complete load intervals", intervals)) {
					t.Error("wrong number of complete WAN intervals", report)
				}
			})
		})
	}
}

func TestWANDelayedPollKeepsContinuityBoundary(t *testing.T) {
	a := newTestApp(t)
	ctx := t.Context()
	source := a.deviceID()
	a.cfg.Diagnostics.WANSource = source
	start := time.Now().Add(-time.Minute)
	a.startedAt = start.Add(-time.Minute)
	read := func(sec int, rx uint64, sim string) *radioDetail {
		t.Helper()
		a.device = finalSIMRead{read: func(context.Context) (recoveryModemStatus, error) {
			return recoveryModemStatus{ID: "modem", SIM: sim, detail: &radioDetail{
				Counters: &wanCounters{Point: "modem", RX: &rx, TX: new(uint64)},
			}}, nil
		}}
		s, err := a.readModemStatus(ctx, start.Add(time.Duration(sec)*time.Second))
		if err != nil {
			t.Fatal(err)
		}
		return s.detail
	}
	save := func(sec int, d *radioDetail, want string) {
		t.Helper()
		at := start.Add(time.Duration(sec) * time.Second)
		a.recordRadioDetail(ctx, 0, source, at, d)
		v, stamp, err := latestWANDetail(ctx, a.db, source)
		if err != nil || !stamp.Equal(at) || v.Rates != nil || v.Status != want {
			t.Fatalf("at %ds: want %s, got %s, %+v: %v", sec, want, v.Status, v.Rates, err)
		}
	}
	save(0, read(0, 100, "1"), "initial")
	read(5, 0, "1")
	poll := read(30, 200, "1")
	// A later SIM check runs before the deferred poll write. The smaller
	// counter on a different SIM is a new reference, not a second reset.
	read(31, 10, "2")
	save(30, poll, "counter_reset")
	save(60, read(60, 20, "2"), "initial")
}

func managedWANApp(t *testing.T) *App {
	t.Helper()
	a := newTestApp(t)
	p := &devicePlugin{ID: "router", Managed: true, Scripts: map[string]string{
		"read_modem_state": "status", "read_radio": "radio", "read_sim_state": "cards", "set_default_sim": "default",
	}, PushTokenEnv: "TELEMETRY", token: sha256.Sum256([]byte("test"))}
	a.cfg.Plugins, a.cfg.Diagnostics.WANSource, a.cfg.Diagnostics.MQTT = []*devicePlugin{p}, p.ID, true
	return a
}

func steadyWAN(sec int) *radioDetail {
	return &radioDetail{DataState: "Connected", Uptime: new(uint32(2000 + sec)), Reconnects: new(uint32(8)),
		Counters: &wanCounters{Point: "modem", RX: new(uint64(1_000_000 + sec*125_000)), TX: new(uint64)}}
}

func TestWANDelayedUploadBetweenIdentities(t *testing.T) {
	for _, mode := range []string{"same", "same_reset", "hardware", "modem", "sim", "hardware_reset", "radio_reset"} {
		t.Run(mode, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				a := managedWANApp(t)
				ctx := t.Context()
				start := time.Now()
				s := recoveryModemStatus{ID: "modem", SIM: "1", HardwareID: "A", Connected: true, detail: steadyWAN(0)}
				a.device = finalSIMRead{read: func(context.Context) (recoveryModemStatus, error) { return s, nil }}
				a.pollSIMStatus(ctx, start)
				if mode == "hardware_reset" {
					time.Sleep(3 * time.Second)
					s.detail = steadyWAN(3)
					if _, err := a.readModemStatus(ctx, time.Now()); err != nil {
						t.Fatal(err)
					}
				}
				switch mode {
				case "sim":
					s.SIM = "2"
				case "modem":
					s.ID = "other"
				case "hardware", "hardware_reset", "radio_reset":
					s.HardwareID = "B"
				}
				reading := func(sec int) *radioDetail {
					d := steadyWAN(sec)
					if strings.HasSuffix(mode, "_reset") {
						d.Uptime, d.Reconnects = new(uint32(sec-4)), new(uint32)
					}
					return d
				}
				time.Sleep(time.Until(start.Add(10 * time.Second)))
				s.detail = reading(10)
				if _, err := a.readModemStatus(ctx, time.Now()); err != nil {
					t.Fatal(err)
				}
				time.Sleep(time.Second)
				r := pluginRecord{Version: 1, ID: "delayed", Type: "wan_sample", ObservedAt: start.Add(7 * time.Second), Diagnostics: reading(7)}
				if mode == "radio_reset" {
					r.Type, r.RSRP = "radio_sample", new(-92.0)
				}
				raw, err := json.Marshal(r)
				if err != nil {
					t.Fatal(err)
				}
				pushDiagnostic(t, a, string(raw), http.StatusNoContent)
				pushDiagnostic(t, a, string(raw), http.StatusNoContent)
				v, at, err := latestWANDetail(ctx, a.db, "router")
				want, events := "", 0
				if mode == "same_reset" {
					want, events = "uptime_reset, reconnect_count_changed", 1
				}
				if err != nil || !at.Equal(r.ObservedAt) || v.Counters == nil || v.Transition != want || (v.Rates != nil) != (mode == "same") {
					t.Errorf("delayed upload: %s %q %+v %v", v.Status, v.Transition, v.Rates, err)
				}
				states, err := a.mqttSnapshot(ctx)
				if err != nil {
					t.Fatal(err)
				}
				m := states["state/plugins/router/wan"].(telemetryFields)
				if mode == "same" && m["rx_mbps"] != 1.0 || mode != "same" && (m["state"] != "unavailable" || m["rx_mbps"] != nil) {
					t.Error("invalid delayed rate", m)
				}
				time.Sleep(time.Until(start.Add(30 * time.Second)))
				s.detail = reading(30)
				a.pollSIMStatus(ctx, time.Now())
				v, _, err = latestWANDetail(ctx, a.db, "router")
				if err != nil || v.Transition != "" || (v.Rates != nil) != strings.HasPrefix(mode, "same") {
					t.Error("lost identity boundary at next status", v, err)
				}
				checkWANTransitionCount(t, a, start, events)
			})
		})
	}
}

func TestWANManagedDeviceIsolation(t *testing.T) {
	a := managedWANApp(t)
	ctx := t.Context()
	primary := a.cfg.managedDevice()
	primary.Primary = true
	other := &devicePlugin{ID: "other", Managed: true, Scripts: primary.Scripts}
	a.cfg.Plugins = append(a.cfg.Plugins, other)
	a.cfg.Diagnostics.WANSource = other.ID
	second := &App{host: a, logger: a.logger, db: a.db, cfg: Config{Plugins: []*devicePlugin{other}}}
	a.devices[other.ID] = second
	start := time.Now().Add(-time.Minute)
	a.startedAt = start.Add(-time.Minute)
	for _, sec := range []int{0, 30} {
		for _, device := range []*App{a, second} {
			device.device = finalSIMRead{read: func(context.Context) (recoveryModemStatus, error) {
				d := &radioDetail{Counters: &wanCounters{Point: "modem", RX: new(uint64(125_000 * sec)), TX: new(uint64)}}
				return recoveryModemStatus{ID: device.deviceID(), detail: d}, nil
			}}
			device.pollSIMStatus(ctx, start.Add(time.Duration(sec)*time.Second))
		}
	}
	v, _, err := latestWANDetail(ctx, a.db, other.ID)
	if err != nil || v.Rates == nil || v.Rates.RX != 1 {
		t.Fatal("primary check broke secondary interval", v, err)
	}
	if err := a.clearRecordedData(ctx); err != nil {
		t.Fatal(err)
	}
	if len(a.evidence.wan.checks) != 0 || len(second.evidence.wan.checks) != 0 {
		t.Fatal("device history survived clear")
	}
}

func TestWANMixedFeedContinuity(t *testing.T) {
	type reading struct {
		kind string
		sec  int
		rx   uint64
		want string // Empty for checks that must not store a WAN reading.
	}
	for _, tc := range []struct {
		name  string
		steps []reading
	}{
		{"upload_then_reset", []reading{
			{"push", 5, 3_000_000, "observed"}, {"check", 10, 1_500_000, ""}, {"poll", 45, 8_000_000, "counter_reset"},
		}},
		{"reset_on_upload", []reading{
			{"check", 5, 5_000_000, ""}, {"push", 10, 2_250_000, "counter_reset"},
		}},
		{"delayed_upload_between_resets", []reading{
			{"check", 5, 0, ""}, {"check", 20, 5_000_000, ""}, {"check", 25, 1_000_000, ""},
			{"push", 10, 2_250_000, "counter_reset"}, {"poll", 30, 4_750_000, "counter_reset"},
		}},
		{"later_reset_does_not_invalidate_upload", []reading{
			{"check", 15, 0, ""}, {"push", 10, 2_250_000, "observed"}, {"poll", 30, 4_750_000, "counter_reset"},
		}},
		{"upload_already_rebased", []reading{
			{"push", 5, 0, "counter_reset"}, {"poll", 30, 500_000, "observed"},
		}},
		{"radio_reset", []reading{
			{"radio", 5, 0, ""}, {"poll", 30, 4_750_000, "counter_reset"},
		}},
		{"reset_after_radio", []reading{
			{"radio", 5, 5_000_000, ""}, {"push", 10, 2_250_000, "counter_reset"},
		}},
		{"delayed_radio", []reading{
			{"check", 20, 3_500_000, ""}, {"radio", 10, 4_000_000, ""}, {"poll", 30, 4_750_000, "counter_reset"},
		}},
		{"radio_omits_uptime", []reading{
			{"radio", 9, 2_125_000, ""}, {"reboot", 10, 2_250_000, ""}, {"push", 20, 3_500_000, "reboot"},
		}},
		{"radio_omits_reconnects", []reading{
			{"radio", 5, 1_625_000, ""}, {"reconnect", 10, 2_250_000, ""}, {"push", 20, 3_500_000, "reconnected"},
		}},
		{"upload_omits_reconnects", []reading{
			{"push", 5, 1_625_000, "observed"}, {"reconnect", 10, 2_250_000, ""}, {"push", 20, 3_500_000, "reconnected"},
		}},
		{"upload_and_radio_omit_identity", []reading{
			{"push", 5, 1_625_000, "observed"}, {"radio", 10, 2_250_000, ""}, {"sim", 15, 2_875_000, ""}, {"push", 20, 3_500_000, "initial"},
		}},
		{"steady", []reading{
			{"check", 20, 3_500_000, ""}, {"radio", 5, 1_625_000, ""}, {"push", 10, 2_250_000, "observed"},
			{"poll", 30, 4_750_000, "observed"},
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a := managedWANApp(t)
			ctx := t.Context()
			p := a.cfg.managedDevice()
			start := time.Now().UTC().Add(-55 * time.Second)
			a.startedAt = start.Add(-time.Minute)
			steps := append([]reading{{"poll", 0, 1_000_000, "initial"}}, tc.steps...)
			steps = append(steps, reading{"push", 50, 9_000_000, "observed"})
			var last reading
			var stored, intervals int
			for _, step := range steps {
				at := start.Add(time.Duration(step.sec) * time.Second)
				a.device = finalSIMRead{read: func(context.Context) (recoveryModemStatus, error) {
					d := &radioDetail{Counters: &wanCounters{Point: "modem", RX: &step.rx, TX: new(uint64)},
						Uptime: new(uint32(600)), Reconnects: new(uint32(1))}
					s := recoveryModemStatus{ID: "modem", SIM: "1", Connected: true, detail: d}
					switch step.kind {
					case "reboot":
						*d.Uptime = 1
					case "reconnect":
						*d.Reconnects = 2
					case "sim":
						s.SIM = "2"
					}
					return s, nil
				}}
				switch step.kind {
				case "poll":
					a.pollSIMStatus(ctx, at)
				case "check", "reboot", "reconnect", "sim":
					if _, err := a.readModemStatus(ctx, at); err != nil {
						t.Fatal(err)
					}
				case "radio":
					body := fmt.Sprintf(`{"version":1,"type":"radio_sample","observed_at":%q,"rsrp_dbm":-92,"diagnostics":{"counters":{"point":"modem","rx_bytes":%d,"tx_bytes":0}}}`, dbTime(at), step.rx)
					if err := a.ingestPoll(ctx, p, "read_radio", []byte(body)); err != nil {
						t.Fatal(err)
					}
				case "push":
					body := fmt.Sprintf(`{"version":1,"type":"wan_sample","id":"push-%d","observed_at":%q,"diagnostics":{"counters":{"point":"modem","rx_bytes":%d,"tx_bytes":0}}}`, step.sec, dbTime(at), step.rx)
					pushDiagnostic(t, a, body, http.StatusNoContent)
				}
				if step.want == "" {
					continue
				}
				stored++
				v, stamp, err := latestWANDetail(ctx, a.db, p.ID)
				if err != nil || !stamp.Equal(at) || v.Status != step.want {
					t.Fatalf("%s at %ds: want %s, got %s, rates %+v: %v", step.kind, step.sec, step.want, v.Status, v.Rates, err)
				}
				states, err := a.mqttSnapshot(ctx)
				if err != nil {
					t.Fatal(err)
				}
				m := states["state/plugins/router/wan"].(telemetryFields)
				if step.want == "observed" {
					intervals++
					seconds := float64(step.sec - last.sec)
					if v.Rates == nil || m["state"] != "observed" || m["interval_s"] != seconds || m["rx_mbps"] != float64(step.rx-last.rx)*8/seconds/1e6 {
						t.Fatal("wrong stored endpoints", step, m)
					}
				} else if v.Rates != nil || m["state"] != "unavailable" || m["rx_mbps"] != nil || m["tx_mbps"] != nil || m["interval_s"] != nil {
					t.Fatal("published a broken interval", step, m)
				}
				last = step
			}
			var count int
			if err := a.db.QueryRow(`SELECT COUNT(*) FROM diagnostic_observations WHERE kind='wan'`).Scan(&count); err != nil || count != stored {
				t.Fatal("unexpected WAN readings", count, stored, err)
			}
			if report := networkReport(ctx, a.db, start, time.Now()); !strings.Contains(report, fmt.Sprintf("WAN: %d complete load intervals", intervals)) {
				t.Error(report)
			}
		})
	}
}

type pendingRadioRead struct {
	deviceAdapter
	release chan struct{}
	record  pluginRecord
}

func (d pendingRadioRead) fetch(ctx context.Context) (ModemSample, error) {
	select {
	case <-d.release:
		s := d.record.sample()
		s.record = &d.record
		return s, nil
	case <-ctx.Done():
		return ModemSample{}, ctx.Err()
	}
}

func TestWANUploadDuringCheck(t *testing.T) {
	for _, mode := range []string{"reset", "steady", "failed", "radio_reset", "delayed_upload", "equal_time", "clear", "cancel"} {
		t.Run(mode, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				a := managedWANApp(t)
				ctx := t.Context()
				start := time.Now().UTC()
				detail := func(rx uint64) *radioDetail {
					return &radioDetail{Counters: &wanCounters{Point: "modem", RX: &rx, TX: new(uint64)}}
				}
				status := func(rx uint64) recoveryModemStatus {
					return recoveryModemStatus{ID: "modem", SIM: "1", detail: detail(rx)}
				}
				a.device = finalSIMRead{read: func(context.Context) (recoveryModemStatus, error) { return status(1_000_000), nil }}
				a.pollSIMStatus(ctx, start)
				time.Sleep(10 * time.Second)
				release := make(chan struct{})
				done := make(chan error, 1)
				if mode == "radio_reset" {
					a.device = pendingRadioRead{release: release, record: pluginRecord{
						Version: 1, ObservedAt: time.Now(), Type: "radio_sample", radioFields: radioFields{RSRP: new(-92.0)}, Diagnostics: detail(0),
					}}
					go func() {
						_, _, err := a.takeModemSample(ctx, true)
						done <- err
					}()
				} else {
					a.device = finalSIMRead{read: func(context.Context) (recoveryModemStatus, error) {
						<-release
						switch mode {
						case "steady":
							return status(2_250_000), nil
						case "failed":
							return recoveryModemStatus{}, context.DeadlineExceeded
						}
						return status(0), nil
					}}
					go func() { done <- a.startSIMSwitch(ctx, "1") }()
				}
				synctest.Wait()
				if mode != "equal_time" {
					time.Sleep(time.Second)
				}
				at := time.Now()
				if mode == "delayed_upload" {
					at = start.Add(5 * time.Second)
				}
				body := fmt.Sprintf(`{"version":1,"id":"overlap","type":"wan_sample","observed_at":%q,"diagnostics":{"counters":{"point":"modem","rx_bytes":2375000,"tx_bytes":0}}}`, dbTime(at))
				uploadCtx, cancel := context.WithCancel(ctx)
				defer cancel()
				req := httptest.NewRequestWithContext(uploadCtx, "POST", "/api/v1/plugin-records", strings.NewReader(body))
				req.Header.Set("Authorization", "Bearer test")
				w := httptest.NewRecorder()
				uploaded := make(chan struct{})
				go func() {
					a.pushPluginRecord(w, req)
					close(uploaded)
				}()
				synctest.Wait()
				select {
				case <-uploaded:
					if mode != "delayed_upload" {
						t.Error("upload acknowledged before earlier check completed")
					}
				default:
					if mode == "delayed_upload" {
						t.Error("upload waited for a later observation")
					}
				}
				switch mode {
				case "clear":
					if err := a.clearRecordedData(ctx); err != nil {
						t.Error(err)
					}
					<-uploaded
				case "cancel":
					cancel()
					<-uploaded
				}
				close(release)
				err := <-done
				switch mode {
				case "radio_reset":
					if err != nil {
						t.Fatal(err)
					}
				case "failed":
					if err == nil {
						t.Fatal("expected preflight failure")
					}
				default:
					if !errors.Is(err, errSIMNotReady) {
						t.Fatal("expected preflight rejection", err)
					}
				}
				<-uploaded
				v, stamp, err := latestWANDetail(ctx, a.db, "router")
				if mode == "clear" {
					if w.Code != http.StatusConflict || err == nil || len(a.evidence.wan.checks) != 0 {
						t.Fatal("upload or check survived history clear", w.Code, err)
					}
					return
				}
				if mode == "cancel" {
					if w.Code == http.StatusNoContent || err != nil || !stamp.Equal(start) {
						t.Fatal("canceled upload replaced the reference", w.Code, stamp, err)
					}
					return
				}
				reset := mode == "reset" || mode == "radio_reset" || mode == "equal_time"
				if w.Code != http.StatusNoContent || err != nil || !stamp.Equal(at) || (v.Rates == nil) != reset || reset && v.Status != "counter_reset" {
					t.Fatal("incorrect overlapping interval", w.Code, v, err)
				}
				states, err := a.mqttSnapshot(ctx)
				if err != nil {
					t.Fatal(err)
				}
				m := states["state/plugins/router/wan"].(telemetryFields)
				report := networkReport(ctx, a.db, start, time.Now())
				if (m["state"] == "observed") == reset || strings.Contains(report, "1 complete load intervals") == reset {
					t.Error("wrong rate in MQTT or report", m, report)
				}
			})
		})
	}
}

func TestWANPartialLinkEvidence(t *testing.T) {
	type step struct {
		kind       string
		sec        int
		reconnects int // -1 means omitted, zero is measured.
		uptime     int
	}
	for _, tc := range []struct {
		name       string
		steps      []step
		status     string
		transition string
		events     int
	}{
		{"uploads", []step{{"push", 5, -1, -1}, {"push", 10, 2, 3610}}, "reconnected", "reconnect_count_changed", 1},
		{"preflight_then_upload", []step{{"check", 3, -1, -1}, {"push", 5, -1, -1}, {"poll", 30, 2, 3630}}, "reconnected", "reconnect_count_changed", 1},
		{"polls", []step{{"poll", 30, -1, -1}, {"poll", 60, 2, 3660}}, "reconnected", "reconnect_count_changed", 1},
		{"upload_then_poll", []step{{"push", 5, -1, -1}, {"poll", 30, 2, 3630}}, "reconnected", "reconnect_count_changed", 1},
		{"new_reference", []step{{"push", 5, 2, 3605}, {"push", 10, -1, -1}, {"poll", 30, 2, 3630}}, "observed", "", 1},
		{"second_change", []step{{"push", 5, 2, 3605}, {"push", 10, -1, -1}, {"poll", 30, 1, 3630}}, "reconnected", "reconnect_count_changed", 2},
		{"preflight_only", []step{{"check", 5, 0, 100}, {"push", 10, -1, -1}}, "reboot", "uptime_reset, reconnect_count_changed", 1},
		{"preflight_rebased", []step{{"check", 5, 0, 100}, {"push", 10, -1, -1}, {"poll", 30, 0, 125}}, "observed", "", 1},
		{"reboot_then_partial", []step{{"check", 5, 0, 1}, {"push", 10, -1, 6}, {"poll", 30, 1, 26}}, "reconnected", "reconnect_count_changed", 2},
		{"missing_check", []step{{"missing", 5, -1, -1}, {"poll", 30, 2, 100}}, "initial", "uptime_reset, reconnect_count_changed", 1},
		{"partial_uptime", []step{{"push", 5, 1, -1}, {"push", 10, -1, 120}}, "reboot", "uptime_reset", 1},
		{"steady", []step{{"poll", 30, -1, -1}, {"push", 40, -1, -1}, {"poll", 60, 1, 3660}}, "observed", "", 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a := managedWANApp(t)
			ctx := t.Context()
			start := time.Now().UTC().Add(-time.Duration(tc.steps[len(tc.steps)-1].sec+1) * time.Second)
			a.startedAt = start.Add(-time.Minute)
			var v radioObservation
			for _, s := range append([]step{{"poll", 0, 1, 3600}}, tc.steps...) {
				at := start.Add(time.Duration(s.sec) * time.Second)
				d := &radioDetail{Counters: &wanCounters{Point: "modem", RX: new(uint64(1_000_000 + 125_000*s.sec)), TX: new(uint64)}}
				if s.reconnects >= 0 {
					d.Reconnects = new(uint32(s.reconnects))
				}
				if s.uptime >= 0 {
					d.Uptime = new(uint32(s.uptime))
				}
				a.device = finalSIMRead{read: func(context.Context) (recoveryModemStatus, error) {
					return recoveryModemStatus{ID: "modem", SIM: "1", Connected: true, detail: d}, nil
				}}
				switch s.kind {
				case "poll":
					a.pollSIMStatus(ctx, at)
				case "check", "missing":
					if s.kind == "missing" {
						d = nil
					}
					if _, err := a.readModemStatus(ctx, at); err != nil {
						t.Fatal(err)
					}
					continue
				case "push":
					raw, err := json.Marshal(pluginRecord{Version: 1, ID: fmt.Sprint(s.sec), Type: "wan_sample", ObservedAt: at, Diagnostics: d})
					if err != nil {
						t.Fatal(err)
					}
					pushDiagnostic(t, a, string(raw), http.StatusNoContent)
				}
				var stamp time.Time
				var err error
				v, stamp, err = latestWANDetail(ctx, a.db, "router")
				if err != nil || !stamp.Equal(at) || (v.Reconnects == nil) != (s.reconnects < 0) || (v.Uptime == nil) != (s.uptime < 0) {
					t.Fatal("missing or invented measurement", s, v, err)
				}
			}
			states, err := a.mqttSnapshot(ctx)
			if err != nil {
				t.Fatal(err)
			}
			m := states["state/plugins/router/wan"].(telemetryFields)
			live := tc.status == "observed"
			if v.Status != tc.status || v.Transition != tc.transition || (v.Rates != nil) != live ||
				live && (m["state"] != "observed" || m["rx_mbps"] != 1.0) || !live && (m["state"] != "unavailable" || m["rx_mbps"] != nil) {
				t.Errorf("want %s %q, got %s %q, MQTT %v", tc.status, tc.transition, v.Status, v.Transition, m)
			}
			report := networkReport(ctx, a.db, start, time.Now())
			if !strings.Contains(report, fmt.Sprintf(", %d device transitions", tc.events)) {
				t.Errorf("expected %d transitions: %s", tc.events, report)
			}
			if tc.events == 1 && tc.transition != "" {
				var finding string
				if err := a.db.QueryRow(`SELECT json_extract(finding,'$.observation') FROM diagnostic_windows WHERE scope='device_change'`).Scan(&finding); err != nil || finding != tc.transition {
					t.Errorf("missing transition in window: %q, %v", finding, err)
				}
			}
		})
	}
}

func TestWANTransitionsWithoutRates(t *testing.T) {
	for _, mode := range []string{
		"no_first_counters", "no_last_counters", "no_counters", "missing_check", "late", "disconnect",
		"replacement", "replacement_disabled", "replacement_overflow", "replacement_radio", "replacement_then_reconnect",
	} {
		t.Run(mode, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				a := managedWANApp(t)
				if mode == "replacement_disabled" {
					a.cfg.Diagnostics.WANSource = ""
				}
				ctx := t.Context()
				start := time.Now()
				end := 30
				if mode == "late" {
					end = 61
				}
				replacement := strings.HasPrefix(mode, "replacement")
				for _, sec := range []int{0, 3, 5, end, end + 30} {
					time.Sleep(time.Until(start.Add(time.Duration(sec) * time.Second)))
					d := &radioDetail{
						Counters:  &wanCounters{Point: "modem", RX: new(uint64(125_000 * sec)), TX: new(uint64)},
						DataState: "Connected", Uptime: new(uint32(3600 + sec)), Reconnects: new(uint32(1)),
					}
					if mode == "no_counters" || sec == 0 && mode == "no_first_counters" || sec == end && (mode == "no_last_counters" || mode == "disconnect") {
						d.Counters = nil
					}
					if sec == 3 && mode == "missing_check" {
						d = nil
					}
					hardware, connected := "first", true
					if sec >= 5 {
						if replacement {
							hardware, d.Uptime = "second", new(uint32(sec-5))
						}
						switch {
						case mode == "disconnect" && sec == 5:
							d.DataState, connected = "Disconnected", false
						case sec == end:
							d.Reconnects = nil
						case sec > end && mode == "replacement_then_reconnect":
							d.Reconnects = new(uint32(3))
						case mode != "disconnect":
							d.Reconnects = new(uint32(2))
						}
					}
					a.device = finalSIMRead{read: func(context.Context) (recoveryModemStatus, error) {
						return recoveryModemStatus{ID: "modem", HardwareID: hardware, SIM: "1", Connected: connected, detail: d}, nil
					}}
					if sec == 5 && mode == "replacement_radio" {
						// Radio sees the new device before status supplies its identity.
						raw, err := json.Marshal(pluginRecord{Version: 1, ObservedAt: time.Now(), Type: "radio_sample", radioFields: radioFields{RSRP: new(-92.0)}, Diagnostics: d})
						if err != nil {
							t.Fatal(err)
						}
						if err := a.ingestPoll(ctx, a.cfg.managedDevice(), "read_radio", raw); err != nil {
							t.Fatal(err)
						}
						continue
					}
					if sec == 3 || sec == 5 {
						count := 1
						if sec == 5 && mode == "replacement_overflow" {
							count = maxWANChecks + 1
						}
						for range count {
							if _, err := a.readModemStatus(ctx, time.Now()); err != nil {
								t.Fatal(err)
							}
							time.Sleep(time.Millisecond)
						}
						continue
					}
					a.pollSIMStatus(ctx, time.Now())
					v, stamp, err := latestWANDetail(ctx, a.db, "router")
					if err != nil || !stamp.Equal(time.Now()) || sec == end && (v.Rates != nil || v.Reconnects != nil) {
						t.Fatal("invalid reading", sec, stamp, v, err)
					}
					want := ""
					if sec == end && !replacement || sec > end && mode == "replacement_then_reconnect" {
						want = "reconnect_count_changed"
						if mode == "disconnect" {
							want = "data_state_changed"
						}
					}
					if v.Transition != want {
						t.Errorf("at %ds: got transition %q, want %q", sec, v.Transition, want)
					}
				}
				want := 1
				if replacement && mode != "replacement_then_reconnect" {
					want = 0
				}
				checkWANTransitionCount(t, a, start, want)
			})
		})
	}
}

func checkWANTransitionCount(t *testing.T, a *App, start time.Time, want int) {
	t.Helper()
	var windows int
	if err := a.db.QueryRow(`SELECT COUNT(*) FROM diagnostic_windows WHERE scope='device_change'`).Scan(&windows); err != nil {
		t.Fatal(err)
	}
	summary := diagnosticExportSummary(t, a, start, time.Now().Add(time.Millisecond))
	reported := strings.Contains(summary, fmt.Sprintf(", %d device transitions", want))
	if windows != want || !reported && (want > 0 || strings.Contains(summary, "device transitions")) {
		t.Errorf("got %d windows, expected %d transitions in timeline and ZIP", windows, want)
	}
}

func TestWANPartialDataState(t *testing.T) {
	for _, mode := range []string{"push", "status", "disabled", "preflight", "replacement"} {
		t.Run(mode, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				a := managedWANApp(t)
				if mode == "disabled" {
					a.cfg.Diagnostics.WANSource = ""
				}
				ctx := t.Context()
				start := time.Now()
				s := recoveryModemStatus{ID: "modem", HardwareID: "first", SIM: "1", Connected: true}
				a.device = finalSIMRead{read: func(context.Context) (recoveryModemStatus, error) { return s, nil }}
				for n, state := range []string{"Connected", "", "Disconnected"} {
					time.Sleep(time.Until(start.Add(time.Duration(n) * 30 * time.Second)))
					s.detail = &radioDetail{DataState: state, Counters: &wanCounters{Point: "modem", RX: new(uint64(n * 3750000)), TX: new(uint64)}}
					s.Connected = state != "Disconnected"
					if n == 1 && mode == "replacement" {
						s.HardwareID = "second"
					}
					switch {
					case n == 1 && mode == "push":
						body := fmt.Sprintf(`{"version":1,"id":"partial","type":"wan_sample","observed_at":%q,"diagnostics":{"counters":{"point":"modem","rx_bytes":3750000,"tx_bytes":0}}}`, dbTime(time.Now()))
						pushDiagnostic(t, a, body, http.StatusNoContent)
					case n == 1 && mode == "preflight":
						if _, err := a.readModemStatus(ctx, time.Now()); err != nil {
							t.Fatal(err)
						}
						continue
					default:
						a.pollSIMStatus(ctx, time.Now())
					}
					v, stamp, err := latestWANDetail(ctx, a.db, "router")
					if err != nil || !stamp.Equal(time.Now()) || v.DataState != state || v.Rates != nil {
						t.Fatal("wrong state or rate", n, v, err)
					}
					if n == 1 && mode != "replacement" && (v.PriorDataState != "Connected" || !v.PriorDataStateAt.Equal(start)) {
						t.Error("partial reading lost the original state or its timestamp", v.wanReferences)
					}
					want := ""
					if n == 2 && mode != "replacement" {
						want = "data_state_changed"
					}
					if v.Transition != want {
						t.Errorf("reading %d: got %q, want %q", n, v.Transition, want)
					}
				}
				want := 1
				if mode == "replacement" {
					want = 0
				}
				checkWANTransitionCount(t, a, start, want)
			})
		})
	}
}

func TestWANLinkEvidenceAge(t *testing.T) {
	for _, tc := range []struct {
		name    string
		end     int
		refresh string
		want    string
	}{
		{"at_limit", 600, "", "uptime_reset, reconnect_count_changed, data_state_changed"},
		{"expired", 601, "", ""},
		{"recent_reconnects", 601, "reconnects", "reconnect_count_changed"},
		{"recent_state", 601, "state", "data_state_changed"},
		{"recent_uptime", 601, "uptime", "uptime_reset"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				a := managedWANApp(t)
				start := time.Now()
				for sec := 0; sec <= 570; sec += 30 {
					time.Sleep(time.Until(start.Add(time.Duration(sec) * time.Second)))
					d := &radioDetail{Counters: &wanCounters{Point: "modem", RX: new(uint64(sec * 125000)), TX: new(uint64)}}
					if sec == 0 || sec == 540 && tc.refresh == "reconnects" {
						d.Reconnects = new(uint32(10))
					}
					if sec == 0 || sec == 540 && tc.refresh == "uptime" {
						d.Uptime = new(uint32(2000))
					}
					if sec == 0 || sec == 540 && tc.refresh == "state" {
						d.DataState = "Connected"
					}
					a.recordRadioDetail(t.Context(), 0, "router", time.Now(), d)
				}
				time.Sleep(time.Until(start.Add(time.Duration(tc.end) * time.Second)))
				d := &radioDetail{Counters: &wanCounters{Point: "modem", RX: new(uint64(tc.end * 125000)), TX: new(uint64)},
					Uptime: new(uint32(1200)), Reconnects: new(uint32(11)), DataState: "Disconnected"}
				if tc.name == "expired" {
					d.DataState = "" // Expired references alone must not break a valid counter interval.
				}
				a.recordRadioDetail(t.Context(), 0, "router", time.Now(), d)
				v, at, err := latestWANDetail(t.Context(), a.db, "router")
				if err != nil || !at.Equal(time.Now()) || v.Transition != tc.want || tc.name == "expired" && (v.Rates == nil || v.Rates.RX != 1) {
					t.Errorf("got %q (%s), want %q: %v", v.Transition, v.Status, tc.want, err)
				}
				want := 0
				if tc.want != "" {
					want = 1
				}
				checkWANTransitionCount(t, a, start, want)
			})
		})
	}
}

func TestWANRecentChecksAfterGap(t *testing.T) {
	const changes = "uptime_reset, reconnect_count_changed, data_state_changed"
	for _, tc := range []struct {
		name                 string
		check, end           int
		partial, replacement bool
		want                 string
	}{
		{"at_limit", 590, 600, false, false, changes},
		{"fresh_check", 590, 601, false, false, changes},
		{"partial", 590, 601, true, false, changes},
		{"replacement", 590, 601, true, true, ""},
		{"last_valid_check", 1, 601, false, false, changes},
		{"expired_check", 1, 602, false, false, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				a := managedWANApp(t)
				ctx := t.Context()
				start := time.Now()
				s := recoveryModemStatus{ID: "modem", HardwareID: "A", Connected: true, detail: steadyWAN(0)}
				a.device = finalSIMRead{read: func(context.Context) (recoveryModemStatus, error) { return s, nil }}
				a.pollSIMStatus(ctx, start)
				time.Sleep(time.Duration(tc.check) * time.Second)
				checkAt := time.Now()
				s.detail = steadyWAN(tc.check)
				if _, err := a.readModemStatus(ctx, checkAt); err != nil {
					t.Fatal(err)
				}
				time.Sleep(time.Until(start.Add(time.Duration(tc.end) * time.Second)))
				if tc.replacement {
					s.HardwareID = "B"
				}
				if tc.partial {
					s.detail = &radioDetail{Counters: steadyWAN(tc.end).Counters}
					a.pollSIMStatus(ctx, time.Now())
					v, _, err := latestWANDetail(ctx, a.db, "router")
					if err != nil || v.Rates != nil || v.Uptime != nil || v.PriorUptimeAt.Equal(checkAt) == tc.replacement ||
						v.PriorReconnectsAt.Equal(checkAt) == tc.replacement || v.PriorDataStateAt.Equal(checkAt) == tc.replacement {
						t.Error("wrong comparison references", v.wanReferences, err)
					}
					time.Sleep(30 * time.Second)
				}
				s.Connected = false
				s.detail = &radioDetail{Uptime: new(uint32(1200)), Reconnects: new(uint32(9)), DataState: "Disconnected",
					Counters: steadyWAN(tc.end + 30).Counters}
				a.pollSIMStatus(ctx, time.Now())
				v, _, err := latestWANDetail(ctx, a.db, "router")
				if err != nil || v.Transition != tc.want || v.Rates != nil {
					t.Errorf("got %q (%s), want %q: %v", v.Transition, v.Status, tc.want, err)
				}
				events := 0
				if tc.want != "" {
					events = 1
				}
				checkWANTransitionCount(t, a, start, events)
			})
		})
	}
}

func TestManagedRadioWithoutRates(t *testing.T) {
	for _, source := range []string{"", "other", "router"} {
		t.Run("source_"+source, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				a := managedWANApp(t)
				a.cfg.Diagnostics.WANSource = source
				ctx := t.Context()
				start := time.Now()
				status := finalSIMRead{read: func(context.Context) (recoveryModemStatus, error) {
					return recoveryModemStatus{ID: "modem", Connected: true, detail: steadyWAN(int(time.Since(start).Seconds()))}, nil
				}}
				a.device = status
				a.pollSIMStatus(ctx, start)
				time.Sleep(15 * time.Second)
				release := make(chan struct{})
				close(release)
				a.device = pendingRadioRead{release: release, record: pluginRecord{
					Version: 1, Type: "radio_sample", ObservedAt: time.Now(), radioFields: radioFields{RSRP: new(-92.0)},
					Diagnostics: &radioDetail{DataState: "Disconnected"},
				}}
				if _, skipped, err := a.takeModemSample(ctx, false); err != nil || skipped {
					t.Fatal(skipped, err)
				}
				time.Sleep(15 * time.Second)
				a.device = status
				a.pollSIMStatus(ctx, time.Now())
				v, _, err := latestWANDetail(ctx, a.db, "router")
				if err != nil || v.Transition != "data_state_changed" || v.Rates != nil || source != "router" && v.Counters != nil {
					t.Error("lost transient disconnect or exposed counters", v, err)
				}
				var rows int
				if err := a.db.QueryRow(`SELECT COUNT(*) FROM diagnostic_observations WHERE kind='wan'`).Scan(&rows); err != nil || rows != 2 {
					t.Error("radio poll duplicated status feed", rows, err)
				}
				checkWANTransitionCount(t, a, start, 1)
			})
		})
	}
}

func TestWANDelayedUploadRadioIdentity(t *testing.T) {
	for _, change := range []string{"same", "hardware", "modem", "sim"} {
		t.Run(change, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				a := managedWANApp(t)
				ctx := t.Context()
				start := time.Now()
				s := recoveryModemStatus{ID: "modem", HardwareID: "first", SIM: "1", Connected: true,
					detail: &radioDetail{Counters: &wanCounters{Point: "modem", RX: new(uint64(1_000_000)), TX: new(uint64)},
						Uptime: new(uint32(2000)), Reconnects: new(uint32(8))}}
				a.device = finalSIMRead{read: func(context.Context) (recoveryModemStatus, error) { return s, nil }}
				a.pollSIMStatus(ctx, start)
				time.Sleep(5 * time.Second)
				raw := fmt.Sprintf(`{"version":1,"type":"radio_sample","observed_at":%q,"rsrp_dbm":-92,"diagnostics":{"uptime_s":2,"reconnects":0,"counters":{"point":"modem","rx_bytes":0,"tx_bytes":0}}}`, dbTime(time.Now()))
				if err := a.ingestPoll(ctx, a.cfg.managedDevice(), "read_radio", []byte(raw)); err != nil {
					t.Fatal(err)
				}
				time.Sleep(5 * time.Second)
				switch change {
				case "hardware":
					s.HardwareID = "second"
				case "modem":
					s.ID = "other"
				case "sim":
					s.SIM = "2"
				}
				s.detail = &radioDetail{Counters: &wanCounters{Point: "modem", RX: new(uint64(2_250_000)), TX: new(uint64)},
					Uptime: new(uint32(7)), Reconnects: new(uint32(0))}
				if _, err := a.readModemStatus(ctx, time.Now()); err != nil {
					t.Fatal(err)
				}
				time.Sleep(time.Second)
				at := start.Add(7 * time.Second)
				body := fmt.Sprintf(`{"version":1,"id":"delayed","type":"wan_sample","observed_at":%q,"diagnostics":{"counters":{"point":"modem","rx_bytes":1875000,"tx_bytes":0}}}`, dbTime(at))
				pushDiagnostic(t, a, body, http.StatusNoContent)
				want, events := "", 0
				if change == "same" {
					want, events = "uptime_reset, reconnect_count_changed", 1
				}
				v, stamp, err := latestWANDetail(ctx, a.db, "router")
				if err != nil || !stamp.Equal(at) || v.Transition != want || v.Rates != nil {
					t.Errorf("delayed reading: got %q (%s), want %q: %v", v.Transition, v.Status, want, err)
				}
				time.Sleep(time.Until(start.Add(30 * time.Second)))
				s.detail = &radioDetail{Counters: &wanCounters{Point: "modem", RX: new(uint64(4_750_000)), TX: new(uint64)},
					Uptime: new(uint32(27)), Reconnects: new(uint32(0))}
				a.pollSIMStatus(ctx, time.Now())
				v, stamp, err = latestWANDetail(ctx, a.db, "router")
				if err != nil || !stamp.Equal(time.Now()) || v.Transition != "" || (v.Rates != nil) != (change == "same") {
					t.Error("later identity check applied to wrong interval", v, err)
				}
				checkWANTransitionCount(t, a, start, events)
			})
		})
	}
}

func TestWANPacketContinuity(t *testing.T) {
	for _, direction := range []string{"RX", "TX", "neither"} {
		t.Run(direction, func(t *testing.T) {
			a := managedWANApp(t)
			ctx := t.Context()
			start := time.Now().UTC().Add(-time.Minute)
			a.startedAt = start.Add(-time.Minute)
			for _, sec := range []int{0, 5, 10, 15, 30, 60} {
				at := start.Add(time.Duration(sec) * time.Second)
				c := &wanCounters{Point: "modem", RX: new(uint64(125_000 * sec)), TX: new(uint64)}
				if sec != 5 && sec != 15 {
					c.RXPackets, c.TXPackets = new(uint64(5_000+100*sec)), new(uint64(8_000+100*sec))
				}
				if sec == 10 {
					switch direction {
					case "RX":
						*c.RXPackets = 0
					case "TX":
						*c.TXPackets = 20_000 // Falls only at the stored endpoint.
					}
				}
				a.device = finalSIMRead{read: func(context.Context) (recoveryModemStatus, error) {
					return recoveryModemStatus{ID: "modem", SIM: "1", detail: &radioDetail{Counters: c}}, nil
				}}
				if sec > 0 && sec < 30 {
					if _, err := a.readModemStatus(ctx, at); err != nil {
						t.Fatal(err)
					}
					continue
				}
				a.pollSIMStatus(ctx, at)
				if sec == 0 {
					continue
				}
				v, stamp, err := latestWANDetail(ctx, a.db, "router")
				if err != nil || !stamp.Equal(at) || v.Rates == nil || v.Rates.RX != 1 || v.Rates.TX != 0 {
					t.Fatal("byte rates lost", v, err)
				}
				for name, rate := range map[string]*float64{"RX": v.Rates.RXPackets, "TX": v.Rates.TXPackets} {
					if (rate == nil) != (sec == 30 && name == direction) || rate != nil && *rate != 100 {
						t.Errorf("%s packet rate at %ds: %+v", name, sec, v.Rates)
					}
				}
				if sec == 30 && direction != "neither" && strings.Contains(networkReport(ctx, a.db, start, at), direction+" packets/s") {
					t.Error("report included reset packet counter")
				}
			}
		})
	}
}

func TestWANCheckOverflowAndClear(t *testing.T) {
	a := newTestApp(t)
	ctx := t.Context()
	source := a.deviceID()
	a.cfg.Diagnostics.WANSource = source
	start := time.Now().UTC().Add(-30 * time.Second)
	a.startedAt = start.Add(-time.Minute)
	detail := func(rx uint64) *radioDetail {
		return &radioDetail{Counters: &wanCounters{Point: "modem", RX: &rx, TX: new(uint64)}}
	}
	save := func(sec int, want string) {
		t.Helper()
		at := start.Add(time.Duration(sec) * time.Second)
		a.recordRadioDetail(ctx, a.historyGeneration.Load(), source, at, detail(uint64(sec+1)*125_000))
		v, stamp, err := latestWANDetail(ctx, a.db, source)
		if err != nil || !stamp.Equal(at) || v.Status != want || (v.Rates != nil) != (want == "observed") {
			t.Fatalf("at %ds: want %s, got %+v: %v", sec, want, v, err)
		}
	}
	save(0, "initial")
	// The reset falls outside the buffer, but not outside the interval.
	var rx uint64
	a.device = finalSIMRead{read: func(context.Context) (recoveryModemStatus, error) {
		return recoveryModemStatus{ID: "modem", detail: detail(rx)}, nil
	}}
	for i := range maxWANChecks + 1 {
		if _, err := a.readModemStatus(ctx, start.Add(time.Duration(i+1)*time.Millisecond)); err != nil {
			t.Fatal(err)
		}
		rx = 250_000
	}
	save(10, "unavailable")
	save(20, "observed")
	if err := a.clearRecordedData(ctx); err != nil {
		t.Fatal(err)
	}
	save(0, "initial")
	save(10, "observed")
}

func TestWANEvictionDoesNotReplayTransitions(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		a := managedWANApp(t)
		ctx := t.Context()
		start := time.Now()
		s := recoveryModemStatus{ID: "modem", SIM: "1", Connected: true}
		a.device = finalSIMRead{read: func(context.Context) (recoveryModemStatus, error) { return s, nil }}
		for _, sec := range []int{0, 30, 60, 90} {
			time.Sleep(time.Until(start.Add(time.Duration(sec) * time.Second)))
			s.detail = steadyWAN(sec)
			if sec >= 30 {
				s.detail.Reconnects = new(uint32(9))
			}
			if sec == 60 {
				a.cfg.Diagnostics.MaxBytes = 65536
				a.recordObservation(ctx, 0, time.Now(), 0, 0, "pair", "http", strings.Repeat("x", 65278))
				var rows int
				if err := a.db.QueryRow(`SELECT COUNT(*) FROM diagnostic_observations WHERE kind='wan'`).Scan(&rows); err != nil || rows != 0 {
					t.Fatal("expected WAN eviction", rows, err)
				}
			}
			a.pollSIMStatus(ctx, time.Now())
			v, _, err := latestWANDetail(ctx, a.db, "router")
			if err != nil || (v.Transition != "") != (sec == 30) || (v.Rates != nil) != (sec == 90) {
				t.Errorf("at %ds: %s %q %v", sec, v.Status, v.Transition, err)
			}
		}
	})
}

func TestWANChecksWithoutStoredReading(t *testing.T) {
	for _, mode := range []string{"startup", "eviction", "uploaded", "replacement", "rollback"} {
		t.Run(mode, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				a := managedWANApp(t)
				ctx := t.Context()
				start := time.Now()
				s := recoveryModemStatus{ID: "modem", HardwareID: "A", Connected: true, detail: steadyWAN(0)}
				a.device = finalSIMRead{read: func(context.Context) (recoveryModemStatus, error) { return s, nil }}
				if mode == "eviction" || mode == "uploaded" {
					a.pollSIMStatus(ctx, start)
					time.Sleep(30 * time.Second)
					s.detail = steadyWAN(30)
					s.detail.Reconnects = new(uint32(9))
					if mode == "uploaded" {
						raw, err := json.Marshal(pluginRecord{Version: 1, ID: "first", Type: "wan_sample", ObservedAt: time.Now(), Diagnostics: s.detail})
						if err != nil {
							t.Fatal(err)
						}
						pushDiagnostic(t, a, string(raw), http.StatusNoContent)
					} else {
						a.pollSIMStatus(ctx, time.Now())
					}
					if err := expireDiagnostics(ctx, a.db, dbTime(time.Now().Add(time.Nanosecond))); err != nil {
						t.Fatal(err)
					}
					if mode == "uploaded" {
						raw, err := json.Marshal(pluginRecord{Version: 1, ID: "older", Type: "wan_sample", ObservedAt: start.Add(25 * time.Second), Diagnostics: steadyWAN(25)})
						if err != nil {
							t.Fatal(err)
						}
						pushDiagnostic(t, a, string(raw), http.StatusNoContent)
						if _, _, err := latestWANDetail(ctx, a.db, "router"); !errors.Is(err, sql.ErrNoRows) {
							t.Fatal("late upload replaced the evicted reference", err)
						}
					}
				}
				time.Sleep(time.Until(start.Add(45 * time.Second)))
				s.detail = steadyWAN(45)
				s.detail.Reconnects = new(uint32(9))
				if _, err := a.readModemStatus(ctx, time.Now()); err != nil {
					t.Fatal(err)
				}
				if mode == "rollback" {
					time.Sleep(time.Second)
					if _, err := a.db.Exec(`CREATE TRIGGER reject_radio BEFORE INSERT ON modem_samples BEGIN SELECT RAISE(ABORT,'rollback'); END`); err != nil {
						t.Fatal(err)
					}
					raw, err := json.Marshal(pluginRecord{Version: 1, ID: "failed", Type: "radio_sample", ObservedAt: time.Now(),
						radioFields: radioFields{RSRP: new(-92.0)}, Diagnostics: steadyWAN(46)})
					if err != nil {
						t.Fatal(err)
					}
					pushDiagnostic(t, a, string(raw), http.StatusServiceUnavailable)
				}
				time.Sleep(time.Until(start.Add(time.Minute)))
				s.detail = steadyWAN(60)
				s.detail.Uptime, s.detail.Reconnects = new(uint32(10)), new(uint32(9))
				want := "uptime_reset" // Do not replay the earlier reconnect.
				if mode == "replacement" {
					s.HardwareID, want = "B", ""
				}
				a.pollSIMStatus(ctx, time.Now())
				v, at, err := latestWANDetail(ctx, a.db, "router")
				if err != nil || !at.Equal(time.Now()) || v.Rates != nil || v.Transition != want {
					t.Errorf("first reading: %s %q, want %q without rates: %v", v.Status, v.Transition, want, err)
				}
			})
		})
	}
}

func TestWANCarrierOnlyTransitionBaseline(t *testing.T) {
	a := newTestApp(t)
	ctx := t.Context()
	p := &devicePlugin{ID: "router"}
	a.cfg.Diagnostics.WANSource = p.ID
	start := time.Now().UTC().Add(-2 * time.Minute)
	a.startedAt = start.Add(-time.Hour)
	status := func(sec int, active bool, transition string) {
		t.Helper()
		at := start.Add(time.Duration(sec) * time.Second)
		a.recordRadioDetail(ctx, 0, p.ID, at, &radioDetail{CA: &active, NR: new(sec >= 90),
			Counters: &wanCounters{Point: "modem", RX: new(uint64(sec * 125000)), TX: new(uint64)}})
		v, stamp, err := latestWANDetail(ctx, a.db, p.ID)
		if err != nil || !stamp.Equal(at) || v.Transition != transition || sec > 0 && (v.Rates == nil || v.Rates.Seconds != 30 || v.Rates.RX != 1) {
			t.Errorf("status at %ds: %v, transition %q, rates %+v", sec, err, v.Transition, v.Rates)
		}
	}
	carrier := func(sec int, active bool) {
		t.Helper()
		body := fmt.Sprintf(`{"version":1,"type":"radio_sample","id":"ca-%d","observed_at":%q,"rsrp_dbm":-92,"diagnostics":{"ca_active":%t,"carriers":[{"key":"component-1","band":"B3"}]}}`,
			sec, dbTime(start.Add(time.Duration(sec)*time.Second)), active)
		r, err := decodePluginRecord([]byte(body), true)
		if err != nil {
			t.Fatal(err)
		}
		if err := a.storePluginRecord(ctx, p, r); err != nil {
			t.Fatal(err)
		}
	}
	status(0, false, "")
	carrier(10, true)
	carrier(5, false) // backfill cannot change the comparison
	status(30, true, "")
	if report := networkReport(ctx, a.db, start, time.Now()); !strings.Contains(report, "1 complete load intervals, 1 device transitions") {
		t.Error("duplicate transition", report)
	}
	carrier(40, false)
	status(60, true, "ca_state_changed")
	// A flag-only upload has no component list or NR measurement.
	if err := a.storePluginRecord(ctx, p, pluginRecord{Version: 1, ID: "ca-only", Type: "radio_sample",
		ObservedAt: start.Add(70 * time.Second), radioFields: radioFields{RSRP: new(-92.0)}, Diagnostics: &radioDetail{CA: new(true)}}); err != nil {
		t.Fatal(err)
	}
	status(90, true, "nr_state_changed")
}

func TestWANDelayedStatusCarrierTransitions(t *testing.T) {
	a := newTestApp(t)
	ctx := t.Context()
	p := &devicePlugin{ID: "router"}
	a.cfg.Diagnostics.WANSource = p.ID
	start := time.Now().UTC().Add(-90 * time.Second)
	a.startedAt = start.Add(-time.Minute)
	status := func(sec int, nr, ca bool, want string) {
		t.Helper()
		at := start.Add(time.Duration(sec) * time.Second)
		a.recordRadioDetail(ctx, 0, p.ID, at, &radioDetail{NR: &nr, CA: &ca,
			Counters: &wanCounters{Point: "modem", RX: new(uint64(sec * 125000)), TX: new(uint64)}})
		v, stamp, err := latestWANDetail(ctx, a.db, p.ID)
		if err != nil || !stamp.Equal(at) || v.Transition != want || sec > 0 && (v.Rates == nil || v.Rates.Seconds != 30 || v.Rates.RX != 1) {
			t.Errorf("status at %ds: %v, transition %q, want %q, rates %+v", sec, err, v.Transition, want, v.Rates)
		}
	}
	upload := func(sec int, d radioDetail) {
		t.Helper()
		if err := a.storePluginRecord(ctx, p, pluginRecord{Version: 1, ID: fmt.Sprintf("partial-%d", sec), Type: "radio_sample",
			ObservedAt: start.Add(time.Duration(sec) * time.Second), radioFields: radioFields{RSRP: new(-92.0)}, Diagnostics: &d}); err != nil {
			t.Fatal(err)
		}
	}
	status(0, false, false, "")
	// The upload arrived before the status read finished. Only CA is newer.
	upload(31, radioDetail{CA: new(false)})
	status(30, true, true, "nr_state_changed")
	// The newest upload omits both flags, but the preceding one supersedes NR.
	upload(61, radioDetail{NR: new(true)})
	upload(62, radioDetail{ENDC: new(true)})
	status(60, false, true, "ca_state_changed")
	status(90, true, true, "")
	if report := networkReport(ctx, a.db, start, time.Now()); !strings.Contains(report, "3 complete load intervals, 2 device transitions") {
		t.Error(report)
	}
}

func TestCarrierOnlyUploadPreservesStatusTransitions(t *testing.T) {
	for _, source := range []string{"disabled", "missing_counters"} {
		t.Run(source, func(t *testing.T) {
			a := newTestApp(t)
			ctx := t.Context()
			p := &devicePlugin{ID: "router"}
			if source == "missing_counters" {
				a.cfg.Diagnostics.WANSource = p.ID
			}
			start := time.Now().Add(-30 * time.Second)
			a.startedAt = start.Add(-time.Minute)
			a.recordRadioDetail(ctx, 0, p.ID, start, &radioDetail{DataState: "Connected", Uptime: new(uint32(3600)), Reconnects: new(uint32(2))})
			if err := a.storePluginRecord(ctx, p, pluginRecord{Version: 1, ID: "carrier", Type: "radio_sample",
				ObservedAt: start.Add(15 * time.Second), radioFields: radioFields{RSRP: new(-92.0)}, Diagnostics: &radioDetail{CA: new(true)}}); err != nil {
				t.Fatal(err)
			}
			a.recordRadioDetail(ctx, 0, p.ID, start.Add(30*time.Second), &radioDetail{DataState: "Disconnected",
				Uptime: new(uint32(100)), Reconnects: new(uint32(3)), CA: new(false)})
			v, _, err := latestRadioDetail(ctx, a.db, p.ID)
			if err != nil || v.Transition != "uptime_reset, reconnect_count_changed, data_state_changed, ca_state_changed" || v.Rates != nil {
				t.Fatal("lost device or carrier transition without WAN counters", v, err)
			}
		})
	}
}

func TestWANSimultaneousTransitions(t *testing.T) {
	a := newTestApp(t)
	ctx := t.Context()
	changed := time.Now()
	start := changed.Add(-15 * time.Second)
	a.startedAt = start.Add(-time.Minute)
	a.recordRadioDetail(ctx, 0, "router", start, &radioDetail{NR: new(false), CA: new(true), DataState: "Connected", Uptime: new(uint32(3600)), Reconnects: new(uint32(2))})
	a.recordRadioDetail(ctx, 0, "router", changed, &radioDetail{NR: new(true), CA: new(false), DataState: "Disconnected", Uptime: new(uint32(5)), Reconnects: new(uint32(0))})
	v, _, err := latestRadioDetail(ctx, a.db, "router")
	if err != nil {
		t.Fatal(err)
	}
	var count int
	var finding string
	if err := a.db.QueryRow(`SELECT COUNT(*),json_extract(finding,'$.observation') FROM diagnostic_windows WHERE scope='device_change'`).Scan(&count, &finding); err != nil || count != 1 {
		t.Fatal("expected one point observation", count, err)
	}
	for _, label := range []string{"uptime_reset", "reconnect_count_changed", "data_state_changed", "nr_state_changed", "ca_state_changed"} {
		if !strings.Contains(v.summary(), label) || !strings.Contains(finding, label) {
			t.Errorf("missing transition %q in summary %q or finding %q", label, v.summary(), finding)
		}
	}
	if report := networkReport(ctx, a.db, start, changed); strings.Contains(report, "1 device transitions") {
		t.Error("transition at the exclusive end counted too early", report)
	}
	if report := networkReport(ctx, a.db, start, changed.Add(time.Nanosecond)); !strings.Contains(report, "1 device transitions") {
		t.Error("simultaneous changes should count once", report)
	}
}

func TestWANIntervalsAndReplay(t *testing.T) {
	a := newTestApp(t)
	ctx := t.Context()
	p := &devicePlugin{ID: "router"}
	a.cfg.Diagnostics.WANSource = p.ID
	at := time.Now().UTC().Add(-time.Minute)
	a.startedAt = at.Add(-time.Hour)
	build := func(id string, at time.Time, rx, tx uint64) pluginRecord {
		return pluginRecord{Version: 1, Type: "wan_sample", ID: id, ObservedAt: at, Diagnostics: &radioDetail{Counters: &wanCounters{Point: "uplink", Profile: "link-1", RX: &rx, TX: &tx}, Uptime: new(uint32(300))}}
	}
	first, second := build("a", at, 200, 0), build("b", at.Add(30*time.Second), 200, 3750000)
	for _, s := range []pluginRecord{first, second, second, build("late", at.Add(time.Second), 20, 20), build("same", second.ObservedAt, 30, 30)} {
		raw, _ := json.Marshal(s)
		decoded, err := decodePluginRecord(raw, true)
		if err != nil {
			t.Fatal(err)
		}
		if err := a.storePluginRecord(ctx, p, decoded); err != nil {
			t.Fatal(err)
		}
	}
	v, stamp, err := latestRadioDetail(ctx, a.db, p.ID)
	if err != nil || !stamp.Equal(second.ObservedAt) || v.Rates == nil || v.Rates.RX != 0 || v.Rates.TX != 1 || v.Rates.Seconds != 30 || v.RecordID != "b" {
		t.Fatal(err, v)
	}
	for _, tc := range []struct {
		name   string
		change func(*radioDetail)
	}{
		{"counter_reset", func(d *radioDetail) { *d.Counters.RX = 0 }},
		{"link_changed", func(d *radioDetail) { d.Counters.Profile = "link-2" }},
		{"generation_changed", func(d *radioDetail) { d.Counters.Generation = new(uint32(5)) }},
		{"reboot", func(d *radioDetail) { *d.Uptime = 1 }},
	} {
		cur := build("c", at, 300, 200)
		tc.change(cur.Diagnostics)
		v := radioObservation{radioDetail: *cur.Diagnostics}
		a.evidence.wan.measure(at, at.Add(time.Minute), radioObservation{radioDetail: *first.Diagnostics}, &v, 2*devicePollInterval)
		if v.Rates != nil || v.Status != tc.name {
			t.Fatal(v.Rates, v.Status)
		}
	}
	for _, elapsed := range []time.Duration{-time.Second, 0, 11 * time.Minute} {
		v := radioObservation{radioDetail: *second.Diagnostics}
		a.evidence.wan.measure(at, at.Add(elapsed), radioObservation{radioDetail: *first.Diagnostics}, &v, 2*devicePollInterval)
		if v.Rates != nil || v.Status != "invalid_interval" {
			t.Fatal(elapsed, v.Rates, v.Status)
		}
	}
	var n int
	if err := a.db.QueryRow(`SELECT COUNT(*) FROM diagnostic_observations WHERE kind='wan'
		AND json_extract(record,'$.status')='out_of_order' AND json_extract(record,'$.counters.rx_bytes') IN (20,30)
		AND json_extract(record,'$.rates') IS NULL AND json_extract(record,'$.transition') IS NULL`).Scan(&n); err != nil || n != 2 {
		t.Fatal("late counter data lost or used as live evidence", err, n)
	}
	if err := a.db.QueryRow(`SELECT COUNT(*) FROM plugin_records WHERE record LIKE '%rx_bytes%'`).Scan(&n); err != nil || n != 0 {
		t.Fatal("detail escaped retention", err, n)
	}
	if err := expireDiagnostics(ctx, a.db, dbTime(time.Now())); err != nil {
		t.Fatal(err)
	}
	if err := a.storePluginRecord(ctx, p, second); err != nil {
		t.Fatal(err)
	}
	if a.missingDiagnostic(ctx, "wan", p.ID)["state"] != "expired" {
		t.Fatal("lost expiry")
	}
	*second.Diagnostics.Counters.TX++
	if err := a.storePluginRecord(ctx, p, second); !errors.Is(err, errRecordConflict) {
		t.Fatal(err)
	}
	for _, invalid := range []string{
		`{"counters":{"rx_bytes":true,"tx_bytes":100,"point":"modem"}}`,
		`{"counters":{"rx_bytes":0,"tx_bytes":0,"point":"http://secret"}}`,
		`{"counters":{"rx_bytes":-1,"tx_bytes":100,"point":"modem"}}`,
		`{"carriers":[{"key":"component-1","band":"B3"},{"key":"component-1","band":"B3"}]}`,
		`{"carriers":[{"key":"component-1","rat":"NR","channel":0}]}`,
		`{"carriers":[{"key":"component-1","band":"N0"}]}`,
		`{"carriers":[{"key":"component-1","band":"B3","sinr_db":999}]}`,
	} {
		raw := fmt.Sprintf(`{"version":1,"type":"radio_sample","rsrp_dbm":-92,"observed_at":%q,"id":"x","diagnostics":%s}`, dbTime(at), invalid)
		if _, err := decodePluginRecord([]byte(raw), true); err == nil {
			t.Fatal(invalid)
		}
	}
}

func pushDiagnostic(t *testing.T, a *App, body string, want int) {
	t.Helper()
	req := httptest.NewRequest("POST", "/api/v1/plugin-records", strings.NewReader(body))
	req.Header.Set("Authorization", "Bearer test")
	w := httptest.NewRecorder()
	a.pushPluginRecord(w, req)
	if w.Code != want {
		t.Fatalf("expected %d, got %d: %s", want, w.Code, w.Body)
	}
}

func TestManagedRadioPushRetainsDiagnostics(t *testing.T) {
	a := newTestApp(t)
	ctx := t.Context()
	p := &devicePlugin{ID: "router", Managed: true, Scripts: map[string]string{"read_modem_state": "status"}, PushTokenEnv: "TELEMETRY", token: sha256.Sum256([]byte("test"))}
	a.cfg.Plugins = []*devicePlugin{p}
	now := time.Now().UTC()
	body := func(at time.Time, band string) string {
		return fmt.Sprintf(`{"version":1,"type":"radio_sample","id":"reading","observed_at":%q,"rsrp_dbm":-92,"diagnostics":{"carriers":[{"key":"component-1","band":%q}]}}`, dbTime(at), band)
	}
	pushDiagnostic(t, a, body(now.Add(-8*24*time.Hour), "B3"), 400)
	pushDiagnostic(t, a, body(now.Add(5*time.Second), "B3"), 400)
	if _, err := a.db.Exec(`CREATE TRIGGER reject_radio BEFORE INSERT ON modem_samples BEGIN SELECT RAISE(ABORT,'interrupted'); END`); err != nil {
		t.Fatal(err)
	}
	pushDiagnostic(t, a, body(now, "B7"), 503)
	if _, err := a.db.Exec(`DROP TRIGGER reject_radio`); err != nil {
		t.Fatal(err)
	}
	pushDiagnostic(t, a, body(now, "B3"), 204)
	pushDiagnostic(t, a, body(now, "B3"), 204)
	pushDiagnostic(t, a, body(now, "B7"), 409)
	v, _, err := latestRadioDetail(ctx, a.db, p.ID)
	if err != nil || v.RecordID != "reading" || len(v.Carriers) != 1 || v.Carriers[0].Band != "B3" {
		t.Fatal("acknowledged carrier detail lost", v, err)
	}
	var ok bool
	if err := a.db.QueryRow(`SELECT (SELECT count(*) FROM modem_samples)=1 AND (SELECT count(*) FROM diagnostic_observations)=1
		AND (SELECT count(*) FROM plugin_records WHERE record NOT LIKE '%carriers%' AND detail_hash IS NOT NULL)=1`).Scan(&ok); err != nil || !ok {
		t.Fatal("non-atomic retry or detail outside retention", err)
	}
	if err := expireDiagnostics(ctx, a.db, dbTime(now.Add(time.Second))); err != nil {
		t.Fatal(err)
	}
	pushDiagnostic(t, a, body(now, "B3"), 204)
	if err := a.db.QueryRow("SELECT NOT EXISTS(SELECT 1 FROM diagnostic_observations)").Scan(&ok); err != nil || !ok {
		t.Fatal("retry restored expired detail", err)
	}
}

func TestManagedRadioUploadPreservesWAN(t *testing.T) {
	a := newTestApp(t)
	ctx := t.Context()
	p := &devicePlugin{ID: "router", Managed: true, Scripts: map[string]string{"read_modem_state": "status", "read_radio": "radio"}, PushTokenEnv: "TELEMETRY", token: sha256.Sum256([]byte("test"))}
	a.cfg.Plugins = []*devicePlugin{p}
	a.cfg.Diagnostics.WANSource, a.cfg.Diagnostics.MQTT = p.ID, true
	start := time.Now().UTC().Add(-45 * time.Second)
	a.startedAt = start.Add(-time.Hour)
	status := func(sec int) {
		rx := uint64(sec * 125000)
		a.recordRadioDetail(ctx, 0, p.ID, start.Add(time.Duration(sec)*time.Second), &radioDetail{Counters: &wanCounters{Point: "modem", RX: &rx, TX: new(uint64)}})
	}
	status(0)
	status(15)
	body := fmt.Sprintf(`{"version":1,"type":"radio_sample","id":"poll","observed_at":%q,"rsrp_dbm":-92,"diagnostics":{"carriers":[{"key":"component-1","band":"B3"}]}}`, dbTime(start.Add(20*time.Second)))
	if err := a.ingestPoll(ctx, p, "read_radio", []byte(body)); err != nil {
		t.Fatal(err)
	}
	// Neither a replay with discarded counters nor a rolled-back poll can
	// introduce a reset into the interval from 15s to 30s.
	reset := fmt.Sprintf(`{"version":1,"type":"radio_sample","id":"poll","observed_at":%q,"rsrp_dbm":-92,"diagnostics":{"counters":{"point":"modem","rx_bytes":0,"tx_bytes":0}}}`, dbTime(start.Add(20*time.Second)))
	if err := a.ingestPoll(ctx, p, "read_radio", []byte(reset)); err != nil {
		t.Fatal(err)
	}
	if _, err := a.db.Exec(`CREATE TRIGGER reject_radio BEFORE INSERT ON modem_samples BEGIN SELECT RAISE(ABORT,'interrupted'); END`); err != nil {
		t.Fatal(err)
	}
	if err := a.ingestPoll(ctx, p, "read_radio", []byte(strings.Replace(reset, `"poll"`, `"failed"`, 1))); err == nil {
		t.Fatal("expected poll rollback")
	}
	if _, err := a.db.Exec(`DROP TRIGGER reject_radio`); err != nil {
		t.Fatal(err)
	}
	var count int
	if err := a.db.QueryRow(`SELECT COUNT(*) FROM diagnostic_observations`).Scan(&count); err != nil || count != 2 {
		t.Fatal("managed poll duplicated status feed", count, err)
	}
	pushDiagnostic(t, a, body, 409)
	pushDiagnostic(t, a, strings.Replace(body, `"poll"`, `"push"`, 1), 204)
	for n, detail := range []string{`{"mode":"5G (NSA)"}`, `{"netstate_id":1}`, `{"operator_state_id":2}`, `{}`} {
		at := start.Add(time.Duration(21+n) * time.Second)
		raw := fmt.Sprintf(`{"version":1,"type":"radio_sample","id":"meta-%d","observed_at":%q,"rsrp_dbm":-92,"diagnostics":%s}`, n, dbTime(at), detail)
		pushDiagnostic(t, a, raw, http.StatusNoContent)
	}
	states, err := a.mqttSnapshot(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if v := states["state/plugins/router/wan"].(telemetryFields); v["rx_mbps"] != 1.0 || v["observed_at"] != start.Add(15*time.Second) {
		t.Error("carrier upload replaced current rate", v)
	}
	status(30)
	v, _, err := latestRadioDetail(ctx, a.db, p.ID)
	if err != nil || v.Rates == nil || v.Rates.RX != 1 || v.Rates.Seconds != 15 {
		t.Error("carrier upload reset counter baseline", v, err)
	}
	// Missing counters in a managed status read break continuity.
	a.recordRadioDetail(ctx, 0, p.ID, start.Add(35*time.Second), &radioDetail{Carriers: []componentCarrier{{Key: "component-1", Band: "B3"}}})
	status(40)
	v, _, err = latestRadioDetail(ctx, a.db, p.ID)
	if err != nil || v.Rates != nil || v.Status != "initial" {
		t.Fatal("rate crossed a missing status counter", v, err)
	}
}

func TestWANPanelAfterRadioUpload(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		a := managedWANApp(t)
		ctx := t.Context()
		start := time.Now()
		a.device = a.cfg.managedDevice()
		a.recordRadioDetail(ctx, 0, "router", start, steadyWAN(0))
		time.Sleep(30 * time.Second)
		a.recordRadioDetail(ctx, 0, "router", time.Now(), steadyWAN(30))
		for _, sec := range []int{35, 91} {
			time.Sleep(time.Until(start.Add(time.Duration(sec) * time.Second)))
			detail := `{"mode":"5G (NSA)","ca_active":false}`
			if sec == 91 {
				detail = `{"carriers":[{"key":"component-1","band":"B3"}],"ca_active":true}`
			}
			body := fmt.Sprintf(`{"version":1,"id":"radio-%d","type":"radio_sample","observed_at":%q,"rsrp_dbm":-92,"diagnostics":%s}`, sec, dbTime(time.Now()), detail)
			pushDiagnostic(t, a, body, http.StatusNoContent)
			w := httptest.NewRecorder()
			a.modemFragment(w, httptest.NewRequest("GET", "/ui/modem", nil))
			panel := w.Body.String()
			if w.Code != http.StatusOK || !strings.Contains(panel, "RX 1.000") || strings.Contains(panel, " · stale</p>") != (sec == 91) {
				t.Error("radio upload hid or refreshed the rate", sec, w.Code)
			}
			if sec == 91 && (!strings.Contains(panel, "component-1") || !strings.Contains(panel, "ca_state_changed") || strings.Count(panel, " · stale</p>") != 1) {
				t.Error("fresh carrier evidence missing or shown as stale")
			}
		}
	})
}

func TestRadioPollWithoutIDPreservesWAN(t *testing.T) {
	a := newTestApp(t)
	ctx := t.Context()
	p := &devicePlugin{ID: "router", Scripts: map[string]string{"read_radio": "radio"}}
	a.cfg.Plugins = []*devicePlugin{p}
	a.cfg.Diagnostics.WANSource, a.cfg.Diagnostics.MQTT = p.ID, true
	start := time.Now().UTC().Add(-time.Minute)
	a.startedAt = start.Add(-time.Minute)
	poll := func(sec int, detail string) {
		t.Helper()
		body := fmt.Sprintf(`{"version":1,"type":"radio_sample","observed_at":%q,"rsrp_dbm":-92,"diagnostics":%s}`, dbTime(start.Add(time.Duration(sec)*time.Second)), detail)
		if err := a.ingestPoll(ctx, p, "read_radio", []byte(body)); err != nil {
			t.Fatal(err)
		}
	}
	poll(0, `{"counters":{"point":"gateway","rx_bytes":0,"tx_bytes":0}}`)
	poll(10, `{"counters":{"point":"gateway","rx_bytes":1250000,"tx_bytes":0}}`)
	poll(15, `{"ca_active":true}`)
	poll(16, `{"mode":"5G (NSA)"}`)
	states, err := a.mqttSnapshot(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if v := states["state/plugins/router/wan"].(telemetryFields); v["rx_mbps"] != 1.0 || v["observed_at"] != start.Add(10*time.Second) {
		t.Error("carrier-only poll replaced the latest WAN reading", v)
	}
	poll(20, `{"ca_active":false,"counters":{"point":"gateway","rx_bytes":2500000,"tx_bytes":0}}`)
	v, _, err := latestWANDetail(ctx, a.db, p.ID)
	if err != nil || v.Rates == nil || v.Rates.Seconds != 10 || v.Rates.RX != 1 || v.Transition != "ca_state_changed" {
		t.Fatal("lost counter continuity or carrier transition", v, err)
	}
}

func TestRadioPollDiscardedCountersDoNotAdvanceTime(t *testing.T) {
	a := newTestApp(t)
	p := &devicePlugin{ID: "router", Managed: true, Scripts: map[string]string{"read_radio": "radio"}}
	a.cfg.Plugins, a.cfg.Diagnostics.WANSource = []*devicePlugin{p}, p.ID
	now := time.Now().UTC()
	for _, at := range []time.Time{now.Add(30 * time.Second), now} {
		body := fmt.Sprintf(`{"version":1,"type":"radio_sample","observed_at":%q,"rsrp_dbm":-92,"diagnostics":{"counters":{"point":"gateway","rx_bytes":1,"tx_bytes":2}}}`, dbTime(at))
		if err := a.ingestPoll(t.Context(), p, "read_radio", []byte(body)); err != nil {
			t.Fatal(err)
		}
	}
	if v, at, err := latestWANDetail(t.Context(), a.db, p.ID); err != nil || !at.Equal(now) || v.Status != "initial" {
		t.Fatal("discarded future counters suppressed a valid reading", v.Status, at, err)
	}
}

func TestRadioPollReplayRequiresRetainedDetail(t *testing.T) {
	for _, tc := range []struct {
		name    string
		managed bool
		offset  time.Duration
	}{
		{"future", false, 5 * time.Second},
		{"expired", true, -8 * 24 * time.Hour},
		{"unselected_counters", false, 0},
		{"evicted", true, -time.Minute},
		{"retained", false, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a := newTestApp(t)
			p := &devicePlugin{ID: "radio", Managed: tc.managed, Scripts: map[string]string{"read_radio": "radio"}, PushTokenEnv: "TELEMETRY", token: sha256.Sum256([]byte("test"))}
			a.cfg.Plugins = []*devicePlugin{p}
			now := time.Now().UTC()
			detail := `{"carriers":[{"key":"component-1","band":"B3"}]}`
			if tc.name == "unselected_counters" {
				detail = `{"counters":{"point":"modem","rx_bytes":1,"tx_bytes":2}}`
			}
			if tc.name == "evicted" {
				a.cfg.Diagnostics.MaxBytes = 65536
				a.recordObservation(t.Context(), 0, now, 0, 0, "pair", "http", strings.Repeat("x", 65278))
			}
			body := fmt.Sprintf(`{"version":1,"type":"radio_sample","id":"poll","observed_at":%q,"rsrp_dbm":-92,"diagnostics":%s}`, dbTime(now.Add(tc.offset)), detail)
			for range 2 {
				if err := a.ingestPoll(t.Context(), p, "read_radio", []byte(body)); err != nil {
					t.Fatal(err)
				}
			}
			want := http.StatusConflict
			if tc.name == "retained" {
				want = http.StatusNoContent
			}
			pushDiagnostic(t, a, body, want)
			var receipt bool
			if err := a.db.QueryRow(`SELECT detail_hash IS NOT NULL FROM plugin_records WHERE record_id='poll' AND (SELECT count(*) FROM modem_samples)=1`).Scan(&receipt); err != nil || receipt != (tc.name == "retained") {
				t.Fatal("incorrect poll receipt or lost radio sample", receipt, err)
			}
		})
	}
}

func TestWANPushAcknowledgesOnlyRetainedRecords(t *testing.T) {
	a := newTestApp(t)
	a.cfg.Plugins = []*devicePlugin{{ID: "router", PushTokenEnv: "TELEMETRY", token: sha256.Sum256([]byte("test"))}}
	now := time.Now().UTC()
	push := func(at time.Time, rx int, want int) {
		t.Helper()
		body := fmt.Sprintf(`{"version":1,"type":"wan_sample","id":"same-id","observed_at":%q,"diagnostics":{"counters":{"point":"gateway","rx_bytes":%d,"tx_bytes":2}}}`, dbTime(at), rx)
		pushDiagnostic(t, a, body, want)
	}
	push(now, 1, 400)
	a.cfg.Diagnostics.WANSource = "router"
	push(now.Add(5*time.Second), 1, 400)
	push(now.Add(-8*24*time.Hour), 1, 400)
	a.cfg.Diagnostics.MaxBytes = 65536
	a.recordObservation(t.Context(), 0, now, 0, 0, "pair", "http", strings.Repeat("x", 65280-2))
	push(now.Add(-time.Minute), 1, 400)
	var count int
	if err := a.db.QueryRow("SELECT COUNT(*) FROM plugin_records").Scan(&count); err != nil || count != 0 {
		t.Fatal("rejected upload consumed a replay ID", err, count)
	}
	push(now, 1, 204)
	push(now, 1, 204)
	push(now, 2, 409)
	push(now.Add(5*time.Second), 1, 409)
	if err := a.db.QueryRow(`SELECT count(*) FROM diagnostic_observations WHERE kind='wan' AND json_extract(record,'$.counters.rx_bytes')=1`).Scan(&count); err != nil || count != 1 {
		t.Fatal("acknowledged counters not stored exactly once", err, count)
	}
}

func TestWANFreshnessAfterRestart(t *testing.T) {
	for _, mode := range []string{"same_reader", "to_push", "to_managed"} {
		t.Run(mode, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				a := managedWANApp(t)
				ctx := t.Context()
				cfg := a.cfg
				// managedWANApp enables MQTT summaries after the initial preferences are stored.
				if err := cfg.diagnosticSettings.store(ctx, a.db); err != nil {
					t.Fatal(err)
				}
				push := []*devicePlugin{{ID: "router", PushTokenEnv: "TELEMETRY", token: sha256.Sum256([]byte("test"))}}
				if mode == "to_push" {
					cfg.Plugins = push
				} else if mode == "to_managed" {
					a.cfg.Plugins = push
				}
				start := time.Now()
				for n := range 2 {
					time.Sleep(time.Until(start.Add(time.Duration(n) * 30 * time.Second)))
					d := &radioDetail{Counters: &wanCounters{Point: "modem", RX: new(uint64(n * 3750000)), TX: new(uint64)}}
					if mode == "to_managed" {
						raw, err := json.Marshal(pluginRecord{Version: 1, ID: fmt.Sprint(n), Type: "wan_sample", ObservedAt: time.Now(), Diagnostics: d})
						if err != nil {
							t.Fatal(err)
						}
						pushDiagnostic(t, a, string(raw), http.StatusNoContent)
					} else {
						a.device = finalSIMRead{read: func(context.Context) (recoveryModemStatus, error) {
							return recoveryModemStatus{ID: "modem", detail: d}, nil
						}}
						a.pollSIMStatus(ctx, time.Now())
					}
				}
				observed := time.Now().UTC()
				time.Sleep(90 * time.Second)
				if err := a.Close(); err != nil {
					t.Fatal(err)
				}
				reopened, err := New(cfg, a.logger)
				if err != nil {
					t.Fatal(err)
				}
				defer reopened.Close()
				states, err := reopened.mqttSnapshot(ctx)
				if err != nil {
					t.Fatal(err)
				}
				state, lifetime := "stale", 60
				if mode == "to_managed" {
					state, lifetime = "observed", 600
				}
				m := states["state/plugins/router/wan"].(telemetryFields)
				if m["state"] != state || m["freshness_s"] != lifetime || m["observed_at"] != observed || m["rx_mbps"] != 1.0 {
					t.Error("restart changed rate lifetime", m)
				}
				views := []http.HandlerFunc{reopened.layersFragment}
				if reopened.device != nil {
					views = append(views, reopened.modemFragment)
				}
				for _, view := range views {
					w := httptest.NewRecorder()
					view(w, httptest.NewRequest("GET", "/", nil))
					if !strings.Contains(w.Body.String(), "RX 1.000") || strings.Contains(w.Body.String(), " · stale</p>") != (state == "stale") {
						t.Error("dashboard disagrees with original rate lifetime", w.Code)
					}
				}
			})
		})
	}
}

func TestWANMQTTDefersFutureReading(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		a := newTestApp(t)
		p := &devicePlugin{ID: "router", PushTokenEnv: "TELEMETRY"}
		a.cfg.Plugins = []*devicePlugin{p}
		a.cfg.Diagnostics.WANSource, a.cfg.Diagnostics.MQTT = p.ID, true
		now := time.Now().UTC()
		a.startedAt = now.Add(-time.Hour)
		push := func(id string, at time.Time, rx uint64) {
			t.Helper()
			r := pluginRecord{Version: 1, ID: id, Type: "wan_sample", ObservedAt: at, Diagnostics: &radioDetail{Counters: &wanCounters{Point: "gateway", RX: &rx, TX: new(uint64(0))}}}
			if err := a.storePluginRecord(t.Context(), p, r); err != nil {
				t.Fatal(err)
			}
		}
		check := func(at time.Time, rx float64) {
			t.Helper()
			states, err := a.mqttSnapshot(t.Context())
			if err != nil {
				t.Fatal(err)
			}
			v := states["state/plugins/router/wan"].(telemetryFields)
			if v["state"] != "observed" || v["observed_at"] != at || v["rx_mbps"] != rx {
				t.Fatal("wrong reading published", v)
			}
		}
		prev, next := now.Add(-1500*time.Millisecond), now.Add(500*time.Millisecond)
		push("first", prev.Add(-time.Second), 0)
		push("previous", prev, 125000)
		push("next", next, 625000)
		push("backfill", now, 0)
		check(prev, 1)
		time.Sleep(500 * time.Millisecond)
		check(next, 2)
	})
}

func TestWANUploadSkewAtReceipt(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		a := managedWANApp(t)
		ctx := t.Context()
		start := time.Now()
		rx := uint64(1_000_000)
		a.device = finalSIMRead{read: func(context.Context) (recoveryModemStatus, error) {
			d := &radioDetail{Counters: &wanCounters{Point: "modem", RX: new(rx), TX: new(uint64)}}
			return recoveryModemStatus{ID: "modem", detail: d}, nil
		}}
		a.pollSIMStatus(ctx, start)
		time.Sleep(29900 * time.Millisecond)
		// Hold both connections until the initially excessive skew falls below one second.
		before := a.db.Stats()
		for range before.MaxOpenConnections {
			conn, err := a.db.Conn(ctx)
			if err != nil {
				t.Fatal(err)
			}
			time.AfterFunc(2*time.Millisecond, func() { conn.Close() })
		}
		at := time.Now().Add(1001 * time.Millisecond)
		body := fmt.Sprintf(`{"version":1,"id":"fast","type":"wan_sample","observed_at":%q,"diagnostics":{"counters":{"point":"modem","rx_bytes":4700000,"tx_bytes":0}}}`, dbTime(at))
		pushDiagnostic(t, a, body, http.StatusBadRequest)
		if a.db.Stats().WaitCount <= before.WaitCount {
			t.Fatal("upload did not wait for SQLite")
		}
		var count int
		if err := a.db.QueryRow(`SELECT COUNT(*) FROM plugin_records`).Scan(&count); err != nil || count != 0 {
			t.Fatal("rejected upload consumed a replay ID", count, err)
		}
		for n, value := range []uint64{0, 8_500_000} {
			time.Sleep(time.Until(start.Add(time.Duration(n+1) * 30 * time.Second)))
			rx = value
			a.pollSIMStatus(ctx, time.Now())
			time.Sleep(time.Second)
			v, _, err := latestWANDetail(ctx, a.db, "router")
			if err != nil {
				t.Fatal(err)
			}
			states, err := a.mqttSnapshot(ctx)
			if err != nil {
				t.Fatal(err)
			}
			m := states["state/plugins/router/wan"].(telemetryFields)
			if n == 0 && (v.Status != "counter_reset" || m["state"] != "unavailable" || m["rx_mbps"] != nil) ||
				n == 1 && (v.Status != "observed" || m["state"] != "observed" || m["rx_mbps"] != 8.5*8/30) {
				t.Error("upload hid reset or moved reference", v.Status, m)
			}
		}
		if report := diagnosticExportSummary(t, a, start, time.Now()); !strings.Contains(report, "WAN: 1 complete load intervals") {
			t.Error("wrong number of WAN intervals in ZIP")
		}
		pushDiagnostic(t, a, body, http.StatusNoContent)
		pushDiagnostic(t, a, body, http.StatusNoContent)
	})
}

func TestWANFutureUploadDuringReset(t *testing.T) {
	for _, mode := range []string{"poll", "limit", "equal", "preflight", "radio", "no_overlap", "clear", "cancel"} {
		t.Run(mode, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				a := managedWANApp(t)
				ctx := t.Context()
				rx := uint64(1_000_000)
				a.device = finalSIMRead{read: func(context.Context) (recoveryModemStatus, error) {
					d := &radioDetail{Counters: &wanCounters{Point: "modem", RX: new(rx), TX: new(uint64)}}
					return recoveryModemStatus{ID: "modem", SIM: "1", Connected: true, detail: d}, nil
				}}
				start := time.Now()
				a.pollSIMStatus(ctx, start)
				time.Sleep(30*time.Second - time.Millisecond)
				at := time.Now().Add(500 * time.Millisecond)
				if mode == "equal" {
					at = start.Add(30 * time.Second)
				} else if mode == "limit" {
					at = time.Now().Add(time.Second)
				}
				body := fmt.Sprintf(`{"version":1,"type":"wan_sample","id":"fast","observed_at":%q,"diagnostics":{"counters":{"point":"modem","rx_bytes":4700000,"tx_bytes":0}}}`, dbTime(at))
				uploadCtx, cancel := context.WithCancel(ctx)
				defer cancel()
				req := httptest.NewRequestWithContext(uploadCtx, "POST", "/api/v1/plugin-records", strings.NewReader(body))
				req.Header.Set("Authorization", "Bearer test")
				w := httptest.NewRecorder()
				done := make(chan struct{})
				go func() {
					a.pushPluginRecord(w, req)
					close(done)
				}()
				synctest.Wait()
				time.Sleep(time.Millisecond)
				rx = 0
				switch mode {
				case "poll", "limit", "equal":
					a.pollSIMStatus(ctx, time.Now())
				case "preflight":
					if _, err := a.readModemStatus(ctx, time.Now()); err != nil {
						t.Fatal(err)
					}
				case "radio":
					raw := fmt.Sprintf(`{"version":1,"type":"radio_sample","observed_at":%q,"rsrp_dbm":-92,"diagnostics":{"counters":{"point":"modem","rx_bytes":0,"tx_bytes":0}}}`, dbTime(time.Now()))
					if err := a.ingestPoll(ctx, a.cfg.managedDevice(), "read_radio", []byte(raw)); err != nil {
						t.Fatal(err)
					}
				case "clear":
					if err := a.clearRecordedData(ctx); err != nil {
						t.Fatal(err)
					}
				case "cancel":
					cancel()
				}
				<-done
				if mode == "clear" || mode == "cancel" {
					var n int
					if err := a.db.QueryRow(`SELECT count(*) FROM plugin_records`).Scan(&n); err != nil || n != 0 || w.Code == 204 {
						t.Fatal("interrupted upload accepted", n, w.Code, err)
					}
					return
				}
				time.Sleep(time.Second)
				if w.Code != http.StatusNoContent {
					t.Fatal(w.Code, w.Body.String())
				}
				pushDiagnostic(t, a, body, http.StatusNoContent)
				v, stamp, err := latestWANDetail(ctx, a.db, "router")
				if err != nil {
					t.Fatal(err)
				}
				if mode == "no_overlap" {
					if !stamp.Equal(at) || v.Rates == nil || v.Rates.Seconds != at.Sub(start).Seconds() {
						t.Fatal("unopposed upload lost", v, stamp)
					}
					return
				}
				var retained int
				if err := a.db.QueryRow(`SELECT COUNT(*) FROM diagnostic_observations WHERE kind='wan' AND created_at=?
					AND json_extract(record,'$.record_id')='fast' AND json_extract(record,'$.status')='out_of_order'
					AND json_extract(record,'$.counters.rx_bytes')=4700000 AND json_extract(record,'$.rates') IS NULL`, dbTime(at)).Scan(&retained); err != nil || retained != 1 {
					t.Fatal("ambiguous upload not retained exactly once as raw evidence", retained, err)
				}
				states, err := a.mqttSnapshot(ctx)
				if err != nil {
					t.Fatal(err)
				}
				if m := states["state/plugins/router/wan"].(telemetryFields); v.Rates != nil || m["state"] != "unavailable" || m["rx_mbps"] != nil {
					t.Error("fast clock hid reset", v, m)
				}
				time.Sleep(time.Until(start.Add(time.Minute)))
				rx = 8_500_000
				a.pollSIMStatus(ctx, time.Now())
				v, _, err = latestWANDetail(ctx, a.db, "router")
				poll := mode == "poll" || mode == "limit" || mode == "equal"
				if err != nil || poll && (v.Rates == nil || v.Rates.RX != 8.5*8/30) || !poll && (v.Status != "counter_reset" || v.Rates != nil) {
					t.Fatalf("wrong reference after reset: %s %+v, %v", v.Status, v.Rates, err)
				}
				report := diagnosticExportSummary(t, a, start, time.Now().Add(time.Millisecond))
				if strings.Contains(report, "1 complete load intervals") != poll || strings.Contains(report, "2 complete load intervals") {
					t.Error(report)
				}
			})
		})
	}
}

func TestWANRebootWithoutPreviousUptime(t *testing.T) {
	a := newTestApp(t)
	a.cfg.Diagnostics.WANSource = "router"
	now := time.Now().UTC()
	a.startedAt = now.Add(-time.Hour)
	for i := range 2 {
		d := &radioDetail{Counters: &wanCounters{Point: "modem", RX: new(uint64(100 + i)), TX: new(uint64(0))}}
		if i == 1 {
			// Even increasing counters cannot span a 30 s interval on a device up for 5 s.
			d.Uptime = new(uint32(5))
		}
		a.recordRadioDetail(t.Context(), 0, "router", now.Add(time.Duration(i-1)*30*time.Second), d)
	}
	v, _, err := latestRadioDetail(t.Context(), a.db, "router")
	if err != nil || v.Rates != nil || v.Status != "reboot" || v.Transition != "uptime_reset" {
		t.Fatal(v, err)
	}
}

func TestWANUptimeAcrossMissingReadings(t *testing.T) {
	for _, tc := range []struct {
		prior, uptime, brokenEnd int
	}{
		{10, 100, 0},
		{10, 90, 0},    // The device could already be running at the first reading.
		{10, 89, 30},   // The restart falls in (0s, 1s].
		{2000, 89, 30}, // A falling uptime does not move it to the last interval.
		{10, 70, 30},
		{10, 40, 60},
		{10, 30, 60}, // Latest possible reboot is the previous endpoint.
		{10, 29, 90}, // Earliest possible reboot is after the previous endpoint.
		{10, 15, 90},
		{-1, 100, 0}, // Uptime reported for the first time.
		{-1, 70, 30},
		{-1, 40, 60},
	} {
		t.Run(fmt.Sprintf("%d_to_%d", tc.prior, tc.uptime), func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				a := managedWANApp(t)
				start := time.Now()
				ctx := t.Context()
				for _, sec := range []int{0, 30, 60, 90} {
					time.Sleep(time.Until(start.Add(time.Duration(sec) * time.Second)))
					d := steadyWAN(sec)
					d.Uptime = nil
					if sec == 0 && tc.prior >= 0 {
						d.Uptime = new(uint32(tc.prior))
					} else if sec == 90 {
						d.Uptime = new(uint32(tc.uptime))
					}
					a.recordRadioDetail(ctx, 0, "router", time.Now(), d)
				}
				for _, sec := range []int{30, 60, 90} {
					at := start.Add(time.Duration(sec) * time.Second)
					v, stamp, err := radioDetailAt(ctx, a.db, "router", at, true)
					if err != nil || !stamp.Equal(at) || v.Counters == nil || *v.Counters.RX != *steadyWAN(sec).Counters.RX {
						t.Fatal("lost raw reading", sec, v, err)
					}
					if sec == tc.brokenEnd {
						if v.Rates != nil || v.Status != "reboot" {
							t.Error("rate spans reboot", sec, v.Status, v.Rates)
						}
					} else if v.Rates == nil || v.Rates.RX != 1 {
						t.Error("lost valid rate", sec, v.Status)
					}
					if (v.Transition == "uptime_reset") != (sec == 90 && tc.brokenEnd != 0) {
						t.Error("wrong reboot evidence", sec, v.Transition)
					}
				}
				events := 0
				if tc.brokenEnd != 0 {
					events = 1
				}
				checkWANTransitionCount(t, a, start, events)
				var balanced bool
				if err := a.db.QueryRow(`SELECT used=(SELECT SUM(length(CAST(record AS BLOB))+length(source)+128) FROM diagnostic_observations) FROM diagnostic_budget`).Scan(&balanced); err != nil || !balanced {
					t.Error("incorrect storage budget after reset", balanced, err)
				}
			})
		})
	}
}

func TestWANResetJustAfterMeasuredUptime(t *testing.T) {
	for _, prior := range []int{0, 60, 2000} {
		t.Run(fmt.Sprint(prior), func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				a := managedWANApp(t)
				start := time.Now()
				for _, sec := range []int{0, 30, 60, 90, 120} {
					if sec == 0 && prior == 0 {
						continue
					}
					time.Sleep(time.Until(start.Add(time.Duration(sec) * time.Second)))
					d := steadyWAN(sec)
					d.Uptime = nil
					if sec <= 30 {
						d.Uptime = new(uint32(prior + sec - 30))
					} else if sec == 120 {
						// Booted in (29.5s, 30.5s]. Only positive uptime at
						// 30s rules out a boot just before that observation.
						time.Sleep(500 * time.Millisecond)
						d.Uptime = new(uint32(90))
					}
					a.recordRadioDetail(t.Context(), 0, "router", time.Now(), d)
				}
				for _, sec := range []int{30, 60, 90, 120} {
					at := start.Add(time.Duration(sec)*time.Second + 500*time.Millisecond)
					v, _, err := radioDetailAt(t.Context(), a.db, "router", at, true)
					rate := sec != 60 && prior > 0 || sec != 30 && prior == 0
					if err != nil || (v.Rates != nil) != rate || (v.Transition == "uptime_reset") != (sec == 120 && prior > 0) {
						t.Errorf("at %ds: %s %q, want rate %v: %v", sec, v.Status, v.Transition, rate, err)
					}
				}
			})
		})
	}
}

func TestWANFirstUptimeAfterReplacement(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		a := managedWANApp(t)
		ctx := t.Context()
		start := time.Now()
		s := recoveryModemStatus{ID: "modem", HardwareID: "first", Connected: true}
		a.device = finalSIMRead{read: func(context.Context) (recoveryModemStatus, error) { return s, nil }}
		for _, sec := range []int{0, 30, 60, 90} {
			time.Sleep(time.Until(start.Add(time.Duration(sec) * time.Second)))
			s.detail = steadyWAN(sec)
			s.detail.Uptime = nil
			if sec == 60 {
				s.HardwareID = "second"
			}
			if sec == 90 {
				s.detail.Uptime = new(uint32(70)) // The new modem booted before the swap.
			}
			a.pollSIMStatus(ctx, time.Now())
		}
		summary := diagnosticExportSummary(t, a, start, time.Now().Add(time.Millisecond))
		if !strings.Contains(summary, "WAN: 2 complete load intervals, 0 device transitions") {
			t.Error("new modem's first uptime revised an unrelated interval")
		}
	})
}

func TestWANResetAfterPartialEviction(t *testing.T) {
	for _, uptime := range []int{70, 60, 59, 40} {
		t.Run(fmt.Sprint(uptime), func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				a := managedWANApp(t)
				ctx := t.Context()
				start := time.Now()
				for _, sec := range []int{0, 30, 60, 90} {
					time.Sleep(time.Until(start.Add(time.Duration(sec) * time.Second)))
					d := steadyWAN(sec)
					d.Uptime = nil
					if sec == 90 {
						// Only the 30–60s interval remains, without its starting row.
						if err := expireDiagnostics(ctx, a.db, dbTime(start.Add(60*time.Second))); err != nil {
							t.Fatal(err)
						}
						d.Uptime = new(uint32(uptime))
					}
					a.recordRadioDetail(ctx, 0, "router", time.Now(), d)
				}
				end := start.Add(60 * time.Second)
				v, stamp, err := radioDetailAt(ctx, a.db, "router", end, true)
				if err != nil || !stamp.Equal(end) || (v.Rates != nil) != (uptime >= 60) {
					t.Error("wrong correction for retained interval", v.Status, stamp, err)
				}
			})
		})
	}
}

func TestWANResetCorrectionRollback(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		a := managedWANApp(t)
		ctx := t.Context()
		start := time.Now()
		for _, sec := range []int{0, 30} {
			time.Sleep(time.Until(start.Add(time.Duration(sec) * time.Second)))
			d := steadyWAN(sec)
			d.Uptime = nil
			if sec == 0 {
				d.Uptime = new(uint32(10))
			}
			a.recordRadioDetail(ctx, 0, "router", time.Now(), d)
		}
		time.Sleep(30 * time.Second)
		d := steadyWAN(60)
		d.Uptime = new(uint32(40))
		raw, err := json.Marshal(pluginRecord{Version: 1, ID: "reset", Type: "radio_sample", ObservedAt: time.Now(),
			Diagnostics: d, radioFields: radioFields{RSRP: new(-92.0)}})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := a.db.Exec(`CREATE TRIGGER reject_late BEFORE INSERT ON modem_samples BEGIN SELECT RAISE(ABORT,'rollback'); END`); err != nil {
			t.Fatal(err)
		}
		pushDiagnostic(t, a, string(raw), http.StatusServiceUnavailable)
		v, stamp, err := latestWANDetail(ctx, a.db, "router")
		if err != nil || v.Rates == nil || !stamp.Equal(start.Add(30*time.Second)) {
			t.Fatal("failed upload changed stored rate", v, stamp, err)
		}
		checkWANTransitionCount(t, a, start, 0)
		if _, err := a.db.Exec(`DROP TRIGGER reject_late`); err != nil {
			t.Fatal(err)
		}
		pushDiagnostic(t, a, string(raw), http.StatusNoContent)
		pushDiagnostic(t, a, string(raw), http.StatusNoContent)
		summary := diagnosticExportSummary(t, a, start, time.Now().Add(time.Millisecond))
		if !strings.Contains(summary, "WAN: 1 complete load intervals, 1 device transitions") {
			t.Error("retry did not correct exactly one interval")
		}
	})
}
