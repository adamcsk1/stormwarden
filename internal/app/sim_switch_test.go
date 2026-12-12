package app

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"
)

type simTestRouter struct {
	mu                                          sync.Mutex
	active, primary                             string
	activateCode, defaultCode                   int
	switches, defaults                          int
	statusFailed, configFailed, delayActivation bool
	stage                                       int
	connection                                  string
}

func simTestApp(t *testing.T) (*App, *simTestRouter) {
	t.Helper()
	a := newTestApp(t)
	router := &simTestRouter{active: "1", primary: "1", activateCode: 200, defaultCode: 200, stage: 19, connection: "Connected"}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		router.mu.Lock()
		defer router.mu.Unlock()
		if r.URL.Path != "/api/login" && r.Header.Get("Authorization") != "Bearer sim-token" {
			t.Error("missing router authentication")
		}
		switch {
		case r.URL.Path == "/api/login":
			fmt.Fprint(w, `{"success":true,"data":{"token":"sim-token","expires":300}}`)
		case r.URL.Path == "/api/modems/status":
			if router.statusFailed {
				http.Error(w, "unavailable", 503)
				return
			}
			fmt.Fprintf(w, `{"success":true,"data":[{"id":"1-1.4","imei":"123456789012345","active_sim":%q,"data_conn_state":%q,"mobile_stage":%d}]}`, router.active, router.connection, router.stage)
		case r.URL.Path == "/api/sim_cards/config":
			if router.configFailed {
				http.Error(w, "denied", 403)
				return
			}
			cards := []deviceSIMCard{{ID: "sim1", Modem: "1-1.4", Position: "1", Primary: "0"}, {ID: "sim2", Modem: "1-1.4", Position: "2", Primary: "0"}}
			cards[int(router.primary[0]-'1')].Primary = "1"
			_ = json.NewEncoder(w).Encode(map[string]any{"success": true, "data": cards})
		case r.URL.Path == "/api/modems/1-1.4/actions/switch_sim":
			if r.Method != "POST" {
				t.Error("wrong activation method")
			}
			router.switches++
			if router.activateCode == 200 && !router.delayActivation {
				if router.active == "1" {
					router.active = "2"
				} else {
					router.active = "1"
				}
			}
			w.WriteHeader(router.activateCode)
			fmt.Fprint(w, `{"success":true}`)
		case strings.HasPrefix(r.URL.Path, "/api/sim_cards/config/sim"):
			var body struct {
				Data map[string]string `json:"data"`
			}
			if err := json.NewDecoder(r.Body).Decode(&body); err != nil || r.Method != "PUT" || len(body.Data) != 1 || body.Data["primary"] != "1" {
				t.Error("invalid default SIM write")
			}
			router.defaults++
			if router.defaultCode == 200 {
				router.primary = strings.TrimPrefix(r.URL.Path, "/api/sim_cards/config/sim")
			}
			w.WriteHeader(router.defaultCode)
			fmt.Fprint(w, `{"success":true}`)
		default:
			t.Errorf("unexpected router path: %s", r.URL.Path)
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)
	a.device = newTeltonikaClient(fixtureRouterConfig{URL: srv.URL, Password: "test-password"})
	a.device.(*teltonikaClient).recordDiagnostic = a.recordDeviceDiagnostic
	return a, router
}

func TestManualSIMBothDirectionsAndDefault(t *testing.T) {
	a, router := simTestApp(t)
	ctx := context.Background()
	for _, target := range []string{"2", "1"} {
		if err := a.startSIMSwitch(ctx, target); err != nil {
			t.Fatal(err)
		}
		if a.sim.Status.SIM == target || a.sim.Target != target {
			t.Fatal("reported requested slot as active before observation")
		}
		if err := a.startSIMSwitch(ctx, target); err == nil {
			t.Fatal("accepted duplicate pending switch")
		}
		a.pollSIMStatus(ctx, time.Now())
		if a.sim.Target == "" {
			t.Fatal("confirmed before reading default back")
		}
		a.pollSIMStatus(ctx, time.Now())
		if a.sim.Target != "" || a.sim.Status.SIM != target || router.primary != target || !strings.Contains(a.sim.Message, "active and default") {
			t.Fatalf("state=%+v primary=%s", a.sim, router.primary)
		}
		if err := a.startSIMSwitch(ctx, target); err != nil {
			t.Fatal(err)
		}
	}
	if router.switches != 2 || router.defaults != 2 {
		t.Fatalf("writes: switches=%d defaults=%d", router.switches, router.defaults)
	}
}

func TestManualSIMCanLeaveFailedOrLockedSIM(t *testing.T) {
	for _, stage := range []int{1, 2, 5, 6, 7} {
		t.Run(fmt.Sprint(stage), func(t *testing.T) {
			a, router := simTestApp(t)
			router.stage, router.connection = stage, "Unknown"
			a.pollSIMStatus(context.Background(), time.Now())
			if a.sim.Status.Safe || !a.sim.Status.SwitchSafe {
				t.Fatalf("eligibility=%+v", a.sim.Status)
			}
			w := httptest.NewRecorder()
			a.simFragment(w, httptest.NewRequest("GET", "/ui/modem/sim", nil))
			if !strings.Contains(w.Body.String(), `value="2">Switch to SIM 2`) {
				t.Fatal("manual controls disabled for SIM failure")
			}
			if err := a.startSIMSwitch(context.Background(), "2"); err != nil {
				t.Fatal(err)
			}
			a.pollSIMStatus(context.Background(), time.Now())
			a.pollSIMStatus(context.Background(), time.Now())
			if router.switches != 1 || router.defaults != 1 || a.sim.Target != "" {
				t.Fatalf("switch did not complete: %+v", a.sim)
			}
		})
	}
}

func TestManualSIMRejectsBusyAndUnknownStates(t *testing.T) {
	for _, stage := range []int{0, 4, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 20, 21, 22, 23, 99} {
		t.Run(fmt.Sprint(stage), func(t *testing.T) {
			a, router := simTestApp(t)
			router.stage = stage
			if err := a.startSIMSwitch(context.Background(), "2"); err == nil {
				t.Fatalf("accepted stage %d", stage)
			}
			if router.switches != 0 || router.defaults != 0 {
				t.Fatal("wrote while modem busy or unknown")
			}
		})
	}
	for _, field := range []string{"is_busy", "data_off", "offline", "disabled", "blocked"} {
		raw := fmt.Sprintf(`{"success":true,"data":[{"id":"1-1.4","active_sim":1,"data_conn_state":"Unknown","mobile_stage":5,%q:1}]}`, field)
		status, err := parseRecoveryModemStatus([]byte(raw))
		if err != nil || status.SwitchSafe || status.Safe {
			t.Fatalf("%s: %+v %v", field, status, err)
		}
	}
}

func TestManualSIMAlreadyActiveOnlyChangesDefault(t *testing.T) {
	a, router := simTestApp(t)
	router.primary = "2"
	if err := a.startSIMSwitch(context.Background(), "1"); err != nil {
		t.Fatal(err)
	}
	a.pollSIMStatus(context.Background(), time.Now())
	if router.switches != 0 || router.defaults != 1 || a.sim.Target != "" {
		t.Fatalf("unexpected operation: %+v", a.sim)
	}
}

func TestManualSIMFailuresNeverReplay(t *testing.T) {
	for _, code := range []int{401, 403, 500} {
		t.Run(fmt.Sprint(code), func(t *testing.T) {
			a, router := simTestApp(t)
			router.activateCode = code
			err := a.startSIMSwitch(context.Background(), "2")
			var uncertain unconfirmedSIMWrite
			if err == nil || errors.As(err, &uncertain) != (code == 500) || err.Error() != a.sim.Message {
				t.Fatalf("write outcome: %v, state: %+v", err, a.sim)
			}
			for i := 0; i < 3; i++ {
				a.pollSIMStatus(context.Background(), time.Now().Add(time.Duration(i)*time.Minute))
			}
			if router.switches != 1 || router.defaults != 0 {
				t.Fatal("write replayed")
			}
			if code == 403 && !strings.Contains(a.sim.Message, "permissions") {
				t.Fatal(a.sim.Message)
			}
		})
	}
	a, router := simTestApp(t)
	router.delayActivation = true
	if err := a.startSIMSwitch(context.Background(), "2"); err != nil {
		t.Fatal(err)
	}
	a.pollSIMStatus(context.Background(), time.Now().Add(simSwitchTimeout+time.Second))
	if a.sim.Target != "" || !strings.Contains(a.sim.Message, "could not be confirmed") || a.sim.Status.SIM != "1" || router.switches != 1 {
		t.Fatalf("timeout=%+v", a.sim)
	}
}

func TestManualSIMDefaultDenied(t *testing.T) {
	a, router := simTestApp(t)
	router.defaultCode = 403
	if err := a.startSIMSwitch(context.Background(), "2"); err != nil {
		t.Fatal(err)
	}
	a.pollSIMStatus(context.Background(), time.Now())
	a.pollSIMStatus(context.Background(), time.Now())
	if router.defaults != 1 || a.sim.Status.SIM != "2" || !strings.Contains(a.sim.Message, "default setting is unconfirmed") {
		t.Fatalf("state=%+v writes=%d", a.sim, router.defaults)
	}
	a.pollSIMStatus(context.Background(), a.sim.Deadline.Add(time.Second))
	if a.sim.Target != "" || router.defaults != 1 || !strings.Contains(a.sim.Message, "http_403") || !strings.Contains(a.sim.Message, "write permission") {
		t.Fatalf("timeout lost default-setting failure: %+v writes=%d", a.sim, router.defaults)
	}
	w := httptest.NewRecorder()
	a.simFragment(w, httptest.NewRequest("GET", "/ui/modem/sim", nil))
	if !strings.Contains(w.Body.String(), "http_403") || !strings.Contains(w.Body.String(), "write permission") {
		t.Fatal(w.Body.String())
	}
	router.defaultCode = 200
	if err := a.startSIMSwitch(context.Background(), "2"); err != nil {
		t.Fatal(err)
	}
	a.pollSIMStatus(context.Background(), time.Now())
	if a.sim.Target != "" || a.sim.DefaultError != "" || strings.Contains(a.sim.Message, "http_403") || router.switches != 1 || router.defaults != 2 {
		t.Fatalf("default retry retained old error or switched again: %+v", a.sim)
	}
}

func TestManualSIMAlreadyActiveDefaultFailureSurvivesTimeout(t *testing.T) {
	for _, category := range []string{"http_500", "timeout"} {
		t.Run(category, func(t *testing.T) {
			a, router := simTestApp(t)
			router.primary, router.defaultCode = "2", 500
			transport := a.device.(*teltonikaClient).http.Transport
			if category == "timeout" {
				a.device.(*teltonikaClient).http.Transport = roundTripperFunc(func(r *http.Request) (*http.Response, error) {
					response, err := transport.RoundTrip(r)
					if r.Method == http.MethodPut && err == nil {
						response.Body.Close()
						return nil, context.DeadlineExceeded
					}
					return response, err
				})
			}
			var uncertain unconfirmedSIMWrite
			if err := a.startSIMSwitch(context.Background(), "1"); !errors.As(err, &uncertain) {
				t.Fatalf("expected unconfirmed write, got %v", err)
			}
			if !strings.Contains(a.sim.DefaultError, category) {
				t.Fatalf("default write error not retained: %+v", a.sim)
			}
			a.pollSIMStatus(context.Background(), time.Now())
			a.pollSIMStatus(context.Background(), a.sim.Deadline.Add(time.Second))
			if a.sim.Target != "" || !strings.Contains(a.sim.Message, category) || router.switches != 0 || router.defaults != 1 {
				t.Fatalf("error lost or write repeated: state=%+v switches=%d defaults=%d", a.sim, router.switches, router.defaults)
			}
			w := httptest.NewRecorder()
			a.simFragment(w, httptest.NewRequest("GET", "/ui/modem/sim", nil))
			if !strings.Contains(w.Body.String(), category) {
				t.Fatal(w.Body.String())
			}
			a.device.(*teltonikaClient).http.Transport = transport
			router.defaultCode = 200
			if err := a.startSIMSwitch(context.Background(), "1"); err != nil {
				t.Fatal(err)
			}
			a.pollSIMStatus(context.Background(), time.Now())
			if a.sim.Target != "" || a.sim.DefaultError != "" || strings.Contains(a.sim.Message, category) || router.switches != 0 || router.defaults != 2 {
				t.Fatalf("successful retry retained error or switched SIM: %+v", a.sim)
			}
		})
	}
}

func TestManualSIMLostResponseUsesObservedState(t *testing.T) {
	a, router := simTestApp(t)
	transport := a.device.(*teltonikaClient).http.Transport
	a.device.(*teltonikaClient).http.Transport = roundTripperFunc(func(r *http.Request) (*http.Response, error) {
		response, err := transport.RoundTrip(r)
		if strings.HasSuffix(r.URL.Path, "/actions/switch_sim") && err == nil {
			response.Body.Close()
			return nil, context.DeadlineExceeded
		}
		return response, err
	})
	var uncertain unconfirmedSIMWrite
	if err := a.startSIMSwitch(context.Background(), "2"); !errors.As(err, &uncertain) {
		t.Fatalf("expected unconfirmed write, got %v", err)
	}
	if !strings.Contains(a.sim.Message, "timeout") {
		t.Fatal(a.sim.Message)
	}
	a.pollSIMStatus(context.Background(), time.Now())
	a.pollSIMStatus(context.Background(), time.Now())
	if a.sim.Target != "" || a.sim.Status.SIM != "2" || router.switches != 1 || router.defaults != 1 {
		t.Fatalf("state=%+v", a.sim)
	}
}

func TestManualSIMConcurrentRequestsAndReadOnlyAccount(t *testing.T) {
	a, router := simTestApp(t)
	router.configFailed = true
	if err := a.startSIMSwitch(context.Background(), "2"); err == nil || !strings.Contains(err.Error(), "read permissions") {
		t.Fatalf("error=%v", err)
	}
	if router.switches != 0 {
		t.Fatal("write with unreadable configuration")
	}
	router.configFailed = false
	transport := a.device.(*teltonikaClient).http.Transport
	started, release, finished := make(chan struct{}), make(chan struct{}), make(chan error, 1)
	a.device.(*teltonikaClient).http.Transport = roundTripperFunc(func(r *http.Request) (*http.Response, error) {
		if strings.HasSuffix(r.URL.Path, "/actions/switch_sim") {
			close(started)
			<-release
		}
		return transport.RoundTrip(r)
	})
	go func() { finished <- a.startSIMSwitch(context.Background(), "2") }()
	select {
	case <-started:
	case <-time.After(5 * time.Second):
		close(release)
		t.Fatal("switch did not start")
	}
	err := a.startSIMSwitch(context.Background(), "2")
	close(release)
	firstErr := <-finished
	if err == nil || firstErr != nil || router.switches != 1 {
		t.Fatalf("second=%v first=%v switches=%d", err, firstErr, router.switches)
	}
}

func TestManualSIMRecoveryAndValidationGuards(t *testing.T) {
	a, router := simTestApp(t)
	ctx := context.Background()
	for _, target := range []string{"", "0", "3", "../2"} {
		if err := a.startSIMSwitch(ctx, target); err == nil {
			t.Fatalf("accepted %q", target)
		}
	}
	a.recoveryActionMu.Lock()
	err := a.startSIMSwitch(ctx, "2")
	a.recoveryActionMu.Unlock()
	if err == nil {
		t.Fatal("switch overlapped recovery")
	}
	if _, err := a.db.Exec(`INSERT INTO modem_recovery_attempts(created_at, reason, modem_id, sim) VALUES (?, 'internet_outage', '1-1.4', '1')`, dbTime(time.Now())); err != nil {
		t.Fatal(err)
	}
	if err := a.startSIMSwitch(ctx, "2"); err == nil {
		t.Fatal("switch overlapped recovery observation")
	}
	if router.switches != 0 {
		t.Fatal("unexpected write")
	}

	b, other := simTestApp(t)
	if err := b.startSIMSwitch(ctx, "2"); err != nil {
		t.Fatal(err)
	}
	if err := setSetting(ctx, b.db, recoverySettingsKey, `{"enabled":true,"cooldown_minutes":30}`); err != nil {
		t.Fatal(err)
	}
	sustainRecovery(b, time.Now(), "internet_outage")
	b.runModemRecovery(ctx, time.Now())
	last, err := latestRecoveryAttempt(ctx, b.db)
	if err != nil || last.ID != 0 || other.switches != 1 {
		t.Fatal("recovery ran during switch")
	}
}

func TestSIMCardMappingRejectsAmbiguity(t *testing.T) {
	valid := `{"success":true,"data":[{"id":"one","modem":"m","position":"1","primary":"1"},{"id":"two","modem":"m","position":"2","primary":"0"}]}`
	if _, err := parseSIMCards([]byte(valid), "m"); err != nil {
		t.Fatal(err)
	}
	for _, raw := range []string{
		strings.Replace(valid, `"position":"2"`, `"position":"1"`, 1),
		strings.Replace(valid, `"modem":"m"`, `"modem":"other"`, 1),
		strings.Replace(valid, `"id":"two"`, `"id":"../two"`, 1),
		strings.Replace(valid, `"id":"two"`, `"id":"one"`, 1),
		strings.Replace(valid, `"primary":"0"`, `"primary":"1"`, 1),
		strings.Replace(valid, `"id":"two"`, `"id":"two","esim_profile":"1"`, 1),
		`{"success":false,"data":[]}`, `{"success":true,"data":[]}`,
	} {
		if _, err := parseSIMCards([]byte(raw), "m"); err == nil {
			t.Fatalf("accepted ambiguous mapping: %s", raw)
		}
	}
}

func TestSIMRoutesAuthCSRFBasePathAndStaleStatus(t *testing.T) {
	a, router := simTestApp(t)
	a.cfg.BaseHref = "/storm/"
	result := httptest.NewRecorder()
	if err := a.startSession(result, httptest.NewRequest("POST", "/storm/login", nil)); err != nil {
		t.Fatal(err)
	}
	cookie := result.Result().Cookies()[0]
	session, _ := a.sessions.get(cookie.Value)
	h := a.routes()
	request := func(method, path, body string, authenticated bool) *httptest.ResponseRecorder {
		r := httptest.NewRequest(method, path, strings.NewReader(body))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		r.Header.Set("HX-Request", "true")
		if authenticated {
			r.AddCookie(cookie)
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w
	}
	if w := request("POST", "/storm/ui/modem/sim", "slot=2", false); w.Code != 401 {
		t.Fatal(w.Code)
	}
	if w := request("POST", "/storm/ui/modem/sim", "slot=2", true); w.Code != 403 {
		t.Fatal(w.Code)
	}
	a.pollSIMStatus(context.Background(), time.Now())
	w := request("GET", "/storm/ui/modem/sim", "", true)
	if w.Code != 200 || !strings.Contains(w.Body.String(), "Active SIM: SIM 1") || !strings.Contains(w.Body.String(), `value="2">Switch to SIM 2`) {
		t.Fatal(w.Body.String())
	}
	router.statusFailed = true
	a.pollSIMStatus(context.Background(), time.Now().Add(time.Minute))
	w = request("GET", "/storm/ui/modem/sim", "", true)
	if !strings.Contains(w.Body.String(), "Active SIM: Unknown") || !strings.Contains(w.Body.String(), `value="2" disabled>Switch to SIM 2`) {
		t.Fatal(w.Body.String())
	}
	router.statusFailed = false
	w = request("POST", "/storm/ui/modem/sim", url.Values{"slot": {"2"}, "csrf": {session.CSRF}}.Encode(), true)
	if w.Code != 200 || !strings.Contains(w.Body.String(), "Switch request accepted.") || w.Header().Get("HX-Trigger-After-Settle") != "sim-command-finished" || router.switches != 1 {
		t.Fatalf("%d %s", w.Code, w.Body.String())
	}
}
