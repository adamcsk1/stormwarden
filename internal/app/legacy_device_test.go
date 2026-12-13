package app

// Reference adapter for the pre-plugin RutOS behavior and transport fixtures.
import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptrace"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"
)

type teltonikaClient struct {
	baseURL          string
	user             string
	password         string
	http             *http.Client
	mu               sync.Mutex
	session          string
	until            time.Time
	recordDiagnostic func(deviceDiagnostic)
}

type fixtureRouterConfig struct {
	URL, User, Password string
	InsecureSkipVerify  bool
}

func newTeltonikaClient(cfg fixtureRouterConfig) *teltonikaClient {
	parsed, _ := url.Parse(cfg.URL)
	tlsCfg := &tls.Config{MinVersion: tls.VersionTLS12, InsecureSkipVerify: cfg.InsecureSkipVerify}
	if parsed != nil {
		tlsCfg.ServerName = parsed.Hostname()
	}
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.TLSClientConfig = tlsCfg
	return &teltonikaClient{
		baseURL:  strings.TrimRight(cfg.URL, "/"),
		user:     cfg.User,
		password: cfg.Password,
		http: &http.Client{
			Timeout:   deviceTimeout,
			Transport: transport,
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		},
	}
}

func (c *teltonikaClient) fetch(ctx context.Context) (ModemSample, error) {
	ctx, flush := collectDeviceDiagnostics(ctx, "poll", c.recordDiagnostic)
	defer flush()
	c.mu.Lock()
	defer c.mu.Unlock()
	if err := c.ensureSession(ctx); err != nil {
		return ModemSample{}, err
	}
	sample, err := c.readStats(ctx)
	if err != nil && isTeltonikaAuthErr(err) {
		c.session, c.until = "", time.Time{}
		if loginErr := c.ensureSession(ctx); loginErr != nil {
			return ModemSample{}, loginErr
		}
		sample, err = c.readStats(ctx)
	}
	return sample, err
}

func (c *teltonikaClient) ensureSession(ctx context.Context) error {
	if c.session != "" && time.Now().Before(c.until) {
		return nil
	}
	body, err := json.Marshal(map[string]string{"username": c.user, "password": c.password})
	if err != nil {
		return err
	}
	raw, err := c.do(ctx, http.MethodPost, "/api/login", body, false)
	if err != nil {
		return err
	}
	var login struct {
		Success bool `json:"success"`
		Data    struct {
			Token   string `json:"token"`
			Expires int    `json:"expires"`
		} `json:"data"`
		Errors []struct {
			Error string `json:"error"`
		} `json:"errors"`
	}
	if err := json.Unmarshal(raw, &login); err != nil {
		return err
	}
	if !login.Success || login.Data.Token == "" {
		if len(login.Errors) > 0 && login.Errors[0].Error != "" {
			return fmt.Errorf("teltonika login: %s", login.Errors[0].Error)
		}
		return errors.New("teltonika login did not return a token")
	}
	ttl := login.Data.Expires
	if ttl <= 0 {
		ttl = 300
	}
	c.session = login.Data.Token
	d := time.Duration(ttl) * time.Second
	if d > 30*time.Second {
		d -= 30 * time.Second
	} else {
		d /= 2
	}
	if d < time.Second {
		d = time.Second
	}
	c.until = time.Now().Add(d)
	return nil
}

func isTeltonikaAuthErr(err error) bool {
	if err == nil {
		return false
	}
	msg := err.Error()
	return strings.Contains(msg, "HTTP 401") || strings.Contains(msg, "Access denied") || strings.Contains(msg, "Invalid username")
}

func (c *teltonikaClient) readStats(ctx context.Context) (ModemSample, error) {
	raw, err := c.do(ctx, http.MethodGet, "/api/modems/status", nil, true)
	if err != nil {
		return ModemSample{}, err
	}
	var envelope struct {
		Success *bool           `json:"success"`
		Data    json.RawMessage `json:"data"`
		Errors  []struct {
			Error string `json:"error"`
		} `json:"errors"`
	}
	if err := json.Unmarshal(raw, &envelope); err != nil {
		return ModemSample{}, err
	}
	if envelope.Success != nil && !*envelope.Success {
		if len(envelope.Errors) > 0 && envelope.Errors[0].Error != "" {
			return ModemSample{}, fmt.Errorf("teltonika api: %s", envelope.Errors[0].Error)
		}
		return ModemSample{}, errors.New("teltonika modem stats unavailable")
	}
	var data any
	if err := json.Unmarshal(envelope.Data, &data); err != nil {
		return ModemSample{}, err
	}
	if sample, ok := firstRadioSample(data); ok {
		return sample, nil
	}
	return ModemSample{}, errors.New("teltonika response had no radio metrics")
}

func firstRadioSample(data any) (ModemSample, bool) {
	switch value := data.(type) {
	case []any:
		for _, item := range value {
			if sample, ok := firstRadioSample(item); ok {
				return sample, true
			}
		}
	case map[string]any:
		if success, ok := value["success"].(bool); ok && !success {
			return ModemSample{}, false
		}
		if inner, ok := value["data"]; ok {
			return firstRadioSample(inner)
		}
		sample := parseModemStats(value)
		return sample, sample.hasRadio()
	}
	return ModemSample{}, false
}

func (c *teltonikaClient) do(ctx context.Context, method, path string, body []byte, auth bool) (raw []byte, err error) {
	operation := "stats"
	if path == "/api/login" {
		operation = "login"
	} else if strings.HasSuffix(path, "/actions/restart_connection") {
		operation = "restart_connection"
	} else if strings.HasSuffix(path, "/actions/switch_sim") {
		operation = "switch_sim"
	} else if strings.HasPrefix(path, "/api/sim_cards/config") {
		operation = "sim_config"
	}
	ctx, finish := traceTeltonika(ctx, operation)
	status := 0
	defer func() {
		d := finish(status, err)
		if attempt, ok := ctx.Value(deviceAttemptKey{}).(*deviceAttempt); ok {
			attempt.records = append(attempt.records, d)
		} else if c.recordDiagnostic != nil {
			c.recordDiagnostic(d)
		}
	}()
	var rdr io.Reader
	if body != nil {
		rdr = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.baseURL+path, rdr)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	if auth {
		req.Header.Set("Authorization", "Bearer "+c.session)
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	status = resp.StatusCode
	raw, err = io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		return nil, deviceHTTPError(resp.StatusCode)
	}
	return raw, nil
}

func parseModemStats(v any) ModemSample {
	s := ModemSample{
		RSSI:        findFloat(v, "rssi"),
		RSRP:        findFloat(v, "rsrp"),
		RSRQ:        findFloat(v, "rsrq"),
		SINR:        findFloat(v, "sinr"),
		RSCP:        findFloat(v, "rscp"),
		EcIo:        findFloat(v, "ecio", "ec/io", "ec_io"),
		Operator:    findString(v, "operator", "oper", "opern"),
		NetworkType: findString(v, "conntype", "conn_type", "nettype", "network", "mode", "nw"),
		Band:        cellField(v, "band", "lte_band", "nr_band"),
		CellID:      cellField(v, "cell_id", "cellid", "cid"),
		TAC:         cellField(v, "tac"),
		MCC:         cellField(v, "mcc"),
		MNC:         cellField(v, "mnc"),
	}
	walkJSON(v, 0, func(key string, value any, _ int) bool {
		if !strings.EqualFold(key, "cell_info") {
			return true
		}
		cells, ok := value.([]any)
		if !ok {
			return true
		}
		for _, cell := range cells {
			if earfcn := cellField(cell, "earfcn"); validRadioChannel(earfcn, 0, 262143) && s.EARFCN == "" {
				s.EARFCN, s.LTEPCI = earfcn, cellField(cell, "pcid", "pci")
			}
			if nrARFCN := cellField(cell, "nr-arfcn", "nr_arfcn"); validRadioChannel(nrARFCN, 1, 3279165) && s.NRARFCN == "" {
				s.NRARFCN, s.NRPCI = nrARFCN, cellField(cell, "pcid", "pci")
			}
			if s.CellID == "" {
				s.CellID = cellField(cell, "cellid", "cell_id")
			}
			if s.TAC == "" {
				s.TAC = cellField(cell, "tac")
			}
			if s.MCC == "" {
				s.MCC = cellField(cell, "mcc")
			}
			if s.MNC == "" {
				s.MNC = cellField(cell, "mnc")
			}
		}
		return false
	})
	if s.EARFCN == "" {
		s.EARFCN = cellField(v, "earfcn")
	}
	if s.NRARFCN == "" {
		s.NRARFCN = cellField(v, "nr-arfcn", "nr_arfcn")
	}
	if s.LTEPCI == "" && s.NRPCI == "" && s.NRARFCN == "" {
		s.LTEPCI = cellField(v, "pcid", "pci")
	}
	if n := findFloat(v, "ca_count", "scc_count", "ca"); n != nil && *n >= 1 && *n <= 16 {
		s.CACount = int(*n)
	}
	s.CABands = joinCABands(v)
	if s.CACount == 0 && s.CABands != "" {
		s.CACount = 1 + strings.Count(s.CABands, "+")
	}
	s.Message = s.evidenceLine()
	return s
}

func cellField(v any, names ...string) string {
	value := findString(v, names...)
	if strings.EqualFold(value, "N/A") {
		return ""
	}
	return value
}

func joinCABands(v any) string {
	bands := []string{cellField(v, "band", "lte_band", "nr_band")}
	if s := findString(v, "ca_bands", "scc_bands"); s != "" {
		bands = append(bands, strings.FieldsFunc(s, func(r rune) bool { return r == ',' || r == '+' })...)
	}
	walkJSON(v, 0, func(key string, val any, depth int) bool {
		lk := strings.ToLower(key)
		if lk == "nr_band" || lk == "lte_band" {
			if band, ok := val.(string); ok && band != "" {
				bands = append(bands, band)
			}
		}
		if lk != "scc" && lk != "ca" && lk != "carriers" && lk != "ca_signal" && lk != "cell_info" {
			return true
		}
		switch items := val.(type) {
		case []any:
			for _, item := range items {
				if b := findString(item, "band", "lte_band", "nr_band"); b != "" {
					bands = append(bands, b)
				}
			}
		}
		return true
	})
	available := bands[:0]
	for _, band := range bands {
		band = strings.TrimSpace(band)
		if band != "" && !strings.EqualFold(band, "N/A") {
			available = append(available, band)
		}
	}
	return strings.Join(uniqueStrings(available), "+")
}

func uniqueStrings(in []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, v := range in {
		if v == "" || seen[v] {
			continue
		}
		seen[v] = true
		out = append(out, v)
	}
	return out
}

func findFloat(v any, names ...string) *float64 {
	want := map[string]bool{}
	for _, n := range names {
		want[strings.ToLower(n)] = true
	}
	bestDepth := 99
	var found *float64
	walkJSON(v, 0, func(key string, val any, depth int) bool {
		if !want[strings.ToLower(key)] || depth >= bestDepth {
			return true
		}
		if n, ok := asFloat(val); ok {
			n := n
			found = &n
			bestDepth = depth
		}
		return true
	})
	return found
}

func findString(v any, names ...string) string {
	priority := map[string]int{}
	for index, name := range names {
		priority[strings.ToLower(name)] = index
	}
	bestDepth, bestPriority, found := 99, len(names), ""
	walkJSON(v, 0, func(key string, val any, depth int) bool {
		index, ok := priority[strings.ToLower(key)]
		if !ok || depth > bestDepth || (depth == bestDepth && index >= bestPriority) {
			return true
		}
		switch t := val.(type) {
		case string:
			s := strings.TrimSpace(t)
			if s != "" {
				found, bestDepth, bestPriority = s, depth, index
			}
		case float64:
			found, bestDepth, bestPriority = strconv.FormatFloat(t, 'f', -1, 64), depth, index
		}
		return true
	})
	return found
}

func asFloat(v any) (float64, bool) {
	switch t := v.(type) {
	case float64:
		return t, true
	case json.Number:
		n, err := t.Float64()
		return n, err == nil
	case string:
		s := strings.TrimSpace(t)
		s = strings.TrimSuffix(s, "dBm")
		s = strings.TrimSuffix(s, "dB")
		s = strings.TrimSpace(s)
		n, err := strconv.ParseFloat(s, 64)
		return n, err == nil
	case int:
		return float64(t), true
	default:
		return 0, false
	}
}

func walkJSON(v any, depth int, fn func(key string, val any, depth int) bool) bool {
	switch t := v.(type) {
	case map[string]any:
		for key, val := range t {
			if !fn(key, val, depth) {
				return false
			}
			if !walkJSON(val, depth+1, fn) {
				return false
			}
		}
	case []any:
		for _, val := range t {
			if !walkJSON(val, depth+1, fn) {
				return false
			}
		}
	}
	return true
}

// Match both physical slots on one modem; never guess with eSIMs or duplicate profiles.
func parseSIMCards(raw []byte, modem string) ([2]deviceSIMCard, error) {
	var envelope struct {
		Success bool            `json:"success"`
		Data    []deviceSIMCard `json:"data"`
	}
	var cards [2]deviceSIMCard
	if err := json.Unmarshal(raw, &envelope); err != nil {
		return cards, errors.New("invalid SIM configuration")
	}
	if !envelope.Success {
		return cards, errors.New("SIM configuration rejected")
	}
	for _, card := range envelope.Data {
		if card.Modem != modem {
			continue
		}
		if (card.Position != "1" && card.Position != "2") || card.ESIMProfile != "" || !validRecoveryModemID(card.ID) || (card.Primary != "0" && card.Primary != "1") {
			return cards, errors.New("unsupported SIM configuration")
		}
		i := int(card.Position[0] - '1')
		if cards[i].ID != "" {
			return cards, errors.New("ambiguous SIM configuration")
		}
		cards[i] = card
	}
	if cards[0].ID == "" || cards[1].ID == "" || cards[0].ID == cards[1].ID || cards[0].Primary == cards[1].Primary {
		return cards, errors.New("expected two physical SIM slots and one default")
	}
	return cards, nil
}

func (c *teltonikaClient) simCards(ctx context.Context, modem string) ([2]deviceSIMCard, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if err := c.ensureSession(ctx); err != nil {
		return [2]deviceSIMCard{}, err
	}
	raw, err := c.do(ctx, http.MethodGet, "/api/sim_cards/config", nil, true)
	if isTeltonikaAuthErr(err) {
		c.session = ""
		if err = c.ensureSession(ctx); err == nil {
			raw, err = c.do(ctx, http.MethodGet, "/api/sim_cards/config", nil, true)
		}
	}
	if err != nil {
		return [2]deviceSIMCard{}, err
	}
	return parseSIMCards(raw, modem)
}

// Activation cycles the two physical slots; setting the default is a separate write.
func (c *teltonikaClient) selectSIM(ctx context.Context, card deviceSIMCard, activate bool) error {
	if !validRecoveryModemID(card.ID) || !validRecoveryModemID(card.Modem) || (card.Position != "1" && card.Position != "2") {
		return errors.New("invalid SIM target")
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if err := c.ensureSession(ctx); err != nil {
		return err
	}
	method, path, body := http.MethodPut, "/api/sim_cards/config/"+url.PathEscape(card.ID), []byte(`{"data":{"primary":"1"}}`)
	if activate {
		method, path, body = http.MethodPost, "/api/modems/"+url.PathEscape(card.Modem)+"/actions/switch_sim", nil
	}
	// Never replay a write, including after authentication or transport errors.
	raw, err := c.do(ctx, method, path, body, true)
	if err != nil {
		return err
	}
	var result struct {
		Success bool `json:"success"`
	}
	if err := json.Unmarshal(raw, &result); err != nil {
		return errors.New("invalid SIM switch response")
	}
	if !result.Success {
		return errors.New("SIM switch rejected")
	}
	return nil
}

// Status may be a bulk envelope. Never pick an arbitrary modem to restart.
func parseRecoveryModemStatus(raw []byte) (recoveryModemStatus, error) {
	var envelope struct {
		Success *bool `json:"success"`
		Data    any   `json:"data"`
	}
	if err := json.Unmarshal(raw, &envelope); err != nil {
		return recoveryModemStatus{}, err
	}
	if envelope.Success == nil || !*envelope.Success {
		return recoveryModemStatus{}, errors.New("modem status rejected")
	}
	var modems []map[string]any
	incomplete := false
	var visit func(any)
	visit = func(v any) {
		switch v := v.(type) {
		case []any:
			for _, child := range v {
				visit(child)
			}
		case map[string]any:
			if value, exists := v["success"]; exists {
				if success, ok := value.(bool); !ok || !success {
					incomplete = true
					return
				}
			}
			if data, ok := v["data"]; ok {
				visit(data)
				return
			}
			if _, ok := v["id"]; ok {
				modems = append(modems, v)
			} else {
				for _, key := range []string{"active_sim", "data_conn_state", "conntype", "rssi", "rsrp"} {
					if _, exists := v[key]; exists {
						incomplete = true
					}
				}
			}
		}
	}
	visit(envelope.Data)
	if incomplete || len(modems) != 1 {
		return recoveryModemStatus{}, errors.New("recovery requires exactly one modem")
	}
	m := modems[0]
	id, _ := m["id"].(string)
	if !validRecoveryModemID(id) {
		return recoveryModemStatus{}, errors.New("invalid modem ID")
	}
	s := recoveryModemStatus{ID: id}
	if sim, ok := asFloat(m["active_sim"]); ok && (sim == 1 || sim == 2) {
		s.SIM = strconv.Itoa(int(sim))
	}
	network := parseModemStats(m).CarrierNetwork()
	s.FiveG, s.Fallback = network == "5G NR", network == "LTE"
	state, _ := m["data_conn_state"].(string)
	s.Connected = state == "Connected"
	s.Safe = s.SIM != "" && (state == "Connected" || state == "Disconnected")
	s.SwitchSafe = s.Safe
	if stage, exists := m["mobile_stage"]; exists {
		n, ok := asFloat(stage)
		if !ok || (n != 3 && n != 19) {
			s.Safe = false
			s.SwitchSafe = false
		}
		// A failed, absent, or locked SIM can be switched away from, but not restarted.
		if ok && (n == 1 || n == 2 || n == 5 || n == 6 || n == 7) {
			s.SwitchSafe = s.SIM != "" && (state == "Connected" || state == "Disconnected" || state == "Unknown")
		}
	}
	for _, key := range []string{"is_busy", "data_off", "offline", "disabled", "blocked"} {
		if value, exists := m[key]; exists && !recoveryFalse(value) {
			s.Safe, s.SwitchSafe = false, false
		}
	}
	return s, nil
}

func recoveryFalse(v any) bool {
	switch v := v.(type) {
	case bool:
		return !v
	case float64:
		return v == 0
	case string:
		return v == "0" || v == "false"
	}
	return false
}

func (c *teltonikaClient) recoveryStatus(ctx context.Context) (recoveryModemStatus, error) {
	ctx, flush := collectDeviceDiagnostics(ctx, "recovery", c.recordDiagnostic)
	defer flush()
	c.mu.Lock()
	defer c.mu.Unlock()
	if err := c.ensureSession(ctx); err != nil {
		return recoveryModemStatus{}, err
	}
	raw, err := c.do(ctx, http.MethodGet, "/api/modems/status", nil, true)
	if isTeltonikaAuthErr(err) {
		c.session = ""
		if err = c.ensureSession(ctx); err == nil {
			raw, err = c.do(ctx, http.MethodGet, "/api/modems/status", nil, true)
		}
	}
	if err != nil {
		return recoveryModemStatus{}, err
	}
	return parseRecoveryModemStatus(raw)
}

func (c *teltonikaClient) restartConnection(ctx context.Context, id string) error {
	if !validRecoveryModemID(id) {
		return errors.New("invalid modem ID")
	}
	ctx, flush := collectDeviceDiagnostics(ctx, "recovery", c.recordDiagnostic)
	defer flush()
	c.mu.Lock()
	defer c.mu.Unlock()
	if err := c.ensureSession(ctx); err != nil {
		return err
	}
	// Never replay a write: a timeout may mean the command already ran.
	raw, err := c.do(ctx, http.MethodPost, "/api/modems/"+url.PathEscape(id)+"/actions/restart_connection", nil, true)
	if err != nil {
		return err
	}
	var result struct {
		Success bool `json:"success"`
	}
	if err := json.Unmarshal(raw, &result); err != nil {
		return err
	}
	if !result.Success {
		return errors.New("restart connection rejected")
	}
	return nil
}

// Trace callbacks may run concurrently, including after Do returns.
func traceTeltonika(ctx context.Context, operation string) (context.Context, func(int, error) deviceDiagnostic) {
	start := time.Now()
	d := deviceDiagnostic{CreatedAt: start.UTC(), Operation: operation, Stage: "connection", TimeoutMS: float64(deviceTimeout.Milliseconds())}
	if attempt, ok := ctx.Value(deviceAttemptKey{}).(*deviceAttempt); ok {
		d.Trigger, d.LockWaitMS = attempt.trigger, float64(attempt.lockWait)/float64(time.Millisecond)
	}
	if deadline, ok := ctx.Deadline(); ok {
		d.TimeoutMS = min(d.TimeoutMS, max(0, float64(time.Until(deadline))/float64(time.Millisecond)))
	}
	var mu sync.Mutex
	var tcpStart, tlsStart time.Time
	set := func(f func()) { mu.Lock(); defer mu.Unlock(); f() }
	duration := func(start time.Time) *float64 { v := float64(time.Since(start)) / float64(time.Millisecond); return &v }
	trace := &httptrace.ClientTrace{
		DNSStart:          func(httptrace.DNSStartInfo) { set(func() { d.Stage = "dns" }) },
		ConnectStart:      func(_, _ string) { set(func() { d.Stage = "tcp_connect"; tcpStart = time.Now() }) },
		ConnectDone:       func(_, _ string, _ error) { set(func() { d.TCPMS = duration(tcpStart) }) },
		TLSHandshakeStart: func() { set(func() { d.Stage = "tls_handshake"; tlsStart = time.Now() }) },
		TLSHandshakeDone:  func(_ tls.ConnectionState, _ error) { set(func() { d.TLSMS = duration(tlsStart) }) },
		GotConn:           func(info httptrace.GotConnInfo) { set(func() { d.Reused = &info.Reused; d.Stage = "write_request" }) },
		WroteRequest: func(info httptrace.WroteRequestInfo) {
			set(func() {
				if info.Err == nil {
					d.Stage = "response_headers"
				}
			})
		},
		GotFirstResponseByte: func() { set(func() { d.FirstByteMS = duration(start) }) },
	}
	return httptrace.WithClientTrace(ctx, trace), func(status int, err error) deviceDiagnostic {
		mu.Lock()
		defer mu.Unlock()
		result := d
		result.Status, result.Result = status, deviceErrorCategory(err)
		result.ElapsedMS = float64(time.Since(start)) / float64(time.Millisecond)
		if status != 0 {
			result.Stage = "response_body"
		}
		var httpErr deviceHTTPError
		if errors.As(err, &httpErr) {
			result.Result = "http_error"
			result.Stage = "complete"
		}
		if err == nil {
			result.Stage = "complete"
		}
		return result
	}
}
