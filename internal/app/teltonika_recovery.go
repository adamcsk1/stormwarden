package app

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"strconv"
	"strings"
)

type recoveryModemStatus struct {
	ID, SIM                          string
	Safe, Connected, FiveG, Fallback bool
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
	connectionType, _ := m["conntype"].(string)
	network := strings.ToUpper(strings.TrimSpace(connectionType))
	s.FiveG = strings.HasPrefix(network, "5G")
	for _, prefix := range []string{"4G", "LTE", "3G", "UMTS", "WCDMA", "HSPA", "2G", "GSM", "EDGE", "GPRS"} {
		if strings.HasPrefix(network, prefix) {
			s.Fallback = true
		}
	}
	// Missing NR readings during NSA idle are not proof of a downgrade.
	if s.Fallback && parseModemStats(m).NRARFCN != "" {
		s.Fallback = false
	}
	state, _ := m["data_conn_state"].(string)
	s.Connected = state == "Connected"
	s.Safe = s.SIM != "" && (state == "Connected" || state == "Disconnected")
	for _, key := range []string{"is_busy", "data_off", "offline", "disabled", "blocked"} {
		if value, exists := m[key]; exists && !recoveryFalse(value) {
			s.Safe = false
		}
	}
	if stage, exists := m["mobile_stage"]; exists {
		n, ok := asFloat(stage)
		if !ok || (n != 3 && n != 19) {
			s.Safe = false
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

func validRecoveryModemID(id string) bool {
	if id == "" || len(id) > 64 || id == "." || id == ".." {
		return false
	}
	for _, r := range id {
		if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '-' || r == '_' || r == '.') {
			return false
		}
	}
	return true
}

func (c *teltonikaClient) recoveryStatus(ctx context.Context) (recoveryModemStatus, error) {
	ctx, flush := collectTeltonikaDiagnostics(ctx, "recovery", c.recordDiagnostic)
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
	ctx, flush := collectTeltonikaDiagnostics(ctx, "recovery", c.recordDiagnostic)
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
