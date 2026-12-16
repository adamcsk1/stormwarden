package app

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"time"
)

const simSwitchTimeout = 3 * time.Minute

type simSwitchState struct {
	EventID                int64
	Status                 recoveryModemStatus
	CheckedAt, AttemptedAt time.Time
	Target, ModemID        string
	Deadline               time.Time
	DefaultAttempted       bool
	DefaultError           string
	Message, Error         string
}

func (a *App) simStatusLoop(ctx context.Context) {
	if !a.supportsDevice("read_modem_state") {
		return
	}
	a.pollSIMStatus(ctx, time.Now())
	ticker := time.NewTicker(5 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case now := <-ticker.C:
			a.pollSIMStatus(ctx, now)
		}
	}
}

func (a *App) pollSIMStatus(ctx context.Context, now time.Time) {
	if !a.supportsDevice("read_modem_state") || ctx.Err() != nil {
		return
	}
	ctx, flush := collectDeviceDiagnostics(ctx, "sim_status", a.recordDeviceDiagnostic)
	defer flush()
	root := a.historyOwner()
	generation := root.historyGeneration.Load()
	var observedAt time.Time
	var detail *radioDetail
	defer func() {
		if detail != nil {
			root.recordRadioDetail(ctx, generation, a.deviceID(), observedAt, detail)
		}
	}()
	if !a.recoveryActionMu.TryLock() {
		return
	}
	defer a.recoveryActionMu.Unlock()
	a.simMu.Lock()
	s := a.sim
	a.simMu.Unlock()
	pending, lookupErr := a.pendingSIM(ctx)
	if lookupErr != nil {
		a.logger.Error("SIM operation lookup failed")
		return
	}
	if pending.ID != 0 && s.Target == "" && (pending.Kind == "Manual" || pending.Kind == "Manual default") {
		s.Target, s.ModemID, s.EventID = pending.Target, pending.Modem, pending.ID
		s.Deadline = time.Unix(pending.Started, 0).Add(simSwitchTimeout)
		s.DefaultAttempted = true // After restart, observe without replaying writes.
	}
	if pending.ID == 0 && s.Target == "" && now.Sub(s.AttemptedAt) < 30*time.Second {
		return
	}
	readCtx, cancel := context.WithTimeout(ctx, 3*deviceTimeout)
	defer cancel()
	status, err := a.readModemStatus(readCtx, now)
	s.AttemptedAt = now
	if err != nil {
		s.Error = "SIM status unavailable: " + deviceErrorCategory(err)
	} else {
		observedAt = status.observedAt
		detail, status.detail = status.detail, nil
		if detail == nil && root.cfg.Diagnostics.WANSource == a.deviceID() {
			// A successful status read without diagnostics breaks the counter baseline.
			detail = &radioDetail{}
		}
		s.Status, s.CheckedAt, s.Error = status, now, ""
	}
	if s.Target != "" {
		confirmed := false
		if err == nil && status.ID == s.ModemID && status.SIM == s.Target {
			cards, configErr := a.device.simCards(readCtx, status.ID)
			confirmed = configErr == nil && cards[int(s.Target[0]-'1')].Primary == "1"
			if configErr == nil && !confirmed && !s.DefaultAttempted && status.SwitchSafe && now.Before(s.Deadline) {
				s.DefaultAttempted = true
				writeErr := a.device.selectSIM(readCtx, cards[int(s.Target[0]-'1')], false)
				s.Message = "SIM " + s.Target + " is active; verifying the default SIM setting."
				if writeErr != nil {
					s.DefaultError = "The default setting is unconfirmed: " + deviceErrorCategory(writeErr) + ". Check SIM configuration write permission on the router."
					s.Message = "SIM " + s.Target + " was observed active. " + s.DefaultError
				}
			}
		}
		if confirmed {
			s.Message = "Last switch confirmed: SIM " + s.Target + " was active and default."
			s.DefaultError = ""
			s.Target = ""
		} else if !now.Before(s.Deadline) {
			s.Message = "Switch to SIM " + s.Target + " could not be confirmed. Check the router before retrying; the default may have changed."
			if s.DefaultError != "" {
				s.Message = "Switch to SIM " + s.Target + " was not fully confirmed. " + s.DefaultError
			}
			s.Target = ""
		}
		if s.Target == "" {
			if s.EventID != 0 {
				outcome := "unconfirmed"
				if confirmed {
					outcome = "active_default_confirmed"
				}
				if err := a.finishSIM(ctx, s.EventID, outcome, s.Message, now); err != nil {
					a.logger.Error("SIM result save failed")
					return
				}
				s.EventID = 0
			}
			a.recoveryMu.Lock()
			a.recovery = recoveryMonitor{}
			a.recoveryMu.Unlock()
		}
	} else if a.canFailover() {
		if autoErr := a.automaticSIM(readCtx, time.Now(), status, err == nil, pending); autoErr != nil {
			a.logger.Warn("SIM failover observation or command unavailable")
		}
	}
	a.simMu.Lock()
	a.sim = s
	a.simMu.Unlock()
}

var errSIMNotReady = errors.New("Modem is busy or its SIM state is unknown. Retry when ready.")

// The write may have reached the router; observation continues without retrying it.
type unconfirmedSIMWrite string

func (e unconfirmedSIMWrite) Error() string { return string(e) }

func (a *App) startSIMSwitch(ctx context.Context, target string) error {
	if target != "1" && target != "2" {
		return errors.New("Choose SIM 1 or SIM 2.")
	}
	if !a.supportsDevice("read_modem_state", "read_sim_state", "set_default_sim") {
		return errors.New("SIM switching is not configured.")
	}
	ctx, flush := collectDeviceDiagnostics(ctx, "manual_sim", a.recordDeviceDiagnostic)
	defer flush()
	if !a.recoveryActionMu.TryLock() {
		return errors.New("A modem operation is already running. Retry shortly.")
	}
	defer a.recoveryActionMu.Unlock()
	a.simMu.Lock()
	pending := a.sim.Target != ""
	a.simMu.Unlock()
	if pending {
		return errors.New("A SIM switch is already being verified.")
	}
	if event, err := a.pendingSIM(ctx); err != nil || event.ID != 0 {
		return errors.New("Waiting for SIM switch verification.")
	}
	last, err := latestRecoveryAttempt(ctx, a.db, a.deviceID())
	if err != nil {
		return errors.New("Recovery state unavailable; switching is blocked.")
	}
	if last.ID != 0 && last.Outcome == "" {
		return errors.New("Waiting for the previous modem recovery to finish.")
	}
	ctx, cancel := context.WithTimeout(ctx, 4*deviceTimeout)
	defer cancel()
	status, err := a.readModemStatus(ctx, time.Now())
	if err != nil {
		return fmt.Errorf("Cannot check the active SIM: %s.", deviceErrorCategory(err))
	}
	a.simMu.Lock()
	a.sim.Status, a.sim.CheckedAt, a.sim.AttemptedAt, a.sim.Error = status, time.Now(), time.Now(), ""
	a.simMu.Unlock()
	if !status.SwitchSafe {
		return errSIMNotReady
	}
	if status.SIM != target && !a.supportsDevice("activate_sim") {
		return errors.New("This device can only set the active SIM as default.")
	}
	cards, err := a.device.simCards(ctx, status.ID)
	if err != nil {
		return fmt.Errorf("Cannot read both SIM configurations: %s. Check router API read permissions.", deviceErrorCategory(err))
	}
	card := cards[int(target[0]-'1')]
	if status.SIM == target && card.Primary == "1" {
		a.simMu.Lock()
		a.sim.Message = "Last check: SIM " + target + " was already active and default."
		a.sim.DefaultError = ""
		a.simMu.Unlock()
		return nil
	}
	// Recheck after configuration lookup, especially before the non-idempotent cycle action.
	current, err := a.readModemStatus(ctx, time.Now())
	if err != nil || !current.SwitchSafe || current.ID != status.ID || current.SIM != status.SIM {
		return errors.New("Modem state changed during the check. Refresh and retry.")
	}
	if ctx.Err() != nil {
		return errors.New("SIM check expired before the switch could start. Retry.")
	}
	kind := "Manual"
	if status.SIM == target {
		kind = "Manual default"
	}
	id, err := a.beginSIM(ctx, status, target, kind, "Operator requested active and default SIM", 0, time.Now())
	if err != nil {
		return errors.New("Could not record SIM switch; no command sent.")
	}
	a.simMu.Lock()
	a.sim.EventID = id
	a.sim.Target, a.sim.ModemID = target, status.ID
	a.sim.Deadline = time.Now().Add(simSwitchTimeout)
	a.sim.DefaultAttempted = status.SIM == target
	a.sim.DefaultError = ""
	a.sim.Message = "Switching to SIM " + target + "; waiting for the router to confirm active and default SIM."
	a.simMu.Unlock()
	a.recoveryMu.Lock()
	a.recovery = recoveryMonitor{}
	a.recoveryMu.Unlock()
	// Once started, finish this bounded request even if the browser disconnects.
	writeCtx, writeCancel := context.WithTimeout(context.WithoutCancel(ctx), deviceTimeout)
	err = a.device.selectSIM(writeCtx, card, status.SIM != target)
	writeCancel()
	if err != nil {
		a.simMu.Lock()
		defer a.simMu.Unlock()
		var httpErr deviceHTTPError
		if errors.As(err, &httpErr) && (httpErr == 401 || httpErr == 403) {
			a.sim.Target = ""
			a.sim.Message = "Switch denied. Router credentials need SIM configuration write and modem switch action permissions."
			if a.sim.DefaultAttempted {
				a.sim.Message = "SIM " + target + " was observed active. Default SIM write denied. Check router write permissions."
			}
			if saveErr := a.finishSIM(context.WithoutCancel(ctx), id, "denied", a.sim.Message, time.Now()); saveErr != nil {
				return saveErr
			}
			return errors.New(a.sim.Message)
		}
		a.sim.Message = "Switch request unconfirmed: " + deviceErrorCategory(err) + ". Checking router status; the command will not be repeated."
		if a.sim.DefaultAttempted {
			a.sim.DefaultError = "The default setting is unconfirmed: " + deviceErrorCategory(err) + ". Check SIM configuration write permission on the router."
			a.sim.Message = "SIM " + target + " was observed active. " + a.sim.DefaultError
		}
		return unconfirmedSIMWrite(a.sim.Message)
	}
	return nil
}

func (a *App) replaceLegacySIMPanel(w http.ResponseWriter, r *http.Request) bool {
	target := r.Header.Get("X-Panel-Target")
	if r.Header.Get("HX-Target") != "" {
		w.Header().Set("HX-Refresh", "true")
	} else if target != "sim-control" && target != "sim-status" {
		return false
	}
	w.Header().Set("X-Panel-Reload", "true")
	a.render(w, "sim-reload.html", nil)
	return true
}

func (a *App) switchSIM(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, 1024)
	if err := r.ParseForm(); err != nil || !a.validCSRF(r) {
		http.Error(w, "invalid request", http.StatusForbidden)
		return
	}
	if a.replaceLegacySIMPanel(w, r) {
		return
	}
	err := a.startSIMSwitch(r.Context(), r.FormValue("slot"))
	var uncertain unconfirmedSIMWrite
	verifying := errors.As(err, &uncertain)
	if r.Header.Get("X-Panel-Request") != "true" {
		if err != nil && !verifying {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		http.Redirect(w, r, a.withBase("/diagnostics#mobile-radio"), http.StatusSeeOther)
		return
	}
	w.Header().Set("X-Panel-Event", "sim-command-finished")
	a.render(w, "sim-command.html", map[string]any{
		"ActionError": err, "ClearWhenReady": verifying || errors.Is(err, errSIMNotReady),
		"Verifying": verifying,
	})
}

func (a *App) simFragment(w http.ResponseWriter, r *http.Request) {
	if a.replaceLegacySIMPanel(w, r) {
		return
	}
	a.simMu.Lock()
	s := a.sim
	a.simMu.Unlock()
	fresh := s.Error == "" && !s.CheckedAt.IsZero() && time.Since(s.CheckedAt) <= time.Minute
	pending, err := a.pendingSIM(r.Context())
	if pending.ID != 0 && pending.Kind != "Manual" && pending.Kind != "Manual default" {
		s.Message = pending.Kind + ": verifying switch to SIM " + pending.Target + "."
	}
	a.render(w, "sim.html", map[string]any{
		"Configured": a.device != nil, "State": s, "Compact": r.URL.Query().Get("compact") == "1",
		"Fresh": fresh, "CanSwitch": a.supportsDevice("read_sim_state", "set_default_sim") && fresh && s.Status.SwitchSafe && s.Target == "" && err == nil && pending.ID == 0,
		"Slots": [2]string{"1", "2"},
	})
}

type deviceSIMCard struct {
	ID          string `json:"id"`
	Modem       string `json:"modem"`
	Position    string `json:"position"`
	Primary     string `json:"primary"`
	ESIMProfile string `json:"esim_profile"`
}
