package app

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"time"
)

const simSwitchTimeout = 3 * time.Minute

// shortcut: pending operations are in memory; persist intent if switches must survive app restarts.
type simSwitchState struct {
	Status                 recoveryModemStatus
	CheckedAt, AttemptedAt time.Time
	Target, ModemID        string
	Deadline               time.Time
	DefaultAttempted       bool
	DefaultError           string
	Message, Error         string
}

func (a *App) simStatusLoop(ctx context.Context) {
	if a.teltonika == nil {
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
	if a.teltonika == nil || ctx.Err() != nil {
		return
	}
	ctx, flush := collectTeltonikaDiagnostics(ctx, "sim_status", a.teltonika.recordDiagnostic)
	defer flush()
	if !a.recoveryActionMu.TryLock() {
		return
	}
	defer a.recoveryActionMu.Unlock()
	a.simMu.Lock()
	s := a.sim
	a.simMu.Unlock()
	if s.Target == "" && now.Sub(s.AttemptedAt) < 30*time.Second {
		return
	}
	readCtx, cancel := context.WithTimeout(ctx, 3*teltonikaHTTPTimeout)
	defer cancel()
	status, err := a.teltonika.recoveryStatus(readCtx)
	s.AttemptedAt = now
	if err != nil {
		s.Error = "SIM status unavailable: " + teltonikaErrorCategory(err)
	} else {
		s.Status, s.CheckedAt, s.Error = status, now, ""
	}
	if s.Target != "" {
		confirmed := false
		if err == nil && status.ID == s.ModemID && status.SIM == s.Target {
			cards, configErr := a.teltonika.simCards(readCtx, status.ID)
			confirmed = configErr == nil && cards[int(s.Target[0]-'1')].Primary == "1"
			if configErr == nil && !confirmed && !s.DefaultAttempted && status.SwitchSafe && now.Before(s.Deadline) {
				s.DefaultAttempted = true
				writeErr := a.teltonika.selectSIM(readCtx, cards[int(s.Target[0]-'1')], false)
				s.Message = "SIM " + s.Target + " is active; verifying the default SIM setting."
				if writeErr != nil {
					s.DefaultError = "The default setting is unconfirmed: " + teltonikaErrorCategory(writeErr) + ". Check SIM configuration write permission on the router."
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
			a.recoveryMu.Lock()
			a.recovery = recoveryMonitor{}
			a.recoveryMu.Unlock()
		}
	}
	a.simMu.Lock()
	a.sim = s
	a.simMu.Unlock()
}

var errSIMNotReady = errors.New("Modem is busy or its SIM state is unknown. Retry when ready.")

func (a *App) startSIMSwitch(ctx context.Context, target string) error {
	if target != "1" && target != "2" {
		return errors.New("Choose SIM 1 or SIM 2.")
	}
	if a.teltonika == nil {
		return errors.New("Teltonika is not configured.")
	}
	ctx, flush := collectTeltonikaDiagnostics(ctx, "manual_sim", a.teltonika.recordDiagnostic)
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
	last, err := latestRecoveryAttempt(ctx, a.db)
	if err != nil {
		return errors.New("Recovery state unavailable; switching is blocked.")
	}
	if last.ID != 0 && last.Outcome == "" {
		return errors.New("Waiting for the previous modem recovery to finish.")
	}
	ctx, cancel := context.WithTimeout(ctx, 4*teltonikaHTTPTimeout)
	defer cancel()
	status, err := a.teltonika.recoveryStatus(ctx)
	if err != nil {
		return fmt.Errorf("Cannot check the active SIM: %s.", teltonikaErrorCategory(err))
	}
	a.simMu.Lock()
	a.sim.Status, a.sim.CheckedAt, a.sim.AttemptedAt, a.sim.Error = status, time.Now(), time.Now(), ""
	a.simMu.Unlock()
	if !status.SwitchSafe {
		return errSIMNotReady
	}
	cards, err := a.teltonika.simCards(ctx, status.ID)
	if err != nil {
		return fmt.Errorf("Cannot read both SIM configurations: %s. Check router API read permissions.", teltonikaErrorCategory(err))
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
	current, err := a.teltonika.recoveryStatus(ctx)
	if err != nil || !current.SwitchSafe || current.ID != status.ID || current.SIM != status.SIM {
		return errors.New("Modem state changed during the check. Refresh and retry.")
	}
	if ctx.Err() != nil {
		return errors.New("SIM check expired before the switch could start. Retry.")
	}
	a.simMu.Lock()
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
	writeCtx, writeCancel := context.WithTimeout(context.WithoutCancel(ctx), teltonikaHTTPTimeout)
	err = a.teltonika.selectSIM(writeCtx, card, status.SIM != target)
	writeCancel()
	if err != nil {
		a.simMu.Lock()
		a.sim.Message = "Switch request unconfirmed: " + teltonikaErrorCategory(err) + ". Checking router status; the command will not be repeated."
		var httpErr teltonikaHTTPError
		if errors.As(err, &httpErr) && (httpErr == 401 || httpErr == 403) {
			a.sim.Target = ""
			a.sim.Message = "Switch denied. Router credentials need SIM configuration write and modem switch action permissions."
		}
		if a.sim.DefaultAttempted {
			a.sim.DefaultError = "The default setting is unconfirmed: " + teltonikaErrorCategory(err) + ". Check SIM configuration write permission on the router."
			a.sim.Message = "SIM " + target + " was observed active. " + a.sim.DefaultError
		}
		a.simMu.Unlock()
	}
	return nil
}

func (a *App) simFragment(w http.ResponseWriter, r *http.Request) {
	a.writeSIM(w, r, nil)
}

func (a *App) switchSIM(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, 1024)
	if err := r.ParseForm(); err != nil || !a.validCSRF(r) {
		http.Error(w, "invalid request", http.StatusForbidden)
		return
	}
	err := a.startSIMSwitch(r.Context(), r.FormValue("slot"))
	if r.Header.Get("HX-Request") != "true" {
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		http.Redirect(w, r, a.withBase("/diagnostics#mobile-radio"), http.StatusSeeOther)
		return
	}
	a.writeSIM(w, r, err)
}

func (a *App) writeSIM(w http.ResponseWriter, r *http.Request, actionError error) {
	a.simMu.Lock()
	s := a.sim
	a.simMu.Unlock()
	fresh := s.Error == "" && !s.CheckedAt.IsZero() && time.Since(s.CheckedAt) <= time.Minute
	a.render(w, "sim.html", map[string]any{
		"Configured": a.teltonika != nil, "State": s, "Compact": r.URL.Query().Get("compact") == "1",
		"Fresh": fresh, "CanSwitch": fresh && s.Status.SwitchSafe && s.Target == "", "ActionError": actionError,
		"ClearWhenReady": errors.Is(actionError, errSIMNotReady),
		"LegacyPanel":    r.Header.Get("HX-Target") == "sim-control",
	})
}
