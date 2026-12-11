package app

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"strings"
	"time"
)

type simPolicy struct {
	Main, Modem                          string
	Enabled, Paused, Quality, SwitchBack bool
	Outage, Cooldown                     int
	Changed, Next                        int64
}

func otherSIM(slot string) string {
	if slot == "1" {
		return "2"
	}
	return "1"
}

func (a *App) canFailover() bool {
	return a.host == nil && a.cfg.managedDevice() != nil && a.supportsDevice("read_modem_state", "read_sim_state", "activate_sim")
}

// Bind authorization to the configured instance and endpoint, not the display name or secrets.
func (a *App) simBinding() string {
	p := a.cfg.managedDevice()
	if p == nil {
		return ""
	}
	scripts := make(map[string]string, len(p.Scripts))
	for op, path := range p.Scripts {
		if embedded := p.embeddedScripts[op]; embedded != "" {
			path = "/opt/stormwarden/plugins/" + embedded
		}
		scripts[op] = path
	}
	var url string
	for _, setting := range p.env {
		if v, ok := strings.CutPrefix(setting, "STORMWARDEN_PLUGIN_TARGET_URL="); ok {
			url = v
		}
	}
	raw, _ := json.Marshal([]any{p.ID, scripts, p.TargetEnv, url})
	return fmt.Sprintf("%x", sha256.Sum256(raw))
}

func (a *App) reconcileSIMConfiguration() error {
	binding := ""
	if a.canFailover() {
		binding = a.simBinding()
	}
	if _, err := a.db.Exec(`DELETE FROM sim_failover WHERE binding<>?`, binding); err != nil {
		return err
	}
	bindings := map[string]string{}
	if a.device != nil {
		bindings[a.deviceID()] = a.simBinding()
	}
	for id, d := range a.devices {
		bindings[id] = d.simBinding()
	}
	raw, _ := json.Marshal(bindings)
	_, err := a.db.Exec(`UPDATE sim_switches SET outcome='Unconfirmed: router configuration changed',finished=?,mail=? WHERE finished=0 AND
		(NOT EXISTS(SELECT 1 FROM json_each(?) WHERE key=source AND value=binding) OR (kind NOT IN ('Manual','Manual default') AND binding<>?))`, time.Now().Unix(), a.cfg.smtpEnabled(), string(raw), binding)
	return err
}

func (a *App) simPolicy(ctx context.Context) (simPolicy, error) {
	p := simPolicy{Main: "1", Outage: 3, Cooldown: 30, SwitchBack: true}
	err := a.db.QueryRowContext(ctx, `SELECT main,modem,enabled,paused,quality,switch_back,outage_min,cooldown_min,changed,next_try FROM sim_failover WHERE source=? AND binding=?`, a.deviceID(), a.simBinding()).Scan(&p.Main, &p.Modem, &p.Enabled, &p.Paused, &p.Quality, &p.SwitchBack, &p.Outage, &p.Cooldown, &p.Changed, &p.Next)
	if errors.Is(err, sql.ErrNoRows) {
		err = nil
	}
	if err == nil && ((p.Main != "1" && p.Main != "2") || p.Outage < 1 || p.Outage > 1440 || p.Cooldown < 1 || p.Cooldown > 10080) {
		return simPolicy{}, errors.New("invalid stored SIM failover policy")
	}
	return p, err
}

type simNetworkEvidence struct {
	State       string
	Since, Last time.Time
}

func (a *App) observeSIMNetwork(samples []Sample, now time.Time) {
	if !a.canFailover() {
		return
	}
	state := a.recoveryNetworkState(samples)
	if state == "healthy" {
		// Independent public TCP controls, not DNS lookup or application latency.
		bad, good := map[string]bool{}, map[string]bool{}
		for _, c := range a.cfg.tcpControls() {
			ip := net.ParseIP(hostOnly(c.Address))
			if ip == nil || !ip.IsGlobalUnicast() || ip.IsPrivate() {
				continue
			}
			for _, s := range samples {
				if s.ProbeType != "tcp" || s.Target != tcpSampleTarget(c.Name) {
					continue
				}
				if confirmedNetworkFailure(s) || s.Success && s.DurationMS >= 1000 {
					bad[ip.String()] = true
				} else if s.Success {
					good[ip.String()] = true
				}
			}
		}
		if len(bad) >= 2 {
			state = "degraded"
		} else if len(good) < 2 {
			state = "reachable"
		}
	}
	a.failoverMu.Lock()
	defer a.failoverMu.Unlock()
	e := &a.failoverEvidence
	if e.State != state || now.Sub(e.Last) > recoveryNetworkFreshness {
		e.Since = now
	}
	e.State, e.Last = state, now
}

type simEvent struct {
	ID, Started, Finished, Parent, ActiveSince                      int64
	Source, Binding, Modem, Previous, Target, Kind, Reason, Outcome string
}

const simEventCols = `id,started,finished,parent,active_since,source,binding,modem,previous,target,kind,reason,outcome`

func scanSIMEvent(row interface{ Scan(...any) error }) (simEvent, error) {
	var e simEvent
	err := row.Scan(&e.ID, &e.Started, &e.Finished, &e.Parent, &e.ActiveSince, &e.Source, &e.Binding, &e.Modem, &e.Previous, &e.Target, &e.Kind, &e.Reason, &e.Outcome)
	return e, err
}

func (a *App) pendingSIM(ctx context.Context) (simEvent, error) {
	e, err := scanSIMEvent(a.db.QueryRowContext(ctx, `SELECT `+simEventCols+` FROM sim_switches WHERE source=? AND finished=0`, a.deviceID()))
	if errors.Is(err, sql.ErrNoRows) {
		err = nil
	}
	return e, err
}

// Persist intent before the non-idempotent router call. A restarted process observes, never replays.
func (a *App) beginSIM(ctx context.Context, status recoveryModemStatus, target, kind, reason string, parent int64, now time.Time) (int64, error) {
	tx, err := a.db.BeginTx(ctx, nil)
	if err != nil {
		return 0, err
	}
	defer tx.Rollback()
	if parent != 0 {
		r, err := tx.ExecContext(ctx, `UPDATE sim_switches SET finished=?,outcome='Main SIM active; internet trial failed. Rolling back.' WHERE id=? AND source=? AND finished=0`, now.Unix(), parent, a.deviceID())
		if err != nil {
			return 0, err
		}
		if n, _ := r.RowsAffected(); n != 1 {
			return 0, errors.New("trial no longer pending")
		}
	}
	if kind == "Manual" || kind == "Manual default" {
		if _, err = tx.ExecContext(ctx, `UPDATE sim_failover SET paused=1 WHERE enabled=1 AND source=?`, a.deviceID()); err != nil {
			return 0, err
		}
	}
	result, err := tx.ExecContext(ctx, `INSERT INTO sim_switches(source,binding,modem,started,previous,target,kind,reason,parent) VALUES(?,?,?,?,?,?,?,?,?)`, a.deviceID(), a.simBinding(), status.ID, now.Unix(), status.SIM, target, kind, reason, parent)
	if err != nil {
		return 0, err
	}
	id, err := result.LastInsertId()
	if err != nil {
		return 0, err
	}
	return id, tx.Commit()
}

func (a *App) finishSIM(ctx context.Context, id int64, outcome string, now time.Time) error {
	tx, err := a.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err = tx.ExecContext(ctx, `UPDATE sim_switches SET finished=?,outcome=?,mail=? WHERE id=? AND finished=0`, now.Unix(), outcome, a.cfg.smtpEnabled(), id); err != nil {
		return err
	}
	// A successful return to main re-arms outage monitoring immediately. Failed writes consume cooldown.
	if _, err = tx.ExecContext(ctx, `UPDATE sim_failover SET next_try=CASE WHEN
		EXISTS(SELECT 1 FROM sim_switches WHERE id=? AND kind='Return trial' AND outcome=?) THEN 0
		ELSE ?+cooldown_min*60 END WHERE source=?`, id, simInternetConfirmed, now.Unix(), a.deviceID()); err != nil {
		return err
	}
	if err = tx.Commit(); err == nil {
		a.queueMail()
	}
	return err
}

const simInternetConfirmed = "Confirmed active; internet reachable"

func (a *App) automaticSIM(ctx context.Context, now time.Time, status recoveryModemStatus, known bool, pending simEvent) error {
	p, err := a.simPolicy(ctx)
	if err != nil {
		return err
	}
	if pending.ID == 0 && (!p.Enabled || p.Paused) {
		return nil
	}
	a.failoverMu.Lock()
	e := a.failoverEvidence
	a.failoverMu.Unlock()
	fresh := !e.Last.IsZero() && now.Sub(e.Last) <= recoveryNetworkFreshness
	active := known && status.SwitchSafe && (status.SIM == "1" || status.SIM == "2")
	if known && status.HardwareID != "" && status.HardwareID != p.Modem && p.Enabled {
		if _, err := a.db.ExecContext(ctx, `UPDATE sim_failover SET enabled=0 WHERE source=?`, a.deviceID()); err != nil {
			return err
		}
		p.Enabled = false
	}
	sameModem := status.HardwareID != "" && status.HardwareID == p.Modem
	var kind, reason, target string
	var parent int64
	if pending.ID != 0 {
		expired := now.Sub(time.Unix(pending.Started, 0)) >= simSwitchTimeout
		observed := known && sameModem && status.ID == pending.Modem && status.SIM == pending.Target
		if observed && pending.ActiveSince == 0 {
			_, err = a.db.ExecContext(ctx, `UPDATE sim_switches SET active_since=? WHERE id=?`, now.Unix(), pending.ID)
			return err
		}
		if !observed && pending.ActiveSince != 0 && !expired {
			_, err = a.db.ExecContext(ctx, `UPDATE sim_switches SET active_since=0 WHERE id=?`, pending.ID)
			return err
		}
		if observed {
			// Require new healthy observations after reconnection, not pre-switch cached readings.
			good := fresh && (e.State == "healthy" || (e.State == "reachable" || e.State == "degraded") && !p.Quality)
			if good && e.Last.Unix()-pending.ActiveSince >= 30 && e.Last.Sub(e.Since) >= 30*time.Second {
				return a.finishSIM(ctx, pending.ID, simInternetConfirmed, now)
			}
			if now.Unix()-pending.ActiveSince < 30 && now.Unix()-pending.Started < 2*int64(simSwitchTimeout/time.Second) {
				return nil
			}
		}
		if !expired {
			return nil
		}
		if !observed {
			return a.finishSIM(ctx, pending.ID, "Unconfirmed: requested SIM not observed active", now)
		}
		if pending.Kind != "Return trial" || !p.Enabled || p.Paused || !p.SwitchBack || !active {
			return a.finishSIM(ctx, pending.ID, "Confirmed active; internet recovery not verified", now)
		}
		kind, reason, target, parent = "Rollback", "Main SIM did not pass internet verification", pending.Previous, pending.ID
		if now.Sub(time.Unix(pending.Started, 0)) > 2*simSwitchTimeout {
			return a.finishSIM(ctx, pending.ID, "Trial expired; automatic rollback not issued. Check active SIM.", now)
		}
	} else {
		if !active || !fresh || !p.Enabled || !sameModem || now.Unix() < p.Next {
			return nil
		}
		switch {
		case status.SIM == p.Main:
			if e.State != "outage" && !(p.Quality && e.State == "degraded") {
				return nil
			}
			start := e.Since
			if updated := time.Unix(p.Changed, 0); updated.After(start) {
				start = updated
			}
			if e.Last.Sub(start) < time.Duration(p.Outage)*time.Minute {
				return nil
			}
			kind, reason, target = "Failover", fmt.Sprintf("Sustained %s for %d minutes", e.State, p.Outage), otherSIM(p.Main)
		case p.SwitchBack:
			if p.Next == 0 {
				// The router changed slots outside Stormwarden. Allow a full cooldown on secondary.
				_, err := a.db.ExecContext(ctx, `UPDATE sim_failover SET next_try=? WHERE source=?`, now.Add(time.Duration(p.Cooldown)*time.Minute).Unix(), a.deviceID())
				return err
			}
			kind, reason, target = "Return trial", "Cooldown elapsed; testing main SIM", p.Main
		default:
			return nil
		}
	}
	last, err := latestRecoveryAttempt(ctx, a.db, a.deviceID())
	if err != nil || last.ID != 0 && last.Outcome == "" {
		return err
	}
	cards, err := a.device.simCards(ctx, status.ID)
	if err != nil {
		return err
	}
	current, err := a.device.recoveryStatus(ctx)
	if err != nil || !current.SwitchSafe || current.ID != status.ID || current.HardwareID != status.HardwareID || current.SIM != status.SIM {
		return err
	}
	_, err = a.beginSIM(ctx, status, target, kind, reason, parent, now)
	if err != nil {
		return err
	}
	a.failoverMu.Lock()
	a.failoverEvidence = simNetworkEvidence{}
	a.failoverMu.Unlock()
	return a.device.selectSIM(ctx, cards[int(target[0]-'1')], true)
}
