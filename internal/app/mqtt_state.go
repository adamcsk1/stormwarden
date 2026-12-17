package app

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"net"
	"sort"
	"strconv"
	"strings"
	"time"
)

func observation(at time.Time, lifetime time.Duration) telemetryFields {
	f := telemetryFields{"version": 1, "state": "not_checked"}
	if !at.IsZero() {
		f["observed_at"] = at.UTC()
		f["state"] = "observed"
		if lifetime > 0 && time.Since(at) > lifetime {
			f["state"] = "stale"
		}
	}
	return f
}

func (a *App) observeDNS(kind string, r dnsResult, err error) {
	at := time.Now().UTC()
	f := observation(at, 0)
	if !r.probeTime.IsZero() {
		f["probe_observed_at"] = r.probeTime.UTC()
	}
	f["success"] = err == nil
	if r.CleanupUncertain != nil {
		f["cleanup_uncertain"] = *r.CleanupUncertain
	}
	switch r.Failure {
	case "authenticate", "queries", "messages", "logout", "health":
		f["failure"] = r.Failure
	}
	if r.HTTPStatus >= 100 && r.HTTPStatus <= 599 {
		f["http_status"] = r.HTTPStatus
	}
	if kind == "health" && r.PID > 0 {
		f["pid"] = r.PID
		if r.UptimeMS != nil && *r.UptimeMS >= 0 {
			f["uptime_ms"] = *r.UptimeMS
		}
	}
	switch r.Query {
	case "observed", "not_observed", "unavailable":
		f["query"] = r.Query
	}
	if r.Query == "observed" {
		if r.ReplyTime != nil && *r.ReplyTime >= 0 {
			f["reply_time_ms"] = *r.ReplyTime
		}
		if validRecoveryModemID(r.Status) {
			f["status"] = r.Status
		}
		if validRecoveryModemID(r.Reply) {
			f["reply"] = r.Reply
		}
		host, port, hasPort := strings.Cut(r.Upstream, "#")
		if !hasPort {
			if h, p, err := net.SplitHostPort(r.Upstream); err == nil {
				host, port, hasPort = h, p, true
			}
		}
		if ip := net.ParseIP(host); ip != nil {
			f["upstream"] = ip.String()
			if hasPort {
				if n, err := strconv.ParseUint(port, 10, 16); err == nil && n > 0 {
					f["upstream_port"] = n
				}
			}
		}
	}
	var types []string
	for _, v := range r.Types[:min(3, len(r.Types))] {
		if validRecoveryModemID(v) {
			types = append(types, v)
		}
	}
	if len(types) > 0 {
		f["diagnostic_types"] = types
	}
	topic := "plugins/" + a.dnsAPI.plugin.ID + "/dns/" + kind
	a.mqttDNSMu.Lock()
	defer a.mqttDNSMu.Unlock()
	if kind == "correlation" {
		b, _ := json.Marshal(f)
		if _, err := a.db.Exec(`INSERT INTO mqtt_outbox(observed_at,topic,data) VALUES(?,?,?)`, dbTime(at), "events/"+topic, string(b)); err != nil {
			a.logger.Error("MQTT correlation event storage failed")
		}
	}
	if a.mqttDNS == nil {
		a.mqttDNS = map[string]telemetryFields{}
	}
	a.mqttDNS["state/"+topic] = f
}

func (a *App) mqttPlugins() map[string][]string {
	out := map[string][]string{}
	for _, p := range a.cfg.Plugins {
		var capabilities []string
		for capability := range p.Scripts {
			capabilities = append(capabilities, capability)
		}
		if p.PushTokenEnv != "" {
			capabilities = append(capabilities, "push_records")
		}
		sort.Strings(capabilities)
		out[p.ID] = capabilities
	}
	return out
}

type mqttWindow struct {
	generation uint64
	summary    DashboardSummary
	total      int
	at         time.Time
}

func (w *mqttWindow) refresh(ctx context.Context, generation func() uint64, summary func(context.Context) (DashboardSummary, int, error)) error {
	start := generation()
	if w.generation == start && time.Since(w.at) < time.Minute {
		return nil
	}
	s, total, err := summary(ctx)
	if err != nil || generation() != start {
		*w = mqttWindow{}
		return err
	}
	*w = mqttWindow{generation: start, at: time.Now().UTC(), summary: s, total: total}
	return nil
}

func (a *App) unavailable(topic string) telemetryFields {
	a.logger.Warn("MQTT observation unavailable", "topic", topic)
	return telemetryFields{"version": 1, "state": "unavailable"}
}

func (a *App) missingProbe(ctx context.Context, kind, target string) (telemetryFields, error) {
	var expired bool
	if err := a.db.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM expired_probe_streams WHERE probe_type=? AND target=?)`, kind, target).Scan(&expired); err != nil {
		return nil, err
	}
	state := observation(time.Time{}, 0)
	if expired {
		state["state"] = "expired"
	}
	return state, nil
}

func (a *App) missingPluginObservation(ctx context.Context, source, kind string) telemetryFields {
	var expired bool
	if err := a.db.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM expired_plugin_streams WHERE source=? AND kind=?)`, source, kind).Scan(&expired); err != nil {
		return a.unavailable("state/plugins/" + source + "/" + kind)
	}
	if expired {
		return telemetryFields{"version": 1, "state": "expired"}
	}
	return observation(time.Time{}, 0)
}

func (a *App) collectMQTT(ctx context.Context, window *mqttWindow) (map[string]any, error) {
	settings := a.currentDiagnostics()
	states := map[string]any{}
	addProbe := func(topic, kind, target string, age time.Duration) error {
		query := `SELECT ` + sampleColumns + ` FROM samples WHERE probe_type=?`
		args := []any{kind}
		if target != "" {
			query += " AND target=?"
			args = append(args, target)
		}
		s, err := scanSample(a.db.QueryRowContext(ctx, query+" ORDER BY created_at DESC,id DESC LIMIT 1", args...))
		if errors.Is(err, sql.ErrNoRows) {
			states[topic], err = a.missingProbe(ctx, kind, target)
			return err
		}
		if err != nil {
			return err
		}
		states[topic] = mqttSample(s, age)
		return nil
	}
	type path struct {
		topic, kind, target string
		age                 time.Duration
	}
	const quick = 45 * time.Second
	if settings.Diagnostics.PublicTCP {
		const topic = "state/probes/dns/public-tcp"
		s, err := a.publicTCP(ctx)
		switch {
		case err != nil:
			states[topic] = a.unavailable(topic)
		case s == nil:
			states[topic] = a.missingDiagnostic(ctx, "public-tcp", "public-tcp")
		default:
			states[topic] = mqttSample(*s, quick)
		}
	}
	if settings.Diagnostics.MQTT {
		states["state/diagnostics/tcp"] = a.mqttTCP(ctx)
	}
	paths := []path{{"dns/local-tcp", "dns", "pihole", quick}, {"dns/local-udp", "dns", "pihole-udp", quick}, {"dns/public-udp", "dns", "public-dns", quick}, {"dns/direct-doh", "doh", "direct-doh", quick}, {"http", "http", "", quick}, {"transfer", "transfer", "", 0}}
	for _, c := range a.cfg.tcpControls() {
		paths = append(paths, path{"tcp/" + topicID(c.Name), "tcp", tcpSampleTarget(c.Name), quick})
	}
	if settings.PingEnabled {
		for _, t := range a.pingTargets(settings) {
			name := t.name
			if name == "pihole" {
				name = "local-resolver"
			}
			paths = append(paths, path{"icmp/" + name, "icmp-burst", "icmp:" + t.name, 10 * time.Minute})
		}
	}
	if settings.TracerouteEnabled {
		paths = append(paths, path{"trace", "trace", "", 0})
	}
	if settings.NICStatsEnabled {
		paths = append(paths, path{"nic", "nic", "", 0})
	}
	configured, err := setting(ctx, a.db, "asset_targets")
	var assets []AssetTarget
	if err == nil {
		assets, err = parseAssetTargets(configured)
	}
	if err != nil {
		// Discovery failed: retain previously advertised assets until their removal is confirmed.
		rows, err := a.db.QueryContext(ctx, `SELECT topic FROM mqtt_retained WHERE destination=? AND topic LIKE 'state/probes/assets/%'`, a.cfg.MQTT.destination())
		if err != nil {
			return nil, err
		}
		for rows.Next() {
			var topic string
			if err := rows.Scan(&topic); err != nil {
				rows.Close()
				return nil, err
			}
			states[topic] = a.unavailable(topic)
		}
		err = rows.Err()
		rows.Close()
		if err != nil {
			return nil, err
		}
	}
	for _, t := range assets {
		age := 3 * fixedAssetInterval
		if t.CacheBust {
			age = 2 * cacheBustInterval
		}
		paths = append(paths, path{"assets/" + topicID(t.Name), "asset", assetSampleTarget(t), age})
	}
	for _, p := range paths {
		if err := addProbe("state/probes/"+p.topic, p.kind, p.target, p.age); err != nil {
			states["state/probes/"+p.topic] = a.unavailable("state/probes/" + p.topic)
		}
	}
	for _, control := range a.cfg.tcpControls() {
		if !strings.ContainsAny(control.Name, "/?#@") {
			states["state/probes/tcp/"+topicID(control.Name)].(telemetryFields)["label"] = control.Name
		}
	}
	for _, asset := range assets {
		f := states["state/probes/assets/"+topicID(asset.Name)].(telemetryFields)
		f["cache_bust"] = asset.CacheBust
		if !strings.ContainsAny(asset.Name, "/?#@") {
			f["label"] = asset.Name
		}
	}
	var s DashboardSummary
	err = a.latestNetwork(ctx, &s)
	network := observation(s.LastSampleAt, quick)
	if err == nil && s.LastSampleAt.IsZero() {
		network, err = a.missingProbe(ctx, "aggregate", "")
	}
	if err != nil {
		network = a.unavailable("state/network")
	} else if !s.LastSampleAt.IsZero() {
		network["severity"] = s.Severity
	}
	if err := window.refresh(ctx, a.historyGeneration.Load, a.windowSummary); err != nil {
		a.logger.Warn("MQTT daily summary unavailable")
	}
	if !window.at.IsZero() && window.generation == a.historyGeneration.Load() {
		network["window_computed_at"] = window.at
		if window.total > 0 {
			network["availability_24h_pct"] = window.summary.Availability24
		}
		network["warnings_24h"], network["errors_24h"], network["critical_24h"] = window.summary.Warnings24, window.summary.Errors24, window.summary.Critical24
	}
	states["state/network"] = network
	a.netMu.RLock()
	n := a.netInfo
	routes := observation(a.netObservedAt, 0)
	for key, value := range map[string]string{"default_gateway": n.DefaultGateway, "lan_gateway": a.cfg.GatewayAddr, "isp_hop": n.ISPHop} {
		if net.ParseIP(value) != nil {
			routes[key] = value
		}
	}
	if n.DefaultIface != "" {
		routes["interface"] = n.DefaultIface
	}
	if settings.NICStatsEnabled {
		nic := observation(a.nicObservedAt, 0)
		if a.nicCounters != nil {
			nic["interface"] = a.nicInterface
			nic["counters"] = a.nicCounters
		}
		states["state/network/nic"] = nic
	}
	a.netMu.RUnlock()
	states["state/network/routes"] = routes
	a.baseMu.Lock()
	b := a.baseline
	a.baseMu.Unlock()
	baseline := observation(time.Time{}, 0)
	if b != nil {
		baseline = observation(b.ComputedAt, 15*time.Minute)
		if b.TCPMedian > 0 {
			baseline["tcp_median_ms"], baseline["tcp_p95_ms"] = b.TCPMedian, b.TCPP95
		}
		if b.DNSMedian > 0 {
			baseline["dns_median_ms"] = b.DNSMedian
		}
	}
	states["state/baseline"] = baseline
	open, err := activeIncidents(ctx, a.db)
	active := make([]telemetryFields, 0, len(open))
	for _, i := range open {
		f := telemetryFields{"id": i.ID, "started_at": i.StartedAt.UTC(), "category": mqttCategory(i.Category), "severity": i.Severity}
		var diagnosis incidentEvidenceDoc
		if json.Unmarshal([]byte(i.Evidence), &diagnosis) == nil && validRecoveryModemID(diagnosis.Classification) {
			f["classification"] = diagnosis.Classification
		}
		if i.Confidence != "" {
			f["confidence"] = i.Confidence
		}
		active = append(active, f)
	}
	states["state/incidents"] = telemetryFields{"version": 1, "active": active}
	if err != nil {
		states["state/incidents"] = a.unavailable("state/incidents")
	}
	states["state/integrations/probes"] = telemetryFields{"version": 1, "cancellations_total": probeCancellationTotal.Load(), "cancellation_timeouts_total": probeCancellationTimeoutTotal.Load(), "internal_errors_total": probeInternalErrorTotal.Load()}
	a.healthMu.RLock()
	storage := observation(a.lastPersistAttempt, 0)
	if !a.lastPersistAttempt.IsZero() {
		storage["last_write_success"] = a.lastPersistErr == nil
	}
	if !a.lastPersist.IsZero() {
		storage["last_success_at"] = a.lastPersist.UTC()
	}
	states["state/integrations/storage"] = storage
	a.healthMu.RUnlock()
	var pending, dropped, rejected int64
	if err := a.db.QueryRowContext(ctx, `SELECT (SELECT count(*) FROM mqtt_outbox WHERE destination=?),dropped,rejected FROM mqtt_delivery`, a.cfg.MQTT.destination()).Scan(&pending, &dropped, &rejected); err != nil {
		states["state/delivery"] = a.unavailable("state/delivery")
	} else {
		states["state/delivery"] = telemetryFields{"version": 1, "pending": pending, "dropped_total": dropped, "rejected_total": rejected}
	}
	if a.cfg.smtpEnabled() {
		a.smtpHealthMu.RLock()
		states["state/integrations/smtp"] = healthObservation(a.smtpHealth)
		a.smtpHealthMu.RUnlock()
	}
	for _, p := range a.cfg.Plugins {
		base := "state/plugins/" + p.ID + "/"
		if settings.Diagnostics.MQTT && a.cfg.Diagnostics.WANSource == p.ID {
			v, at, err := latestWANDetail(ctx, a.db, p.ID)
			switch {
			case errors.Is(err, sql.ErrNoRows):
				states[base+"wan"] = a.missingDiagnostic(ctx, "wan", p.ID)
			case err != nil:
				states[base+"wan"] = a.unavailable(base + "wan")
			default:
				states[base+"wan"] = mqttWAN(v.Rates, at, a.wanFreshness(p.ID, v))
			}
		}
		if p.Scripts["read_events"] != "" || p.PushTokenEnv != "" {
			var at, event string
			err := a.db.QueryRowContext(ctx, `SELECT observed_at,json_extract(record,'$.event') FROM plugin_records WHERE source=? AND json_extract(record,'$.type')='device_event' ORDER BY observed_at DESC,rowid DESC LIMIT 1`, p.ID).Scan(&at, &event)
			f := observation(time.Time{}, 0)
			if err == nil {
				var timestamp time.Time
				timestamp, err = parseDBTime(at)
				if err == nil {
					f = observation(timestamp, 0)
					f["event"] = event
				}
			}
			if errors.Is(err, sql.ErrNoRows) {
				f = a.missingPluginObservation(ctx, p.ID, "device")
			} else if err != nil {
				f = a.unavailable(base + "device")
			}
			states[base+"device"] = f
		}
		for op, kind := range map[string]string{"check_dns_health": "health", "correlate_dns_query": "correlation"} {
			if p.Scripts[op] != "" {
				topic := base + "dns/" + kind
				states[topic] = observation(time.Time{}, 0)
				a.mqttDNSMu.Lock()
				if f := a.mqttDNS[topic]; f != nil {
					states[topic] = f
				}
				a.mqttDNSMu.Unlock()
			}
		}
		if p.Scripts["read_radio"] != "" || p.PushTokenEnv != "" {
			r, err := latestModemSample(ctx, a.db, p.ID)
			fields := observation(time.Time{}, 0)
			if err != nil {
				fields = a.unavailable(base + "radio")
			} else if r == nil {
				fields = a.missingPluginObservation(ctx, p.ID, "radio")
			} else {
				fields = observation(r.CreatedAt, 2*devicePollInterval)
				radio := radioFields{RSSI: r.RSSI, RSRP: r.RSRP, RSRQ: r.RSRQ, SINR: r.SINR, RSCP: r.RSCP, EcIo: r.EcIo,
					Band: radioLabel(r.Band), CABands: radioLabel(r.CABands), Operator: radioLabel(r.Operator), NetworkType: radioLabel(r.NetworkType),
					CellID: radioLabel(r.CellID), TAC: radioLabel(r.TAC), LTEPCI: radioLabel(r.LTEPCI), NRPCI: radioLabel(r.NRPCI),
					EARFCN: radioLabel(r.EARFCN), NRARFCN: radioLabel(r.NRARFCN), MCC: radioLabel(r.MCC), MNC: radioLabel(r.MNC)}
				radio.CACount = r.ReportedCACount()
				fields["radio"] = radio
				if carrier := r.CarrierNetwork(); carrier != "" {
					fields["carrier_network"] = carrier
				}
			}
			states[base+"radio"] = fields
		}
		if p.Managed {
			device := a.devices[p.ID]
			if device == nil {
				device = a
			}
			device.mqttDevice(ctx, states, base)
		}
	}
	return states, nil
}

func healthObservation(s healthCheckStatus) telemetryFields {
	f := observation(s.CheckedAt, 0)
	if s.State != "" {
		f["status"] = s.State
	}
	return f
}

func radioLabel(value string) string {
	if len(value) > 128 || strings.ContainsAny(value, "?#@\r\n") || strings.Contains(value, "://") {
		return ""
	}
	return value
}

func mqttCategory(category string) string {
	for _, prefix := range []string{"asset_path:", "asset_cache_bust:"} {
		if name, ok := strings.CutPrefix(category, prefix); ok {
			return prefix + topicID(name)
		}
	}
	if strings.ContainsAny(category, "/?#@") {
		return "category:" + topicID(category)
	}
	return category
}

func mqttSample(s Sample, age time.Duration) telemetryFields {
	f := observation(s.CreatedAt, age)
	if s.details != nil && (s.details.DNSRCode != nil || s.details.AnswerCount != nil || len(s.details.Hops) > 0) {
		d := s.details
		f["details"] = &probeDetails{DNSRCode: d.DNSRCode, AnswerCount: d.AnswerCount, Hops: d.Hops}
	}
	f["success"], f["severity"] = s.Success, s.Severity
	if s.ProbeControl != "" {
		f["probe_control"] = s.ProbeControl
	}
	if s.NetworkResult != "" {
		f["network_result"] = s.NetworkResult
	}
	if s.ProbeStage != "" {
		f["probe_stage"] = s.ProbeStage
	}
	switch s.ProbeType {
	case "icmp-burst":
		if s.StatusCode > 0 || s.Mbps > 0 {
			f["packets_sent"], f["packets_received"], f["loss_pct"] = s.Bytes, s.StatusCode, s.Mbps
			if s.StatusCode > 0 {
				if s.HasDuration() {
					f["min_ms"], f["mean_ms"], f["max_ms"] = s.DNSMS, s.DurationMS, s.ConnectMS
				}
				if s.TLSMS != 0 || s.details != nil && s.details.JitterMeasured {
					f["jitter_ms"] = s.TLSMS
				}
			}
		}
	case "trace":
		if s.StatusCode > 0 {
			f["hop_count"] = s.StatusCode
		}
	case "nic":
		if s.Target != "" {
			f["interface"] = s.Target
		}
		f["rx_errors"], f["tx_errors"], f["rx_dropped"], f["tx_dropped"] = s.Bytes, s.StatusCode, s.DNSMS, s.ConnectMS
	default:
		if s.HasDuration() {
			f["duration_ms"] = s.DurationMS
		}
		// DoH stores end-to-end resolver latency in DNSMS for dashboard history.
		if s.ProbeType != "doh" && s.DNSMS != 0 {
			f["dns_ms"] = s.DNSMS
		}
		for key, v := range map[string]float64{"connect_ms": s.ConnectMS, "tls_ms": s.TLSMS, "ttfb_ms": s.TTFBMS, "mbps": s.Mbps} {
			if v != 0 {
				f[key] = v
			}
		}
		if s.StatusCode != 0 {
			f["status_code"] = s.StatusCode
		}
		switch s.ProbeType {
		case "transfer", "asset", "http":
			if s.HasBodyBytes() {
				f["bytes"] = s.Bytes
			}
		}
	}
	return f
}

func (a *App) missingDiagnostic(ctx context.Context, kind, source string) telemetryFields {
	var expired bool
	if err := a.db.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM diagnostic_expired WHERE kind=? AND source=?)`, kind, source).Scan(&expired); err != nil {
		return a.unavailable(kind)
	}
	f := observation(time.Time{}, 0)
	if expired {
		f["state"] = "expired"
	}
	return f
}

func mqttWAN(r *wanRates, at time.Time, age time.Duration) telemetryFields {
	f := observation(at, age)
	if r == nil {
		if f["state"] == "observed" {
			f["state"] = "unavailable"
		}
		return f
	}
	f["rx_mbps"], f["tx_mbps"], f["interval_s"], f["measurement_point"] = r.RX, r.TX, r.Seconds, r.Point
	f["freshness_s"] = int(age / time.Second)
	return f
}

func (a *App) mqttTCP(ctx context.Context) telemetryFields {
	const topic = "state/diagnostics/tcp"
	samples, err := listSamples(ctx, a.db, `SELECT `+sampleColumns+` FROM samples WHERE probe_type='tcp' AND forced=0 ORDER BY created_at DESC,id DESC LIMIT 6`)
	if err != nil {
		return a.unavailable(topic)
	}
	if len(samples) == 0 {
		var expired bool
		if err := a.db.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM expired_probe_streams WHERE probe_type='tcp')`).Scan(&expired); err != nil {
			return a.unavailable(topic)
		}
		if expired {
			return telemetryFields{"version": 1, "state": "expired"}
		}
	}
	return mqttTCPBatch(samples)
}

func mqttTCPBatch(samples []Sample) telemetryFields {
	if len(samples) == 0 || samples[0].details == nil || samples[0].details.Cycle == "" {
		return observation(time.Time{}, 0)
	}
	at := samples[0].CreatedAt
	attempts, coverage, confirmed, suspected := 0, 0, 0, 0
	for _, s := range samples {
		d := s.details
		if d == nil || d.Cycle != samples[0].details.Cycle {
			break
		}
		if !validObservation(s) {
			continue
		}
		// Newest first. A late cancellation timeout must not refresh measured attempts.
		if attempts == 0 {
			at = s.CreatedAt
		}
		attempts++
		switch s.connectEvidence() {
		case retryConfirmed:
			coverage++
			confirmed++
		case retryNone:
			coverage++
		case retrySuspected:
			suspected++
		}
	}
	f := observation(at, 45*time.Second)
	if attempts == 0 {
		f["state"] = "unavailable"
		return f
	}
	f["attempts"], f["evidence_eligible"], f["suspected_only_attempts"] = attempts, coverage, suspected
	if coverage > 0 {
		f["confirmed_attempts"] = confirmed
	}
	return f
}

func (a *App) mqttDevice(ctx context.Context, states map[string]any, base string) {
	var raw string
	err := a.db.QueryRowContext(ctx, `SELECT record FROM teltonika_diagnostics WHERE COALESCE(json_extract(record,'$.source'),'teltonika')=? ORDER BY created_at DESC,id DESC LIMIT 1`, a.deviceID()).Scan(&raw)
	diag := observation(time.Time{}, 0)
	if err == nil {
		var d deviceDiagnostic
		if err := json.Unmarshal([]byte(raw), &d); err != nil {
			diag = a.unavailable(base + "diagnostic")
		} else {
			diag = observation(d.CreatedAt, 0)
			d.CreatedAt = d.CreatedAt.UTC()
			if d.Operation == "fetch" {
				// Older operation summaries stored false without observing a connection.
				d.Reused = nil
			}
			diag["request"] = d
		}
	} else if errors.Is(err, sql.ErrNoRows) {
		diag = a.missingPluginObservation(ctx, a.deviceID(), "diagnostic")
	} else {
		diag = a.unavailable(base + "diagnostic")
	}
	states[base+"diagnostic"] = diag
	if a.supportsDevice("read_radio") {
		a.radioHealthMu.RLock()
		states[base+"health"] = healthObservation(a.radioHealth)
		a.radioHealthMu.RUnlock()
	}
	if a.supportsDevice("read_modem_state") {
		a.simMu.Lock()
		s := a.sim
		a.simMu.Unlock()
		f := observation(s.CheckedAt, time.Minute)
		if !s.AttemptedAt.IsZero() {
			f["last_attempt_at"] = s.AttemptedAt.UTC()
			f["last_attempt_success"] = s.Error == ""
		}
		if !s.CheckedAt.IsZero() {
			f["slot"], f["connected"], f["five_g"], f["fallback"], f["switch_safe"] = s.Status.SIM, s.Status.Connected, s.Status.FiveG, s.Status.Fallback, s.Status.SwitchSafe
			f["modem_safe"], f["carrier_known"] = s.Status.Safe, s.Status.FiveG || s.Status.Fallback
		}
		var id, started, finished int64
		var previous, target, kind, outcome string
		err := a.db.QueryRowContext(ctx, `SELECT id,started,finished,previous,target,kind,outcome_code FROM sim_switches WHERE source=? ORDER BY id DESC LIMIT 1`, a.deviceID()).Scan(&id, &started, &finished, &previous, &target, &kind, &outcome)
		if err == nil {
			last := telemetryFields{"id": id, "started_at": time.Unix(started, 0).UTC(), "kind": kind, "previous": previous, "target": target}
			if finished != 0 {
				last["finished_at"] = time.Unix(finished, 0).UTC()
			}
			if outcome != "" {
				last["outcome"] = outcome
			}
			f["last_switch"] = last
		} else if !errors.Is(err, sql.ErrNoRows) {
			f["last_switch"] = a.unavailable(base + "sim/last_switch")
		}
		states[base+"sim"] = f
	}
	if a.canFailover() {
		p, err := a.simPolicy(ctx)
		if err != nil {
			states[base+"failover"] = a.unavailable(base + "failover")
		} else {
			states[base+"failover"] = telemetryFields{"version": 1, "enabled": p.Enabled, "paused": p.Paused, "main_slot": p.Main, "quality": p.Quality, "switch_back": p.SwitchBack, "outage_minutes": p.Outage, "cooldown_minutes": p.Cooldown, "next_try_unix_s": p.Next}
			a.failoverMu.Lock()
			e := a.failoverEvidence
			a.failoverMu.Unlock()
			if !e.Last.IsZero() {
				f := states[base+"failover"].(telemetryFields)
				f["network"], f["network_observed_at"] = e.State, e.Last.UTC()
				if !e.Since.IsZero() {
					f["network_since"] = e.Since.UTC()
				}
			}
		}
	}
	if !a.supportsRecoveryMonitoring() {
		return
	}
	policy, err := readRecoverySettings(ctx, a.db, a.recoveryPolicyKey())
	if err != nil {
		states[base+"recovery"] = a.unavailable(base + "recovery")
		return
	}
	a.recoveryMu.Lock()
	r := a.recovery
	a.recoveryMu.Unlock()
	f := observation(r.LastCheck, 0)
	if !r.LastCheck.IsZero() {
		f["modem_check_succeeded"] = !r.LastCheckFailed
	}
	f["policy"] = policy
	f["monitor_only"] = a.host != nil
	if !r.LastNetwork.IsZero() {
		f["network"], f["network_observed_at"] = r.Network, r.LastNetwork.UTC()
	}
	if !r.LastModem.IsZero() {
		f["modem_safe"], f["carrier_known"], f["modem_observed_at"] = r.ModemSafe, r.CarrierKnown, r.LastModem.UTC()
	}
	if !r.OutageSince.IsZero() {
		f["outage_since"] = r.OutageSince.UTC()
	}
	if !r.FallbackSince.IsZero() {
		f["fallback_since"] = r.FallbackSince.UTC()
	}
	last, err := latestRecoveryAttempt(ctx, a.db, a.deviceID())
	if err != nil {
		f["last_attempt"] = a.unavailable(base + "recovery/last_attempt")
	} else if last.ID != 0 {
		attempt := telemetryFields{"id": last.ID, "started_at": last.CreatedAt.UTC(), "reason": last.Reason, "command_result": last.CommandResult}
		if last.Outcome != "" {
			attempt["outcome"] = last.Outcome
		}
		if !last.ObservedAt.IsZero() {
			attempt["observed_at"] = last.ObservedAt.UTC()
		}
		f["last_attempt"] = attempt
	}
	states[base+"recovery"] = f
}
