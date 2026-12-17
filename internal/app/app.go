package app

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	mqtt "github.com/eclipse/paho.mqtt.golang"
)

type App struct {
	evidence           diagnosticState
	mqttStop           context.CancelFunc
	mqttDone           chan struct{}
	mqttHealthMu       sync.RWMutex
	mqttClient         mqtt.Client
	mqttHealth         healthCheckStatus
	mqttConnectionAt   time.Time
	mqttConnectError   string
	mqttDNSMu          sync.Mutex
	mqttDNS            map[string]telemetryFields
	cfg                Config
	db                 *sql.DB
	logger             *slog.Logger
	startedAt          time.Time
	sessions           *sessionStore
	probeMu            sync.Mutex
	transferMu         sync.Mutex
	diagMu             sync.Mutex
	forceMu            sync.Mutex
	assetMu            sync.Mutex
	incidentMu         sync.Mutex
	dataMu             sync.RWMutex
	reportSlot         chan struct{}
	historyGeneration  atomic.Uint64
	historyClearedAt   time.Time
	healthMu           sync.RWMutex
	lastPersist        time.Time
	lastPersistAttempt time.Time
	lastPersistErr     error
	lastTransfer       time.Time
	lastAssetProbe     time.Time
	nextCacheBustProbe time.Time
	criticalCycles     int
	incidentStates     map[string]*incidentState
	exportJobs         chan exportJob
	loginLimiter       *loginLimiter
	dnsAPI             *dnsAPIClient
	dnsHealthMu        sync.RWMutex
	dnsHealth          healthCheckStatus
	dnsCheck           *dnsHealthCheck
	burst              *burstLimiter
	traceLimit         *burstLimiter
	ping               pingFn
	trace              traceFn
	netMu              sync.RWMutex
	netInfo            NetInfo
	netObservedAt      time.Time
	nicObservedAt      time.Time
	nicInterface       string
	nicCounters        map[string]int64
	ispHop             string
	discoverISP        chan struct{}
	cancelDiscovery    context.CancelFunc
	baseMu             sync.Mutex
	baseline           *Baseline
	mailMu             sync.Mutex
	incidentMailMu     sync.Mutex
	sendMail           func(subject, body string) error
	smtpHealthMu       sync.RWMutex
	smtpHealth         healthCheckStatus
	modemMu            sync.Mutex
	host               *App
	devices            map[string]*App
	device             deviceAdapter
	lastModemAttempt   time.Time
	radioHealthMu      sync.RWMutex
	radioHealth        healthCheckStatus
	recoveryActionMu   sync.Mutex
	simMu              sync.Mutex
	sim                simSwitchState
	failoverMu         sync.Mutex
	failoverEvidence   simNetworkEvidence
	recoveryMu         sync.Mutex
	recovery           recoveryMonitor
	recoveryProbe      func(context.Context) []Sample
}

type probeFunc struct {
	ProbeType string
	Target    string
	Run       func(context.Context) Sample
}

type probeResult struct {
	index  int
	sample Sample
}

func runConcurrentProbes(ctx context.Context, timeout time.Duration, probes []probeFunc) []Sample {
	sampleChannel := make(chan probeResult, len(probes))
	working := probeWorkingTimeout(timeout)
	started := time.Now()
	for index, probe := range probes {
		go func() {
			probeCtx, cancel := context.WithTimeout(ctx, working)
			defer cancel()
			sampleChannel <- probeResult{index: index, sample: probe.Run(probeCtx)}
		}()
	}
	samples := make([]Sample, len(probes))
	received := make([]bool, len(probes))
	count := 0
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	for count < len(probes) {
		select {
		case result := <-sampleChannel:
			if !received[result.index] {
				samples[result.index], received[result.index], count = result.sample, true, count+1
			}
		case <-ctx.Done():
			return nil
		case <-timer.C:
		drain:
			for {
				select {
				case result := <-sampleChannel:
					if !received[result.index] {
						samples[result.index], received[result.index], count = result.sample, true, count+1
					}
				default:
					break drain
				}
			}
			for index, probe := range probes {
				if received[index] {
					continue
				}
				elapsed := time.Since(started)
				samples[index] = Sample{
					CreatedAt:     time.Now(),
					ProbeType:     probe.ProbeType,
					Target:        probe.Target,
					Severity:      Warning,
					DurationMS:    ms(elapsed),
					Message:       "probe did not terminate after cancellation",
					NetworkResult: networkUnknown,
					ProbeControl:  probeCancellationTimeout,
				}
				countProbeControl(probeCancellationTimeout)
				slog.Warn("probe cancellation timeout",
					"probe", probe.ProbeType,
					"target", probe.Target,
					"elapsed_ms", ms(elapsed),
					"probe_deadline", working,
					"parent_deadline", timeout,
					"cleanup_ms", ms(elapsed-working),
					"context_cancelled", ctx.Err() != nil,
					"context_error", ctx.Err(),
					"outstanding", true,
				)
			}
			return samples
		}
	}
	return samples
}

func New(cfg Config, logger *slog.Logger) (*App, error) {
	cfg.Diagnostics.defaults()
	db, err := openDB(cfg.DataPath)
	if err != nil {
		return nil, err
	}
	if err := cfg.initializeDiagnosticSettings(context.Background(), db); err != nil {
		db.Close()
		return nil, fmt.Errorf("diagnostic settings: %w", err)
	}
	if err := os.MkdirAll(cfg.ExportDir, 0o750); err != nil {
		db.Close()
		return nil, err
	}
	if _, err := db.Exec(`UPDATE exports SET status='failed', error='interrupted by application restart' WHERE status='pending'`); err != nil {
		db.Close()
		return nil, err
	}
	if err := applyPrivacyMigration(db, cfg.ExportDir); err != nil {
		db.Close()
		return nil, err
	}
	lastTransfer, _ := latestSampleTime(context.Background(), db, "transfer")
	if lastTransfer.IsZero() {
		lastTransfer = time.Now()
	}
	lastPersist, _ := latestSampleTime(context.Background(), db, "aggregate")
	assetTargets, err := initializeAssetSettings(context.Background(), db, cfg.AssetTargets)
	if err != nil {
		db.Close()
		return nil, err
	}
	lastAssetProbe, _ := latestSampleTime(context.Background(), db, "asset")
	if lastAssetProbe.IsZero() {
		lastAssetProbe = time.Now().Add(-fixedAssetInterval)
	}
	lastCacheBustProbe := time.Time{}
	parsedTargets, _ := parseAssetTargets(assetTargets)
	for _, target := range parsedTargets {
		if !target.CacheBust {
			continue
		}
		if sample, sampleErr := latestSampleByTarget(context.Background(), db, "asset", assetSampleTarget(target)); sampleErr == nil && sample != nil && sample.CreatedAt.After(lastCacheBustProbe) {
			lastCacheBustProbe = sample.CreatedAt
		}
	}
	if lastCacheBustProbe.IsZero() {
		lastCacheBustProbe = time.Now().Add(-cacheBustInterval)
	}
	if cfg.BurstCooldown <= 0 {
		cfg.BurstCooldown = 2 * time.Minute
	}
	if cfg.BurstTimeout <= 0 {
		cfg.BurstTimeout = 8 * time.Second
	}
	if cfg.BurstCount <= 0 {
		cfg.BurstCount = 10
	}
	if cfg.BurstInterval <= 0 {
		cfg.BurstInterval = 150 * time.Millisecond
	}
	if cfg.TracerouteCooldown <= 0 {
		cfg.TracerouteCooldown = 10 * time.Minute
	}
	if cfg.TracerouteMaxHops <= 0 {
		cfg.TracerouteMaxHops = 15
	}
	sessions, err := newSessionStore(db, cfg.Password)
	if err != nil {
		db.Close()
		return nil, err
	}
	a := &App{
		cfg: cfg, db: db, logger: logger, startedAt: time.Now(), sessions: sessions, exportJobs: make(chan exportJob, 16), loginLimiter: newLoginLimiter(), lastTransfer: lastTransfer, lastAssetProbe: lastAssetProbe, nextCacheBustProbe: lastCacheBustProbe.Add(cacheBustInterval), lastPersist: lastPersist, incidentStates: make(map[string]*incidentState),
		burst: newBurstLimiter(cfg.BurstCooldown), traceLimit: newBurstLimiter(cfg.TracerouteCooldown),
		reportSlot: make(chan struct{}, 1), discoverISP: make(chan struct{}, 1),
	}
	a.refreshNetInfo()
	configured := cfg.Plugins
	a.cfg.Plugins = nil
	for _, spec := range configured {
		instance := *spec
		p := &instance
		p.gate = make(chan struct{}, 1)
		p.state, err = os.MkdirTemp("", "stormwarden-plugin-")
		if err != nil {
			a.Close()
			return nil, err
		}
		if p.Scripts["check_dns_health"] != "" || p.Scripts["correlate_dns_query"] != "" {
			a.dnsAPI = newDNSAPIClient(p)
		}
		a.cfg.Plugins = append(a.cfg.Plugins, p)
		if err := p.prepareBundledScripts(); err != nil {
			a.Close()
			return nil, err
		}
	}
	cfg = a.cfg
	if p := cfg.managedDevice(); p != nil {
		a.device = p
		p.record = a.recordDeviceDiagnostic
	}
	a.devices = map[string]*App{}
	for _, p := range cfg.Plugins {
		if !p.Managed || p == cfg.managedDevice() {
			continue
		}
		deviceConfig := cfg
		deviceConfig.Plugins = []*devicePlugin{p}
		deviceConfig.BaseHref = strings.TrimRight(cfg.BaseHref, "/") + "/devices/" + p.ID + "/"
		device := &App{cfg: deviceConfig, host: a, db: db, logger: logger, sessions: a.sessions, startedAt: a.startedAt, device: p}
		p.record = device.recordDeviceDiagnostic
		a.devices[p.ID] = device
	}
	if err := configureMQTTStore(db, cfg.MQTT.destination()); err != nil {
		a.Close()
		return nil, err
	}
	if a.dnsAPI != nil && cfg.MQTT.broker != "" {
		a.dnsAPI.observe = a.observeDNS
	}
	if err := a.reconcileSIMConfiguration(); err != nil {
		a.Close()
		return nil, err
	}
	if err := a.initDiagnostics(); err != nil {
		a.Close()
		return nil, err
	}
	return a, nil
}

func initializeAssetSettings(ctx context.Context, db *sql.DB, configuredDefault string) (string, error) {
	value, err := setting(ctx, db, "asset_targets")
	existed := err == nil
	if errors.Is(err, sql.ErrNoRows) {
		value = configuredDefault
		if err := setSetting(ctx, db, "asset_targets", value); err != nil {
			return "", err
		}
	} else if err != nil {
		return "", err
	}
	if _, err := setting(ctx, db, "asset_defaults_v2"); errors.Is(err, sql.ErrNoRows) {
		if existed && value == legacyDefaultAssetTargets {
			value = defaultAssetTargets
			if err := setSetting(ctx, db, "asset_targets", value); err != nil {
				return "", err
			}
		}
		if err := setSetting(ctx, db, "asset_defaults_v2", "1"); err != nil {
			return "", err
		}
	} else if err != nil {
		return "", err
	}
	return value, nil
}

func (a *App) Close() error {
	a.evidence.stop()
	if a.mqttStop != nil {
		a.mqttStop()
		<-a.mqttDone
	}
	for _, p := range a.cfg.Plugins {
		if p.state != "" {
			os.RemoveAll(p.state)
		}
	}
	return a.db.Close()
}

func Annotate(note string) error {
	db, err := openDB(configuredDataPath())
	if err != nil {
		return err
	}
	defer db.Close()
	return insertAnnotation(context.Background(), db, note)
}

func (a *App) historyOwner() *App {
	if a.host != nil {
		return a.host
	}
	return a
}

func (a *App) clearRecordedData(ctx context.Context) error {
	// Forced transfers, manual diagnostics and scheduled assets run outside probeMu.
	// Wait for them first so normal cycles can continue while a manual run finishes.
	a.forceMu.Lock()
	defer a.forceMu.Unlock()
	a.assetMu.Lock()
	defer a.assetMu.Unlock()
	a.probeMu.Lock()
	defer a.probeMu.Unlock()
	// Finish any in-flight digest before clearing its source history and retry state.
	a.mailMu.Lock()
	defer a.mailMu.Unlock()
	// Incident opening can persist a radio reading while holding incidentMu.
	a.incidentMu.Lock()
	defer a.incidentMu.Unlock()
	a.dataMu.Lock()
	defer a.dataMu.Unlock()
	a.mqttDNSMu.Lock()
	defer a.mqttDNSMu.Unlock()
	if err := clearRecordedData(ctx, a.db); err != nil {
		return err
	}
	a.historyGeneration.Add(1)
	a.historyClearedAt = time.Now()
	a.evidence.clear()
	for _, device := range a.devices {
		device.evidence.wan.clear()
	}
	if a.dnsAPI != nil {
		delete(a.mqttDNS, "state/plugins/"+a.dnsAPI.plugin.ID+"/dns/correlation")
	}
	a.netMu.Lock()
	a.nicObservedAt, a.nicInterface, a.nicCounters = time.Time{}, "", nil
	a.netMu.Unlock()
	a.incidentStates = make(map[string]*incidentState)
	a.criticalCycles = 0
	a.baseMu.Lock()
	a.baseline = nil
	a.baseMu.Unlock()
	return nil
}

func (a *App) Start(ctx context.Context) {
	if a.dnsAPI != nil && a.dnsAPI.plugin.Scripts["check_dns_health"] != "" {
		go a.refreshDNSHealth(ctx, ctx)
	}
	if a.cfg.smtpEnabled() {
		go a.probeSMTP(ctx)
	}
	if a.cfg.MQTT.broker != "" {
		worker, cancel := context.WithCancel(ctx)
		a.mqttStop, a.mqttDone = cancel, make(chan struct{})
		go func() {
			defer close(a.mqttDone)
			a.runMQTT(worker)
		}()
	}
	for _, device := range a.devices {
		go device.modemLoop(ctx)
		go device.modemRecoveryLoop(ctx)
		go device.simStatusLoop(ctx)
	}
	for _, p := range a.cfg.Plugins {
		if !p.Managed && p.Scripts["read_radio"] != "" {
			go a.pollPlugin(ctx, p, "read_radio")
		}
		if p.Scripts["read_events"] != "" {
			go a.pollPlugin(ctx, p, "read_events")
		}
	}
	go a.scheduler(ctx)
	go a.assetScheduler(ctx)
	go a.maintenance(ctx)
	go a.exportWorker(ctx)
	go a.discoverLoop(ctx)
	go a.modemLoop(ctx)
	go a.modemRecoveryLoop(ctx)
	go a.simStatusLoop(ctx)
}

func (a *App) assetScheduler(ctx context.Context) {
	wait := time.Until(a.lastAssetProbe.Add(fixedAssetInterval))
	if wait < 0 {
		wait = 0
	}
	timer := time.NewTimer(wait)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return
	case <-timer.C:
	}
	firstCycleAt := time.Now()
	ticker := time.NewTicker(fixedAssetInterval)
	defer ticker.Stop()
	a.runAssetProbeCycleAt(ctx, firstCycleAt)
	for {
		select {
		case <-ctx.Done():
			return
		case cycleAt := <-ticker.C:
			a.runAssetProbeCycleAt(ctx, cycleAt)
		}
	}
}

func (a *App) runAssetProbeCycle(ctx context.Context) {
	a.runAssetProbeCycleAt(ctx, time.Now())
}

func (a *App) runAssetProbeCycleAt(ctx context.Context, cycleAt time.Time) {
	a.runAssets(ctx, cycleAt, false, false)
}

func (a *App) runAssets(ctx context.Context, cycleAt time.Time, forceAll, cacheBustOnly bool) error {
	ctx = a.measurementContext(ctx)
	a.assetMu.Lock()
	defer a.assetMu.Unlock()
	if ctx.Err() != nil {
		return ctx.Err()
	}
	configured, err := setting(ctx, a.db, "asset_targets")
	if err != nil {
		a.logger.Error("asset probe configuration unavailable", "error", err)
		return err
	}
	targets, err := parseAssetTargets(configured)
	if err != nil {
		a.logger.Error("asset probe configuration invalid", "error", err)
		return err
	}
	cacheBustDue := forceAll || cacheBustOnly || !cycleAt.Before(a.nextCacheBustProbe)
	probes := make([]probeFunc, 0, len(targets))
	categories := make(map[string]string, len(targets))
	cacheBustIncluded := false
	for _, target := range targets {
		if cacheBustOnly && !target.CacheBust {
			continue
		}
		if target.CacheBust && !cacheBustDue {
			continue
		}
		target := target
		cacheBustIncluded = cacheBustIncluded || target.CacheBust
		categories[target.Name] = assetIncidentCategory(target)
		probes = append(probes, probeFunc{ProbeType: "asset", Target: assetSampleTarget(target), Run: func(probeCtx context.Context) Sample { return probeAsset(probeCtx, target, a.cfg.HTTPDNSAddr) }})
	}
	if cacheBustIncluded && !forceAll && !cacheBustOnly {
		a.nextCacheBustProbe = a.nextCacheBustProbe.Add(cacheBustInterval)
		if !a.nextCacheBustProbe.After(cycleAt) {
			a.nextCacheBustProbe = cycleAt.Add(cacheBustInterval)
		}
	}
	samples := runConcurrentProbes(ctx, assetProbeTimeout(), probes)
	if ctx.Err() != nil {
		return ctx.Err()
	}
	issues := make([]Sample, 0, len(samples))
	observed := make(map[string]bool, len(samples))
	for _, sample := range samples {
		if forceAll || cacheBustOnly {
			if sample.details == nil {
				sample.details = &probeDetails{}
			}
			sample.details.Forced = true
		}
		if err := storeSample(ctx, a.db, &sample); err != nil {
			a.logger.Error("asset sample persistence failed", "error", err)
		}
		name := assetSampleName(sample.Target)
		category := categories[name]
		observed[category] = true
		if probeHealthIssue(sample) {
			observed["probe_health"] = true
			issues = appendProbeHealth(issues, sample, name+" asset")
			continue
		}
		if sample.Severity != Info {
			issue := incidentSample(sample, category)
			issue.Message = name + " asset path degraded: " + sample.Message
			issues = append(issues, issue)
		}
	}
	a.updateIncidents(ctx, issues, observed)
	if !forceAll && !cacheBustOnly {
		a.lastAssetProbe = time.Now()
	}
	return ctx.Err()
}

func (a *App) scheduler(ctx context.Context) {
	a.runProbeCycle(ctx)
	ticker := time.NewTicker(15 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case at := <-ticker.C:
			a.evidence.lag.Store(time.Since(at).Milliseconds())
			a.runProbeCycle(ctx)
		}
	}
}

func (a *App) maintenance(ctx context.Context) {
	a.runMaintenance(ctx)
	ticker := time.NewTicker(24 * time.Hour)
	defer ticker.Stop()
	evidence := time.NewTicker(5 * time.Minute)
	defer evidence.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-evidence.C:
			if err := expireDiagnostics(ctx, a.db, dbTime(time.Now().Add(-a.cfg.Diagnostics.Retention))); err != nil {
				a.logger.Error("diagnostic retention failed", "error", err)
			}
		case <-ticker.C:
			a.runMaintenance(ctx)
		}
	}
}

func (a *App) runMaintenance(ctx context.Context) {
	a.dataMu.Lock()
	defer a.dataMu.Unlock()
	if err := cleanup(ctx, a.db, 30*24*time.Hour); err != nil {
		a.logger.Error("retention cleanup failed", "error", err)
	}
	a.cleanupExports()
	if _, err := a.db.ExecContext(ctx, `DELETE FROM refresh_sessions WHERE deadline<=?`, time.Now().Unix()); err != nil {
		a.logger.Error("session cleanup failed", "error", err)
	}
}

func (a *App) cleanupExports() {
	cutoff := time.Now().Add(-7 * 24 * time.Hour)
	rows, err := a.db.Query(`SELECT id, path FROM exports WHERE created_at < ?`, dbTime(cutoff))
	if err != nil {
		return
	}
	type expiredExport struct{ id, path string }
	var expired []expiredExport
	for rows.Next() {
		var id, path string
		if rows.Scan(&id, &path) == nil {
			expired = append(expired, expiredExport{id, path})
		}
	}
	_ = rows.Close()
	for _, item := range expired {
		if err := a.removeExport(item.id, item.path); err != nil {
			a.logger.Error("export cleanup failed", "id", item.id, "error", err)
		}
	}
}

type incidentState struct {
	badCycles, healthyCycles int
	peakIssue                Sample
}

const routineProbeTimeout = 10 * time.Second

func (a *App) runProbeCycle(ctx context.Context) {
	a.runProbeCycleForce(ctx, false)
}

func (a *App) runProbeCycleForce(ctx context.Context, force bool) {
	if force {
		a.probeMu.Lock()
	} else if !a.probeMu.TryLock() {
		a.evidence.skipped.Add(1)
		return
	}
	defer a.probeMu.Unlock()
	if ctx.Err() != nil {
		return
	}

	ctx = a.measurementContext(ctx)
	probes := []probeFunc{
		{ProbeType: "dns", Target: "pihole", Run: func(probeCtx context.Context) Sample { return probeDNSTCP(probeCtx, "pihole", a.cfg.LocalDNSAddr) }},
		{ProbeType: "dns", Target: "pihole-udp", Run: func(probeCtx context.Context) Sample { return probeDNS(probeCtx, "pihole-udp", a.cfg.LocalDNSAddr) }},
		{ProbeType: "dns", Target: "public-dns", Run: func(probeCtx context.Context) Sample { return probeDNS(probeCtx, "public-dns", a.cfg.PublicDNS) }},
		{ProbeType: "doh", Target: "direct-doh", Run: func(probeCtx context.Context) Sample { return probeDoH(probeCtx, "direct-doh", a.cfg.DoHURL) }},
		{ProbeType: "http", Target: "http", Run: func(probeCtx context.Context) Sample {
			return probeHTTPStatusResolver(probeCtx, "http", a.cfg.HTTPURL, 512, a.cfg.HTTPExpectedStatus, a.cfg.HTTPDNSAddr)
		}},
	}
	for _, control := range a.cfg.tcpControls() {
		control := control
		probes = append(probes, probeFunc{ProbeType: "tcp", Target: tcpSampleTarget(control.Name), Run: func(probeCtx context.Context) Sample {
			return probeTCP(probeCtx, tcpSampleTarget(control.Name), control.Address)
		}})
	}
	batchStarted := time.Now()
	cycle := observationID()
	var fresh chan Sample
	if !force {
		fresh = a.startComparisons(ctx, batchStarted, cycle)
	}
	samples := runConcurrentProbes(ctx, routineProbeTimeout, probes)
	batchFinished := time.Now()
	if ctx.Err() != nil {
		if fresh != nil {
			close(fresh)
		}
		return
	}
	a.observeRecoveryNetwork(samples, batchFinished)
	a.observeSIMNetwork(samples, batchStarted, batchFinished)
	for i := range samples {
		s := &samples[i]
		if s.details == nil {
			s.details = newDetails("")
		}
		s.details.Cycle, s.details.Forced = cycle, force
	}
	batchErr := a.recordBatch(ctx, samples, batchFinished, force)
	if batchErr != nil {
		a.logger.Error("routine batch persistence failed", "error", batchErr)
	}
	if fresh != nil {
		for _, s := range samples {
			if s.ProbeType == "http" && batchErr == nil {
				fresh <- s
				break
			}
		}
		close(fresh)
	}
	routineCount := len(samples)
	profile, err := setting(ctx, a.db, "profile")
	if err != nil {
		profile = "low"
	}
	interval := profileTransferInterval(profile)
	if !force && interval > 0 && time.Since(a.lastTransfer) >= interval && a.transferMu.TryLock() {
		limit := profileTransferBytes(profile)
		transferCtx, cancel := context.WithTimeout(ctx, transferProbeTimeout(limit))
		samples = append(samples, probeHTTPStatusResolver(transferCtx, "transfer", transferURL(a.cfg.TransferURL, limit), limit, http.StatusOK, a.cfg.HTTPDNSAddr))
		cancel()
		a.lastTransfer = time.Now()
		a.transferMu.Unlock()
	}

	if !force {
		samples = append(samples, a.maybeBurst(ctx, samples)...)
	}
	linked := slices.ContainsFunc(samples[:routineCount], func(s Sample) bool { return s.windowID != 0 })
	for i := routineCount; i < len(samples); i++ {
		sample := &samples[i]
		if sample.details != nil {
			sample.details.Cycle = cycle
		}
		if err := storeSample(ctx, a.db, sample); err != nil {
			a.logger.Error("sample persistence failed", "error", err)
		} else if !linked && !force && sample.ProbeType == "icmp-burst" && sample.Mbps > 0 && sample.Bytes > 0 {
			if err := a.pointWindow(ctx, a.db, sample.CreatedAt, "icmp_loss", sample.Target, fmt.Sprintf("ICMP loss %.1f%%", sample.Mbps), sample.ID); err != nil {
				a.evidence.dropped.Add(1)
			}
			linked = true
		}
	}
	aggregate, issues, observed := a.diagnoseSamples(samples)
	aggregate.details = &probeDetails{Version: 1, Cycle: cycle, Forced: force}
	aggregate.sockets = nil
	a.correlateDNSIncident(ctx, issues)
	err = insertSample(ctx, a.db, aggregate)
	a.recordPersistAttempt(time.Now(), errors.Join(batchErr, err))
	if err != nil {
		a.logger.Error("aggregate persistence failed", "error", err)
	}
	a.updateIncidents(ctx, issues, observed)
}

func (a *App) recordPersistAttempt(at time.Time, err error) {
	a.healthMu.Lock()
	defer a.healthMu.Unlock()
	a.lastPersistAttempt, a.lastPersistErr = at, err
	if err == nil {
		a.lastPersist = at
	}
}

func (a *App) runForced(ctx context.Context, mode string) (string, error) {
	ctx = a.measurementContext(ctx)
	if !a.forceMu.TryLock() {
		return "", errors.New("Already running.")
	}
	defer a.forceMu.Unlock()
	switch mode {
	case "all":
		a.runProbeCycleForce(ctx, true)
		if err := ctx.Err(); err != nil {
			return "", err
		}
		a.forceTransfer(ctx)
		if err := ctx.Err(); err != nil {
			return "", err
		}
		a.runForcedDiag(ctx)
		if err := ctx.Err(); err != nil {
			return "", err
		}
		if err := a.runAssets(ctx, time.Now(), true, false); err != nil {
			return "", err
		}
		return "Ran all probes.", nil
	case "gated":
		a.forceTransfer(ctx)
		if err := ctx.Err(); err != nil {
			return "", err
		}
		if err := a.runAssets(ctx, time.Now(), false, true); err != nil {
			return "", err
		}
		a.runForcedDiag(ctx)
		return "Ran gated probes.", ctx.Err()
	case "icmp":
		a.runForcedDiag(ctx)
		return "Enabled diagnostics complete.", ctx.Err()
	default:
		return "", errors.New("unknown mode")
	}
}

func (a *App) runForcedDiag(ctx context.Context) {
	a.diagMu.Lock()
	defer a.diagMu.Unlock()
	if ctx.Err() == nil {
		a.insertSamples(ctx, a.forceDiag(ctx))
	}
}

func (a *App) forceTransfer(ctx context.Context) {
	ctx = a.measurementContext(ctx)
	a.transferMu.Lock()
	defer a.transferMu.Unlock()
	if ctx.Err() != nil {
		return
	}
	profile, err := setting(ctx, a.db, "profile")
	if err != nil {
		profile = "low"
	}
	if profileTransferInterval(profile) == 0 {
		return
	}
	limit := profileTransferBytes(profile)
	transferCtx, cancel := context.WithTimeout(ctx, transferProbeTimeout(limit))
	sample := probeHTTPStatusResolver(transferCtx, "transfer", transferURL(a.cfg.TransferURL, limit), limit, http.StatusOK, a.cfg.HTTPDNSAddr)
	sample.details.Forced = true
	cancel()
	if ctx.Err() != nil {
		return
	}
	if err := storeSample(ctx, a.db, &sample); err != nil {
		a.logger.Error("sample persistence failed", "error", err)
	}
	var issues []Sample
	observed := map[string]bool{"slow_transfer": true}
	if pathDegraded(sample) {
		issues = append(issues, incidentSample(sample, "slow_transfer"))
	}
	if probeHealthIssue(sample) {
		observed["probe_health"] = true
		issues = appendProbeHealth(issues, sample, "Transfer")
	}
	a.updateIncidents(ctx, issues, observed)
}

func (a *App) insertSamples(ctx context.Context, samples []Sample) {
	for _, sample := range samples {
		if sample.details == nil {
			sample.details = &probeDetails{}
		}
		sample.details.Forced = true
		if err := insertSample(ctx, a.db, sample); err != nil {
			a.logger.Error("sample persistence failed", "error", err)
		}
	}
}

func (a *App) correlateDNSIncident(ctx context.Context, issues []Sample) {
	if a.dnsAPI == nil || a.dnsAPI.plugin.Scripts["correlate_dns_query"] == "" {
		return
	}
	for index := range issues {
		if issues[index].Target != "local_dns" && issues[index].Target != "pihole_udp_path" && issues[index].Target != "pihole_tcp_path" {
			continue
		}
		probeTime := issues[index].dnsQueryAt
		if probeTime.IsZero() {
			probeTime = issues[index].CreatedAt
		}
		contextText, err := a.dnsAPI.correlate(ctx, probeTime, issues[index].dnsQueryName)
		if err != nil {
			a.logger.Warn("DNS API correlation failed", "provider", a.dnsAPI.plugin.ID, "error", err)
		}
		issues[index].incidentContext = contextText
		return
	}
}

func (a *App) aggregateSample(samples []Sample) Sample {
	aggregate, _, _ := a.diagnoseSamples(samples)
	return aggregate
}

func (a *App) diagnoseSamples(samples []Sample) (Sample, []Sample, map[string]bool) {
	aggregate := Sample{CreatedAt: time.Now(), ProbeType: "aggregate", Target: "internet", Severity: Info, Success: true, Message: "healthy"}
	// Alert routing and probe-health handling use the original named controls.
	// Only the diagnostic classifier filters missing measurements and merges peers.
	controls := extractControls(samples, false)
	alertClass, alertSeverity := controls.legacyAlert()
	diagnosis := classify(Snapshot{Samples: samples, Baseline: a.currentBaseline(context.Background(), samples)})
	var transfer Sample
	hasTransfer := false
	for _, sample := range samples {
		if sample.ProbeType == "transfer" {
			transfer, hasTransfer = sample, true
		}
	}
	pihole, hasPiHole := controls.pihole, controls.hasPihole
	piholeUDP, hasPiHoleUDP := controls.piholeUDP, controls.hasPiholeUDP
	publicDNS, hasPublic := controls.publicDNS, controls.hasPublic
	doh, hasDoH := controls.doh, controls.hasDoH
	httpSample, hasHTTP := controls.http, controls.hasHTTP
	hasTCP := len(controls.tcp) > 0
	tcp, anyTCPSuccess, allTCPFailed := worstTCP(controls.tcp)
	var issues []Sample
	observed := map[string]bool{
		"local_dns": hasPiHole && hasPiHoleUDP, "external_dns": hasPiHole && hasPiHoleUDP && hasPublic && hasDoH,
		"pihole_udp_path": hasPiHoleUDP, "pihole_tcp_path": hasPiHole,
		"direct_udp_path": hasPublic && hasDoH, "direct_doh_path": hasPublic && hasDoH,
		"tcp_connect": hasTCP, "internet_outage": hasPiHole && hasPiHoleUDP && hasPublic && hasDoH && hasTCP,
		"slow_ttfb": hasHTTP, "tls_handshake": hasHTTP, "internet_connectivity": hasHTTP,
		"slow_transfer":          hasTransfer,
		"wan_or_isp_packet_loss": hasTCP, "destination_or_route_specific": hasTCP,
		"tcp_connect_establishment": hasTCP, "tls_or_remote_service": hasHTTP,
		"http_or_server": hasHTTP, "dns_resolution_failure": hasPublic || hasDoH,
		"local_network_or_host": true, "host_or_nic": true, "gateway_or_router": true, "unknown": true,
		"probe_health": true,
	}
	observed[alertClass] = true
	if hasPiHole && hasPiHoleUDP && confirmedNetworkFailure(pihole) && confirmedNetworkFailure(piholeUDP) {
		issue := incidentSample(pihole, "local_dns")
		issue.includeWindows(piholeUDP)
		if hasPublic && hasDoH && confirmedNetworkFailure(publicDNS) && confirmedNetworkFailure(doh) {
			issue.Target = "external_dns"
			issue.includeWindows(publicDNS, doh)
		}
		issues = append(issues, issue)
	} else if hasPiHoleUDP && pathDegraded(piholeUDP) {
		issue := incidentSample(piholeUDP, "pihole_udp_path")
		issue.Message = "Local DNS UDP path degraded: " + piholeUDP.Message
		issues = append(issues, issue)
	}
	if hasPiHole && pathDegraded(pihole) && !(hasPiHoleUDP && confirmedNetworkFailure(pihole) && confirmedNetworkFailure(piholeUDP)) {
		issue := incidentSample(pihole, "pihole_tcp_path")
		issue.Message = "Local DNS TCP path degraded: " + pihole.Message
		issues = append(issues, issue)
	}
	if hasPublic && pathDegraded(publicDNS) {
		issue := incidentSample(publicDNS, "direct_udp_path")
		issue.Message = "Direct UDP DNS path degraded: " + publicDNS.Message
		issues = append(issues, issue)
	}
	if hasDoH && pathDegraded(doh) {
		issue := incidentSample(doh, "direct_doh_path")
		issue.Message = "Direct DoH path degraded: " + doh.Message
		issues = append(issues, issue)
	}
	issues = appendProbeHealth(issues, pihole, "Local DNS TCP")
	issues = appendProbeHealth(issues, piholeUDP, "Local DNS UDP")
	issues = appendProbeHealth(issues, publicDNS, "Direct UDP DNS")
	issues = appendProbeHealth(issues, doh, "Direct DoH")
	if hasTCP && pathDegraded(tcp) {
		category := alertClass
		if category == "unknown" || category == "local_dns" || category == "dns_resolution_failure" {
			category = "tcp_connect"
		}
		issue := incidentSample(tcp, category)
		for _, control := range controls.tcp {
			if control.diagnosticSymptom() {
				issue.includeWindows(control)
			}
		}
		issue.Message = diagnosis.Summary
		if issue.Message == "" {
			issue.Message = tcp.Message
		}
		issue.Severity = alertSeverity
		if severityRank(tcp.Severity) > severityRank(issue.Severity) {
			issue.Severity = tcp.Severity
		}
		issue.alertClass, issue.diagnosis = alertClass, &diagnosis
		issues = append(issues, issue)
	}
	issues = appendProbeHealth(issues, tcp, "TCP")
	if hasHTTP && pathDegraded(httpSample) && (!hasPiHole || pihole.Success) && (!hasTCP || anyTCPSuccess) {
		category := categoryFor(httpSample.forHTTPAlert())
		if alertClass == "tls_or_remote_service" || alertClass == "http_or_server" {
			category = alertClass
		}
		issue := incidentSample(httpSample, category)
		issue.alertClass, issue.diagnosis = alertClass, &diagnosis
		issues = append(issues, issue)
	}
	if hasHTTP {
		issues = appendProbeHealth(issues, httpSample, "HTTP")
	}
	if hasTransfer && pathDegraded(transfer) {
		issues = append(issues, incidentSample(transfer, "slow_transfer"))
	}
	issues = appendProbeHealth(issues, transfer, "Transfer")
	outageEvidence := hasPiHole && hasPiHoleUDP && hasPublic && hasDoH && hasTCP && confirmedNetworkFailure(pihole) && confirmedNetworkFailure(piholeUDP) && confirmedNetworkFailure(publicDNS) && confirmedNetworkFailure(doh) && allTCPFailed
	if outageEvidence {
		a.criticalCycles++
	} else {
		a.criticalCycles = 0
	}
	if a.criticalCycles >= 2 {
		critical := incidentSample(tcp, "internet_outage")
		critical.includeWindows(pihole, piholeUDP, publicDNS, doh)
		critical.includeWindows(controls.tcp...)
		critical.Severity, critical.Message = Critical, "Local DNS, direct UDP DNS, DNS-over-HTTPS, and direct TCP failed for consecutive cycles"
		issues = append(issues, critical)
	}
	dnsAvailable := (!hasPiHoleUDP && (!hasPiHole || measurementOK(pihole))) || (hasPiHoleUDP && measurementOK(piholeUDP))
	available := dnsAvailable && (!hasTCP || anyTCPSuccess) && (!hasHTTP || measurementOK(httpSample))
	for _, issue := range issues {
		if issue.Target == "probe_health" {
			continue
		}
		if severityRank(issue.Severity) > severityRank(aggregate.Severity) {
			aggregate = issue
		}
	}
	aggregate.CreatedAt, aggregate.ProbeType, aggregate.Success = time.Now(), "aggregate", available
	if len(issues) == 0 {
		aggregate.Target, aggregate.Message = "internet", "healthy"
	}
	return aggregate, issues, observed
}

func incidentSample(source Sample, category string) Sample {
	source.CreatedAt, source.ProbeType, source.Target = time.Now(), "aggregate", category
	return source
}

func pathDegraded(s Sample) bool {
	return s.Severity != Info && (confirmedNetworkFailure(s) || !probeHealthIssue(s))
}

func appendProbeHealth(issues []Sample, source Sample, name string) []Sample {
	if !probeHealthIssue(source) {
		return issues
	}
	issue := incidentSample(source, "probe_health")
	issue.Severity = Warning
	msg := source.Message
	if msg == "" {
		msg = "probe did not terminate after cancellation"
	}
	issue.Message = name + " probe internal/lifecycle error: " + msg
	return append(issues, issue)
}

func (a *App) updateIncident(ctx context.Context, sample Sample) {
	if sample.Severity == Info {
		observed := make(map[string]bool)
		for category := range a.incidentStates {
			observed[category] = true
		}
		a.updateIncidents(ctx, nil, observed)
		return
	}
	a.updateIncidents(ctx, []Sample{sample}, map[string]bool{sample.Target: true})
}

// The last issue still determines the alert, but earlier contributors can
// belong to different evidence windows, including before formal opening.
func (s *Sample) includeWindows(contributors ...Sample) {
	for _, previous := range contributors {
		if previous.windowID != 0 && previous.windowID != s.windowID {
			s.relatedWindows = append(s.relatedWindows, previous.windowID)
		}
		s.relatedWindows = append(s.relatedWindows, previous.relatedWindows...)
	}
}

func (a *App) updateIncidents(ctx context.Context, issues []Sample, observed map[string]bool) {
	ctx, flush := collectDeviceDiagnostics(ctx, "poll", a.recordDeviceDiagnostic)
	defer flush()
	a.incidentMu.Lock()
	defer a.incidentMu.Unlock()
	activeList, err := activeIncidents(ctx, a.db)
	if err != nil {
		a.logger.Error("incident lookup failed", "error", err)
		return
	}
	active := make(map[string]Incident)
	for _, incident := range activeList {
		active[incident.Category] = incident
		if a.incidentStates[incident.Category] == nil {
			a.incidentStates[incident.Category] = &incidentState{}
		}
	}
	current := make(map[string]Sample)
	for _, issue := range issues {
		if previous, ok := current[issue.Target]; ok {
			issue.includeWindows(previous)
		}
		current[issue.Target] = issue
		if a.incidentStates[issue.Target] == nil {
			a.incidentStates[issue.Target] = &incidentState{}
		}
	}
	for category, state := range a.incidentStates {
		issue, failing := current[category]
		incident, isActive := active[category]
		if !failing && !observed[category] {
			continue
		}
		if !failing {
			state.badCycles = 0
			state.peakIssue = Sample{}
			state.healthyCycles++
			healthyCyclesRequired := 3
			if strings.HasPrefix(category, "asset_cache_bust:") {
				healthyCyclesRequired = 1
			}
			if isActive && state.healthyCycles >= healthyCyclesRequired {
				if err := closeIncident(ctx, a.db, incident.ID); err != nil {
					a.logger.Error("incident close failed", "category", category, "error", err)
				}
			}
			continue
		}
		state.healthyCycles = 0
		state.badCycles++
		if !isActive {
			if state.badCycles == 1 || severityRank(issue.Severity) > severityRank(state.peakIssue.Severity) {
				issue.includeWindows(state.peakIssue)
				if issue.incidentContext == "" {
					issue.incidentContext = state.peakIssue.incidentContext
				}
				state.peakIssue = issue
			}
			if state.badCycles >= 2 {
				if wantsModemEvidence(issue) {
					_, _, _ = a.takeModemSample(ctx, false)
				}
				a.attachModemEvidence(ctx, &issue)
				a.attachModemEvidence(ctx, &state.peakIssue)
				if err := writeIncident(ctx, a.db, func(tx *sql.Tx) error {
					return openIncidentWithPeak(ctx, tx, issue, state.peakIssue)
				}); err != nil {
					a.logger.Error("incident creation failed", "category", category, "error", err)
				}
			}
			continue
		}
		peakSeverity := issue.Severity
		promotePeak := severityRank(issue.Severity) > severityRank(incident.Severity)
		if severityRank(incident.Severity) > severityRank(peakSeverity) {
			peakSeverity = incident.Severity
		}
		if err := writeIncident(ctx, a.db, func(tx *sql.Tx) error {
			return updateIncident(ctx, tx, incident.ID, issue, peakSeverity, promotePeak)
		}); err != nil {
			a.logger.Error("incident update failed", "category", category, "error", err)
		}
	}
	a.queueMail()
}

func worstTCP(samples []Sample) (Sample, bool, bool) {
	if len(samples) == 0 {
		return Sample{}, false, false
	}
	worst := samples[0]
	anyOK, allFailed := false, true
	for _, sample := range samples {
		if measurementOK(sample) {
			anyOK, allFailed = true, false
		}
		if severityRank(sample.Severity) > severityRank(worst.Severity) {
			worst = sample
		}
	}
	return worst, anyOK, allFailed
}

func (a *App) discoverLoop(ctx context.Context) {
	attempted := a.discoverISPHop(ctx)
	ticker := time.NewTicker(time.Hour)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			a.refreshNetInfo()
			attempted = a.discoverISPHop(ctx)
		case <-a.discoverISP:
			// Toggling discovery must not force repeated traceroutes.
			if attempted {
				continue
			}
			a.refreshNetInfo()
			attempted = a.discoverISPHop(ctx)
			if attempted {
				ticker.Reset(time.Hour)
			}
		}
	}
}

func (a *App) discoverISPHop(ctx context.Context) bool {
	a.netMu.Lock()
	if a.cfg.ISPHopAddr != "" || !a.currentDiagnostics().discoverHop() || ctx.Err() != nil {
		a.netMu.Unlock()
		return false
	}
	traceCtx, cancel := context.WithTimeout(ctx, 12*time.Second)
	defer cancel()
	a.cancelDiscovery = cancel
	a.netMu.Unlock()
	trace := a.trace
	if trace == nil {
		trace = execTrace
	}
	addr := a.cfg.PingInternetAddr
	if addr == "" {
		addr = "1.1.1.1"
	}
	sample := trace(traceCtx, addr, min(a.cfg.TracerouteMaxHops, 8))
	a.netMu.Lock()
	defer a.netMu.Unlock()
	if a.cancelDiscovery != nil && sample.details != nil && traceCtx.Err() != context.Canceled {
		if hop := pickISPHop(sample.details.Hops, a.netInfo.LANGateway); hop != "" {
			a.ispHop, a.netInfo.ISPHop = hop, hop
			a.netObservedAt = time.Now()
		}
	}
	a.cancelDiscovery = nil
	return true
}

func severityRank(s Severity) int {
	switch s {
	case Warning:
		return 1
	case Error:
		return 2
	case Critical:
		return 3
	default:
		return 0
	}
}

func profileTransferInterval(profile string) time.Duration {
	switch profile {
	case "low", "detailed":
		return 15 * time.Minute
	default:
		return 0
	}
}

func profileTransferBytes(profile string) int64 {
	if profile == "detailed" {
		return 5 * 1024 * 1024
	}
	return 256 * 1024
}

func transferProbeTimeout(bytes int64) time.Duration {
	duration := time.Duration(float64(bytes*8)/500_000*float64(time.Second)) + 10*time.Second
	if duration < 30*time.Second {
		return 30 * time.Second
	}
	return duration
}

func categoryFor(s Sample) string {
	if s.ProbeType == "aggregate" && s.Target != "" {
		return s.Target
	}
	if s.ProbeType == "dns" && s.Target == "pihole" {
		return "local_dns"
	}
	if s.ProbeType == "dns" {
		return "external_dns"
	}
	if s.ProbeType == "tcp" {
		return "tcp_connect"
	}
	if s.TLSMS > slowTLSMS {
		return "tls_handshake"
	}
	if s.TTFBMS > 1000 {
		return "slow_ttfb"
	}
	if s.ProbeType == "transfer" {
		return "slow_transfer"
	}
	return "internet_connectivity"
}

func (a *App) Handler() http.Handler { return a.routes() }
