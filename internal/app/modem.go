package app

import (
	"context"
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"time"
)

const (
	devicePollInterval = 5 * time.Minute
	deviceTimeout      = 5 * time.Second
)

var modemEvidenceCategories = map[string]bool{
	"internet_outage":        true,
	"wan_or_isp_packet_loss": true,
	"dns_resolution_failure": true,
	"external_dns":           true,
}

type ModemSample struct {
	caCountReported bool
	record          *pluginRecord
	Source          string    `json:"source,omitempty"`
	ID              int64     `json:"id"`
	CreatedAt       time.Time `json:"created_at"`
	RSSI            *float64  `json:"rssi,omitempty"`
	RSRP            *float64  `json:"rsrp,omitempty"`
	RSRQ            *float64  `json:"rsrq,omitempty"`
	SINR            *float64  `json:"sinr,omitempty"`
	RSCP            *float64  `json:"rscp,omitempty"`
	EcIo            *float64  `json:"ecio,omitempty"`
	CACount         int       `json:"ca_count"`
	Band            string    `json:"band,omitempty"`
	CABands         string    `json:"ca_bands,omitempty"`
	Operator        string    `json:"operator,omitempty"`
	NetworkType     string    `json:"network_type,omitempty"`
	CellID          string    `json:"cell_id,omitempty"`
	TAC             string    `json:"tac,omitempty"`
	LTEPCI          string    `json:"lte_pci,omitempty"`
	NRPCI           string    `json:"nr_pci,omitempty"`
	EARFCN          string    `json:"earfcn,omitempty"`
	NRARFCN         string    `json:"nr_arfcn,omitempty"`
	MCC             string    `json:"mcc,omitempty"`
	MNC             string    `json:"mnc,omitempty"`
	Message         string    `json:"message,omitempty"`
}

type deviceHTTPError int

func (e deviceHTTPError) Error() string { return fmt.Sprintf("device HTTP %d", int(e)) }

func (s ModemSample) hasRadio() bool {
	return s.RSSI != nil || s.RSRP != nil || s.RSRQ != nil || s.SINR != nil || s.RSCP != nil || s.EcIo != nil
}

// Older samples can contain counts inferred from bands instead of a modem reading.
func (s *ModemSample) ReportedCACount() *int {
	if !s.caCountReported {
		return nil
	}
	return &s.CACount
}

var (
	nrCarrierBand  = regexp.MustCompile(`(?i)^(?:5G\s+)?(?:NR\s+)?N[1-9][0-9]{0,2}$`)
	lteCarrierBand = regexp.MustCompile(`(?i)^(?:4G\s+)?(?:LTE\s+)?B[1-9][0-9]{0,2}$`)
)

// CarrierNetwork uses radio evidence, not the router's advertised connection mode.
func (s ModemSample) CarrierNetwork() string {
	if validRadioChannel(s.NRARFCN, 1, 3279165) {
		return "5G NR"
	}
	hasLTE := validRadioChannel(s.EARFCN, 0, 262143)
	for _, band := range strings.FieldsFunc(s.Band+"+"+s.CABands, func(r rune) bool { return r == '+' || r == ',' }) {
		band = strings.TrimSpace(band)
		if nrCarrierBand.MatchString(band) {
			return "5G NR"
		}
		hasLTE = hasLTE || lteCarrierBand.MatchString(band)
	}
	if hasLTE {
		return "LTE"
	}
	return "Unknown"
}

func validRadioChannel(value string, min, max uint64) bool {
	n, err := strconv.ParseUint(strings.TrimSpace(value), 10, 32)
	return err == nil && n >= min && n <= max
}

func (s ModemSample) evidenceLine() string {
	if !s.hasRadio() && s.Operator == "" && s.NetworkType == "" {
		return ""
	}
	parts := []string{"modem"}
	if s.RSRP != nil {
		parts = append(parts, fmt.Sprintf("rsrp=%.0fdBm", *s.RSRP))
	}
	if s.RSRQ != nil {
		parts = append(parts, fmt.Sprintf("rsrq=%.0fdB", *s.RSRQ))
	}
	if s.SINR != nil {
		parts = append(parts, fmt.Sprintf("sinr=%.1fdB", *s.SINR))
	}
	if s.RSSI != nil {
		parts = append(parts, fmt.Sprintf("rssi=%.0fdBm", *s.RSSI))
	}
	if s.RSCP != nil {
		parts = append(parts, fmt.Sprintf("RSCP: %g dBm", *s.RSCP))
	}
	if s.EcIo != nil {
		parts = append(parts, fmt.Sprintf("Ec/Io: %g dB", *s.EcIo))
	}
	if s.Band != "" {
		parts = append(parts, "band="+s.Band)
	}
	if count := s.ReportedCACount(); count != nil {
		parts = append(parts, fmt.Sprintf("ca=%d", *count))
	}
	if s.CABands != "" && s.CABands != s.Band {
		parts = append(parts, "bands="+s.CABands)
	}
	if s.Operator != "" {
		parts = append(parts, "operator="+s.Operator)
	}
	if s.NetworkType != "" {
		parts = append(parts, "type="+s.NetworkType)
	}
	if s.CellID != "" {
		parts = append(parts, "cell="+s.CellID)
	}
	if g := radioGrade(s); g != "" {
		parts = append(parts, "grade="+g)
	}
	return strings.Join(parts, " ")
}

func gradeRank(g string) int {
	switch g {
	case "good":
		return 1
	case "fair":
		return 2
	case "poor":
		return 3
	default:
		return 0
	}
}

func rsrpGrade(v float64) string {
	switch {
	case v >= -80:
		return "excellent"
	case v >= -90:
		return "good"
	case v >= -100:
		return "fair"
	default:
		return "poor"
	}
}

func rsrqGrade(v float64) string {
	switch {
	case v >= -10:
		return "excellent"
	case v >= -15:
		return "good"
	case v > -20:
		return "fair"
	default:
		return "poor"
	}
}

func sinrGrade(v float64) string {
	switch {
	case v >= 20:
		return "excellent"
	case v >= 13:
		return "good"
	case v > 0:
		return "fair"
	default:
		return "poor"
	}
}

func radioGrade(s ModemSample) string {
	worst := ""
	consider := func(g string) {
		if g == "" {
			return
		}
		if worst == "" || gradeRank(g) > gradeRank(worst) {
			worst = g
		}
	}
	if s.RSRP != nil {
		consider(rsrpGrade(*s.RSRP))
	}
	if s.RSRQ != nil {
		consider(rsrqGrade(*s.RSRQ))
	}
	if s.SINR != nil {
		consider(sinrGrade(*s.SINR))
	}
	return worst
}

func (a *App) modemLoop(ctx context.Context) {
	if !a.supportsDevice("read_radio") {
		return
	}
	a.pollModem(ctx)
	ticker := time.NewTicker(devicePollInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			a.pollModem(ctx)
		}
	}
}

func (a *App) pollModem(ctx context.Context) {
	if a.device == nil {
		return
	}
	sample, skipped, err := a.takeModemSample(ctx, false)
	if !skipped || sample.hasRadio() {
		a.radioHealthMu.Lock()
		if a.radioHealth.CheckedAt.IsZero() {
			a.radioHealth = a.radioCheckResult(radioHealthMessage(sample), err)
		}
		a.radioHealthMu.Unlock()
	}
	if skipped {
		return
	}
	if err != nil {
		a.logger.Error("device radio poll failed", "source", a.deviceID(), "error", deviceErrorCategory(err))
		return
	}
	a.updateRadioIncident(ctx, sample)
}

func (a *App) takeModemSample(ctx context.Context, force bool) (ModemSample, bool, error) {
	if !a.supportsDevice("read_radio") {
		return ModemSample{}, true, nil
	}
	trigger := "poll"
	if force {
		trigger = "manual"
	}
	ctx, flush := collectDeviceDiagnostics(ctx, trigger, a.recordDeviceDiagnostic)
	defer flush()
	lockStart := time.Now()
	if force {
		a.modemMu.Lock()
	} else if !a.modemMu.TryLock() {
		return ModemSample{}, true, nil
	}
	defer a.modemMu.Unlock()
	attempt := ctx.Value(deviceAttemptKey{}).(*deviceAttempt)
	attempt.lockWait = time.Since(lockStart)
	if !force && !a.lastModemAttempt.IsZero() && time.Since(a.lastModemAttempt) < devicePollInterval {
		return ModemSample{}, true, nil
	}
	a.lastModemAttempt = time.Now()
	root := a.historyOwner()
	generation := root.historyGeneration.Load()
	if a.supportsDevice("read_modem_state") {
		h := &a.evidence.wan
		defer h.finish(h.begin(a.lastModemAttempt), nil)
	}
	pollCtx, cancel := context.WithTimeout(ctx, deviceTimeout)
	defer cancel()
	sample, err := a.device.fetch(pollCtx)
	attempt.records = append(attempt.records, deviceDiagnostic{
		CreatedAt: a.lastModemAttempt.UTC(), Operation: "fetch", Trigger: trigger,
		Stage: "complete", Result: deviceErrorCategory(err),
		ElapsedMS:  float64(time.Since(a.lastModemAttempt)) / float64(time.Millisecond),
		LockWaitMS: float64(attempt.lockWait) / float64(time.Millisecond),
		TimeoutMS:  float64(deviceTimeout.Milliseconds()),
	})
	if err != nil {
		return ModemSample{}, false, err
	}
	root.dataMu.RLock()
	defer root.dataMu.RUnlock()
	if generation != root.historyGeneration.Load() {
		return ModemSample{}, true, nil
	}
	if sample.CreatedAt.IsZero() {
		sample.CreatedAt = time.Now()
	}
	sample.Source = a.deviceID()
	if sample.record != nil {
		inserted, err := a.persistPluginRecord(ctx, a.cfg.managedDevice(), *sample.record, false)
		return sample, !inserted && err == nil, err
	}
	if err := insertModemSample(ctx, a.db, sample); err != nil {
		a.logger.Error("modem sample persistence failed", "error", err)
	}
	return sample, false, nil
}

func (a *App) updateRadioIncident(ctx context.Context, s ModemSample) {
	if a.host != nil {
		a.host.updateRadioIncident(ctx, s)
		return
	}
	if s.record != nil {
		// Plugin evidence was graded in the transaction that stored the reading.
		return
	}
	a.applyRadioIncident(ctx, s)
}
func radioIncidentCategory(source string) string {
	if source == "" || source == "teltonika" {
		return "radio_poor"
	}
	return "radio_poor:" + source
}

func radioIncidentSource(category string) string {
	if category == "radio_poor" {
		return "teltonika"
	}
	if id, ok := strings.CutPrefix(category, "radio_poor:"); ok && validRecoveryModemID(id) {
		return id
	}
	return ""
}

func (a *App) applyRadioIncident(ctx context.Context, s ModemSample) {
	if radioGrade(s) == "" {
		return
	}
	category := radioIncidentCategory(s.Source)
	observed := map[string]bool{category: true}
	if radioGrade(s) != "poor" {
		a.updateIncidents(ctx, nil, observed)
		return
	}
	issue := Sample{
		CreatedAt:       time.Now(),
		ProbeType:       "aggregate",
		Target:          category,
		Severity:        Error,
		Message:         a.deviceName(s.Source) + " radio poor: " + s.evidenceLine(),
		incidentContext: s.evidenceLine(),
	}
	a.updateIncidents(ctx, []Sample{issue}, observed)
}

func wantsModemEvidence(issue Sample) bool {
	class := issue.alertClass
	if class == "" && issue.diagnosis != nil {
		class = issue.diagnosis.Classification
	}
	return modemEvidenceCategories[issue.Target] || modemEvidenceCategories[class]
}

func (a *App) attachModemEvidence(ctx context.Context, issue *Sample) {
	if issue == nil || !wantsModemEvidence(*issue) {
		return
	}
	line := a.modemEvidenceLine(ctx)
	if line == "" {
		return
	}
	if issue.incidentContext == "" {
		issue.incidentContext = line
		return
	}
	if !strings.Contains(issue.incidentContext, line) {
		issue.incidentContext += "\n" + line
	}
}

func (a *App) modemEvidenceLine(ctx context.Context) string {
	sample, err := latestModemSample(ctx, a.db, a.deviceID())
	if err != nil || sample == nil {
		return ""
	}
	return sample.evidenceLine()
}
