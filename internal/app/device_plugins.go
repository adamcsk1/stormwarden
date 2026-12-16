package app

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	bundled "github.com/adamcsk1/stormwarden/plugins"
)

const pluginLimit = 64 << 10

type deviceAdapter interface {
	fetch(context.Context) (ModemSample, error)
	recoveryStatus(context.Context) (recoveryModemStatus, error)
	simCards(context.Context, string) ([2]deviceSIMCard, error)
	selectSIM(context.Context, deviceSIMCard, bool) error
	restartConnection(context.Context, string) error
}

var pythonInterpreter = sync.OnceValues(func() (string, error) {
	path, err := exec.LookPath("python3")
	if err != nil {
		path, err = exec.LookPath("python")
	}
	if err != nil {
		return "", err
	}
	// Windows App Execution Aliases need the user's environment to locate Python.
	if runtime.GOOS == "windows" {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		out, err := exec.CommandContext(ctx, path, "-I", "-S", "-c", "import sys; print(sys.executable)").Output()
		if err != nil {
			return "", err
		}
		path = strings.TrimSpace(string(out))
		if !filepath.IsAbs(path) {
			return "", errors.New("cannot locate Python executable")
		}
	}
	return path, nil
})

type pluginManifest struct {
	devicePlugin
	ManagedOverride *bool `json:"managed"`
}

type devicePlugin struct {
	embeddedScripts map[string]string
	record          func(deviceDiagnostic)
	ID              string            `json:"id"`
	Name            string            `json:"name"`
	Managed         bool              `json:"managed"`
	Scripts         map[string]string `json:"scripts"`
	TargetEnv       map[string]string `json:"target_env"`
	Builtin         string            `json:"builtin,omitempty"`
	Primary         bool              `json:"primary,omitempty"`
	PushTokenEnv    string            `json:"push_token_env"`
	token           [32]byte
	env             []string
	state           string
	gate            chan struct{}
}

func strictJSON(raw []byte, target any) error {
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if err := d.Decode(target); err != nil {
		return err
	}
	if d.Decode(new(any)) != io.EOF {
		return errors.New("unexpected trailing data")
	}
	return nil
}

const teltonikaScriptDir = "/opt/stormwarden/plugins/teltonika/"
const bundledManifest = teltonikaScriptDir + "devices.json"
const dnsScriptDir = "/opt/stormwarden/plugins/pihole/"

func dnsCapability(op string) bool {
	return op == "check_dns_health" || op == "correlate_dns_query"
}

func loadDevicePlugins(path string) ([]*devicePlugin, error) {
	if path == "" {
		return nil, nil
	}
	raw, err := os.ReadFile(path)
	if (path == bundledManifest || path == dnsScriptDir+"devices.json") && errors.Is(err, os.ErrNotExist) {
		raw, err = bundled.Files.ReadFile(strings.TrimPrefix(path, "/opt/stormwarden/plugins/"))
	}
	if err != nil {
		return nil, err
	}
	var manifests []pluginManifest
	if strictJSON(raw, &manifests) != nil {
		return nil, errors.New("invalid plugin configuration")
	}
	seen := newPluginRegistry()
	var plugins []*devicePlugin
	for i := range manifests {
		if err := seen.add(&manifests[i]); err != nil {
			return nil, fmt.Errorf("%s: %w", path, err)
		}
		plugins = append(plugins, &manifests[i].devicePlugin)
	}
	return plugins, nil
}

func configuredPlugins(path, dir string) ([]*devicePlugin, error) {
	if dir == "" {
		return loadDevicePlugins(path)
	}
	if path != "" {
		return nil, errors.New("set only one of STORMWARDEN_PLUGINS_FILE and STORMWARDEN_PLUGINS_DIR")
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	var plugins []*devicePlugin
	seen := newPluginRegistry()
	var managedFiles []string
	for _, entry := range entries {
		if entry.IsDir() || filepath.Ext(entry.Name()) != ".json" {
			continue
		}
		file := filepath.Join(dir, entry.Name())
		info, err := os.Stat(file)
		if err != nil {
			return nil, err
		}
		if !info.Mode().IsRegular() {
			return nil, fmt.Errorf("%s: expected a regular manifest file", file)
		}
		raw, err := os.ReadFile(file)
		if err != nil {
			return nil, err
		}
		var p pluginManifest
		if err := strictJSON(raw, &p); err != nil {
			return nil, fmt.Errorf("%s: invalid plugin manifest: %w", file, err)
		}
		if err := seen.add(&p); err != nil {
			return nil, fmt.Errorf("%s: %w", file, err)
		}
		if p.Managed {
			managedFiles = append(managedFiles, entry.Name())
		}
		plugins = append(plugins, &p.devicePlugin)
	}
	if len(managedFiles) > 1 && !seen.primary {
		return nil, fmt.Errorf("managed instances %s: mark one router primary", strings.Join(managedFiles, ", "))
	}
	return plugins, nil
}

type pluginRegistry struct {
	ids         map[string]bool
	tokens      map[[32]byte]bool
	dnsProvider *devicePlugin
	primary     bool
}

func newPluginRegistry() pluginRegistry {
	return pluginRegistry{ids: map[string]bool{}, tokens: map[[32]byte]bool{}}
}

func (seen *pluginRegistry) add(manifest *pluginManifest) error {
	p := &manifest.devicePlugin
	if !validRecoveryModemID(p.ID) || seen.ids[p.ID] {
		return errors.New("invalid or duplicate plugin ID")
	}
	seen.ids[p.ID] = true
	if manifest.ManagedOverride != nil {
		p.Managed = *manifest.ManagedOverride
	}
	if p.Builtin != "" {
		if p.Builtin != "teltonika" && p.Builtin != "pihole" {
			return errors.New("unknown builtin plugin")
		}
		if p.Scripts != nil {
			return errors.New("choose builtin or scripts, not both")
		}
		raw, err := bundled.Files.ReadFile(p.Builtin + "/devices.json")
		if err != nil {
			return err
		}
		var defaults []devicePlugin
		if err := strictJSON(raw, &defaults); err != nil || len(defaults) != 1 {
			return errors.New("invalid bundled manifest")
		}
		preset := defaults[0]
		if manifest.ManagedOverride != nil && p.Managed != preset.Managed {
			return fmt.Errorf("builtin %q requires managed=%t", p.Builtin, preset.Managed)
		}
		p.Scripts = preset.Scripts
		p.Managed = preset.Managed
		if p.Name == "" {
			p.Name = preset.Name
		}
		if p.TargetEnv == nil {
			p.TargetEnv = preset.TargetEnv
		}
	}
	if p.Primary {
		if !p.Managed || seen.primary {
			return errors.New("primary must identify a single managed router")
		}
		seen.primary = true
	}
	if !p.Managed {
		for op := range p.Scripts {
			if op != "read_events" && op != "read_radio" && !dnsCapability(op) {
				return errors.New("device controls require a managed instance")
			}
		}
	}
	if p.Name == "" {
		p.Name = p.ID
	}
	if len(p.Name) > 100 || strings.ContainsAny(p.Name, "\r\n\x00") {
		return errors.New("invalid plugin name")
	}
	if len(p.Scripts) == 0 && p.PushTokenEnv == "" {
		return errors.New("plugin needs a script or push token")
	}
	bundledRouter, bundledDNS := false, false
	for capability, script := range p.Scripts {
		switch capability {
		case "read_events", "read_radio", "read_sim_state", "read_modem_state", "activate_sim", "set_default_sim", "restart_connection", "check_dns_health", "correlate_dns_query":
		default:
			return errors.New("unknown plugin capability")
		}
		dir := teltonikaScriptDir
		if dnsCapability(capability) {
			dir = dnsScriptDir
			if p.Managed || (seen.dnsProvider != nil && seen.dnsProvider != p) {
				return errors.New("DNS API capabilities require one non-managed provider")
			}
			seen.dnsProvider = p
		}
		shipped := capability != "read_events" && filepath.ToSlash(filepath.Clean(script)) == dir+capability+".py"
		if !shipped && !filepath.IsAbs(script) {
			return errors.New("plugin script path must be absolute")
		}
		if shipped {
			if dnsCapability(capability) {
				bundledDNS = true
			} else {
				bundledRouter = true
			}
		}
		info, err := os.Stat(script)
		if shipped && errors.Is(err, os.ErrNotExist) {
			if p.embeddedScripts == nil {
				p.embeddedScripts = make(map[string]string)
			}
			p.embeddedScripts[capability] = strings.TrimPrefix(dir+capability+".py", "/opt/stormwarden/plugins/")
			continue
		}
		if err != nil || !info.Mode().IsRegular() {
			return errors.New("plugin script unavailable")
		}
	}
	shippedTarget := bundledRouter || bundledDNS
	allowHTTP := false
	for key, variable := range p.TargetEnv {
		switch key {
		case "URL", "USERNAME", "PASSWORD", "TOKEN", "ALLOW_INSECURE_HTTP", "INSECURE_SKIP_VERIFY":
		default:
			return errors.New("unknown plugin target setting")
		}
		value, ok := os.LookupEnv(variable)
		if !ok && shippedTarget {
			continue // Required settings are checked together below.
		}
		if !ok {
			return errors.New("plugin target environment variable missing")
		}
		if shippedTarget && (key == "ALLOW_INSECURE_HTTP" || key == "INSECURE_SKIP_VERIFY") && value != "" {
			flag, err := strconv.ParseBool(strings.ToLower(value))
			if err != nil {
				return fmt.Errorf("device %q: %s must be a boolean (for example true, false, 1, or 0)", p.ID, variable)
			}
			value = strconv.FormatBool(flag)
			if key == "ALLOW_INSECURE_HTTP" {
				allowHTTP = flag
			}
		}
		p.env = append(p.env, "STORMWARDEN_PLUGIN_TARGET_"+key+"="+value)
	}
	if shippedTarget {
		if err := p.validateBundledTarget(allowHTTP, bundledRouter, bundledDNS); err != nil {
			return err
		}
	}
	if p.PushTokenEnv != "" {
		value := os.Getenv(p.PushTokenEnv)
		p.token = sha256.Sum256([]byte(value))
		if len(value) < 32 || seen.tokens[p.token] {
			return errors.New("push tokens must be distinct and at least 32 bytes")
		}
		seen.tokens[p.token] = true
	}
	return nil
}

func (p *devicePlugin) validateBundledTarget(allowHTTP, router, dns bool) error {
	label := func(key string) string {
		if variable := p.TargetEnv[key]; variable != "" {
			return variable
		}
		return "an environment variable mapped by target_env." + key
	}
	raw := os.Getenv(p.TargetEnv["URL"])
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Hostname() == "" || u.User != nil || strings.ContainsAny(raw, "?# \t\r\n") {
		return fmt.Errorf("device %q: supply an HTTP(S) URL in %s with a host and without credentials, query, or fragment", p.ID, label("URL"))
	}
	if port := u.Port(); port != "" {
		if _, err := strconv.ParseUint(port, 10, 16); err != nil {
			return fmt.Errorf("device %q: invalid port in %s", p.ID, label("URL"))
		}
	}
	if u.Scheme == "http" && !allowHTTP {
		return fmt.Errorf("device %q: HTTP requires setting %s to true", p.ID, label("ALLOW_INSECURE_HTTP"))
	}
	if dns && os.Getenv(p.TargetEnv["PASSWORD"]) == "" {
		return fmt.Errorf("device %q: set %s", p.ID, label("PASSWORD"))
	}
	if router && os.Getenv(p.TargetEnv["TOKEN"]) == "" && (os.Getenv(p.TargetEnv["USERNAME"]) == "" || os.Getenv(p.TargetEnv["PASSWORD"]) == "") {
		return fmt.Errorf("device %q: set %s or both %s and %s", p.ID, label("TOKEN"), label("USERNAME"), label("PASSWORD"))
	}
	return nil
}

type boundedOutput struct{ data bytes.Buffer }

// Discard excess stderr without interfering with the plugin's exit status.
type diagnosticOutput struct{ data bytes.Buffer }

func (b *diagnosticOutput) Write(p []byte) (int, error) {
	b.data.Write(p[:min(len(p), pluginLimit-b.data.Len())])
	return len(p), nil
}

func (b *boundedOutput) Write(p []byte) (int, error) {
	if b.data.Len()+len(p) > pluginLimit {
		return 0, errors.New("plugin output too large")
	}
	return b.data.Write(p)
}

func (p *devicePlugin) run(ctx context.Context, capability string, args any) ([]byte, error) {
	return p.invoke(ctx, capability, args, nil)
}

func (p *devicePlugin) invoke(ctx context.Context, capability string, args any, finishedAt *time.Time) ([]byte, error) {
	script := p.Scripts[capability]
	if script == "" {
		return nil, errors.New("unsupported capability")
	}
	input, err := json.Marshal(map[string]any{"version": 1, "capability": capability, "arguments": args})
	if err != nil {
		return nil, err
	}
	timeout := 5 * time.Second
	if dnsCapability(capability) {
		timeout = 10 * time.Second // Authentication, two reads and logout can each take two seconds.
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	select {
	case p.gate <- struct{}{}:
		defer func() { <-p.gate }()
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	python, err := pythonInterpreter()
	if err != nil {
		return nil, err
	}
	cmd := exec.CommandContext(ctx, python, "-B", script)
	cmd.WaitDelay = time.Second
	cmd.Env = append([]string{"PYTHONNOUSERSITE=1", "STORMWARDEN_PLUGIN_STATE_DIR=" + p.state}, p.env...)
	cmd.Stdin = bytes.NewReader(input)
	var output boundedOutput
	cmd.Stdout = &output
	var progress diagnosticOutput
	cmd.Stderr = &progress
	if err = cmd.Start(); err == nil {
		err = cmd.Wait()
		// Stamp every process that ran, including failures, before releasing the device gate.
		if finishedAt != nil {
			*finishedAt = time.Now().UTC()
		}
	}
	if err != nil {
		lines := bytes.Split(progress.data.Bytes(), []byte("\n"))
		for i := len(lines) - 2; i >= 0; i-- {
			raw, ok := bytes.CutPrefix(lines[i], []byte("stormwarden-diagnostics:"))
			var records []deviceDiagnostic
			if ok && strictJSON(raw, &records) == nil && len(records) > 0 {
				if errors.Is(ctx.Err(), context.DeadlineExceeded) && records[len(records)-1].Result == "request_failed" {
					records[len(records)-1].Result = "timeout"
				}
				appendPluginDiagnostics(ctx, capability, records)
				break
			}
		}
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, errors.New("plugin invocation failed")
	}
	raw := output.data.Bytes()
	var response struct {
		Result      json.RawMessage    `json:"result"`
		Error       string             `json:"error"`
		Status      int                `json:"error_status"`
		Diagnostics []deviceDiagnostic `json:"diagnostics"`
	}
	if strictJSON(raw, &response) != nil {
		return raw, nil
	}
	appendPluginDiagnostics(ctx, capability, response.Diagnostics)
	if response.Status >= 200 && response.Status <= 599 && response.Status != 200 {
		return nil, deviceHTTPError(response.Status)
	}
	if response.Error == "timeout" {
		return nil, context.DeadlineExceeded
	}
	if response.Error != "" {
		return nil, errors.New("device request failed")
	}
	return response.Result, nil
}

func appendPluginDiagnostics(ctx context.Context, capability string, records []deviceDiagnostic) {
	if attempt, ok := ctx.Value(deviceAttemptKey{}).(*deviceAttempt); ok {
		for _, d := range records {
			if !slices.Contains([]string{"login", capability}, d.Operation) || !slices.Contains([]string{"connection", "tcp_connect", "tls_handshake", "write_request", "response_headers", "response_body", "complete"}, d.Stage) || !slices.Contains([]string{"ok", "http_error", "request_failed", "timeout"}, d.Result) {
				continue
			}
			d.Source = ""
			d.Trigger, d.CreatedAt, d.TimeoutMS = attempt.trigger, time.Now().UTC(), 5000
			d.LockWaitMS = float64(attempt.lockWait) / float64(time.Millisecond)
			attempt.records = append(attempt.records, d)
		}
	}
}

// Standalone binaries need no installation-relative path or trusted working directory.
func (p *devicePlugin) prepareBundledScripts() error {
	if len(p.embeddedScripts) == 0 {
		return nil
	}
	dir := filepath.Join(p.state, "scripts")
	if err := os.Mkdir(dir, 0700); err != nil {
		return err
	}
	// Each shipped entry point imports its sibling helper.
	dirs := map[string]bool{}
	for _, name := range p.embeddedScripts {
		dirs[strings.SplitN(name, "/", 2)[0]] = true
	}
	for bundle := range dirs {
		entries, err := bundled.Files.ReadDir(bundle)
		if err != nil {
			return err
		}
		if err := os.Mkdir(filepath.Join(dir, bundle), 0700); err != nil {
			return err
		}
		for _, entry := range entries {
			if filepath.Ext(entry.Name()) != ".py" {
				continue
			}
			raw, err := bundled.Files.ReadFile(bundle + "/" + entry.Name())
			if err != nil {
				return err
			}
			if err = os.WriteFile(filepath.Join(dir, bundle, entry.Name()), raw, 0600); err != nil {
				return err
			}
		}
	}
	scripts := make(map[string]string, len(p.Scripts))
	for op, script := range p.Scripts {
		scripts[op] = script
		if name, ok := p.embeddedScripts[op]; ok {
			scripts[op] = filepath.Join(dir, name)
		}
	}
	p.Scripts = scripts
	return nil
}

func (p *devicePlugin) hasManagedStatus() bool {
	return p.Managed && p.Scripts["read_modem_state"] != ""
}

func (c Config) managedDevice() *devicePlugin {
	for _, p := range c.Plugins {
		if p.Primary {
			return p
		}
	}
	for _, p := range c.Plugins {
		if p.Managed {
			return p
		}
	}
	return nil
}
func sourceID(ids []string) string {
	if len(ids) > 0 && ids[0] != "" {
		return ids[0]
	}
	return "teltonika"
}
func (a *App) deviceID() string {
	if p := a.cfg.managedDevice(); p != nil {
		return p.ID
	}
	return "teltonika"
}
func (a *App) DisplayName() string { return a.deviceName(a.deviceID()) }
func (a *App) deviceName(id string) string {
	for _, p := range a.cfg.Plugins {
		if p.ID == id {
			return p.Name
		}
	}
	if id == "" || id == "teltonika" {
		return "Teltonika"
	}
	return id
}
func (a *App) supportsDevice(ops ...string) bool {
	if a.device == nil {
		return false
	}
	if p := a.cfg.managedDevice(); p != nil {
		for _, op := range ops {
			if p.Scripts[op] == "" {
				return false
			}
		}
	}
	return true
}

func (p *devicePlugin) fetch(ctx context.Context) (ModemSample, error) {
	ctx, flush := collectDeviceDiagnostics(ctx, "poll", p.record)
	defer flush()
	raw, err := p.run(ctx, "read_radio", nil)
	if err != nil {
		return ModemSample{}, err
	}
	r, err := decodePluginRecord(raw, false)
	if err != nil || r.Type != "radio_sample" {
		return ModemSample{}, errPluginRecord
	}
	s := r.sample()
	s.record = &r
	s.Message = s.evidenceLine()
	return s, nil
}

func (p *devicePlugin) recoveryStatus(ctx context.Context) (recoveryModemStatus, error) {
	ctx, flush := collectDeviceDiagnostics(ctx, "recovery", p.record)
	defer flush()
	var observedAt time.Time
	raw, err := p.invoke(ctx, "read_modem_state", nil, &observedAt)
	if err != nil {
		return recoveryModemStatus{}, err
	}
	var result struct {
		ID, SIM         string
		Safe, Connected bool
		SwitchSafe      bool   `json:"switch_safe"`
		HardwareID      string `json:"hardware_id"`
		Radio           pluginRecord
		Diagnostics     json.RawMessage
	}
	if strictJSON(raw, &result) != nil || !validRecoveryModemID(result.ID) || ((result.Safe || result.SwitchSafe) && result.SIM != "1" && result.SIM != "2") {
		return recoveryModemStatus{}, errPluginRecord
	}
	carrier := result.Radio.sample().CarrierNetwork()
	if result.HardwareID != "" && !validRecoveryModemID(result.HardwareID) {
		return recoveryModemStatus{}, errPluginRecord
	}
	status := recoveryModemStatus{ID: result.ID, HardwareID: result.HardwareID, SIM: result.SIM, Safe: result.Safe, SwitchSafe: result.SwitchSafe, Connected: result.Connected, FiveG: carrier == "5G NR", Fallback: carrier == "LTE"}
	status.observedAt = observedAt
	var detail *radioDetail
	if strictJSON(result.Diagnostics, &detail) == nil && detail != nil && detail.valid() {
		status.detail = detail
	}
	return status, nil
}

func (p *devicePlugin) simCards(ctx context.Context, id string) ([2]deviceSIMCard, error) {
	raw, err := p.run(ctx, "read_sim_state", map[string]string{"modem": id})
	if err != nil {
		return [2]deviceSIMCard{}, err
	}
	var rows []struct {
		ID      string `json:"id"`
		Slot    int    `json:"slot"`
		Default *bool  `json:"default"`
	}
	var cards [2]deviceSIMCard
	if strictJSON(raw, &rows) != nil || len(rows) != 2 {
		return cards, errors.New("expected two physical slots")
	}
	for _, row := range rows {
		if row.Slot < 1 || row.Slot > 2 || row.Default == nil || !validRecoveryModemID(row.ID) || cards[row.Slot-1].ID != "" {
			return cards, errPluginRecord
		}
		primary := "0"
		if *row.Default {
			primary = "1"
		}
		cards[row.Slot-1] = deviceSIMCard{ID: row.ID, Position: strconv.Itoa(row.Slot), Primary: primary, Modem: id}
	}
	if cards[0].Primary == cards[1].Primary || cards[0].ID == cards[1].ID {
		return cards, errPluginRecord
	}
	return cards, nil
}

func (p *devicePlugin) command(ctx context.Context, op string, args any) error {
	raw, err := p.run(ctx, op, args)
	if err != nil {
		return err
	}
	var result struct {
		Accepted bool `json:"accepted"`
	}
	if strictJSON(raw, &result) != nil || !result.Accepted {
		return errors.New("unconfirmed command")
	}
	return nil
}

func (p *devicePlugin) selectSIM(ctx context.Context, card deviceSIMCard, activate bool) error {
	op := "set_default_sim"
	if activate {
		op = "activate_sim"
	}
	return p.command(ctx, op, map[string]string{"modem": card.Modem, "id": card.ID, "slot": card.Position})
}
func (p *devicePlugin) restartConnection(ctx context.Context, id string) error {
	ctx, flush := collectDeviceDiagnostics(ctx, "recovery", p.record)
	defer flush()
	return p.command(ctx, "restart_connection", map[string]string{"modem": id})
}
