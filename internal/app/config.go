package app

import (
	"errors"
	"net"
	"net/netip"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"
)

type TCPControl struct {
	Name    string
	Address string
}

type Config struct {
	diagnosticSettings
	seedDiagnosticsFromEnv bool
	MQTT                   mqttConfig
	Plugins                []*devicePlugin
	BaseHref               string
	ListenAddr             string
	Password               string
	DataPath               string
	ExportDir              string
	LocalDNSAddr           string
	PublicDNS              string
	DoHURL                 string
	AssetTargets           string
	HTTPURL                string
	HTTPDNSAddr            string
	TransferURL            string
	HTTPExpectedStatus     int
	Timezone               *time.Location
	CookieSecure           bool
	PingPiholeAddr         string
	GatewayAddr            string
	ISPHopAddr             string
	PingInternetAddr       string
	BurstCount             int
	BurstInterval          time.Duration
	BurstCooldown          time.Duration
	BurstTimeout           time.Duration
	TCPControls            []TCPControl
	TracerouteMaxHops      int
	TracerouteCooldown     time.Duration
	SMTPHost               string
	SMTPPort               int
	SMTPUser               string
	SMTPPassword           string
	SMTPFrom               string
	SMTPTo                 string
	SMTPStartTLS           bool
	SMTPSSL                bool
	SMTPInsecureSkipVerify bool
}

var defaultTCPControls = []TCPControl{
	{Name: "cloudflare", Address: "1.1.1.1:443"},
	{Name: "google", Address: "8.8.8.8:443"},
	{Name: "quad9", Address: "9.9.9.9:443"},
}

func LoadConfig() (Config, error) {
	baseHref, err := normalizeBaseHref(os.Getenv("BASE_HREF"))
	if err != nil {
		return Config{}, err
	}
	password := os.Getenv("APP_PASSWORD")
	if password == "" {
		return Config{}, errors.New("APP_PASSWORD is required")
	}
	location, err := time.LoadLocation(env("APP_TIMEZONE", "Europe/Budapest"))
	if err != nil {
		return Config{}, err
	}
	secure, err := strconv.ParseBool(env("APP_COOKIE_SECURE", "false"))
	if err != nil {
		return Config{}, errors.New("APP_COOKIE_SECURE must be true or false")
	}
	if _, set := os.LookupEnv("PIHOLE_DNS_ADDR"); set {
		return Config{}, errors.New("PIHOLE_DNS_ADDR was renamed to LOCAL_DNS_ADDR; update your environment")
	}
	expectedStatus, err := strconv.Atoi(env("HTTP_EXPECTED_STATUS", "204"))
	if err != nil || expectedStatus < 0 || expectedStatus > 599 || (expectedStatus > 0 && expectedStatus < 100) {
		return Config{}, errors.New("HTTP_EXPECTED_STATUS must be 0 or a valid HTTP status")
	}
	localDNSAddr := env("LOCAL_DNS_ADDR", "127.0.0.1:53")
	assetTargets := env("ASSET_PROBES", defaultAssetTargets)
	if _, err := parseAssetTargets(assetTargets); err != nil {
		return Config{}, err
	}
	controls, err := parseTCPControls(env("TCP_CONTROLS", "cloudflare|1.1.1.1:443;google|8.8.8.8:443;quad9|9.9.9.9:443"))
	if err != nil {
		return Config{}, err
	}
	burstCount, err := envInt("DIAG_BURST_COUNT", 10)
	if err != nil || burstCount < 1 || burstCount > 20 {
		return Config{}, errors.New("DIAG_BURST_COUNT must be 1-20")
	}
	burstIntervalMS, err := envInt("DIAG_BURST_INTERVAL_MS", 150)
	if err != nil || burstIntervalMS < 50 || burstIntervalMS > 1000 {
		return Config{}, errors.New("DIAG_BURST_INTERVAL_MS must be 50-1000")
	}
	burstCooldown, err := envDuration("DIAG_BURST_COOLDOWN", "2m")
	if err != nil {
		return Config{}, errors.New("DIAG_BURST_COOLDOWN must be a duration")
	}
	burstTimeout, err := envDuration("DIAG_BURST_TIMEOUT", "8s")
	if err != nil {
		return Config{}, errors.New("DIAG_BURST_TIMEOUT must be a duration")
	}
	traceHops, err := envInt("TRACEROUTE_MAX_HOPS", 15)
	if err != nil || traceHops < 3 || traceHops > 30 {
		return Config{}, errors.New("TRACEROUTE_MAX_HOPS must be 3-30")
	}
	traceCooldown, err := envDuration("TRACEROUTE_COOLDOWN", "10m")
	if err != nil {
		return Config{}, errors.New("TRACEROUTE_COOLDOWN must be a duration")
	}
	smtpHost := strings.TrimSpace(os.Getenv("SMTP_HOST"))
	smtpTo := strings.TrimSpace(os.Getenv("SMTP_TO"))
	if (smtpHost == "") != (smtpTo == "") {
		return Config{}, errors.New("SMTP_HOST and SMTP_TO must be set together")
	}
	if smtpTo != "" && len(smtpRecipients(smtpTo)) == 0 {
		return Config{}, errors.New("SMTP_TO must list at least one recipient")
	}
	smtpPort, err := envInt("SMTP_PORT", 587)
	if err != nil || smtpPort < 1 || smtpPort > 65535 {
		return Config{}, errors.New("SMTP_PORT must be between 1 and 65535")
	}
	smtpStartTLS, err := envBool("SMTP_STARTTLS", true)
	if err != nil {
		return Config{}, err
	}
	smtpSSL, err := envBool("SMTP_SSL", false)
	if err != nil {
		return Config{}, err
	}
	smtpInsecure, err := envBool("SMTP_INSECURESKIPVERIFY", false)
	if err != nil {
		return Config{}, err
	}
	plugins, err := configuredPlugins(os.Getenv("STORMWARDEN_PLUGINS_FILE"), os.Getenv("STORMWARDEN_PLUGINS_DIR"))
	if err != nil {
		return Config{}, err
	}
	mqtt, err := loadMQTTConfig()
	if err != nil {
		return Config{}, err
	}
	diagnostics, err := loadDiagnosticConfig(plugins)
	if err != nil {
		return Config{}, err
	}
	httpURL := env("HTTP_PROBE_URL", "https://www.google.com/generate_204")
	u, err := url.Parse(httpURL)
	if err != nil || u.Hostname() == "" || (u.Scheme != "https" && u.Scheme != "http") {
		return Config{}, errors.New("HTTP_PROBE_URL must be an absolute HTTP(S) URL")
	}
	if u.Port() != "" {
		if port, err := strconv.ParseUint(u.Port(), 10, 16); err != nil || port == 0 {
			return Config{}, errors.New("HTTP_PROBE_URL port must be between 1 and 65535")
		}
	}
	return Config{
		diagnosticSettings:     diagnosticSettings{Diagnostics: diagnostics},
		seedDiagnosticsFromEnv: true,
		MQTT:                   mqtt,
		Plugins:                plugins,
		BaseHref:               baseHref,
		ListenAddr:             env("APP_LISTEN_ADDR", ":8080"),
		Password:               password,
		DataPath:               configuredDataPath(),
		ExportDir:              env("EXPORT_DIR", "data/exports"),
		LocalDNSAddr:           localDNSAddr,
		PublicDNS:              env("PUBLIC_DNS_ADDR", "1.1.1.1:53"),
		DoHURL:                 env("DOH_PROBE_URL", "https://1.1.1.1/dns-query"),
		AssetTargets:           assetTargets,
		HTTPURL:                httpURL,
		HTTPDNSAddr:            env("HTTP_DNS_ADDR", localDNSAddr),
		TransferURL:            env("TRANSFER_PROBE_URL", "https://speed.cloudflare.com/__down?bytes=262144"),
		HTTPExpectedStatus:     expectedStatus,
		Timezone:               location,
		CookieSecure:           secure,
		PingPiholeAddr:         env("PING_PIHOLE_ADDR", hostOnly(localDNSAddr)),
		GatewayAddr:            os.Getenv("GATEWAY_ADDR"),
		ISPHopAddr:             os.Getenv("ISP_HOP_ADDR"),
		PingInternetAddr:       env("PING_INTERNET_ADDR", "1.1.1.1"),
		BurstCount:             burstCount,
		BurstInterval:          time.Duration(burstIntervalMS) * time.Millisecond,
		BurstCooldown:          burstCooldown,
		BurstTimeout:           burstTimeout,
		TCPControls:            controls,
		TracerouteMaxHops:      traceHops,
		TracerouteCooldown:     traceCooldown,
		SMTPHost:               smtpHost,
		SMTPPort:               smtpPort,
		SMTPUser:               os.Getenv("SMTP_USER"),
		SMTPPassword:           os.Getenv("SMTP_PASSWORD"),
		SMTPFrom:               strings.TrimSpace(os.Getenv("SMTP_FROM")),
		SMTPTo:                 smtpTo,
		SMTPStartTLS:           smtpStartTLS,
		SMTPSSL:                smtpSSL,
		SMTPInsecureSkipVerify: smtpInsecure,
	}, nil
}

type diagnosticSettings struct {
	Diagnostics                                                 diagnosticConfig
	PingEnabled, ISPHopAuto, TracerouteEnabled, NICStatsEnabled bool
	extendedGeneration                                          uint64
}

type diagnosticConfig struct {
	TCPOff, PublicTCP, Extended, Pair, MQTT bool
	WANSource                               string `json:"-"`
	Pre, Post                               time.Duration
	Duration, Interval, Retention           time.Duration `json:"-"`
	Concurrency, MaxBytes                   int           `json:"-"`
}

func (s *diagnosticSettings) seedFromEnv() error {
	c := &s.Diagnostics
	switch env("TCP_INFO_MODE", "auto") {
	case "auto":
		c.TCPOff = false
	case "off":
		c.TCPOff = true
	default:
		return errors.New("TCP_INFO_MODE must be auto or off")
	}
	for _, field := range []struct {
		name string
		dst  *bool
		def  bool
	}{
		{"PING_ENABLED", &s.PingEnabled, true},
		{"ISP_HOP_AUTO", &s.ISPHopAuto, true},
		{"TRACEROUTE_ENABLED", &s.TracerouteEnabled, true},
		{"NIC_STATS_ENABLED", &s.NICStatsEnabled, true},
		{"PUBLIC_DNS_TCP_ENABLED", &c.PublicTCP, false},
		{"DIAG_EXTENDED_ENABLED", &c.Extended, false},
		{"HTTP_PAIR_ENABLED", &c.Pair, false},
		{"MQTT_DIAGNOSTICS_ENABLED", &c.MQTT, false},
	} {
		value, err := envBool(field.name, field.def)
		if err != nil {
			return err
		}
		*field.dst = value
	}
	var err error
	if c.Pre, err = envDuration("DIAG_PRE_WINDOW", "90s"); err != nil {
		return errors.New("DIAG_PRE_WINDOW must be a duration")
	}
	if c.Post, err = envDuration("DIAG_POST_WINDOW", "60s"); err != nil {
		return errors.New("DIAG_POST_WINDOW must be a duration")
	}
	return nil
}

func (c diagnosticConfig) validate(cfg *Config) error {
	if c.Pre < 15*time.Second || c.Pre > 5*time.Minute {
		return diagnosticFieldError{"diag_pre_window", "DIAG_PRE_WINDOW must be between 15 and 300 seconds"}
	}
	if c.Post < 15*time.Second || c.Post > 5*time.Minute {
		return diagnosticFieldError{"diag_post_window", "DIAG_POST_WINDOW must be between 15 and 300 seconds"}
	}
	// Burst traffic must stay within the metered sockets, including DNS.
	if c.Extended || c.PublicTCP {
		if addr, err := netip.ParseAddrPort(cfg.PublicDNS); err != nil || addr.Port() == 0 {
			field := "diag_extended_enabled"
			if c.PublicTCP {
				field = "public_dns_tcp_enabled"
			}
			return diagnosticFieldError{field, "PUBLIC_DNS_ADDR must be IP:port for diagnostic DNS"}
		}
	}
	if c.Extended {
		if addr, err := netip.ParseAddrPort(cfg.LocalDNSAddr); err != nil || addr.Port() == 0 {
			return diagnosticFieldError{"diag_extended_enabled", "LOCAL_DNS_ADDR must be IP:port for extended diagnostics"}
		}
	}
	if c.Pair {
		u, err := url.Parse(cfg.HTTPURL)
		if err != nil || u.Hostname() == "" || (u.Scheme != "https" && u.Scheme != "http") || u.User != nil || u.Fragment != "" || u.RawQuery != "" || u.ForceQuery {
			return diagnosticFieldError{"http_pair_enabled", "HTTP_PAIR_ENABLED requires an HTTP(S) probe URL without credentials, fragment or query"}
		}
	}
	return nil
}

func loadDiagnosticConfig(plugins []*devicePlugin) (diagnosticConfig, error) {
	var c diagnosticConfig
	for _, d := range []struct {
		name, def string
		dst       *time.Duration
		low, high time.Duration
	}{
		{"DIAG_EXTENDED_DURATION", "20s", &c.Duration, time.Second, 20 * time.Second},
		{"DIAG_EXTENDED_INTERVAL", "5s", &c.Interval, 5 * time.Second, 20 * time.Second},
		{"DIAG_EVIDENCE_RETENTION", "168h", &c.Retention, time.Hour, 168 * time.Hour},
	} {
		value, err := envDuration(d.name, d.def)
		if err != nil || value < d.low || value > d.high {
			return c, errors.New(d.name + " outside permitted duration")
		}
		*d.dst = value
	}
	var err error
	c.Concurrency, err = envInt("DIAG_EXTENDED_CONCURRENCY", 2)
	if err != nil || c.Concurrency < 1 || c.Concurrency > 2 {
		return c, errors.New("DIAG_EXTENDED_CONCURRENCY must be 1 or 2")
	}
	c.MaxBytes, err = envInt("DIAG_EVIDENCE_MAX_BYTES", 64<<20)
	if err != nil || c.MaxBytes < 65536 || c.MaxBytes > 64<<20 {
		return c, errors.New("DIAG_EVIDENCE_MAX_BYTES must be 65536-67108864")
	}
	c.WANSource = strings.TrimSpace(os.Getenv("WAN_COUNTER_SOURCE"))
	if c.WANSource != "" {
		for _, p := range plugins {
			if p.ID == c.WANSource && (p.PushTokenEnv != "" || p.Scripts["read_radio"] != "" || p.Scripts["read_modem_state"] != "") {
				return c, nil
			}
		}
		return c, errors.New("WAN_COUNTER_SOURCE must name a configured telemetry plugin")
	}
	return c, nil
}

func (c Config) tcpControls() []TCPControl {
	if len(c.TCPControls) > 0 {
		return c.TCPControls
	}
	return defaultTCPControls
}

func normalizeBaseHref(value string) (string, error) {
	if value == "" || value == "/" {
		return "/", nil
	}
	value = strings.Trim(value, "/")
	for _, segment := range strings.Split(value, "/") {
		if segment == "" {
			return "", errors.New("BASE_HREF must contain nonempty path segments")
		}
		for _, c := range segment {
			if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-' || c == '_') {
				return "", errors.New("BASE_HREF must contain only letters, digits, hyphens, underscores and path separators")
			}
		}
	}
	return "/" + value + "/", nil
}

func parseTCPControls(value string) ([]TCPControl, error) {
	var controls []TCPControl
	seen := make(map[string]bool)
	for _, part := range strings.Split(value, ";") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		name, address, ok := strings.Cut(part, "|")
		name, address = strings.TrimSpace(name), strings.TrimSpace(address)
		if !ok || name == "" || address == "" {
			return nil, errors.New("TCP_CONTROLS entries must be name|host:port")
		}
		if seen[name] {
			return nil, errors.New("TCP_CONTROLS names must be unique")
		}
		seen[name] = true
		if _, _, err := net.SplitHostPort(address); err != nil {
			return nil, errors.New("TCP_CONTROLS address must be host:port")
		}
		controls = append(controls, TCPControl{Name: name, Address: address})
	}
	if len(controls) == 0 {
		return nil, errors.New("TCP_CONTROLS must list at least one target")
	}
	if len(controls) > 6 {
		return nil, errors.New("TCP_CONTROLS supports at most 6 targets")
	}
	return controls, nil
}

func tcpSampleTarget(name string) string { return "tcp:" + name }

func hostOnly(addr string) string {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return addr
	}
	return host
}

func configuredDataPath() string {
	return env("DATA_PATH", "data/stormwarden.db")
}

func env(key, fallback string) string {
	if value := os.Getenv(key); value != "" {
		return value
	}
	return fallback
}

func envBool(key string, fallback bool) (bool, error) {
	value := os.Getenv(key)
	if value == "" {
		return fallback, nil
	}
	parsed, err := strconv.ParseBool(value)
	if err != nil {
		return false, errors.New(key + " must be true or false")
	}
	return parsed, nil
}

func envInt(key string, fallback int) (int, error) {
	value := os.Getenv(key)
	if value == "" {
		return fallback, nil
	}
	return strconv.Atoi(value)
}

func envDuration(key, fallback string) (time.Duration, error) {
	return time.ParseDuration(env(key, fallback))
}
