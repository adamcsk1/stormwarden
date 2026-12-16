package app

import (
	"strings"
	"time"
)

type Severity string

const (
	Info     Severity = "info"
	Warning  Severity = "warning"
	Error    Severity = "error"
	Critical Severity = "critical"
)

type Sample struct {
	details         *probeDetails
	sockets         []tcpSnapshot
	windowID        int64
	relatedWindows  []int64
	bodyHash        [32]byte
	ID              int64     `json:"id"`
	CreatedAt       time.Time `json:"created_at"`
	ProbeType       string    `json:"probe_type"`
	Target          string    `json:"target"`
	Severity        Severity  `json:"severity"`
	Success         bool      `json:"success"`
	DurationMS      float64   `json:"duration_ms"`
	DNSMS           float64   `json:"dns_ms,omitempty"`
	ConnectMS       float64   `json:"connect_ms,omitempty"`
	TLSMS           float64   `json:"tls_ms,omitempty"`
	TTFBMS          float64   `json:"ttfb_ms,omitempty"`
	Bytes           int64     `json:"bytes,omitempty"`
	Mbps            float64   `json:"mbps,omitempty"`
	StatusCode      int       `json:"status_code,omitempty"`
	Message         string    `json:"message,omitempty"`
	NetworkResult   string    `json:"network_result,omitempty"`
	ProbeControl    string    `json:"probe_control,omitempty"`
	ProbeStage      string    `json:"probe_stage,omitempty"`
	connectFailed   bool
	alertHTTP       *httpAlertTiming
	priorHTTP       []Sample
	dnsQueryName    string
	dnsQueryAt      time.Time
	incidentContext string
	alertClass      string
	diagnosis       *Diagnosis
}

type probeDetails struct {
	Version        int              `json:"v,omitempty"`
	Attempt        string           `json:"attempt,omitempty"`
	Cycle          string           `json:"cycle,omitempty"`
	Forced         bool             `json:"forced,omitempty"`
	Transport      string           `json:"transport,omitempty"`
	Peer           string           `json:"peer,omitempty"`
	Family         int              `json:"family,omitempty"`
	Attempts       []connectAttempt `json:"connect_attempts,omitempty"`
	Connection     string           `json:"connection,omitempty"`
	ConnectRetries *uint32          `json:"connect_retrans,omitempty"`
	DeviationP95MS float64          `json:"deviation_p95_ms,omitempty"`
	DataRetries    *uint32          `json:"data_retrans,omitempty"`
	SocketStatus   string           `json:"tcp_info,omitempty"`
	ResolveMS      *float64         `json:"resolve_ms,omitempty"`
	WriteMS        *float64         `json:"write_ms,omitempty"`
	ReadMS         *float64         `json:"read_ms,omitempty"`
	BodyMS         *float64         `json:"body_ms,omitempty"`
	Capped         bool             `json:"capped,omitempty"`
	Protocol       string           `json:"protocol,omitempty"`
	Resumed        *bool            `json:"tls_resumed,omitempty"`
	Reused         *bool            `json:"reused,omitempty"`
	AgeMS          *float64         `json:"age_ms,omitempty"`
	IdleMS         *float64         `json:"idle_ms,omitempty"`
	Redirects      int              `json:"redirects,omitempty"`
	RedirectHop    string           `json:"redirect_hop,omitempty"`
	Reconnects     int              `json:"reconnects,omitempty"`
	Query          string           `json:"query,omitempty"`
	RTTMeasured    *bool            `json:"rtt_measured,omitempty"`
	BodyRead       bool             `json:"body_read,omitempty"`
	JitterMeasured bool             `json:"jitter_measured,omitempty"`
	DNSRCode       *int             `json:"dns_rcode,omitempty"`
	AnswerCount    *int             `json:"answer_count,omitempty"`
	Hops           []traceHop       `json:"hops,omitempty"`
}

const (
	networkSuccess               = "success"
	networkTCPConnectTimeout     = "tcp_connect_timeout"
	networkTCPReadTimeout        = "tcp_read_timeout"
	networkTCPReset              = "tcp_reset"
	networkTCPRefused            = "tcp_refused"
	networkTLSHandshakeTimeout   = "tls_handshake_timeout"
	networkResponseHeaderTimeout = "response_header_timeout"
	networkRequestTimeout        = "request_timeout"
	networkResponseReadTimeout   = "response_read_timeout"
	networkDNSProtocolError      = "dns_protocol_error"
	networkHTTPStatusError       = "http_status_error"
	networkTransportError        = "transport_error"
	networkParentCancelled       = "parent_context_cancelled"
	networkUnknown               = "unknown"

	probeCompleted           = "completed"
	probeCancelledCleanly    = "cancelled_cleanly"
	probeCancellationTimeout = "cancellation_timeout"
	probeCollectionDeadline  = "collection_deadline"
	probeHeaderLimit         = "response_header_limit"
	probeInternalError       = "internal_error"

	stageDNS        = "dns"
	stageConnect    = "connect"
	stageTLS        = "tls"
	stageRequest    = "request"
	stageTTFB       = "ttfb"
	stageHeaders    = "headers"
	stageBody       = "body"
	stageReadLength = "read_length"
	stageRead       = "read"
	stageWrite      = "write"
	stageValidate   = "validate"
)

func probeHealthIssue(s Sample) bool {
	return s.ProbeControl == probeCancellationTimeout || s.ProbeControl == probeInternalError ||
		s.ProbeControl == probeCollectionDeadline || s.ProbeControl == probeHeaderLimit
}

func measurementOK(s Sample) bool {
	return s.Success || (probeHealthIssue(s) && !confirmedNetworkFailure(s))
}

func confirmedNetworkFailure(s Sample) bool {
	switch s.NetworkResult {
	case networkSuccess:
		return false
	case networkUnknown, networkParentCancelled:
		return false
	case "":
		if probeHealthIssue(s) {
			return false
		}
		return !s.Success
	default:
		return true
	}
}

func (s Sample) NetworkLabel() string {
	if s.NetworkResult == "" {
		if s.Success {
			return "success"
		}
		return "unknown"
	}
	return strings.ReplaceAll(s.NetworkResult, "_", " ")
}

func (s Sample) ControlLabel() string {
	if s.ProbeControl == "" {
		return "completed"
	}
	return strings.ReplaceAll(s.ProbeControl, "_", " ")
}

func (s Sample) IsProbeHealth() bool { return probeHealthIssue(s) }

func (s Sample) HasDuration() bool {
	// A stalled probe records the monitor's wait, not a network measurement.
	if s.ProbeControl == probeCancellationTimeout && s.NetworkResult == networkUnknown {
		return false
	}
	if s.ProbeType == "icmp-burst" {
		if s.details != nil && s.details.RTTMeasured != nil {
			return *s.details.RTTMeasured
		}
		return s.DNSMS != 0 || s.DurationMS != 0 || s.ConnectMS != 0
	}
	return s.DurationMS != 0 || s.Success && s.ProbeType != "trace" && s.ProbeType != "nic" && s.ProbeType != "aggregate"
}

func (s Sample) HasBodyBytes() bool {
	return s.Success || s.Bytes != 0 || s.details != nil && s.details.BodyRead
}

type Incident struct {
	ID             int64      `json:"id"`
	StartedAt      time.Time  `json:"started_at"`
	EndedAt        *time.Time `json:"ended_at,omitempty"`
	Severity       Severity   `json:"severity"`
	Category       string     `json:"category"`
	Summary        string     `json:"summary"`
	Evidence       string     `json:"evidence"`
	Confidence     string     `json:"confidence,omitempty"`
	Contradictions string     `json:"contradictions,omitempty"`
}

type DashboardSummary struct {
	Severity       Severity
	Status         string
	LastSampleAt   time.Time
	Cycles24       int
	Availability24 float64
	Warnings24     int
	Errors24       int
	Critical24     int
	ActiveIncident *Incident
}

type Diagnosis struct {
	Classification string   `json:"classification"`
	Confidence     string   `json:"confidence"`
	Severity       Severity `json:"severity"`
	Evidence       []string `json:"evidence"`
	Contradictions []string `json:"contradictions,omitempty"`
	Summary        string   `json:"summary"`
}

type incidentEvidenceDoc struct {
	AlertClass     string   `json:"alert_class,omitempty"`
	Classification string   `json:"classification,omitempty"`
	Confidence     string   `json:"confidence,omitempty"`
	Evidence       []string `json:"evidence,omitempty"`
	Contradictions []string `json:"contradictions,omitempty"`
	Events         []string `json:"events,omitempty"`
}

type Annotation struct {
	ID        int64     `json:"id"`
	CreatedAt time.Time `json:"created_at"`
	Note      string    `json:"note"`
}

type NetInfo struct {
	ContainerIP      string `json:"container_ip,omitempty"`
	DockerGateway    string `json:"docker_gateway,omitempty"`
	DefaultGateway   string `json:"default_gateway,omitempty"`
	LANGateway       string `json:"lan_gateway,omitempty"`
	LANGatewaySource string `json:"lan_gateway_source,omitempty"`
	ISPHop           string `json:"isp_hop,omitempty"`
	HostNetwork      bool   `json:"host_network"`
	DefaultIface     string `json:"default_iface,omitempty"`
	Note             string `json:"note,omitempty"`
}
