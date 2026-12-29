package config

import (
	"bytes"
	"encoding/json"
	"io"
)

// MarshalJSONNoEscape serializes v as JSON without HTML-escaping (&, <, >).
func MarshalJSONNoEscape(v any) ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return nil, err
	}
	b := buf.Bytes()
	if len(b) > 0 && b[len(b)-1] == '\n' {
		b = b[:len(b)-1]
	}
	return b, nil
}

// MarshalJSONIndentNoEscape serializes v as pretty-printed JSON without HTML-escaping.
func MarshalJSONIndentNoEscape(v any) ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(v); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// EncodeJSON writes v as JSON without HTML-escaping to w.
func EncodeJSON(w io.Writer, v any) error {
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(false)
	return enc.Encode(v)
}

// DNSSyncConfig configures pluggable external DNS sync hooks.
type DNSSyncConfig struct {
	Enabled       bool   `json:"enabled"`
	Provider      string `json:"provider"`
	WebhookURL    string `json:"webhook_url"`
	WebhookSecret string `json:"webhook_secret"`
}

// Settings holds optimizer interval, threshold, and DNS sync settings.
type Settings struct {
	EyeballIntervalMin       int           `json:"eyeball_interval_min"`
	TunnelIntervalMin        int           `json:"tunnel_interval_min"`
	TunnelImproveThresholdMS float64       `json:"tunnel_improve_threshold_ms"`
	TunnelCooldownMin        int           `json:"tunnel_cooldown_min"`
	TunnelDegradedRTTMS      float64       `json:"tunnel_degraded_rtt_ms"`
	EyeballIPVersion         string        `json:"eyeball_ip_version"`
	CFSTSpeedURL             string        `json:"cfst_speed_url"`
	DNSSync                  DNSSyncConfig `json:"dns_sync"`
}

// EyeballCandidate represents one probed Cloudflare edge IP candidate.
type EyeballCandidate struct {
	IP        string  `json:"ip"`
	Family    string  `json:"family"`
	OK        bool    `json:"ok"`
	HTTPCode  int     `json:"http_code"`
	Colo      string  `json:"colo"`
	RTTMS     float64 `json:"rtt_ms"`
	ConnMS    float64 `json:"conn_ms"`
	TLSMS     float64 `json:"tls_ms"`
	TTFBMS    float64 `json:"ttfb_ms"`
	LossPct   float64 `json:"loss_pct"`
	SpeedMbps float64 `json:"speed_mbps"`
	Score     float64 `json:"score"`
	CheckedAt int64   `json:"checked_at"`
}

// EyeballState stores current eyeball optimization state.
type EyeballState struct {
	Mode            string             `json:"mode"`
	ActiveIP        string             `json:"active_ip"`
	ActiveColo      string             `json:"active_colo"`
	ActiveRTTMS     *float64           `json:"active_rtt_ms"`
	ActiveSpeedMbps *float64           `json:"active_speed_mbps"`
	ActiveTTFBMS    *float64           `json:"active_ttfb_ms"`
	LockedIP        string             `json:"locked_ip"`
	LastScanAt      *int64             `json:"last_scan_at"`
	LastSwitchAt    *int64             `json:"last_switch_at"`
	Scanning        bool               `json:"scanning"`
	LastError       string             `json:"last_error"`
	Candidates      []EyeballCandidate `json:"candidates"`
}

// TunnelCandidate represents one probed cloudflared Argo edge endpoint.
type TunnelCandidate struct {
	Region   string  `json:"region"`
	Family   string  `json:"family"`
	IP       string  `json:"ip"`
	Endpoint string  `json:"endpoint"`
	AvgMS    float64 `json:"avg_ms"`
	MinMS    float64 `json:"min_ms"`
	MaxMS    float64 `json:"max_ms"`
	JitterMS float64 `json:"jitter_ms"`
	LossPct  float64 `json:"loss_pct"`
	OK       bool    `json:"ok"`
}

// TunnelLocation represents an active cloudflared edge connection location.
type TunnelLocation struct {
	ConnectionID string `json:"connection_id"`
	EdgeLocation string `json:"edge_location"`
}

// TunnelLiveMetrics holds parsed Prometheus metrics from cloudflared.
// When Populated is false (e.g., initial default_state), it marshals as `{}`.
type TunnelLiveMetrics struct {
	Populated        bool               `json:"-"`
	Reachable        bool               `json:"reachable"`
	HAConnections    int                `json:"ha_connections"`
	Locations        []TunnelLocation   `json:"locations"`
	SmoothedRTTs     map[string]float64 `json:"smoothed_rtts"`
	MinRTTs          map[string]float64 `json:"min_rtts"`
	AvgSmoothedRTTMS *float64           `json:"avg_smoothed_rtt_ms"`
	TotalRequests    int64              `json:"total_requests"`
	RequestErrors    int64              `json:"request_errors"`
	ProtocolDetected string             `json:"protocol_detected"`
	Error            string             `json:"error,omitempty"`
}

type tunnelLiveMetricsAlias struct {
	Reachable        bool               `json:"reachable"`
	HAConnections    int                `json:"ha_connections"`
	Locations        []TunnelLocation   `json:"locations"`
	SmoothedRTTs     map[string]float64 `json:"smoothed_rtts"`
	MinRTTs          map[string]float64 `json:"min_rtts"`
	AvgSmoothedRTTMS *float64           `json:"avg_smoothed_rtt_ms"`
	TotalRequests    int64              `json:"total_requests"`
	RequestErrors    int64              `json:"request_errors"`
	ProtocolDetected string             `json:"protocol_detected"`
	Error            string             `json:"error,omitempty"`
}

// Normalize ensures nil slices and maps inside TunnelLiveMetrics serialize as [] and {}.
func (m *TunnelLiveMetrics) Normalize() {
	if m.Locations == nil {
		m.Locations = make([]TunnelLocation, 0)
	}
	if m.SmoothedRTTs == nil {
		m.SmoothedRTTs = make(map[string]float64)
	}
	if m.MinRTTs == nil {
		m.MinRTTs = make(map[string]float64)
	}
}

// MarshalJSON outputs {} when Populated is false, or the full struct with []/{} initialized when true.
func (m TunnelLiveMetrics) MarshalJSON() ([]byte, error) {
	if !m.Populated {
		return []byte("{}"), nil
	}
	m.Normalize()
	alias := tunnelLiveMetricsAlias{
		Reachable:        m.Reachable,
		HAConnections:    m.HAConnections,
		Locations:        m.Locations,
		SmoothedRTTs:     m.SmoothedRTTs,
		MinRTTs:          m.MinRTTs,
		AvgSmoothedRTTMS: m.AvgSmoothedRTTMS,
		TotalRequests:    m.TotalRequests,
		RequestErrors:    m.RequestErrors,
		ProtocolDetected: m.ProtocolDetected,
		Error:            m.Error,
	}
	return MarshalJSONNoEscape(alias)
}

// UnmarshalJSON decodes `{}` into an unpopulated TunnelLiveMetrics and non-empty JSON into Populated=true.
func (m *TunnelLiveMetrics) UnmarshalJSON(data []byte) error {
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) || bytes.Equal(trimmed, []byte("{}")) {
		*m = TunnelLiveMetrics{Populated: false}
		return nil
	}
	var alias tunnelLiveMetricsAlias
	if err := json.Unmarshal(trimmed, &alias); err != nil {
		return err
	}
	*m = TunnelLiveMetrics{
		Populated:        true,
		Reachable:        alias.Reachable,
		HAConnections:    alias.HAConnections,
		Locations:        alias.Locations,
		SmoothedRTTs:     alias.SmoothedRTTs,
		MinRTTs:          alias.MinRTTs,
		AvgSmoothedRTTMS: alias.AvgSmoothedRTTMS,
		TotalRequests:    alias.TotalRequests,
		RequestErrors:    alias.RequestErrors,
		ProtocolDetected: alias.ProtocolDetected,
		Error:            alias.Error,
	}
	m.Normalize()
	return nil
}

// TunnelState stores current Argo tunnel optimization state.
type TunnelState struct {
	Mode           string            `json:"mode"`
	Protocol       string            `json:"protocol"`
	IPVersion      string            `json:"ip_version"`
	ActiveEdges    []string          `json:"active_edges"`
	LockedEdges    []string          `json:"locked_edges"`
	LastScanAt     *int64            `json:"last_scan_at"`
	LastSwitchAt   *int64            `json:"last_switch_at"`
	LastRollbackAt *int64            `json:"last_rollback_at"`
	Scanning       bool              `json:"scanning"`
	LastError      string            `json:"last_error"`
	Candidates     []TunnelCandidate `json:"candidates"`
	LiveMetrics    TunnelLiveMetrics `json:"live_metrics"`
}

// HistoryEntry stores an audit trail event.
type HistoryEntry struct {
	TS       int64  `json:"ts"`
	Time     string `json:"time"`
	Category string `json:"category"`
	Action   string `json:"action"`
	Detail   string `json:"detail"`
	OK       bool   `json:"ok"`
	Actor    string `json:"actor,omitempty"`
}

// State is the root persisted state in state.json.
type State struct {
	Settings Settings       `json:"settings"`
	Eyeball  EyeballState   `json:"eyeball"`
	Tunnel   TunnelState    `json:"tunnel"`
	History  []HistoryEntry `json:"history"`
}

// DefaultState returns a freshly initialized State with all slices non-nil ([])
// and nullable numeric fields nil (null).
func DefaultState() State {
	return State{
		Settings: Settings{
			EyeballIntervalMin:       120,
			TunnelIntervalMin:        30,
			TunnelImproveThresholdMS: 15.0,
			TunnelCooldownMin:        30,
			TunnelDegradedRTTMS:      280.0,
			EyeballIPVersion:         "4",
			CFSTSpeedURL:             "",
			DNSSync: DNSSyncConfig{
				Enabled:       false,
				Provider:      "webhook",
				WebhookURL:    "",
				WebhookSecret: "",
			},
		},
		Eyeball: EyeballState{
			Mode:       "auto",
			Candidates: make([]EyeballCandidate, 0),
		},
		Tunnel: TunnelState{
			Mode:        "auto",
			Protocol:    "auto",
			IPVersion:   "auto",
			ActiveEdges: make([]string, 0),
			LockedEdges: make([]string, 0),
			Candidates:  make([]TunnelCandidate, 0),
			LiveMetrics: TunnelLiveMetrics{Populated: false},
		},
		History: make([]HistoryEntry, 0),
	}
}

// NormalizeState ensures all slices inside State are non-nil ([] rather than null in JSON).
func NormalizeState(s *State) {
	if s.Eyeball.Candidates == nil {
		s.Eyeball.Candidates = make([]EyeballCandidate, 0)
	}
	if s.Tunnel.ActiveEdges == nil {
		s.Tunnel.ActiveEdges = make([]string, 0)
	}
	if s.Tunnel.LockedEdges == nil {
		s.Tunnel.LockedEdges = make([]string, 0)
	}
	if s.Tunnel.Candidates == nil {
		s.Tunnel.Candidates = make([]TunnelCandidate, 0)
	}
	if s.Tunnel.LiveMetrics.Populated {
		s.Tunnel.LiveMetrics.Normalize()
	}
	if s.History == nil {
		s.History = make([]HistoryEntry, 0)
	}
}

// CloneState creates a deep copy of State with all slices independently allocated.
func CloneState(s State) State {
	NormalizeState(&s)
	out := s

	if s.Eyeball.ActiveRTTMS != nil {
		v := *s.Eyeball.ActiveRTTMS
		out.Eyeball.ActiveRTTMS = &v
	}
	if s.Eyeball.ActiveSpeedMbps != nil {
		v := *s.Eyeball.ActiveSpeedMbps
		out.Eyeball.ActiveSpeedMbps = &v
	}
	if s.Eyeball.ActiveTTFBMS != nil {
		v := *s.Eyeball.ActiveTTFBMS
		out.Eyeball.ActiveTTFBMS = &v
	}
	if s.Eyeball.LastScanAt != nil {
		v := *s.Eyeball.LastScanAt
		out.Eyeball.LastScanAt = &v
	}
	if s.Eyeball.LastSwitchAt != nil {
		v := *s.Eyeball.LastSwitchAt
		out.Eyeball.LastSwitchAt = &v
	}
	out.Eyeball.Candidates = make([]EyeballCandidate, len(s.Eyeball.Candidates))
	copy(out.Eyeball.Candidates, s.Eyeball.Candidates)

	out.Tunnel.ActiveEdges = make([]string, len(s.Tunnel.ActiveEdges))
	copy(out.Tunnel.ActiveEdges, s.Tunnel.ActiveEdges)
	out.Tunnel.LockedEdges = make([]string, len(s.Tunnel.LockedEdges))
	copy(out.Tunnel.LockedEdges, s.Tunnel.LockedEdges)
	if s.Tunnel.LastScanAt != nil {
		v := *s.Tunnel.LastScanAt
		out.Tunnel.LastScanAt = &v
	}
	if s.Tunnel.LastSwitchAt != nil {
		v := *s.Tunnel.LastSwitchAt
		out.Tunnel.LastSwitchAt = &v
	}
	if s.Tunnel.LastRollbackAt != nil {
		v := *s.Tunnel.LastRollbackAt
		out.Tunnel.LastRollbackAt = &v
	}
	out.Tunnel.Candidates = make([]TunnelCandidate, len(s.Tunnel.Candidates))
	copy(out.Tunnel.Candidates, s.Tunnel.Candidates)

	if s.Tunnel.LiveMetrics.Populated {
		lm := s.Tunnel.LiveMetrics
		lm.Locations = make([]TunnelLocation, len(s.Tunnel.LiveMetrics.Locations))
		copy(lm.Locations, s.Tunnel.LiveMetrics.Locations)
		lm.SmoothedRTTs = make(map[string]float64, len(s.Tunnel.LiveMetrics.SmoothedRTTs))
		for k, v := range s.Tunnel.LiveMetrics.SmoothedRTTs {
			lm.SmoothedRTTs[k] = v
		}
		lm.MinRTTs = make(map[string]float64, len(s.Tunnel.LiveMetrics.MinRTTs))
		for k, v := range s.Tunnel.LiveMetrics.MinRTTs {
			lm.MinRTTs[k] = v
		}
		if s.Tunnel.LiveMetrics.AvgSmoothedRTTMS != nil {
			v := *s.Tunnel.LiveMetrics.AvgSmoothedRTTMS
			lm.AvgSmoothedRTTMS = &v
		}
		out.Tunnel.LiveMetrics = lm
	}

	out.History = make([]HistoryEntry, len(s.History))
	copy(out.History, s.History)
	return out
}

// NodeConfig represents a managed node entry in nodes.json.
type NodeConfig struct {
	ID                 string   `json:"id"`
	Name               string   `json:"name"`
	Mode               string   `json:"mode"`
	PublicURL          string   `json:"public_url"`
	Secret             string   `json:"secret,omitempty"`
	HasSecret          bool     `json:"has_secret"`
	CFAccessClientID   string   `json:"cf_access_client_id,omitempty"`
	CFAccessSecret     string   `json:"cf_access_client_secret,omitempty"`
	HasCFAccess        bool     `json:"has_cf_access"`
	Platform           string   `json:"platform"`
	Enabled            bool     `json:"enabled"`
	ManagementHosts    []string `json:"management_hosts"`
}

// Normalize ensures ManagementHosts is non-nil.
func (n *NodeConfig) Normalize() {
	if n.ManagementHosts == nil {
		n.ManagementHosts = make([]string, 0)
	}
}

// StatusPayload represents the /api/status response DTO with explicit [] and null semantics.
type StatusPayload struct {
	AppVersion     string   `json:"app_version"`
	APIVersion     int      `json:"api_version"`
	HubEnabled     bool     `json:"hub_enabled"`
	BaseDomain     string   `json:"base_domain"`
	TunnelName     string   `json:"tunnel_name"`
	VerifyHost     string   `json:"verify_host"`
	LANIP          string   `json:"lan_ip"`
	DNSPort        int      `json:"dns_port"`
	Runtime        string   `json:"runtime"`
	Platform       string   `json:"platform"`
	DesktopMode    bool     `json:"desktop_mode"`
	ProtectedHosts []string `json:"protected_hosts"`
	ManagedHosts   []string `json:"managed_hosts"`
	State          State    `json:"state"`
}

// Normalize ensures slices in StatusPayload are non-nil.
func (p *StatusPayload) Normalize() {
	if p.ProtectedHosts == nil {
		p.ProtectedHosts = make([]string, 0)
	}
	if p.ManagedHosts == nil {
		p.ManagedHosts = make([]string, 0)
	}
	NormalizeState(&p.State)
}

// HubNodeSummary represents a node summary card in /api/hub/overview.
type HubNodeSummary struct {
	TunnelRTTMS    *float64 `json:"tunnel_rtt_ms"`
	HAConnections  int      `json:"ha_connections"`
	EyeballIP      string   `json:"eyeball_ip"`
	EyeballColo    string   `json:"eyeball_colo"`
	EyeballSpeed   *float64 `json:"eyeball_speed_mbps"`
	EyeballRTTMS   *float64 `json:"eyeball_rtt_ms"`
	Protocol       string   `json:"protocol"`
	TunnelMode     string   `json:"tunnel_mode"`
	EyeballMode    string   `json:"eyeball_mode"`
	TunnelDown     bool     `json:"tunnel_down"`
	HeartbeatFresh bool     `json:"heartbeat_fresh"`
	ProcessOnline  bool     `json:"process_online"`
	Health         string   `json:"health"`
}

// HubOverviewNode represents one node entry in /api/hub/overview.
type HubOverviewNode struct {
	ID              string         `json:"id"`
	Name            string         `json:"name"`
	Mode            string         `json:"mode"`
	PublicURL       string         `json:"public_url"`
	Enabled         bool           `json:"enabled"`
	Online          bool           `json:"online"`
	Health          string         `json:"health"`
	AuthError       bool           `json:"auth_error"`
	Error           string         `json:"error"`
	HTTPStatus      *int           `json:"http_status"`
	MgmtRTTMS       *float64       `json:"mgmt_rtt_ms"`
	LastPollAt      *int64         `json:"last_poll_at"`
	LastSeenAt      *int64         `json:"last_seen_at"`
	HeartbeatAt     *int64         `json:"heartbeat_at"`
	HeartbeatSentAt *int64         `json:"heartbeat_sent_at"`
	HeartbeatFresh  bool           `json:"heartbeat_fresh"`
	ProcessOnline   bool           `json:"process_online"`
	ManagementHosts []string       `json:"management_hosts"`
	Summary         HubNodeSummary `json:"summary"`
}

// HubOverviewCounts summarizes node counts by health status.
type HubOverviewCounts struct {
	Total    int `json:"total"`
	Online   int `json:"online"`
	Healthy  int `json:"healthy"`
	Degraded int `json:"degraded"`
	Offline  int `json:"offline"`
}

// HubOverviewResponse is the DTO for /api/hub/overview.
type HubOverviewResponse struct {
	OK         bool              `json:"ok"`
	AppVersion string            `json:"app_version"`
	APIVersion int               `json:"api_version"`
	Counts     HubOverviewCounts `json:"counts"`
	Nodes      []HubOverviewNode `json:"nodes"`
}

// Normalize ensures slices in HubOverviewResponse are non-nil.
func (r *HubOverviewResponse) Normalize() {
	if r.Nodes == nil {
		r.Nodes = make([]HubOverviewNode, 0)
	}
	for i := range r.Nodes {
		if r.Nodes[i].ManagementHosts == nil {
			r.Nodes[i].ManagementHosts = make([]string, 0)
		}
	}
}
