package scanner

import (
	"context"
	"fmt"
	"io"
	"math"
	"net"
	"net/http"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"cf-tunnel-kit/internal/config"
	"cf-tunnel-kit/internal/netutil"
)

const (
	// TunnelPort is the Cloudflare Argo Tunnel edge port.
	TunnelPort = 7844
)

// TunnelRegions are the official Argo Tunnel edge discovery hostnames.
var TunnelRegions = []string{
	"region1.v2.argotunnel.com",
	"region2.v2.argotunnel.com",
}

var (
	locRe  = regexp.MustCompile(`cloudflared_tunnel_server_locations\{connection_id="(\d+)",edge_location="([^"]+)"\}\s+([0-9.eE+-]+)`)
	rttSRe = regexp.MustCompile(`quic_client_smoothed_rtt\{conn_index="(\d+)"\}\s+([0-9.eE+-]+)`)
	rttMRe = regexp.MustCompile(`quic_client_min_rtt\{conn_index="(\d+)"\}\s+([0-9.eE+-]+)`)
)

// DialFunc dials a network address with context.
type DialFunc func(ctx context.Context, network, addr string) (net.Conn, error)

// LookupIPFunc resolves a hostname into IP addresses.
type LookupIPFunc func(ctx context.Context, host string) ([]net.IPAddr, error)

// TunnelScanOptions configures ScanTunnelEdges.
type TunnelScanOptions struct {
	Probes   int
	Timeout  time.Duration
	LookupFn LookupIPFunc
	DialFn   DialFunc
}

// FormatEdgeEndpoint formats ip and port into host:port or [ipv6]:port.
func FormatEdgeEndpoint(ip string, port int) string {
	if strings.Contains(ip, ":") {
		return fmt.Sprintf("[%s]:%d", ip, port)
	}
	return fmt.Sprintf("%s:%d", ip, port)
}

func pstdev(vals []float64, mean float64) float64 {
	if len(vals) <= 1 {
		return 0.0
	}
	var sumSq float64
	for _, v := range vals {
		d := v - mean
		sumSq += d * d
	}
	return math.Sqrt(sumSq / float64(len(vals)))
}

// ProbeTCP performs multiple TCP handshakes to ip:port and computes loss, avg/min/max RTT, and jitter (pstdev).
func ProbeTCP(ctx context.Context, ip string, port int, region, family string, probes int, timeout time.Duration, dialFns ...DialFunc) config.TunnelCandidate {
	if probes <= 0 {
		probes = 3
	}
	if timeout <= 0 {
		timeout = 2500 * time.Millisecond
	}
	var dialFn DialFunc
	if len(dialFns) > 0 && dialFns[0] != nil {
		dialFn = dialFns[0]
	} else {
		d := &net.Dialer{Timeout: timeout}
		dialFn = d.DialContext
	}

	target := FormatEdgeEndpoint(ip, port)
	rtts := make([]float64, 0, probes)
	for i := 0; i < probes; i++ {
		pCtx, cancel := context.WithTimeout(ctx, timeout)
		t0 := time.Now()
		conn, err := dialFn(pCtx, "tcp", target)
		elapsedMS := float64(time.Since(t0).Nanoseconds()) / 1e6
		cancel()
		if err == nil && conn != nil {
			_ = conn.Close()
			rtts = append(rtts, elapsedMS)
		}
	}

	lossPct := roundN(float64(probes-len(rtts))/float64(probes)*100.0, 1)
	avgMS := 9999.0
	minMS := 9999.0
	maxMS := 9999.0
	jitterMS := 0.0

	if len(rtts) > 0 {
		sum := 0.0
		minV := rtts[0]
		maxV := rtts[0]
		for _, v := range rtts {
			sum += v
			if v < minV {
				minV = v
			}
			if v > maxV {
				maxV = v
			}
		}
		mean := sum / float64(len(rtts))
		avgMS = roundN(mean, 1)
		minMS = roundN(minV, 1)
		maxMS = roundN(maxV, 1)
		jitterMS = roundN(pstdev(rtts, mean), 1)
	}

	return config.TunnelCandidate{
		Endpoint: target,
		IP:       ip,
		Region:   region,
		Family:   family,
		AvgMS:    avgMS,
		MinMS:    minMS,
		MaxMS:    maxMS,
		JitterMS: jitterMS,
		LossPct:  lossPct,
		OK:       len(rtts) > 0,
	}
}

type edgeTarget struct {
	region string
	family string
	ip     string
}

// ScanTunnelEdges resolves region1/region2 v2.argotunnel.com IPs and probes TCP 7844 concurrently.
func ScanTunnelEdges(ctx context.Context, opts TunnelScanOptions) []config.TunnelCandidate {
	probes := opts.Probes
	if probes <= 0 {
		probes = 3
	}
	timeout := opts.Timeout
	if timeout <= 0 {
		timeout = 2500 * time.Millisecond
	}
	lookupFn := opts.LookupFn
	if lookupFn == nil {
		lookupFn = net.DefaultResolver.LookupIPAddr
	}

	targets := make([]edgeTarget, 0)
	seen := make(map[string]struct{})
	for _, host := range TunnelRegions {
		region := strings.Split(host, ".")[0]
		lCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
		addrs, err := lookupFn(lCtx, host)
		cancel()
		if err != nil {
			continue
		}
		for _, addr := range addrs {
			ipStr := addr.IP.String()
			if _, ok := seen[ipStr]; ok {
				continue
			}
			seen[ipStr] = struct{}{}
			family := "v4"
			if addr.IP.To4() == nil {
				family = "v6"
			}
			targets = append(targets, edgeTarget{
				region: region,
				family: family,
				ip:     ipStr,
			})
		}
	}

	if len(targets) == 0 {
		return []config.TunnelCandidate{}
	}

	results := make([]config.TunnelCandidate, len(targets))
	sem := make(chan struct{}, 20)
	var wg sync.WaitGroup

	for i, tgt := range targets {
		wg.Add(1)
		go func(idx int, t edgeTarget) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			results[idx] = ProbeTCP(ctx, t.ip, TunnelPort, t.region, t.family, probes, timeout, opts.DialFn)
		}(i, tgt)
	}
	wg.Wait()

	sort.SliceStable(results, func(i, j int) bool {
		if results[i].LossPct != results[j].LossPct {
			return results[i].LossPct < results[j].LossPct
		}
		if results[i].AvgMS != results[j].AvgMS {
			return results[i].AvgMS < results[j].AvgMS
		}
		return results[i].JitterMS < results[j].JitterMS
	})

	return results
}

func parseLastFloatToken(line string) (float64, bool) {
	fields := strings.Fields(line)
	if len(fields) == 0 {
		return 0, false
	}
	v, err := strconv.ParseFloat(fields[len(fields)-1], 64)
	if err != nil {
		return 0, false
	}
	return v, true
}

// ParsePrometheusMetrics parses cloudflared /metrics Prometheus exposition text.
func ParsePrometheusMetrics(text string) config.TunnelLiveMetrics {
	m := config.TunnelLiveMetrics{
		Populated:     true,
		Reachable:     true,
		HAConnections: 0,
		Locations:     make([]config.TunnelLocation, 0),
		SmoothedRTTs:  make(map[string]float64),
		MinRTTs:       make(map[string]float64),
	}

	lines := strings.Split(text, "\n")
	for _, rawLine := range lines {
		line := strings.TrimSpace(rawLine)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		switch {
		case strings.HasPrefix(line, "cloudflared_tunnel_ha_connections"):
			if v, ok := parseLastFloatToken(line); ok {
				m.HAConnections = int(math.Round(v))
			}
		case strings.HasPrefix(line, "cloudflared_tunnel_total_requests"):
			if v, ok := parseLastFloatToken(line); ok {
				m.TotalRequests = int64(math.Round(v))
			}
		case strings.HasPrefix(line, "cloudflared_tunnel_request_errors"):
			if v, ok := parseLastFloatToken(line); ok {
				m.RequestErrors = int64(math.Round(v))
			}
		default:
			if match := locRe.FindStringSubmatch(line); len(match) == 4 {
				if val, err := strconv.ParseFloat(match[3], 64); err == nil && val >= 1.0 {
					m.Locations = append(m.Locations, config.TunnelLocation{
						ConnectionID: match[1],
						EdgeLocation: match[2],
					})
				}
			} else if match := rttSRe.FindStringSubmatch(line); len(match) == 3 {
				if val, err := strconv.ParseFloat(match[2], 64); err == nil {
					m.SmoothedRTTs[match[1]] = roundN(val, 1)
				}
			} else if match := rttMRe.FindStringSubmatch(line); len(match) == 3 {
				if val, err := strconv.ParseFloat(match[2], 64); err == nil {
					m.MinRTTs[match[1]] = roundN(val, 1)
				}
			}
		}
	}

	sort.SliceStable(m.Locations, func(i, j int) bool {
		return m.Locations[i].ConnectionID < m.Locations[j].ConnectionID
	})

	if len(m.SmoothedRTTs) > 0 {
		sum := 0.0
		for _, v := range m.SmoothedRTTs {
			sum += v
		}
		avg := roundN(sum/float64(len(m.SmoothedRTTs)), 1)
		m.AvgSmoothedRTTMS = &avg
		m.ProtocolDetected = "quic"
	} else if m.HAConnections > 0 {
		m.ProtocolDetected = "http2"
	} else {
		m.ProtocolDetected = "unknown"
	}

	m.Normalize()
	return m
}

// ReadCloudflaredMetrics fetches and parses cloudflared Prometheus metrics without proxy.
func ReadCloudflaredMetrics(ctx context.Context, metricsURL string, timeout time.Duration) config.TunnelLiveMetrics {
	if strings.TrimSpace(metricsURL) == "" {
		metricsURL = "http://127.0.0.1:20241/metrics"
	}
	if timeout <= 0 {
		timeout = 3 * time.Second
	}
	client := netutil.NewDirectHTTPClient(timeout)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, metricsURL, nil)
	if err != nil {
		m := config.TunnelLiveMetrics{Populated: true, Reachable: false, Error: err.Error()}
		m.Normalize()
		return m
	}
	resp, err := client.Do(req)
	if err != nil {
		m := config.TunnelLiveMetrics{Populated: true, Reachable: false, Error: err.Error()}
		m.Normalize()
		return m
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 4*1024*1024))
	if err != nil {
		m := config.TunnelLiveMetrics{Populated: true, Reachable: false, Error: err.Error()}
		m.Normalize()
		return m
	}
	if resp.StatusCode != http.StatusOK {
		m := config.TunnelLiveMetrics{Populated: true, Reachable: false, Error: fmt.Sprintf("HTTP %d", resp.StatusCode)}
		m.Normalize()
		return m
	}
	return ParsePrometheusMetrics(string(body))
}

// SelectBestEdges selects up to count healthy edges preferring region1 + region2 diversity.
func SelectBestEdges(candidates []config.TunnelCandidate, ipVersion string, count int) []config.TunnelCandidate {
	if count <= 0 {
		count = 4
	}
	famFilter := ""
	switch strings.TrimSpace(ipVersion) {
	case "4":
		famFilter = "v4"
	case "6":
		famFilter = "v6"
	}

	healthy := make([]config.TunnelCandidate, 0, len(candidates))
	for _, c := range candidates {
		if c.OK && c.LossPct < 100 && (famFilter == "" || c.Family == famFilter) {
			healthy = append(healthy, c)
		}
	}

	sort.SliceStable(healthy, func(i, j int) bool {
		if healthy[i].LossPct != healthy[j].LossPct {
			return healthy[i].LossPct < healthy[j].LossPct
		}
		if healthy[i].AvgMS != healthy[j].AvgMS {
			return healthy[i].AvgMS < healthy[j].AvgMS
		}
		return healthy[i].JitterMS < healthy[j].JitterMS
	})

	if len(healthy) == 0 {
		return []config.TunnelCandidate{}
	}

	chosen := make([]config.TunnelCandidate, 0, count)
	chosenEps := make(map[string]struct{}, count)

	// Pick best from region1 and region2 first for cross-region redundancy.
	for _, reg := range []string{"region1", "region2"} {
		for _, c := range healthy {
			if c.Region == reg {
				chosen = append(chosen, c)
				chosenEps[c.Endpoint] = struct{}{}
				break
			}
		}
	}

	for _, c := range healthy {
		if len(chosen) >= count {
			break
		}
		if _, exists := chosenEps[c.Endpoint]; !exists {
			chosen = append(chosen, c)
			chosenEps[c.Endpoint] = struct{}{}
		}
	}

	return chosen
}

// ShouldAutoSwitch evaluates hysteresis, cooldown, and HA degradation rules to decide if tunnel edges should switch.
func ShouldAutoSwitch(
	tunnelState config.TunnelState,
	allCandidates []config.TunnelCandidate,
	bestEdges []config.TunnelCandidate,
	liveMetrics config.TunnelLiveMetrics,
	settings config.Settings,
	nowTS int64,
) (bool, string) {
	if nowTS <= 0 {
		nowTS = time.Now().Unix()
	}
	if tunnelState.Mode != "auto" {
		return false, fmt.Sprintf("mode=%s, skip auto switch", tunnelState.Mode)
	}
	if len(bestEdges) == 0 {
		return false, "no healthy candidate"
	}

	bestEps := make(map[string]struct{}, len(bestEdges))
	bestAvgSum := 0.0
	for _, c := range bestEdges {
		bestEps[c.Endpoint] = struct{}{}
		bestAvgSum += c.AvgMS
	}
	bestAvg := bestAvgSum / float64(len(bestEdges))

	activeEps := make(map[string]struct{}, len(tunnelState.ActiveEdges))
	for _, ep := range tunnelState.ActiveEdges {
		activeEps[ep] = struct{}{}
	}

	setsEqual := len(bestEps) == len(activeEps)
	if setsEqual {
		for ep := range bestEps {
			if _, ok := activeEps[ep]; !ok {
				setsEqual = false
				break
			}
		}
	}

	if !liveMetrics.Reachable || liveMetrics.HAConnections < 2 {
		ha := liveMetrics.HAConnections
		if !setsEqual {
			return true, fmt.Sprintf("degraded: ha_connections=%d, switching to top edges", ha)
		}
		return false, fmt.Sprintf("degraded: ha_connections=%d, already on top edges", ha)
	}

	if len(activeEps) == 0 {
		return true, fmt.Sprintf("initial auto edge pinning (avg_best=%.1fms)", bestAvg)
	}
	if setsEqual {
		return false, "already on optimal edges"
	}

	degradedRTT := settings.TunnelDegradedRTTMS
	if degradedRTT <= 0 {
		degradedRTT = 280.0
	}
	if liveMetrics.AvgSmoothedRTTMS != nil && *liveMetrics.AvgSmoothedRTTMS > degradedRTT && (*liveMetrics.AvgSmoothedRTTMS-bestAvg) >= 10.0 {
		return true, fmt.Sprintf("degraded: live_rtt=%.1fms (candidate_best=%.1fms)", *liveMetrics.AvgSmoothedRTTMS, bestAvg)
	}

	cooldownMin := settings.TunnelCooldownMin
	if cooldownMin <= 0 {
		cooldownMin = 30
	}
	cooldownSec := int64(cooldownMin) * 60
	if tunnelState.LastSwitchAt != nil && (nowTS-*tunnelState.LastSwitchAt) < cooldownSec {
		remain := (cooldownSec-(nowTS-*tunnelState.LastSwitchAt))/60 + 1
		return false, fmt.Sprintf("cooldown active (%dm remaining)", remain)
	}

	candMap := make(map[string]config.TunnelCandidate, len(allCandidates))
	for _, c := range allCandidates {
		candMap[c.Endpoint] = c
	}

	activeRTTs := make([]float64, 0, len(tunnelState.ActiveEdges))
	for _, ep := range tunnelState.ActiveEdges {
		c, ok := candMap[ep]
		if !ok || !c.OK {
			return true, "active edges no longer healthy in latest scan"
		}
		activeRTTs = append(activeRTTs, c.AvgMS)
	}

	curSum := 0.0
	for _, v := range activeRTTs {
		curSum += v
	}
	curAvg := curSum / float64(len(activeRTTs))
	gain := curAvg - bestAvg
	threshold := settings.TunnelImproveThresholdMS
	if threshold <= 0 {
		threshold = 15.0
	}
	if gain >= threshold {
		return true, fmt.Sprintf("latency improved by %.1fms (%.1fms -> %.1fms)", gain, curAvg, bestAvg)
	}
	return false, fmt.Sprintf("gain (%.1fms) < threshold (%.1fms)", gain, threshold)
}
