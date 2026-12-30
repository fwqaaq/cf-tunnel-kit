package hub

import (
	"encoding/json"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"

	"cf-tunnel-kit/internal/config"
	"cf-tunnel-kit/internal/netutil"
)

// NodeIDRE validates managed node identifiers (matches Python NODE_ID_RE).
var NodeIDRE = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,63}$`)

// NormalizeHostname strips scheme, port, query, path, and trailing dots, returning lowercase.
func NormalizeHostname(raw string) string {
	h := strings.TrimSpace(strings.ToLower(raw))
	if h == "" {
		return ""
	}
	if strings.Contains(h, "://") {
		if u, err := url.Parse(h); err == nil {
			h = strings.ToLower(u.Hostname())
		} else {
			h = ""
		}
	} else {
		if i := strings.IndexAny(h, "/?"); i >= 0 {
			h = h[:i]
		}
		if strings.Contains(h, ":") && !strings.HasPrefix(h, "[") {
			h = strings.SplitN(h, ":", 2)[0]
		}
	}
	return strings.TrimRight(h, ".")
}

// NormalizePublicURL validates and normalizes a node's HTTP/HTTPS public URL.
func NormalizePublicURL(raw string) (string, error) {
	val := strings.TrimRight(strings.TrimSpace(raw), "/")
	if val == "" {
		return "", nil
	}
	parsed, err := url.Parse(val)
	if err != nil {
		return "", fmt.Errorf("非法的 public_url: %s", raw)
	}
	scheme := strings.ToLower(parsed.Scheme)
	if (scheme != "http" && scheme != "https") || parsed.Host == "" || parsed.Hostname() == "" {
		return "", fmt.Errorf("非法的 public_url: %s", raw)
	}
	out := fmt.Sprintf("%s://%s%s", scheme, parsed.Host, parsed.Path)
	return strings.TrimRight(out, "/"), nil
}

type diskNode struct {
	ID                   string   `json:"id"`
	Name                 string   `json:"name"`
	Mode                 string   `json:"mode"`
	PublicURL            string   `json:"public_url"`
	Secret               string   `json:"secret"`
	Platform             string   `json:"platform"`
	CFAccessClientID     string   `json:"cf_access_client_id"`
	CFAccessClientSecret string   `json:"cf_access_client_secret"`
	Enabled              bool     `json:"enabled"`
	ManagementHosts      []string `json:"management_hosts"`
}

type diskNodesPayload struct {
	Nodes []diskNode `json:"nodes"`
}

// SanitizedNode represents a node in API responses with secrets masked as booleans.
type SanitizedNode struct {
	ID               string   `json:"id"`
	Name             string   `json:"name"`
	Mode             string   `json:"mode"`
	PublicURL        string   `json:"public_url"`
	Platform         string   `json:"platform"`
	CFAccessClientID string   `json:"cf_access_client_id"`
	Enabled          bool     `json:"enabled"`
	ManagementHosts  []string `json:"management_hosts"`
	HasSecret        bool     `json:"has_secret"`
	HasCFAccess      bool     `json:"has_cf_access"`
}

// NodeRegistry manages persistent nodes.json storage and management host conflict checks.
type NodeRegistry struct {
	nodesPath string
	mu        sync.RWMutex
	nodes     []config.NodeConfig
}

// NewNodeRegistry loads nodes.json from nodesPath (or empty if missing/invalid).
func NewNodeRegistry(nodesPath string) *NodeRegistry {
	r := &NodeRegistry{
		nodesPath: nodesPath,
		nodes:     make([]config.NodeConfig, 0),
	}
	r.load()
	return r
}

// NodesPath returns the configured nodes.json path.
func (r *NodeRegistry) NodesPath() string {
	return r.nodesPath
}

// ExistsOnDisk reports whether nodes.json exists.
func (r *NodeRegistry) ExistsOnDisk() bool {
	if strings.TrimSpace(r.nodesPath) == "" {
		return false
	}
	_, err := os.Stat(r.nodesPath)
	return err == nil
}

func (r *NodeRegistry) load() {
	r.mu.Lock()
	defer r.mu.Unlock()
	if strings.TrimSpace(r.nodesPath) == "" {
		r.nodes = make([]config.NodeConfig, 0)
		return
	}
	raw, err := os.ReadFile(r.nodesPath)
	if err != nil {
		r.nodes = make([]config.NodeConfig, 0)
		return
	}
	var items []map[string]any
	var listItems []map[string]any
	if err := json.Unmarshal(raw, &listItems); err == nil {
		items = listItems
	} else {
		var wrapper struct {
			Nodes []map[string]any `json:"nodes"`
		}
		if err := json.Unmarshal(raw, &wrapper); err == nil {
			items = wrapper.Nodes
		}
	}
	loaded := make([]config.NodeConfig, 0, len(items))
	for _, item := range items {
		if item == nil {
			continue
		}
		idStr := strings.TrimSpace(asString(item["id"]))
		if idStr == "" {
			continue
		}
		loaded = append(loaded, coerceLoadedNode(item))
	}
	r.nodes = loaded
}

func coerceLoadedNode(item map[string]any) config.NodeConfig {
	mode := strings.ToLower(strings.TrimSpace(asString(item["mode"])))
	if mode != "local" && mode != "remote" {
		mode = "remote"
	}
	mgmtHosts := make([]string, 0)
	seen := make(map[string]struct{})
	if rawHosts, ok := item["management_hosts"].([]any); ok {
		for _, h := range rawHosts {
			nh := NormalizeHostname(asString(h))
			if nh != "" {
				if _, dup := seen[nh]; !dup {
					seen[nh] = struct{}{}
					mgmtHosts = append(mgmtHosts, nh)
				}
			}
		}
	}
	id := strings.TrimSpace(asString(item["id"]))
	name := strings.TrimSpace(asString(item["name"]))
	if name == "" {
		name = id
	}
	enabled := true
	if v, ok := item["enabled"]; ok && v != nil {
		enabled = asBool(v, true)
	}
	sec := asString(item["secret"])
	cfID := strings.TrimSpace(asString(item["cf_access_client_id"]))
	cfSec := asString(item["cf_access_client_secret"])
	return config.NodeConfig{
		ID:               id,
		Name:             name,
		Mode:             mode,
		PublicURL:        strings.TrimRight(strings.TrimSpace(asString(item["public_url"])), "/"),
		Secret:           sec,
		HasSecret:        sec != "",
		CFAccessClientID: cfID,
		CFAccessSecret:   cfSec,
		HasCFAccess:      cfID != "" && cfSec != "",
		Platform:         strings.TrimSpace(asString(item["platform"])),
		Enabled:          enabled,
		ManagementHosts:  mgmtHosts,
	}
}

func (r *NodeRegistry) saveLocked() error {
	if strings.TrimSpace(r.nodesPath) == "" {
		return nil
	}
	if dir := filepath.Dir(r.nodesPath); dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return err
		}
	}
	payload := diskNodesPayload{
		Nodes: make([]diskNode, 0, len(r.nodes)),
	}
	for _, n := range r.nodes {
		hosts := n.ManagementHosts
		if hosts == nil {
			hosts = make([]string, 0)
		}
		payload.Nodes = append(payload.Nodes, diskNode{
			ID:                   n.ID,
			Name:                 n.Name,
			Mode:                 n.Mode,
			PublicURL:            n.PublicURL,
			Secret:               n.Secret,
			Platform:             n.Platform,
			CFAccessClientID:     n.CFAccessClientID,
			CFAccessClientSecret: n.CFAccessSecret,
			Enabled:              n.Enabled,
			ManagementHosts:      hosts,
		})
	}
	data, err := config.MarshalJSONIndentNoEscape(payload)
	if err != nil {
		return err
	}
	return netutil.AtomicWriteFile(r.nodesPath, data, 0o600)
}

// SanitizeNode converts a NodeConfig to a SanitizedNode with secret values stripped.
func SanitizeNode(n config.NodeConfig) SanitizedNode {
	hosts := make([]string, len(n.ManagementHosts))
	copy(hosts, n.ManagementHosts)
	return SanitizedNode{
		ID:               n.ID,
		Name:             n.Name,
		Mode:             n.Mode,
		PublicURL:        n.PublicURL,
		Platform:         n.Platform,
		CFAccessClientID: n.CFAccessClientID,
		Enabled:          n.Enabled,
		ManagementHosts:  hosts,
		HasSecret:        n.Secret != "",
		HasCFAccess:      n.CFAccessClientID != "" && n.CFAccessSecret != "",
	}
}

func cloneNode(n config.NodeConfig) config.NodeConfig {
	out := n
	if n.ManagementHosts != nil {
		out.ManagementHosts = make([]string, len(n.ManagementHosts))
		copy(out.ManagementHosts, n.ManagementHosts)
	} else {
		out.ManagementHosts = make([]string, 0)
	}
	out.HasSecret = n.Secret != ""
	out.HasCFAccess = n.CFAccessClientID != "" && n.CFAccessSecret != ""
	return out
}

// ListNodes returns all nodes with secrets included.
func (r *NodeRegistry) ListNodes() []config.NodeConfig {
	r.mu.RLock()
	defer r.mu.RUnlock()
	out := make([]config.NodeConfig, 0, len(r.nodes))
	for _, n := range r.nodes {
		out = append(out, cloneNode(n))
	}
	return out
}

// ListSanitizedNodes returns all nodes with secrets masked.
func (r *NodeRegistry) ListSanitizedNodes() []SanitizedNode {
	r.mu.RLock()
	defer r.mu.RUnlock()
	out := make([]SanitizedNode, 0, len(r.nodes))
	for _, n := range r.nodes {
		out = append(out, SanitizeNode(n))
	}
	return out
}

// GetNode returns a node by ID (including secrets), if present.
func (r *NodeRegistry) GetNode(nodeID string) (config.NodeConfig, bool) {
	nid := strings.TrimSpace(nodeID)
	if nid == "" {
		return config.NodeConfig{}, false
	}
	r.mu.RLock()
	defer r.mu.RUnlock()
	for _, n := range r.nodes {
		if n.ID == nid {
			return cloneNode(n), true
		}
	}
	return config.NodeConfig{}, false
}

// UpsertNode validates, inserts or updates a node, persists nodes.json atomically,
// and returns the sanitized representation.
func (r *NodeRegistry) UpsertNode(spec map[string]any) (SanitizedNode, error) {
	if spec == nil {
		return SanitizedNode{}, fmt.Errorf("node spec must be an object")
	}
	nid := strings.TrimSpace(asString(spec["id"]))
	if nid == "" || !NodeIDRE.MatchString(nid) {
		return SanitizedNode{}, fmt.Errorf("非法的节点 id（仅允许字母、数字、下划线、点、横杠字符）")
	}

	mode := strings.ToLower(strings.TrimSpace(asString(spec["mode"])))
	if mode == "" {
		mode = "remote"
	}
	if mode != "local" && mode != "remote" {
		return SanitizedNode{}, fmt.Errorf("mode 仅支持 local 或 remote")
	}

	name := strings.TrimSpace(asString(spec["name"]))
	if name == "" {
		name = nid
	}

	rawURL := strings.TrimSpace(asString(spec["public_url"]))
	if mode == "remote" && rawURL == "" {
		return SanitizedNode{}, fmt.Errorf("remote 节点必须填写 public_url")
	}
	publicURL, err := NormalizePublicURL(rawURL)
	if err != nil {
		return SanitizedNode{}, err
	}

	platform := strings.TrimSpace(asString(spec["platform"]))
	enabled := true
	if v, ok := spec["enabled"]; ok && v != nil {
		enabled = asBool(v, true)
	}
	cfID := strings.TrimSpace(asString(spec["cf_access_client_id"]))

	var rawHosts []string
	switch v := spec["management_hosts"].(type) {
	case string:
		for _, part := range strings.Split(v, ",") {
			if s := strings.TrimSpace(part); s != "" {
				rawHosts = append(rawHosts, s)
			}
		}
	case []string:
		for _, part := range v {
			if s := strings.TrimSpace(part); s != "" {
				rawHosts = append(rawHosts, s)
			}
		}
	case []any:
		for _, item := range v {
			if s := strings.TrimSpace(asString(item)); s != "" {
				rawHosts = append(rawHosts, s)
			}
		}
	}
	mgmtHosts := make([]string, 0, len(rawHosts))
	seenHost := make(map[string]struct{})
	for _, h := range rawHosts {
		nh := NormalizeHostname(h)
		if nh != "" {
			if _, ok := seenHost[nh]; !ok {
				seenHost[nh] = struct{}{}
				mgmtHosts = append(mgmtHosts, nh)
			}
		}
	}

	r.mu.Lock()
	defer r.mu.Unlock()

	existingIdx := -1
	var existing config.NodeConfig
	for idx, n := range r.nodes {
		if n.ID == nid {
			existingIdx = idx
			existing = n
			break
		}
	}

	secretVal := ""
	if v, has := spec["secret"]; has && asString(v) != "" {
		secretVal = asString(v)
	} else if existingIdx >= 0 {
		secretVal = existing.Secret
	}

	cfSecVal := ""
	if v, has := spec["cf_access_client_secret"]; has && asString(v) != "" {
		cfSecVal = asString(v)
	} else if existingIdx >= 0 {
		cfSecVal = existing.CFAccessSecret
	}

	if _, has := spec["cf_access_client_id"]; !has && existingIdx >= 0 {
		cfID = existing.CFAccessClientID
	}
	if _, has := spec["management_hosts"]; !has && existingIdx >= 0 {
		mgmtHosts = make([]string, len(existing.ManagementHosts))
		copy(mgmtHosts, existing.ManagementHosts)
	}

	nodeObj := config.NodeConfig{
		ID:               nid,
		Name:             name,
		Mode:             mode,
		PublicURL:        publicURL,
		Secret:           secretVal,
		HasSecret:        secretVal != "",
		Platform:         platform,
		CFAccessClientID: cfID,
		CFAccessSecret:   cfSecVal,
		HasCFAccess:      cfID != "" && cfSecVal != "",
		Enabled:          enabled,
		ManagementHosts:  mgmtHosts,
	}

	if existingIdx >= 0 {
		r.nodes[existingIdx] = nodeObj
	} else {
		r.nodes = append(r.nodes, nodeObj)
	}
	if err := r.saveLocked(); err != nil {
		return SanitizedNode{}, err
	}
	return SanitizeNode(nodeObj), nil
}

// DeleteNode removes a node by ID and persists nodes.json.
func (r *NodeRegistry) DeleteNode(nodeID string) bool {
	nid := strings.TrimSpace(nodeID)
	if nid == "" {
		return false
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	filtered := make([]config.NodeConfig, 0, len(r.nodes))
	deleted := false
	for _, n := range r.nodes {
		if n.ID == nid {
			deleted = true
			continue
		}
		filtered = append(filtered, n)
	}
	if !deleted {
		return false
	}
	r.nodes = filtered
	_ = r.saveLocked()
	return true
}

// NodeManagementHostnames returns the normalized management hostnames (public_url + management_hosts) for a node.
func NodeManagementHostnames(node config.NodeConfig) map[string]struct{} {
	hosts := make(map[string]struct{})
	if pub := NormalizeHostname(node.PublicURL); pub != "" {
		hosts[pub] = struct{}{}
	}
	for _, h := range node.ManagementHosts {
		if nh := NormalizeHostname(h); nh != "" {
			hosts[nh] = struct{}{}
		}
	}
	return hosts
}

// AllManagementHostnames returns the union of management hostnames across all registered nodes.
func (r *NodeRegistry) AllManagementHostnames() map[string]struct{} {
	r.mu.RLock()
	defer r.mu.RUnlock()
	out := make(map[string]struct{})
	for _, n := range r.nodes {
		for h := range NodeManagementHostnames(n) {
			out[h] = struct{}{}
		}
	}
	return out
}

// IsOtherNodeMgmtHost returns the owning node ID if targetHostname belongs to another registered node.
func (r *NodeRegistry) IsOtherNodeMgmtHost(currentNodeID, targetHostname string) string {
	target := NormalizeHostname(targetHostname)
	if target == "" {
		return ""
	}
	curID := strings.TrimSpace(currentNodeID)
	r.mu.RLock()
	defer r.mu.RUnlock()
	for _, n := range r.nodes {
		if n.ID == curID {
			continue
		}
		hosts := NodeManagementHostnames(n)
		if _, ok := hosts[target]; ok {
			return n.ID
		}
	}
	return ""
}

func asString(v any) string {
	if v == nil {
		return ""
	}
	switch s := v.(type) {
	case string:
		return s
	case fmt.Stringer:
		return s.String()
	default:
		return fmt.Sprintf("%v", s)
	}
}

func asBool(v any, def bool) bool {
	if v == nil {
		return def
	}
	switch b := v.(type) {
	case bool:
		return b
	case int:
		return b != 0
	case int64:
		return b != 0
	case float64:
		return b != 0
	case string:
		s := strings.ToLower(strings.TrimSpace(b))
		if s == "" {
			return def
		}
		return s != "false" && s != "0" && s != "no" && s != "off"
	default:
		return def
	}
}
