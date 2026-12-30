package web

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"cf-tunnel-kit/internal/auth"
	"cf-tunnel-kit/internal/config"
	"cf-tunnel-kit/internal/engine"
	"cf-tunnel-kit/internal/hub"
	"cf-tunnel-kit/internal/tunnel"
	webassets "cf-tunnel-kit/optimizer/web"
)

const (
	// MaxBodyBytes limits JSON request bodies to 256 KB (Contract #30).
	MaxBodyBytes = 256 * 1024
)

// StaticAsset defines an embedded or hot-reloaded static asset entry.
type StaticAsset struct {
	Filename    string
	ContentType string
}

// StaticAssets maps HTTP paths to static web UI assets.
var StaticAssets = map[string]StaticAsset{
	"/":            {Filename: "index.html", ContentType: "text/html; charset=utf-8"},
	"/index.html":  {Filename: "index.html", ContentType: "text/html; charset=utf-8"},
	"/styles.css":  {Filename: "styles.css", ContentType: "text/css; charset=utf-8"},
	"/app.js":      {Filename: "app.js", ContentType: "application/javascript; charset=utf-8"},
}

// BlockedNodeProxyPrefixes lists subpaths that cannot be proxied through /api/nodes/<id>/*.
var BlockedNodeProxyPrefixes = []string{
	"/api/hub",
	"/api/nodes",
	"/api/login",
	"/api/logout",
}

// ServerOptions configures the HTTP server.
type ServerOptions struct {
	Port      int
	BindAddr  string
	Config    *config.Config
	Auth      *auth.AuthManager
	Store     *config.StateStore
	Engine    *engine.OptimizerEngine
	Hub       *hub.HubManager
	WebDevDir string
}

// Server serves the cf-optimizer Web UI, APIs, and Hub endpoints.
type Server struct {
	opts          ServerOptions
	webDevDir     string
	localDispatch hub.LocalDispatchFn
	httpSrv       *http.Server
	ln            net.Listener
	mu            sync.Mutex
	closed        bool
}

type statusResponse struct {
	OK bool `json:"ok"`
	config.StatusPayload
}

type opResponse struct {
	OK bool `json:"ok"`
	engine.Operation
}

// NewServer creates and binds an HTTP Server (without starting the accept loop yet).
// It also wires localDispatch onto HubManager if provided.
func NewServer(opts ServerOptions) (*Server, error) {
	if opts.Auth == nil {
		return nil, fmt.Errorf("web.NewServer: Auth is required")
	}
	if opts.Store == nil {
		return nil, fmt.Errorf("web.NewServer: Store is required")
	}
	if opts.Engine == nil {
		return nil, fmt.Errorf("web.NewServer: Engine is required")
	}
	bindAddr := strings.TrimSpace(opts.BindAddr)
	if bindAddr == "" {
		bindAddr = "0.0.0.0"
	}
	// Strictly ignore CF_OPT_WEB_DIR; only honor explicit WebDevDir or CF_OPT_WEB_DEV_DIR.
	webDevDir := strings.TrimSpace(opts.WebDevDir)
	if webDevDir == "" {
		webDevDir = strings.TrimSpace(os.Getenv("CF_OPT_WEB_DEV_DIR"))
	}

	localDispatch := BuildLocalDispatcher(opts.Config, opts.Store, opts.Engine, opts.Hub)
	if opts.Hub != nil {
		opts.Hub.SetLocalDispatch(localDispatch)
	}

	s := &Server{
		opts:          opts,
		webDevDir:     webDevDir,
		localDispatch: localDispatch,
	}

	addr := net.JoinHostPort(bindAddr, strconv.Itoa(opts.Port))
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return nil, fmt.Errorf("listen %s: %w", addr, err)
	}
	s.ln = ln
	s.httpSrv = &http.Server{
		Addr:              ln.Addr().String(),
		Handler:           s.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       60 * time.Second,
	}
	return s, nil
}

// Addr returns the bound listener address (e.g. "0.0.0.0:18099").
func (s *Server) Addr() string {
	if s.ln == nil {
		return ""
	}
	return s.ln.Addr().String()
}

// Port returns the bound TCP port.
func (s *Server) Port() int {
	if s.ln == nil {
		return s.opts.Port
	}
	if ta, ok := s.ln.Addr().(*net.TCPAddr); ok {
		return ta.Port
	}
	return s.opts.Port
}

// Serve runs the HTTP accept loop until Shutdown/Close is called.
func (s *Server) Serve() error {
	if s.httpSrv == nil || s.ln == nil {
		return fmt.Errorf("server not initialized")
	}
	err := s.httpSrv.Serve(s.ln)
	if errors.Is(err, http.ErrServerClosed) {
		return nil
	}
	return err
}

// Start launches Serve in a background goroutine.
func (s *Server) Start() {
	go func() {
		_ = s.Serve()
	}()
}

// Shutdown gracefully stops the HTTP server.
func (s *Server) Shutdown(ctx context.Context) error {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return nil
	}
	s.closed = true
	s.mu.Unlock()
	if s.httpSrv == nil {
		return nil
	}
	return s.httpSrv.Shutdown(ctx)
}

// Close immediately closes the HTTP server and listener.
func (s *Server) Close() error {
	s.mu.Lock()
	s.closed = true
	s.mu.Unlock()
	if s.httpSrv == nil {
		return nil
	}
	return s.httpSrv.Close()
}

// Handler returns the root http.Handler for direct testing with httptest.
func (s *Server) Handler() http.Handler {
	return http.HandlerFunc(s.serveHTTP)
}

func (s *Server) serveHTTP(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		s.handleGET(w, r)
	case http.MethodPost:
		s.handlePOST(w, r)
	default:
		writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"ok": false, "error": "method not allowed"}, nil)
	}
}

func (s *Server) handleGET(w http.ResponseWriter, r *http.Request) {
	path := r.URL.Path
	query := r.URL.RawQuery
	reqURI := requestURI(r)

	if path == "/healthz" {
		writeJSON(w, http.StatusOK, map[string]any{"ok": true}, nil)
		return
	}

	if asset, ok := StaticAssets[path]; ok {
		raw, err := s.readStaticAsset(asset.Filename)
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]any{
				"ok":    false,
				"error": fmt.Sprintf("missing static asset: %s", asset.Filename),
			}, nil)
			return
		}
		writeBytes(w, http.StatusOK, raw, asset.ContentType, nil)
		return
	}

	if path == "/api/auth/check" {
		authed, _ := s.opts.Auth.VerifyRequest(http.MethodGet, reqURI, nil, r.Header)
		baseDomain := "example.com"
		if s.opts.Config != nil && strings.TrimSpace(s.opts.Config.BaseDomain) != "" {
			baseDomain = s.opts.Config.BaseDomain
		}
		hubEnabled := s.opts.Hub != nil && s.opts.Hub.IsEnabled()
		writeJSON(w, http.StatusOK, map[string]any{
			"authenticated": authed,
			"base_domain":   baseDomain,
			"app_version":   config.AppVersion,
			"api_version":   config.APIVersion,
			"hub_enabled":   hubEnabled,
		}, nil)
		return
	}

	if strings.HasPrefix(path, "/api/hub/") {
		if !s.requireAdminAuth(w, r, reqURI) {
			return
		}
		if s.opts.Hub == nil {
			writeJSON(w, http.StatusNotFound, map[string]any{"ok": false, "error": "hub is not initialized"}, nil)
			return
		}
		if path == "/api/hub/overview" {
			writeJSON(w, http.StatusOK, s.opts.Hub.GetOverview(), nil)
			return
		}
		if path == "/api/hub/nodes" {
			writeJSON(w, http.StatusOK, map[string]any{
				"ok":    true,
				"nodes": s.opts.Hub.Registry.ListSanitizedNodes(),
			}, nil)
			return
		}
		writeJSON(w, http.StatusNotFound, map[string]any{"ok": false, "error": "not found"}, nil)
		return
	}

	if strings.HasPrefix(path, "/api/nodes/") {
		if !s.requireAdminAuth(w, r, reqURI) {
			return
		}
		s.handleNodeProxy(w, r.Context(), http.MethodGet, path, query, nil)
		return
	}

	if !s.requireAuth(w, r, reqURI, nil) {
		return
	}

	status, ctype, respBytes := s.localDispatch(http.MethodGet, reqURI, nil, s.requestActor(r))
	writeBytes(w, status, respBytes, ctype, nil)
}

func (s *Server) handlePOST(w http.ResponseWriter, r *http.Request) {
	path := r.URL.Path
	query := r.URL.RawQuery
	reqURI := requestURI(r)

	if path == "/api/login" {
		clientIP := clientIPFromRequest(r)
		allowed, retryAfter := s.opts.Auth.CheckLoginAllowed(clientIP)
		if !allowed {
			writeJSON(w, http.StatusTooManyRequests, map[string]any{
				"ok":          false,
				"error":       fmt.Sprintf("Too Many Requests: 登录失败次数过多，请 %d 秒后再试", retryAfter),
				"retry_after": retryAfter,
			}, map[string]string{"Retry-After": strconv.Itoa(retryAfter)})
			return
		}
		rawBody, err := readRawBody(r)
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": fmt.Sprintf("invalid json: %v", err)}, nil)
			return
		}
		body, err := parseJSONObject(rawBody)
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": fmt.Sprintf("invalid json: %v", err)}, nil)
			return
		}
		pwd := asString(body["password"], "")
		pwdOK := s.opts.Auth.VerifyPassword(pwd)
		s.opts.Auth.RecordLoginResult(clientIP, pwdOK)
		if !pwdOK {
			writeJSON(w, http.StatusUnauthorized, map[string]any{"ok": false, "error": "密码错误"}, nil)
			return
		}
		cookieVal := s.opts.Auth.IssueSessionValue()
		cookieHdr := fmt.Sprintf("%s=%s; Path=/; HttpOnly; SameSite=Lax; Max-Age=%d",
			auth.CookieName, cookieVal, auth.TTLSeconds)
		if isHTTPSRequest(r) {
			cookieHdr += "; Secure"
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true}, map[string]string{"Set-Cookie": cookieHdr})
		return
	}

	if path == "/api/logout" {
		cookieHdr := fmt.Sprintf("%s=; Path=/; HttpOnly; Max-Age=0", auth.CookieName)
		if isHTTPSRequest(r) {
			cookieHdr += "; Secure"
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true}, map[string]string{"Set-Cookie": cookieHdr})
		return
	}

	if path == "/api/hub/heartbeat" {
		if s.opts.Hub == nil {
			writeJSON(w, http.StatusNotFound, map[string]any{"ok": false, "error": "hub is not initialized"}, nil)
			return
		}
		rawBody, err := readRawBody(r)
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": fmt.Sprintf("invalid body: %v", err)}, nil)
			return
		}
		body, err := parseJSONObject(rawBody)
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": fmt.Sprintf("invalid json: %v", err)}, nil)
			return
		}
		nodeID := strings.TrimSpace(asString(body["node_id"], ""))
		if nodeID == "" {
			writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "missing node_id"}, nil)
			return
		}
		node, ok := s.opts.Hub.Registry.GetNode(nodeID)
		if !ok {
			writeJSON(w, http.StatusNotFound, map[string]any{"ok": false, "error": fmt.Sprintf("node not found: %s", nodeID)}, nil)
			return
		}
		nodeSecret := strings.TrimSpace(node.Secret)
		if nodeSecret == "" && node.Mode == "local" {
			nodeSecret = s.opts.Auth.HubSecret()
		}
		sigOK, sigErr := s.opts.Auth.VerifyHubSignature(r.Header, http.MethodPost, reqURI, rawBody, nil, nodeSecret)
		if !sigOK {
			writeJSON(w, http.StatusUnauthorized, map[string]any{"ok": false, "error": sigErr}, nil)
			return
		}
		if !node.Enabled {
			writeJSON(w, http.StatusForbidden, map[string]any{"ok": false, "error": "node disabled"}, nil)
			return
		}
		res := s.opts.Hub.RecordHeartbeat(nodeID, body)
		out := make(map[string]any, len(res)+1)
		for k, v := range res {
			out[k] = v
		}
		out["ok"] = true
		writeJSON(w, http.StatusOK, out, nil)
		return
	}

	if strings.HasPrefix(path, "/api/hub/") || strings.HasPrefix(path, "/api/nodes/") {
		if !s.requireAdminAuth(w, r, reqURI) {
			return
		}
		rawBody, err := readRawBody(r)
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": fmt.Sprintf("invalid body: %v", err)}, nil)
			return
		}

		if strings.HasPrefix(path, "/api/nodes/") {
			s.handleNodeProxy(w, r.Context(), http.MethodPost, path, query, rawBody)
			return
		}

		if s.opts.Hub == nil {
			writeJSON(w, http.StatusNotFound, map[string]any{"ok": false, "error": "hub is not initialized"}, nil)
			return
		}

		body, err := parseJSONObject(rawBody)
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": fmt.Sprintf("invalid json: %v", err)}, nil)
			return
		}

		switch path {
		case "/api/hub/nodes/upsert":
			node, err := s.opts.Hub.UpsertNode(body)
			if err != nil {
				writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": err.Error()}, nil)
				return
			}
			go s.opts.Hub.Poller.ProbeNode(node.ID)
			writeJSON(w, http.StatusOK, map[string]any{"ok": true, "node": node}, nil)
			return

		case "/api/hub/nodes/delete":
			nodeID := strings.TrimSpace(asString(body["id"], ""))
			if nodeID == "" {
				writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "missing node id"}, nil)
				return
			}
			if !s.opts.Hub.DeleteNode(nodeID) {
				writeJSON(w, http.StatusNotFound, map[string]any{"ok": false, "error": fmt.Sprintf("node not found: %s", nodeID)}, nil)
				return
			}
			writeJSON(w, http.StatusOK, map[string]any{"ok": true, "id": nodeID}, nil)
			return

		case "/api/hub/nodes/test":
			res, err := s.opts.Hub.TestNode(body)
			if err != nil {
				writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": err.Error()}, nil)
				return
			}
			writeJSON(w, http.StatusOK, res, nil)
			return

		case "/api/hub/scan_all":
			target := strings.ToLower(getStringOr(body, "target", "all"))
			autoSwitch := getBool(body, "auto_switch", true)
			res, err := s.opts.Hub.ScanAll(target, autoSwitch, "hub")
			if err != nil {
				writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": err.Error()}, nil)
				return
			}
			writeJSON(w, http.StatusOK, res, nil)
			return

		default:
			writeJSON(w, http.StatusNotFound, map[string]any{"ok": false, "error": "not found"}, nil)
			return
		}
	}

	var rawBody []byte
	if s.opts.Auth.HasHubHeaders(r.Header) {
		var err error
		rawBody, err = readRawBody(r)
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": fmt.Sprintf("invalid body: %v", err)}, nil)
			return
		}
		if !s.requireAuth(w, r, reqURI, rawBody) {
			return
		}
	} else {
		if !s.requireAuth(w, r, reqURI, nil) {
			return
		}
		var err error
		rawBody, err = readRawBody(r)
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": fmt.Sprintf("invalid body: %v", err)}, nil)
			return
		}
	}

	status, ctype, respBytes := s.localDispatch(http.MethodPost, reqURI, rawBody, s.requestActor(r))
	writeBytes(w, status, respBytes, ctype, nil)
}

func (s *Server) readStaticAsset(filename string) ([]byte, error) {
	if s.webDevDir != "" {
		return os.ReadFile(filepath.Join(s.webDevDir, filename))
	}
	return webassets.FS.ReadFile(filename)
}

func (s *Server) requireAuth(w http.ResponseWriter, r *http.Request, reqURI string, rawBody []byte) bool {
	ok, errCode := s.opts.Auth.VerifyRequest(r.Method, reqURI, rawBody, r.Header)
	if ok {
		return true
	}
	switch errCode {
	case "clock_skew":
		writeJSON(w, http.StatusUnauthorized, map[string]any{
			"ok":        false,
			"error":     "clock_skew",
			"server_ts": time.Now().Unix(),
		}, nil)
	case "replay_detected":
		writeJSON(w, http.StatusUnauthorized, map[string]any{
			"ok":    false,
			"error": "replay_detected",
		}, nil)
	default:
		writeJSON(w, http.StatusUnauthorized, map[string]any{
			"ok":    false,
			"error": "unauthorized",
		}, nil)
	}
	return false
}

func (s *Server) requireAdminAuth(w http.ResponseWriter, r *http.Request, reqURI string) bool {
	if s.opts.Auth.HasHubHeaders(r.Header) {
		writeJSON(w, http.StatusForbidden, map[string]any{
			"ok":    false,
			"error": "hub endpoints require admin login",
		}, nil)
		return false
	}
	return s.requireAuth(w, r, reqURI, nil)
}

func (s *Server) requestActor(r *http.Request) string {
	if s.opts.Auth.HasHubHeaders(r.Header) {
		if actor := strings.TrimSpace(r.Header.Get("X-CF-Hub-Actor")); actor != "" {
			return actor
		}
		return "hub"
	}
	return ""
}

func (s *Server) checkCrossNodeRouteConflict(nodeID string, node config.NodeConfig, subpath string, rawBody []byte) string {
	if s.opts.Hub == nil || (subpath != "/api/routes/upsert" && subpath != "/api/routes/delete") {
		return ""
	}
	body, err := parseJSONObject(rawBody)
	if err != nil {
		return ""
	}
	candidates := make([]string, 0, 2)
	for _, key := range []string{"hostname", "orig_hostname"} {
		if val := strings.TrimSpace(asString(body[key], "")); val != "" {
			candidates = append(candidates, val)
		}
	}
	if len(candidates) == 0 {
		return ""
	}

	baseDomain := s.opts.Hub.Poller.GetNodeBaseDomain(nodeID)
	if baseDomain == "" && strings.TrimSpace(node.PublicURL) != "" {
		if u, err := url.Parse(node.PublicURL); err == nil {
			pubHost := strings.TrimRight(strings.ToLower(u.Hostname()), ".")
			if strings.Count(pubHost, ".") >= 2 {
				parts := strings.SplitN(pubHost, ".", 2)
				baseDomain = parts[1]
			}
		}
	}

	for _, rawHost := range candidates {
		var norm string
		if baseDomain != "" {
			if fqdn, _, err := tunnel.NormalizeHostname(rawHost, baseDomain); err == nil {
				norm = fqdn
			} else {
				norm = strings.TrimRight(strings.ToLower(strings.TrimSpace(rawHost)), ".")
			}
		} else {
			norm = strings.TrimRight(strings.ToLower(strings.TrimSpace(rawHost)), ".")
		}
		if conflictNode := s.opts.Hub.Registry.IsOtherNodeMgmtHost(nodeID, norm); conflictNode != "" {
			return fmt.Sprintf("拒绝跨节点操作管理域名 %s（属于节点 %s）", norm, conflictNode)
		}
	}
	return ""
}

func (s *Server) handleNodeProxy(w http.ResponseWriter, ctx context.Context, method, path, query string, rawBody []byte) {
	if s.opts.Hub == nil {
		writeJSON(w, http.StatusNotFound, map[string]any{"ok": false, "error": "hub is not initialized"}, nil)
		return
	}
	rest := strings.TrimPrefix(path, "/api/nodes/")
	parts := strings.SplitN(rest, "/", 2)
	if len(parts) < 2 || parts[0] == "" || parts[1] == "" {
		writeJSON(w, http.StatusNotFound, map[string]any{"ok": false, "error": "invalid node proxy path"}, nil)
		return
	}
	nodeID, err := url.PathUnescape(parts[0])
	if err != nil {
		nodeID = parts[0]
	}
	subpath := "/" + strings.TrimLeft(parts[1], "/")
	if !strings.HasPrefix(subpath, "/api/") || isBlockedProxySubpath(subpath) {
		writeJSON(w, http.StatusForbidden, map[string]any{"ok": false, "error": fmt.Sprintf("forbidden proxy subpath: %s", subpath)}, nil)
		return
	}

	node, ok := s.opts.Hub.Registry.GetNode(nodeID)
	if !ok {
		writeJSON(w, http.StatusNotFound, map[string]any{"ok": false, "error": fmt.Sprintf("node not found: %s", nodeID)}, nil)
		return
	}

	if method == http.MethodPost {
		if conflict := s.checkCrossNodeRouteConflict(nodeID, node, subpath, rawBody); conflict != "" {
			writeJSON(w, http.StatusForbidden, map[string]any{"ok": false, "error": conflict}, nil)
			return
		}
	}

	if node.Mode == "local" {
		targetPath := subpath
		if query != "" {
			targetPath += "?" + query
		}
		status, ctype, respBytes := s.localDispatch(method, targetPath, rawBody, "hub")
		writeBytes(w, status, respBytes, ctype, nil)
		return
	}

	status, ctype, respBytes := s.opts.Hub.Proxy.Forward(ctx, node, method, subpath, query, rawBody, "hub", 0)
	writeBytes(w, status, respBytes, ctype, nil)
}

func isBlockedProxySubpath(subpath string) bool {
	for _, p := range BlockedNodeProxyPrefixes {
		if subpath == p || strings.HasPrefix(subpath, p+"/") {
			return true
		}
	}
	return false
}

// BuildLocalDispatcher constructs the in-process API dispatcher shared by HTTP handlers
// and Hub local-node dispatch.
func BuildLocalDispatcher(
	cfg *config.Config,
	store *config.StateStore,
	eng *engine.OptimizerEngine,
	hubMgr *hub.HubManager,
) hub.LocalDispatchFn {
	return func(method string, pathWithQuery string, rawBody []byte, actor string) (int, string, []byte) {
		parsed, err := url.Parse(pathWithQuery)
		if err != nil {
			return jsonResp(http.StatusBadRequest, map[string]any{"ok": false, "error": "invalid path"})
		}
		path := parsed.Path
		query := parsed.Query()
		m := strings.ToUpper(strings.TrimSpace(method))

		switch m {
		case http.MethodGet:
			if path == "/api/status" {
				eng.RefreshLiveMetrics()
				snap := store.Snapshot()
				if snap.Settings.DNSSync.WebhookSecret != "" {
					snap.Settings.DNSSync.WebhookSecret = "***"
				}
				lanIP := "192.168.1.100"
				dnsPort := 18053
				runtimeMode := "native"
				var desktopMode bool
				if cfg != nil {
					if strings.TrimSpace(cfg.LANIP) != "" {
						lanIP = cfg.LANIP
					}
					if cfg.DNSPort > 0 {
						dnsPort = cfg.DNSPort
					}
					if strings.TrimSpace(cfg.RuntimeMode) != "" {
						runtimeMode = cfg.RuntimeMode
					}
					desktopMode = cfg.DesktopMode
				}
				payload := statusResponse{
					OK: true,
					StatusPayload: config.StatusPayload{
						AppVersion:     config.AppVersion,
						APIVersion:     config.APIVersion,
						HubEnabled:     hubMgr != nil && hubMgr.IsEnabled(),
						BaseDomain:     eng.BaseDomain(),
						TunnelName:     eng.TunnelName(),
						VerifyHost:     eng.VerifyHost(),
						LANIP:          lanIP,
						DNSPort:        dnsPort,
						Runtime:        runtimeMode,
						Platform:       eng.PlatformName(),
						DesktopMode:    desktopMode,
						ProtectedHosts: eng.ProtectedHosts(),
						ManagedHosts:   eng.GetManagedHosts(),
						State:          snap,
					},
				}
				payload.Normalize()
				return jsonResp(http.StatusOK, payload)
			}

			if strings.HasPrefix(path, "/api/ops/") {
				rawID := strings.TrimPrefix(path, "/api/ops/")
				if unesc, err := url.PathUnescape(rawID); err == nil {
					rawID = unesc
				}
				opID := strings.Trim(rawID, "/")
				if opID == "" || strings.Contains(opID, "/") {
					return jsonResp(http.StatusNotFound, map[string]any{"ok": false, "error": "operation not found"})
				}
				op, ok := eng.GetOp(opID)
				if !ok {
					return jsonResp(http.StatusNotFound, map[string]any{"ok": false, "error": fmt.Sprintf("operation not found: %s", opID)})
				}
				return jsonResp(http.StatusOK, opResponse{OK: true, Operation: op})
			}

			if path == "/api/routes" {
				return jsonResp(http.StatusOK, eng.ListRoutes())
			}

			if path == "/api/services/discover" {
				return jsonResp(http.StatusOK, eng.DiscoverServices())
			}

			if strings.HasPrefix(path, "/api/export/") {
				trimmed := strings.TrimRight(path, "/")
				parts := strings.Split(trimmed, "/")
				fmtName := ""
				if len(parts) > 0 {
					fmtName = parts[len(parts)-1]
				}
				if fmtName != "hosts" && fmtName != "clash" && fmtName != "surge" {
					return jsonResp(http.StatusNotFound, map[string]any{"ok": false, "error": "unknown export format"})
				}
				txt := eng.ExportClientConfig(fmtName)
				return http.StatusOK, "text/plain; charset=utf-8", []byte(txt)
			}

			return jsonResp(http.StatusNotFound, map[string]any{"ok": false, "error": "not found"})

		case http.MethodPost:
			asyncQ := strings.ToLower(strings.TrimSpace(query.Get("async")))
			isAsync := asyncQ == "1" || asyncQ == "true" || asyncQ == "yes"

			if len(rawBody) > MaxBodyBytes {
				return jsonResp(http.StatusBadRequest, map[string]any{"ok": false, "error": "invalid json: body too large"})
			}
			body, err := parseJSONObject(rawBody)
			if err != nil {
				return jsonResp(http.StatusBadRequest, map[string]any{"ok": false, "error": fmt.Sprintf("invalid json: %v", err)})
			}

			switch path {
			case "/api/scan":
				target := strings.ToLower(getStringOr(body, "target", "all"))
				if target != "all" && target != "eyeball" && target != "tunnel" {
					return jsonResp(http.StatusBadRequest, map[string]any{"ok": false, "error": "target must be all|eyeball|tunnel"})
				}
				syncMode := getBool(body, "sync", false)
				allowAuto := getBool(body, "auto_switch", true)
				if syncMode {
					res := map[string]any{"ok": true}
					if target == "all" || target == "tunnel" {
						res["tunnel"] = eng.ScanTunnel(allowAuto)
					}
					if target == "all" || target == "eyeball" {
						res["eyeball"] = eng.ScanEyeball(allowAuto)
					}
					return jsonResp(http.StatusOK, res)
				}
				go func() {
					if target == "all" || target == "eyeball" {
						_ = eng.ScanEyeball(allowAuto)
					}
					if target == "all" || target == "tunnel" {
						_ = eng.ScanTunnel(allowAuto)
					}
				}()
				return jsonResp(http.StatusAccepted, map[string]any{"ok": true, "started": target})

			case "/api/eyeball/select":
				mode := getStringOr(body, "mode", "auto")
				ip := getStringOr(body, "ip", "")
				res := eng.SelectEyeball(mode, ip)
				status := http.StatusBadRequest
				if ok, _ := res["ok"].(bool); ok {
					status = http.StatusOK
				}
				return jsonResp(status, res)

			case "/api/tunnel/select":
				mode := getStringOr(body, "mode", "auto")
				edgesList := parseEdgesField(body["edges"])
				protocol := getStringOr(body, "protocol", "")
				ipVersion := getStringOr(body, "ip_version", "")
				verifyTimeout := time.Duration(asPositiveInt(body["verify_timeout"], 15)) * time.Second
				if isAsync {
					pre := eng.PrecheckSelectTunnel(mode, edgesList, protocol, ipVersion)
					if ok, _ := pre["ok"].(bool); !ok {
						return jsonResp(http.StatusBadRequest, pre)
					}
					op := eng.SubmitAsyncOp(
						"tunnel/select",
						func() any {
							return eng.SelectTunnel(mode, edgesList, protocol, ipVersion, verifyTimeout, actor)
						},
						200*time.Millisecond,
						actor,
					)
					return jsonResp(http.StatusAccepted, map[string]any{"ok": true, "async": true, "op_id": op.OpID})
				}
				res := eng.SelectTunnel(mode, edgesList, protocol, ipVersion, verifyTimeout, actor)
				status := http.StatusBadRequest
				if res.OK {
					status = http.StatusOK
				}
				return jsonResp(status, res)

			case "/api/settings":
				res := eng.UpdateSettings(body, actor)
				return jsonResp(http.StatusOK, res)

			case "/api/routes/probe":
				svc := asString(body["service"], "")
				res := tunnel.ProbeService(context.Background(), svc, 3*time.Second)
				status := http.StatusBadRequest
				if res.OK {
					status = http.StatusOK
				}
				return jsonResp(status, res)

			case "/api/routes/upsert":
				hostnameRaw := getStringOr(body, "hostname", "")
				serviceRaw := getStringOr(body, "service", "")
				origHostname := getStringOr(body, "orig_hostname", "")
				bindDNS := getBool(body, "bind_dns", true)
				overwriteDNS := getBool(body, "overwrite_dns", false)
				noTLSVerify := getBool(body, "no_tls_verify", false)
				httpHostHeader := getStringOr(body, "http_host_header", "")
				confirmProtected := getBool(body, "confirm_protected", false)
				verifyTimeout := time.Duration(asPositiveInt(body["verify_timeout"], 15)) * time.Second

				if isAsync {
					pre := eng.PrecheckUpsertRoute(hostnameRaw, serviceRaw, origHostname, noTLSVerify, httpHostHeader, confirmProtected)
					if !pre.OK {
						return jsonResp(http.StatusBadRequest, pre)
					}
					op := eng.SubmitAsyncOp(
						"routes/upsert",
						func() any {
							return eng.UpsertRoute(hostnameRaw, serviceRaw, origHostname, noTLSVerify, httpHostHeader, confirmProtected, bindDNS, overwriteDNS, true, verifyTimeout, actor)
						},
						200*time.Millisecond,
						actor,
					)
					return jsonResp(http.StatusAccepted, map[string]any{"ok": true, "async": true, "op_id": op.OpID})
				}
				res := eng.UpsertRoute(hostnameRaw, serviceRaw, origHostname, noTLSVerify, httpHostHeader, confirmProtected, bindDNS, overwriteDNS, true, verifyTimeout, actor)
				status := http.StatusBadRequest
				if res.OK {
					status = http.StatusOK
				}
				return jsonResp(status, res)

			case "/api/routes/delete":
				hostnameRaw := getStringOr(body, "hostname", "")
				confirmProtected := getBool(body, "confirm_protected", false)
				verifyTimeout := time.Duration(asPositiveInt(body["verify_timeout"], 15)) * time.Second

				if isAsync {
					pre := eng.PrecheckDeleteRoute(hostnameRaw, confirmProtected)
					if !pre.OK {
						return jsonResp(http.StatusBadRequest, pre)
					}
					op := eng.SubmitAsyncOp(
						"routes/delete",
						func() any {
							return eng.DeleteRoute(hostnameRaw, confirmProtected, true, verifyTimeout, actor)
						},
						200*time.Millisecond,
						actor,
					)
					return jsonResp(http.StatusAccepted, map[string]any{"ok": true, "async": true, "op_id": op.OpID})
				}
				res := eng.DeleteRoute(hostnameRaw, confirmProtected, true, verifyTimeout, actor)
				status := http.StatusBadRequest
				if res.OK {
					status = http.StatusOK
				}
				return jsonResp(status, res)

			default:
				return jsonResp(http.StatusNotFound, map[string]any{"ok": false, "error": "not found"})
			}

		default:
			return jsonResp(http.StatusMethodNotAllowed, map[string]any{"ok": false, "error": "method not allowed"})
		}
	}
}

func jsonResp(status int, payload any) (int, string, []byte) {
	raw, err := config.MarshalJSONNoEscape(payload)
	if err != nil {
		fallback, _ := config.MarshalJSONNoEscape(map[string]any{"ok": false, "error": err.Error()})
		return http.StatusInternalServerError, "application/json; charset=utf-8", fallback
	}
	return status, "application/json; charset=utf-8", raw
}

func writeBytes(w http.ResponseWriter, status int, body []byte, contentType string, extraHeaders map[string]string) {
	h := w.Header()
	h.Set("Content-Type", contentType)
	h.Set("Content-Length", strconv.Itoa(len(body)))
	h.Set("Cache-Control", "no-store")
	for k, v := range extraHeaders {
		h.Set(k, v)
	}
	w.WriteHeader(status)
	_, _ = w.Write(body)
}

func writeJSON(w http.ResponseWriter, status int, payload any, extraHeaders map[string]string) {
	raw, err := config.MarshalJSONNoEscape(payload)
	if err != nil {
		raw = []byte(`{"ok":false,"error":"marshal error"}`)
		status = http.StatusInternalServerError
	}
	writeBytes(w, status, raw, "application/json; charset=utf-8", extraHeaders)
}

func readRawBody(r *http.Request) ([]byte, error) {
	if r.ContentLength > MaxBodyBytes {
		return nil, fmt.Errorf("body too large")
	}
	if r.Body == nil {
		return nil, nil
	}
	raw, err := io.ReadAll(io.LimitReader(r.Body, MaxBodyBytes+1))
	if err != nil {
		return nil, err
	}
	if len(raw) > MaxBodyBytes {
		return nil, fmt.Errorf("body too large")
	}
	return raw, nil
}

func parseJSONObject(raw []byte) (map[string]any, error) {
	if len(raw) == 0 {
		return map[string]any{}, nil
	}
	var out any
	if err := json.Unmarshal(raw, &out); err != nil {
		return nil, err
	}
	m, ok := out.(map[string]any)
	if !ok {
		return nil, fmt.Errorf("json body must be an object")
	}
	return m, nil
}

func requestURI(r *http.Request) string {
	if r.RequestURI != "" {
		return r.RequestURI
	}
	if r.URL != nil {
		return r.URL.RequestURI()
	}
	return "/"
}

func clientIPFromRequest(r *http.Request) string {
	if cfIP := strings.TrimSpace(r.Header.Get("CF-Connecting-IP")); cfIP != "" {
		first := strings.TrimSpace(strings.Split(cfIP, ",")[0])
		if first != "" {
			return first
		}
	}
	host, _, err := net.SplitHostPort(strings.TrimSpace(r.RemoteAddr))
	if err == nil && host != "" {
		return host
	}
	return strings.TrimSpace(r.RemoteAddr)
}

func isHTTPSRequest(r *http.Request) bool {
	proto := strings.ToLower(strings.TrimSpace(strings.Split(r.Header.Get("X-Forwarded-Proto"), ",")[0]))
	return proto == "https"
}

func getStringOr(m map[string]any, key, def string) string {
	v, ok := m[key]
	if !ok || v == nil {
		return def
	}
	s := fmt.Sprint(v)
	if s == "" {
		return def
	}
	return s
}

func getBool(m map[string]any, key string, def bool) bool {
	v, ok := m[key]
	if !ok {
		return def
	}
	return asBool(v, false)
}

func asString(v any, def string) string {
	if v == nil {
		return def
	}
	switch x := v.(type) {
	case string:
		return x
	default:
		return fmt.Sprint(x)
	}
}

func asBool(v any, def bool) bool {
	if v == nil {
		return def
	}
	switch x := v.(type) {
	case bool:
		return x
	case float64:
		return x != 0
	case int:
		return x != 0
	case string:
		return x != ""
	default:
		return def
	}
}

func asPositiveInt(v any, def int) int {
	if v == nil {
		return def
	}
	switch x := v.(type) {
	case float64:
		if int(x) > 0 {
			return int(x)
		}
		return def
	case int:
		if x > 0 {
			return x
		}
		return def
	case string:
		n, err := strconv.Atoi(strings.TrimSpace(x))
		if err == nil && n > 0 {
			return n
		}
		return def
	default:
		return def
	}
}

func parseEdgesField(v any) []string {
	if v == nil {
		return nil
	}
	switch x := v.(type) {
	case []string:
		out := make([]string, 0, len(x))
		for _, item := range x {
			if s := strings.TrimSpace(item); s != "" {
				out = append(out, s)
			}
		}
		return out
	case []any:
		out := make([]string, 0, len(x))
		for _, item := range x {
			if item == nil {
				continue
			}
			if s := strings.TrimSpace(fmt.Sprint(item)); s != "" {
				out = append(out, s)
			}
		}
		return out
	case string:
		parts := strings.Split(x, ",")
		out := make([]string, 0, len(parts))
		for _, p := range parts {
			if s := strings.TrimSpace(p); s != "" {
				out = append(out, s)
			}
		}
		return out
	default:
		return nil
	}
}
