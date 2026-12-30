package hub

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"time"

	"cf-tunnel-kit/internal/config"
	"cf-tunnel-kit/internal/netutil"
)

// GatewayErrorCodes lists HTTP status codes treated as upstream/gateway errors
// even if a response body exists.
var GatewayErrorCodes = map[int]bool{
	502: true,
	504: true,
	520: true,
	521: true,
	522: true,
	523: true,
	524: true,
	525: true,
	526: true,
	530: true,
}

// LocalDispatchFn dispatches an in-process API request for local-mode nodes.
type LocalDispatchFn func(method, pathWithQuery string, rawBody []byte, actor string) (int, string, []byte)

// HubProxyClient forwards signed HTTP requests directly (without proxy env vars)
// to managed remote cf-optimizer nodes.
type HubProxyClient struct {
	client *http.Client
}

// NewHubProxyClient constructs a direct proxy-free HubProxyClient.
func NewHubProxyClient() *HubProxyClient {
	transport := netutil.NewDirectTransport()
	return &HubProxyClient{
		client: &http.Client{
			Transport: transport,
		},
	}
}

// ResolveTimeout selects the per-endpoint HTTP timeout matching Python hub.py.
func ResolveTimeout(subpath string) time.Duration {
	p := "/" + strings.TrimLeft(subpath, "/")
	if p == "/api/status" || strings.HasPrefix(p, "/api/ops/") || p == "/healthz" || p == "/api/auth/check" {
		return 5 * time.Second
	}
	if strings.HasPrefix(p, "/api/scan") {
		return 35 * time.Second
	}
	if strings.HasPrefix(p, "/api/routes/discover") {
		return 25 * time.Second
	}
	return 15 * time.Second
}

// SignHeaders produces X-CF-Hub-* HMAC-SHA256 authentication headers.
func SignHeaders(
	secret string,
	method string,
	pathWithQuery string,
	bodyBytes []byte,
	actor string,
	ts *int64,
	nonce string,
) http.Header {
	reqTS := time.Now().Unix()
	if ts != nil {
		reqTS = *ts
	}
	reqNonce := strings.TrimSpace(nonce)
	if reqNonce == "" {
		var b [16]byte
		if _, err := rand.Read(b[:]); err == nil {
			reqNonce = hex.EncodeToString(b[:])
		} else {
			reqNonce = fmt.Sprintf("%x", time.Now().UnixNano())
		}
	}
	if actor == "" {
		actor = "hub"
	}
	bodySum := sha256.Sum256(bodyBytes)
	canonical := fmt.Sprintf("%d\n%s\n%s\n%s\n%s",
		reqTS,
		reqNonce,
		strings.ToUpper(method),
		pathWithQuery,
		hex.EncodeToString(bodySum[:]),
	)
	mac := hmac.New(sha256.New, []byte(secret))
	_, _ = mac.Write([]byte(canonical))
	sig := hex.EncodeToString(mac.Sum(nil))

	hdr := make(http.Header)
	hdr.Set("X-CF-Hub-Ts", fmt.Sprintf("%d", reqTS))
	hdr.Set("X-CF-Hub-Nonce", reqNonce)
	hdr.Set("X-CF-Hub-Sig", sig)
	hdr.Set("X-CF-Hub-Actor", actor)
	return hdr
}

func jsonBytes(payload any) []byte {
	raw, err := config.MarshalJSONNoEscape(payload)
	if err != nil {
		return []byte(`{"ok":false,"error":"json marshal failed"}`)
	}
	return raw
}

func tryParseJSON(raw []byte) map[string]any {
	var data map[string]any
	if err := json.Unmarshal(raw, &data); err != nil || data == nil {
		return nil
	}
	return data
}

// Forward proxies an HTTP request to a remote node with HMAC signing and gateway error wrapping.
func (c *HubProxyClient) Forward(
	ctx context.Context,
	node config.NodeConfig,
	method string,
	subpath string,
	query string,
	bodyBytes []byte,
	actor string,
	timeout time.Duration,
) (int, string, []byte) {
	publicURL := strings.TrimRight(strings.TrimSpace(node.PublicURL), "/")
	if publicURL == "" {
		return 400, "application/json; charset=utf-8", jsonBytes(map[string]any{
			"ok":    false,
			"error": "node public_url is empty",
		})
	}
	if node.Secret == "" {
		return 400, "application/json; charset=utf-8", jsonBytes(map[string]any{
			"ok":    false,
			"error": "node hub secret is not configured",
		})
	}

	targetPath := "/" + strings.TrimLeft(subpath, "/")
	pathWithQuery := targetPath
	if query != "" {
		pathWithQuery = targetPath + "?" + query
	}
	effTimeout := timeout
	if effTimeout <= 0 {
		effTimeout = ResolveTimeout(targetPath)
	}
	if actor == "" {
		actor = "hub"
	}

	mUpper := strings.ToUpper(method)
	hdr := SignHeaders(node.Secret, mUpper, pathWithQuery, bodyBytes, actor, nil, "")
	hdr.Set("User-Agent", "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/140.0 Safari/537.36 cf-opt-hub/1.2")
	if mUpper == "POST" || mUpper == "PUT" || mUpper == "PATCH" {
		hdr.Set("Content-Type", "application/json; charset=utf-8")
	}
	if cfID := strings.TrimSpace(node.CFAccessClientID); cfID != "" && node.CFAccessSecret != "" {
		hdr.Set("CF-Access-Client-Id", cfID)
		hdr.Set("CF-Access-Client-Secret", node.CFAccessSecret)
	}

	var bodyReader io.Reader
	if mUpper == "POST" || mUpper == "PUT" || mUpper == "PATCH" {
		bodyReader = bytes.NewReader(bodyBytes)
	}

	if ctx == nil {
		ctx = context.Background()
	}
	reqCtx, cancel := context.WithTimeout(ctx, effTimeout)
	defer cancel()

	req, err := http.NewRequestWithContext(reqCtx, mUpper, publicURL+pathWithQuery, bodyReader)
	if err != nil {
		return 502, "application/json; charset=utf-8", jsonBytes(map[string]any{
			"ok":            false,
			"gateway_error": true,
			"http_status":   502,
			"error":         fmt.Sprintf("代理转发失败: %v", err),
		})
	}
	req.Header = hdr
	req.Close = true

	resp, err := c.client.Do(req)
	if err != nil {
		var netErr net.Error
		if errors.Is(err, context.DeadlineExceeded) || (errors.As(err, &netErr) && netErr.Timeout()) {
			return 504, "application/json; charset=utf-8", jsonBytes(map[string]any{
				"ok":            false,
				"gateway_error": true,
				"http_status":   504,
				"error":         "节点请求超时",
			})
		}
		return 502, "application/json; charset=utf-8", jsonBytes(map[string]any{
			"ok":            false,
			"gateway_error": true,
			"http_status":   502,
			"error":         fmt.Sprintf("节点不可达: %v", err),
		})
	}
	defer resp.Body.Close()

	raw, readErr := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if readErr != nil {
		var netErr net.Error
		if errors.Is(readErr, context.DeadlineExceeded) || (errors.As(readErr, &netErr) && netErr.Timeout()) {
			return 504, "application/json; charset=utf-8", jsonBytes(map[string]any{
				"ok":            false,
				"gateway_error": true,
				"http_status":   504,
				"error":         "节点请求超时",
			})
		}
		return 502, "application/json; charset=utf-8", jsonBytes(map[string]any{
			"ok":            false,
			"gateway_error": true,
			"http_status":   502,
			"error":         fmt.Sprintf("代理转发失败: %v", readErr),
		})
	}

	ct := resp.Header.Get("Content-Type")
	if resp.StatusCode < 400 {
		if ct == "" {
			ct = "application/json; charset=utf-8"
		}
		return resp.StatusCode, ct, raw
	}

	parsed := tryParseJSON(raw)
	if parsed != nil {
		if _, hasOK := parsed["ok"]; hasOK && !GatewayErrorCodes[resp.StatusCode] {
			if ct == "" {
				ct = "application/json; charset=utf-8"
			}
			return resp.StatusCode, ct, raw
		}
	}

	detail := strings.TrimSpace(string(raw))
	if len(detail) > 300 {
		detail = detail[:300]
	}
	return resp.StatusCode, "application/json; charset=utf-8", jsonBytes(map[string]any{
		"ok":            false,
		"gateway_error": true,
		"http_status":   resp.StatusCode,
		"error":         fmt.Sprintf("远端网关或隧道错误 (HTTP %d)", resp.StatusCode),
		"detail":        detail,
	})
}
