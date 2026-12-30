package engine

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"cf-tunnel-kit/internal/config"
	"cf-tunnel-kit/internal/netutil"
)

// SyncExternalDNS triggers the configured external DNS sync webhook when eyeball active IP changes.
func SyncExternalDNS(
	ctx context.Context,
	dnsSync config.DNSSyncConfig,
	hosts []string,
	ip string,
	colo string,
	speedMbps float64,
	ttfbMS float64,
) (bool, string) {
	if !dnsSync.Enabled {
		return true, "disabled"
	}
	provider := strings.ToLower(strings.TrimSpace(dnsSync.Provider))
	if provider == "" {
		provider = "webhook"
	}
	if provider == "webhook" {
		targetURL := strings.TrimSpace(dnsSync.WebhookURL)
		if targetURL == "" {
			return false, "webhook_url is empty"
		}
		if hosts == nil {
			hosts = make([]string, 0)
		}
		payloadMap := map[string]any{
			"event":      "eyeball_ip_updated",
			"hosts":      hosts,
			"ip":         ip,
			"colo":       colo,
			"speed_mbps": speedMbps,
			"ttfb_ms":    ttfbMS,
			"ts":         time.Now().Unix(),
		}
		bodyBytes, err := config.MarshalJSONNoEscape(payloadMap)
		if err != nil {
			return false, fmt.Sprintf("webhook marshal error: %v", err)
		}
		reqCtx := ctx
		if reqCtx == nil {
			reqCtx = context.Background()
		}
		reqCtx, cancel := context.WithTimeout(reqCtx, 8*time.Second)
		defer cancel()

		req, err := http.NewRequestWithContext(reqCtx, http.MethodPost, targetURL, bytes.NewReader(bodyBytes))
		if err != nil {
			return false, fmt.Sprintf("webhook error: %v", err)
		}
		req.Header.Set("Content-Type", "application/json")
		if secret := strings.TrimSpace(dnsSync.WebhookSecret); secret != "" {
			req.Header.Set("X-Webhook-Secret", secret)
		}
		client := netutil.NewDirectHTTPClient(8 * time.Second)
		resp, err := client.Do(req)
		if err != nil {
			return false, fmt.Sprintf("webhook error: %v", err)
		}
		defer resp.Body.Close()
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		ok := resp.StatusCode >= 200 && resp.StatusCode < 300
		return ok, fmt.Sprintf("webhook HTTP %d", resp.StatusCode)
	}
	return false, fmt.Sprintf("provider '%s' not configured", provider)
}
