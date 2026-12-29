package runtime

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// ContainerPort mirrors Docker Engine API /containers/json Port entries.
type ContainerPort struct {
	PublicPort  int    `json:"PublicPort"`
	PrivatePort int    `json:"PrivatePort"`
	Type        string `json:"Type"`
}

// ContainerHostConfig mirrors Docker Engine API HostConfig fields used by discovery.
type ContainerHostConfig struct {
	NetworkMode string `json:"NetworkMode"`
}

// ContainerInfo represents a container returned by Docker API or CLI ps.
type ContainerInfo struct {
	Names      []string            `json:"Names"`
	Image      string              `json:"Image"`
	Status     string              `json:"Status"`
	State      string              `json:"State,omitempty"`
	HostConfig ContainerHostConfig `json:"HostConfig"`
	Ports      []ContainerPort     `json:"Ports"`
}

// DockerClient communicates with the local Docker Engine via Unix Domain Socket HTTP/1.1.
type DockerClient struct {
	SocketPath string
	Timeout    time.Duration
	// requestFn can be overridden in unit tests to simulate socket responses/timeouts.
	requestFn func(ctx context.Context, method, path string, timeout time.Duration) (int, string, error)
}

// NewDockerClient creates a DockerClient targeting socketPath (defaults to /var/run/docker.sock).
func NewDockerClient(socketPath string, timeout ...time.Duration) *DockerClient {
	sp := strings.TrimSpace(socketPath)
	if sp == "" {
		sp = "/var/run/docker.sock"
	}
	to := 15 * time.Second
	if len(timeout) > 0 && timeout[0] > 0 {
		to = timeout[0]
	}
	return &DockerClient{
		SocketPath: sp,
		Timeout:    to,
	}
}

func (c *DockerClient) doRequest(ctx context.Context, method, reqPath string, timeout time.Duration) (int, string, error) {
	if c.requestFn != nil {
		return c.requestFn(ctx, method, reqPath, timeout)
	}
	if timeout <= 0 {
		timeout = c.Timeout
	}
	if timeout <= 0 {
		timeout = 15 * time.Second
	}

	reqCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	dialer := &net.Dialer{Timeout: timeout}
	transport := &http.Transport{
		Proxy: nil, // Never use environment proxies for Unix socket requests
		DialContext: func(cctx context.Context, _, _ string) (net.Conn, error) {
			return dialer.DialContext(cctx, "unix", c.SocketPath)
		},
		DisableKeepAlives: true,
	}
	defer transport.CloseIdleConnections()

	client := &http.Client{
		Transport: transport,
		Timeout:   timeout,
	}

	reqURL := "http://docker" + reqPath
	req, err := http.NewRequestWithContext(reqCtx, method, reqURL, nil)
	if err != nil {
		return 0, "", err
	}
	req.Host = "docker"

	resp, err := client.Do(req)
	if err != nil {
		return 0, "", err
	}
	defer resp.Body.Close()

	bodyBytes, err := io.ReadAll(io.LimitReader(resp.Body, 4*1024*1024))
	if err != nil {
		return resp.StatusCode, "", err
	}
	return resp.StatusCode, string(bodyBytes), nil
}

// RestartContainer restarts a container via /stop?t=N -> optional /kill fallback -> /start.
func (c *DockerClient) RestartContainer(name string, stopTimeout int) (bool, string) {
	if stopTimeout <= 0 {
		stopTimeout = 5
	}
	escaped := url.PathEscape(name)
	stopWait := time.Duration(max(12, stopTimeout+8)) * time.Second

	needKill := false
	status, _, err := c.doRequest(context.Background(), http.MethodPost, fmt.Sprintf("/containers/%s/stop?t=%d", escaped, stopTimeout), stopWait)
	if err != nil {
		needKill = true
	} else if status != http.StatusNoContent && status != http.StatusNotModified && (status < 200 || status >= 300) {
		needKill = true
	}

	if needKill {
		_, _, _ = c.doRequest(context.Background(), http.MethodPost, fmt.Sprintf("/containers/%s/kill", escaped), 15*time.Second)
	}

	startStatus, startBody, startErr := c.doRequest(context.Background(), http.MethodPost, fmt.Sprintf("/containers/%s/start", escaped), 90*time.Second)
	if startErr != nil {
		if errors.Is(startErr, context.DeadlineExceeded) {
			return false, "docker socket timeout on start"
		}
		return false, fmt.Sprintf("docker socket error: %v", startErr)
	}
	if (startStatus >= 200 && startStatus < 300) || startStatus == http.StatusNotModified {
		return true, "restarted"
	}
	return false, fmt.Sprintf("docker start HTTP %d: %s", startStatus, truncateStr(startBody, 200))
}

// InspectContainer retrieves container details from /containers/{name}/json.
func (c *DockerClient) InspectContainer(name string) (map[string]any, error) {
	escaped := url.PathEscape(name)
	status, body, err := c.doRequest(context.Background(), http.MethodGet, fmt.Sprintf("/containers/%s/json", escaped), 10*time.Second)
	if err != nil {
		return nil, err
	}
	if status != http.StatusOK {
		return nil, fmt.Errorf("docker inspect HTTP %d: %s", status, truncateStr(body, 200))
	}
	var out map[string]any
	if err := json.Unmarshal([]byte(body), &out); err != nil {
		return nil, err
	}
	return out, nil
}

// ListContainers returns running containers from /containers/json.
func (c *DockerClient) ListContainers() ([]ContainerInfo, error) {
	status, body, err := c.doRequest(context.Background(), http.MethodGet, "/containers/json", 10*time.Second)
	if err != nil {
		return nil, err
	}
	if status != http.StatusOK {
		return nil, fmt.Errorf("docker list containers HTTP %d: %s", status, truncateStr(body, 200))
	}
	var out []ContainerInfo
	if err := json.Unmarshal([]byte(body), &out); err != nil {
		return nil, err
	}
	if out == nil {
		out = make([]ContainerInfo, 0)
	}
	return out, nil
}

func truncateStr(s string, maxLen int) string {
	if len(s) <= maxLen {
		return s
	}
	return s[:maxLen]
}
