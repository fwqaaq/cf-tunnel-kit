package discovery

import (
	"context"
	"encoding/csv"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	goruntime "runtime"
	"sort"
	"strconv"
	"strings"
	"time"

	"cf-tunnel-kit/internal/proc"
	"cf-tunnel-kit/internal/runtime"
	"cf-tunnel-kit/internal/tunnel"
)

// RecommendedKeywords identifies commonly published self-hosted applications.
var RecommendedKeywords = []string{
	"emby", "jellyfin", "plex", "immich", "memos", "navidrome", "qbittorrent", "gitea",
	"photoprism", "openwebui", "lobechat", "new-api", "homeassistant", "homebox",
	"code-server", "alist", "1panel", "portainer", "vaultwarden", "grafana", "uptime-kuma",
	"komari", "audiobookshelf", "calibre", "paperless", "kavita", "siyuan", "halo",
	"ollama", "dify", "n8n", "nextcloud", "freshrss", "miniflux", "owncloud", "syncthing",
	"transmission", "aria2", "it-tools", "stirling-pdf", "sub2api", "subapi", "bdownloader",
	"astrbot", "sillytavern", "searxng", "dsh-remote", "fnos", "trim",
}

// SensitiveKeywords identifies infrastructure/control services that require caution before exposing.
var SensitiveKeywords = []string{
	"cf-optimizer", "sshd", "rabbitmq", "mysql", "postgres", "mariadb", "redis", "mongo",
	"crowdsec", "wazuh",
}

type portMeta struct {
	Slug   string
	Name   string
	Scheme string
}

// KnownHostPorts maps standard host ports to friendly labels and slugs.
var KnownHostPorts = map[int]portMeta{
	22:    {Slug: "ssh", Name: "本机 SSH", Scheme: "ssh"},
	80:    {Slug: "web", Name: "本机 HTTP", Scheme: "http"},
	443:   {Slug: "https", Name: "本机 HTTPS", Scheme: "https"},
	3000:  {Slug: "web-3000", Name: "本地 Web / Dev 服务", Scheme: "http"},
	3389:  {Slug: "rdp", Name: "Windows 远程桌面 (RDP)", Scheme: "rdp"},
	5173:  {Slug: "vite", Name: "Vite 前端开发服务", Scheme: "http"},
	5666:  {Slug: "fnos", Name: "飞牛 fnOS Web", Scheme: "http"},
	5667:  {Slug: "fnos-tls", Name: "飞牛 fnOS HTTPS", Scheme: "https"},
	8080:  {Slug: "app-8080", Name: "本地 Web API", Scheme: "http"},
	8096:  {Slug: "emby", Name: "Emby 媒体库", Scheme: "http"},
	8123:  {Slug: "homeassistant", Name: "Home Assistant", Scheme: "http"},
	8888:  {Slug: "app-8888", Name: "本地 Web 服务", Scheme: "http"},
	11434: {Slug: "ollama", Name: "Ollama 本地大模型 API", Scheme: "http"},
	18099: {Slug: "cf-opt", Name: "CF Optimizer 优选控制面板", Scheme: "http"},
}

type hostNetMeta struct {
	Port   int
	Slug   string
	Name   string
	Scheme string
	Desc   string
}

// HostNetContainerPorts maps host-networked container image/name hints to metadata.
var HostNetContainerPorts = map[string]hostNetMeta{
	"homeassistant": {Port: 8123, Slug: "ha", Name: "Home Assistant", Scheme: "http", Desc: "Home Assistant 智能家居"},
	"emby":          {Port: 8096, Slug: "emby", Name: "Emby 媒体库", Scheme: "http", Desc: "Emby 家庭影院"},
	"jellyfin":      {Port: 8096, Slug: "jellyfin", Name: "Jellyfin 媒体库", Scheme: "http", Desc: "Jellyfin 媒体库"},
	"plex":          {Port: 32400, Slug: "plex", Name: "Plex 媒体库", Scheme: "http", Desc: "Plex 媒体库"},
	"qbittorrent":   {Port: 8080, Slug: "qb", Name: "qBittorrent", Scheme: "http", Desc: "BT/PT 下载器"},
	"immich":        {Port: 2283, Slug: "immich", Name: "Immich 相册", Scheme: "http", Desc: "AI 照片备份"},
	"1panel":        {Port: 10086, Slug: "panel", Name: "1Panel 面板", Scheme: "http", Desc: "服务器运维面板"},
	"portainer":     {Port: 9000, Slug: "portainer", Name: "Portainer", Scheme: "http", Desc: "Docker 管理面板"},
}

// NoisySystemPorts are local system/DNS/RPC ports filtered out unless explicitly recognized.
var NoisySystemPorts = map[int]struct{}{
	21: {}, 53: {}, 111: {}, 135: {}, 139: {}, 445: {}, 2049: {}, 5353: {}, 20241: {}, 18053: {}, 5900: {}, 7000: {},
}

// HTTPSHintPorts are local ports that default to https scheme.
var HTTPSHintPorts = map[int]struct{}{
	443: {}, 5667: {}, 8443: {}, 9443: {},
}

var recommendedPorts = map[int]struct{}{
	80: {}, 443: {}, 3000: {}, 3001: {}, 5000: {}, 5173: {}, 8000: {}, 8080: {},
	8088: {}, 8090: {}, 8888: {}, 9000: {}, 11434: {},
}

var (
	slugRe     = regexp.MustCompile(`[^a-z0-9-]+`)
	lsofPortRe = regexp.MustCompile(`:(\d+)\s+\(LISTEN\)`)
)

// ServiceItem represents a discovered local host process or Docker container service.
type ServiceItem struct {
	ID               string   `json:"id"`
	Name             string   `json:"name"`
	Description      string   `json:"description"`
	Source           string   `json:"source"`
	Image            string   `json:"image"`
	Status           string   `json:"status"`
	Port             int      `json:"port"`
	Scheme           string   `json:"scheme"`
	Service          string   `json:"service"`
	SuggestedSlug    string   `json:"suggested_slug"`
	Category         string   `json:"category"`
	ExposedHostnames []string `json:"exposed_hostnames"`
}

// DiscoverOptions controls DiscoverServices inputs and test overrides.
type DiscoverOptions struct {
	Controller         runtime.Controller
	Routes             []tunnel.IngressRule
	ContainersOverride []runtime.ContainerInfo
	HostPortsOverride  map[int]string
	DesktopMode        bool
}

// Slugify converts an arbitrary service name into a safe subdomain prefix.
func Slugify(name string) string {
	s := strings.ToLower(strings.TrimSpace(name))
	s = slugRe.ReplaceAllString(s, "-")
	s = strings.Trim(s, "-")
	if len(s) > 32 {
		s = strings.TrimRight(s[:32], "-")
	}
	if s == "" {
		return "svc"
	}
	return s
}

// ParseProcNetTCP extracts listening TCP ports (st == "0A") from /proc/net/tcp{,6}.
func ParseProcNetTCP(content string) map[int]struct{} {
	ports := make(map[int]struct{})
	lines := strings.Split(content, "\n")
	if len(lines) <= 1 {
		return ports
	}
	for _, line := range lines[1:] {
		parts := strings.Fields(line)
		if len(parts) < 4 {
			continue
		}
		if parts[3] != "0A" {
			continue
		}
		localAddr := parts[1]
		idx := strings.LastIndex(localAddr, ":")
		if idx < 0 {
			continue
		}
		p, err := strconv.ParseInt(localAddr[idx+1:], 16, 32)
		if err != nil {
			continue
		}
		if p >= 1 && p <= 65535 {
			ports[int(p)] = struct{}{}
		}
	}
	return ports
}

// ParseLsofOutput parses `lsof -nP -iTCP -sTCP:LISTEN` output into port -> procName.
func ParseLsofOutput(output string) map[int]string {
	result := make(map[int]string)
	lines := strings.Split(output, "\n")
	if len(lines) <= 1 {
		return result
	}
	for _, line := range lines[1:] {
		parts := strings.Fields(line)
		if len(parts) < 9 {
			continue
		}
		cmd := strings.ReplaceAll(parts[0], `\x20`, " ")
		tail := strings.Join(parts[8:], " ")
		m := lsofPortRe.FindStringSubmatch(tail)
		if len(m) < 2 {
			continue
		}
		port, err := strconv.Atoi(m[1])
		if err != nil || port < 1 || port > 65535 {
			continue
		}
		if _, exists := result[port]; !exists {
			result[port] = cmd
		}
	}
	return result
}

// ParseTasklistCSV parses `tasklist /FO CSV /NH` output into pid -> imageName.
func ParseTasklistCSV(output string) map[int]string {
	pids := make(map[int]string)
	r := csv.NewReader(strings.NewReader(output))
	r.FieldsPerRecord = -1
	rows, err := r.ReadAll()
	if err != nil {
		return pids
	}
	for _, cols := range rows {
		if len(cols) < 2 {
			continue
		}
		name := strings.TrimSpace(cols[0])
		pid, err := strconv.Atoi(strings.TrimSpace(cols[1]))
		if err == nil && pid > 0 && name != "" {
			pids[pid] = name
		}
	}
	return pids
}

// ParseNetstatOutput parses Windows `netstat -ano -p tcp` output into port -> procName.
func ParseNetstatOutput(output string, pidNames map[int]string) map[int]string {
	result := make(map[int]string)
	for _, raw := range strings.Split(output, "\n") {
		line := strings.TrimSpace(raw)
		if !strings.HasPrefix(strings.ToUpper(line), "TCP") {
			continue
		}
		parts := strings.Fields(line)
		if len(parts) < 5 {
			continue
		}
		localAddr := parts[1]
		state := strings.ToUpper(parts[3])
		if state != "LISTENING" {
			continue
		}
		pid, err := strconv.Atoi(parts[4])
		if err != nil {
			continue
		}
		idx := strings.LastIndex(localAddr, ":")
		if idx < 0 {
			continue
		}
		port, err := strconv.Atoi(localAddr[idx+1:])
		if err != nil || port < 1 || port > 65535 {
			continue
		}
		procName := ""
		if pidNames != nil {
			procName = pidNames[pid]
		}
		if _, exists := result[port]; !exists {
			result[port] = procName
		}
	}
	return result
}

// ReadHostListeningPorts returns listening TCP ports -> process name across Linux, macOS, and Windows.
func ReadHostListeningPorts(platformOverride string) map[int]string {
	plat := strings.ToLower(strings.TrimSpace(platformOverride))
	if plat == "" {
		plat = goruntime.GOOS
	}
	ports := make(map[int]string)

	if strings.HasPrefix(plat, "linux") {
		for _, p := range []string{"/proc/net/tcp", "/proc/net/tcp6"} {
			data, err := os.ReadFile(p)
			if err != nil {
				continue
			}
			for port := range ParseProcNetTCP(string(data)) {
				if _, exists := ports[port]; !exists {
					ports[port] = ""
				}
			}
		}
		return ports
	}

	if plat == "darwin" {
		lsofBin := "lsof"
		if p, err := lookPath("lsof"); err == nil {
			lsofBin = p
		} else if _, err := os.Stat("/usr/sbin/lsof"); err == nil {
			lsofBin = "/usr/sbin/lsof"
		}
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		out, err := proc.CommandContext(ctx, lsofBin, "-nP", "-iTCP", "-sTCP:LISTEN").Output()
		if err == nil {
			return ParseLsofOutput(string(out))
		}
		return ports
	}

	if plat == "windows" {
		pidNames := make(map[int]string)
		ctx1, cancel1 := context.WithTimeout(context.Background(), 5*time.Second)
		out1, err1 := proc.CommandContext(ctx1, "tasklist", "/FO", "CSV", "/NH").Output()
		cancel1()
		if err1 == nil {
			pidNames = ParseTasklistCSV(string(out1))
		}
		ctx2, cancel2 := context.WithTimeout(context.Background(), 5*time.Second)
		out2, err2 := proc.CommandContext(ctx2, "netstat", "-ano", "-p", "tcp").Output()
		cancel2()
		if err2 == nil {
			return ParseNetstatOutput(string(out2), pidNames)
		}
	}
	return ports
}

var lookPath = func(file string) (string, error) {
	// Thin wrapper over PATH lookup; keeps discovery decoupled from os/exec directly.
	pathEnv := os.Getenv("PATH")
	for _, dir := range filepath.SplitList(pathEnv) {
		cand := filepath.Join(dir, file)
		if info, err := os.Stat(cand); err == nil && !info.IsDir() {
			return cand, nil
		}
	}
	return "", os.ErrNotExist
}

// ClassifyContainer categorizes a Docker container service as recommended, sensitive, or other.
func ClassifyContainer(name, image string, port int) string {
	hay := strings.ToLower(name + " " + image)
	for _, k := range SensitiveKeywords {
		if strings.Contains(hay, k) {
			return "sensitive"
		}
	}
	if _, ok := recommendedPorts[port]; ok {
		return "recommended"
	}
	for _, k := range RecommendedKeywords {
		if strings.Contains(hay, k) {
			return "recommended"
		}
	}
	return "other"
}

// ClassifyHostPort categorizes a host listening port/process as recommended, sensitive, or other.
func ClassifyHostPort(procName string, port int) string {
	if port == 22 || port == 18099 || port == 3389 {
		return "sensitive"
	}
	hay := strings.ToLower(procName)
	for _, k := range SensitiveKeywords {
		if strings.Contains(hay, k) {
			return "sensitive"
		}
	}
	if _, ok := recommendedPorts[port]; ok {
		return "recommended"
	}
	for _, k := range RecommendedKeywords {
		if strings.Contains(hay, k) {
			return "recommended"
		}
	}
	return "other"
}

// ExtractRoutePortMap builds a map of local target port -> list of bound public hostnames.
func ExtractRoutePortMap(routes []tunnel.IngressRule) map[int][]string {
	byPort := make(map[int][]string)
	for _, r := range routes {
		if r.Hostname == "" || r.Service == "" {
			continue
		}
		u, err := url.Parse(r.Service)
		if err != nil {
			continue
		}
		host := strings.ToLower(u.Hostname())
		if host != "" && host != "localhost" && host != "127.0.0.1" && host != "host.docker.internal" {
			continue
		}
		var port int
		if ps := u.Port(); ps != "" {
			p, err := strconv.Atoi(ps)
			if err != nil {
				continue
			}
			port = p
		} else if strings.EqualFold(u.Scheme, "https") {
			port = 443
		} else if strings.EqualFold(u.Scheme, "http") {
			port = 80
		} else {
			continue
		}
		byPort[port] = append(byPort[port], r.Hostname)
	}
	return byPort
}

// DiscoverServices enumerates Docker container ports and host listening ports with route binding status.
func DiscoverServices(opts DiscoverOptions) []ServiceItem {
	exposedByPort := ExtractRoutePortMap(opts.Routes)
	hostPortMap := opts.HostPortsOverride
	if hostPortMap == nil {
		hostPortMap = ReadHostListeningPorts("")
	}
	containerHost := "127.0.0.1"
	if opts.DesktopMode {
		containerHost = "host.docker.internal"
	}

	var containers []runtime.ContainerInfo
	if opts.ContainersOverride != nil {
		containers = opts.ContainersOverride
	} else if opts.Controller != nil {
		containers = opts.Controller.ListContainers()
	}

	items := make([]ServiceItem, 0)
	claimedPorts := make(map[int]struct{})

	for _, c := range containers {
		rawName := ""
		if len(c.Names) > 0 {
			rawName = c.Names[0]
		}
		rawName = strings.TrimLeft(rawName, "/")
		if rawName == "" {
			rawName = "container"
		}
		image := c.Image
		status := c.Status
		if status == "" {
			status = c.State
		}
		netMode := c.HostConfig.NetworkMode
		var tcpPorts []int
		seenPort := make(map[int]struct{})
		for _, p := range c.Ports {
			if !strings.EqualFold(p.Type, "tcp") && p.Type != "" {
				continue
			}
			if p.PublicPort > 0 {
				if _, ok := seenPort[p.PublicPort]; !ok {
					seenPort[p.PublicPort] = struct{}{}
					tcpPorts = append(tcpPorts, p.PublicPort)
				}
			}
		}
		sort.Ints(tcpPorts)

		if len(tcpPorts) == 0 && netMode == "host" {
			hay := strings.ToLower(rawName + " " + image)
			for key, meta := range HostNetContainerPorts {
				if !strings.Contains(hay, key) {
					continue
				}
				_, inHost := hostPortMap[meta.Port]
				if len(hostPortMap) > 0 && !inHost {
					continue
				}
				if _, claimed := claimedPorts[meta.Port]; claimed {
					continue
				}
				claimedPorts[meta.Port] = struct{}{}
				exposed := exposedByPort[meta.Port]
				if exposed == nil {
					exposed = make([]string, 0)
				}
				items = append(items, ServiceItem{
					ID:               fmt.Sprintf("docker:%s:%d", rawName, meta.Port),
					Port:             meta.Port,
					Name:             rawName,
					Description:      meta.Desc,
					Source:           "docker",
					Image:            image,
					Status:           status,
					Scheme:           meta.Scheme,
					Service:          fmt.Sprintf("%s://%s:%d", meta.Scheme, containerHost, meta.Port),
					SuggestedSlug:    meta.Slug,
					Category:         "recommended",
					ExposedHostnames: exposed,
				})
			}
			continue
		}

		for _, pubPort := range tcpPorts {
			claimedPorts[pubPort] = struct{}{}
			scheme := "http"
			if _, ok := HTTPSHintPorts[pubPort]; ok {
				scheme = "https"
			}
			var privPort int
			for _, p := range c.Ports {
				if p.PublicPort == pubPort {
					privPort = p.PrivatePort
					break
				}
			}
			slug := Slugify(rawName)
			if len(tcpPorts) > 1 {
				slug = Slugify(fmt.Sprintf("%s-%d", rawName, pubPort))
			}
			name := rawName
			if len(tcpPorts) > 1 {
				name = fmt.Sprintf("%s (%d)", rawName, pubPort)
			}
			desc := "Docker 容器"
			if privPort > 0 {
				desc = fmt.Sprintf("Docker 容器 · 内部端口 %d", privPort)
			}
			exposed := exposedByPort[pubPort]
			if exposed == nil {
				exposed = make([]string, 0)
			}
			items = append(items, ServiceItem{
				ID:               fmt.Sprintf("docker:%s:%d", rawName, pubPort),
				Name:             name,
				Description:      desc,
				Source:           "docker",
				Image:            image,
				Status:           status,
				Port:             pubPort,
				Scheme:           scheme,
				Service:          fmt.Sprintf("%s://%s:%d", scheme, containerHost, pubPort),
				SuggestedSlug:    slug,
				Category:         ClassifyContainer(rawName, image, pubPort),
				ExposedHostnames: exposed,
			})
		}
	}

	hostPorts := make([]int, 0, len(hostPortMap))
	for p := range hostPortMap {
		hostPorts = append(hostPorts, p)
	}
	sort.Ints(hostPorts)

	for _, port := range hostPorts {
		if _, claimed := claimedPorts[port]; claimed {
			continue
		}
		_, isKnown := KnownHostPorts[port]
		_, isNoisy := NoisySystemPorts[port]
		if isNoisy && !isKnown {
			continue
		}
		procName := strings.TrimSpace(hostPortMap[port])
		var slug, label, scheme, desc string
		if isKnown {
			meta := KnownHostPorts[port]
			slug = meta.Slug
			label = meta.Name
			scheme = meta.Scheme
			desc = fmt.Sprintf("宿主机监听端口 %d", port)
			if procName != "" && port != 22 && port != 3389 && port != 5666 && port != 5667 && port != 18099 {
				desc += fmt.Sprintf(" · 进程 %s", procName)
			}
		} else {
			scheme = "http"
			if _, ok := HTTPSHintPorts[port]; ok {
				scheme = "https"
			}
			if procName != "" {
				label = fmt.Sprintf("%s (%d)", procName, port)
				slug = Slugify(fmt.Sprintf("%s-%d", procName, port))
				desc = fmt.Sprintf("本机监听端口 %d · 进程 %s", port, procName)
			} else {
				label = fmt.Sprintf("本机端口 :%d", port)
				slug = fmt.Sprintf("svc-%d", port)
				desc = fmt.Sprintf("本机监听端口 :%d", port)
			}
		}
		targetHost := "127.0.0.1"
		if opts.DesktopMode && scheme != "rdp" && port != 22 {
			targetHost = "host.docker.internal"
		} else if opts.DesktopMode {
			targetHost = "host.docker.internal"
		}
		exposed := exposedByPort[port]
		if exposed == nil {
			exposed = make([]string, 0)
		}
		items = append(items, ServiceItem{
			ID:               fmt.Sprintf("host:%d", port),
			Name:             label,
			Description:      desc,
			Source:           "host",
			Image:            procName,
			Status:           "LISTEN",
			Port:             port,
			Scheme:           scheme,
			Service:          fmt.Sprintf("%s://%s:%d", scheme, targetHost, port),
			SuggestedSlug:    slug,
			Category:         ClassifyHostPort(procName, port),
			ExposedHostnames: exposed,
		})
	}

	catOrder := map[string]int{"recommended": 0, "other": 1, "sensitive": 2}
	sort.Slice(items, func(i, j int) bool {
		ci, cj := catOrder[items[i].Category], catOrder[items[j].Category]
		if ci != cj {
			return ci < cj
		}
		ei := 1
		if len(items[i].ExposedHostnames) > 0 {
			ei = 0
		}
		ej := 1
		if len(items[j].ExposedHostnames) > 0 {
			ej = 0
		}
		if ei != ej {
			return ei < ej
		}
		if items[i].Port != items[j].Port {
			return items[i].Port < items[j].Port
		}
		return items[i].ID < items[j].ID
	})

	return items
}
