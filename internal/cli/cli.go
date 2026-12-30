package cli

import (
	"bytes"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"cf-tunnel-kit/internal/config"
	"cf-tunnel-kit/internal/installer"
	"cf-tunnel-kit/internal/netutil"
)

// Client talks to a local or remote cf-optimizer HTTP API without using proxies.
type Client struct {
	BaseURL string
	Token   string
}

// NewClient creates a CLI API client using CF_OPT_URL and CF_OPT_TOKEN / auth.env.
func NewClient() *Client {
	baseURL := strings.TrimRight(strings.TrimSpace(os.Getenv("CF_OPT_URL")), "/")
	if baseURL == "" {
		baseURL = "http://127.0.0.1:18099"
	}
	return &Client{
		BaseURL: baseURL,
		Token:   LoadToken(ResolveAuthFile()),
	}
}

// ResolveAuthFile locates auth.env using the same precedence as cli/cf-opt.
func ResolveAuthFile() string {
	if envPath := strings.TrimSpace(os.Getenv("CF_OPT_AUTH_FILE")); envPath != "" {
		return envPath
	}
	var candidates []string
	if exe, err := os.Executable(); err == nil && exe != "" {
		exeDir := filepath.Dir(exe)
		candidates = append(candidates,
			filepath.Join(filepath.Dir(exeDir), "optimizer", "state", "auth.env"),
			filepath.Join(exeDir, "optimizer", "state", "auth.env"),
		)
	}
	if cwd, err := os.Getwd(); err == nil && cwd != "" {
		candidates = append(candidates, filepath.Join(cwd, "optimizer", "state", "auth.env"))
	}
	candidates = append(candidates, "/data/auth.env")
	for _, p := range candidates {
		if info, err := os.Stat(p); err == nil && !info.IsDir() {
			return p
		}
	}
	if len(candidates) > 0 {
		return candidates[0]
	}
	return filepath.Join("optimizer", "state", "auth.env")
}

// LoadToken resolves CF_OPT_TOKEN from env or auth.env.
func LoadToken(authFile string) string {
	if tok := strings.TrimSpace(os.Getenv("CF_OPT_TOKEN")); tok != "" {
		return tok
	}
	if authFile == "" {
		return ""
	}
	m, err := config.ParseEnvFile(authFile)
	if err != nil {
		return ""
	}
	return strings.TrimSpace(m["CF_OPT_TOKEN"])
}

// ResolveAPIPath rewrites /api/... to /api/nodes/<node>/api/... when node is specified,
// while leaving /api/hub/... and /api/nodes/... untouched.
func ResolveAPIPath(path, node string) string {
	nid := strings.TrimSpace(node)
	if nid != "" && strings.HasPrefix(path, "/api/") &&
		!strings.HasPrefix(path, "/api/hub/") &&
		!strings.HasPrefix(path, "/api/nodes/") {
		return "/api/nodes/" + url.PathEscape(nid) + path
	}
	return path
}

// CallAPI invokes the optimizer HTTP API directly (bypassing HTTP_PROXY/HTTPS_PROXY).
func (c *Client) CallAPI(method, path string, body any, timeout time.Duration, node string) (int, map[string]any, string) {
	if timeout <= 0 {
		timeout = 120 * time.Second
	}
	effPath := ResolveAPIPath(path, node)
	fullURL := strings.TrimRight(c.BaseURL, "/") + effPath

	var bodyReader io.Reader
	if body != nil {
		raw, err := config.MarshalJSONNoEscape(body)
		if err != nil {
			return 0, map[string]any{"ok": false, "error": err.Error()}, ""
		}
		bodyReader = bytes.NewReader(raw)
	}

	req, err := http.NewRequest(method, fullURL, bodyReader)
	if err != nil {
		return 0, map[string]any{"ok": false, "error": err.Error()}, ""
	}
	if c.Token != "" {
		req.Header.Set("Authorization", "Bearer "+c.Token)
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}

	httpCli := netutil.NewDirectHTTPClient(timeout)
	resp, err := httpCli.Do(req)
	if err != nil {
		return 0, map[string]any{"ok": false, "error": err.Error()}, ""
	}
	defer resp.Body.Close()

	rawResp, err := io.ReadAll(resp.Body)
	if err != nil {
		return resp.StatusCode, map[string]any{"ok": false, "error": err.Error()}, ""
	}
	rawText := string(rawResp)

	var parsed map[string]any
	if err := json.Unmarshal(rawResp, &parsed); err != nil || parsed == nil {
		return resp.StatusCode, map[string]any{"ok": false, "error": rawText}, rawText
	}
	return resp.StatusCode, parsed, rawText
}

// PrintUsage prints full CLI usage to w.
func PrintUsage(w io.Writer) {
	fmt.Fprintf(w, "cf-opt %s (api v%d)\n", config.AppVersion, config.APIVersion)
	fmt.Fprintln(w, "Usage:")
	fmt.Fprintln(w, "  cf-opt serve                                  Start DNS, optimizer engine, hub, and web UI server")
	fmt.Fprintln(w, "  cf-opt install [options]                      Run cross-platform installer / Hub node onboarding")
	fmt.Fprintln(w, "  cf-opt status [--node ID]                     查看当前双段优选状态与实时 RTT")
	fmt.Fprintln(w, "  cf-opt scan [all|eyeball|tunnel] [--no-switch] [--node ID]")
	fmt.Fprintln(w, "                                                立即执行测速")
	fmt.Fprintln(w, "  cf-opt use-eyeball <auto|IP> [--node ID]      手动指定访客端优选 IP 或恢复 auto")
	fmt.Fprintln(w, "  cf-opt use-tunnel <auto|edges> [--protocol auto|quic|http2] [--ip-version auto|4|6] [--node ID]")
	fmt.Fprintln(w, "                                                手动指定 Tunnel Edge 节点/协议或恢复 auto")
	fmt.Fprintln(w, "  cf-opt export [clash|surge|hosts] [--node ID] 导出客户端优选配置")
	fmt.Fprintln(w, "  cf-opt routes <list|discover|set|delete> ...  管理 Cloudflare Tunnel 域名路由")
	fmt.Fprintln(w, "  cf-opt hub <overview|scan-all> ...            多节点 Hub 总览与批量操作")
	fmt.Fprintln(w, "  cf-opt version                                Print version information")
}

// Run executes CLI subcommands (status/scan/use-eyeball/use-tunnel/export/routes/hub/install)
// using os.Stdout and os.Stderr.
func Run(args []string) int {
	return RunWithIO(args, os.Stdout, os.Stderr, nil)
}

// RunWithIO executes CLI subcommands with injectable output writers and optional client.
func RunWithIO(args []string, stdout, stderr io.Writer, client *Client) int {
	if stdout == nil {
		stdout = os.Stdout
	}
	if stderr == nil {
		stderr = os.Stderr
	}
	if len(args) == 0 {
		PrintUsage(stdout)
		return 0
	}

	if args[0] == "install" {
		return installer.RunWithIO(args[1:], stdout, stderr)
	}

	node, rem, err := extractGlobalNodeFlag(args)
	if err != nil {
		fmt.Fprintf(stderr, "ERROR: %v\n", err)
		return 2
	}
	if len(rem) == 0 {
		PrintUsage(stdout)
		return 0
	}

	cmd := rem[0]
	rest := rem[1:]
	if cmd == "-h" || cmd == "--help" || cmd == "help" {
		PrintUsage(stdout)
		return 0
	}

	if client == nil {
		client = NewClient()
	}

	switch cmd {
	case "status":
		return runStatus(client, node, rest, stdout, stderr)
	case "scan":
		return runScan(client, node, rest, stdout, stderr)
	case "use-eyeball":
		return runUseEyeball(client, node, rest, stdout, stderr)
	case "use-tunnel":
		return runUseTunnel(client, node, rest, stdout, stderr)
	case "export":
		return runExport(client, node, rest, stdout, stderr)
	case "routes":
		return runRoutes(client, node, rest, stdout, stderr)
	case "hub":
		return runHub(client, rest, stdout, stderr)
	default:
		fmt.Fprintf(stderr, "unknown command %q\n", cmd)
		PrintUsage(stderr)
		return 2
	}
}

func extractGlobalNodeFlag(args []string) (string, []string, error) {
	var node string
	out := make([]string, 0, len(args))
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "--" {
			out = append(out, args[i:]...)
			break
		}
		if a == "--node" {
			if i+1 >= len(args) {
				return "", nil, errors.New("--node requires a value")
			}
			node = args[i+1]
			i++
			continue
		}
		if strings.HasPrefix(a, "--node=") {
			node = strings.TrimPrefix(a, "--node=")
			continue
		}
		out = append(out, a)
	}
	return node, out, nil
}

// parseFlagsAndPositional parses flags anywhere among positional arguments (like Python argparse).
func parseFlagsAndPositional(fs *flag.FlagSet, args []string) ([]string, error) {
	var flagArgs []string
	var posArgs []string
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "--" {
			posArgs = append(posArgs, args[i+1:]...)
			break
		}
		if strings.HasPrefix(a, "-") && len(a) > 1 {
			name := strings.TrimLeft(a, "-")
			if eq := strings.IndexByte(name, '='); eq >= 0 {
				flagArgs = append(flagArgs, a)
				continue
			}
			flagArgs = append(flagArgs, a)
			f := fs.Lookup(name)
			if f != nil {
				if bf, ok := f.Value.(interface{ IsBoolFlag() bool }); ok && bf.IsBoolFlag() {
					continue
				}
				if i+1 < len(args) {
					flagArgs = append(flagArgs, args[i+1])
					i++
				}
			}
			continue
		}
		posArgs = append(posArgs, a)
	}
	if err := fs.Parse(flagArgs); err != nil {
		return nil, err
	}
	posArgs = append(posArgs, fs.Args()...)
	return posArgs, nil
}

func runStatus(client *Client, node string, args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("status", flag.ContinueOnError)
	fs.SetOutput(stderr)
	if _, err := parseFlagsAndPositional(fs, args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}

	code, res, _ := client.CallAPI(http.MethodGet, "/api/status", nil, 15*time.Second, node)
	if code != http.StatusOK {
		fmt.Fprintf(stderr, "ERROR (%d): %s\n", code, compactJSONString(res))
		return 1
	}

	st := mapVal(res["state"])
	eb := mapVal(st["eyeball"])
	tn := mapVal(st["tunnel"])
	m := mapVal(tn["live_metrics"])

	if node != "" {
		fmt.Fprintf(stdout, "[Node: %s]\n", node)
	}
	fmt.Fprintln(stdout, "=== ① 访客端优选节点 (Eyeball IP) ===")
	fmt.Fprintf(stdout, "模式: %s | 当前 IP: %s | 机房: %s | 延迟: %sms | 速度: %sMB/s\n",
		strOr(eb["mode"], "-"),
		strOr(eb["active_ip"], "未测速"),
		strOr(eb["active_colo"], "-"),
		fmtScalar(eb["active_rtt_ms"]),
		fmtScalar(eb["active_speed_mbps"]),
	)
	fmt.Fprintf(stdout, "内置 DNS: %s:%s (UDP)\n",
		strOr(res["lan_ip"], "-"),
		fmtScalar(res["dns_port"]),
	)
	fmt.Fprintln(stdout, "=== ② NAS 回源节点 (Tunnel Edge) ===")
	edges := strSlice(tn["active_edges"])
	edgesTxt := "Cloudflare 默认自动发现"
	if len(edges) > 0 {
		edgesTxt = strings.Join(edges, ", ")
	}
	fmt.Fprintf(stdout, "模式: %s | 协议: %s (实时: %s) | IP栈: %s | 绑定节点: %s\n",
		strOr(tn["mode"], "-"),
		strOr(tn["protocol"], "-"),
		strOr(m["protocol_detected"], "-"),
		strOr(tn["ip_version"], "-"),
		edgesTxt,
	)
	locs := extractLocationNames(m["locations"])
	locsTxt := "-"
	if len(locs) > 0 {
		locsTxt = strings.Join(locs, ", ")
	}
	haConn := 0
	if v, ok := numVal(m["ha_connections"]); ok {
		haConn = int(v)
	}
	fmt.Fprintf(stdout, "节点位置: %s | 活跃连接: %d/4 | 平滑 RTT=%sms\n",
		locsTxt,
		haConn,
		fmtScalar(m["avg_smoothed_rtt_ms"]),
	)
	return 0
}

func runScan(client *Client, node string, args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("scan", flag.ContinueOnError)
	fs.SetOutput(stderr)
	noSwitch := fs.Bool("no-switch", false, "仅测速不触发自动切换")
	pos, err := parseFlagsAndPositional(fs, args)
	if err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}

	target := "all"
	if len(pos) > 0 {
		target = strings.ToLower(strings.TrimSpace(pos[0]))
	}
	if target != "all" && target != "eyeball" && target != "tunnel" {
		fmt.Fprintf(stderr, "ERROR: invalid scan target %q (expected all|eyeball|tunnel)\n", target)
		return 2
	}

	fmt.Fprintf(stdout, "正在执行测速 (%s)，请稍候...\n", target)
	code, res, _ := client.CallAPI(http.MethodPost, "/api/scan", map[string]any{
		"target":      target,
		"sync":        true,
		"auto_switch": !*noSwitch,
	}, 180*time.Second, node)
	if code != http.StatusOK {
		fmt.Fprintf(stderr, "ERROR (%d): %s\n", code, compactJSONString(res))
		return 1
	}

	if tRaw, hasTunnel := res["tunnel"]; hasTunnel {
		t := mapVal(tRaw)
		if !boolVal(t["ok"]) {
			fmt.Fprintf(stdout, "\n[Tunnel Edge] 跳过/失败: %s\n", strOr(t["error"], "-"))
		} else {
			fmt.Fprintf(stdout, "\n[Tunnel Edge] 扫描完成 (%s 节点) | 决策: %s\n",
				fmtScalar(t["scanned"]),
				strOr(t["decision"], "-"),
			)
			for _, cRaw := range sliceVal(t["top_edges"]) {
				c := mapVal(cRaw)
				fmt.Fprintf(stdout, "  %-6s | %-24s avg=%sms loss=%s%%\n",
					strOr(c["region"], "-"),
					strOr(c["endpoint"], "-"),
					fmtScalar(c["avg_ms"]),
					fmtScalar(c["loss_pct"]),
				)
			}
			if sr := mapVal(t["switch_result"]); len(sr) > 0 {
				fmt.Fprintf(stdout, "  -> 切换结果: %s\n", compactJSONString(sr))
			}
		}
	}

	if eRaw, hasEyeball := res["eyeball"]; hasEyeball {
		e := mapVal(eRaw)
		if !boolVal(e["ok"]) {
			fmt.Fprintf(stdout, "\n[Eyeball IP] 跳过/失败: %s\n", strOr(e["error"], "-"))
		} else {
			fmt.Fprintf(stdout, "\n[Eyeball IP] 筛选通过 %s/%s | 自动切换=%v\n",
				fmtScalar(e["verified"]),
				fmtScalar(e["total"]),
				boolVal(e["switched"]),
			)
			_, stRes, _ := client.CallAPI(http.MethodGet, "/api/status", nil, 15*time.Second, node)
			st := mapVal(stRes["state"])
			eb := mapVal(st["eyeball"])
			cands := sliceVal(eb["candidates"])
			if len(cands) > 10 {
				cands = cands[:10]
			}
			for _, cRaw := range cands {
				c := mapVal(cRaw)
				mark := "OK"
				if !boolVal(c["ok"]) {
					mark = fmt.Sprintf("ERR(%s)", fmtScalar(c["http_code"]))
				}
				ttfb, _ := numVal(c["ttfb_ms"])
				spd, _ := numVal(c["speed_mbps"])
				fmt.Fprintf(stdout, "  %-18s colo=%-4s %-7s ttfb=%6.1fms speed=%5.2fMB/s\n",
					strOr(c["ip"], "-"),
					strOr(c["colo"], "-"),
					mark,
					ttfb,
					spd,
				)
			}
		}
	}
	return 0
}

func runUseEyeball(client *Client, node string, args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("use-eyeball", flag.ContinueOnError)
	fs.SetOutput(stderr)
	pos, err := parseFlagsAndPositional(fs, args)
	if err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if len(pos) < 1 {
		fmt.Fprintln(stderr, "ERROR: use-eyeball requires <auto|IP>")
		return 2
	}
	target := strings.TrimSpace(pos[0])
	payload := map[string]any{"mode": "manual", "ip": target}
	if strings.EqualFold(target, "auto") {
		payload = map[string]any{"mode": "auto"}
	}
	code, res, _ := client.CallAPI(http.MethodPost, "/api/eyeball/select", payload, 20*time.Second, node)
	printIndentedJSON(stdout, res)
	if code == http.StatusOK && boolVal(res["ok"]) {
		return 0
	}
	return 1
}

func runUseTunnel(client *Client, node string, args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("use-tunnel", flag.ContinueOnError)
	fs.SetOutput(stderr)
	protocol := fs.String("protocol", "", "协议: auto | quic | http2")
	ipVersion := fs.String("ip-version", "", "IP版本: auto | 4 | 6")
	pos, err := parseFlagsAndPositional(fs, args)
	if err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if len(pos) < 1 {
		fmt.Fprintln(stderr, "ERROR: use-tunnel requires <auto|edges>")
		return 2
	}
	target := strings.TrimSpace(pos[0])
	var payload map[string]any
	if target == "auto" || target == "cf-default" {
		payload = map[string]any{"mode": "cf-default"}
	} else {
		var edges []string
		for _, part := range strings.Split(target, ",") {
			p := strings.TrimSpace(part)
			if p != "" {
				edges = append(edges, p)
			}
		}
		payload = map[string]any{"mode": "manual", "edges": edges}
	}
	if *protocol != "" {
		switch *protocol {
		case "auto", "quic", "http2":
			payload["protocol"] = *protocol
		default:
			fmt.Fprintf(stderr, "ERROR: invalid --protocol %q (expected auto|quic|http2)\n", *protocol)
			return 2
		}
	}
	if *ipVersion != "" {
		switch *ipVersion {
		case "auto", "4", "6":
			payload["ip_version"] = *ipVersion
		default:
			fmt.Fprintf(stderr, "ERROR: invalid --ip-version %q (expected auto|4|6)\n", *ipVersion)
			return 2
		}
	}

	code, res, _ := client.CallAPI(http.MethodPost, "/api/tunnel/select", payload, 45*time.Second, node)
	printIndentedJSON(stdout, res)
	if code == http.StatusOK && boolVal(res["ok"]) {
		return 0
	}
	return 1
}

func runExport(client *Client, node string, args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("export", flag.ContinueOnError)
	fs.SetOutput(stderr)
	pos, err := parseFlagsAndPositional(fs, args)
	if err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	format := "clash"
	if len(pos) > 0 {
		format = strings.ToLower(strings.TrimSpace(pos[0]))
	}
	if format != "clash" && format != "surge" && format != "hosts" {
		fmt.Fprintf(stderr, "ERROR: invalid export format %q (expected clash|surge|hosts)\n", format)
		return 2
	}
	code, res, txt := client.CallAPI(http.MethodGet, "/api/export/"+format, nil, 10*time.Second, node)
	if code != http.StatusOK {
		fmt.Fprintf(stderr, "ERROR (%d): %s\n", code, compactJSONString(res))
		return 1
	}
	fmt.Fprintln(stdout, strings.TrimRight(txt, "\r\n"))
	return 0
}

func runRoutes(client *Client, node string, args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprintln(stderr, "ERROR: routes requires a subcommand: list | discover | set | delete")
		return 2
	}
	sub := args[0]
	rest := args[1:]

	switch sub {
	case "list":
		code, res, _ := client.CallAPI(http.MethodGet, "/api/routes", nil, 15*time.Second, node)
		if code != http.StatusOK {
			fmt.Fprintf(stderr, "ERROR (%d): %s\n", code, compactJSONString(res))
			return 1
		}
		fmt.Fprintf(stdout, "Tunnel 路由 (%s / *.%s):\n", strOr(res["tunnel_name"], "-"), strOr(res["base_domain"], "-"))
		for _, rRaw := range sliceVal(res["routes"]) {
			r := mapVal(rRaw)
			var flags []string
			if boolVal(r["protected"]) {
				flags = append(flags, "PROTECTED")
			}
			if boolVal(r["no_tls_verify"]) {
				flags = append(flags, "noTLSVerify")
			}
			if hh := strOr(r["http_host_header"], ""); hh != "" {
				flags = append(flags, "Host="+hh)
			}
			ftxt := ""
			if len(flags) > 0 {
				ftxt = " [" + strings.Join(flags, ", ") + "]"
			}
			fmt.Fprintf(stdout, "  %-24s -> %s%s\n", strOr(r["hostname"], ""), strOr(r["service"], ""), ftxt)
		}
		return 0

	case "discover":
		fs := flag.NewFlagSet("routes discover", flag.ContinueOnError)
		fs.SetOutput(stderr)
		showAll := fs.Bool("all", false, "包含敏感与其他端口")
		if _, err := parseFlagsAndPositional(fs, rest); err != nil {
			if errors.Is(err, flag.ErrHelp) {
				return 0
			}
			return 2
		}
		code, res, _ := client.CallAPI(http.MethodGet, "/api/services/discover", nil, 15*time.Second, node)
		if code != http.StatusOK {
			fmt.Fprintf(stderr, "ERROR (%d): %s\n", code, compactJSONString(res))
			return 1
		}
		services := sliceVal(res["services"])
		var items []map[string]any
		for _, sRaw := range services {
			s := mapVal(sRaw)
			if *showAll || strOr(s["category"], "") == "recommended" {
				items = append(items, s)
			}
		}
		fmt.Fprintf(stdout, "NAS 服务发现 (显示 %d/%s):\n", len(items), fmtScalar(res["count"]))
		for _, x := range items {
			exp := strings.Join(strSlice(x["exposed_hostnames"]), ", ")
			if exp == "" {
				exp = "未暴露"
			}
			fmt.Fprintf(stdout, "  [%-11s] %-28s %-28s (%s)\n",
				strOr(x["category"], ""),
				strOr(x["name"], ""),
				strOr(x["service"], ""),
				exp,
			)
		}
		return 0

	case "set":
		fs := flag.NewFlagSet("routes set", flag.ContinueOnError)
		fs.SetOutput(stderr)
		noDNS := fs.Bool("no-dns", false, "仅改本地 config.yml，不绑定 Cloudflare DNS")
		overwriteDNS := fs.Bool("overwrite-dns", false, "允许覆盖已有同名 DNS 记录")
		noTLSVerify := fs.Bool("no-tls-verify", false, "跳过后端自签名 TLS 校验")
		hostHeader := fs.String("host-header", "", "自定义 OriginRequest HttpHostHeader")
		yes := fs.Bool("yes", false, "确认修改受保护路由")
		pos, err := parseFlagsAndPositional(fs, rest)
		if err != nil {
			if errors.Is(err, flag.ErrHelp) {
				return 0
			}
			return 2
		}
		if len(pos) < 2 {
			fmt.Fprintln(stderr, "ERROR: routes set requires <hostname> <service>")
			return 2
		}
		payload := map[string]any{
			"hostname":          pos[0],
			"service":           pos[1],
			"bind_dns":          !*noDNS,
			"overwrite_dns":     *overwriteDNS,
			"no_tls_verify":     *noTLSVerify,
			"http_host_header":  *hostHeader,
			"confirm_protected": *yes,
		}
		code, res, _ := client.CallAPI(http.MethodPost, "/api/routes/upsert", payload, 45*time.Second, node)
		printIndentedJSON(stdout, res)
		if code == http.StatusOK && boolVal(res["ok"]) {
			return 0
		}
		return 1

	case "delete":
		fs := flag.NewFlagSet("routes delete", flag.ContinueOnError)
		fs.SetOutput(stderr)
		yes := fs.Bool("yes", false, "确认删除受保护路由")
		pos, err := parseFlagsAndPositional(fs, rest)
		if err != nil {
			if errors.Is(err, flag.ErrHelp) {
				return 0
			}
			return 2
		}
		if len(pos) < 1 {
			fmt.Fprintln(stderr, "ERROR: routes delete requires <hostname>")
			return 2
		}
		payload := map[string]any{
			"hostname":          pos[0],
			"confirm_protected": *yes,
		}
		code, res, _ := client.CallAPI(http.MethodPost, "/api/routes/delete", payload, 45*time.Second, node)
		printIndentedJSON(stdout, res)
		if code == http.StatusOK && boolVal(res["ok"]) {
			return 0
		}
		return 1

	default:
		fmt.Fprintf(stderr, "ERROR: unknown routes subcommand %q\n", sub)
		return 2
	}
}

func runHub(client *Client, args []string, stdout, stderr io.Writer) int {
	sub := "overview"
	rest := args
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		sub = args[0]
		rest = args[1:]
	}

	switch sub {
	case "overview":
		fs := flag.NewFlagSet("hub overview", flag.ContinueOnError)
		fs.SetOutput(stderr)
		jsonOut := fs.Bool("json", false, "以 JSON 输出总览")
		if _, err := parseFlagsAndPositional(fs, rest); err != nil {
			if errors.Is(err, flag.ErrHelp) {
				return 0
			}
			return 2
		}
		code, res, _ := client.CallAPI(http.MethodGet, "/api/hub/overview", nil, 15*time.Second, "")
		if code != http.StatusOK {
			fmt.Fprintf(stderr, "ERROR (%d): %s\n", code, compactJSONString(res))
			return 1
		}
		if *jsonOut {
			printIndentedJSON(stdout, res)
		} else {
			fmt.Fprintln(stdout, FormatHubOverviewTable(res))
		}
		return 0

	case "scan-all":
		fs := flag.NewFlagSet("hub scan-all", flag.ContinueOnError)
		fs.SetOutput(stderr)
		noSwitch := fs.Bool("no-switch", false, "仅测速不触发自动切换")
		pos, err := parseFlagsAndPositional(fs, rest)
		if err != nil {
			if errors.Is(err, flag.ErrHelp) {
				return 0
			}
			return 2
		}
		target := "all"
		if len(pos) > 0 {
			target = strings.ToLower(strings.TrimSpace(pos[0]))
		}
		if target != "all" && target != "eyeball" && target != "tunnel" {
			fmt.Fprintf(stderr, "ERROR: invalid scan-all target %q (expected all|eyeball|tunnel)\n", target)
			return 2
		}
		code, res, _ := client.CallAPI(http.MethodPost, "/api/hub/scan_all", map[string]any{
			"target":      target,
			"auto_switch": !*noSwitch,
		}, 30*time.Second, "")
		printIndentedJSON(stdout, res)
		if code == http.StatusOK && boolVal(res["ok"]) {
			return 0
		}
		return 1

	default:
		fmt.Fprintf(stderr, "ERROR: unknown hub subcommand %q\n", sub)
		return 2
	}
}

// FormatHubOverviewTable formats /api/hub/overview output identically to cli/cf-opt.
func FormatHubOverviewTable(overview map[string]any) string {
	counts := mapVal(overview["counts"])
	nodes := sliceVal(overview["nodes"])

	lines := []string{
		fmt.Sprintf(
			"Hub 节点总览 (总计=%s | 在线=%s | 健康=%s | 降级=%s | 隧道中断=%s | 离线=%s)",
			fmtCount(counts["total"], len(nodes)),
			fmtCount(counts["online"], 0),
			fmtCount(counts["healthy"], 0),
			fmtCount(counts["degraded"], 0),
			fmtCount(counts["tunnel_down"], 0),
			fmtCount(counts["offline"], 0),
		),
	}
	header := fmt.Sprintf("%-12s %-14s %-12s %-12s %-5s %-9s %-18s %-11s %-10s",
		"ID", "名称", "状态", "健康", "HA", "RTT(ms)", "优选 IP", "速度(MB/s)", "版本")
	lines = append(lines, header)
	lines = append(lines, strings.Repeat("-", len(header)))

	for _, nRaw := range nodes {
		n := mapVal(nRaw)
		nid := truncateRunes(strOr(n["id"], ""), 12)
		name := truncateRunes(strOr(n["name"], nid), 14)
		online := boolVal(n["online"])
		hbFresh := boolVal(n["heartbeat_fresh"])
		health := strOr(n["health"], "")
		if health == "" {
			if online {
				health = "online"
			} else {
				health = "offline"
			}
		}
		status := "离线"
		if online {
			status = "在线"
		} else if hbFresh {
			status = "进程在线"
		}

		summary := mapVal(n["summary"])
		haStr := "-"
		if v, ok := numVal(summary["ha_connections"]); ok {
			haStr = fmt.Sprintf("%d/4", int(v))
		}
		rttStr := "-"
		if v, ok := numVal(summary["tunnel_rtt_ms"]); ok {
			rttStr = fmt.Sprintf("%.1f", v)
		}
		ebIP := truncateRunes(strOr(summary["eyeball_ip"], "-"), 18)
		spdStr := "-"
		if v, ok := numVal(summary["eyeball_speed_mbps"]); ok {
			spdStr = fmt.Sprintf("%.2f", v)
		}
		verStr := "-"
		if appVer := strOr(n["app_version"], ""); appVer != "" {
			verStr = "v" + appVer
		}

		lines = append(lines, fmt.Sprintf("%-12s %-14s %-12s %-12s %-5s %-9s %-18s %-11s %-10s",
			nid, name, status, health, haStr, rttStr, ebIP, spdStr, verStr))
		if !online {
			if hbFresh {
				lines = append(lines, "  └─ 进程在线 (单向心跳正常, 公网隧道不可达)")
			} else if errMsg := strOr(n["error"], ""); errMsg != "" {
				lines = append(lines, fmt.Sprintf("  └─ 离线原因: %s", errMsg))
			}
		}
	}
	return strings.Join(lines, "\n")
}

func printIndentedJSON(w io.Writer, v any) {
	raw, err := config.MarshalJSONIndentNoEscape(v)
	if err != nil {
		fmt.Fprintf(w, "%v\n", v)
		return
	}
	fmt.Fprintln(w, string(raw))
}

func compactJSONString(v any) string {
	raw, err := config.MarshalJSONNoEscape(v)
	if err != nil {
		return fmt.Sprintf("%v", v)
	}
	return string(raw)
}

func mapVal(v any) map[string]any {
	if m, ok := v.(map[string]any); ok && m != nil {
		return m
	}
	return map[string]any{}
}

func sliceVal(v any) []any {
	if s, ok := v.([]any); ok {
		return s
	}
	return nil
}

func strOr(v any, def string) string {
	if v == nil {
		return def
	}
	s := fmt.Sprintf("%v", v)
	if s == "" || s == "<nil>" {
		return def
	}
	return s
}

func fmtScalar(v any) string {
	if v == nil {
		return "-"
	}
	switch t := v.(type) {
	case float64:
		if t == float64(int64(t)) {
			return strconv.FormatInt(int64(t), 10)
		}
		return strconv.FormatFloat(t, 'f', -1, 64)
	case int:
		return strconv.Itoa(t)
	case int64:
		return strconv.FormatInt(t, 10)
	default:
		s := fmt.Sprintf("%v", t)
		if s == "" || s == "<nil>" {
			return "-"
		}
		return s
	}
}

func fmtCount(v any, def int) string {
	if n, ok := numVal(v); ok {
		return strconv.Itoa(int(n))
	}
	return strconv.Itoa(def)
}

func boolVal(v any) bool {
	if b, ok := v.(bool); ok {
		return b
	}
	return false
}

func numVal(v any) (float64, bool) {
	switch t := v.(type) {
	case float64:
		return t, true
	case int:
		return float64(t), true
	case int64:
		return float64(t), true
	default:
		return 0, false
	}
}

func strSlice(v any) []string {
	switch t := v.(type) {
	case []string:
		return t
	case []any:
		out := make([]string, 0, len(t))
		for _, item := range t {
			s := strOr(item, "")
			if s != "" {
				out = append(out, s)
			}
		}
		return out
	default:
		return nil
	}
}

func extractLocationNames(v any) []string {
	var out []string
	for _, item := range sliceVal(v) {
		switch m := item.(type) {
		case map[string]any:
			if loc := strOr(m["location"], ""); loc != "" {
				out = append(out, loc)
			}
		case string:
			if m != "" {
				out = append(out, m)
			}
		}
	}
	return out
}

func truncateRunes(s string, max int) string {
	if max <= 0 {
		return ""
	}
	r := []rune(s)
	if len(r) <= max {
		return s
	}
	return string(r[:max])
}
