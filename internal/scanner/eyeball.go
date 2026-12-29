package scanner

import (
	"context"
	"encoding/csv"
	"fmt"
	"io"
	"math"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"cf-tunnel-kit/internal/config"
	"cf-tunnel-kit/internal/netutil"
	"cf-tunnel-kit/internal/proc"
)

const (
	// DefaultSpeedURL is the Cloudflare speed test payload URL used by cfst.
	DefaultSpeedURL = "https://speed.cloudflare.com/__down?bytes=25000000"
)

// SeedIPsV4 are fallback Cloudflare anycast IPv4 addresses used when cfst yields few candidates.
var SeedIPsV4 = []string{
	"162.159.135.42",
	"104.16.91.15",
	"172.64.155.149",
	"162.159.135.142",
	"104.18.114.96",
	"172.64.150.149",
}

// CFSTRow represents a single parsed row from a cfst CSV output file.
type CFSTRow struct {
	IP        string
	LossPct   float64
	RTTMS     float64
	SpeedMbps float64
	Colo      string
}

// EyeballProbeFunc verifies a single eyeball candidate IP against verifyHost.
type EyeballProbeFunc func(ctx context.Context, ip, verifyHost string, timeout time.Duration, fallbackColo string) netutil.ProbeResult

// CFSTRunnerFunc executes cfst command arguments and writes CSV output to the -o target path.
type CFSTRunnerFunc func(ctx context.Context, bin string, args []string, env []string) error

// EyeballScanOptions configures RunEyeballScan.
type EyeballScanOptions struct {
	VerifyHost string
	IPVersion  string
	CFSTBin    string
	CFSTDir    string
	SpeedURL   string
	ProbeFn    EyeballProbeFunc
	RunCFSTFn  CFSTRunnerFunc
	NowFn      func() int64
}

func roundN(val float64, places int) float64 {
	p := math.Pow(10, float64(places))
	return math.Round(val*p) / p
}

// ParseCFSTCSV parses a cfst CSV result file into CFSTRow entries.
func ParseCFSTCSV(csvPath string) ([]CFSTRow, error) {
	f, err := os.Open(csvPath)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	reader := csv.NewReader(f)
	reader.FieldsPerRecord = -1

	// Skip header row
	if _, err := reader.Read(); err != nil {
		if err == io.EOF {
			return []CFSTRow{}, nil
		}
		return nil, err
	}

	rows := make([]CFSTRow, 0)
	for {
		rec, err := reader.Read()
		if err == io.EOF {
			break
		}
		if err != nil {
			continue
		}
		if len(rec) < 6 {
			continue
		}
		ip := strings.TrimSpace(rec[0])
		if ip == "" {
			continue
		}

		rawLoss := strings.TrimSpace(rec[3])
		loss := 0.0
		if strings.Contains(rawLoss, "%") {
			if v, pErr := strconv.ParseFloat(strings.TrimSpace(strings.TrimSuffix(rawLoss, "%")), 64); pErr == nil {
				loss = v
			}
		} else if rawLoss != "" {
			if v, pErr := strconv.ParseFloat(rawLoss, 64); pErr == nil {
				if v <= 1.0 {
					loss = v * 100.0
				} else {
					loss = v
				}
			}
		}

		rtt := 9999.0
		if v, pErr := strconv.ParseFloat(strings.TrimSpace(rec[4]), 64); pErr == nil {
			rtt = roundN(v, 1)
		}

		speed := 0.0
		if v, pErr := strconv.ParseFloat(strings.TrimSpace(rec[5]), 64); pErr == nil {
			speed = roundN(v, 2)
		}

		colo := ""
		if len(rec) >= 7 {
			colo = strings.TrimSpace(rec[6])
			if strings.EqualFold(colo, "N/A") {
				colo = ""
			}
		}

		rows = append(rows, CFSTRow{
			IP:        ip,
			LossPct:   roundN(loss, 2),
			RTTMS:     rtt,
			SpeedMbps: speed,
			Colo:      colo,
		})
	}
	return rows, nil
}

func defaultRunCFST(ctx context.Context, bin string, args []string, env []string) error {
	cmd := proc.CommandContext(ctx, bin, args...)
	cmd.Env = env
	return cmd.Run()
}

// RunEyeballScan executes cfst (with -dd fallback if < 3 rows), merges IPv4 seeds,
// and verifies top 12 candidates concurrently using the native Go eyeball probe.
func RunEyeballScan(ctx context.Context, opts EyeballScanOptions) []config.EyeballCandidate {
	verifyHost := strings.TrimSpace(opts.VerifyHost)
	if verifyHost == "" {
		verifyHost = "nas.example.com"
	}
	ipVersion := strings.TrimSpace(opts.IPVersion)
	if ipVersion == "" {
		ipVersion = "4"
	}
	cfstBin := strings.TrimSpace(opts.CFSTBin)
	if cfstBin == "" {
		cfstBin = "/usr/local/bin/cfst"
	}
	cfstDir := strings.TrimSpace(opts.CFSTDir)
	if cfstDir == "" {
		cfstDir = "/opt/cfst"
	}
	speedURL := strings.TrimSpace(opts.SpeedURL)
	if speedURL == "" {
		speedURL = DefaultSpeedURL
	}
	probeFn := opts.ProbeFn
	if probeFn == nil {
		probeFn = netutil.ProbeEyeballIP
	}
	runCFST := opts.RunCFSTFn
	if runCFST == nil {
		runCFST = defaultRunCFST
	}
	nowFn := opts.NowFn
	if nowFn == nil {
		nowFn = func() int64 { return time.Now().Unix() }
	}

	ipFileName := "ip.txt"
	if ipVersion == "6" {
		ipFileName = "ipv6.txt"
	}
	ipFile := filepath.Join(cfstDir, ipFileName)

	tmpFile, err := os.CreateTemp("", "cfst_result_*.csv")
	var csvPath string
	if err == nil {
		csvPath = tmpFile.Name()
		_ = tmpFile.Close()
		_ = os.Remove(csvPath)
	} else {
		csvPath = filepath.Join(os.TempDir(), fmt.Sprintf("cfst_result_%d.csv", time.Now().UnixNano()))
	}
	defer func() { _ = os.Remove(csvPath) }()

	cleanEnv := netutil.CleanDirectEnv(os.Environ())

	baseArgs := []string{
		"-f", ipFile,
		"-n", "200",
		"-t", "4",
		"-dn", "5",
		"-tl", "250",
		"-sl", "0",
		"-p", "10",
		"-url", speedURL,
		"-o", csvPath,
	}
	ctx1, cancel1 := context.WithTimeout(ctx, 180*time.Second)
	_ = runCFST(ctx1, cfstBin, baseArgs, cleanEnv)
	cancel1()

	rows, _ := ParseCFSTCSV(csvPath)
	if len(rows) < 3 {
		_ = os.Remove(csvPath)
		fallbackArgs := []string{
			"-f", ipFile,
			"-n", "200",
			"-t", "4",
			"-tl", "320",
			"-dd",
			"-p", "10",
			"-o", csvPath,
		}
		ctx2, cancel2 := context.WithTimeout(ctx, 90*time.Second)
		_ = runCFST(ctx2, cfstBin, fallbackArgs, cleanEnv)
		cancel2()
		if fbRows, fbErr := ParseCFSTCSV(csvPath); fbErr == nil {
			rows = fbRows
		}
	}

	seen := make(map[string]struct{}, len(rows))
	deduped := make([]CFSTRow, 0, len(rows)+len(SeedIPsV4))
	for _, r := range rows {
		if _, ok := seen[r.IP]; ok {
			continue
		}
		seen[r.IP] = struct{}{}
		deduped = append(deduped, r)
	}

	if ipVersion != "6" {
		for _, ip := range SeedIPsV4 {
			if _, ok := seen[ip]; !ok {
				seen[ip] = struct{}{}
				deduped = append(deduped, CFSTRow{
					IP:        ip,
					LossPct:   0.0,
					RTTMS:     9999.0,
					SpeedMbps: 0.0,
					Colo:      "",
				})
			}
		}
	}

	sort.SliceStable(deduped, func(i, j int) bool {
		if deduped[i].SpeedMbps != deduped[j].SpeedMbps {
			return deduped[i].SpeedMbps > deduped[j].SpeedMbps
		}
		if deduped[i].LossPct != deduped[j].LossPct {
			return deduped[i].LossPct < deduped[j].LossPct
		}
		return deduped[i].RTTMS < deduped[j].RTTMS
	})

	if len(deduped) > 12 {
		deduped = deduped[:12]
	}

	enriched := make([]config.EyeballCandidate, len(deduped))
	sem := make(chan struct{}, 6)
	var wg sync.WaitGroup

	for i, item := range deduped {
		wg.Add(1)
		go func(idx int, row CFSTRow) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()

			res := probeFn(ctx, row.IP, verifyHost, 7*time.Second, row.Colo)
			colo := res.Colo
			if colo == "" {
				colo = row.Colo
			}
			rtt := row.RTTMS
			if rtt >= 9999.0 {
				rtt = res.ConnMS
			}
			speed := row.SpeedMbps
			score := 99999.0
			if res.OK {
				score = roundN(res.TTFBMS-math.Min(speed, 50.0)*12.0, 1)
			}

			enriched[idx] = config.EyeballCandidate{
				IP:        row.IP,
				Family:    res.Family,
				OK:        res.OK,
				HTTPCode:  res.HTTPCode,
				Colo:      colo,
				RTTMS:     roundN(rtt, 1),
				ConnMS:    res.ConnMS,
				TLSMS:     res.TLSMS,
				TTFBMS:    res.TTFBMS,
				LossPct:   row.LossPct,
				SpeedMbps: speed,
				Score:     score,
				CheckedAt: nowFn(),
			}
		}(i, item)
	}
	wg.Wait()

	sort.SliceStable(enriched, func(i, j int) bool {
		if enriched[i].OK != enriched[j].OK {
			return enriched[i].OK
		}
		if enriched[i].Score != enriched[j].Score {
			return enriched[i].Score < enriched[j].Score
		}
		if enriched[i].TTFBMS != enriched[j].TTFBMS {
			return enriched[i].TTFBMS < enriched[j].TTFBMS
		}
		return enriched[i].RTTMS < enriched[j].RTTMS
	})

	return enriched
}

// ProbePublicHTTP verifies HTTPS connectivity through eyeballIP (or SeedIPsV4 if empty) for host:port.
func ProbePublicHTTP(ctx context.Context, host, eyeballIP string, port int) (bool, int) {
	if port <= 0 {
		port = 443
	}
	probeIPs := make([]string, 0, 1+len(SeedIPsV4))
	if strings.TrimSpace(eyeballIP) != "" {
		probeIPs = append(probeIPs, strings.TrimSpace(eyeballIP))
	} else {
		probeIPs = append(probeIPs, SeedIPsV4...)
	}

	for _, ip := range probeIPs {
		res := netutil.ProbeEyeballIPWithOptions(ctx, ip, host, netutil.ProbeOptions{
			Timeout: 7 * time.Second,
			Port:    strconv.Itoa(port),
		})
		if res.HTTPCode >= 200 {
			return true, res.HTTPCode
		}
	}
	return false, 0
}
