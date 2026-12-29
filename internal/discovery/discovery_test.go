package discovery

import (
	"testing"

	"cf-tunnel-kit/internal/runtime"
	"cf-tunnel-kit/internal/tunnel"
)

func TestParseProcNetTCPAndOSSpecificParsers(t *testing.T) {
	procSample := `  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 00000000:1622 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 12345 1 00000000 100 0 0 10 0
   1: 0100007F:0016 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 12346 1 00000000 100 0 0 10 0
   2: 00000000:1FBB 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 12347 1 00000000 100 0 0 10 0
   3: 00000000:0050 00000000:0000 01 00000000:00000000 00:00000000 00000000     0        0 12348 1 00000000 100 0 0 10 0
`
	ports := ParseProcNetTCP(procSample)
	for _, want := range []int{5666, 22, 8123} {
		if _, ok := ports[want]; !ok {
			t.Fatalf("expected port %d in ParseProcNetTCP, got %+v", want, ports)
		}
	}
	if _, ok := ports[80]; ok {
		t.Fatalf("state 01 should not be treated as LISTEN: %+v", ports)
	}

	lsofSample := `COMMAND   PID   USER   FD   TYPE DEVICE SIZE/OFF NODE NAME
python3  1234 alice    4u  IPv4 0x1234      0t0  TCP *:4200 (LISTEN)
ollama   5678 alice    6u  IPv6 0x5678      0t0  TCP [::1]:11434 (LISTEN)
`
	lsofPorts := ParseLsofOutput(lsofSample)
	if lsofPorts[4200] != "python3" || lsofPorts[11434] != "ollama" {
		t.Fatalf("unexpected ParseLsofOutput: %+v", lsofPorts)
	}

	taskSample := `"python.exe","4200","Console","1","25,000 K"
"ollama.exe","8812","Console","1","100,000 K"
`
	pids := ParseTasklistCSV(taskSample)
	if pids[4200] != "python.exe" || pids[8812] != "ollama.exe" {
		t.Fatalf("unexpected ParseTasklistCSV: %+v", pids)
	}

	netstatSample := `
Active Connections

  Proto  Local Address          Foreign Address        State           PID
  TCP    0.0.0.0:3389           0.0.0.0:0              LISTENING       4200
  TCP    127.0.0.1:11434        0.0.0.0:0              LISTENING       8812
  TCP    [::]:8080              [::]:0                 LISTENING       9999
`
	winPorts := ParseNetstatOutput(netstatSample, pids)
	if winPorts[3389] != "python.exe" || winPorts[11434] != "ollama.exe" || winPorts[8080] != "" {
		t.Fatalf("unexpected ParseNetstatOutput: %+v", winPorts)
	}
}

func TestDiscoverServicesDesktopAndStandardMode(t *testing.T) {
	containers := []runtime.ContainerInfo{
		{
			Names:      []string{"/sub2api"},
			Image:      "weishaw/sub2api:latest",
			Status:     "Up 6 days",
			HostConfig: runtime.ContainerHostConfig{NetworkMode: "bridge"},
			Ports:      []runtime.ContainerPort{{PublicPort: 18080, PrivatePort: 8080, Type: "tcp"}},
		},
		{
			Names:      []string{"/crowdsec_web_ui"},
			Image:      "shcr.io/theduffman85/crowdsec-web-ui:latest",
			Status:     "Up 6 days",
			HostConfig: runtime.ContainerHostConfig{NetworkMode: "bridge"},
			Ports:      []runtime.ContainerPort{{PublicPort: 7480, PrivatePort: 3000, Type: "tcp"}},
		},
		{
			Names:      []string{"/homeassistant"},
			Image:      "ghcr.io/home-assistant/home-assistant:stable",
			Status:     "Up 6 days",
			HostConfig: runtime.ContainerHostConfig{NetworkMode: "host"},
		},
	}
	routes := []tunnel.IngressRule{
		{Hostname: "nas.example.com", Service: "http://127.0.0.1:5666"},
	}
	hostPorts := map[int]string{5666: "", 22: "", 53: "", 8123: ""}

	svcs := DiscoverServices(DiscoverOptions{
		ContainersOverride: containers,
		Routes:             routes,
		HostPortsOverride:  hostPorts,
		DesktopMode:        false,
	})
	byPort := make(map[int]ServiceItem)
	for _, s := range svcs {
		byPort[s.Port] = s
	}
	if _, hasNoisy := byPort[53]; hasNoisy {
		t.Fatalf("noisy port 53 should be filtered")
	}
	if byPort[8123].Source != "docker" || byPort[8123].SuggestedSlug != "ha" || byPort[8123].Category != "recommended" {
		t.Fatalf("expected host-networked homeassistant on 8123, got %+v", byPort[8123])
	}
	if byPort[18080].Category != "recommended" || byPort[18080].Service != "http://127.0.0.1:18080" {
		t.Fatalf("unexpected sub2api item: %+v", byPort[18080])
	}
	if byPort[7480].Category != "sensitive" {
		t.Fatalf("expected crowdsec sensitive, got %+v", byPort[7480])
	}
	if len(byPort[5666].ExposedHostnames) != 1 || byPort[5666].ExposedHostnames[0] != "nas.example.com" {
		t.Fatalf("expected nas.example.com exposed on 5666, got %+v", byPort[5666])
	}
	if byPort[22].Category != "sensitive" || byPort[22].Scheme != "ssh" {
		t.Fatalf("unexpected port 22 item: %+v", byPort[22])
	}

	// DesktopMode rewrites container and host targets to host.docker.internal
	svcsDesktop := DiscoverServices(DiscoverOptions{
		ContainersOverride: []runtime.ContainerInfo{{
			Names:      []string{"/ollama"},
			Image:      "ollama/ollama",
			Status:     "Up",
			HostConfig: runtime.ContainerHostConfig{NetworkMode: "bridge"},
			Ports:      []runtime.ContainerPort{{PublicPort: 11434, PrivatePort: 11434, Type: "tcp"}},
		}},
		HostPortsOverride: map[int]string{3389: "svchost"},
		DesktopMode:       true,
	})
	byPortD := make(map[int]ServiceItem)
	for _, s := range svcsDesktop {
		byPortD[s.Port] = s
	}
	if byPortD[11434].Service != "http://host.docker.internal:11434" {
		t.Fatalf("expected host.docker.internal in DesktopMode, got %+v", byPortD[11434])
	}
	if byPortD[3389].Service != "rdp://host.docker.internal:3389" {
		t.Fatalf("expected rdp://host.docker.internal:3389, got %+v", byPortD[3389])
	}
}
