package dns

import (
	"encoding/binary"
	"net"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func makeDNSQuery(txid uint16, qname string, qtype uint16) []byte {
	pkt := make([]byte, 12)
	binary.BigEndian.PutUint16(pkt[0:2], txid)
	binary.BigEndian.PutUint16(pkt[2:4], 0x0100)
	binary.BigEndian.PutUint16(pkt[4:6], 1)
	for _, label := range strings.Split(qname, ".") {
		pkt = append(pkt, byte(len(label)))
		pkt = append(pkt, []byte(label)...)
	}
	pkt = append(pkt, 0)
	tail := make([]byte, 4)
	binary.BigEndian.PutUint16(tail[0:2], qtype)
	binary.BigEndian.PutUint16(tail[2:4], 1) // IN
	pkt = append(pkt, tail...)
	return pkt
}

func TestParseAndBuildDNSResponse(t *testing.T) {
	qA := makeDNSQuery(0x1234, "nas.example.com", 1)
	q, ok := ParseDNSQuestion(qA)
	if !ok {
		t.Fatal("expected valid DNS question")
	}
	if q.TXID != 0x1234 || q.QName != "nas.example.com" || q.QType != 1 {
		t.Fatalf("unexpected parsed question: %+v", q)
	}

	// Active IPv4 answers A with 1 record.
	respA := BuildDNSResponse(qA, q.QuestionEnd, 1, "162.159.135.42", 60)
	if an := binary.BigEndian.Uint16(respA[6:8]); an != 1 {
		t.Fatalf("expected ANCOUNT=1 for A query, got %d", an)
	}
	gotIP := net.IP(respA[len(respA)-4:]).String()
	if gotIP != "162.159.135.42" {
		t.Fatalf("expected 162.159.135.42, got %s", gotIP)
	}

	// Active IPv4 suppresses AAAA with ANCOUNT=0.
	qAAAA := makeDNSQuery(0x1235, "nas.example.com", 28)
	q6, ok := ParseDNSQuestion(qAAAA)
	if !ok {
		t.Fatal("expected valid AAAA question")
	}
	respAAAA := BuildDNSResponse(qAAAA, q6.QuestionEnd, 28, "162.159.135.42", 60)
	if an := binary.BigEndian.Uint16(respAAAA[6:8]); an != 0 {
		t.Fatalf("expected ANCOUNT=0 for AAAA when active IP is IPv4, got %d", an)
	}

	// Active IPv6 answers AAAA and suppresses A.
	respAAAAv6 := BuildDNSResponse(qAAAA, q6.QuestionEnd, 28, "2606:4700:a8::1", 60)
	if an := binary.BigEndian.Uint16(respAAAAv6[6:8]); an != 1 {
		t.Fatalf("expected ANCOUNT=1 for AAAA when active IP is IPv6, got %d", an)
	}
	respAv6 := BuildDNSResponse(qA, q.QuestionEnd, 1, "2606:4700:a8::1", 60)
	if an := binary.BigEndian.Uint16(respAv6[6:8]); an != 0 {
		t.Fatalf("expected ANCOUNT=0 for A when active IP is IPv6, got %d", an)
	}
}

func TestPreferredDNSServerUDPRoundTrip(t *testing.T) {
	// Mock upstream UDP server for unmanaged queries.
	upConn, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer upConn.Close()

	var upstreamHits atomic.Int64
	go func() {
		buf := make([]byte, 4096)
		for {
			n, addr, err := upConn.ReadFrom(buf)
			if err != nil {
				return
			}
			upstreamHits.Add(1)
			q, ok := ParseDNSQuestion(buf[:n])
			if !ok {
				continue
			}
			resp := BuildDNSResponse(buf[:n], q.QuestionEnd, q.QType, "93.184.216.34", 120)
			_, _ = upConn.WriteTo(resp, addr)
		}
	}()

	srv := NewServer(ServerOptions{
		BindAddr:     "127.0.0.1",
		Port:         0,
		ManagedHosts: func() []string { return []string{"sub2api.example.com"} },
		GetActiveIP:  func() string { return "104.17.145.203" },
		Upstream:     upConn.LocalAddr().String(),
	})
	if err := srv.Start(); err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer srv.Stop()

	udpAddr := &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: srv.Port()}
	cli, err := net.DialUDP("udp", nil, udpAddr)
	if err != nil {
		t.Fatal(err)
	}
	defer cli.Close()
	_ = cli.SetDeadline(time.Now().Add(2 * time.Second))

	// 1. Managed A query returns active IP without touching upstream.
	if _, err := cli.Write(makeDNSQuery(0x2001, "sub2api.example.com", 1)); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 4096)
	n, err := cli.Read(buf)
	if err != nil {
		t.Fatal(err)
	}
	if an := binary.BigEndian.Uint16(buf[6:8]); an != 1 {
		t.Fatalf("expected ANCOUNT=1, got %d", an)
	}
	if ip := net.IP(buf[n-4 : n]).String(); ip != "104.17.145.203" {
		t.Fatalf("expected 104.17.145.203, got %s", ip)
	}
	if hits := upstreamHits.Load(); hits != 0 {
		t.Fatalf("managed domain should not hit upstream, got %d hits", hits)
	}

	// 2. Managed AAAA query returns ANCOUNT=0 without touching upstream.
	if _, err := cli.Write(makeDNSQuery(0x2002, "sub2api.example.com", 28)); err != nil {
		t.Fatal(err)
	}
	n, err = cli.Read(buf)
	if err != nil {
		t.Fatal(err)
	}
	if an := binary.BigEndian.Uint16(buf[6:8]); an != 0 {
		t.Fatalf("expected ANCOUNT=0 for AAAA suppression, got %d", an)
	}
	if hits := upstreamHits.Load(); hits != 0 {
		t.Fatalf("managed AAAA should not hit upstream, got %d hits", hits)
	}

	// 3. Unmanaged domain forwards to mock upstream.
	if _, err := cli.Write(makeDNSQuery(0x2003, "unmanaged.org", 1)); err != nil {
		t.Fatal(err)
	}
	n, err = cli.Read(buf)
	if err != nil {
		t.Fatal(err)
	}
	if ip := net.IP(buf[n-4 : n]).String(); ip != "93.184.216.34" {
		t.Fatalf("expected upstream 93.184.216.34, got %s", ip)
	}
	if hits := upstreamHits.Load(); hits != 1 {
		t.Fatalf("expected 1 upstream hit, got %d", hits)
	}
}
