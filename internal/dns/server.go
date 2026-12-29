package dns

import (
	"encoding/binary"
	"fmt"
	"net"
	"strings"
	"sync"
	"time"

	"cf-tunnel-kit/internal/netutil"
)

// Question represents a parsed single-question DNS query header and QNAME/QTYPE/QCLASS.
type Question struct {
	TXID        uint16
	Flags       uint16
	QName       string
	QType       uint16
	QClass      uint16
	QuestionEnd int
}

// ParseDNSQuestion parses a raw DNS UDP query packet.
// Compression pointers in the question section or malformed packets return (zero, false).
func ParseDNSQuestion(packet []byte) (Question, bool) {
	if len(packet) < 12 {
		return Question{}, false
	}
	txid := binary.BigEndian.Uint16(packet[0:2])
	flags := binary.BigEndian.Uint16(packet[2:4])
	qdcount := binary.BigEndian.Uint16(packet[4:6])
	if qdcount < 1 {
		return Question{}, false
	}

	idx := 12
	labels := make([]string, 0, 4)
	for idx < len(packet) {
		length := int(packet[idx])
		if length == 0 {
			idx++
			break
		}
		if (length & 0xC0) == 0xC0 {
			return Question{}, false
		}
		idx++
		if idx+length > len(packet) {
			return Question{}, false
		}
		labels = append(labels, strings.ToLower(string(packet[idx:idx+length])))
		idx += length
	}
	if idx+4 > len(packet) {
		return Question{}, false
	}
	qtype := binary.BigEndian.Uint16(packet[idx : idx+2])
	qclass := binary.BigEndian.Uint16(packet[idx+2 : idx+4])

	return Question{
		TXID:        txid,
		Flags:       flags,
		QName:       strings.Join(labels, "."),
		QType:       qtype,
		QClass:      qclass,
		QuestionEnd: idx + 4,
	}, true
}

// BuildDNSResponse constructs an authoritative DNS response for A (qtype=1) or AAAA (qtype=28).
// When activeIP is IPv4 and qtype is AAAA (28), ANCOUNT=0 is returned (IPv6 AAAA suppression).
// When activeIP is IPv6 and qtype is A (1), ANCOUNT=0 is returned.
func BuildDNSResponse(query []byte, questionEnd int, qtype uint16, activeIP string, ttl uint32) []byte {
	if len(query) < 12 || questionEnd <= 12 || questionEnd > len(query) {
		return nil
	}
	txid := binary.BigEndian.Uint16(query[0:2])
	reqFlags := binary.BigEndian.Uint16(query[2:4])
	rd := reqFlags & 0x0100
	respFlags := uint16(0x8400) | rd | 0x0080

	question := query[12:questionEnd]

	var answer []byte
	var ancount uint16

	if ip := net.ParseIP(strings.TrimSpace(activeIP)); ip != nil {
		if ip4 := ip.To4(); ip4 != nil {
			if qtype == 1 {
				answer = make([]byte, 12+4)
				binary.BigEndian.PutUint16(answer[0:2], 0xC00C)
				binary.BigEndian.PutUint16(answer[2:4], 1)
				binary.BigEndian.PutUint16(answer[4:6], 1)
				binary.BigEndian.PutUint32(answer[6:10], ttl)
				binary.BigEndian.PutUint16(answer[10:12], 4)
				copy(answer[12:16], ip4)
				ancount = 1
			}
		} else if ip16 := ip.To16(); ip16 != nil {
			if qtype == 28 {
				answer = make([]byte, 12+16)
				binary.BigEndian.PutUint16(answer[0:2], 0xC00C)
				binary.BigEndian.PutUint16(answer[2:4], 28)
				binary.BigEndian.PutUint16(answer[4:6], 1)
				binary.BigEndian.PutUint32(answer[6:10], ttl)
				binary.BigEndian.PutUint16(answer[10:12], 16)
				copy(answer[12:28], ip16)
				ancount = 1
			}
		}
	}

	resp := make([]byte, 12+len(question)+len(answer))
	binary.BigEndian.PutUint16(resp[0:2], txid)
	binary.BigEndian.PutUint16(resp[2:4], respFlags)
	binary.BigEndian.PutUint16(resp[4:6], 1)
	binary.BigEndian.PutUint16(resp[6:8], ancount)
	binary.BigEndian.PutUint16(resp[8:10], 0)
	binary.BigEndian.PutUint16(resp[10:12], 0)
	copy(resp[12:], question)
	copy(resp[12+len(question):], answer)
	return resp
}

// PreferredDNSServer answers managed domain queries with the current optimal eyeball IP
// (suppressing mismatched A/AAAA queries with ANCOUNT=0) and forwards all other queries
// to the upstream DNS server.
type PreferredDNSServer struct {
	bindAddr    string
	port        int
	getHosts    func() []string
	getActiveIP func() string
	upstream    string

	mu      sync.Mutex
	conn    net.PacketConn
	stopCh  chan struct{}
	stopped bool
	wg      sync.WaitGroup
}

// ServerOptions configures PreferredDNSServer.
type ServerOptions struct {
	BindAddr     string // defaults to "0.0.0.0"
	Port         int    // defaults to 18053; 0 allowed for ephemeral port in tests
	ManagedHosts func() []string
	GetActiveIP  func() string
	Upstream     string // optional "ip:port" or "ip"; auto-detected when empty
}

// NewServer creates a PreferredDNSServer.
func NewServer(opts ServerOptions) *PreferredDNSServer {
	bindAddr := strings.TrimSpace(opts.BindAddr)
	if bindAddr == "" {
		bindAddr = "0.0.0.0"
	}
	getHosts := opts.ManagedHosts
	if getHosts == nil {
		getHosts = func() []string { return nil }
	}
	getActiveIP := opts.GetActiveIP
	if getActiveIP == nil {
		getActiveIP = func() string { return "" }
	}
	upstream := netutil.NormalizeDNSAddr(opts.Upstream)
	if upstream == "" {
		upstream, _ = netutil.DetectUpstreamDNS()
	}
	return &PreferredDNSServer{
		bindAddr:    bindAddr,
		port:        opts.Port,
		getHosts:    getHosts,
		getActiveIP: getActiveIP,
		upstream:    upstream,
	}
}

// Upstream returns the configured upstream DNS "host:port".
func (s *PreferredDNSServer) Upstream() string {
	return s.upstream
}

// Port returns the bound UDP port (useful when started with Port: 0).
func (s *PreferredDNSServer) Port() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.conn != nil {
		if udpAddr, ok := s.conn.LocalAddr().(*net.UDPAddr); ok {
			return udpAddr.Port
		}
	}
	return s.port
}

func (s *PreferredDNSServer) isManaged(qname string) bool {
	target := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(qname)), ".")
	if target == "" {
		return false
	}
	for _, h := range s.getHosts() {
		norm := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(h)), ".")
		if norm != "" && norm == target {
			return true
		}
	}
	return false
}

// HandlePacket processes a single DNS query packet and returns a response packet (or nil).
func (s *PreferredDNSServer) HandlePacket(data []byte) []byte {
	q, ok := ParseDNSQuestion(data)
	if !ok {
		return nil
	}
	if q.QClass == 1 && s.isManaged(q.QName) {
		activeIP := strings.TrimSpace(s.getActiveIP())
		if activeIP != "" {
			return BuildDNSResponse(data, q.QuestionEnd, q.QType, activeIP, 60)
		}
	}
	return s.forwardUpstream(data)
}

func (s *PreferredDNSServer) forwardUpstream(query []byte) []byte {
	conn, err := net.DialTimeout("udp", s.upstream, 2*time.Second)
	if err != nil {
		return nil
	}
	defer conn.Close()

	_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
	if _, err := conn.Write(query); err != nil {
		return nil
	}
	buf := make([]byte, 4096)
	n, err := conn.Read(buf)
	if err != nil || n <= 0 {
		return nil
	}
	return buf[:n]
}

// Start binds the UDP socket and begins serving requests in a background goroutine.
func (s *PreferredDNSServer) Start() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.conn != nil {
		return nil
	}
	addr := net.JoinHostPort(s.bindAddr, fmt.Sprintf("%d", s.port))
	pc, err := net.ListenPacket("udp", addr)
	if err != nil {
		return fmt.Errorf("listen udp %s: %w", addr, err)
	}
	s.conn = pc
	s.stopCh = make(chan struct{})
	s.stopped = false
	s.wg.Add(1)
	go s.serve(pc, s.stopCh)
	return nil
}

// Stop closes the UDP socket and waits for the server goroutine to exit.
func (s *PreferredDNSServer) Stop() {
	s.mu.Lock()
	if s.stopped || s.conn == nil {
		s.mu.Unlock()
		return
	}
	s.stopped = true
	close(s.stopCh)
	_ = s.conn.Close()
	s.conn = nil
	s.mu.Unlock()
	s.wg.Wait()
}

func (s *PreferredDNSServer) serve(pc net.PacketConn, stopCh <-chan struct{}) {
	defer s.wg.Done()
	buf := make([]byte, 4096)
	for {
		select {
		case <-stopCh:
			return
		default:
		}
		_ = pc.SetReadDeadline(time.Now().Add(1 * time.Second))
		n, addr, err := pc.ReadFrom(buf)
		if err != nil {
			if ne, ok := err.(net.Error); ok && ne.Timeout() {
				continue
			}
			return
		}
		pkt := make([]byte, n)
		copy(pkt, buf[:n])
		if reply := s.HandlePacket(pkt); len(reply) > 0 {
			_, _ = pc.WriteTo(reply, addr)
		}
	}
}
