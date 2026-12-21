package sipserver

import (
	"bufio"
	"crypto/tls"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/zzzz0317/vowifigw/internal/ims/ua"
)

// localSIPPeer abstracts the transport for a local SIP request so the same
// authentication and call logic works over UDP, TCP, and TLS.
type localSIPPeer interface {
	WriteMessage(*ua.Message) error
	RemoteAddr() net.Addr
	LocalAddr() net.Addr
	Network() string // "udp" | "tcp" | "tls"
}

type udpPeer struct {
	conn  *net.UDPConn
	raddr *net.UDPAddr
}

func (p *udpPeer) WriteMessage(msg *ua.Message) error {
	if p == nil || p.conn == nil || p.raddr == nil || msg == nil {
		return errors.New("sip: invalid UDP peer")
	}
	_, err := p.conn.WriteToUDP(msg.Bytes(), p.raddr)
	return err
}

func (p *udpPeer) RemoteAddr() net.Addr { return p.raddr }
func (p *udpPeer) LocalAddr() net.Addr  { return p.conn.LocalAddr() }
func (p *udpPeer) Network() string      { return "udp" }

type sipStream struct {
	conn       net.Conn
	localAddr  net.Addr
	remoteAddr net.Addr
	writeMu    sync.Mutex
	closed     atomic.Bool
	closeOnce  sync.Once
}

func (st *sipStream) WriteMessage(msg *ua.Message) error {
	if st == nil || st.conn == nil || msg == nil {
		return errors.New("sip: invalid stream")
	}
	st.writeMu.Lock()
	defer st.writeMu.Unlock()
	if st.closed.Load() {
		return net.ErrClosed
	}
	_, err := st.conn.Write(msg.Bytes())
	return err
}

func (st *sipStream) Close() {
	if st == nil {
		return
	}
	st.closeOnce.Do(func() {
		st.closed.Store(true)
		_ = st.conn.Close()
	})
}

type streamPeer struct {
	stream *sipStream
	tls    bool
}

func (p *streamPeer) WriteMessage(msg *ua.Message) error {
	return p.stream.WriteMessage(msg)
}

func (p *streamPeer) RemoteAddr() net.Addr { return p.stream.remoteAddr }
func (p *streamPeer) LocalAddr() net.Addr  { return p.stream.localAddr }
func (p *streamPeer) Network() string {
	if p.tls {
		return "tls"
	}
	return "tcp"
}

func peerRemoteHostPort(peer localSIPPeer) (string, int, error) {
	if peer == nil || peer.RemoteAddr() == nil {
		return "", 0, errors.New("sip: missing remote address")
	}
	host, portStr, err := net.SplitHostPort(peer.RemoteAddr().String())
	if err != nil {
		return "", 0, err
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port <= 0 || port > 65535 {
		return "", 0, fmt.Errorf("sip: invalid remote port %q", portStr)
	}
	return host, port, nil
}

func peerLocalPort(peer localSIPPeer) (int, error) {
	if peer == nil || peer.LocalAddr() == nil {
		return 0, errors.New("sip: missing local address")
	}
	_, portStr, err := net.SplitHostPort(peer.LocalAddr().String())
	if err != nil {
		return 0, err
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port <= 0 || port > 65535 {
		return 0, fmt.Errorf("sip: invalid local port %q", portStr)
	}
	return port, nil
}

func peerRemoteIP(peer localSIPPeer) net.IP {
	host, _, err := peerRemoteHostPort(peer)
	if err != nil {
		return nil
	}
	return net.ParseIP(host)
}

func peerTransport(peer localSIPPeer) string {
	if peer == nil {
		return "UDP"
	}
	return strings.ToUpper(peer.Network())
}

func peerURIScheme(peer localSIPPeer) string {
	if peer != nil && peer.Network() == "tls" {
		return "sips"
	}
	return "sip"
}

func peerTransportParam(peer localSIPPeer) string {
	if peer == nil {
		return "udp"
	}
	return strings.ToLower(peer.Network())
}

// peerTargetURI builds a URI that targets the peer itself (used for ACK/BYE
// and for ringing a registered external SIP client).
func peerTargetURI(peer localSIPPeer, user string) string {
	host, port, err := peerRemoteHostPort(peer)
	if err != nil {
		return ""
	}
	hostPort := net.JoinHostPort(host, strconv.Itoa(port))
	uri := peerURIScheme(peer) + ":" + hostPort
	if user != "" {
		uri = peerURIScheme(peer) + ":" + user + "@" + hostPort
	}
	return uri + ";transport=" + peerTransportParam(peer)
}

// peerLocalURI builds a Contact URI for the local listener serving this peer.
func peerLocalURI(peer localSIPPeer, advertiseIP, user string) string {
	port, err := peerLocalPort(peer)
	if err != nil {
		return ""
	}
	hostPort := net.JoinHostPort(advertiseIP, strconv.Itoa(port))
	uri := peerURIScheme(peer) + ":" + hostPort
	if user != "" {
		uri = peerURIScheme(peer) + ":" + user + "@" + hostPort
	}
	return uri + ";transport=" + peerTransportParam(peer)
}

func peerViaHeader(peer localSIPPeer, advertiseIP, branch string) string {
	port, err := peerLocalPort(peer)
	if err != nil {
		port = 0
	}
	return fmt.Sprintf("SIP/2.0/%s %s;branch=%s;rport",
		peerTransport(peer), net.JoinHostPort(advertiseIP, strconv.Itoa(port)), branch)
}

func peerLogAddr(peer localSIPPeer) string {
	if peer == nil || peer.RemoteAddr() == nil {
		return "unknown"
	}
	return peer.RemoteAddr().String()
}

func (s *Server) SetTLSConfig(cfg *tls.Config) {
	s.mu.Lock()
	s.tlsCfg = cfg
	s.mu.Unlock()
}

func (s *Server) acceptStreamLoop(listener net.Listener, isTLS bool) {
	for {
		conn, err := listener.Accept()
		if err != nil {
			return
		}
		stream := &sipStream{
			conn:       conn,
			localAddr:  conn.LocalAddr(),
			remoteAddr: conn.RemoteAddr(),
		}
		peer := &streamPeer{stream: stream, tls: isTLS}

		s.mu.Lock()
		if s.closed {
			s.mu.Unlock()
			stream.Close()
			continue
		}
		s.streams[stream] = struct{}{}
		s.mu.Unlock()

		go s.serveSIPStream(peer)
	}
}

func (s *Server) serveSIPStream(peer *streamPeer) {
	stream := peer.stream
	defer func() {
		s.mu.Lock()
		delete(s.streams, stream)
		for username, contact := range s.contacts {
			if contact.Peer == peer {
				delete(s.contacts, username)
			}
		}
		s.mu.Unlock()
		stream.Close()
		s.logger.Debug("LAN SIP stream closed",
			slog.String("remote", stream.remoteAddr.String()),
		)
	}()

	if tc, ok := stream.conn.(*tls.Conn); ok {
		_ = tc.SetDeadline(time.Now().Add(10 * time.Second))
		if err := tc.Handshake(); err != nil {
			s.logger.Warn("LAN SIP TLS handshake failed",
				slog.String("remote", stream.remoteAddr.String()),
				slog.String("err", err.Error()),
			)
			return
		}
		_ = tc.SetDeadline(time.Time{})
	}
	s.logger.Debug("LAN SIP stream connected",
		slog.String("network", peer.Network()),
		slog.String("local", stream.localAddr.String()),
		slog.String("remote", stream.remoteAddr.String()),
	)

	reader := bufio.NewReader(stream.conn)
	for {
		msg, err := ua.ReadSIPMessageFromStream(reader)
		if err != nil {
			return
		}
		if msg.IsResponse {
			s.handleLocalSIPResponse(msg)
			continue
		}
		s.logger.Debug("LAN SIP RX (stream)",
			slog.String("remote", stream.remoteAddr.String()),
			slog.String("network", peer.Network()),
			slog.String("summary", msg.Summary()),
			slog.String("call_id", msg.CallID()),
			slog.String("cseq", msg.Header("CSeq")),
		)
		// Process requests concurrently, matching the UDP path and preventing a
		// long-running INVITE from blocking ACK/BYE on the same connection.
		go s.handleLocalSIPPacket(peer, "", msg)
	}
}

func (s *Server) closeStreams() {
	s.mu.Lock()
	streams := make([]*sipStream, 0, len(s.streams))
	for stream := range s.streams {
		streams = append(streams, stream)
	}
	s.mu.Unlock()
	for _, stream := range streams {
		stream.Close()
	}
}
