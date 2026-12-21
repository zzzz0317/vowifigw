package sipserver

import (
	"bufio"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"io"
	"log/slog"
	"math/big"
	"net"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/zzzz0317/vowifigw/internal/config"
	"github.com/zzzz0317/vowifigw/internal/ims/ua"
)

const (
	testSIPUser     = "alice"
	testSIPPassword = "sip-secret-2026"
)

type capturePeer struct {
	mu      sync.Mutex
	msgs    []*ua.Message
	local   *net.UDPAddr
	remote  *net.UDPAddr
	network string
}

func newCapturePeer() *capturePeer {
	return &capturePeer{
		local:   &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 5060},
		remote:  &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 5070},
		network: "udp",
	}
}

func (p *capturePeer) WriteMessage(msg *ua.Message) error {
	p.mu.Lock()
	p.msgs = append(p.msgs, msg)
	p.mu.Unlock()
	return nil
}

func (p *capturePeer) RemoteAddr() net.Addr { return p.remote }
func (p *capturePeer) LocalAddr() net.Addr  { return p.local }
func (p *capturePeer) Network() string      { return p.network }

func (p *capturePeer) responseCount() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return len(p.msgs)
}

func (p *capturePeer) lastResponse() *ua.Message {
	p.mu.Lock()
	defer p.mu.Unlock()
	if len(p.msgs) == 0 {
		return nil
	}
	return p.msgs[len(p.msgs)-1]
}

func newLocalSIPAuthTestServer(t *testing.T, accounts []config.SIPAccount) *Server {
	t.Helper()
	return newLocalSIPAuthTestServerWithConfig(t, func(c *config.Config) {
		c.SIP.ListenUDP = ""
		c.SIP.ListenTCP = ""
		c.SIP.ListenTLS = ""
		c.SIP.RoutingMode = "account"
		c.Lines = []config.LineConfig{{
			ID:          "1",
			Name:        "Test Line",
			Enabled:     false,
			IMSI:        "302220123456789",
			MCC:         "302",
			MNC:         "220",
			SIPAccounts: accounts,
		}}
	})
}

func newLocalSIPAuthTestServerWithConfig(t *testing.T, mutate func(*config.Config)) *Server {
	t.Helper()
	cfgPath := filepath.Join(t.TempDir(), "config.yaml")
	cfgMgr, err := config.LoadOrInit(cfgPath)
	if err != nil {
		t.Fatalf("LoadOrInit: %v", err)
	}
	cfgMgr.UpdateGlobal(mutate)
	return NewServer(cfgMgr, nil, slog.New(slog.NewTextHandler(io.Discard, nil)), nil)
}

func newRegisterRequest(username, callID string) *ua.Message {
	req := &ua.Message{Method: "REGISTER", RequestURI: "sip:vowifigw"}
	req.AddHeader("Via", "SIP/2.0/UDP 127.0.0.1:5070;branch=z9hG4bK"+ua.RandomHex(6))
	req.AddHeader("Max-Forwards", "70")
	req.AddHeader("From", fmt.Sprintf("<sip:%s@vowifigw>;tag=%s", username, ua.RandomHex(4)))
	req.AddHeader("To", fmt.Sprintf("<sip:%s@vowifigw>", username))
	req.AddHeader("Call-ID", callID)
	req.AddHeader("CSeq", "1 REGISTER")
	req.AddHeader("Contact", fmt.Sprintf("<sip:%s@127.0.0.1:5070>", username))
	return req
}

func newLocalSIPRequest(method, username, callID string) *ua.Message {
	if method == "REGISTER" {
		return newRegisterRequest(username, callID)
	}
	req := &ua.Message{Method: method, RequestURI: "sip:+15551234567@vowifigw"}
	req.AddHeader("Via", "SIP/2.0/UDP 127.0.0.1:5070;branch=z9hG4bK"+ua.RandomHex(6))
	req.AddHeader("Max-Forwards", "70")
	req.AddHeader("From", fmt.Sprintf("<sip:%s@vowifigw>;tag=%s", username, ua.RandomHex(4)))
	req.AddHeader("To", "<sip:+15551234567@vowifigw>")
	req.AddHeader("Call-ID", callID)
	req.AddHeader("CSeq", fmt.Sprintf("1 %s", method))
	return req
}

func digestAuthorization(req *ua.Message, username, password, nonce string, nc uint32, cnonce string) string {
	ncText := fmt.Sprintf("%08x", nc)
	ha1 := md5Hex(username + ":" + localSIPRealm + ":" + password)
	ha2 := md5Hex(req.Method + ":" + req.RequestURI)
	response := md5Hex(ha1 + ":" + nonce + ":" + ncText + ":" + cnonce + ":auth:" + ha2)
	return fmt.Sprintf(
		`Digest username="%s", realm="%s", nonce="%s", uri="%s", response="%s", algorithm=MD5, qop=auth, nc=%s, cnonce="%s"`,
		username, localSIPRealm, nonce, req.RequestURI, response, ncText, cnonce,
	)
}

func challengeNonce(t *testing.T, resp *ua.Message) string {
	t.Helper()
	if resp == nil || resp.StatusCode != 401 {
		t.Fatalf("expected 401 challenge, got %+v", resp)
	}
	params := parseDigestAuthorization(resp.Header("WWW-Authenticate"))
	if params == nil || params["nonce"] == "" || params["qop"] != "auth" {
		t.Fatalf("malformed WWW-Authenticate: %q", resp.Header("WWW-Authenticate"))
	}
	return params["nonce"]
}

func TestLocalSIPRequiresAuthenticationForCriticalMethods(t *testing.T) {
	s := newLocalSIPAuthTestServer(t, []config.SIPAccount{{Username: testSIPUser, Password: testSIPPassword}})
	peer := newCapturePeer()
	for i, method := range []string{"REGISTER", "MESSAGE", "INVITE", "BYE", "CANCEL"} {
		req := newLocalSIPRequest(method, testSIPUser, fmt.Sprintf("auth-required-%d", i))
		s.handleLocalSIPPacket(peer, "", req)
		resp := peer.lastResponse()
		if resp == nil || resp.StatusCode != 401 {
			t.Fatalf("%s without Authorization: got %+v, want 401", method, resp)
		}
		if resp.Header("WWW-Authenticate") == "" {
			t.Fatalf("%s 401 challenge missing WWW-Authenticate", method)
		}
	}

	before := peer.responseCount()
	options := newLocalSIPRequest("OPTIONS", testSIPUser, "options-no-auth")
	s.handleLocalSIPPacket(peer, "", options)
	if resp := peer.lastResponse(); resp == nil || resp.StatusCode != 200 {
		t.Fatalf("OPTIONS without Authorization: got %+v, want 200", resp)
	}
	ack := newLocalSIPRequest("ACK", testSIPUser, "ack-no-response")
	s.handleLocalSIPPacket(peer, "", ack)
	if peer.responseCount() != before+1 {
		t.Fatal("ACK generated an unexpected SIP response")
	}
}

func TestLocalSIPDigestReplayAndNonceReuse(t *testing.T) {
	s := newLocalSIPAuthTestServer(t, []config.SIPAccount{{Username: testSIPUser, Password: testSIPPassword}})
	peer := newCapturePeer()

	req := newRegisterRequest(testSIPUser, "digest-1")
	s.handleLocalSIPPacket(peer, "", req)
	nonce := challengeNonce(t, peer.lastResponse())

	authed := newRegisterRequest(testSIPUser, "digest-1")
	authed.AddHeader("Authorization", digestAuthorization(authed, testSIPUser, testSIPPassword, nonce, 1, "client-nonce-1"))
	s.handleLocalSIPPacket(peer, "", authed)
	if resp := peer.lastResponse(); resp == nil || resp.StatusCode != 200 {
		t.Fatalf("valid digest request: got %+v, want 200", resp)
	}

	// Exact replay of the captured Authorization response must fail.
	replay := newRegisterRequest(testSIPUser, "digest-1")
	replay.AddHeader("Authorization", digestAuthorization(replay, testSIPUser, testSIPPassword, nonce, 1, "client-nonce-1"))
	s.handleLocalSIPPacket(peer, "", replay)
	if resp := peer.lastResponse(); resp == nil || resp.StatusCode != 401 {
		t.Fatalf("replayed digest response: got %+v, want 401", resp)
	}

	// qop allows the same nonce to be used with a strictly increasing nc.
	second := newRegisterRequest(testSIPUser, "digest-2")
	second.AddHeader("Authorization", digestAuthorization(second, testSIPUser, testSIPPassword, nonce, 2, "client-nonce-2"))
	s.handleLocalSIPPacket(peer, "", second)
	if resp := peer.lastResponse(); resp == nil || resp.StatusCode != 200 {
		t.Fatalf("increasing nc on same nonce: got %+v, want 200", resp)
	}

	// An older nc must no longer be accepted even with a correct response.
	staleNC := newRegisterRequest(testSIPUser, "digest-3")
	staleNC.AddHeader("Authorization", digestAuthorization(staleNC, testSIPUser, testSIPPassword, nonce, 1, "client-nonce-3"))
	s.handleLocalSIPPacket(peer, "", staleNC)
	if resp := peer.lastResponse(); resp == nil || resp.StatusCode != 401 {
		t.Fatalf("old nc on reused nonce: got %+v, want 401", resp)
	}
}

func TestLocalSIPRejectsEmptyPasswordAccount(t *testing.T) {
	s := newLocalSIPAuthTestServerWithConfig(t, func(c *config.Config) {
		c.SIP.ListenUDP = ""
		c.SIP.ListenTCP = ""
		c.SIP.ListenTLS = ""
		c.SIP.RoutingMode = "account"
		c.Lines = []config.LineConfig{{
			ID: "1", Name: "Legacy line", IMSI: "302220123456789", MCC: "302", MNC: "220",
			SIPAccounts: []config.SIPAccount{{Username: testSIPUser, Password: ""}},
		}}
	})
	peer := newCapturePeer()
	req := newRegisterRequest(testSIPUser, "empty-password")
	s.handleLocalSIPPacket(peer, "", req)
	resp := peer.lastResponse()
	if resp == nil || resp.StatusCode != 403 {
		t.Fatalf("empty-password account: got %+v, want 403", resp)
	}
	if resp.Header("WWW-Authenticate") != "" {
		t.Fatal("empty-password account must not receive a digest challenge")
	}
}

func TestDigestNonceExpiry(t *testing.T) {
	store := newNonceStore()
	now := time.Unix(1_700_000_000, 0)
	store.now = func() time.Time { return now }
	nonce, err := store.issue(testSIPUser, "1")
	if err != nil {
		t.Fatal(err)
	}
	if ok, stale := store.check(nonce, testSIPUser, "1", 1); !ok || stale {
		t.Fatalf("fresh nonce check failed: ok=%v stale=%v", ok, stale)
	}
	now = now.Add(localSIPNonceTTL)
	if ok, stale := store.check(nonce, testSIPUser, "1", 2); ok || !stale {
		t.Fatalf("expired nonce check: ok=%v stale=%v", ok, stale)
	}
}

func TestLocalSIPDigestRequiresQOPAndMatchingURI(t *testing.T) {
	s := newLocalSIPAuthTestServer(t, []config.SIPAccount{{Username: testSIPUser, Password: testSIPPassword}})
	peer := newCapturePeer()
	req := newRegisterRequest(testSIPUser, "digest-binding")
	s.handleLocalSIPPacket(peer, "", req)
	nonce := challengeNonce(t, peer.lastResponse())

	authHdr := digestAuthorization(req, testSIPUser, testSIPPassword, nonce, 1, "client-nonce")
	if ok, _ := verifyLocalDigest(authHdr, req.Method, "sip:another-target", testSIPUser, testSIPPassword, "1", s.nonces); ok {
		t.Fatal("Authorization accepted for a different request URI")
	}

	noQOP := fmt.Sprintf(
		`Digest username="%s", realm="%s", nonce="%s", uri="%s", response="%s", algorithm=MD5, nc=00000001, cnonce="client-nonce"`,
		testSIPUser, localSIPRealm, nonce, req.RequestURI, strings.Repeat("0", 32),
	)
	if ok, _ := verifyLocalDigest(noQOP, req.Method, req.RequestURI, testSIPUser, testSIPPassword, "1", s.nonces); ok {
		t.Fatal("Authorization without qop=auth was accepted")
	}
}

func generateLocalSIPTestCertificate(t *testing.T) tls.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "127.0.0.1"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
		DNSNames:     []string{"localhost"},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	cert, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		t.Fatal(err)
	}
	return cert
}

func TestLocalSIPRegisterOverTCPAndTLS(t *testing.T) {
	for _, tc := range []struct {
		name   string
		useTLS bool
	}{
		{name: "tcp", useTLS: false},
		{name: "tls", useTLS: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := newLocalSIPAuthTestServer(t, []config.SIPAccount{{Username: testSIPUser, Password: testSIPPassword}})
			cfgMgr := s.cfgMgr
			cfgMgr.UpdateGlobal(func(c *config.Config) {
				c.SIP.ListenUDP = ""
				c.SIP.ListenTCP = "127.0.0.1:0"
				c.SIP.ListenTLS = "127.0.0.1:0"
				c.SIP.RoutingMode = "account"
			})
			if tc.useTLS {
				s.SetTLSConfig(&tls.Config{
					MinVersion:   tls.VersionTLS12,
					Certificates: []tls.Certificate{generateLocalSIPTestCertificate(t)},
				})
			}
			if err := s.Start(); err != nil {
				t.Fatalf("Start: %v", err)
			}
			defer s.Close()

			s.mu.RLock()
			var addr string
			if tc.useTLS {
				if s.mainTLS == nil {
					s.mu.RUnlock()
					t.Fatal("TLS listener was not created")
				}
				addr = s.mainTLS.Addr().String()
			} else {
				if s.mainTCP == nil {
					s.mu.RUnlock()
					t.Fatal("TCP listener was not created")
				}
				addr = s.mainTCP.Addr().String()
			}
			s.mu.RUnlock()

			var (
				conn net.Conn
				err  error
			)
			if tc.useTLS {
				conn, err = tls.Dial("tcp", addr, &tls.Config{InsecureSkipVerify: true, MinVersion: tls.VersionTLS12})
			} else {
				conn, err = net.Dial("tcp", addr)
			}
			if err != nil {
				t.Fatalf("dial %s: %v", tc.name, err)
			}
			defer conn.Close()
			reader := bufio.NewReader(conn)

			req := newRegisterRequest(testSIPUser, "stream-register-1")
			if _, err := conn.Write(req.Bytes()); err != nil {
				t.Fatal(err)
			}
			resp, err := ua.ReadSIPMessageFromStream(reader)
			if err != nil {
				t.Fatalf("read challenge: %v", err)
			}
			nonce := challengeNonce(t, resp)

			authed := newRegisterRequest(testSIPUser, "stream-register-2")
			authed.AddHeader("Authorization", digestAuthorization(authed, testSIPUser, testSIPPassword, nonce, 1, "cnonce-stream"))
			if _, err := conn.Write(authed.Bytes()); err != nil {
				t.Fatal(err)
			}
			resp, err = ua.ReadSIPMessageFromStream(reader)
			if err != nil {
				t.Fatalf("read auth response: %v", err)
			}
			if resp.StatusCode != 200 {
				t.Fatalf("authenticated stream REGISTER status = %d, want 200", resp.StatusCode)
			}

			s.mu.RLock()
			contact := s.contacts[testSIPUser]
			s.mu.RUnlock()
			if contact == nil || contact.Peer == nil || contact.Peer.Network() != tc.name {
				t.Fatalf("unexpected registered peer: %+v", contact)
			}
		})
	}
}
