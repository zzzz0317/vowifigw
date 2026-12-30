package api

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/zzzz0317/vowifigw/internal/config"
	"github.com/zzzz0317/vowifigw/internal/epdg/socks5"
	"github.com/zzzz0317/vowifigw/internal/logging"
	"github.com/zzzz0317/vowifigw/internal/supervisor"
)

func TestProxySettingsSecretMaskingAndTestEndpoint(t *testing.T) {
	cfgPath := filepath.Join(t.TempDir(), "config.yaml")
	cfgMgr, err := config.LoadOrInit(cfgPath)
	if err != nil {
		t.Fatalf("LoadOrInit: %v", err)
	}
	logHub := logging.NewHub("info", 50, io.Discard)
	supMgr := supervisor.NewManager(t.Context(), cfgMgr, nil, logHub, nil)
	s := &Server{
		cfgMgr:  cfgMgr,
		supMgr:  supMgr,
		logHub:  logHub,
		authMgr: newAuthTestManager(t),
		logger:  slog.New(slog.NewTextHandler(io.Discard, nil)),
		mux:     http.NewServeMux(),
	}
	s.registerRoutes()

	ts := httptest.NewServer(s.Handler())
	defer ts.Close()

	// Unauthenticated POST /api/proxy/test must return 401.
	resp, err := http.Post(ts.URL+"/api/proxy/test", "application/json", strings.NewReader(`{"address":"127.0.0.1:1080"}`))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("unauthenticated /api/proxy/test = %d, want 401", resp.StatusCode)
	}

	jar, _ := cookiejar.New(nil)
	client := ts.Client()
	client.Jar = jar

	loginReq, _ := http.NewRequest(http.MethodPost, ts.URL+"/api/auth/login",
		strings.NewReader(`{"username":"admin","password":"`+testAdminPassword+`"}`))
	loginReq.Header.Set("Content-Type", "application/json")
	loginResp, err := client.Do(loginReq)
	if err != nil {
		t.Fatal(err)
	}
	var loginBody struct {
		CSRFToken string `json:"csrf_token"`
	}
	_ = json.NewDecoder(loginResp.Body).Decode(&loginBody)
	loginResp.Body.Close()

	// Missing CSRF token must return 403.
	noCSRFReq, _ := http.NewRequest(http.MethodPost, ts.URL+"/api/proxy/test", strings.NewReader(`{"address":"127.0.0.1:1080"}`))
	noCSRFReq.Header.Set("Content-Type", "application/json")
	noCSRFResp, err := client.Do(noCSRFReq)
	if err != nil {
		t.Fatal(err)
	}
	noCSRFResp.Body.Close()
	if noCSRFResp.StatusCode != http.StatusForbidden {
		t.Fatalf("missing CSRF /api/proxy/test = %d, want 403", noCSRFResp.StatusCode)
	}

	// Start local mock SOCKS5 proxy + combined TCP/UDP DNS server.
	s5Addr, dnsAddr, stopMock := startAPIMockSOCKS5(t, "proxyuser", "proxypass", "epdg.epc.mnc220.mcc302.pub.3gppnetwork.org", net.ParseIP("198.51.100.20").To4())
	defer stopMock()

	doJSON := func(method, url string, payload any) (int, []byte) {
		b, _ := json.Marshal(payload)
		req, err := http.NewRequest(method, ts.URL+url, bytes.NewReader(b))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set(csrfHeaderName, loginBody.CSRFToken)
		r, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer r.Body.Close()
		out, _ := io.ReadAll(r.Body)
		return r.StatusCode, out
	}

	// Save global SOCKS5 settings with password.
	code, raw := doJSON(http.MethodPut, "/api/settings", map[string]any{
		"epdg_socks5": map[string]any{
			"enabled":    true,
			"address":    s5Addr,
			"username":   "proxyuser",
			"password":   "proxypass",
			"remote_dns": dnsAddr,
			"ip_family":  "prefer_ipv4",
		},
	})
	if code != http.StatusOK {
		t.Fatalf("PUT /api/settings status=%d body=%s", code, raw)
	}
	if strings.Contains(string(raw), "proxypass") {
		t.Fatalf("GET/PUT /api/settings leaked plaintext SOCKS5 password: %s", raw)
	}
	var settingsResp struct {
		Settings struct {
			EPDG struct {
				SOCKS5 config.SOCKS5Config `json:"socks5"`
			} `json:"epdg"`
		} `json:"settings"`
	}
	if err := json.Unmarshal(raw, &settingsResp); err != nil {
		t.Fatal(err)
	}
	if !settingsResp.Settings.EPDG.SOCKS5.Enabled || !settingsResp.Settings.EPDG.SOCKS5.HasPassword {
		t.Fatalf("unexpected global socks5 response: %+v", settingsResp.Settings.EPDG.SOCKS5)
	}

	// Save per-line SOCKS5 password and verify GET /api/lines masks it.
	code, raw = doJSON(http.MethodPost, "/api/lines", map[string]any{
		"id":              "1",
		"name":            "Telus",
		"enabled":         false,
		"iccid":           "8930222000000000001",
		"imsi":            "302220123456789",
		"mcc":             "302",
		"mnc":             "220",
		"proxy_mode":      "custom",
		"socks5":          map[string]any{"address": s5Addr, "username": "proxyuser", "remote_dns": dnsAddr, "ip_family": "prefer_ipv4"},
		"socks5_password": "proxypass",
	})
	if code != http.StatusOK || strings.Contains(string(raw), "proxypass") {
		t.Fatalf("POST /api/lines status=%d body=%s", code, raw)
	}
	code, linesRaw := doJSON(http.MethodGet, "/api/lines", nil)
	if code != http.StatusOK || strings.Contains(string(linesRaw), "proxypass") || !strings.Contains(string(linesRaw), `"has_password":true`) {
		t.Fatalf("GET /api/lines masking check failed: status=%d body=%s", code, linesRaw)
	}

	// Test proxy connectivity with empty password & matching address+username (reuses saved global password).
	code, raw = doJSON(http.MethodPost, "/api/proxy/test", map[string]any{
		"scope":       "global",
		"address":     s5Addr,
		"username":    "proxyuser",
		"remote_dns":  dnsAddr,
		"ip_family":   "prefer_ipv4",
		"target_host": "epdg.epc.mnc220.mcc302.pub.3gppnetwork.org",
	})
	if code != http.StatusOK {
		t.Fatalf("POST /api/proxy/test global status=%d body=%s", code, raw)
	}
	var diag socks5.DiagnosticResult
	if err := json.Unmarshal(raw, &diag); err != nil {
		t.Fatal(err)
	}
	if !diag.OK || !diag.TCPOK || !diag.UDPAssociateOK || !diag.UDPRoundtripOK {
		t.Fatalf("expected full OK proxy diagnostic, got %+v", diag)
	}

	// Test anti-exfiltration: changing address to a different host with blank password must NOT reuse saved password.
	otherAddr, otherDNS, stopOther := startAPIMockSOCKS5(t, "proxyuser", "proxypass", "epdg.epc.mnc220.mcc302.pub.3gppnetwork.org", net.ParseIP("198.51.100.20").To4())
	defer stopOther()
	code, raw = doJSON(http.MethodPost, "/api/proxy/test", map[string]any{
		"scope":       "global",
		"address":     otherAddr,
		"username":    "proxyuser",
		"remote_dns":  otherDNS,
		"ip_family":   "prefer_ipv4",
		"target_host": "epdg.epc.mnc220.mcc302.pub.3gppnetwork.org",
	})
	if code != http.StatusOK {
		t.Fatalf("POST /api/proxy/test otherAddr status=%d body=%s", code, raw)
	}
	var exfilDiag socks5.DiagnosticResult
	_ = json.Unmarshal(raw, &exfilDiag)
	if exfilDiag.OK || exfilDiag.TCPOK {
		t.Fatalf("saved password was sent to a different proxy address! diag=%+v", exfilDiag)
	}

	// Per-line test endpoint with empty password & matching address+username also succeeds.
	code, raw = doJSON(http.MethodPost, "/api/proxy/test", map[string]any{
		"scope":       "line",
		"line_id":     "1",
		"address":     s5Addr,
		"username":    "proxyuser",
		"remote_dns":  dnsAddr,
		"ip_family":   "prefer_ipv4",
		"target_host": "epdg.epc.mnc220.mcc302.pub.3gppnetwork.org",
	})
	if code != http.StatusOK {
		t.Fatalf("POST /api/proxy/test line status=%d body=%s", code, raw)
	}
	var lineDiag socks5.DiagnosticResult
	_ = json.Unmarshal(raw, &lineDiag)
	if !lineDiag.OK || !lineDiag.UDPRoundtripOK {
		t.Fatalf("expected OK line proxy diagnostic, got %+v", lineDiag)
	}
}

func startAPIMockSOCKS5(t *testing.T, wantUser, wantPass, wantHost string, replyIP4 net.IP) (s5Addr, dnsAddr string, stopFn func()) {
	t.Helper()
	udpDNS, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	dnsPort := udpDNS.LocalAddr().(*net.UDPAddr).Port
	dnsAddr = net.JoinHostPort("127.0.0.1", strconv.Itoa(dnsPort))
	tcpDNS, err := net.Listen("tcp4", dnsAddr)
	if err != nil {
		_ = udpDNS.Close()
		t.Fatalf("could not bind TCP DNS on port %d: %v", dnsPort, err)
	}

	buildReply := func(q []byte) []byte {
		if len(q) < 12 {
			return nil
		}
		off := 12
		var labels []string
		for off < len(q) && q[off] != 0 {
			l := int(q[off])
			off++
			labels = append(labels, string(q[off:off+l]))
			off += l
		}
		qEnd := off + 5
		qtype := binary.BigEndian.Uint16(q[off+1 : off+3])
		host := strings.ToLower(strings.Join(labels, "."))
		var out bytes.Buffer
		out.Write(q[0:2])
		if host == strings.ToLower(wantHost) && qtype == 1 {
			out.Write([]byte{0x81, 0x80, 0, 1, 0, 1, 0, 0, 0, 0})
			out.Write(q[12:qEnd])
			out.Write([]byte{0xC0, 0x0C, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4})
			out.Write(replyIP4)
		} else {
			out.Write([]byte{0x81, 0x80, 0, 1, 0, 0, 0, 0, 0, 0})
			out.Write(q[12:qEnd])
		}
		return out.Bytes()
	}

	go func() {
		buf := make([]byte, 2048)
		for {
			n, ra, err := udpDNS.ReadFromUDP(buf)
			if err != nil {
				return
			}
			_, _ = udpDNS.WriteToUDP(buildReply(buf[:n]), ra)
		}
	}()
	go func() {
		for {
			c, err := tcpDNS.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				var lb [2]byte
				for {
					if _, err := io.ReadFull(conn, lb[:]); err != nil {
						return
					}
					q := make([]byte, int(binary.BigEndian.Uint16(lb[:])))
					if _, err := io.ReadFull(conn, q); err != nil {
						return
					}
					resp := buildReply(q)
					var out bytes.Buffer
					var fl [2]byte
					binary.BigEndian.PutUint16(fl[:], uint16(len(resp)))
					out.Write(fl[:])
					out.Write(resp)
					_, _ = conn.Write(out.Bytes())
				}
			}(c)
		}
	}()

	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		_ = udpDNS.Close()
		_ = tcpDNS.Close()
		t.Fatal(err)
	}
	s5Addr = ln.Addr().String()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				var h [2]byte
				if _, err := io.ReadFull(conn, h[:]); err != nil || h[0] != 5 {
					return
				}
				ms := make([]byte, int(h[1]))
				if _, err := io.ReadFull(conn, ms); err != nil {
					return
				}
				hasUP := false
				for _, m := range ms {
					if m == 2 {
						hasUP = true
					}
				}
				if !hasUP {
					_, _ = conn.Write([]byte{5, 0xFF})
					return
				}
				_, _ = conn.Write([]byte{5, 2})
				var uh [2]byte
				if _, err := io.ReadFull(conn, uh[:]); err != nil {
					return
				}
				ub := make([]byte, int(uh[1]))
				_, _ = io.ReadFull(conn, ub)
				var pl [1]byte
				_, _ = io.ReadFull(conn, pl[:])
				pb := make([]byte, int(pl[0]))
				_, _ = io.ReadFull(conn, pb)
				if string(ub) != wantUser || string(pb) != wantPass {
					_, _ = conn.Write([]byte{1, 1})
					return
				}
				_, _ = conn.Write([]byte{1, 0})

				var req [4]byte
				if _, err := io.ReadFull(conn, req[:]); err != nil {
					return
				}
				var host string
				switch req[3] {
				case 1:
					var b4 [4]byte
					_, _ = io.ReadFull(conn, b4[:])
					host = net.IP(b4[:]).String()
				case 4:
					var b16 [16]byte
					_, _ = io.ReadFull(conn, b16[:])
					host = net.IP(b16[:]).String()
				case 3:
					var l [1]byte
					_, _ = io.ReadFull(conn, l[:])
					db := make([]byte, int(l[0]))
					_, _ = io.ReadFull(conn, db)
					host = string(db)
				}
				var portB [2]byte
				_, _ = io.ReadFull(conn, portB[:])
				port := int(binary.BigEndian.Uint16(portB[:]))

				if req[1] == 1 {
					tgt, err := net.DialTimeout("tcp", net.JoinHostPort(host, strconv.Itoa(port)), 2*time.Second)
					if err != nil {
						_, _ = conn.Write([]byte{5, 5, 0, 1, 0, 0, 0, 0, 0, 0})
						return
					}
					defer tgt.Close()
					_, _ = conn.Write([]byte{5, 0, 0, 1, 127, 0, 0, 1, 0, 0})
					done := make(chan struct{})
					go func() {
						_, _ = io.Copy(tgt, conn)
						close(done)
					}()
					_, _ = io.Copy(conn, tgt)
					<-done
					return
				}
				if req[1] == 3 {
					relay, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 0})
					if err != nil {
						return
					}
					defer relay.Close()
					rp := relay.LocalAddr().(*net.UDPAddr).Port
					_, _ = conn.Write([]byte{5, 0, 0, 1, 127, 0, 0, 1, byte(rp >> 8), byte(rp)})
					go func() {
						buf := make([]byte, 4096)
						for {
							n, from, err := relay.ReadFromUDP(buf)
							if err != nil {
								return
							}
							if n < 10 || buf[3] != 1 {
								continue
							}
							dst := &net.UDPAddr{IP: net.IP(append([]byte(nil), buf[4:8]...)), Port: int(binary.BigEndian.Uint16(buf[8:10]))}
							uc, err := net.DialUDP("udp4", nil, dst)
							if err != nil {
								continue
							}
							_ = uc.SetDeadline(time.Now().Add(2 * time.Second))
							_, _ = uc.Write(buf[10:n])
							rb := make([]byte, 2048)
							rn, err := uc.Read(rb)
							_ = uc.Close()
							if err == nil {
								var wrap bytes.Buffer
								wrap.Write([]byte{0, 0, 0, 1})
								wrap.Write(dst.IP.To4())
								wrap.Write([]byte{byte(dst.Port >> 8), byte(dst.Port)})
								wrap.Write(rb[:rn])
								_, _ = relay.WriteToUDP(wrap.Bytes(), from)
							}
						}
					}()
					var sink [16]byte
					for {
						if _, err := conn.Read(sink[:]); err != nil {
							return
						}
					}
				}
			}(c)
		}
	}()

	stopFn = func() {
		_ = ln.Close()
		_ = tcpDNS.Close()
		_ = udpDNS.Close()
	}
	return s5Addr, dnsAddr, stopFn
}
