package notify

import (
	"encoding/binary"
	"encoding/json"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"sync/atomic"
	"testing"
	"time"

	"github.com/zzzz0317/vowifigw/internal/config"
)

func TestTelegramSendURL(t *testing.T) {
	got, err := telegramSendURL("", "123456:secret")
	if err != nil {
		t.Fatal(err)
	}
	if got != "https://api.telegram.org/bot123456:secret/sendMessage" {
		t.Fatalf("default Telegram URL = %q", got)
	}
	got, err = telegramSendURL("https://telegram.example.com/custom/", "123456:secret")
	if err != nil {
		t.Fatal(err)
	}
	if got != "https://telegram.example.com/custom/bot123456:secret/sendMessage" {
		t.Fatalf("custom Telegram URL = %q", got)
	}
	if _, err := telegramSendURL("ftp://invalid.example.com", "123456:secret"); err == nil {
		t.Fatal("invalid Telegram API URL accepted")
	}
	redacted := redactTelegramSecret(`Post "https://api.telegram.org/bot123456:secret/sendMessage": failed`, "123456:secret")
	if redacted != `Post "https://api.telegram.org/bot[redacted]/sendMessage": failed` {
		t.Fatalf("telegram error was not redacted: %q", redacted)
	}
}

func TestTelegramUsesItsOwnSOCKS5Proxy(t *testing.T) {
	requestCh := make(chan *http.Request, 1)
	bodyCh := make(chan map[string]any, 1)
	api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requestCh <- r
		var body map[string]any
		_ = json.NewDecoder(r.Body).Decode(&body)
		bodyCh <- body
		w.WriteHeader(http.StatusOK)
	}))
	defer api.Close()

	proxyAddr, hits, closeProxy := startTelegramTestSOCKS5(t)
	defer closeProxy()

	d := &Dispatcher{
		client: &http.Client{Timeout: 2 * time.Second},
		logger: slog.New(slog.NewTextHandler(io.Discard, nil)),
	}
	tg := config.TelegramConfig{
		Enabled:  true,
		BotToken: "123456:secret",
		ChatID:   "12345",
		APIURL:   api.URL + "/custom",
		Proxy: config.SOCKS5Config{
			Enabled:  true,
			Address:  proxyAddr,
			IPFamily: "prefer_ipv4",
		},
	}
	d.postTelegram(tg, "hello telegram")

	if hits.Load() == 0 {
		t.Fatal("Telegram request did not use the configured SOCKS5 proxy")
	}
	select {
	case req := <-requestCh:
		if req.URL.Path != "/custom/bot123456:secret/sendMessage" {
			t.Fatalf("Telegram API path = %q", req.URL.Path)
		}
		body := <-bodyCh
		if body["chat_id"] != "12345" || body["text"] != "hello telegram" {
			t.Fatalf("unexpected Telegram body: %#v", body)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Telegram API request was not received")
	}
}

func startTelegramTestSOCKS5(t *testing.T) (string, *atomic.Int64, func()) {
	t.Helper()
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen mock SOCKS5: %v", err)
	}
	var hits atomic.Int64
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				var greeting [2]byte
				if _, err := io.ReadFull(c, greeting[:]); err != nil || greeting[0] != 5 {
					return
				}
				methods := make([]byte, int(greeting[1]))
				if _, err := io.ReadFull(c, methods); err != nil {
					return
				}
				if _, err := c.Write([]byte{5, 0}); err != nil {
					return
				}
				var req [4]byte
				if _, err := io.ReadFull(c, req[:]); err != nil || req[0] != 5 || req[1] != 1 {
					return
				}
				host, err := readSOCKS5Host(c, req[3])
				if err != nil {
					return
				}
				var portBuf [2]byte
				if _, err := io.ReadFull(c, portBuf[:]); err != nil {
					return
				}
				target, err := net.DialTimeout("tcp", net.JoinHostPort(host, strconv.Itoa(int(binary.BigEndian.Uint16(portBuf[:])))), 2*time.Second)
				if err != nil {
					return
				}
				defer target.Close()
				hits.Add(1)
				if _, err := c.Write([]byte{5, 0, 0, 1, 0, 0, 0, 0, 0, 0}); err != nil {
					return
				}
				done := make(chan struct{}, 2)
				go func() {
					_, _ = io.Copy(target, c)
					done <- struct{}{}
				}()
				go func() {
					_, _ = io.Copy(c, target)
					done <- struct{}{}
				}()
				<-done
			}(conn)
		}
	}()
	return ln.Addr().String(), &hits, func() { _ = ln.Close() }
}

func readSOCKS5Host(r io.Reader, atyp byte) (string, error) {
	switch atyp {
	case 1:
		var ip [4]byte
		if _, err := io.ReadFull(r, ip[:]); err != nil {
			return "", err
		}
		return net.IP(ip[:]).String(), nil
	case 3:
		var n [1]byte
		if _, err := io.ReadFull(r, n[:]); err != nil {
			return "", err
		}
		host := make([]byte, int(n[0]))
		if _, err := io.ReadFull(r, host); err != nil {
			return "", err
		}
		return string(host), nil
	case 4:
		var ip [16]byte
		if _, err := io.ReadFull(r, ip[:]); err != nil {
			return "", err
		}
		return net.IP(ip[:]).String(), nil
	default:
		return "", io.ErrUnexpectedEOF
	}
}
