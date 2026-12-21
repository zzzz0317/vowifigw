package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/zzzz0317/vowifigw/internal/config"
	"github.com/zzzz0317/vowifigw/internal/epdg"
	halmgr "github.com/zzzz0317/vowifigw/internal/hal/manager"
	"github.com/zzzz0317/vowifigw/internal/logging"
)

// runTunnelTestCLI runs an isolated live single-SIM SWu ePDG IKEv2/EAP-AKA attach test directly against the carrier!
// Usage: ./bin/vowifigw tunnel-test [--imei <15-digit-imei>] [--pin 1234] [--epdg ...] [--cp auto] [--duration 25s]
func runTunnelTestCLI(args []string) int {
	fs := flag.NewFlagSet("tunnel-test", flag.ExitOnError)
	driver := fs.String("driver", "ccid", "smartcard driver: ccid | pcsc | auto")
	readerID := fs.String("reader", "", "specific reader_id (empty = first reader with a present SIM)")
	pin := fs.String("pin", "", "SIM CHV1 PIN if enabled")
	imei := fs.String("imei", "", "15-digit IMEI for 3GPP DEVICE_IDENTITY (empty = random)")
	epdgHost := fs.String("epdg", "", "optional custom ePDG FQDN or IP (empty = auto-derive from SIM MCC/MNC)")
	apn := fs.String("apn", "ims", "APN name")
	idrMode := fs.String("idr-mode", "apn", "IDr format: apn | fqdn")
	cpMode := fs.String("cp", "auto", "CP address family: auto | v6 | v4 | dual")
	socks5Addr := fs.String("socks5", "", "optional SOCKS5 proxy address (host:port or socks5:// URL)")
	socks5User := fs.String("socks5-user", "", "optional SOCKS5 username")
	socks5Pass := fs.String("socks5-pass", "", "optional SOCKS5 password")
	socks5IPFamily := fs.String("socks5-ip-family", "prefer_ipv4", "SOCKS5 outer IP family: prefer_ipv4 | prefer_ipv6 | ipv4_only | ipv6_only")
	duration := fs.Duration("duration", 20*time.Second, "how long to hold tunnel open before graceful IKE DELETE")
	apduTrace := fs.Bool("apdu-trace", false, "enable APDU hex debug logs")
	_ = fs.Parse(args)

	lvl := "info"
	if *apduTrace {
		lvl = "debug"
	}
	logHub := logging.NewHub(lvl, 500, os.Stdout)
	log := logHub.WithModule("cli.tunnel")

	halCfg := config.Default().HAL
	halCfg.Driver = *driver
	backend, err := halmgr.NewBackendFromConfig(halCfg, *apduTrace, logHub.WithModule("hal.driver"))
	if err != nil {
		fmt.Fprintf(os.Stderr, "HAL init failed: %v\n", err)
		return 1
	}
	hm := halmgr.New(backend, logHub.WithModule("hal.manager"), time.Second, 2)
	defer hm.Close()

	ctx, cancel := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer cancel()

	cards, err := hm.ScanOnce(ctx)
	if err != nil {
		fmt.Fprintf(os.Stderr, "reader scan failed: %v\n", err)
		return 1
	}

	var chosenIdx = -1
	for i, c := range cards {
		if !c.Present {
			continue
		}
		if *readerID != "" && c.ReaderID != *readerID {
			continue
		}
		chosenIdx = i
		break
	}
	if chosenIdx < 0 {
		fmt.Fprintln(os.Stderr, "no present SIM card found in any connected reader")
		return 1
	}

	card := cards[chosenIdx]
	if card.IMSI == "" && *pin != "" {
		probed, perr := hm.ProbeWithPIN(ctx, card.ReaderID, *pin)
		if perr != nil {
			fmt.Fprintf(os.Stderr, "PIN probe failed: %v\n", perr)
			return 1
		}
		card = probed
	}
	if card.IMSI == "" {
		fmt.Fprintf(os.Stderr, "could not read IMSI from SIM (ICCID=%s, PIN required? error=%s)\n", card.ICCID, card.Error)
		return 1
	}

	imeiVal := *imei
	uaVal := ""
	if config.DigitsOnly(imeiVal) == "" {
		prof := config.GenerateRandomDeviceProfile()
		imeiVal = prof.IMEI
		uaVal = prof.UserAgent
	}

	line := config.LineConfig{
		ID:           "cli-1",
		Name:         "CLI-Test",
		Enabled:      true,
		ICCID:        card.ICCID,
		IMSI:         card.IMSI,
		MCC:          card.MCC,
		MNC:          card.MNC,
		USBPortPath:  card.USBPortPath,
		PIN:          *pin,
		IMEI:         imeiVal,
		UserAgent:    uaVal,
		SMSC:         card.SMSC,
		EPDGOverride: *epdgHost,
		APN:          *apn,
		IDrMode:      *idrMode,
		CPMode:       *cpMode,
	}
	if strings.TrimSpace(*socks5Addr) != "" {
		line.ProxyMode = "custom"
		line.SOCKS5 = config.SOCKS5Config{
			Enabled:  true,
			Address:  *socks5Addr,
			Username: *socks5User,
			Password: *socks5Pass,
			IPFamily: *socks5IPFamily,
		}
	}
	config.NormalizeLine(&line)

	log.Info("probed physical SIM card without pcscd — starting SWu ePDG attach",
		"slot", card.ReaderID,
		"iccid", line.ICCID,
		"imsi", line.IMSI,
		"imei", line.IMEI,
		"epdg", line.EPDGFQDN(),
		"nai", line.EAPNAI(),
	)

	auth := hm.NewAuthenticator(line.IMSI, line.ICCID, line.USBPortPath, line.PIN)
	tun := epdg.NewTunnel(epdg.TunnelOptions{
		Line:   line,
		Global: config.Default().EPDG,
		Auth:   auth,
		Logger: logHub.ForLine("epdg.tunnel", line.ID, line.USBPortPath, line.ICCID, line.IMSI),
		OnState: func(st epdg.StatusSnapshot) {
			if st.State == epdg.StateConnected {
				log.Info("ePDG TUNNEL UP!",
					"cp_mode", st.CPModeUsed,
					"inner_v4", st.InnerIPv4,
					"inner_v6", st.InnerIPv6,
					"pcscf", st.PCSCF,
					"dns", st.DNS,
				)
			}
		},
	})

	errCh := make(chan error, 1)
	go func() {
		errCh <- tun.EstablishAndServe(ctx)
	}()

	timer := time.NewTimer(*duration)
	defer timer.Stop()

	select {
	case <-ctx.Done():
		log.Info("interrupted — sending graceful IKEv2 DELETE...")
		_ = tun.Close()
		return 0
	case <-timer.C:
		st := tun.Status()
		log.Info("duration elapsed — sending graceful IKEv2 DELETE...", "final_state", string(st.State))
		_ = tun.Close()
		if st.State == epdg.StateConnected {
			return 0
		}
		return 1
	case err := <-errCh:
		_ = tun.Close()
		if err != nil {
			log.Error("ePDG attach exited", "err", err.Error(), "reason_code", tun.Status().ReasonCode, "reason", tun.Status().ReasonText)
			return 1
		}
		return 0
	}
}
