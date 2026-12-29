package main

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/zzzz0317/vowifigw/internal/api"
	"github.com/zzzz0317/vowifigw/internal/auth"
	"github.com/zzzz0317/vowifigw/internal/config"
	"github.com/zzzz0317/vowifigw/internal/epdg"
	"github.com/zzzz0317/vowifigw/internal/hal/esim"
	halmgr "github.com/zzzz0317/vowifigw/internal/hal/manager"
	"github.com/zzzz0317/vowifigw/internal/ims"
	"github.com/zzzz0317/vowifigw/internal/ims/ua"
	"github.com/zzzz0317/vowifigw/internal/logging"
	"github.com/zzzz0317/vowifigw/internal/notify"
	"github.com/zzzz0317/vowifigw/internal/sipserver"
	"github.com/zzzz0317/vowifigw/internal/sms"
	"github.com/zzzz0317/vowifigw/internal/store"
	"github.com/zzzz0317/vowifigw/internal/supervisor"
)

func main() {
	if len(os.Args) > 1 {
		switch os.Args[1] {
		case "readers":
			os.Exit(runReadersCLI(os.Args[2:]))
		case "tunnel-test":
			os.Exit(runTunnelTestCLI(os.Args[2:]))
		case "ims-test":
			os.Exit(runIMSTestCLI(os.Args[2:]))
		case "version":
			fmt.Println("vowifigw (Ubuntu 26.04 Pure-Userspace VoWiFi + IMS SIP/SMS/Voice Engine)")
			return
		}
	}

	cfgPath := flag.String("config", "./data/config.yaml", "path to configuration YAML file")
	flag.Parse()

	cfgMgr, err := config.LoadOrInit(*cfgPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "fatal: load config: %v\n", err)
		os.Exit(1)
	}
	snap := cfgMgr.Snapshot()

	logHub := logging.NewHub(snap.Logging.Level, snap.Logging.RingBufferSize, os.Stdout)
	rootLog := logHub.WithModule("main")
	rootLog.Info("starting VoWiFiGW",
		slog.String("listen", snap.Server.Listen),
		slog.String("hal_driver", snap.HAL.Driver),
		slog.String("data_dir", snap.Server.DataDir),
	)

	authMgr, err := configureAdminAuth(cfgMgr, rootLog)
	if err != nil {
		rootLog.Error("failed to configure management authentication", slog.String("err", err.Error()))
		os.Exit(1)
	}

	var tlsCfg *tls.Config
	if snap.Server.TLS.Enabled {
		tlsCfg, err = api.EnsureTLSConfig(snap.Server)
		if err != nil {
			rootLog.Error("failed to initialize TLS certificate", slog.String("err", err.Error()))
			os.Exit(1)
		}
	}

	dbPath := filepath.Join(snap.Server.DataDir, "vowifi.sqlite")
	db, err := store.Open(dbPath)
	if err != nil {
		rootLog.Error("failed to open SQLite WAL database", slog.String("err", err.Error()))
		os.Exit(1)
	}
	defer db.Close()

	backend, err := halmgr.NewBackendFromConfig(snap.HAL, snap.Logging.APDUTrace, logHub.WithModule("hal.driver"))
	if err != nil {
		rootLog.Error("failed to initialize smartcard HAL backend", slog.String("err", err.Error()))
		os.Exit(1)
	}
	hm := halmgr.New(backend, logHub.WithModule("hal.manager"), snap.HAL.HotplugPollInterval, snap.HAL.MinPINRetries)
	defer hm.Close()

	appCtx, appCancel := context.WithCancel(context.Background())
	defer appCancel()
	go hm.Run(appCtx)

	pushDisp := notify.NewDispatcher(cfgMgr, logHub.WithModule("notify.push"))
	esimSvc := esim.NewService(cfgMgr, hm, logHub.WithModule("hal.esim"))

	var apiSrv *api.Server

	smsEng := sms.NewEngine(db, logHub.WithModule("sms.engine"), func(lineID string, rec store.MessageRecord) {
		if apiSrv != nil {
			apiSrv.BroadcastJSON(map[string]any{
				"type":    "sms",
				"line_id": lineID,
				"message": rec,
			})
		}
		if rec.Direction == "in" && rec.Status == "received" {
			if l, ok := cfgMgr.GetLine(lineID); ok {
				pushDisp.NotifyIncomingSMS(l, rec.Peer, rec.Body)
			}
		}
	})
	smsEng.SetOnAPIFailure(func(line config.LineConfig, to, body, reason string) {
		pushDisp.NotifyAPISMSFailure(notify.APISMSFailureAlert{
			Line:   &line,
			IMSI:   line.IMSI,
			To:     to,
			Body:   body,
			Reason: reason,
		})
	})

	sipSrv := sipserver.NewServer(cfgMgr, db, logHub.WithModule("sip.local"), func(callRec store.CallRecord) {
		if apiSrv != nil {
			apiSrv.BroadcastJSON(map[string]any{
				"type": "call",
				"call": callRec,
			})
		}
		if callRec.Direction == "in" && callRec.Status == "ringing" {
			if l, ok := cfgMgr.GetLine(callRec.LineID); ok {
				pushDisp.NotifyIncomingCall(l, callRec.Peer)
			}
		}
	})
	sipSrv.SetTLSConfig(tlsCfg)
	_ = sipSrv.Start()
	defer sipSrv.Close()

	imsCoord := ims.NewCoordinator(cfgMgr, logHub, smsEng, sipSrv, pushDisp)
	sup := supervisor.NewManager(appCtx, cfgMgr, hm, logHub, imsCoord)
	pushDisp.SetContext(appCtx)
	pushDisp.NotifyStartup(20 * time.Second)
	sup.OnLineStatus(pushDisp.ObserveLineStatus)
	go pushDisp.RunAlertMonitor(appCtx)

	apiSrv = api.NewServer(cfgMgr, hm, sup, imsCoord, sipSrv, esimSvc, db, logHub, authMgr)
	apiSrv.SetNotifier(pushDisp)
	initScanCtx, initScanCancel := context.WithTimeout(appCtx, 8*time.Second)
	hm.WaitInitialScan(initScanCtx)
	initScanCancel()
	sup.StartAllEnabled()

	httpSrv := &http.Server{
		Addr:              snap.Server.Listen,
		Handler:           apiSrv.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
	}

	if tlsCfg != nil {
		httpSrv.TLSConfig = tlsCfg
	}

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)

	go func() {
		var serveErr error
		if snap.Server.TLS.Enabled {
			rootLog.Info("HTTPS management server listening", slog.String("url", "https://"+snap.Server.Listen))
			serveErr = httpSrv.ListenAndServeTLS("", "")
		} else {
			rootLog.Info("HTTP management server listening", slog.String("url", "http://"+snap.Server.Listen))
			serveErr = httpSrv.ListenAndServe()
		}
		if serveErr != nil && !errors.Is(serveErr, http.ErrServerClosed) {
			rootLog.Error("HTTP server stopped unexpectedly", slog.String("err", serveErr.Error()))
			os.Exit(1)
		}
	}()

	sig := <-sigCh
	rootLog.Info("received shutdown signal — draining IMS registrations & ePDG IKE SAs gracefully...", slog.String("signal", sig.String()))

	appCancel()
	sup.ShutdownAll()

	shutCtx, shutCancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer shutCancel()
	_ = httpSrv.Shutdown(shutCtx)
	rootLog.Info("graceful shutdown complete")
}

// configureAdminAuth resolves the management password from explicit
// environment overrides or the persisted config. When no credential exists at
// all, it generates a high-entropy bootstrap password once, persists only its
// password hash, and prints the one-time password to stderr.
func configureAdminAuth(cfgMgr *config.Manager, logger *slog.Logger) (*auth.Manager, error) {
	ac := cfgMgr.Snapshot().Server.Auth
	username := strings.TrimSpace(ac.Username)
	if username == "" {
		username = "admin"
	}

	hash := strings.TrimSpace(ac.PasswordHash)
	source := "config"
	generatedPassword := ""

	// Read explicit credential overrides once and remove them from the process
	// environment so secrets are not inherited by lpac or other subprocesses.
	envHash := strings.TrimSpace(os.Getenv("VOWIFIGW_ADMIN_PASSWORD_HASH"))
	envPassword := os.Getenv("VOWIFIGW_ADMIN_PASSWORD")
	envUsername := strings.TrimSpace(os.Getenv("VOWIFIGW_ADMIN_USERNAME"))
	_ = os.Unsetenv("VOWIFIGW_ADMIN_PASSWORD_HASH")
	_ = os.Unsetenv("VOWIFIGW_ADMIN_PASSWORD")

	if envHash != "" {
		hash = envHash
		source = "VOWIFIGW_ADMIN_PASSWORD_HASH"
	} else if envPassword != "" {
		if err := auth.ValidatePassword(envPassword); err != nil {
			return nil, fmt.Errorf("VOWIFIGW_ADMIN_PASSWORD: %w", err)
		}
		derived, err := auth.HashPassword(envPassword)
		if err != nil {
			return nil, err
		}
		hash = derived
		source = "VOWIFIGW_ADMIN_PASSWORD"
	}

	if hash == "" {
		password, err := auth.GeneratePassword()
		if err != nil {
			return nil, err
		}
		derived, err := auth.HashPassword(password)
		if err != nil {
			return nil, err
		}
		hash = derived
		source = "generated"
		generatedPassword = password

		cfgMgr.UpdateGlobal(func(c *config.Config) {
			c.Server.Auth.Username = username
			c.Server.Auth.PasswordHash = derived
		})
		if err := cfgMgr.Save(); err != nil {
			return nil, fmt.Errorf("persist generated management password hash: %w", err)
		}
	}

	manager, err := auth.NewManager(username, hash, ac.SessionTTL)
	if err != nil {
		return nil, fmt.Errorf("invalid management password hash: %w", err)
	}
	if envHash != "" || envPassword != "" || envUsername != "" {
		manager.SetExternallyManaged(true)
	}
	if logger != nil {
		logger.Info("management authentication enabled",
			slog.String("username", username),
			slog.String("credential_source", source),
		)
	}

	if generatedPassword != "" {
		fmt.Fprintf(os.Stderr, "\n"+
			"============================================================\n"+
			"  VoWiFiGW initial management credentials (shown once)\n"+
			"  Username: %s\n"+
			"  Password: %s\n"+
			"  Override with VOWIFIGW_ADMIN_PASSWORD or configure\n"+
			"  server.auth.password_hash in the YAML config.\n"+
			"============================================================\n\n",
			username, generatedPassword)
	}
	return manager, nil
}

// runReadersCLI provides an instant zero-pcscd reader & SIM diagnostic CLI (`vowifigw readers --driver ccid`).
func runReadersCLI(args []string) int {
	fs := flag.NewFlagSet("readers", flag.ExitOnError)
	driver := fs.String("driver", "auto", "smartcard HAL driver: auto | ccid | pcsc")
	pin := fs.String("pin", "", "optional SIM PIN to verify when probing")
	trace := fs.Bool("apdu-trace", false, "print raw APDU hex exchanges")
	_ = fs.Parse(args)

	logHub := logging.NewHub("info", 200, os.Stderr)
	if *trace {
		logHub.SetLevel("debug")
	}
	halCfg := config.Default().HAL
	halCfg.Driver = *driver

	backend, err := halmgr.NewBackendFromConfig(halCfg, *trace, logHub.WithModule("hal.cli"))
	if err != nil {
		fmt.Fprintf(os.Stderr, "HAL init error: %v\n", err)
		return 1
	}
	hm := halmgr.New(backend, logHub.WithModule("hal.cli"), time.Second, 2)
	defer hm.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	cards, err := hm.ScanOnce(ctx)
	if err != nil {
		fmt.Fprintf(os.Stderr, "scan error: %v\n", err)
		return 1
	}
	if *pin != "" {
		for i, c := range cards {
			if c.Present {
				if updated, perr := hm.ProbeWithPIN(ctx, c.ReaderID, *pin); perr == nil {
					cards[i] = updated
				}
			}
		}
	}

	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	_ = enc.Encode(map[string]any{
		"driver": backend.Name(),
		"count":  len(cards),
		"cards":  cards,
	})
	return 0
}

// runIMSTestCLI tests end-to-end live carrier ePDG attach + SIP sec-agree IPsec + IMS-AKA REGISTER 200 OK (+ optional SMS listen/send)!
func runIMSTestCLI(args []string) int {
	fs := flag.NewFlagSet("ims-test", flag.ExitOnError)
	driver := fs.String("driver", "auto", "smartcard driver: auto | ccid | pcsc")
	pin := fs.String("pin", "", "SIM CHV1 PIN if enabled")
	imei := fs.String("imei", "", "15-digit IMEI (empty = random)")
	uaFlag := fs.String("ua", "", "IMS SIP User-Agent (empty = match random IMEI or global default)")
	socks5Addr := fs.String("socks5", "", "optional SOCKS5 proxy address (host:port or socks5:// URL)")
	socks5User := fs.String("socks5-user", "", "optional SOCKS5 username")
	socks5Pass := fs.String("socks5-pass", "", "optional SOCKS5 password")
	socks5IPFamily := fs.String("socks5-ip-family", "prefer_ipv4", "SOCKS5 outer IP family: prefer_ipv4 | prefer_ipv6 | ipv4_only | ipv6_only")
	duration := fs.Duration("duration", 20*time.Second, "hold duration after IMS registration")
	smsTo := fs.String("send-sms-to", "", "optional E.164 recipient to send a test MO SMS once registered")
	smsBody := fs.String("send-sms-body", "Hello from VoWiFiGW!", "test MO SMS body")
	_ = fs.Parse(args)

	logHub := logging.NewHub("info", 500, os.Stdout)
	log := logHub.WithModule("cli.ims")

	halCfg := config.Default().HAL
	halCfg.Driver = *driver
	backend, err := halmgr.NewBackendFromConfig(halCfg, false, logHub.WithModule("hal.driver"))
	if err != nil {
		fmt.Fprintf(os.Stderr, "HAL init failed: %v\n", err)
		return 1
	}
	hm := halmgr.New(backend, logHub.WithModule("hal.manager"), time.Second, 2)
	defer hm.Close()

	ctx, cancel := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer cancel()

	cards, err := hm.ScanOnce(ctx)
	if err != nil || len(cards) == 0 || !cards[0].Present {
		fmt.Fprintln(os.Stderr, "no present SIM card found")
		return 1
	}
	card := cards[0]
	if card.IMSI == "" && *pin != "" {
		card, _ = hm.ProbeWithPIN(ctx, card.ReaderID, *pin)
	}
	if card.IMSI == "" {
		fmt.Fprintln(os.Stderr, "could not read SIM IMSI")
		return 1
	}

	imeiVal := *imei
	uaVal := strings.TrimSpace(*uaFlag)
	if config.DigitsOnly(imeiVal) == "" {
		prof := config.GenerateRandomDeviceProfile()
		imeiVal = prof.IMEI
		if uaVal == "" {
			uaVal = prof.UserAgent
		}
	}

	line := config.LineConfig{
		ID:          "ims-cli",
		Name:        "IMS-Test",
		Enabled:     true,
		ICCID:       card.ICCID,
		IMSI:        card.IMSI,
		MCC:         card.MCC,
		MNC:         card.MNC,
		USBPortPath: card.USBPortPath,
		PIN:         *pin,
		IMEI:        imeiVal,
		UserAgent:   uaVal,
		SMSC:        card.SMSC,
		CPMode:      "auto",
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
	effectiveUA := config.ResolveUserAgent(line.UserAgent, config.Default().SIP.DefaultUserAgent)
	log.Info("starting IMS CLI test",
		"imsi", line.IMSI,
		"imei", line.IMEI,
		"user_agent", effectiveUA,
	)

	db, _ := store.Open(":memory:")
	defer db.Close()
	smsEng := sms.NewEngine(db, logHub.WithModule("sms.cli"), func(_ string, rec store.MessageRecord) {
		log.Info("SMS EVENT", "direction", rec.Direction, "peer", rec.Peer, "status", rec.Status, "parts", rec.PartsTotal, "body", rec.Body, "error", rec.Error)
	})

	auth := hm.NewAuthenticator(line.IMSI, line.ICCID, line.USBPortPath, line.PIN)
	regOK := make(chan *ua.Client, 1)

	var tun *epdg.Tunnel
	tun = epdg.NewTunnel(epdg.TunnelOptions{
		Line:   line,
		Global: config.Default().EPDG,
		Auth:   auth,
		Logger: logHub.ForLine("epdg.tunnel", line.ID, line.USBPortPath, line.ICCID, line.IMSI),
		OnState: func(st epdg.StatusSnapshot) {
			if st.State == epdg.StateConnected {
				go func() {
					var imsCli *ua.Client
					var uerr error
					imsCli, uerr = ua.NewClient(ua.Options{
						Line:      line,
						UserAgent: effectiveUA,
						VNIC:      tun.VirtualNIC(),
						PCSCFs:    st.PCSCF,
						Auth:      auth,
						Logger:    logHub.ForLine("ims.ua", line.ID, line.USBPortPath, line.ICCID, line.IMSI),
						OnRegistered: func(msisdn string) {
							log.Info("CARRIER IMS REGISTERED!", "msisdn", msisdn)
							select {
							case regOK <- imsCli:
							default:
							}
						},
						OnRequest: func(req *ua.Message, replyFn func(*ua.Message) error) {
							if req.Method == "MESSAGE" {
								smsEng.HandleInboundSIPMessage(ctx, line, imsCli, req, replyFn)
							} else {
								log.Info("inbound IMS SIP request", "method", req.Method, "from", req.Header("From"))
								_ = replyFn(ua.BuildResponseFor(req, 200, "OK"))
							}
						},
					})
					if uerr != nil {
						log.Error("IMS UA init failed", "err", uerr.Error())
						return
					}
					if rerr := imsCli.RegisterAndServe(ctx); rerr != nil && ctx.Err() == nil {
						log.Error("IMS REGISTER failed", "err", rerr.Error())
					}
				}()
			}
		},
	})

	errCh := make(chan error, 1)
	go func() {
		errCh <- tun.EstablishAndServe(ctx)
	}()

	select {
	case imsCli := <-regOK:
		if *smsTo != "" {
			if _, serr := smsEng.SendMOSMS(ctx, line, imsCli, *smsTo, *smsBody); serr != nil {
				log.Error("send MO SMS failed", "err", serr.Error())
			}
		}
		time.Sleep(*duration)
		log.Info("gracefully de-registering IMS & closing ePDG tunnel...")
		imsCli.Close()
		_ = tun.Close()
		return 0
	case err := <-errCh:
		log.Error("tunnel exited before IMS registration", "err", fmt.Sprint(err))
		_ = tun.Close()
		return 1
	case <-time.After(35 * time.Second):
		log.Error("timed out waiting for IMS 200 OK registration")
		_ = tun.Close()
		return 1
	case <-ctx.Done():
		_ = tun.Close()
		return 0
	}
}
