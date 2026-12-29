package manager

import (
	"context"
	"log/slog"
	"strings"

	"github.com/zzzz0317/vowifigw/internal/config"
	"github.com/zzzz0317/vowifigw/internal/hal"
	"github.com/zzzz0317/vowifigw/internal/hal/ccid"
	"github.com/zzzz0317/vowifigw/internal/hal/pcsc"
)

// NewBackendFromConfig constructs the configured smartcard backend ("ccid", "pcsc", or "auto").
func NewBackendFromConfig(cfg config.HALConfig, apduTrace bool, logger *slog.Logger) (hal.Backend, error) {
	timeoutMs := int(cfg.APDUTimeout.Milliseconds())
	if timeoutMs <= 0 {
		timeoutMs = 5000
	}

	switch cfg.Driver {
	case "pcsc":
		return pcsc.NewBackend(logger, apduTrace), nil
	case "auto":
		usbB, err := ccid.NewUSBBackend(logger, timeoutMs, apduTrace)
		if err != nil {
			logger.Warn("userspace USB CCID init failed, falling back to PC/SC", slog.String("err", err.Error()))
			return pcsc.NewBackend(logger, apduTrace), nil
		}
		return &autoBackend{usb: usbB, pcsc: pcsc.NewBackend(logger, apduTrace), logger: logger}, nil
	default: // "ccid" (zero host pcscd dependency!)
		return ccid.NewUSBBackend(logger, timeoutMs, apduTrace)
	}
}

type autoBackend struct {
	usb    hal.Backend
	pcsc   hal.Backend
	logger *slog.Logger
}

func (a *autoBackend) Name() string { return "auto(ccid+pcsc)" }

func (a *autoBackend) ListReaders(ctx context.Context) ([]hal.ReaderDescriptor, error) {
	usbList, usbErr := a.usb.ListReaders(ctx)

	var usableUSB []hal.ReaderDescriptor
	usablePorts := make(map[string]bool, len(usbList))
	hasBusy := false
	for _, d := range usbList {
		if d.Busy {
			hasBusy = true
			continue
		}
		usableUSB = append(usableUSB, d)
		if d.USBPortPath != "" {
			usablePorts[d.USBPortPath] = true
		}
	}

	// When userspace CCID sees at least one reader and none are claimed by
	// another process, avoid contacting pcscd so systemd pcscd.socket is not
	// woken up unnecessarily.
	if usbErr == nil && len(usbList) > 0 && !hasBusy {
		return usableUSB, nil
	}

	pcscList, pcscErr := a.pcsc.ListReaders(ctx)
	if pcscErr != nil || len(pcscList) == 0 {
		return usbList, usbErr
	}

	merged := make([]hal.ReaderDescriptor, 0, len(usableUSB)+len(pcscList))
	merged = append(merged, usableUSB...)
	for _, p := range pcscList {
		if p.USBPortPath != "" && usablePorts[p.USBPortPath] {
			continue
		}
		merged = append(merged, p)
	}
	return merged, nil
}

func (a *autoBackend) Connect(ctx context.Context, readerID string) (hal.CardSession, error) {
	if strings.HasPrefix(readerID, "pcsc:") {
		return a.pcsc.Connect(ctx, readerID)
	}
	return a.usb.Connect(ctx, readerID)
}

func (a *autoBackend) Close() error {
	_ = a.pcsc.Close()
	return a.usb.Close()
}
