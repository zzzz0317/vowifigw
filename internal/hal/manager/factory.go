package manager

import (
	"context"
	"log/slog"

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
	usb    *ccid.USBBackend
	pcsc   *pcsc.Backend
	logger *slog.Logger
}

func (a *autoBackend) Name() string { return "auto(ccid+pcsc)" }

func (a *autoBackend) ListReaders(ctx context.Context) ([]hal.ReaderDescriptor, error) {
	list, err := a.usb.ListReaders(ctx)
	if err == nil && len(list) > 0 {
		return list, nil
	}
	if plist, perr := a.pcsc.ListReaders(ctx); perr == nil && len(plist) > 0 {
		return plist, nil
	}
	return list, err
}

func (a *autoBackend) Connect(ctx context.Context, readerID string) (hal.CardSession, error) {
	if len(readerID) >= 5 && readerID[:5] == "pcsc:" {
		return a.pcsc.Connect(ctx, readerID)
	}
	return a.usb.Connect(ctx, readerID)
}

func (a *autoBackend) Close() error {
	_ = a.pcsc.Close()
	return a.usb.Close()
}
