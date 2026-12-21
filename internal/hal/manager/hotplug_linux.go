package manager

import (
	"bytes"
	"context"
	"log/slog"
	"os"
	"syscall"
	"time"
)

const netlinkKObjectUEvent = 15

// watchLinuxUSBHotplug listens on a Linux PF_NETLINK (NETLINK_KOBJECT_UEVENT) multicast socket
// in pure userspace (no root required!) and triggers triggerFn within milliseconds whenever
// a USB device/interface is plugged or unplugged.
func watchLinuxUSBHotplug(ctx context.Context, logger *slog.Logger, triggerFn func()) {
	fd, err := syscall.Socket(syscall.AF_NETLINK, syscall.SOCK_DGRAM|syscall.SOCK_CLOEXEC|syscall.SOCK_NONBLOCK, netlinkKObjectUEvent)
	if err != nil {
		logger.Debug("netlink uevent socket unavailable, relying on periodic hotplug poll", slog.String("err", err.Error()))
		return
	}
	sa := &syscall.SockaddrNetlink{
		Family: syscall.AF_NETLINK,
		Pid:    0, // Kernel assigns unique port ID so multiple listeners can coexist
		Groups: 1, // UDEV_MONITOR_KERNEL broadcast group
	}
	if err := syscall.Bind(fd, sa); err != nil {
		_ = syscall.Close(fd)
		logger.Debug("netlink uevent bind failed, relying on periodic hotplug poll", slog.String("err", err.Error()))
		return
	}

	file := os.NewFile(uintptr(fd), "netlink-usb-uevent")
	if file == nil {
		_ = syscall.Close(fd)
		return
	}
	defer file.Close()

	go func() {
		<-ctx.Done()
		_ = file.SetReadDeadline(time.Now())
	}()

	buf := make([]byte, 8192)
	var debounceTimer *time.Timer
	fire := func() {
		if debounceTimer != nil {
			debounceTimer.Stop()
		}
		// Short 150ms debounce coalesces USB device + interface uevent bursts into a single clean scan
		debounceTimer = time.AfterFunc(150*time.Millisecond, func() {
			if ctx.Err() == nil {
				triggerFn()
			}
		})
	}

	for {
		n, err := file.Read(buf)
		if err != nil {
			if ctx.Err() != nil {
				return
			}
			time.Sleep(500 * time.Millisecond)
			continue
		}
		msg := buf[:n]
		if bytes.Contains(msg, []byte("SUBSYSTEM=usb")) {
			if bytes.Contains(msg, []byte("ACTION=add")) ||
				bytes.Contains(msg, []byte("ACTION=remove")) ||
				bytes.Contains(msg, []byte("ACTION=bind")) ||
				bytes.Contains(msg, []byte("ACTION=unbind")) {
				fire()
			}
		}
	}
}
