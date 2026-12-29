package esim

import (
	"context"
	"encoding/binary"
	"io"
	"net"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/zzzz0317/vowifigw/internal/hal"
)

const (
	pcscCmdEstablishContext          uint32 = 0x01
	pcscCmdReleaseContext            uint32 = 0x02
	pcscCmdConnect                   uint32 = 0x04
	pcscCmdReconnect                 uint32 = 0x05
	pcscCmdDisconnect                uint32 = 0x06
	pcscCmdBeginTransaction          uint32 = 0x07
	pcscCmdEndTransaction            uint32 = 0x08
	pcscCmdTransmit                  uint32 = 0x09
	pcscCmdStatus                    uint32 = 0x0B
	pcscCmdVersion                   uint32 = 0x11
	pcscCmdGetReadersState           uint32 = 0x12
	pcscCmdWaitReaderStateChange     uint32 = 0x13
	pcscCmdStopWaitReaderStateChange uint32 = 0x14
	pcscCmdGetReaderEvents           uint32 = 0x15

	pcscProtoMajor int32 = 4
	pcscProtoMinor int32 = 5

	pcscSuccess            uint32 = 0x00000000
	pcscInsufficientBuffer uint32 = 0x80100008
	pcscCommError          uint32 = 0x80100013
	pcscServiceStopped     uint32 = 0x8010001E

	pcscProtoT0 uint32 = 0x0001
	pcscProtoT1 uint32 = 0x0002

	// SCARD_PRESENT (0x0004) | SCARD_POWERED (0x0010) | SCARD_SPECIFIC (0x0040)
	pcscReaderStatePresent uint32 = 0x0054

	pcscMaxReadersContexts = 16
	pcscMaxReaderName      = 128
	pcscMaxATRSize         = 33
	pcscReaderStateSize    = 184
	pcscMaxSendLen         = 65548

	pcscBridgeReaderName = "VoWiFiGW Reader 00 00"
	pcscDummyContext     = uint32(0x1234)
	pcscDummyCardHandle  = int32(0x5678)
)

type pcscBridge struct {
	ctx  context.Context
	sess hal.CardSession
	ln   net.Listener
	dir  string

	txMu         sync.Mutex
	openChannels map[byte]struct{}

	connMu sync.Mutex
	conns  map[net.Conn]struct{}
	closed bool

	wg        sync.WaitGroup
	closeOnce sync.Once
}

// startPCSCBridge exposes a single hal.CardSession over an ephemeral Unix domain
// socket implementing the pcsc-lite v4.4/v4.5 IPC wire protocol. Pointing lpac
// at it via PCSCLITE_CSOCK_NAME lets lpac run over either userspace USB CCID or
// a shared host pcscd session without conflicting with ReaderActor or hitting
// lpac v2.3.0's broken stdio APDU driver.
func startPCSCBridge(ctx context.Context, sess hal.CardSession) (string, func(), error) {
	tmpDir, err := os.MkdirTemp("", "vwg-pcsc-*")
	if err != nil {
		return "", nil, err
	}
	if err := os.Chmod(tmpDir, 0o700); err != nil {
		_ = os.RemoveAll(tmpDir)
		return "", nil, err
	}
	sockPath := filepath.Join(tmpDir, "s")
	ln, err := net.Listen("unix", sockPath)
	if err != nil {
		_ = os.RemoveAll(tmpDir)
		return "", nil, err
	}

	b := &pcscBridge{
		ctx:          ctx,
		sess:         sess,
		ln:           ln,
		dir:          tmpDir,
		openChannels: make(map[byte]struct{}),
		conns:        make(map[net.Conn]struct{}),
	}
	go b.acceptLoop()
	return sockPath, b.close, nil
}

func (b *pcscBridge) acceptLoop() {
	for {
		conn, err := b.ln.Accept()
		if err != nil {
			return
		}
		b.connMu.Lock()
		if b.closed {
			b.connMu.Unlock()
			_ = conn.Close()
			return
		}
		b.conns[conn] = struct{}{}
		b.wg.Add(1)
		b.connMu.Unlock()

		go func() {
			defer b.wg.Done()
			defer func() {
				b.connMu.Lock()
				delete(b.conns, conn)
				b.connMu.Unlock()
				_ = conn.Close()
			}()
			b.serveConn(conn)
		}()
	}
}

func (b *pcscBridge) close() {
	b.closeOnce.Do(func() {
		b.connMu.Lock()
		b.closed = true
		_ = b.ln.Close()
		for c := range b.conns {
			_ = c.Close()
		}
		b.connMu.Unlock()

		b.wg.Wait()
		b.closeOpenChannels()
		_ = os.RemoveAll(b.dir)
	})
}

func (b *pcscBridge) closeOpenChannels() {
	b.txMu.Lock()
	if len(b.openChannels) == 0 {
		b.txMu.Unlock()
		return
	}
	channels := make([]byte, 0, len(b.openChannels))
	for ch := range b.openChannels {
		channels = append(channels, ch)
		delete(b.openChannels, ch)
	}
	b.txMu.Unlock()

	cleanupCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	for _, ch := range channels {
		_, _, _, _ = b.sess.Transmit(cleanupCtx, []byte{0x00, 0x70, 0x80, ch, 0x00})
	}
}

func (b *pcscBridge) serveConn(conn net.Conn) {
	ne := binary.NativeEndian
	var hdr [8]byte

	for {
		if _, err := io.ReadFull(conn, hdr[:]); err != nil {
			return
		}
		size := ne.Uint32(hdr[0:4])
		cmd := ne.Uint32(hdr[4:8])

		switch cmd {
		case pcscCmdVersion:
			var body [12]byte
			if size != uint32(len(body)) || readExact(conn, body[:]) != nil {
				return
			}
			major := int32(ne.Uint32(body[0:4]))
			minor := int32(ne.Uint32(body[4:8]))
			rv := pcscSuccess
			if major != pcscProtoMajor || minor < 4 {
				rv = pcscServiceStopped
			}
			replyMinor := pcscProtoMinor
			if minor == 4 || minor == 5 {
				replyMinor = minor
			}
			ne.PutUint32(body[0:4], uint32(pcscProtoMajor))
			ne.PutUint32(body[4:8], uint32(replyMinor))
			ne.PutUint32(body[8:12], rv)
			if writeAll(conn, body[:]) != nil {
				return
			}

		case pcscCmdEstablishContext:
			var body [12]byte
			if size != uint32(len(body)) || readExact(conn, body[:]) != nil {
				return
			}
			ne.PutUint32(body[4:8], pcscDummyContext)
			ne.PutUint32(body[8:12], pcscSuccess)
			if writeAll(conn, body[:]) != nil {
				return
			}

		case pcscCmdReleaseContext:
			var body [8]byte
			if size != uint32(len(body)) || readExact(conn, body[:]) != nil {
				return
			}
			ne.PutUint32(body[4:8], pcscSuccess)
			if writeAll(conn, body[:]) != nil {
				return
			}

		case pcscCmdGetReadersState:
			if size > 0 {
				return
			}
			if writeAll(conn, b.buildReadersState()) != nil {
				return
			}

		case pcscCmdWaitReaderStateChange:
			if size == 0 {
				if writeAll(conn, b.buildReadersState()) != nil {
					return
				}
			} else if size == 8 {
				var body [8]byte
				if readExact(conn, body[:]) != nil {
					return
				}
				ne.PutUint32(body[4:8], pcscSuccess)
				if writeAll(conn, body[:]) != nil {
					return
				}
			} else {
				return
			}

		case pcscCmdStopWaitReaderStateChange:
			var body [8]byte
			if size == uint32(len(body)) {
				if readExact(conn, body[:]) != nil {
					return
				}
			} else if size != 0 {
				return
			}
			ne.PutUint32(body[0:4], 0)
			ne.PutUint32(body[4:8], pcscSuccess)
			if writeAll(conn, body[:]) != nil {
				return
			}

		case pcscCmdGetReaderEvents:
			if size > 0 {
				return
			}
			var body [8]byte
			ne.PutUint32(body[0:4], 1)
			ne.PutUint32(body[4:8], pcscSuccess)
			if writeAll(conn, body[:]) != nil {
				return
			}

		case pcscCmdConnect:
			var body [152]byte
			if size != uint32(len(body)) || readExact(conn, body[:]) != nil {
				return
			}
			prefProto := ne.Uint32(body[136:140])
			activeProto := pcscProtoT0
			if prefProto == pcscProtoT1 {
				activeProto = pcscProtoT1
			}
			ne.PutUint32(body[140:144], uint32(pcscDummyCardHandle))
			ne.PutUint32(body[144:148], activeProto)
			ne.PutUint32(body[148:152], pcscSuccess)
			if writeAll(conn, body[:]) != nil {
				return
			}

		case pcscCmdReconnect:
			var body [24]byte
			if size != uint32(len(body)) || readExact(conn, body[:]) != nil {
				return
			}
			prefProto := ne.Uint32(body[8:12])
			activeProto := pcscProtoT0
			if prefProto == pcscProtoT1 {
				activeProto = pcscProtoT1
			}
			ne.PutUint32(body[16:20], activeProto)
			ne.PutUint32(body[20:24], pcscSuccess)
			if writeAll(conn, body[:]) != nil {
				return
			}

		case pcscCmdDisconnect:
			var body [12]byte
			if size != uint32(len(body)) || readExact(conn, body[:]) != nil {
				return
			}
			b.closeOpenChannels()
			ne.PutUint32(body[8:12], pcscSuccess)
			if writeAll(conn, body[:]) != nil {
				return
			}

		case pcscCmdBeginTransaction:
			var body [8]byte
			if size != uint32(len(body)) || readExact(conn, body[:]) != nil {
				return
			}
			ne.PutUint32(body[4:8], pcscSuccess)
			if writeAll(conn, body[:]) != nil {
				return
			}

		case pcscCmdEndTransaction:
			var body [12]byte
			if size != uint32(len(body)) || readExact(conn, body[:]) != nil {
				return
			}
			ne.PutUint32(body[8:12], pcscSuccess)
			if writeAll(conn, body[:]) != nil {
				return
			}

		case pcscCmdStatus:
			var body [8]byte
			if size != uint32(len(body)) || readExact(conn, body[:]) != nil {
				return
			}
			ne.PutUint32(body[4:8], pcscSuccess)
			if writeAll(conn, body[:]) != nil {
				return
			}

		case pcscCmdTransmit:
			var body [32]byte
			if size != uint32(len(body)) || readExact(conn, body[:]) != nil {
				return
			}
			sendProto := ne.Uint32(body[4:8])
			sendLen := ne.Uint32(body[8:12])
			cbSend := ne.Uint32(body[12:16])
			cbRecv := ne.Uint32(body[24:28])
			if cbSend > pcscMaxSendLen {
				return
			}
			tx := make([]byte, int(cbSend))
			if cbSend > 0 && readExact(conn, tx) != nil {
				return
			}

			b.txMu.Lock()
			data, sw1, sw2, err := transmitESIMAPDU(b.ctx, b.sess, tx)
			if err == nil && len(tx) == 5 && tx[0] == 0x00 && tx[1] == 0x70 {
				if tx[2] == 0x00 && tx[3] == 0x00 && tx[4] == 0x01 && len(data) == 1 && (sw1&0xF0) == 0x90 && data[0] > 0 {
					b.openChannels[data[0]] = struct{}{}
				} else if tx[2] == 0x80 && tx[3] > 0 && tx[4] == 0x00 {
					delete(b.openChannels, tx[3])
				}
			}
			b.txMu.Unlock()

			if err != nil {
				ne.PutUint32(body[24:28], 0)
				ne.PutUint32(body[28:32], pcscCommError)
				if writeAll(conn, body[:]) != nil {
					return
				}
				continue
			}

			rx := make([]byte, 0, len(data)+2)
			rx = append(rx, data...)
			rx = append(rx, sw1, sw2)
			if uint32(len(rx)) > cbRecv {
				ne.PutUint32(body[24:28], uint32(len(rx)))
				ne.PutUint32(body[28:32], pcscInsufficientBuffer)
				if writeAll(conn, body[:]) != nil {
					return
				}
				continue
			}
			ne.PutUint32(body[16:20], sendProto)
			ne.PutUint32(body[20:24], sendLen)
			ne.PutUint32(body[24:28], uint32(len(rx)))
			ne.PutUint32(body[28:32], pcscSuccess)
			if writeAll(conn, body[:]) != nil || writeAll(conn, rx) != nil {
				return
			}

		default:
			return
		}
	}
}

func (b *pcscBridge) buildReadersState() []byte {
	ne := binary.NativeEndian
	buf := make([]byte, pcscMaxReadersContexts*pcscReaderStateSize)

	copy(buf[0:pcscMaxReaderName], pcscBridgeReaderName)
	ne.PutUint32(buf[128:132], 1)                      // eventCounter
	ne.PutUint32(buf[132:136], pcscReaderStatePresent) // readerState
	ne.PutUint32(buf[136:140], 0)                      // readerSharing

	atr := b.sess.ATR()
	if len(atr) == 0 {
		atr = []byte{0x3B, 0x00}
	}
	if len(atr) > pcscMaxATRSize {
		atr = atr[:pcscMaxATRSize]
	}
	copy(buf[140:140+pcscMaxATRSize], atr)
	// bytes 173..175 are struct alignment padding before uint32 cardAtrLength
	ne.PutUint32(buf[176:180], uint32(len(atr)))
	ne.PutUint32(buf[180:184], pcscProtoT0)
	return buf
}

func transmitESIMAPDU(ctx context.Context, sess hal.CardSession, tx []byte) ([]byte, byte, byte, error) {
	data, sw1, sw2, err := sess.Transmit(ctx, tx)
	if err != nil {
		return nil, 0, 0, err
	}
	if sw1 == 0x6C && len(tx) == 5 {
		retry := append([]byte(nil), tx...)
		retry[4] = sw2
		return sess.Transmit(ctx, retry)
	}
	if sw1 == 0x67 && sw2 == 0x00 && len(tx) >= 5 && tx[1] == 0xE2 && (tx[2]&0x80) != 0 && len(tx) == 5+int(tx[4]) {
		retry := make([]byte, len(tx)+1)
		copy(retry, tx)
		retry[len(tx)] = 0x00
		return sess.Transmit(ctx, retry)
	}
	return data, sw1, sw2, nil
}

func readExact(r io.Reader, buf []byte) error {
	_, err := io.ReadFull(r, buf)
	return err
}

func writeAll(w io.Writer, buf []byte) error {
	for len(buf) > 0 {
		n, err := w.Write(buf)
		if err != nil {
			return err
		}
		buf = buf[n:]
	}
	return nil
}
