package hal

import (
	"context"
	"errors"
	"fmt"
	"time"
)

var (
	ErrNoCard             = errors.New("hal: no smart card present in slot")
	ErrReaderNotFound     = errors.New("hal: smart card reader not found")
	ErrReaderBusy         = errors.New("hal: reader busy or claimed by another process")
	ErrPINRequired        = errors.New("hal: SIM PIN (CHV1) verification required")
	ErrPINWrong           = errors.New("hal: SIM PIN (CHV1) incorrect")
	ErrPINBlocked         = errors.New("hal: SIM PIN blocked or below safety retry threshold (PUK risk)")
	ErrAuthSyncFailure    = errors.New("hal: USIM AKA SQN synchronization failure (AUTS returned)")
	ErrCardIdentityChange = errors.New("hal: physical SIM ICCID changed unexpectedly")
)

// ReaderDescriptor represents a physical smartcard reader slot discovered by a backend.
type ReaderDescriptor struct {
	ID          string `json:"id"`            // Stable identifier, e.g. "ccid:1-2.1:0" or "pcsc:Alcor..."
	Backend     string `json:"backend"`       // "ccid" | "pcsc" | "mock"
	Name        string `json:"name"`          // Human-friendly reader model name
	USBPortPath string `json:"usb_port_path"` // Stable physical USB topology path (e.g. "1-2.1")
	VendorID    uint16 `json:"vendor_id,omitempty"`
	ProductID   uint16 `json:"product_id,omitempty"`
	SlotIndex   uint8  `json:"slot_index"`
	CardPresent    bool   `json:"card_present"`
	ATRHex         string `json:"atr_hex,omitempty"`
	Busy           bool   `json:"busy,omitempty"`
	DeviceInstance string `json:"device_instance,omitempty"`
}

// CardSession represents an active powered connection to a smart card inside a reader slot.
type CardSession interface {
	// ATR returns the Answer-To-Reset bytes obtained at power-on.
	ATR() []byte
	// Transmit exchanges a single ISO 7816-4 short/extended APDU and returns response data + SW1, SW2.
	// T=0 GET RESPONSE (61xx) and wrong Le retry (6Cxx) are handled transparently or by the USIM layer.
	Transmit(ctx context.Context, cmd []byte) (data []byte, sw1 byte, sw2 byte, err error)
	// Disconnect powers down or releases the card session cleanly.
	Disconnect() error
}

// ResettableSession is optionally implemented by CardSession drivers that track
// hardware power/activation epochs and support in-place cold reset recovery.
type ResettableSession interface {
	CardSession
	// Epoch returns a monotonically non-zero session power-on generation counter.
	// Any change in Epoch means card volatile state (selected DF/ADF and PIN verification) was reset.
	Epoch() uint64
	// NeedsReset reports whether the reader hardware deactivated the card (e.g. CCID status 0x41).
	NeedsReset() bool
	// Reset power-cycles / reconnects the card in-place and increments Epoch.
	Reset(ctx context.Context) error
	// BeginTx / EndTx bracket a multi-APDU ReaderActor transaction so background slot polling never interleaves.
	BeginTx()
	EndTx()
}

// Backend abstracts the underlying reader transport (Userspace USB CCID vs PC/SC vs Mock).
type Backend interface {
	Name() string
	// ListReaders enumerates all currently attached reader slots and their non-intrusive card presence.
	ListReaders(ctx context.Context) ([]ReaderDescriptor, error)
	// Connect powers on the card in the specified reader ID and returns an exclusive CardSession.
	Connect(ctx context.Context, readerID string) (CardSession, error)
	// Close releases all backend resources.
	Close() error
}

// SIMIdentity holds identity attributes probed from a physical USIM/eUICC card.
type SIMIdentity struct {
	ReaderID    string    `json:"reader_id"`
	ReaderName  string    `json:"reader_name"`
	USBPortPath string    `json:"usb_port_path"`
	Backend     string    `json:"backend"`
	Present     bool      `json:"present"`
	ATRHex      string    `json:"atr_hex,omitempty"`
	ICCID       string    `json:"iccid,omitempty"`
	IMSI        string    `json:"imsi,omitempty"`
	MCC         string    `json:"mcc,omitempty"`
	MNC         string    `json:"mnc,omitempty"`
	MNCLen      int       `json:"mnc_len,omitempty"`
	SMSC        string    `json:"smsc,omitempty"`
	USIMAID     string    `json:"usim_aid,omitempty"`
	PINEnabled  *bool     `json:"pin_enabled,omitempty"`
	PINTries    *int      `json:"pin_tries,omitempty"`
	IsESTKme    bool      `json:"is_estkme,omitempty"`
	Error       string    `json:"error,omitempty"`
	ProbedAt    time.Time `json:"probed_at"`
}

// AKAResult holds the cryptographic output of a 3GPP USIM AUTHENTICATE (EAP-AKA / IMS-AKA) command.
type AKAResult struct {
	RES  []byte // Expected response (4..16 bytes)
	CK   []byte // Cipher key (16 bytes)
	IK   []byte // Integrity key (16 bytes)
	AUTS []byte // 14-byte re-synchronization token when ErrAuthSyncFailure is returned
}

// Authenticator abstracts USIM authentication so the ePDG & IMS layers work identically
// against physical USIM cards (via ReaderActor) or software Milenage keys.
type Authenticator interface {
	IMSI() string
	AuthenticateAKA(ctx context.Context, rand, autn []byte) (*AKAResult, error)
}

// SWError wraps an ISO 7816-4 non-9000 status word.
type SWError struct {
	Op  string
	SW1 byte
	SW2 byte
}

func (e *SWError) Error() string {
	return fmt.Sprintf("apdu %s failed with SW=%02X%02X", e.Op, e.SW1, e.SW2)
}
