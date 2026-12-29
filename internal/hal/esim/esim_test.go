package esim

import (
	"context"
	"encoding/hex"
	"errors"
	"io"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/zzzz0317/vowifigw/internal/config"
	"github.com/zzzz0317/vowifigw/internal/hal"
	halmgr "github.com/zzzz0317/vowifigw/internal/hal/manager"
)

func TestBuildLPACArgsAllowlist(t *testing.T) {
	const iccid = "8944110068954212291"
	for _, tc := range []struct {
		name string
		req  OperationRequest
		want []string
	}{
		{
			name: "profile list",
			req:  OperationRequest{Operation: "profile_list"},
			want: []string{"profile", "list"},
		},
		{
			name: "profile download",
			req: OperationRequest{
				Operation:      "profile_download",
				ActivationCode: "LPA:1$smdp.example.com$MATCHING-ID",
			},
			want: []string{"profile", "download", "-a", "LPA:1$smdp.example.com$MATCHING-ID"},
		},
		{
			name: "profile enable",
			req:  OperationRequest{Operation: "profile_enable", ICCID: iccid},
			want: []string{"profile", "enable", iccid},
		},
		{
			name: "profile disable",
			req:  OperationRequest{Operation: "profile_disable", ICCID: iccid},
			want: []string{"profile", "disable", iccid},
		},
		{
			name: "profile delete",
			req:  OperationRequest{Operation: "profile_delete", ICCID: iccid},
			want: []string{"profile", "delete", iccid},
		},
		{
			name: "profile nickname",
			req:  OperationRequest{Operation: "profile_nickname", ICCID: iccid, Nickname: "Travel SIM"},
			want: []string{"profile", "nickname", iccid, "Travel SIM"},
		},
		{
			name: "profile nickname clear",
			req:  OperationRequest{Operation: "profile_nickname", ICCID: iccid, Nickname: ""},
			want: []string{"profile", "nickname", iccid},
		},
		{
			name: "notification list",
			req:  OperationRequest{Operation: "notification_list"},
			want: []string{"notification", "list"},
		},
		{
			name: "notification process",
			req:  OperationRequest{Operation: "notification_process", Sequence: "42"},
			want: []string{"notification", "process", "42"},
		},
		{
			name: "notification remove",
			req:  OperationRequest{Operation: "notification_remove", Sequence: "42"},
			want: []string{"notification", "remove", "42"},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := BuildLPACArgs(tc.req)
			if err != nil {
				t.Fatalf("BuildLPACArgs: %v", err)
			}
			if !reflect.DeepEqual(got, tc.want) {
				t.Fatalf("args = %#v, want %#v", got, tc.want)
			}
		})
	}
}

func TestBuildLPACArgsRejectsUnsafeInputs(t *testing.T) {
	const iccid = "8944110068954212291"
	bad := []OperationRequest{
		{Operation: "raw_shell"},
		{Operation: "profile", ActivationCode: ""},
		{Operation: "profile_list", ICCID: iccid},
		{Operation: "profile_list", ActivationCode: "LPA:1$x"},
		{Operation: "profile_download"},
		{Operation: "profile_download", ActivationCode: "http://attacker.example/profile"},
		{Operation: "profile_download", ActivationCode: "LPA:1$x\n-proxy"},
		{Operation: "profile_enable", ICCID: "not-a-number"},
		{Operation: "profile_enable", ICCID: strings.Repeat("9", 30)},
		{Operation: "profile_nickname", ICCID: iccid, Nickname: "-option"},
		{Operation: "profile_nickname", ICCID: iccid, Nickname: strings.Repeat("卡", 22)},
		{Operation: "notification_process", Sequence: "0"},
		{Operation: "notification_remove", Sequence: "1;rm"},
	}
	for _, req := range bad {
		if args, err := BuildLPACArgs(req); !errors.Is(err, ErrInvalidRequest) {
			t.Errorf("BuildLPACArgs(%+v) = %#v, %v; want ErrInvalidRequest", req, args, err)
		}
	}
}

func TestRunOperationValidatesBeforeExecutingLPAC(t *testing.T) {
	svc := &Service{}
	_, err := svc.RunOperation(context.Background(), "", "", OperationRequest{
		Operation: "profile_list",
		ICCID:     "8944110068954212291",
	}, nil)
	if !errors.Is(err, ErrInvalidRequest) {
		t.Fatalf("RunOperation error = %v, want ErrInvalidRequest", err)
	}
}

func TestValidateReaderAndAID(t *testing.T) {
	if _, err := validateReaderName("Reader\nEvil"); !errors.Is(err, ErrInvalidRequest) {
		t.Fatal("control characters in reader name were accepted")
	}
	if _, err := validateAID("not-hex"); !errors.Is(err, ErrInvalidRequest) {
		t.Fatal("non-hex AID was accepted")
	}
	if got, err := validateAID("a06573746b6d65ffff4953442d522030"); err != nil ||
		got != "A06573746B6D65FFFF4953442D522030" {
		t.Fatalf("valid AID rejected: got %q err %v", got, err)
	}
}

type mockESIMSession struct {
	mu   sync.Mutex
	atr  []byte
	txs  []string
	fail error
}

func (s *mockESIMSession) ATR() []byte {
	return append([]byte(nil), s.atr...)
}

func (s *mockESIMSession) Transmit(_ context.Context, cmd []byte) ([]byte, byte, byte, error) {
	txHex := strings.ToUpper(hex.EncodeToString(cmd))
	s.mu.Lock()
	s.txs = append(s.txs, txHex)
	fail := s.fail
	s.mu.Unlock()
	if fail != nil {
		return nil, 0, 0, fail
	}
	switch {
	case txHex == "0070000001":
		return []byte{0x01}, 0x90, 0x00, nil
	case strings.HasPrefix(txHex, "81E29100"):
		return nil, 0x61, 0x05, nil
	case strings.HasPrefix(txHex, "81C00000"):
		return []byte{0xBF, 0x2D, 0x02, 0xA0, 0x00}, 0x90, 0x00, nil
	default:
		return nil, 0x90, 0x00, nil
	}
}

func (s *mockESIMSession) Disconnect() error { return nil }

func (s *mockESIMSession) recorded() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string(nil), s.txs...)
}

type mockESIMBackend struct {
	desc hal.ReaderDescriptor
	sess *mockESIMSession
}

func (b *mockESIMBackend) Name() string { return "mock" }
func (b *mockESIMBackend) ListReaders(context.Context) ([]hal.ReaderDescriptor, error) {
	return []hal.ReaderDescriptor{b.desc}, nil
}
func (b *mockESIMBackend) Connect(context.Context, string) (hal.CardSession, error) {
	return b.sess, nil
}
func (b *mockESIMBackend) Close() error { return nil }

func newMockESIMService(t *testing.T, lpacBin string) (*Service, *halmgr.Manager, *mockESIMSession) {
	t.Helper()
	cfgMgr, err := config.LoadOrInit(filepath.Join(t.TempDir(), "config.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	cfgMgr.UpdateGlobal(func(c *config.Config) {
		c.HAL.ESIM.LPACBin = lpacBin
		c.HAL.ESIM.DownloadTimeout = 10 * time.Second
	})
	sess := &mockESIMSession{
		atr: []byte{0x3B, 0x9F, 0x96, 0x80, 0x1F, 0xC7, 0x80, 0x31, 0xE0, 0x73, 0xFE, 0x21, 0x1B, 0x66, 0xD0, 0x01, 0x74, 0x81, 0x07, 0x00, 0x98},
	}
	backend := &mockESIMBackend{
		desc: hal.ReaderDescriptor{
			ID:          "ccid:9-2:if0:s0",
			Backend:     "ccid",
			Name:        "CG Cardreader [9-2]",
			USBPortPath: "9-2",
			CardPresent: false,
		},
		sess: sess,
	}
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	hm := halmgr.New(backend, logger, time.Second, 2)
	t.Cleanup(func() { _ = hm.Close() })
	if _, err := hm.ScanOnce(context.Background()); err != nil {
		t.Fatalf("ScanOnce: %v", err)
	}
	return NewService(cfgMgr, hm, logger), hm, sess
}

func TestRunOperationPCSCBridgeWithMockLPAC(t *testing.T) {
	t.Setenv("LPAC_APDU", "stdio")
	t.Setenv("PCSCLITE_CSOCK_NAME", "/nonexistent/pcscd.comm")

	fakeLPAC := filepath.Join(t.TempDir(), "lpac")
	script := `#!/bin/sh
if [ "$LPAC_APDU" != "pcsc" ]; then
  echo "unexpected LPAC_APDU=$LPAC_APDU" >&2
  exit 1
fi
if [ -z "$PCSCLITE_CSOCK_NAME" ] || [ ! -S "$PCSCLITE_CSOCK_NAME" ]; then
  echo "missing socket: $PCSCLITE_CSOCK_NAME" >&2
  exit 1
fi
echo '{"type":"progress","payload":{"message":"mock_step","data":{"ok":true}}}'
echo '{"type":"lpa","payload":{"code":0,"message":"success","data":[{"iccid":"8944110068954212291"}]}}'
`
	if err := os.WriteFile(fakeLPAC, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}

	svc, _, _ := newMockESIMService(t, fakeLPAC)
	var steps []string
	data, err := svc.RunOperation(context.Background(), "ccid:9-2:if0:s0", "", OperationRequest{Operation: "profile_list"}, func(step string, _ any) {
		steps = append(steps, step)
	})
	if err != nil {
		t.Fatalf("RunOperation: %v", err)
	}
	if !reflect.DeepEqual(steps, []string{"mock_step"}) {
		t.Fatalf("progress steps = %v, want [mock_step]", steps)
	}
	items, ok := data.([]any)
	if !ok || len(items) != 1 {
		t.Fatalf("unexpected data = %#v", data)
	}
}

func TestRunOperationPCSCBridgeWithSystemLPAC(t *testing.T) {
	lpacPath, err := exec.LookPath("lpac")
	if err != nil {
		t.Skip("lpac not installed in PATH")
	}

	svc, _, sess := newMockESIMService(t, lpacPath)
	data, err := svc.RunOperation(context.Background(), "ccid:9-2:if0:s0", "", OperationRequest{Operation: "profile_list"}, nil)
	if err != nil {
		t.Fatalf("RunOperation with system lpac failed: %v", err)
	}
	items, ok := data.([]any)
	if !ok || len(items) != 0 {
		t.Fatalf("profile_list data = %#v, want empty slice", data)
	}

	recorded := sess.recorded()
	wantSubstrings := []string{
		"0070000001",
		"01A40400",
		"81E2910003BF2D00",
		"81C0000005",
		"0070800100",
	}
	for _, want := range wantSubstrings {
		found := false
		for _, tx := range recorded {
			if strings.HasPrefix(tx, want) {
				found = true
				break
			}
		}
		if !found {
			t.Errorf("expected APDU prefix %s not found in recorded %v", want, recorded)
		}
	}
}
