package esim

import (
	"bufio"
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/zzzz0317/vowifigw/internal/config"
	"github.com/zzzz0317/vowifigw/internal/hal"
	halmgr "github.com/zzzz0317/vowifigw/internal/hal/manager"
)

// ESTKme Dual-SE (ESTKme Max / ESTKme Plus+) AIDs
const (
	ESTKProductAID = "A06573746B6D65FFFFFFFFFFFF6D6774"
	ESTKSE0AID     = "A06573746B6D65FFFF4953442D522030"
	ESTKSE1AID     = "A06573746B6D65FFFF4953442D522031"
)

// ErrInvalidRequest marks a rejected eSIM operation or parameter.
var ErrInvalidRequest = errors.New("esim: invalid operation request")

// Operation is an allow-listed eSIM action. lpac arguments are constructed
// server-side from these values; the API never accepts raw lpac arguments.
type Operation string

const (
	OperationProfileList         Operation = "profile_list"
	OperationProfileDownload     Operation = "profile_download"
	OperationProfileEnable       Operation = "profile_enable"
	OperationProfileDisable      Operation = "profile_disable"
	OperationProfileDelete       Operation = "profile_delete"
	OperationProfileNickname     Operation = "profile_nickname"
	OperationNotificationList    Operation = "notification_list"
	OperationNotificationProcess Operation = "notification_process"
	OperationNotificationRemove  Operation = "notification_remove"
)

// OperationRequest contains the typed inputs for an allow-listed eSIM action.
type OperationRequest struct {
	Operation      string `json:"operation"`
	ActivationCode string `json:"activation_code,omitempty"`
	ICCID          string `json:"iccid,omitempty"`
	Nickname       string `json:"nickname,omitempty"`
	Sequence       string `json:"sequence,omitempty"`
}

type SEDescriptor struct {
	ID    string `json:"id"`    // "default" | "se0" | "se1"
	Label string `json:"label"` // "eUICC" | "SE1" | "SE2"
	AID   string `json:"aid,omitempty"`
}

// Service manages eSIM / eUICC operations (chip info, profile list/enable/disable/delete/download, ESTKme Dual-SE discovery).
type Service struct {
	cfgMgr *config.Manager
	halMgr *halmgr.Manager
	logger *slog.Logger
}

func NewService(cfgMgr *config.Manager, halMgr *halmgr.Manager, logger *slog.Logger) *Service {
	if logger == nil {
		logger = slog.Default()
	}
	return &Service{
		cfgMgr: cfgMgr,
		halMgr: halMgr,
		logger: logger,
	}
}

func (s *Service) LPACBinary() string {
	snap := s.cfgMgr.Snapshot()
	if p := strings.TrimSpace(snap.HAL.ESIM.LPACBin); p != "" {
		return p
	}
	localPath := filepath.Join(snap.Server.DataDir, "lpac", "lpac")
	if st, err := os.Stat(localPath); err == nil && !st.IsDir() {
		return localPath
	}
	if p, err := exec.LookPath("lpac"); err == nil {
		return p
	}
	return localPath
}

func (s *Service) Available() bool {
	st, err := os.Stat(s.LPACBinary())
	return err == nil && !st.IsDir() && (st.Mode()&0o111) != 0
}

// DiscoverSEs probes the card on readerID via ReaderActor's atomic queue to detect ESTKme Max / Plus+ Dual-SE cards.
func (s *Service) DiscoverSEs(ctx context.Context, readerID string) ([]SEDescriptor, error) {
	var target hal.SIMIdentity
	found := false
	for _, c := range s.halMgr.Cards() {
		if c.ReaderID == readerID {
			target = c
			found = true
			break
		}
	}
	if !found || !target.Present {
		return nil, hal.ErrNoCard
	}
	if !target.IsESTKme {
		return []SEDescriptor{{ID: "default", Label: "eUICC"}}, nil
	}

	act, err := s.halMgr.ActorByReader(readerID)
	if err != nil {
		act, err = s.halMgr.ResolveActor(target.ICCID, target.USBPortPath)
	}
	if err != nil {
		return []SEDescriptor{{ID: "default", Label: "eUICC"}}, nil
	}

	var sku string
	_ = act.Execute(ctx, func(txCtx context.Context, sess hal.CardSession) error {
		// Open logical channel 1 (`00 70 00 00 01`) to query ESTKme Product AID without disturbing basic channel 0!
		chData, sw1, sw2, err := sess.Transmit(txCtx, []byte{0x00, 0x70, 0x00, 0x00, 0x01})
		if err != nil || sw1 != 0x90 || sw2 != 0x00 || len(chData) == 0 {
			return nil
		}
		ch := chData[0]
		defer func() {
			_, _, _, _ = sess.Transmit(txCtx, []byte{0x00, 0x70, 0x80, ch, 0x00})
		}()
		cla := ch & 0x03
		aidBytes := mustHex(ESTKProductAID)
		sel := append([]byte{cla, 0xA4, 0x04, 0x00, byte(len(aidBytes))}, aidBytes...)
		_, s1, s2, _ := sess.Transmit(txCtx, sel)
		if s1 != 0x90 && s1 != 0x61 {
			_ = s2
			return nil
		}
		resp, s1, s2, _ := sess.Transmit(txCtx, []byte{cla, 0x00, 0x03, 0x00, 0x00})
		if s1 == 0x6C {
			resp, s1, _, _ = sess.Transmit(txCtx, []byte{cla, 0x00, 0x03, 0x00, s2})
		}
		if s1 == 0x90 {
			sku = strings.TrimSpace(string(resp))
		}
		return nil
	})

	if sku == "ESTKme Max" || sku == "ESTKme Plus+" {
		return []SEDescriptor{
			{ID: "se0", Label: "SE1", AID: ESTKSE0AID},
			{ID: "se1", Label: "SE2", AID: ESTKSE1AID},
		}, nil
	}
	return []SEDescriptor{{ID: "default", Label: "eUICC"}}, nil
}

// BuildLPACArgs validates an allow-listed operation and constructs its exact
// lpac argument vector. Unknown operations, options, or irrelevant fields are
// rejected.
func BuildLPACArgs(req OperationRequest) ([]string, error) {
	op := Operation(strings.ToLower(strings.TrimSpace(req.Operation)))
	ensureOnly := func(allowActivation, allowICCID, allowNickname, allowSequence bool) error {
		if !allowActivation && req.ActivationCode != "" {
			return fmt.Errorf("%w: activation_code is not valid for this operation", ErrInvalidRequest)
		}
		if !allowICCID && req.ICCID != "" {
			return fmt.Errorf("%w: iccid is not valid for this operation", ErrInvalidRequest)
		}
		if !allowNickname && req.Nickname != "" {
			return fmt.Errorf("%w: nickname is not valid for this operation", ErrInvalidRequest)
		}
		if !allowSequence && req.Sequence != "" {
			return fmt.Errorf("%w: sequence is not valid for this operation", ErrInvalidRequest)
		}
		return nil
	}

	switch op {
	case OperationProfileList:
		if err := ensureOnly(false, false, false, false); err != nil {
			return nil, err
		}
		return []string{"profile", "list"}, nil

	case OperationProfileDownload:
		if err := ensureOnly(true, false, false, false); err != nil {
			return nil, err
		}
		code, err := validateActivationCode(req.ActivationCode)
		if err != nil {
			return nil, err
		}
		return []string{"profile", "download", "-a", code}, nil

	case OperationProfileEnable, OperationProfileDisable, OperationProfileDelete:
		if err := ensureOnly(false, true, false, false); err != nil {
			return nil, err
		}
		iccid, err := validateICCID(req.ICCID)
		if err != nil {
			return nil, err
		}
		subcommand := map[Operation]string{
			OperationProfileEnable:  "enable",
			OperationProfileDisable: "disable",
			OperationProfileDelete:  "delete",
		}[op]
		return []string{"profile", subcommand, iccid}, nil

	case OperationProfileNickname:
		if err := ensureOnly(false, true, true, false); err != nil {
			return nil, err
		}
		iccid, err := validateICCID(req.ICCID)
		if err != nil {
			return nil, err
		}
		nickname, err := validateNickname(req.Nickname)
		if err != nil {
			return nil, err
		}
		if nickname == "" {
			return []string{"profile", "nickname", iccid}, nil
		}
		return []string{"profile", "nickname", iccid, nickname}, nil

	case OperationNotificationList:
		if err := ensureOnly(false, false, false, false); err != nil {
			return nil, err
		}
		return []string{"notification", "list"}, nil

	case OperationNotificationProcess, OperationNotificationRemove:
		if err := ensureOnly(false, false, false, true); err != nil {
			return nil, err
		}
		sequence, err := validateSequence(req.Sequence)
		if err != nil {
			return nil, err
		}
		subcommand := "process"
		if op == OperationNotificationRemove {
			subcommand = "remove"
		}
		return []string{"notification", subcommand, sequence}, nil

	default:
		return nil, fmt.Errorf("%w: unsupported operation %q", ErrInvalidRequest, req.Operation)
	}
}

func validateICCID(value string) (string, error) {
	iccid := strings.TrimSpace(value)
	if len(iccid) < 18 || len(iccid) > 22 {
		return "", fmt.Errorf("%w: ICCID must be 18-22 digits", ErrInvalidRequest)
	}
	for _, r := range iccid {
		if r < '0' || r > '9' {
			return "", fmt.Errorf("%w: ICCID must contain digits only", ErrInvalidRequest)
		}
	}
	return iccid, nil
}

func validateActivationCode(value string) (string, error) {
	code := strings.TrimSpace(value)
	if len(code) < 8 || len(code) > 255 {
		return "", fmt.Errorf("%w: activation code has an invalid length", ErrInvalidRequest)
	}
	if !strings.HasPrefix(code, "LPA:1$") {
		return "", fmt.Errorf("%w: activation code must start with LPA:1$", ErrInvalidRequest)
	}
	for _, r := range code {
		if unicode.IsControl(r) {
			return "", fmt.Errorf("%w: activation code contains control characters", ErrInvalidRequest)
		}
	}
	return code, nil
}

func validateNickname(value string) (string, error) {
	nickname := strings.TrimSpace(value)
	if !utf8.ValidString(nickname) || len(nickname) > 64 {
		return "", fmt.Errorf("%w: nickname must be at most 64 UTF-8 bytes", ErrInvalidRequest)
	}
	if strings.HasPrefix(nickname, "-") {
		return "", fmt.Errorf("%w: nickname must not start with '-'", ErrInvalidRequest)
	}
	for _, r := range nickname {
		if unicode.IsControl(r) {
			return "", fmt.Errorf("%w: nickname contains control characters", ErrInvalidRequest)
		}
	}
	return nickname, nil
}

func validateSequence(value string) (string, error) {
	sequence := strings.TrimSpace(value)
	if sequence == "" || len(sequence) > 10 {
		return "", fmt.Errorf("%w: notification sequence must be a decimal integer", ErrInvalidRequest)
	}
	n, err := strconv.ParseUint(sequence, 10, 32)
	if err != nil || n == 0 {
		return "", fmt.Errorf("%w: notification sequence must be a positive decimal integer", ErrInvalidRequest)
	}
	return sequence, nil
}

func validateReaderName(readerName string) (string, error) {
	reader := strings.TrimSpace(readerName)
	reader = strings.TrimPrefix(reader, "pcsc:")
	if len(reader) > 256 {
		return "", fmt.Errorf("%w: reader name is too long", ErrInvalidRequest)
	}
	for _, r := range reader {
		if unicode.IsControl(r) {
			return "", fmt.Errorf("%w: reader name contains control characters", ErrInvalidRequest)
		}
	}
	return reader, nil
}

func validateAID(isdrAID string) (string, error) {
	aid := strings.ToUpper(strings.TrimSpace(isdrAID))
	if aid == "" {
		return "", nil
	}
	if len(aid) < 10 || len(aid) > 32 || len(aid)%2 != 0 {
		return "", fmt.Errorf("%w: AID must be 5-16 bytes of hexadecimal", ErrInvalidRequest)
	}
	if _, err := hex.DecodeString(aid); err != nil {
		return "", fmt.Errorf("%w: AID must be hexadecimal", ErrInvalidRequest)
	}
	return aid, nil
}

// RunOperation validates an allow-listed operation and invokes lpac with
// server-constructed arguments.
func (s *Service) RunOperation(ctx context.Context, readerName, isdrAID string, req OperationRequest, onProgress func(step string, data any)) (any, error) {
	args, err := BuildLPACArgs(req)
	if err != nil {
		return nil, err
	}
	readerName, err = validateReaderName(readerName)
	if err != nil {
		return nil, err
	}
	isdrAID, err = validateAID(isdrAID)
	if err != nil {
		return nil, err
	}

	bin := s.LPACBinary()
	if !s.Available() {
		return nil, fmt.Errorf("lpac binary not installed at %s", bin)
	}

	timeout := s.cfgMgr.Snapshot().HAL.ESIM.DownloadTimeout
	if timeout <= 0 {
		timeout = 300 * time.Second
	}
	rCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	if s.halMgr == nil {
		return runLPACProcess(rCtx, bin, args, "", readerName, isdrAID, onProgress)
	}

	act, err := s.halMgr.ActorByReader(readerName)
	if errors.Is(err, hal.ErrReaderNotFound) {
		_, _ = s.halMgr.ScanOnce(rCtx)
		act, err = s.halMgr.ActorByReader(readerName)
	}
	if err != nil {
		return nil, err
	}

	var result any
	execErr := act.Execute(rCtx, func(txCtx context.Context, sess hal.CardSession) error {
		sockPath, closeBridge, berr := startPCSCBridge(txCtx, sess)
		if berr != nil {
			return fmt.Errorf("start in-process PC/SC bridge for lpac: %w", berr)
		}
		defer closeBridge()

		var rerr error
		result, rerr = runLPACProcess(txCtx, bin, args, sockPath, "", isdrAID, onProgress)
		return rerr
	})
	if execErr != nil {
		return nil, execErr
	}

	if isProfileMutation(req.Operation) {
		_, _ = s.halMgr.RefreshReader(ctx, act.Identity().ReaderID)
	}
	return result, nil
}

func isProfileMutation(op string) bool {
	switch Operation(strings.ToLower(strings.TrimSpace(op))) {
	case OperationProfileDownload, OperationProfileEnable, OperationProfileDisable, OperationProfileDelete:
		return true
	default:
		return false
	}
}

func runLPACProcess(ctx context.Context, bin string, args []string, sockPath, readerName, isdrAID string, onProgress func(step string, data any)) (any, error) {
	cmd := exec.CommandContext(ctx, bin, args...)
	env := make([]string, 0, len(os.Environ())+4)
	for _, entry := range os.Environ() {
		if strings.HasPrefix(entry, "PCSCLITE_CSOCK_NAME=") ||
			strings.HasPrefix(entry, "LPAC_APDU=") ||
			strings.HasPrefix(entry, "LPAC_HTTP=") ||
			strings.HasPrefix(entry, "LPAC_APDU_PCSC_DRV_NAME=") ||
			strings.HasPrefix(entry, "LPAC_CUSTOM_ISD_R_AID=") {
			continue
		}
		env = append(env, entry)
	}
	env = append(env, "LPAC_APDU=pcsc", "LPAC_HTTP=curl")
	if sockPath != "" {
		env = append(env, "PCSCLITE_CSOCK_NAME="+sockPath)
	} else if readerName != "" {
		env = append(env, "LPAC_APDU_PCSC_DRV_NAME="+readerName)
	}
	if isdrAID != "" {
		env = append(env, "LPAC_CUSTOM_ISD_R_AID="+isdrAID)
	}
	cmd.Env = env

	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return nil, err
	}
	var stderr bytes.Buffer
	cmd.Stderr = &stderr

	if err := cmd.Start(); err != nil {
		return nil, err
	}

	var finalPayload struct {
		Code    int    `json:"code"`
		Message string `json:"message"`
		Data    any    `json:"data"`
	}
	gotFinal := false

	scanner := bufio.NewScanner(stdout)
	scanner.Buffer(make([]byte, 64*1024), 2*1024*1024)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}
		var envObj struct {
			Type    string          `json:"type"`
			Payload json.RawMessage `json:"payload"`
		}
		if json.Unmarshal([]byte(line), &envObj) != nil {
			continue
		}
		switch envObj.Type {
		case "progress":
			var p struct {
				Message string `json:"message"`
				Data    any    `json:"data"`
			}
			if json.Unmarshal(envObj.Payload, &p) == nil && onProgress != nil {
				onProgress(p.Message, p.Data)
			}
		case "lpa":
			if json.Unmarshal(envObj.Payload, &finalPayload) == nil {
				gotFinal = true
			}
		}
	}
	_ = cmd.Wait()

	if !gotFinal {
		return nil, fmt.Errorf("lpac exited without LPA result: %s", strings.TrimSpace(stderr.String()))
	}
	if finalPayload.Code != 0 {
		return nil, fmt.Errorf("eUICC operation %s failed (code=%d): %v", finalPayload.Message, finalPayload.Code, finalPayload.Data)
	}
	return finalPayload.Data, nil
}

func mustHex(s string) []byte {
	out := make([]byte, len(s)/2)
	for i := 0; i < len(out); i++ {
		var v byte
		_, _ = fmt.Sscanf(s[i*2:i*2+2], "%02x", &v)
		out[i] = v
	}
	return out
}
