package sms

import (
	"context"
	"fmt"
	"log/slog"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/zzzz0317/vowifigw/internal/config"
	"github.com/zzzz0317/vowifigw/internal/ims/ua"
	"github.com/zzzz0317/vowifigw/internal/sms/tpdu"
	"github.com/zzzz0317/vowifigw/internal/store"
)

type inflightPart struct {
	MessageID  int64
	LineID     string
	CallID     string
	RPRef      byte
	PartIdx    int
	TotalParts int
}

type apiSourceCtxKey struct{}

// WithAPISource marks an outbound SMS context as originating from the external HTTP SMS API.
func WithAPISource(ctx context.Context) context.Context {
	return context.WithValue(ctx, apiSourceCtxKey{}, true)
}

func isAPISource(ctx context.Context) bool {
	v, _ := ctx.Value(apiSourceCtxKey{}).(bool)
	return v
}

type messageTracker struct {
	MessageID  int64
	LineID     string
	Line       config.LineConfig
	Peer       string
	Body       string
	FromAPI    bool
	TotalParts int
	AckedParts int
	Failed     bool
}

// Engine handles 3GPP SMS-over-IP (MO & MT) for all active SIM lines, including:
//   - Persistent SQLite-backed multi-part concatenated SMS reassembly (with fallback flush timer if a part never arrives)
//   - P-Asserted-Identity + P-CSCF pinned socket MT `RP-ACK` delivery (eliminates carrier backlog re-pushes!)
//   - Automatic outbound long-SMS UDH splitting and exact `(LineID, In-Reply-To Call-ID, RP-Ref)` delivery report correlation!
type Engine struct {
	db           *store.Store
	logger       *slog.Logger
	onEvent      func(lineID string, rec store.MessageRecord)
	onAPIFailure func(line config.LineConfig, to, body, reason string)

	rpSeq     atomic.Uint32
	concatSeq atomic.Uint32

	mu       sync.Mutex
	byCallID map[string]*inflightPart // key = lineID + "|cid|" + callID
	byRPRef  map[string]*inflightPart // key = lineID + "|ref|" + rpRef
	trackers map[int64]*messageTracker
	timers   map[string]*time.Timer // partial concat flush timers
}

func NewEngine(db *store.Store, logger *slog.Logger, onEvent func(lineID string, rec store.MessageRecord)) *Engine {
	if logger == nil {
		logger = slog.Default()
	}
	return &Engine{
		db:       db,
		logger:   logger,
		onEvent:  onEvent,
		byCallID: make(map[string]*inflightPart),
		byRPRef:  make(map[string]*inflightPart),
		trackers: make(map[int64]*messageTracker),
		timers:   make(map[string]*time.Timer),
	}
}

// SetOnAPIFailure registers a callback invoked when an async SMSC RP-ERROR rejects an API-originated SMS.
func (e *Engine) SetOnAPIFailure(fn func(line config.LineConfig, to, body, reason string)) {
	e.mu.Lock()
	e.onAPIFailure = fn
	e.mu.Unlock()
}

// SendMOSMS encodes an arbitrary UTF-8 SMS (splitting into UDH multi-part RP-DATAs if long),
// stores the pending message in SQLite WAL, transmits each part over the line's IMS SIP UA,
// and tracks each part's async `RP-ACK` / `RP-ERROR` submit report!
func (e *Engine) SendMOSMS(ctx context.Context, line config.LineConfig, imsClient *ua.Client, toNumber, bodyText string) (store.MessageRecord, error) {
	if imsClient == nil {
		return store.MessageRecord{}, fmt.Errorf("IMS client is not registered for line %s", line.ID)
	}
	smsc := strings.TrimSpace(line.SMSC)
	if smsc == "" {
		return store.MessageRecord{}, fmt.Errorf("SMSC number is not configured for line %s", line.ID)
	}
	toNumber = strings.TrimSpace(toNumber)
	if toNumber == "" || bodyText == "" {
		return store.MessageRecord{}, fmt.Errorf("destination number and SMS text are required")
	}

	baseRef := byte((e.rpSeq.Add(8) % 240) + 1)
	concatRef := uint8(e.concatSeq.Add(1) & 0xFF)

	rpPayloads, rpRefs, err := tpdu.EncodeOutboundRPDATAMO(smsc, toNumber, bodyText, baseRef, concatRef)
	if err != nil {
		return store.MessageRecord{}, fmt.Errorf("encode 3GPP SMS TPDU: %w", err)
	}

	rec, err := e.db.AddMessage(ctx, store.MessageRecord{
		LineID:     line.ID,
		IMSI:       line.IMSI,
		Direction:  "out",
		Peer:       toNumber,
		Body:       bodyText,
		Status:     "pending",
		RPMsgRef:   int(rpRefs[0]),
		PartsTotal: len(rpPayloads),
	})
	if err != nil {
		return store.MessageRecord{}, err
	}

	e.mu.Lock()
	tr := &messageTracker{
		MessageID:  rec.ID,
		LineID:     line.ID,
		Line:       line,
		Peer:       toNumber,
		Body:       bodyText,
		FromAPI:    isAPISource(ctx),
		TotalParts: len(rpPayloads),
	}
	e.trackers[rec.ID] = tr
	e.mu.Unlock()

	realm := line.IMSRealm()
	// IMPORTANT: Never append ;user=phone to Request-URI (carriers like Telus reject with 400 SIP Parser Error!)
	reqURI := fmt.Sprintf("sip:%s@%s", smsc, realm)
	fromURI := imsClient.AssociatedURI()

	for idx, rpData := range rpPayloads {
		ref := rpRefs[idx]
		callID := fmt.Sprintf("sms-%s-%d-%d@%s", ua.RandomHex(6), rec.ID, idx+1, realm)
		if idx == 0 {
			rec.SIPCallID = callID
		}

		pInfo := &inflightPart{
			MessageID:  rec.ID,
			LineID:     line.ID,
			CallID:     callID,
			RPRef:      ref,
			PartIdx:    idx + 1,
			TotalParts: len(rpPayloads),
		}
		e.registerInflight(pInfo)

		msg := &ua.Message{
			Method:     "MESSAGE",
			RequestURI: reqURI,
			Body:       rpData,
		}
		imsClient.DecorateProtectedRequest(msg, ";+g.3gpp.smsip")
		msg.SetHeader("From", fmt.Sprintf("%s;tag=%s", fromURI, ua.RandomHex(5)))
		msg.SetHeader("To", fmt.Sprintf("<%s>", reqURI))
		msg.SetHeader("Call-ID", callID)
		msg.SetHeader("CSeq", fmt.Sprintf("%d MESSAGE", imsClient.NextCSeq()))
		msg.SetHeader("Accept-Contact", "*;+g.3gpp.smsip")
		msg.SetHeader("Request-Disposition", "no-fork")
		msg.SetHeader("Content-Type", "application/vnd.3gpp.sms")

		e.logger.Debug("sending MO SMS SIP MESSAGE",
			slog.String("line_id", line.ID),
			slog.String("call_id", callID),
			slog.String("req_uri", reqURI),
			slog.Int("rp_ref", int(ref)),
			slog.Int("part", idx+1),
			slog.Int("total", len(rpPayloads)),
		)
		resp, txErr := imsClient.SendRequestAndWait(ctx, msg, 12*time.Second)
		if txErr != nil || (resp.StatusCode != 200 && resp.StatusCode != 202) {
			errDetail := "IMS MESSAGE send timeout"
			if txErr != nil {
				errDetail = txErr.Error()
			} else if resp != nil {
				errDetail = fmt.Sprintf("SIP %d %s", resp.StatusCode, resp.Reason)
			}
			e.mu.Lock()
			tr.Failed = true
			delete(e.trackers, rec.ID)
			e.mu.Unlock()
			_ = e.db.UpdateMessageStatus(ctx, rec.ID, "failed", errDetail)
			rec.Status = "failed"
			rec.Error = errDetail
			if e.onEvent != nil {
				e.onEvent(line.ID, rec)
			}
			return rec, fmt.Errorf("MO SMS rejected: %s", errDetail)
		}
	}

	// SIP 202 Accepted received for all parts! Mark 'sent' while waiting for async SMSC RP-ACK submit reports.
	_ = e.db.UpdateMessageStatus(ctx, rec.ID, "sent", "")
	rec.Status = "sent"
	if e.onEvent != nil {
		e.onEvent(line.ID, rec)
	}
	return rec, nil
}

// HandleInboundSIPMessage processes an incoming SIP `MESSAGE` from the carrier P-CSCF:
//  1. Immediately sends SIP `200 OK`
//  2. Parses `application/vnd.3gpp.sms` (or plain-text SIP MESSAGE fallback)
//  3. For MT `RP-DATA`: immediately dispatches `RP-ACK` back over the pinned P-CSCF connection to `P-Asserted-Identity`,
//     reassembles UDH concatenated multi-part SMS in SQLite, persists complete message, and emits event!
//  4. For MT `RP-ACK` / `RP-ERROR` (submit report): correlates by `In-Reply-To` / `Call-ID` / `RP-Ref` and updates status to `delivered` or `failed`!
func (e *Engine) HandleInboundSIPMessage(ctx context.Context, line config.LineConfig, imsClient *ua.Client, req *ua.Message, replyFn func(*ua.Message) error) {
	e.logger.Debug("received MT SMS SIP MESSAGE",
		slog.String("line_id", line.ID),
		slog.String("call_id", req.CallID()),
		slog.String("content_type", req.Header("Content-Type")),
		slog.String("from", req.Header("From")),
		slog.String("pai", req.Header("P-Asserted-Identity")),
		slog.Int("bytes", len(req.Body)),
	)
	// Always acknowledge the SIP transaction immediately with 200 OK
	_ = replyFn(ua.BuildResponseFor(req, 200, "OK"))

	ct := strings.ToLower(strings.TrimSpace(req.Header("Content-Type")))
	if !strings.Contains(ct, "vnd.3gpp.sms") {
		// Standard plain-text SIP MESSAGE
		text := strings.TrimSpace(string(req.Body))
		if text == "" {
			return
		}
		sender := extractCleanPeer(req.Header("From"))
		rec, err := e.db.AddMessage(ctx, store.MessageRecord{
			LineID:    line.ID,
			IMSI:      line.IMSI,
			Direction: "in",
			Peer:      sender,
			Body:      text,
			Status:    "received",
			SIPCallID: req.CallID(),
		})
		if err == nil && e.onEvent != nil {
			e.onEvent(line.ID, rec)
		}
		return
	}

	inSMS, subReport, err := tpdu.ParseRPMessage(req.Body)
	if err != nil {
		e.logger.Warn("failed to parse 3GPP RP-SMS payload", slog.String("line_id", line.ID), slog.String("err", err.Error()))
		return
	}

	if subReport != nil {
		e.handleSubmitReport(ctx, line.ID, req, *subReport)
		return
	}

	if inSMS == nil {
		return
	}

	// CRITICAL (matches mt_rpack_routing.py fix): ALWAYS send 3GPP RP-ACK back to the SMSC's P-Asserted-Identity
	// directly over the established P-CSCF protected TCP transport (zero DNS lookup on internal SMSC FQDNs!)
	if imsClient != nil {
		if ackErr := e.sendMTRPACK(imsClient, req, inSMS.RPMsgRef); ackErr != nil {
			e.logger.Warn("failed to send MT SMS RP-ACK", slog.String("line_id", line.ID), slog.String("err", ackErr.Error()))
		}
	}

	if inSMS.IsBinaryOTA || strings.TrimSpace(inSMS.Text) == "" {
		e.logger.Info("dropped non-text / OTA binary SIM SMS after RP-ACK",
			slog.String("line_id", line.ID),
			slog.String("from", inSMS.Originating),
		)
		return
	}

	sender := inSMS.Originating
	if sender == "" {
		sender = extractCleanPeer(req.Header("From"))
	}

	// Single-part SMS -> persist & push immediately!
	if !inSMS.IsConcat || inSMS.TotalParts <= 1 {
		rec, err := e.db.AddMessage(ctx, store.MessageRecord{
			LineID:     line.ID,
			IMSI:       line.IMSI,
			Direction:  "in",
			Peer:       sender,
			Body:       inSMS.Text,
			Status:     "received",
			SIPCallID:  req.CallID(),
			RPMsgRef:   int(inSMS.RPMsgRef),
			PartsTotal: 1,
		})
		if err == nil && e.onEvent != nil {
			e.onEvent(line.ID, rec)
		}
		return
	}

	// Multi-part Concatenated SMS -> store fragment in SQLite WAL & assemble once all TotalParts arrive!
	parts, ferr := e.db.UpsertSMSFragment(ctx, store.SMSFragment{
		LineID:     line.ID,
		IMSI:       line.IMSI,
		Sender:     sender,
		ConcatRef:  inSMS.ConcatRef,
		TotalParts: inSMS.TotalParts,
		PartNum:    inSMS.PartNum,
		TextPart:   inSMS.Text,
	})
	if ferr != nil {
		e.logger.Error("store SMS fragment failed", slog.String("err", ferr.Error()))
		return
	}

	fragKey := fmt.Sprintf("%s|%s|%d|%d", line.ID, sender, inSMS.ConcatRef, inSMS.TotalParts)
	if len(parts) >= inSMS.TotalParts {
		e.cancelFlushTimer(fragKey)
		var full strings.Builder
		for _, p := range parts {
			full.WriteString(p.TextPart)
		}
		_ = e.db.DeleteSMSFragments(ctx, line.ID, sender, inSMS.ConcatRef, inSMS.TotalParts)

		rec, err := e.db.AddMessage(ctx, store.MessageRecord{
			LineID:     line.ID,
			IMSI:       line.IMSI,
			Direction:  "in",
			Peer:       sender,
			Body:       full.String(),
			Status:     "received",
			SIPCallID:  req.CallID(),
			RPMsgRef:   int(inSMS.RPMsgRef),
			PartsTotal: inSMS.TotalParts,
		})
		if err == nil {
			e.logger.Info("reassembled concatenated multi-part SMS",
				slog.String("line_id", line.ID),
				slog.String("from", sender),
				slog.Int("parts", inSMS.TotalParts),
			)
			if e.onEvent != nil {
				e.onEvent(line.ID, rec)
			}
		}
		return
	}

	// Schedule a 45-second graceful fallback timer so even if carrier loses 1 fragment, user never loses received parts!
	e.schedulePartialFlush(fragKey, line.ID, line.IMSI, sender, inSMS.ConcatRef, inSMS.TotalParts)
}

func (e *Engine) sendMTRPACK(imsClient *ua.Client, incomingReq *ua.Message, rpRef byte) error {
	// Target = P-Asserted-Identity of incoming MESSAGE (SMSC signalling URI), falling back to From URI
	targetURI := extractURIInsideAngleBrackets(incomingReq.Header("P-Asserted-Identity"))
	if targetURI == "" {
		targetURI = extractURIInsideAngleBrackets(incomingReq.Header("From"))
	}
	if targetURI == "" {
		targetURI = "sip:" + imsClient.PCSCFIP().String()
	}
	if !strings.Contains(strings.ToLower(targetURI), "transport=") {
		targetURI += ";transport=tcp"
	}

	ackMsg := &ua.Message{
		Method:     "MESSAGE",
		RequestURI: targetURI,
		Body:       tpdu.BuildRPACKMO(rpRef),
	}
	imsClient.DecorateProtectedRequest(ackMsg, ";+g.3gpp.smsip")
	assoc := imsClient.AssociatedURI()
	ackMsg.SetHeader("From", fmt.Sprintf("%s;tag=%s", assoc, ua.RandomHex(5)))
	ackMsg.SetHeader("To", fmt.Sprintf("<%s>", targetURI))
	ackMsg.SetHeader("Call-ID", ua.RandomHex(10)+"@rpack")
	if origCID := incomingReq.CallID(); origCID != "" {
		ackMsg.SetHeader("In-Reply-To", origCID)
	}
	ackMsg.SetHeader("CSeq", fmt.Sprintf("%d MESSAGE", imsClient.NextCSeq()))
	ackMsg.SetHeader("Accept-Contact", "*;+g.3gpp.smsip")
	ackMsg.SetHeader("Allow", "MESSAGE")
	ackMsg.SetHeader("Request-Disposition", "no-fork")
	ackMsg.SetHeader("Content-Type", "application/vnd.3gpp.sms")

	e.logger.Debug("sending MT SMS RP-ACK",
		slog.String("target_uri", targetURI),
		slog.Int("rp_ref", int(rpRef)),
	)
	// Write directly onto the connected P-CSCF stream (zero DNS resolution on internal carrier FQDNs!)
	return imsClient.WriteProtected(ackMsg)
}

func (e *Engine) handleSubmitReport(ctx context.Context, lineID string, req *ua.Message, rep tpdu.SubmitReport) {
	inReplyTo := strings.TrimSpace(req.Header("In-Reply-To"))
	if inReplyTo == "" {
		// Many carriers set submit-report Call-ID to "<our-call-id>:sm-submit-report"
		cid := req.CallID()
		if idx := strings.Index(cid, ":sm-submit-report"); idx > 0 {
			inReplyTo = cid[:idx]
		}
	}

	e.mu.Lock()
	var part *inflightPart
	if inReplyTo != "" {
		part = e.byCallID[lineID+"|cid|"+inReplyTo]
	}
	if part == nil {
		part = e.byRPRef[fmt.Sprintf("%s|ref|%d", lineID, rep.RPMsgRef)]
	}

	var finalStatus string
	var finalErr string
	var msgID int64
	var notifyAPIFail bool
	var failLine config.LineConfig
	var failTo, failBody string
	var apiFailCB func(config.LineConfig, string, string, string)

	if part != nil {
		delete(e.byCallID, lineID+"|cid|"+part.CallID)
		delete(e.byRPRef, fmt.Sprintf("%s|ref|%d", lineID, part.RPRef))
		msgID = part.MessageID
		if tr := e.trackers[msgID]; tr != nil {
			if !rep.Success {
				if tr.FromAPI && !tr.Failed {
					notifyAPIFail = true
					failLine = tr.Line
					failTo = tr.Peer
					failBody = tr.Body
					apiFailCB = e.onAPIFailure
				}
				tr.Failed = true
				finalStatus = "failed"
				finalErr = fmt.Sprintf("SMSC rejected SMS: %s (RP-Cause %d)", rep.Reason, rep.Cause)
				delete(e.trackers, msgID)
			} else {
				tr.AckedParts++
				if tr.AckedParts >= tr.TotalParts && !tr.Failed {
					finalStatus = "delivered"
					delete(e.trackers, msgID)
				}
			}
		}
	}
	e.mu.Unlock()

	if msgID > 0 && finalStatus != "" {
		_ = e.db.UpdateMessageStatus(ctx, msgID, finalStatus, finalErr)
		if e.onEvent != nil {
			e.onEvent(lineID, store.MessageRecord{
				ID:        msgID,
				LineID:    lineID,
				Direction: "out",
				Status:    finalStatus,
				Error:     finalErr,
				UpdatedAt: time.Now().UTC(),
			})
		}
		if notifyAPIFail && apiFailCB != nil {
			apiFailCB(failLine, failTo, failBody, finalErr)
		}
		return
	}

	// Database fallback lookup if gateway restarted between send and report
	st := "delivered"
	var errTxt string
	if !rep.Success {
		st = "failed"
		errTxt = fmt.Sprintf("SMSC rejected SMS: %s (RP-Cause %d)", rep.Reason, rep.Cause)
	}
	if dbID, err := e.db.UpdateMessageStatusByRef(ctx, lineID, inReplyTo, int(rep.RPMsgRef), st, errTxt); err == nil && dbID > 0 && e.onEvent != nil {
		e.onEvent(lineID, store.MessageRecord{
			ID:        dbID,
			LineID:    lineID,
			Direction: "out",
			Status:    st,
			Error:     errTxt,
			UpdatedAt: time.Now().UTC(),
		})
	}
}

func (e *Engine) registerInflight(p *inflightPart) {
	e.mu.Lock()
	e.byCallID[p.LineID+"|cid|"+p.CallID] = p
	e.byRPRef[fmt.Sprintf("%s|ref|%d", p.LineID, p.RPRef)] = p
	e.mu.Unlock()
}

func (e *Engine) cancelFlushTimer(key string) {
	e.mu.Lock()
	if t, ok := e.timers[key]; ok {
		t.Stop()
		delete(e.timers, key)
	}
	e.mu.Unlock()
}

func (e *Engine) schedulePartialFlush(key, lineID, imsi, sender string, concatRef, totalParts int) {
	e.mu.Lock()
	if old, ok := e.timers[key]; ok {
		old.Stop()
	}
	e.timers[key] = time.AfterFunc(45*time.Second, func() {
		e.mu.Lock()
		delete(e.timers, key)
		e.mu.Unlock()

		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()

		// Re-query remaining fragments by inserting nothing / checking if still un-assembled
		parts, err := e.queryFragmentsForFlush(ctx, lineID, sender, concatRef, totalParts)
		if err != nil || len(parts) == 0 {
			return
		}
		var sb strings.Builder
		partMap := make(map[int]string, len(parts))
		for _, p := range parts {
			partMap[p.PartNum] = p.TextPart
		}
		for idx := 1; idx <= totalParts; idx++ {
			if txt, ok := partMap[idx]; ok {
				sb.WriteString(txt)
			} else {
				sb.WriteString("[...missing part...]")
			}
		}
		_ = e.db.DeleteSMSFragments(ctx, lineID, sender, concatRef, totalParts)
		rec, aerr := e.db.AddMessage(ctx, store.MessageRecord{
			LineID:     lineID,
			IMSI:       imsi,
			Direction:  "in",
			Peer:       sender,
			Body:       sb.String(),
			Status:     "received",
			PartsTotal: totalParts,
		})
		if aerr == nil && e.onEvent != nil {
			e.onEvent(lineID, rec)
		}
	})
	e.mu.Unlock()
}

func (e *Engine) queryFragmentsForFlush(ctx context.Context, lineID, sender string, concatRef, totalParts int) ([]store.SMSFragment, error) {
	return e.db.QuerySMSFragments(ctx, lineID, sender, concatRef, totalParts)
}

func extractURIInsideAngleBrackets(hdr string) string {
	s := strings.TrimSpace(hdr)
	if s == "" {
		return ""
	}
	if l := strings.IndexByte(s, '<'); l >= 0 {
		if r := strings.IndexByte(s[l:], '>'); r > 1 {
			return strings.TrimSpace(s[l+1 : l+r])
		}
	}
	if semi := strings.IndexByte(s, ';'); semi > 0 {
		return strings.TrimSpace(s[:semi])
	}
	return s
}

func extractCleanPeer(hdr string) string {
	u := extractURIInsideAngleBrackets(hdr)
	u = strings.TrimPrefix(u, "sip:")
	u = strings.TrimPrefix(u, "sips:")
	u = strings.TrimPrefix(u, "tel:")
	if at := strings.IndexByte(u, '@'); at > 0 {
		u = u[:at]
	}
	if semi := strings.IndexByte(u, ';'); semi > 0 {
		u = u[:semi]
	}
	return strings.TrimSpace(u)
}
