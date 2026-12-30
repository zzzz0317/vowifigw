package sipserver

import (
	"context"
	"encoding/binary"
	"fmt"
	"log/slog"
	"net"
	"time"

	"github.com/zzzz0317/vowifigw/internal/ims/media"
	"github.com/zzzz0317/vowifigw/internal/ims/ua"
	"github.com/zzzz0317/vowifigw/internal/store"
)

// BrowserDialCallbacks receives live state transitions and media frames for a browser-originated VoWiFi call.
type BrowserDialCallbacks struct {
	OnDialing   func(callID string, startedAt time.Time)
	OnRinging   func(callID string)
	OnConnected func(callID string, answeredAt time.Time)
	OnPCMDown   func(pcm16LE []byte)
	OnEnded     func(callID, reason string)
}

// DialFromBrowser initiates an outbound VoWiFi voice call from the WebUI Softphone!
// Audio is streamed bidirectionally as 20ms 8kHz 16-bit PCM frames over WebSocket <-> AMR-NB RTP inside the SIM's VirtualNIC!
func (s *Server) DialFromBrowser(ctx context.Context, lineID, dialNum string, cb BrowserDialCallbacks) (string, error) {
	s.mu.RLock()
	lb := s.lines[lineID]
	s.mu.RUnlock()
	if lb == nil || lb.IMS == nil || lb.VNIC == nil {
		return "", fmt.Errorf("line %s is not registered to IMS", lineID)
	}

	imsRTPPort := uint16(35000 + (s.rtpNext.Add(2) % 4000))
	imsUDP, err := lb.VNIC.ListenUDP(imsRTPPort, lb.IMS.LocalIP().Is6())
	if err != nil {
		return "", fmt.Errorf("bind inner VirtualNIC audio port: %w", err)
	}

	realm := lb.Line.IMSRealm()
	callID := "webcall-" + ua.RandomHex(8) + "@" + realm
	targetURI := imsTargetURI(dialNum, realm)
	offerSDP := media.BuildIMSSDP(lb.IMS.LocalIP(), imsRTPPort, 96, false)

	inv := &ua.Message{
		Method:     "INVITE",
		RequestURI: targetURI,
		Body:       []byte(offerSDP),
	}
	lb.IMS.DecorateProtectedRequest(inv, `;+g.3gpp.icsi-ref="urn%3Aurn-7%3A3gpp-service.ims.icsi.mmtel";audio`)
	inv.SetHeader("Contact", lb.IMS.VoiceContactHeader())
	fromHdr := fmt.Sprintf("%s;tag=%s", lb.IMS.AssociatedURI(), ua.RandomHex(6))
	inv.SetHeader("From", fromHdr)
	inv.SetHeader("To", fmt.Sprintf("<%s>", targetURI))
	inv.SetHeader("Call-ID", callID)
	inv.SetHeader("CSeq", fmt.Sprintf("%d INVITE", lb.IMS.NextCSeq()))
	inv.SetHeader("Accept-Contact", `*;+g.3gpp.icsi-ref="urn%3Aurn-7%3A3gpp-service.ims.icsi.mmtel"`)
	inv.SetHeader("Allow", "INVITE, ACK, CANCEL, BYE, PRACK, UPDATE, OPTIONS, MESSAGE, NOTIFY")
	inv.SetHeader("Supported", "100rel, precondition")
	inv.SetHeader("P-Early-Media", "supported")
	inv.SetHeader("Content-Type", "application/sdp")

	startedAt := time.Now().UTC()
	callRec := s.recordAddCall(store.CallRecord{
		LineID:    lineID,
		IMSI:      lb.Line.IMSI,
		Direction: "out",
		Peer:      dialNum,
		SIPCallID: callID,
		Via:       "browser",
		Status:    "dialing",
		StartedAt: startedAt,
	})

	ringCtx, cancelInvite := context.WithTimeout(ctx, s.cfgMgr.Snapshot().SIP.RingTimeout)

	bc := &BrowserAudioCall{
		CallID:    callID,
		LineID:    lineID,
		Direction: "out",
		Peer:      dialNum,
		imsUDP:    imsUDP,
		amrPT:     96,
		dtmfPT:    101,
		seq:       1,
		ts:        160,
		onPCMDown: cb.OnPCMDown,
		logger:    s.logger,
	}
	ac := &activeCall{
		DBRecordID:       callRec.ID,
		LineID:           lineID,
		Direction:        "out",
		Peer:             dialNum,
		Via:              "browser",
		State:            "dialing",
		StartedAt:        startedAt,
		IMSCallID:        callID,
		PendingOutINVITE: inv,
		CancelInvite:     cancelInvite,
	}
	s.mu.Lock()
	s.browserSinks[callID] = bc
	s.callsByIMS[callID] = ac
	s.mu.Unlock()
	s.logger.Info("initiating outbound VoWiFi call from WebUI Softphone",
		slog.String("line_id", lineID),
		slog.String("dial_num", dialNum),
		slog.String("call_id", callID),
		slog.Int("ims_rtp_port", int(imsRTPPort)),
	)

	if cb.OnDialing != nil {
		cb.OnDialing(callID, startedAt)
	}
	s.notifyActiveCalls()

	go func() {
		defer cancelInvite()

		var earlyAnswerSDP []byte
		captureSDP := captureIMSProvisionalSDP(&earlyAnswerSDP)
		resp, txErr := lb.IMS.SendInviteAndWait(ringCtx, inv, s.cfgMgr.Snapshot().SIP.RingTimeout, func(prov *ua.Message) {
			captureSDP(prov)
			becameRinging := false
			s.mu.Lock()
			ac.GotIMSProvisional = true
			if prov != nil && prov.StatusCode >= 180 && prov.StatusCode < 200 && ac.State == "dialing" {
				ac.State = "ringing"
				becameRinging = true
			}
			s.mu.Unlock()
			if becameRinging {
				s.recordCallRinging(callRec.ID)
				s.notifyActiveCalls()
				if cb.OnRinging != nil {
					cb.OnRinging(callID)
				}
			}
		})
		if txErr != nil || resp.StatusCode != 200 {
			s.mu.Lock()
			if s.browserSinks[callID] == bc {
				delete(s.browserSinks, callID)
			}
			if s.callsByIMS[callID] == ac {
				delete(s.callsByIMS, callID)
			}
			s.mu.Unlock()
			bc.Close()
			s.notifyActiveCalls()
			if ac.finalized.Load() {
				return
			}

			status := "failed"
			reason := "call unanswered or rejected"
			if txErr != nil {
				reason = txErr.Error()
				s.logger.Warn("WebUI Softphone outbound INVITE failed",
					slog.String("line_id", lineID),
					slog.String("call_id", callID),
					slog.String("err", txErr.Error()),
				)
			} else if resp != nil {
				reason = fmt.Sprintf("SIP %d %s", resp.StatusCode, resp.Reason)
				status = sipStatusToCallDisposition(resp.StatusCode)
				s.logger.Info("WebUI Softphone outbound INVITE received non-200 response",
					slog.String("line_id", lineID),
					slog.String("call_id", callID),
					slog.Int("status", resp.StatusCode),
					slog.String("reason", resp.Reason),
				)
			}
			s.finalizeCallOnce(ac, status, reason)
			if cb.OnEnded != nil {
				cb.OnEnded(callID, reason)
			}
			return
		}

		// Send SIP ACK using reversed dialog Record-Route set (RFC 3261 §12.1.2)!
		dialogRoutes := ua.ExtractDialogRouteSet(resp, true)
		peerContact := extractContactOrDefault(resp, targetURI)
		ack := &ua.Message{Method: "ACK", RequestURI: peerContact}
		lb.IMS.DecorateInDialogRequest(ack, dialogRoutes, true)
		ack.SetHeader("From", fromHdr)
		ack.SetHeader("To", resp.Header("To"))
		ack.SetHeader("Call-ID", callID)
		cseqNum, _ := inv.CSeq()
		ack.SetHeader("CSeq", fmt.Sprintf("%d ACK", cseqNum))
		if err := lb.IMS.WriteProtected(ack); err != nil {
			s.logger.Warn("WebUI Softphone failed to send ACK to IMS P-CSCF",
				slog.String("call_id", callID),
				slog.String("err", err.Error()),
			)
		}

		answerSDP := imsAnswerSDP(resp, earlyAnswerSDP)
		imsSDP, serr := media.ParseSDP(string(answerSDP))
		if serr != nil {
			s.logger.Warn("WebUI Softphone failed to parse carrier SDP in outbound 200 OK",
				slog.String("line_id", lineID),
				slog.String("call_id", callID),
				slog.String("err", serr.Error()),
				slog.String("raw_sdp", string(answerSDP)),
			)
			s.sendIMSBYE(lb, peerContact, fromHdr, resp.Header("To"), callID, dialogRoutes)
			s.mu.Lock()
			if s.browserSinks[callID] == bc {
				delete(s.browserSinks, callID)
			}
			if s.callsByIMS[callID] == ac {
				delete(s.callsByIMS, callID)
			}
			s.mu.Unlock()
			bc.Close()
			s.notifyActiveCalls()
			s.finalizeCallOnce(ac, "failed", "invalid carrier SDP")
			if cb.OnEnded != nil {
				cb.OnEnded(callID, "invalid carrier SDP")
			}
			return
		}

		bc.codec = media.NewAMRCodecWithFmtp(imsSDP.OctetAligned, imsSDP.AMRFmtp)
		bc.amrPT = imsSDP.AMRPayload
		if imsSDP.DTMFPayload > 0 {
			bc.dtmfPT = imsSDP.DTMFPayload
		}
		bc.imsTarget = &net.UDPAddr{IP: net.IP(imsSDP.Addr.AsSlice()), Port: int(imsSDP.Port)}

		answeredAt := time.Now().UTC()
		s.mu.Lock()
		if s.callsByIMS[callID] != ac {
			s.mu.Unlock()
			s.sendIMSBYE(lb, peerContact, fromHdr, resp.Header("To"), callID, dialogRoutes)
			bc.Close()
			return
		}
		ac.IMSPeerURI = peerContact
		ac.IMSFrom = fromHdr
		ac.IMSTo = resp.Header("To")
		ac.IMSRoutes = dialogRoutes
		ac.IMSSDPBody = offerSDP
		ac.Answered = true
		ac.State = "connected"
		ac.AnsweredAt = &answeredAt
		ac.PendingOutINVITE = nil
		ac.CancelInvite = nil
		s.mu.Unlock()

		s.recordCallAnswered(callRec.ID, "browser", answeredAt)
		s.notifyActiveCalls()
		if cb.OnConnected != nil {
			cb.OnConnected(callID, answeredAt)
		}
		s.logger.Info("WebUI Softphone outbound call answered",
			slog.String("line_id", lineID),
			slog.String("call_id", callID),
			slog.Int("ims_rtp_port", int(imsRTPPort)),
			slog.String("ims_target", bc.imsTarget.String()),
			slog.Int("amr_pt", int(imsSDP.AMRPayload)),
			slog.Int("dtmf_pt", int(bc.dtmfPT)),
			slog.Bool("octet_aligned", imsSDP.OctetAligned),
		)
		bc.readIMSAudioLoop(func(reason string) {
			s.mu.Lock()
			if s.browserSinks[callID] == bc {
				delete(s.browserSinks, callID)
			}
			removed := false
			if s.callsByIMS[callID] == ac {
				delete(s.callsByIMS, callID)
				removed = true
			}
			s.mu.Unlock()
			if removed {
				s.finalizeCallOnce(ac, "ended", reason)
				s.notifyActiveCalls()
			}
			if cb.OnEnded != nil {
				cb.OnEnded(callID, reason)
			}
		})
	}()

	return callID, nil
}

// AnswerFromBrowser answers an incoming ringing VoWiFi call directly from the WebUI Softphone!
func (s *Server) AnswerFromBrowser(callID string, onPCMDown func(pcm16LE []byte), onEnded func(reason string)) (time.Time, error) {
	s.logger.Info("answering incoming call from WebUI Softphone", slog.String("call_id", callID))
	s.mu.RLock()
	bc := s.browserSinks[callID]
	ac := s.callsByIMS[callID]
	var lb *LineBridge
	if bc != nil {
		lb = s.lines[bc.LineID]
	}
	s.mu.RUnlock()
	if bc == nil || bc.inboundReq == nil || (ac != nil && ac.Answered) || lb == nil || lb.IMS == nil || lb.VNIC == nil {
		s.logger.Warn("cannot answer incoming call from WebUI Softphone: call not ringing or line offline",
			slog.String("call_id", callID),
			slog.Bool("has_bc", bc != nil),
			slog.Bool("has_inbound_req", bc != nil && bc.inboundReq != nil),
			slog.Bool("already_answered", ac != nil && ac.Answered),
			slog.Bool("has_line_bridge", lb != nil && lb.IMS != nil && lb.VNIC != nil),
		)
		return time.Time{}, fmt.Errorf("incoming call %s is no longer ringing", callID)
	}

	imsSDP, err := media.ParseSDP(string(bc.inboundReq.Body))
	if err != nil {
		s.logger.Warn("WebUI Softphone failed to parse carrier SDP in inbound INVITE",
			slog.String("call_id", callID),
			slog.String("line_id", bc.LineID),
			slog.String("err", err.Error()),
			slog.String("raw_sdp", string(bc.inboundReq.Body)),
		)
		return time.Time{}, err
	}
	imsRTPPort := uint16(35000 + (s.rtpNext.Add(2) % 4000))
	imsUDP, err := lb.VNIC.ListenUDP(imsRTPPort, imsSDP.Addr.Is6())
	if err != nil {
		s.logger.Warn("WebUI Softphone failed to bind inner VirtualNIC RTP port",
			slog.String("call_id", callID),
			slog.String("line_id", bc.LineID),
			slog.Int("ims_rtp_port", int(imsRTPPort)),
			slog.String("err", err.Error()),
		)
		return time.Time{}, err
	}

	bc.imsUDP = imsUDP
	bc.imsTarget = &net.UDPAddr{IP: net.IP(imsSDP.Addr.AsSlice()), Port: int(imsSDP.Port)}
	bc.codec = media.NewAMRCodecWithFmtp(imsSDP.OctetAligned, imsSDP.AMRFmtp)
	bc.amrPT = imsSDP.AMRPayload
	bc.dtmfPT = imsSDP.DTMFPayload
	bc.seq = 1
	bc.ts = 160
	bc.onPCMDown = onPCMDown
	if bc.logger == nil {
		bc.logger = s.logger
	}

	resp200 := ua.BuildResponseForWithTag(bc.inboundReq, 200, "OK", bc.localToTag)
	resp200.SetHeader("Contact", lb.IMS.VoiceContactHeader())
	resp200.SetHeader("Allow", "INVITE, ACK, CANCEL, BYE, PRACK, UPDATE, OPTIONS, MESSAGE, NOTIFY")
	applySessionTimerHeaders(bc.inboundReq, resp200)
	resp200.AddHeader("Content-Type", "application/sdp")
	sdpAnswer := media.BuildIMSSDPAnswer(lb.IMS.LocalIP(), imsRTPPort, imsSDP)
	resp200.Body = []byte(sdpAnswer)
	if err := bc.inboundReply(resp200); err != nil {
		s.logger.Warn("WebUI Softphone failed to send 200 OK answer to IMS P-CSCF",
			slog.String("call_id", callID),
			slog.String("line_id", bc.LineID),
			slog.String("err", err.Error()),
		)
		bc.Close()
		return time.Time{}, err
	}

	answeredAt := time.Now().UTC()
	dialogRoutes := ua.ExtractDialogRouteSet(bc.inboundReq, false)
	var (
		lanPeer localSIPPeer
		lanInv  *ua.Message
		lanRTP  *net.UDPConn
	)
	s.mu.Lock()
	ac = s.callsByIMS[callID]
	if ac == nil {
		ac = &activeCall{
			LineID:    bc.LineID,
			Direction: "in",
			Peer:      bc.Peer,
			IMSCallID: callID,
			StartedAt: answeredAt,
		}
		s.callsByIMS[callID] = ac
	} else {
		lanPeer = ac.LANPeer
		lanInv = ac.PendingLANInv
		lanRTP = ac.PendingLANRTP
		if ac.LANCallID != "" {
			delete(s.callsByLAN, ac.LANCallID)
		}
		ac.LANPeer = nil
		ac.LANCallID = ""
		ac.LANFrom = ""
		ac.LANTo = ""
		ac.LANContact = ""
		ac.SIPUser = ""
		ac.PendingLANInv = nil
		ac.PendingLANRTP = nil
	}
	ac.Via = "browser"
	ac.State = "connected"
	ac.Answered = true
	ac.AnsweredAt = &answeredAt
	ac.IMSPeerURI = extractContactOrDefault(bc.inboundReq, "")
	ac.IMSFrom = resp200.Header("To")
	ac.IMSTo = bc.inboundReq.Header("From")
	ac.IMSRoutes = dialogRoutes
	ac.IMSSDPBody = sdpAnswer
	ac.PendingIMSReq = nil
	ac.PendingIMSReply = nil
	s.mu.Unlock()

	if lanRTP != nil {
		_ = lanRTP.Close()
	}
	if lanPeer != nil && lanInv != nil {
		if cancelMsg := buildLANCancelFromInvite(lanInv); cancelMsg != nil {
			s.writeLocalSIP(lanPeer, cancelMsg)
		}
	}
	s.recordCallAnswered(ac.DBRecordID, "browser", answeredAt)
	s.notifyActiveCalls()

	s.logger.Info("answered incoming VoWiFi call via WebUI Softphone",
		slog.String("call_id", callID),
		slog.String("line_id", bc.LineID),
		slog.Int("ims_rtp_port", int(imsRTPPort)),
		slog.String("ims_target", bc.imsTarget.String()),
		slog.Int("amr_pt", int(imsSDP.AMRPayload)),
		slog.Int("dtmf_pt", int(imsSDP.DTMFPayload)),
		slog.Bool("octet_aligned", imsSDP.OctetAligned),
	)
	go bc.readIMSAudioLoop(func(reason string) {
		s.mu.Lock()
		if s.browserSinks[callID] == bc {
			delete(s.browserSinks, callID)
		}
		removed := false
		if s.callsByIMS[callID] == ac {
			delete(s.callsByIMS, callID)
			removed = true
		}
		s.mu.Unlock()
		if removed {
			s.finalizeCallOnce(ac, "ended", reason)
			s.notifyActiveCalls()
		}
		if onEnded != nil {
			onEnded(reason)
		}
	})
	return answeredAt, nil
}

func (b *BrowserAudioCall) getLogger() *slog.Logger {
	if b.logger == nil {
		return slog.Default()
	}
	return b.logger
}

// PushBrowserPCM16 encodes a 320-byte (160 samples @ 8kHz) little-endian 16-bit PCM frame from browser mic into AMR-NB RTP!
func (s *Server) PushBrowserPCM16(callID string, pcm16LE []byte) {
	if len(pcm16LE) < 320 {
		return
	}
	s.mu.RLock()
	bc := s.browserSinks[callID]
	s.mu.RUnlock()
	if bc == nil || bc.codec == nil || bc.imsUDP == nil || bc.imsTarget == nil {
		return
	}

	samples := make([]int16, 160)
	for i := 0; i < 160; i++ {
		samples[i] = int16(binary.LittleEndian.Uint16(pcm16LE[i*2 : i*2+2]))
	}
	amrPayload, err := bc.codec.PCM16ToAMRPayload(samples)
	if err != nil {
		if bc.codecErrs.Add(1) == 1 {
			bc.getLogger().Warn("WebUI Softphone AMR encode error",
				slog.String("call_id", callID),
				slog.String("err", err.Error()),
			)
		}
		return
	}

	rtp := make([]byte, 12+len(amrPayload))
	rtp[0] = 0x80
	rtp[1] = bc.amrPT
	binary.BigEndian.PutUint16(rtp[2:4], bc.seq)
	binary.BigEndian.PutUint32(rtp[4:8], bc.ts)
	binary.BigEndian.PutUint32(rtp[8:12], 0x57454232)
	copy(rtp[12:], amrPayload)
	bc.seq++
	bc.ts += 160

	if _, err := bc.imsUDP.WriteTo(rtp, bc.imsTarget); err != nil {
		if bc.txErrs.Add(1) == 1 {
			bc.getLogger().Warn("WebUI Softphone uplink RTP write failed",
				slog.String("call_id", callID),
				slog.String("target", bc.imsTarget.String()),
				slog.String("err", err.Error()),
			)
		}
		return
	}
	if bc.txPkts.Add(1) == 1 {
		bc.getLogger().Debug("WebUI Softphone sent first uplink AMR RTP packet",
			slog.String("call_id", callID),
			slog.String("target", bc.imsTarget.String()),
			slog.Int("amr_pt", int(bc.amrPT)),
			slog.Int("bytes", len(rtp)),
		)
	}
}

// SendBrowserDTMF transmits an RFC 4733 telephone-event RTP packet over the active browser call.
func (s *Server) SendBrowserDTMF(callID string, digit byte) {
	s.mu.RLock()
	bc := s.browserSinks[callID]
	s.mu.RUnlock()
	if bc == nil || bc.imsUDP == nil || bc.imsTarget == nil {
		return
	}
	var ev byte
	switch {
	case digit >= '0' && digit <= '9':
		ev = digit - '0'
	case digit == '*':
		ev = 10
	case digit == '#':
		ev = 11
	default:
		return
	}
	pt := bc.dtmfPT
	if pt == 0 {
		return
	}
	for i := 0; i < 3; i++ {
		endBit := byte(0)
		if i == 2 {
			endBit = 0x80
		}
		payload := []byte{ev, endBit | 10, 0x01, 0xE0}
		rtp := make([]byte, 16)
		rtp[0] = 0x80
		rtp[1] = pt
		if i == 0 {
			rtp[1] |= 0x80
		}
		binary.BigEndian.PutUint16(rtp[2:4], bc.seq)
		binary.BigEndian.PutUint32(rtp[4:8], bc.ts)
		binary.BigEndian.PutUint32(rtp[8:12], 0x57454232)
		copy(rtp[12:], payload)
		bc.seq++
		_, _ = bc.imsUDP.WriteTo(rtp, bc.imsTarget)
	}
	bc.ts += 480
}

// HangupBrowserCall terminates an active or ringing browser call cleanly (sending CANCEL, BYE, or 603 Decline to IMS).
func (s *Server) HangupBrowserCall(callID string) {
	s.mu.Lock()
	bc := s.browserSinks[callID]
	delete(s.browserSinks, callID)
	ac := s.callsByIMS[callID]
	delete(s.callsByIMS, callID)
	if ac != nil && ac.LANCallID != "" {
		delete(s.callsByLAN, ac.LANCallID)
	}
	var lb *LineBridge
	if bc != nil {
		lb = s.lines[bc.LineID]
	} else if ac != nil {
		lb = s.lines[ac.LineID]
	}
	s.mu.Unlock()

	s.logger.Info("hanging up WebUI Softphone call",
		slog.String("call_id", callID),
		slog.Bool("was_answered", ac != nil && ac.Answered),
	)

	// Case 1: Outbound unanswered call -> cancel context and send CANCEL if IMS sent 1xx.
	if ac != nil && !ac.Answered && ac.Direction == "out" {
		if ac.CancelInvite != nil {
			ac.CancelInvite()
		}
		if ac.GotIMSProvisional && ac.PendingOutINVITE != nil && lb != nil && lb.IMS != nil {
			if cancelMsg := buildIMSCancelFromInvite(ac.PendingOutINVITE); cancelMsg != nil {
				if err := lb.IMS.WriteProtected(cancelMsg); err != nil {
					s.logger.Warn("WebUI Softphone failed to send CANCEL to IMS P-CSCF",
						slog.String("call_id", callID),
						slog.String("err", err.Error()),
					)
				}
			}
		}
		if bc != nil {
			bc.Close()
		}
		s.finalizeCallOnce(ac, "cancelled", "local hangup")
		s.notifyActiveCalls()
		return
	}

	// Case 2: Inbound unanswered call -> send 603 Decline to IMS and CANCEL any ringing LAN SIP peer.
	if (ac == nil || !ac.Answered) && ((bc != nil && bc.inboundReq != nil) || (ac != nil && ac.Direction == "in")) {
		if bc != nil && bc.inboundReq != nil && bc.inboundReply != nil {
			if err := bc.inboundReply(ua.BuildResponseForWithTag(bc.inboundReq, 603, "Decline", bc.localToTag)); err != nil {
				s.logger.Warn("WebUI Softphone failed to send 603 Decline to IMS P-CSCF",
					slog.String("call_id", callID),
					slog.String("err", err.Error()),
				)
			}
		} else if ac != nil && ac.PendingIMSReq != nil && ac.PendingIMSReply != nil {
			if err := ac.PendingIMSReply(ua.BuildResponseForWithTag(ac.PendingIMSReq, 603, "Decline", ac.PendingIMSToTag)); err != nil {
				s.logger.Warn("WebUI Softphone failed to send 603 Decline to IMS P-CSCF",
					slog.String("call_id", callID),
					slog.String("err", err.Error()),
				)
			}
		}
		if ac != nil {
			if ac.PendingLANRTP != nil {
				_ = ac.PendingLANRTP.Close()
			}
			if ac.LANPeer != nil && ac.PendingLANInv != nil {
				if cancelMsg := buildLANCancelFromInvite(ac.PendingLANInv); cancelMsg != nil {
					s.writeLocalSIP(ac.LANPeer, cancelMsg)
				}
			}
		}
		if bc != nil {
			bc.Close()
		}
		s.finalizeCallOnce(ac, "rejected", "declined in browser")
		if ac != nil || bc != nil {
			s.notifyActiveCalls()
		}
		return
	}

	// Case 3: Established call -> close audio and send BYE to IMS.
	if bc != nil {
		bc.Close()
	}
	if ac != nil && ac.Answered {
		s.sendIMSBYE(lb, ac.IMSPeerURI, ac.IMSFrom, ac.IMSTo, callID, ac.IMSRoutes)
		s.finalizeCallOnce(ac, "ended", "local hangup")
		s.notifyActiveCalls()
		return
	}
	if bc != nil || ac != nil {
		s.notifyActiveCalls()
	}
}

func (b *BrowserAudioCall) readIMSAudioLoop(onEnded func(string)) {
	buf := make([]byte, 2048)
	for {
		n, src, err := b.imsUDP.ReadFrom(buf)
		if err != nil {
			b.getLogger().Debug("WebUI Softphone audio loop ended",
				slog.String("call_id", b.CallID),
				slog.Uint64("tx_pkts", b.txPkts.Load()),
				slog.Uint64("rx_pkts", b.rxPkts.Load()),
				slog.Uint64("codec_errs", b.codecErrs.Load()),
				slog.String("err", err.Error()),
			)
			if onEnded != nil {
				onEnded("call ended")
			}
			return
		}
		if !media.RTPPeerAllowed(src, b.imsTarget) {
			continue
		}
		_, payload, ssrc, ok := media.ParseRTPPacket(buf[:n], b.amrPT)
		if !ok || b.codec == nil {
			continue
		}
		if !b.imsSSRCLocked {
			b.imsSSRC = ssrc
			b.imsSSRCLocked = true
		} else if b.imsSSRC != ssrc {
			continue
		}
		if b.rxPkts.Add(1) == 1 {
			b.getLogger().Debug("WebUI Softphone received first downlink AMR RTP packet",
				slog.String("call_id", b.CallID),
				slog.String("src", fmt.Sprint(src)),
				slog.Int("bytes", n),
			)
		}
		samples, derr := b.codec.AMRPayloadToPCM16(payload)
		if derr != nil || len(samples) < 160 {
			if derr != nil && b.codecErrs.Add(1) == 1 {
				b.getLogger().Warn("WebUI Softphone AMR decode error",
					slog.String("call_id", b.CallID),
					slog.String("err", derr.Error()),
				)
			}
			continue
		}
		pcmBytes := make([]byte, 320)
		for i := 0; i < 160; i++ {
			binary.LittleEndian.PutUint16(pcmBytes[i*2:i*2+2], uint16(samples[i]))
		}
		if b.onPCMDown != nil {
			b.onPCMDown(pcmBytes)
		}
	}
}
