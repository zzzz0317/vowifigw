package api

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"unicode/utf8"

	"github.com/zzzz0317/vowifigw/internal/config"
	"github.com/zzzz0317/vowifigw/internal/notify"
	"github.com/zzzz0317/vowifigw/internal/sms"
)

const (
	maxExternalSMSBodyBytes = 65536
	maxExternalSMSRunes     = 2000
)

func extractBearerToken(authHeader string) string {
	h := strings.TrimSpace(authHeader)
	if len(h) <= 7 || !strings.EqualFold(h[:7], "Bearer ") {
		return ""
	}
	return strings.TrimSpace(h[7:])
}

func isValidIMSI(s string) bool {
	if len(s) < 6 || len(s) > 16 {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

func isValidSMSDestination(s string) bool {
	digits := s
	if strings.HasPrefix(digits, "+") {
		digits = digits[1:]
	}
	if len(digits) < 1 || len(digits) > 20 {
		return false
	}
	for i := 0; i < len(digits); i++ {
		if digits[i] < '0' || digits[i] > '9' {
			return false
		}
	}
	return true
}

func findLineByIMSI(lines []config.LineConfig, imsi string) (config.LineConfig, bool) {
	var fallback config.LineConfig
	foundFallback := false
	for _, l := range lines {
		if config.DigitsOnly(l.IMSI) != imsi {
			continue
		}
		if l.Enabled {
			return l, true
		}
		if !foundFallback {
			fallback = l
			foundFallback = true
		}
	}
	return fallback, foundFallback
}

func (s *Server) notifyAPISMSFailure(info notify.APISMSFailureAlert) {
	if s.pushDisp != nil {
		s.pushDisp.NotifyAPISMSFailure(info)
	}
}

func (s *Server) handleExternalSendSMS(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		if s.cfgMgr != nil {
			snap := s.cfgMgr.Snapshot()
			apiCfg := snap.Notifications.SMSAPI
			expectedToken := strings.TrimSpace(apiCfg.Token)
			if apiCfg.Enabled && expectedToken != "" && validRSSToken(extractBearerToken(r.Header.Get("Authorization")), expectedToken) {
				s.notifyAPISMSFailure(notify.APISMSFailureAlert{
					HTTPStatus: http.StatusMethodNotAllowed,
					Reason:     fmt.Sprintf("method not allowed (%s)", r.Method),
				})
			}
		}
		w.Header().Set("Allow", http.MethodPost)
		writeJSON(w, http.StatusMethodNotAllowed, map[string]any{
			"ok":    false,
			"error": "method not allowed",
		})
		return
	}
	if s.cfgMgr == nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]any{
			"ok":    false,
			"error": "service unavailable",
		})
		return
	}

	snap := s.cfgMgr.Snapshot()
	apiCfg := snap.Notifications.SMSAPI
	expectedToken := strings.TrimSpace(apiCfg.Token)
	if !apiCfg.Enabled || expectedToken == "" {
		writeJSON(w, http.StatusNotFound, map[string]any{
			"ok":    false,
			"error": "SMS Send API is disabled",
		})
		return
	}

	providedToken := extractBearerToken(r.Header.Get("Authorization"))
	if !validRSSToken(providedToken, expectedToken) {
		w.Header().Set("WWW-Authenticate", "Bearer")
		writeJSON(w, http.StatusUnauthorized, map[string]any{
			"ok":    false,
			"error": "invalid or missing Authorization Bearer token",
		})
		return
	}

	r.Body = http.MaxBytesReader(w, r.Body, maxExternalSMSBodyBytes)
	var req struct {
		IMSI string `json:"imsi"`
		To   string `json:"to"`
		Body string `json:"body"`
	}
	decoder := json.NewDecoder(r.Body)
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&req); err != nil {
		var maxErr *http.MaxBytesError
		if errors.As(err, &maxErr) {
			s.notifyAPISMSFailure(notify.APISMSFailureAlert{
				HTTPStatus: http.StatusRequestEntityTooLarge,
				Reason:     "request body too large",
			})
			writeJSON(w, http.StatusRequestEntityTooLarge, map[string]any{
				"ok":    false,
				"error": "request body too large",
			})
			return
		}
		s.notifyAPISMSFailure(notify.APISMSFailureAlert{
			HTTPStatus: http.StatusBadRequest,
			Reason:     "invalid json body",
		})
		writeJSON(w, http.StatusBadRequest, map[string]any{
			"ok":    false,
			"error": "invalid json body",
		})
		return
	}
	if err := decoder.Decode(&struct{}{}); err != io.EOF {
		const errMsg = "invalid json body: unexpected trailing data"
		s.notifyAPISMSFailure(notify.APISMSFailureAlert{
			HTTPStatus: http.StatusBadRequest,
			Reason:     errMsg,
		})
		writeJSON(w, http.StatusBadRequest, map[string]any{
			"ok":    false,
			"error": errMsg,
		})
		return
	}

	imsi := strings.TrimSpace(req.IMSI)
	if !isValidIMSI(imsi) {
		const errMsg = "imsi is required and must be 6-16 digits"
		s.notifyAPISMSFailure(notify.APISMSFailureAlert{
			IMSI:       imsi,
			To:         strings.TrimSpace(req.To),
			Body:       req.Body,
			HTTPStatus: http.StatusBadRequest,
			Reason:     errMsg,
		})
		writeJSON(w, http.StatusBadRequest, map[string]any{
			"ok":    false,
			"error": errMsg,
		})
		return
	}

	line, hasLine := findLineByIMSI(snap.Lines, imsi)
	var linePtr *config.LineConfig
	if hasLine {
		linePtr = &line
	}

	to := strings.TrimSpace(req.To)
	if !isValidSMSDestination(to) {
		const errMsg = "to must be a valid destination number (e.g. +447700900123)"
		s.notifyAPISMSFailure(notify.APISMSFailureAlert{
			Line:       linePtr,
			IMSI:       imsi,
			To:         to,
			Body:       req.Body,
			HTTPStatus: http.StatusBadRequest,
			Reason:     errMsg,
		})
		writeJSON(w, http.StatusBadRequest, map[string]any{
			"ok":    false,
			"error": errMsg,
		})
		return
	}

	if strings.TrimSpace(req.Body) == "" {
		const errMsg = "body is required"
		s.notifyAPISMSFailure(notify.APISMSFailureAlert{
			Line:       linePtr,
			IMSI:       imsi,
			To:         to,
			HTTPStatus: http.StatusBadRequest,
			Reason:     errMsg,
		})
		writeJSON(w, http.StatusBadRequest, map[string]any{
			"ok":    false,
			"error": errMsg,
		})
		return
	}
	if utf8.RuneCountInString(req.Body) > maxExternalSMSRunes {
		errMsg := fmt.Sprintf("body exceeds maximum length of %d characters", maxExternalSMSRunes)
		s.notifyAPISMSFailure(notify.APISMSFailureAlert{
			Line:       linePtr,
			IMSI:       imsi,
			To:         to,
			Body:       req.Body,
			HTTPStatus: http.StatusBadRequest,
			Reason:     errMsg,
		})
		writeJSON(w, http.StatusBadRequest, map[string]any{
			"ok":    false,
			"error": errMsg,
		})
		return
	}

	if !hasLine {
		errMsg := fmt.Sprintf("no configured SIM line found for IMSI %s", imsi)
		s.notifyAPISMSFailure(notify.APISMSFailureAlert{
			IMSI:       imsi,
			To:         to,
			Body:       req.Body,
			HTTPStatus: http.StatusNotFound,
			Reason:     errMsg,
		})
		writeJSON(w, http.StatusNotFound, map[string]any{
			"ok":    false,
			"error": errMsg,
		})
		return
	}

	sendFn := s.smsSendFn
	if sendFn == nil {
		if s.imsCoord == nil {
			const errMsg = "IMS coordinator unavailable"
			s.notifyAPISMSFailure(notify.APISMSFailureAlert{
				Line:       &line,
				IMSI:       line.IMSI,
				To:         to,
				Body:       req.Body,
				HTTPStatus: http.StatusServiceUnavailable,
				Reason:     errMsg,
			})
			writeJSON(w, http.StatusServiceUnavailable, map[string]any{
				"ok":    false,
				"error": errMsg,
			})
			return
		}
		sendFn = s.imsCoord.SendSMS
	}

	rec, err := sendFn(sms.WithAPISource(r.Context()), line.ID, to, req.Body)
	if err != nil {
		if rec.ID > 0 {
			s.notifyAPISMSFailure(notify.APISMSFailureAlert{
				Line:       &line,
				IMSI:       line.IMSI,
				To:         to,
				Body:       req.Body,
				HTTPStatus: http.StatusBadGateway,
				Reason:     err.Error(),
			})
			writeJSON(w, http.StatusBadGateway, map[string]any{
				"ok":      false,
				"error":   err.Error(),
				"line_id": line.ID,
				"imsi":    line.IMSI,
				"message": rec,
			})
			return
		}
		s.notifyAPISMSFailure(notify.APISMSFailureAlert{
			Line:       &line,
			IMSI:       line.IMSI,
			To:         to,
			Body:       req.Body,
			HTTPStatus: http.StatusConflict,
			Reason:     err.Error(),
		})
		writeJSON(w, http.StatusConflict, map[string]any{
			"ok":      false,
			"error":   err.Error(),
			"line_id": line.ID,
			"imsi":    line.IMSI,
		})
		return
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"ok":      true,
		"line_id": line.ID,
		"imsi":    line.IMSI,
		"message": rec,
	})
}
