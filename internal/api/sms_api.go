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

func (s *Server) handleExternalSendSMS(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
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
			writeJSON(w, http.StatusRequestEntityTooLarge, map[string]any{
				"ok":    false,
				"error": "request body too large",
			})
			return
		}
		writeJSON(w, http.StatusBadRequest, map[string]any{
			"ok":    false,
			"error": "invalid json body",
		})
		return
	}
	if err := decoder.Decode(&struct{}{}); err != io.EOF {
		writeJSON(w, http.StatusBadRequest, map[string]any{
			"ok":    false,
			"error": "invalid json body: unexpected trailing data",
		})
		return
	}

	imsi := strings.TrimSpace(req.IMSI)
	if !isValidIMSI(imsi) {
		writeJSON(w, http.StatusBadRequest, map[string]any{
			"ok":    false,
			"error": "imsi is required and must be 6-16 digits",
		})
		return
	}

	to := strings.TrimSpace(req.To)
	if !isValidSMSDestination(to) {
		writeJSON(w, http.StatusBadRequest, map[string]any{
			"ok":    false,
			"error": "to must be a valid destination number (e.g. +447700900123)",
		})
		return
	}

	if strings.TrimSpace(req.Body) == "" {
		writeJSON(w, http.StatusBadRequest, map[string]any{
			"ok":    false,
			"error": "body is required",
		})
		return
	}
	if utf8.RuneCountInString(req.Body) > maxExternalSMSRunes {
		writeJSON(w, http.StatusBadRequest, map[string]any{
			"ok":    false,
			"error": fmt.Sprintf("body exceeds maximum length of %d characters", maxExternalSMSRunes),
		})
		return
	}

	line, ok := findLineByIMSI(snap.Lines, imsi)
	if !ok {
		writeJSON(w, http.StatusNotFound, map[string]any{
			"ok":    false,
			"error": fmt.Sprintf("no configured SIM line found for IMSI %s", imsi),
		})
		return
	}

	sendFn := s.smsSendFn
	if sendFn == nil {
		if s.imsCoord == nil {
			writeJSON(w, http.StatusServiceUnavailable, map[string]any{
				"ok":    false,
				"error": "IMS coordinator unavailable",
			})
			return
		}
		sendFn = s.imsCoord.SendSMS
	}

	rec, err := sendFn(r.Context(), line.ID, to, req.Body)
	if err != nil {
		if rec.ID > 0 {
			writeJSON(w, http.StatusBadGateway, map[string]any{
				"ok":      false,
				"error":   err.Error(),
				"line_id": line.ID,
				"imsi":    line.IMSI,
				"message": rec,
			})
			return
		}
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
