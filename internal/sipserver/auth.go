package sipserver

import (
	"crypto/md5"
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"fmt"
	"log/slog"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/zzzz0317/vowifigw/internal/config"
	"github.com/zzzz0317/vowifigw/internal/ims/ua"
)

const (
	localSIPRealm     = "vowifigw"
	localSIPOpaque    = "vowifigw"
	localSIPNonceTTL  = 5 * time.Minute
	localSIPNonceMax  = 4096
	localSIPNonceSize = 16
)

type digestNonce struct {
	Username  string
	LineID    string
	ExpiresAt time.Time
	LastNC    uint32
}

type nonceStore struct {
	mu     sync.Mutex
	nonces map[string]*digestNonce
	ttl    time.Duration
	max    int
	now    func() time.Time
}

func newNonceStore() *nonceStore {
	return &nonceStore{
		nonces: make(map[string]*digestNonce),
		ttl:    localSIPNonceTTL,
		max:    localSIPNonceMax,
		now:    time.Now,
	}
}

func (n *nonceStore) issue(username, lineID string) (string, error) {
	raw := make([]byte, localSIPNonceSize)
	if _, err := rand.Read(raw); err != nil {
		return "", fmt.Errorf("generate SIP digest nonce: %w", err)
	}
	nonce := hex.EncodeToString(raw)
	now := n.now()

	n.mu.Lock()
	defer n.mu.Unlock()
	for key, record := range n.nonces {
		if !now.Before(record.ExpiresAt) {
			delete(n.nonces, key)
		}
	}
	if len(n.nonces) >= n.max {
		var oldestKey string
		var oldest time.Time
		for key, record := range n.nonces {
			if oldestKey == "" || record.ExpiresAt.Before(oldest) {
				oldestKey, oldest = key, record.ExpiresAt
			}
		}
		if oldestKey != "" {
			delete(n.nonces, oldestKey)
		}
	}
	n.nonces[nonce] = &digestNonce{
		Username:  username,
		LineID:    lineID,
		ExpiresAt: now.Add(n.ttl),
	}
	return nonce, nil
}

func (n *nonceStore) check(nonce, username, lineID string, nc uint32) (ok, stale bool) {
	now := n.now()
	n.mu.Lock()
	defer n.mu.Unlock()
	record, exists := n.nonces[nonce]
	if !exists {
		return false, true
	}
	if !now.Before(record.ExpiresAt) {
		delete(n.nonces, nonce)
		return false, true
	}
	if record.Username != username || record.LineID != lineID {
		return false, false
	}
	if nc == 0 || nc <= record.LastNC {
		return false, false
	}
	return true, false
}

func (n *nonceStore) commit(nonce, username, lineID string, nc uint32) bool {
	now := n.now()
	n.mu.Lock()
	defer n.mu.Unlock()
	record, exists := n.nonces[nonce]
	if !exists || !now.Before(record.ExpiresAt) {
		return false
	}
	if record.Username != username || record.LineID != lineID || nc <= record.LastNC {
		return false
	}
	record.LastNC = nc
	return true
}

func (s *Server) resolveAccountAndLine(username, pinnedLineID string) (lineCfg config.LineConfig, password string, ok bool) {
	snap := s.cfgMgr.Snapshot()
	for _, l := range snap.Lines {
		if pinnedLineID != "" && l.ID != pinnedLineID {
			continue
		}
		for _, acct := range l.SIPAccounts {
			if acct.Username == username {
				return l, acct.Password, true
			}
		}
		if username == l.IMSI && len(l.SIPAccounts) > 0 {
			return l, l.SIPAccounts[0].Password, true
		}
	}
	return config.LineConfig{}, "", false
}

// requireLocalAuth authenticates every state-changing local SIP method. The
// account is resolved from the From user; the Authorization response must
// match that account, server realm, request method/URI, and a server-issued
// nonce with strictly increasing qop nc.
func (s *Server) requireLocalAuth(peer localSIPPeer, pinnedLineID string, req *ua.Message) (config.LineConfig, string, bool) {
	fromUser := extractSIPUsername(req.Header("From"))
	if fromUser == "" {
		s.writeLocalSIP(peer, ua.BuildResponseFor(req, 400, "Bad Request"))
		return config.LineConfig{}, "", false
	}
	lineCfg, secret, found := s.resolveAccountAndLine(fromUser, pinnedLineID)
	if !found {
		s.logger.Warn("local SIP request rejected: unknown account",
			slog.String("username", fromUser),
			slog.String("remote", peerLogAddr(peer)),
			slog.String("method", req.Method),
		)
		s.writeLocalSIP(peer, ua.BuildResponseFor(req, 403, "Forbidden"))
		return config.LineConfig{}, "", false
	}
	if strings.TrimSpace(secret) == "" {
		s.logger.Warn("local SIP request rejected: account has no password",
			slog.String("username", fromUser),
			slog.String("line_id", lineCfg.ID),
			slog.String("remote", peerLogAddr(peer)),
		)
		s.writeLocalSIP(peer, ua.BuildResponseFor(req, 403, "Forbidden"))
		return config.LineConfig{}, "", false
	}

	authHdr := req.Header("Authorization")
	if authHdr == "" {
		s.challengeLocalSIP(peer, req, fromUser, lineCfg.ID, false)
		return config.LineConfig{}, "", false
	}
	ok, stale := verifyLocalDigest(authHdr, req.Method, req.RequestURI, fromUser, secret, lineCfg.ID, s.nonces)
	if !ok {
		s.logger.Debug("local SIP digest authentication failed",
			slog.String("username", fromUser),
			slog.String("line_id", lineCfg.ID),
			slog.String("remote", peerLogAddr(peer)),
			slog.String("method", req.Method),
			slog.Bool("stale_nonce", stale),
		)
		s.challengeLocalSIP(peer, req, fromUser, lineCfg.ID, stale)
		return config.LineConfig{}, "", false
	}
	return lineCfg, fromUser, true
}

func (s *Server) challengeLocalSIP(peer localSIPPeer, req *ua.Message, username, lineID string, stale bool) {
	nonce, err := s.nonces.issue(username, lineID)
	if err != nil {
		s.logger.Error("failed to issue local SIP nonce", slog.String("err", err.Error()))
		s.writeLocalSIP(peer, ua.BuildResponseFor(req, 500, "Server Error"))
		return
	}
	challenge := fmt.Sprintf(`Digest realm="%s", nonce="%s", algorithm=MD5, qop="auth", opaque="%s"`,
		localSIPRealm, nonce, localSIPOpaque)
	if stale {
		challenge += ", stale=true"
	}
	resp := ua.BuildResponseFor(req, 401, "Unauthorized")
	resp.AddHeader("WWW-Authenticate", challenge)
	s.writeLocalSIP(peer, resp)
}

func verifyLocalDigest(authHdr, method, requestURI, expectedUser, secret, lineID string, nonces *nonceStore) (ok, stale bool) {
	params := parseDigestAuthorization(authHdr)
	if params == nil {
		return false, false
	}
	if params["username"] != expectedUser {
		return false, false
	}
	if params["realm"] != localSIPRealm {
		return false, false
	}
	if !strings.EqualFold(params["algorithm"], "MD5") && params["algorithm"] != "" {
		return false, false
	}
	if !strings.EqualFold(params["qop"], "auth") {
		return false, false
	}
	if params["uri"] == "" || params["uri"] != requestURI {
		return false, false
	}
	nonce := params["nonce"]
	cnonce := params["cnonce"]
	ncText := params["nc"]
	if nonce == "" || cnonce == "" || len(ncText) != 8 {
		return false, false
	}
	ncValue, err := strconv.ParseUint(ncText, 16, 32)
	if err != nil || ncValue == 0 {
		return false, false
	}
	nc := uint32(ncValue)
	response := strings.ToLower(params["response"])
	if len(response) != md5.Size*2 {
		return false, false
	}

	validNonce, staleNonce := nonces.check(nonce, expectedUser, lineID, nc)
	if !validNonce {
		return false, staleNonce
	}

	ha1 := md5Hex(expectedUser + ":" + localSIPRealm + ":" + secret)
	ha2 := md5Hex(method + ":" + params["uri"])
	expected := md5Hex(ha1 + ":" + nonce + ":" + ncText + ":" + cnonce + ":auth:" + ha2)
	if subtle.ConstantTimeCompare([]byte(response), []byte(expected)) != 1 {
		return false, false
	}
	if !nonces.commit(nonce, expectedUser, lineID, nc) {
		return false, true
	}
	return true, false
}

func md5Hex(value string) string {
	sum := md5.Sum([]byte(value))
	return hex.EncodeToString(sum[:])
}

// parseDigestAuthorization parses `Digest key="value", key=value` parameters.
func parseDigestAuthorization(header string) map[string]string {
	header = strings.TrimSpace(header)
	if len(header) < len("Digest") || !strings.EqualFold(header[:len("Digest")], "Digest") {
		return nil
	}
	rest := strings.TrimSpace(header[len("Digest"):])
	params := make(map[string]string)
	for i := 0; i < len(rest); {
		for i < len(rest) && (rest[i] == ' ' || rest[i] == '\t' || rest[i] == ',') {
			i++
		}
		if i >= len(rest) {
			break
		}
		keyStart := i
		for i < len(rest) && rest[i] != '=' {
			i++
		}
		if i >= len(rest) {
			return nil
		}
		key := strings.ToLower(strings.TrimSpace(rest[keyStart:i]))
		i++ // '='
		for i < len(rest) && (rest[i] == ' ' || rest[i] == '\t') {
			i++
		}
		var value string
		if i < len(rest) && rest[i] == '"' {
			i++
			var b strings.Builder
			closed := false
			for i < len(rest) {
				if rest[i] == '\\' && i+1 < len(rest) {
					b.WriteByte(rest[i+1])
					i += 2
					continue
				}
				if rest[i] == '"' {
					i++
					closed = true
					break
				}
				b.WriteByte(rest[i])
				i++
			}
			if !closed {
				return nil
			}
			value = b.String()
		} else {
			valueStart := i
			for i < len(rest) && rest[i] != ',' {
				i++
			}
			value = strings.TrimSpace(rest[valueStart:i])
		}
		if key == "" {
			return nil
		}
		params[key] = value
	}
	return params
}
