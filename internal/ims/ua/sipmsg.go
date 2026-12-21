package ua

import (
	"bufio"
	"bytes"
	"crypto/md5"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"io"
	"regexp"
	"strconv"
	"strings"
	"unicode/utf8"
)

var contactExpiresRe = regexp.MustCompile(`(?i);\s*expires\s*=\s*([0-9]+)`)

// HeaderPair preserves exact SIP header ordering and case.
type HeaderPair struct {
	Name  string
	Value string
}

// Message represents a parsed or outbound RFC 3261 SIP Request or Response (supports binary bodies like application/vnd.3gpp.sms).
type Message struct {
	IsResponse bool
	// Request fields
	Method     string
	RequestURI string
	// Response fields
	StatusCode int
	Reason     string

	Headers []HeaderPair
	Body    []byte
}

func (m *Message) AddHeader(name, value string) {
	m.Headers = append(m.Headers, HeaderPair{Name: name, Value: value})
}

func (m *Message) SetHeader(name, value string) {
	low := strings.ToLower(name)
	out := make([]HeaderPair, 0, len(m.Headers)+1)
	replaced := false
	for _, h := range m.Headers {
		if strings.ToLower(h.Name) == low || matchCompactHeader(low, strings.ToLower(h.Name)) {
			if !replaced {
				out = append(out, HeaderPair{Name: name, Value: value})
				replaced = true
			}
			continue
		}
		out = append(out, h)
	}
	if !replaced {
		out = append(out, HeaderPair{Name: name, Value: value})
	}
	m.Headers = out
}

func (m *Message) Header(name string) string {
	low := strings.ToLower(name)
	for _, h := range m.Headers {
		hn := strings.ToLower(h.Name)
		if hn == low || matchCompactHeader(low, hn) {
			return h.Value
		}
	}
	return ""
}

func (m *Message) HeaderValues(name string) []string {
	low := strings.ToLower(name)
	var out []string
	for _, h := range m.Headers {
		hn := strings.ToLower(h.Name)
		if hn == low || matchCompactHeader(low, hn) {
			out = append(out, h.Value)
		}
	}
	return out
}

func (m *Message) CallID() string {
	return strings.TrimSpace(m.Header("Call-ID"))
}

func (m *Message) CSeq() (uint32, string) {
	v := strings.TrimSpace(m.Header("CSeq"))
	parts := strings.Fields(v)
	if len(parts) < 2 {
		return 0, ""
	}
	seq, _ := strconv.ParseUint(parts[0], 10, 32)
	return uint32(seq), strings.ToUpper(parts[1])
}

func matchCompactHeader(want, got string) bool {
	compact := map[string]string{
		"call-id":        "i",
		"contact":        "m",
		"content-length": "l",
		"content-type":   "c",
		"from":           "f",
		"to":             "t",
		"via":            "v",
	}
	return compact[want] == got || compact[got] == want
}

// Bytes serializes the SIP message to wire format (automatically setting Content-Length).
func (m *Message) Bytes() []byte {
	var buf bytes.Buffer
	if m.IsResponse {
		fmt.Fprintf(&buf, "SIP/2.0 %d %s\r\n", m.StatusCode, m.Reason)
	} else {
		fmt.Fprintf(&buf, "%s %s SIP/2.0\r\n", m.Method, m.RequestURI)
	}

	hasCL := false
	for _, h := range m.Headers {
		if strings.EqualFold(h.Name, "Content-Length") || strings.EqualFold(h.Name, "l") {
			hasCL = true
			fmt.Fprintf(&buf, "Content-Length: %d\r\n", len(m.Body))
			continue
		}
		fmt.Fprintf(&buf, "%s: %s\r\n", h.Name, h.Value)
	}
	if !hasCL {
		fmt.Fprintf(&buf, "Content-Length: %d\r\n", len(m.Body))
	}
	buf.WriteString("\r\n")
	if len(m.Body) > 0 {
		buf.Write(m.Body)
	}
	return buf.Bytes()
}

// Summary returns a compact one-line description of a SIP request or response.
func (m *Message) Summary() string {
	if m == nil {
		return "<nil>"
	}
	if m.IsResponse {
		return fmt.Sprintf("SIP/2.0 %d %s", m.StatusCode, m.Reason)
	}
	return fmt.Sprintf("%s %s", m.Method, m.RequestURI)
}

// DebugString formats the complete SIP message (start line, headers, and safe body preview) for debug logging.
func (m *Message) DebugString() string {
	if m == nil {
		return "<nil>"
	}
	var buf strings.Builder
	if m.IsResponse {
		fmt.Fprintf(&buf, "SIP/2.0 %d %s\n", m.StatusCode, m.Reason)
	} else {
		fmt.Fprintf(&buf, "%s %s SIP/2.0\n", m.Method, m.RequestURI)
	}

	hasCL := false
	for _, h := range m.Headers {
		if strings.EqualFold(h.Name, "Content-Length") || strings.EqualFold(h.Name, "l") {
			hasCL = true
			fmt.Fprintf(&buf, "Content-Length: %d\n", len(m.Body))
			continue
		}
		fmt.Fprintf(&buf, "%s: %s\n", h.Name, h.Value)
	}
	if !hasCL {
		fmt.Fprintf(&buf, "Content-Length: %d\n", len(m.Body))
	}

	if len(m.Body) > 0 {
		ct := strings.ToLower(m.Header("Content-Type"))
		isBinary := strings.Contains(ct, "vnd.3gpp.sms") || strings.Contains(ct, "octet-stream") || !utf8.Valid(m.Body)
		if !isBinary {
			for _, b := range m.Body {
				if b < 0x20 && b != '\r' && b != '\n' && b != '\t' {
					isBinary = true
					break
				}
			}
		}
		if isBinary {
			preview := m.Body
			suffix := ""
			if len(preview) > 128 {
				preview = preview[:128]
				suffix = "..."
			}
			fmt.Fprintf(&buf, "\n<binary body %d bytes: %s%s>", len(m.Body), strings.ToUpper(hex.EncodeToString(preview)), suffix)
		} else {
			bodyStr := strings.ReplaceAll(string(m.Body), "\r\n", "\n")
			if len(bodyStr) > 4096 {
				bodyStr = bodyStr[:4096] + "... [truncated]"
			}
			buf.WriteByte('\n')
			buf.WriteString(bodyStr)
		}
	}
	return strings.TrimRight(buf.String(), "\n")
}

// ExtractRegistrationExpires extracts the Expires header value and Contact `;expires=` parameter from a REGISTER 200 OK.
// Missing values are returned as -1.
func ExtractRegistrationExpires(resp *Message, contactUser string) (hdrExpires int, contactExpires int) {
	hdrExpires, contactExpires = -1, -1
	if resp == nil {
		return hdrExpires, contactExpires
	}
	if expStr := strings.TrimSpace(resp.Header("Expires")); expStr != "" {
		if v, err := strconv.Atoi(expStr); err == nil {
			hdrExpires = v
		}
	}
	for _, rawVal := range resp.HeaderValues("Contact") {
		for _, item := range splitHeaderContacts(rawVal) {
			m := contactExpiresRe.FindStringSubmatch(item)
			if len(m) != 2 {
				continue
			}
			v, err := strconv.Atoi(m[1])
			if err != nil {
				continue
			}
			if contactUser != "" && strings.Contains(item, contactUser) {
				return hdrExpires, v
			}
			if contactExpires < 0 {
				contactExpires = v
			}
		}
	}
	return hdrExpires, contactExpires
}

// ExtractDialogRouteSet extracts Record-Route entries from an INVITE or 200 OK in dialog Route order.
// Set reverse=true when called by a UAC processing a 18x/200 OK response (RFC 3261 §12.1.2).
func ExtractDialogRouteSet(msg *Message, reverse bool) []string {
	if msg == nil {
		return nil
	}
	var routes []string
	for _, rawVal := range msg.HeaderValues("Record-Route") {
		for _, item := range splitHeaderContacts(rawVal) {
			if item != "" {
				routes = append(routes, item)
			}
		}
	}
	if reverse && len(routes) > 1 {
		for i, j := 0, len(routes)-1; i < j; i, j = i+1, j-1 {
			routes[i], routes[j] = routes[j], routes[i]
		}
	}
	return routes
}

// ParseRetryAfter parses the integer delta-seconds value from a SIP Retry-After header.
// Returns 0 when absent, invalid, or non-positive.
func ParseRetryAfter(val string) int {
	s := strings.TrimSpace(val)
	if s == "" {
		return 0
	}
	for i := 0; i < len(s); i++ {
		if s[i] == ' ' || s[i] == '\t' || s[i] == ';' || s[i] == '(' {
			s = s[:i]
			break
		}
	}
	n, err := strconv.Atoi(strings.TrimSpace(s))
	if err != nil || n <= 0 {
		return 0
	}
	return n
}

func splitHeaderContacts(raw string) []string {
	var out []string
	var start int
	inQuote := false
	inAngle := false
	for i := 0; i < len(raw); i++ {
		switch raw[i] {
		case '\\':
			if inQuote && i+1 < len(raw) {
				i++
			}
		case '"':
			inQuote = !inQuote
		case '<':
			if !inQuote {
				inAngle = true
			}
		case '>':
			if !inQuote {
				inAngle = false
			}
		case ',':
			if !inQuote && !inAngle {
				if part := strings.TrimSpace(raw[start:i]); part != "" {
					out = append(out, part)
				}
				start = i + 1
			}
		}
	}
	if part := strings.TrimSpace(raw[start:]); part != "" {
		out = append(out, part)
	}
	return out
}

// ReadSIPMessageFromStream reads one complete framed SIP message (headers + Content-Length body) from a TCP stream,
// skipping RFC 5626 CRLF keepalive pings cleanly.
func ReadSIPMessageFromStream(r *bufio.Reader) (*Message, error) {
	var startLine string
	for {
		line, err := r.ReadString('\n')
		if err != nil {
			return nil, err
		}
		trimmed := strings.TrimRight(line, "\r\n")
		if trimmed == "" {
			continue // CRLF keepalive
		}
		startLine = trimmed
		break
	}

	msg, err := parseStartLine(startLine)
	if err != nil {
		return nil, err
	}

	contentLen := 0
	for {
		line, err := r.ReadString('\n')
		if err != nil {
			return nil, err
		}
		trimmed := strings.TrimRight(line, "\r\n")
		if trimmed == "" {
			break
		}
		// Continuation line (folded header)
		if (trimmed[0] == ' ' || trimmed[0] == '\t') && len(msg.Headers) > 0 {
			msg.Headers[len(msg.Headers)-1].Value += " " + strings.TrimSpace(trimmed)
			continue
		}
		colon := strings.IndexByte(trimmed, ':')
		if colon <= 0 {
			continue
		}
		hName := strings.TrimSpace(trimmed[:colon])
		hVal := strings.TrimSpace(trimmed[colon+1:])
		msg.AddHeader(hName, hVal)
		if strings.EqualFold(hName, "Content-Length") || strings.EqualFold(hName, "l") {
			contentLen, _ = strconv.Atoi(hVal)
		}
	}

	if contentLen > 0 {
		if contentLen > 2*1024*1024 {
			return nil, fmt.Errorf("sip: excessive Content-Length %d", contentLen)
		}
		body := make([]byte, contentLen)
		if _, err := io.ReadFull(r, body); err != nil {
			return nil, err
		}
		msg.Body = body
	}
	return msg, nil
}

// ParseDatagram parses a complete SIP UDP datagram.
func ParseDatagram(raw []byte) (*Message, error) {
	sep := bytes.Index(raw, []byte("\r\n\r\n"))
	bodyStart := sep + 4
	if sep < 0 {
		sep = bytes.Index(raw, []byte("\n\n"))
		bodyStart = sep + 2
	}
	if sep < 0 {
		return nil, fmt.Errorf("sip: missing header/body delimiter")
	}
	hdrPart := string(raw[:sep])
	lines := strings.Split(strings.ReplaceAll(hdrPart, "\r\n", "\n"), "\n")
	var first string
	idx := 0
	for idx < len(lines) {
		if strings.TrimSpace(lines[idx]) != "" {
			first = strings.TrimSpace(lines[idx])
			idx++
			break
		}
		idx++
	}
	if first == "" {
		return nil, fmt.Errorf("sip: empty datagram")
	}
	msg, err := parseStartLine(first)
	if err != nil {
		return nil, err
	}
	contentLen := -1
	for ; idx < len(lines); idx++ {
		l := lines[idx]
		if l == "" {
			continue
		}
		colon := strings.IndexByte(l, ':')
		if colon <= 0 {
			continue
		}
		hName := strings.TrimSpace(l[:colon])
		hVal := strings.TrimSpace(l[colon+1:])
		msg.AddHeader(hName, hVal)
		if strings.EqualFold(hName, "Content-Length") || strings.EqualFold(hName, "l") {
			contentLen, _ = strconv.Atoi(hVal)
		}
	}
	body := raw[bodyStart:]
	if contentLen >= 0 && contentLen <= len(body) {
		body = body[:contentLen]
	}
	msg.Body = append([]byte(nil), body...)
	return msg, nil
}

func parseStartLine(line string) (*Message, error) {
	if strings.HasPrefix(line, "SIP/2.0 ") {
		rest := strings.TrimSpace(line[len("SIP/2.0 "):])
		sp := strings.IndexByte(rest, ' ')
		var codeStr, reason string
		if sp < 0 {
			codeStr = rest
		} else {
			codeStr = rest[:sp]
			reason = strings.TrimSpace(rest[sp+1:])
		}
		code, err := strconv.Atoi(codeStr)
		if err != nil {
			return nil, fmt.Errorf("sip: invalid status code %q", codeStr)
		}
		return &Message{
			IsResponse: true,
			StatusCode: code,
			Reason:     reason,
		}, nil
	}

	parts := strings.Fields(line)
	if len(parts) < 3 || !strings.HasPrefix(parts[2], "SIP/2.0") {
		return nil, fmt.Errorf("sip: malformed start line %q", line)
	}
	return &Message{
		IsResponse: false,
		Method:     strings.ToUpper(parts[0]),
		RequestURI: parts[1],
	}, nil
}

// --- RFC 3310 IMS-AKA (AKAv1-MD5) Challenge Parser & Digest Calculator ---

type AKAChallenge struct {
	Realm     string
	NonceB64  string
	RAND      []byte // 16 bytes
	AUTN      []byte // 16 bytes
	Algorithm string // "AKAv1-MD5" or "MD5"
	Qop       string // e.g. "auth"
	Opaque    string
}

// ParseWWWAuthenticate parses a 401 `WWW-Authenticate: Digest ...` header and extracts RFC 3310 RAND & AUTN from base64 nonce.
func ParseWWWAuthenticate(hdr string) (AKAChallenge, error) {
	var ch AKAChallenge
	s := strings.TrimSpace(hdr)
	if strings.HasPrefix(strings.ToLower(s), "digest ") {
		s = strings.TrimSpace(s[7:])
	}
	params := parseDigestParams(s)
	ch.Realm = params["realm"]
	ch.NonceB64 = params["nonce"]
	ch.Algorithm = params["algorithm"]
	if ch.Algorithm == "" {
		ch.Algorithm = "AKAv1-MD5"
	}
	ch.Opaque = params["opaque"]
	if qopRaw := params["qop"]; qopRaw != "" {
		for _, opt := range strings.Split(qopRaw, ",") {
			if strings.TrimSpace(opt) == "auth" {
				ch.Qop = "auth"
				break
			}
		}
		if ch.Qop == "" {
			ch.Qop = strings.TrimSpace(strings.Split(qopRaw, ",")[0])
		}
	}

	if strings.EqualFold(ch.Algorithm, "AKAv1-MD5") {
		rawNonce, err := base64.StdEncoding.DecodeString(ch.NonceB64)
		if err != nil {
			// Try raw unpadded base64
			rawNonce, err = base64.RawStdEncoding.DecodeString(ch.NonceB64)
		}
		if err != nil || len(rawNonce) < 32 {
			return ch, fmt.Errorf("ims_aka: base64 nonce too short (%d bytes, err=%v)", len(rawNonce), err)
		}
		ch.RAND = rawNonce[0:16]
		ch.AUTN = rawNonce[16:32]
	}
	return ch, nil
}

// BuildDigestAuthorization computes the RFC 2617 / RFC 3310 `Authorization: Digest ...` header.
// Note: per RFC 3310 §3.1, for AKAv1-MD5 the "password" fed into MD5(username:realm:password) are the RAW binary bytes of USIM RES!
func BuildDigestAuthorization(username, realm, method, uri string, passwordBytes []byte, ch AKAChallenge, nc uint32, auts []byte) string {
	cnonce := RandomHex(8)
	ncStr := fmt.Sprintf("%08x", nc)

	// HA1 = MD5(username ":" realm ":" raw_RES_bytes)
	h1 := md5.New()
	h1.Write([]byte(username + ":" + realm + ":"))
	h1.Write(passwordBytes)
	ha1 := hex.EncodeToString(h1.Sum(nil))

	// HA2 = MD5(method ":" digest-uri)
	h2 := md5.Sum([]byte(method + ":" + uri))
	ha2 := hex.EncodeToString(h2[:])

	var respHex string
	if ch.Qop != "" {
		r := md5.Sum([]byte(fmt.Sprintf("%s:%s:%s:%s:%s:%s", ha1, ch.NonceB64, ncStr, cnonce, ch.Qop, ha2)))
		respHex = hex.EncodeToString(r[:])
	} else {
		r := md5.Sum([]byte(fmt.Sprintf("%s:%s:%s", ha1, ch.NonceB64, ha2)))
		respHex = hex.EncodeToString(r[:])
	}

	var parts []string
	parts = append(parts, fmt.Sprintf(`username="%s"`, username))
	parts = append(parts, fmt.Sprintf(`realm="%s"`, realm))
	parts = append(parts, fmt.Sprintf(`nonce="%s"`, ch.NonceB64))
	parts = append(parts, fmt.Sprintf(`uri="%s"`, uri))
	parts = append(parts, fmt.Sprintf(`response="%s"`, respHex))
	parts = append(parts, fmt.Sprintf(`algorithm=%s`, ch.Algorithm))
	if ch.Qop != "" {
		parts = append(parts, fmt.Sprintf(`qop=%s`, ch.Qop))
		parts = append(parts, fmt.Sprintf(`nc=%s`, ncStr))
		parts = append(parts, fmt.Sprintf(`cnonce="%s"`, cnonce))
	}
	if ch.Opaque != "" {
		parts = append(parts, fmt.Sprintf(`opaque="%s"`, ch.Opaque))
	}
	if len(auts) == 14 {
		parts = append(parts, fmt.Sprintf(`auts="%s"`, base64.StdEncoding.EncodeToString(auts)))
	}
	return "Digest " + strings.Join(parts, ", ")
}

func parseDigestParams(s string) map[string]string {
	out := make(map[string]string)
	i := 0
	n := len(s)
	for i < n {
		for i < n && (s[i] == ' ' || s[i] == ',' || s[i] == '\t') {
			i++
		}
		if i >= n {
			break
		}
		kStart := i
		for i < n && s[i] != '=' && s[i] != ',' {
			i++
		}
		key := strings.ToLower(strings.TrimSpace(s[kStart:i]))
		if i >= n || s[i] != '=' {
			i++
			continue
		}
		i++ // skip '='
		for i < n && s[i] == ' ' {
			i++
		}
		var val string
		if i < n && s[i] == '"' {
			i++
			vStart := i
			for i < n && s[i] != '"' {
				if s[i] == '\\' && i+1 < n {
					i += 2
					continue
				}
				i++
			}
			val = s[vStart:i]
			if i < n && s[i] == '"' {
				i++
			}
		} else {
			vStart := i
			for i < n && s[i] != ',' {
				i++
			}
			val = strings.TrimSpace(s[vStart:i])
		}
		if key != "" {
			out[key] = val
		}
	}
	return out
}

func RandomHex(bytesLen int) string {
	b := make([]byte, bytesLen)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

func NewBranch() string {
	return "z9hG4bK" + RandomHex(8)
}

// MCCToISO2 maps E.212 3-digit MCCs to ISO 3166-1 alpha-2 country codes for the VoWiFi P-Access-Network-Info header.
var MCCToISO2 = map[string]string{
	"202": "GR", "204": "NL", "206": "BE", "208": "FR", "214": "ES", "216": "HU",
	"222": "IT", "226": "RO", "228": "CH", "230": "CZ", "231": "SK", "232": "AT",
	"234": "GB", "235": "GB", "238": "DK", "240": "SE", "242": "NO", "244": "FI",
	"246": "LT", "247": "LV", "248": "EE", "250": "RU", "255": "UA", "260": "PL",
	"262": "DE", "268": "PT", "270": "LU", "272": "IE", "274": "IS", "286": "TR",
	"302": "CA", "310": "US", "311": "US", "312": "US", "313": "US", "316": "US",
	"334": "MX", "440": "JP", "441": "JP", "450": "KR", "454": "HK", "455": "MO",
	"460": "CN", "466": "TW", "502": "MY", "505": "AU", "520": "TH", "525": "SG",
	"530": "NZ", "724": "BR",
}

// BuildPANI builds `P-Access-Network-Info` matching real VoWiFi handsets (e.g. `IEEE-802.11;country=GB`).
func BuildPANI(mcc, rawOverride, accessType string, countryOn bool, countryCode string, nodeOn bool, nodeID string) string {
	if strings.TrimSpace(rawOverride) != "" {
		return strings.TrimSpace(rawOverride)
	}
	acc := strings.TrimSpace(accessType)
	if acc == "" {
		acc = "IEEE-802.11"
	}
	parts := []string{acc}
	if countryOn {
		cc := strings.ToUpper(strings.TrimSpace(countryCode))
		if len(cc) != 2 {
			cc = MCCToISO2[mcc]
		}
		if len(cc) == 2 {
			parts = append(parts, "country="+cc)
		}
	}
	if nodeOn && len(nodeID) == 12 {
		parts = append(parts, "i-wlan-node-id="+strings.ToLower(nodeID))
	}
	return strings.Join(parts, ";")
}
