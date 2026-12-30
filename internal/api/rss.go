package api

import (
	"crypto/sha256"
	"crypto/subtle"
	"encoding/xml"
	"fmt"
	"html"
	"net/http"
	"sort"
	"strings"
	"time"

	"github.com/zzzz0317/vowifigw/internal/config"
	"github.com/zzzz0317/vowifigw/internal/epdg"
	"github.com/zzzz0317/vowifigw/internal/store"
	"github.com/zzzz0317/vowifigw/internal/supervisor"
)

const (
	rssMaxMessagesPerFeed = 50
	rssMaxCallsPerFeed    = 50
	rssMaxTimelineItems   = 100
)

type rssFeed struct {
	XMLName xml.Name   `xml:"rss"`
	Version string     `xml:"version,attr"`
	Channel rssChannel `xml:"channel"`
}

type rssChannel struct {
	Title         string    `xml:"title"`
	Link          string    `xml:"link,omitempty"`
	Description   string    `xml:"description"`
	Language      string    `xml:"language,omitempty"`
	LastBuildDate string    `xml:"lastBuildDate,omitempty"`
	Items         []rssItem `xml:"item"`
}

type rssItem struct {
	Title       string  `xml:"title"`
	Link        string  `xml:"link,omitempty"`
	Description string  `xml:"description"`
	GUID        rssGUID `xml:"guid"`
	Category    string  `xml:"category,omitempty"`
	PubDate     string  `xml:"pubDate"`
}

type rssGUID struct {
	IsPermaLink bool   `xml:"isPermaLink,attr"`
	Value       string `xml:",chardata"`
}

type rssTimelineEntry struct {
	item rssItem
	ts   time.Time
	kind int // 2 = sms, 1 = call (deterministic tie-break)
	id   int64
}

func validRSSToken(provided, expected string) bool {
	if provided == "" || expected == "" {
		return false
	}
	sumA := sha256.Sum256([]byte(provided))
	sumB := sha256.Sum256([]byte(expected))
	return subtle.ConstantTimeCompare(sumA[:], sumB[:]) == 1
}

// sanitizeXMLText removes characters illegal in XML 1.0 so arbitrary SMS content
// never causes feed XML parsing failures.
func sanitizeXMLText(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for _, r := range s {
		switch {
		case r == 0x9 || r == 0xA || r == 0xD:
			b.WriteRune(r)
		case r >= 0x20 && r <= 0xD7FF:
			b.WriteRune(r)
		case r >= 0xE000 && r <= 0xFFFD:
			b.WriteRune(r)
		case r >= 0x10000 && r <= 0x10FFFF:
			b.WriteRune(r)
		}
	}
	return b.String()
}

func rssBaseLink(r *http.Request) string {
	scheme := "http"
	if r.TLS != nil || strings.EqualFold(r.Header.Get("X-Forwarded-Proto"), "https") {
		scheme = "https"
	}
	host := strings.TrimSpace(r.Host)
	if host == "" {
		return ""
	}
	return scheme + "://" + host + "/"
}

func rssLineLabel(l config.LineConfig, hasLine bool, fallbackID string) string {
	if !hasLine {
		return "Line #" + fallbackID
	}
	name := strings.TrimSpace(l.Name)
	if name == "" {
		name = "Line #" + l.ID
	}
	if l.MSISDN != "" {
		return name + " (" + l.MSISDN + ")"
	}
	return name
}

func (s *Server) handleRSS(w http.ResponseWriter, r *http.Request) {
	if s.cfgMgr == nil {
		http.Error(w, "RSS feed unavailable", http.StatusServiceUnavailable)
		return
	}
	snap := s.cfgMgr.Snapshot()
	rssCfg := snap.Notifications.RSS
	expectedToken := strings.TrimSpace(rssCfg.Token)
	if !rssCfg.Enabled || expectedToken == "" {
		http.Error(w, "RSS feed is disabled", http.StatusNotFound)
		return
	}

	providedToken := strings.TrimSpace(r.URL.Query().Get("token"))
	if providedToken == "" {
		authHdr := strings.TrimSpace(r.Header.Get("Authorization"))
		if len(authHdr) > 7 && strings.EqualFold(authHdr[:7], "Bearer ") {
			providedToken = strings.TrimSpace(authHdr[7:])
		}
	}
	if !validRSSToken(providedToken, expectedToken) {
		http.Error(w, "invalid RSS token", http.StatusUnauthorized)
		return
	}

	lang := config.NormalizeLanguage(snap.Language)
	zh := lang == "zh-CN"
	baseLink := rssBaseLink(r)

	lineByID := make(map[string]config.LineConfig, len(snap.Lines))
	for _, l := range snap.Lines {
		lineByID[l.ID] = l
	}

	var items []rssItem
	var lastBuild time.Time

	if rssCfg.Status {
		statusItem, statusTS := s.buildRSSStatusItem(snap.Lines, baseLink, zh)
		items = append(items, statusItem)
		if statusTS.After(lastBuild) {
			lastBuild = statusTS
		}
	}

	var timeline []rssTimelineEntry
	if rssCfg.SMS && s.db != nil {
		msgs, err := s.db.ListRecentMessages(r.Context(), rssMaxMessagesPerFeed)
		if err != nil {
			http.Error(w, "failed to load messages", http.StatusInternalServerError)
			return
		}
		for _, m := range msgs {
			l, ok := lineByID[m.LineID]
			timeline = append(timeline, rssTimelineEntry{
				item: buildRSSSMSItem(m, l, ok, baseLink, zh),
				ts:   m.CreatedAt.UTC(),
				kind: 2,
				id:   m.ID,
			})
		}
	}

	if rssCfg.Calls && s.db != nil {
		calls, err := s.db.ListCalls(r.Context(), "", rssMaxCallsPerFeed)
		if err != nil {
			http.Error(w, "failed to load calls", http.StatusInternalServerError)
			return
		}
		for _, c := range calls {
			l, ok := lineByID[c.LineID]
			timeline = append(timeline, rssTimelineEntry{
				item: buildRSSCallItem(c, l, ok, baseLink, zh),
				ts:   c.StartedAt.UTC(),
				kind: 1,
				id:   c.ID,
			})
		}
	}

	sort.Slice(timeline, func(i, j int) bool {
		if !timeline[i].ts.Equal(timeline[j].ts) {
			return timeline[i].ts.After(timeline[j].ts)
		}
		if timeline[i].kind != timeline[j].kind {
			return timeline[i].kind > timeline[j].kind
		}
		return timeline[i].id > timeline[j].id
	})
	if len(timeline) > rssMaxTimelineItems {
		timeline = timeline[:rssMaxTimelineItems]
	}
	for _, entry := range timeline {
		items = append(items, entry.item)
		if entry.ts.After(lastBuild) {
			lastBuild = entry.ts
		}
	}

	if lastBuild.IsZero() {
		if s.supMgr != nil {
			lastBuild = s.supMgr.StartedAt().UTC()
		} else {
			lastBuild = time.Unix(0, 0).UTC()
		}
	}

	channelTitle := "VoWiFiGW Feed"
	channelDesc := "VoWiFiGW current line status, SMS, and call records"
	if zh {
		channelTitle = "VoWiFiGW 订阅"
		channelDesc = "VoWiFiGW 当前线路状态、短信与通话记录"
	}

	feed := rssFeed{
		Version: "2.0",
		Channel: rssChannel{
			Title:         channelTitle,
			Link:          baseLink,
			Description:   channelDesc,
			Language:      strings.ToLower(lang),
			LastBuildDate: lastBuild.UTC().Format(time.RFC1123Z),
			Items:         items,
		},
	}

	encoded, err := xml.MarshalIndent(feed, "", "  ")
	if err != nil {
		http.Error(w, "failed to encode RSS feed", http.StatusInternalServerError)
		return
	}

	w.Header().Set("Content-Type", "application/rss+xml; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte(xml.Header))
	_, _ = w.Write(encoded)
}

func (s *Server) buildRSSStatusItem(lines []config.LineConfig, baseLink string, zh bool) (rssItem, time.Time) {
	var statuses []supervisor.LineStatus
	if s.supMgr != nil {
		statuses = s.supMgr.ListStatuses()
	}
	statusByID := make(map[string]supervisor.LineStatus, len(statuses))
	var latestAt time.Time
	for _, st := range statuses {
		statusByID[st.LineID] = st
		if st.UpdatedAt.After(latestAt) {
			latestAt = st.UpdatedAt.UTC()
		}
	}
	if latestAt.IsZero() {
		if s.supMgr != nil {
			latestAt = s.supMgr.StartedAt().UTC()
		} else {
			latestAt = time.Unix(0, 0).UTC()
		}
	}

	okCount, faultCount, connectingCount, stoppedCount := 0, 0, 0, 0
	var desc strings.Builder
	if len(lines) == 0 {
		if zh {
			desc.WriteString("<p>暂无已配置的 VoWiFi 线路。</p>")
		} else {
			desc.WriteString("<p>No VoWiFi lines configured.</p>")
		}
	} else {
		desc.WriteString("<ul>")
		for _, l := range lines {
			st, hasStatus := statusByID[l.ID]
			lineState := "stopped"
			badge := "已停止"
			if !zh {
				badge = "Stopped"
			}
			switch {
			case hasStatus && st.Phase == supervisor.PhaseRegistered:
				lineState = "ok"
				okCount++
				badge = "OK"
			case !l.Enabled || !hasStatus || st.Phase == supervisor.PhaseStopped:
				lineState = "stopped"
				stoppedCount++
				if !l.Enabled {
					if zh {
						badge = "未启用"
					} else {
						badge = "Disabled"
					}
				}
			case st.Phase == supervisor.PhaseNoCard ||
				st.Phase == supervisor.PhasePINProblem ||
				st.Phase == supervisor.PhaseEPDGUnresolved ||
				st.Phase == supervisor.PhaseError ||
				st.ReasonCode == "ims_reg_error" ||
				(st.Tunnel.State == epdg.StateDown && st.ReasonCode != "" && st.ReasonCode != "ok" && st.ReasonCode != "stopped") ||
				st.RetryCount > 0:
				lineState = "fault"
				faultCount++
				if zh {
					badge = "故障"
				} else {
					badge = "FAULT"
				}
			default:
				lineState = "connecting"
				connectingCount++
				if zh {
					badge = "连接中"
				} else {
					badge = "Connecting"
				}
			}

			label := html.EscapeString(sanitizeXMLText(rssLineLabel(l, true, l.ID)))
			fmt.Fprintf(&desc, "<li><b>[%s]</b> %s", html.EscapeString(badge), label)
			if l.IMSI != "" {
				fmt.Fprintf(&desc, " · IMSI: <code>%s</code>", html.EscapeString(sanitizeXMLText(l.IMSI)))
			}
			if lineState == "ok" {
				ip := st.Tunnel.InnerIPv6
				if ip == "" {
					ip = st.Tunnel.InnerIPv4
				}
				if ip != "" {
					fmt.Fprintf(&desc, " · IP: <code>%s</code>", html.EscapeString(sanitizeXMLText(ip)))
				}
			} else if lineState == "fault" || lineState == "connecting" {
				if st.Phase != "" {
					fmt.Fprintf(&desc, " · <code>%s</code>", html.EscapeString(sanitizeXMLText(string(st.Phase))))
				}
				if reason := strings.TrimSpace(st.ReasonText); reason != "" {
					fmt.Fprintf(&desc, " — %s", html.EscapeString(sanitizeXMLText(reason)))
				}
			}
			if hasStatus && !st.UpdatedAt.IsZero() {
				fmt.Fprintf(&desc, " (%s)", html.EscapeString(st.UpdatedAt.UTC().Format(time.RFC3339)))
			}
			desc.WriteString("</li>")
		}
		desc.WriteString("</ul>")
	}

	var title string
	total := len(lines)
	if total == 0 {
		if zh {
			title = "[当前状态] 暂无线路配置"
		} else {
			title = "[Current Status] No lines configured"
		}
	} else if faultCount > 0 {
		if zh {
			title = fmt.Sprintf("[当前状态] 故障 (%d 故障 / %d OK，共 %d 条配置)", faultCount, okCount, total)
		} else {
			title = fmt.Sprintf("[Current Status] FAULT (%d fault / %d OK of %d)", faultCount, okCount, total)
		}
	} else if connectingCount > 0 {
		if zh {
			title = fmt.Sprintf("[当前状态] 连接中 (%d 连接中 / %d OK，共 %d 条配置)", connectingCount, okCount, total)
		} else {
			title = fmt.Sprintf("[Current Status] Connecting (%d connecting / %d OK of %d)", connectingCount, okCount, total)
		}
	} else if okCount > 0 {
		if zh {
			if stoppedCount > 0 {
				title = fmt.Sprintf("[当前状态] OK (%d 在线 / %d 已停止)", okCount, stoppedCount)
			} else {
				title = fmt.Sprintf("[当前状态] OK (%d 在线)", okCount)
			}
		} else {
			if stoppedCount > 0 {
				title = fmt.Sprintf("[Current Status] OK (%d online / %d stopped)", okCount, stoppedCount)
			} else {
				title = fmt.Sprintf("[Current Status] OK (%d online)", okCount)
			}
		}
	} else {
		if zh {
			title = fmt.Sprintf("[当前状态] 已停止 (%d 已停止)", stoppedCount)
		} else {
			title = fmt.Sprintf("[Current Status] Stopped (%d stopped)", stoppedCount)
		}
	}

	return rssItem{
		Title:       sanitizeXMLText(title),
		Link:        baseLink,
		Description: sanitizeXMLText(desc.String()),
		GUID:        rssGUID{IsPermaLink: false, Value: "vowifigw:status:current"},
		Category:    "status",
		PubDate:     latestAt.UTC().Format(time.RFC1123Z),
	}, latestAt
}

func buildRSSSMSItem(m store.MessageRecord, l config.LineConfig, hasLine bool, baseLink string, zh bool) rssItem {
	lineLabel := sanitizeXMLText(rssLineLabel(l, hasLine, m.LineID))
	peer := sanitizeXMLText(m.Peer)
	body := sanitizeXMLText(m.Body)
	status := sanitizeXMLText(m.Status)
	errText := sanitizeXMLText(m.Error)

	var dirLabel string
	if m.Direction == "in" {
		if zh {
			dirLabel = "收到短信"
		} else {
			dirLabel = "Incoming SMS"
		}
	} else {
		if zh {
			dirLabel = "发出短信"
		} else {
			dirLabel = "Outgoing SMS"
		}
	}

	title := fmt.Sprintf("[%s] %s · %s", dirLabel, peer, lineLabel)
	var desc strings.Builder
	fmt.Fprintf(&desc, "<p><b>%s:</b> %s<br/><b>%s:</b> %s<br/><b>%s:</b> %s",
		labelText(zh, "线路", "Line"), html.EscapeString(lineLabel),
		labelText(zh, "号码", "Peer"), html.EscapeString(peer),
		labelText(zh, "状态", "Status"), html.EscapeString(status),
	)
	if errText != "" {
		fmt.Fprintf(&desc, " (%s)", html.EscapeString(errText))
	}
	desc.WriteString("</p>")
	fmt.Fprintf(&desc, "<p>%s</p>", strings.ReplaceAll(html.EscapeString(body), "\n", "<br/>"))

	return rssItem{
		Title:       title,
		Link:        baseLink,
		Description: desc.String(),
		GUID:        rssGUID{IsPermaLink: false, Value: fmt.Sprintf("vowifigw:sms:%d", m.ID)},
		Category:    "sms",
		PubDate:     m.CreatedAt.UTC().Format(time.RFC1123Z),
	}
}

func buildRSSCallItem(c store.CallRecord, l config.LineConfig, hasLine bool, baseLink string, zh bool) rssItem {
	lineLabel := sanitizeXMLText(rssLineLabel(l, hasLine, c.LineID))
	peer := sanitizeXMLText(c.Peer)
	if peer == "" {
		peer = labelText(zh, "未知号码", "Unknown")
	}
	status := sanitizeXMLText(c.Status)
	reason := sanitizeXMLText(c.Reason)

	var dirLabel string
	if c.Direction == "in" {
		if zh {
			dirLabel = "来电"
		} else {
			dirLabel = "Incoming Call"
		}
	} else {
		if zh {
			dirLabel = "去电"
		} else {
			dirLabel = "Outgoing Call"
		}
	}

	title := fmt.Sprintf("[%s] %s · %s (%s)", dirLabel, peer, lineLabel, status)
	var desc strings.Builder
	fmt.Fprintf(&desc, "<p><b>%s:</b> %s<br/><b>%s:</b> %s<br/><b>%s:</b> %s",
		labelText(zh, "线路", "Line"), html.EscapeString(lineLabel),
		labelText(zh, "号码", "Peer"), html.EscapeString(peer),
		labelText(zh, "状态", "Status"), html.EscapeString(status),
	)
	if reason != "" {
		fmt.Fprintf(&desc, "<br/><b>%s:</b> %s", labelText(zh, "原因", "Reason"), html.EscapeString(reason))
	}
	if c.AnsweredAt != nil && c.EndedAt != nil && !c.EndedAt.Before(*c.AnsweredAt) {
		dur := c.EndedAt.Sub(*c.AnsweredAt).Truncate(time.Second)
		fmt.Fprintf(&desc, "<br/><b>%s:</b> %s", labelText(zh, "时长", "Duration"), html.EscapeString(dur.String()))
	} else if c.AnsweredAt == nil && (c.Status == "answered" || c.Status == "ended") && c.EndedAt != nil && c.EndedAt.After(c.StartedAt) {
		dur := c.EndedAt.Sub(c.StartedAt).Truncate(time.Second)
		fmt.Fprintf(&desc, "<br/><b>%s:</b> %s", labelText(zh, "时长", "Duration"), html.EscapeString(dur.String()))
	}
	desc.WriteString("</p>")

	return rssItem{
		Title:       title,
		Link:        baseLink,
		Description: desc.String(),
		GUID:        rssGUID{IsPermaLink: false, Value: fmt.Sprintf("vowifigw:call:%d", c.ID)},
		Category:    "call",
		PubDate:     c.StartedAt.UTC().Format(time.RFC1123Z),
	}
}

func labelText(zh bool, zhText, enText string) string {
	if zh {
		return zhText
	}
	return enText
}
