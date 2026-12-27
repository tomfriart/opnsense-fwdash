package main

// The places a notification can go to: a Teams channel, an ntfy topic, a Telegram
// chat and a Discord channel. Each one that is filled in on the settings page gets
// every notification.

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"
	"unicode/utf8"
)

type channel struct {
	name string
	on   func(NotifySettings) bool
	send func(ctx context.Context, cfg NotifySettings, title, body string, urgent bool) error
}

var channels = []channel{
	{"Teams", func(c NotifySettings) bool { return c.TeamsURL != "" }, sendTeams},
	{"ntfy", func(c NotifySettings) bool { return c.NtfyURL != "" }, sendNtfy},
	{"Telegram", func(c NotifySettings) bool { return c.TgToken != "" && c.TgChat != "" }, sendTelegram},
	{"Discord", func(c NotifySettings) bool { return c.DiscordURL != "" }, sendDiscord},
}

// channelsOf names the channels that are set up.
func channelsOf(cfg NotifySettings) []string {
	var out []string
	for _, c := range channels {
		if c.on(cfg) {
			out = append(out, c.name)
		}
	}
	return out
}

// send gives a message to one channel and waits for its answer.
func send(ctx context.Context, cfg NotifySettings, name, title, body string, urgent bool) error {
	for _, c := range channels {
		if c.name == name && c.on(cfg) {
			ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
			defer cancel()
			return c.send(ctx, cfg, title, body, urgent)
		}
	}
	return errors.New("not set up")
}

// sentText says how the delivery of a notification stands.
func sentText(sent, waiting, failed []string) string {
	if len(sent) == 0 {
		if len(waiting) > 0 {
			return sentRetrying
		}
		return sentFailed
	}
	s := strings.Join(sent, " + ")
	if len(waiting) > 0 {
		s += " (" + strings.Join(waiting, ", ") + ": trying again)"
	}
	if len(failed) > 0 {
		s += " (" + strings.Join(failed, ", ") + ": not sent)"
	}
	return s
}

// errRefused: the channel answered, but does not take this message or this address.
var errRefused = errors.New("refused")

// sendTeams posts the notification to a Teams channel webhook as an Adaptive
// Card. Both kinds of Teams webhook take this format: a Workflows webhook
// ("Send webhook alerts to a channel", answers 202) and the older Incoming
// Webhook connector (answers 200 and "1").
func sendTeams(ctx context.Context, cfg NotifySettings, title, body string, urgent bool) error {
	payload, err := teamsCard(title, body, urgent)
	if err != nil {
		return fmt.Errorf("%w: %v", errRefused, err)
	}
	answer, err := post(ctx, http.DefaultClient, cfg.TeamsURL, payload, nil)
	if err != nil {
		return err
	}
	// the Incoming Webhook connector can answer 200 with an error in the body
	if s := strings.TrimSpace(string(answer)); strings.Contains(s, "delivery failed") {
		return fmt.Errorf("%w: %s", errRefused, headerSafe(s))
	}
	return nil
}

// teamsCard builds the Teams message: the title in bold (red when urgent) and
// one text block per line of the body, as Teams joins single line breaks.
func teamsCard(title, body string, urgent bool) ([]byte, error) {
	head := map[string]any{"type": "TextBlock", "text": headerSafe(title), "weight": "Bolder", "size": "Medium", "wrap": true}
	if urgent {
		head["color"] = "Attention"
	}
	blocks := []any{head}
	gap, total := false, 0
	for _, line := range strings.Split(body, "\n") {
		line = strings.TrimRight(line, " \t\r")
		if line == "" {
			gap = true
			continue
		}
		if total += len(line); total > 20000 || len(blocks) > 100 { // Teams refuses messages over about 28 KB
			blocks = append(blocks, map[string]any{"type": "TextBlock", "text": "…", "wrap": true})
			break
		}
		tb := map[string]any{"type": "TextBlock", "text": line, "wrap": true, "spacing": "None"}
		if len(blocks) == 1 {
			tb["spacing"] = "Small"
		} else if gap {
			tb["spacing"] = "Medium"
		}
		gap = false
		blocks = append(blocks, tb)
	}
	card := map[string]any{
		"$schema": "http://adaptivecards.io/schemas/adaptive-card.json",
		"type":    "AdaptiveCard",
		"version": "1.4",
		"body":    blocks,
		"msteams": map[string]any{"width": "Full"},
	}
	return json.Marshal(map[string]any{
		"type": "message",
		"attachments": []any{map[string]any{
			"contentType": "application/vnd.microsoft.card.adaptive",
			"contentUrl":  nil,
			"content":     card,
		}},
	})
}

// noRedirect: an ntfy server can be any address, so a redirect must not lead fwdash elsewhere.
var noRedirect = &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}

// post sends a request and gives the start of the answer. Addresses hold secrets (a
// topic, a token, a signature): no error names them.
func post(ctx context.Context, c *http.Client, addr string, payload []byte, head map[string]string) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, "POST", addr, bytes.NewReader(payload))
	if err != nil {
		return nil, errors.New("bad address")
	}
	req.Header.Set("Content-Type", "application/json")
	for k, v := range head {
		req.Header.Set(k, v)
	}
	resp, err := c.Do(req)
	if err != nil {
		return nil, errors.New("request failed")
	}
	defer resp.Body.Close()
	answer, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
	switch code := resp.StatusCode; {
	case code == http.StatusRequestTimeout || code == http.StatusTooManyRequests || code >= 500:
		return nil, fmt.Errorf("HTTP %d", code)
	case code >= 300:
		return nil, fmt.Errorf("%w: HTTP %d", errRefused, code)
	}
	return answer, nil
}

func sendNtfy(ctx context.Context, cfg NotifySettings, title, body string, urgent bool) error {
	head := map[string]string{"Content-Type": "text/plain; charset=utf-8", "Title": headerSafe(title), "Tags": "shield"}
	if urgent {
		head["Priority"] = "high"
	}
	if cfg.NtfyToken != "" {
		head["Authorization"] = "Bearer " + cfg.NtfyToken
	}
	if cfg.buttons != "" {
		head["Actions"] = cfg.buttons
	}
	_, err := post(ctx, noRedirect, cfg.NtfyURL, []byte(clip(body, 3500)), head)
	return err
}

var telegramAPI = "https://api.telegram.org"

func sendTelegram(ctx context.Context, cfg NotifySettings, title, body string, _ bool) error {
	// Telegram refuses messages over 4096 characters
	payload, _ := json.Marshal(map[string]string{"chat_id": cfg.TgChat, "text": clip(title+"\n"+body, 4000)})
	_, err := post(ctx, http.DefaultClient, telegramAPI+"/bot"+cfg.TgToken+"/sendMessage", payload, nil)
	return err
}

func sendDiscord(ctx context.Context, cfg NotifySettings, title, body string, urgent bool) error {
	color := 0x38bdf8
	if urgent {
		color = 0xf43f5e
	}
	payload, _ := json.Marshal(map[string]any{
		"username": "fwdash",
		// Discord's limits: 256 characters for the title, 4096 for the text
		"embeds": []map[string]any{{"title": clip(title, 250), "description": clip(body, 4000), "color": color, "timestamp": time.Now().UTC().Format(time.RFC3339)}},
		// never ping @everyone or roles from alert text
		"allowed_mentions": map[string]any{"parse": []string{}},
	})
	_, err := post(ctx, http.DefaultClient, cfg.DiscordURL, payload, nil)
	return err
}

// tgToken is the form of a bot token: it becomes part of the address.
var tgToken = regexp.MustCompile(`^[0-9A-Za-z:_-]{1,100}$`)

func validDiscord(s string) bool {
	u, err := url.Parse(s)
	if err != nil || u.Scheme != "https" {
		return false
	}
	switch u.Host {
	case "discord.com", "discordapp.com", "canary.discord.com", "ptb.discord.com":
	default:
		return false
	}
	return strings.HasPrefix(u.Path, "/api/webhooks/")
}

var ntfyTopic = regexp.MustCompile(`^/[A-Za-z0-9_-]{1,64}$`)

// ntfyToken is the form of an access token of ntfy: it becomes a header.
var ntfyToken = regexp.MustCompile(`^tk_[A-Za-z0-9_-]{1,100}$`)

// sameServer: both addresses lead to the same server, in the same way.
func sameServer(a, b string) bool {
	x, err1 := url.Parse(strings.TrimSpace(a))
	y, err2 := url.Parse(strings.TrimSpace(b))
	return err1 == nil && err2 == nil && x.Scheme == y.Scheme && strings.EqualFold(x.Host, y.Host)
}

// validNtfy accepts only a topic URL (server + one topic name), so the
// setting cannot be used to make fwdash post to arbitrary pages, and refuses
// addresses of the container itself and cloud metadata services.
func validNtfy(s string) bool {
	u, err := url.Parse(s)
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" || u.RawQuery != "" || u.Fragment != "" || !ntfyTopic.MatchString(u.Path) {
		return false
	}
	h := strings.ToLower(u.Hostname())
	if h == "localhost" || strings.HasSuffix(h, ".localhost") {
		return false
	}
	if ip := net.ParseIP(h); ip != nil && (ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.IsUnspecified() || ip.IsMulticast()) {
		return false
	}
	return true
}

// clip shortens s to at most n characters (not bytes, so a character is
// never cut in half), ending with "…".
func clip(s string, n int) string {
	if utf8.RuneCountInString(s) <= n {
		return s
	}
	return string([]rune(s)[:n-1]) + "…"
}

// headerSafe makes text from logs (a user name, a host name) safe for an HTTP header:
// a line break would make the request invalid and the alert would be lost.
func headerSafe(v string) string {
	v = strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return ' '
		}
		return r
	}, v)
	if len(v) > 200 {
		v = v[:200]
	}
	return v
}
