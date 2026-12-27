package main

// What others report about an address on the internet, from AbuseIPDB. Off until you fill
// in the key of your own (free) account in the settings; without a key nothing is asked
// and nothing is shown. Only the address you open is sent, and only when it is one on the
// internet. An answer is kept for a day.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
)

const reputationSchema = `
CREATE TABLE IF NOT EXISTS reputation(ip TEXT PRIMARY KEY, ts INTEGER, data TEXT);
`

const (
	repKey  = "abuseKey" // the setting that keeps the key
	repKeep = 24 * time.Hour
	repDays = 90 // reports of the last 90 days count
)

var (
	repAPI    = "https://api.abuseipdb.com/api/v2/check"
	repKeyRe  = regexp.MustCompile(`^[0-9A-Za-z]{20,200}$`)
	repClient = &http.Client{Timeout: 15 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
)

// Reputation is the part of the answer that is shown.
type Reputation struct {
	IP       string `json:"ip"`
	Score    int    `json:"score"` // 0-100: how sure AbuseIPDB is that it is abusive
	Reports  int    `json:"reports"`
	Users    int    `json:"users"`
	Last     int64  `json:"last"` // ms, 0 = never
	Usage    string `json:"usage"`
	ISP      string `json:"isp"`
	Domain   string `json:"domain"`
	Tor      bool   `json:"tor"`
	Safe     bool   `json:"safe"` // on their list of trusted addresses
	Days     int    `json:"days"`
	LookedUp int64  `json:"lookedUp"`
}

// repState is what is known of the account: what is left today, and until when to wait.
type repState struct {
	mu          sync.Mutex
	left, limit int // -1 = not known
	until       time.Time
	bad         string // the key was refused
}

var errRepKey = errors.New("AbuseIPDB does not accept this key")

func parseReputation(b []byte) (Reputation, error) {
	var r struct {
		Data *struct {
			IP      string  `json:"ipAddress"`
			Safe    *bool   `json:"isWhitelisted"`
			Score   int     `json:"abuseConfidenceScore"`
			Usage   *string `json:"usageType"`
			ISP     *string `json:"isp"`
			Domain  *string `json:"domain"`
			Tor     bool    `json:"isTor"`
			Reports int     `json:"totalReports"`
			Users   int     `json:"numDistinctUsers"`
			Last    *string `json:"lastReportedAt"`
		} `json:"data"`
	}
	if err := json.Unmarshal(b, &r); err != nil || r.Data == nil {
		return Reputation{}, fmt.Errorf("AbuseIPDB gave an answer fwdash does not understand")
	}
	s := func(p *string) string {
		if p == nil {
			return ""
		}
		return clip(*p, 200)
	}
	d := r.Data
	out := Reputation{IP: d.IP, Score: d.Score, Reports: d.Reports, Users: d.Users, Usage: s(d.Usage), ISP: s(d.ISP), Domain: s(d.Domain), Tor: d.Tor, Safe: d.Safe != nil && *d.Safe, Days: repDays}
	if t, err := time.Parse(time.RFC3339, s(d.Last)); err == nil {
		out.Last = t.UnixMilli()
	}
	return out, nil
}

// askReputation asks AbuseIPDB about one address. No error names the key.
func (a *App) askReputation(ctx context.Context, key, ip string) (Reputation, error) {
	q := url.Values{"ipAddress": {ip}, "maxAgeInDays": {strconv.Itoa(repDays)}}
	req, err := http.NewRequestWithContext(ctx, "GET", repAPI+"?"+q.Encode(), nil)
	if err != nil {
		return Reputation{}, err
	}
	req.Header.Set("Key", key)
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "fwdash")
	resp, err := repClient.Do(req)
	if err != nil {
		return Reputation{}, fmt.Errorf("AbuseIPDB does not answer")
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	num := func(h string) int {
		if n, err := strconv.Atoi(resp.Header.Get(h)); err == nil {
			return n
		}
		return -1
	}
	a.rep.mu.Lock()
	defer a.rep.mu.Unlock()
	switch resp.StatusCode {
	case 200:
		a.rep.left, a.rep.limit, a.rep.bad, a.rep.until = num("X-RateLimit-Remaining"), num("X-RateLimit-Limit"), "", time.Time{}
		return parseReputation(b)
	case 401, 403:
		a.rep.bad = errRepKey.Error()
		return Reputation{}, errRepKey
	case 429:
		wait := time.Hour
		if s := num("Retry-After"); s > 0 {
			wait = min(time.Duration(s)*time.Second, 25*time.Hour)
		}
		a.rep.left, a.rep.until = 0, time.Now().Add(wait)
		return Reputation{}, fmt.Errorf("the lookups of today are used up")
	}
	return Reputation{}, fmt.Errorf("AbuseIPDB answered with HTTP %d", resp.StatusCode)
}

func (a *App) reputation(ctx context.Context, ip string) (Reputation, error) {
	key := a.st.Setting(repKey)
	if key == "" {
		return Reputation{}, fmt.Errorf("not set up")
	}
	now := time.Now()
	var data string
	if a.st.db.QueryRowContext(ctx, `SELECT data FROM reputation WHERE ip=? AND ts>=?`, ip, now.Add(-repKeep).UnixMilli()).Scan(&data) == nil {
		var r Reputation
		if json.Unmarshal([]byte(data), &r) == nil {
			return r, nil
		}
	}
	a.rep.mu.Lock()
	bad, until := a.rep.bad, a.rep.until
	a.rep.mu.Unlock()
	if bad != "" {
		return Reputation{}, errRepKey // it stays refused until you fill in another one
	}
	if now.Before(until) {
		return Reputation{}, fmt.Errorf("the lookups of today are used up")
	}
	r, err := a.askReputation(ctx, key, ip)
	if err != nil {
		return r, err
	}
	r.IP, r.LookedUp = ip, now.UnixMilli()
	b, _ := json.Marshal(r)
	a.st.db.Exec(`DELETE FROM reputation WHERE ts<?`, now.Add(-repKeep).UnixMilli())
	if _, err := a.st.db.Exec(`INSERT OR REPLACE INTO reputation VALUES(?,?,?)`, ip, r.LookedUp, string(b)); err != nil {
		log.Printf("reputation: %v", err)
	}
	return r, nil
}

// GET  /api/reputation           is it on, and what is left today
// GET  /api/reputation?ip=…      one address
// POST /api/reputation {"key"}   tests the key, then keeps it
// POST /api/reputation {"remove":true}
func (a *App) handleReputation(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 20*time.Second)
	defer cancel()
	if r.Method == "POST" {
		var req struct {
			Key    string `json:"key"`
			Remove bool   `json:"remove"`
		}
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&req); err != nil {
			jsonErr(w, 400, "bad request")
			return
		}
		key := strings.TrimSpace(req.Key)
		if req.Remove {
			key = ""
		} else {
			if !repKeyRe.MatchString(key) {
				jsonErr(w, 400, "that is not an API key of AbuseIPDB: it is one long row of letters and digits")
				return
			}
			a.rep.mu.Lock()
			left, limit, bad, until := a.rep.left, a.rep.limit, a.rep.bad, a.rep.until
			a.rep.mu.Unlock()
			// this address says nothing about your network
			if _, err := a.askReputation(ctx, key, "127.0.0.1"); err != nil {
				a.rep.mu.Lock() // what came back is about the key that was tried, not the one in use
				a.rep.left, a.rep.limit, a.rep.bad, a.rep.until = left, limit, bad, until
				a.rep.mu.Unlock()
				jsonErr(w, 400, "not saved: "+err.Error())
				return
			}
		}
		if err := a.setReputationKey(key); err != nil {
			jsonErr(w, 500, err.Error())
			return
		}
	} else if s := r.URL.Query().Get("ip"); s != "" {
		ip := net.ParseIP(s)
		if ip == nil || isPrivate(ip) {
			jsonErr(w, 400, "only addresses on the internet have a reputation")
			return
		}
		x, err := a.reputation(ctx, ip.String())
		if err != nil {
			jsonErr(w, 502, err.Error())
			return
		}
		writeJSON(w, x)
		return
	}
	a.rep.mu.Lock()
	defer a.rep.mu.Unlock()
	out := map[string]any{"on": a.st.Setting(repKey) != "", "left": a.rep.left, "limit": a.rep.limit, "error": a.rep.bad}
	if a.rep.until.After(time.Now()) {
		out["error"] = "the lookups of today are used up"
	}
	writeJSON(w, out)
}

// setReputationKey keeps the key, or with an empty one forgets the account and all it said.
func (a *App) setReputationKey(key string) error {
	if key == "" {
		for _, q := range []string{`DELETE FROM settings WHERE k='` + repKey + `'`, `DELETE FROM reputation`} {
			if _, err := a.st.db.Exec(q); err != nil {
				return err
			}
		}
		a.rep.mu.Lock()
		a.rep.left, a.rep.limit, a.rep.bad, a.rep.until = -1, -1, "", time.Time{}
		a.rep.mu.Unlock()
	} else if err := a.st.SetSetting(repKey, key); err != nil {
		return err
	}
	a.mu.Lock()
	a.more.RepOn = key != ""
	a.mu.Unlock()
	a.sendMore("repOn")
	return nil
}
