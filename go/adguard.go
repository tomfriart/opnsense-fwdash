package main

// DNS names per device from AdGuard Home's query log. AdGuard Home has its
// own login, so it is optional: ADGUARD_URL, ADGUARD_USER and ADGUARD_PASSWORD
// switch it on, and ADGUARD2_… and ADGUARD3_… add up to two more servers (a
// second one for when the first is down, one per network…), each read on its
// own. It feeds the
// device's top domains and "new today" list, and the domain names used by
// notifications and the flow chart (from the answers' addresses).

import (
	"context"
	"encoding/json"
	"net"
	"net/url"
	"strconv"
	"strings"
	"time"
)

const dnsSchema = `
CREATE TABLE IF NOT EXISTS dns_daily(day INTEGER, ip TEXT, domain TEXT, n INTEGER, blocked INTEGER, PRIMARY KEY(day, ip, domain));
CREATE TABLE IF NOT EXISTS dns_seen(ip TEXT, domain TEXT, first INTEGER, last INTEGER, PRIMARY KEY(ip, domain));
CREATE INDEX IF NOT EXISTS dns_seen_last ON dns_seen(last);
`

type agEntry struct {
	Time     time.Time `json:"time"`
	Client   string    `json:"client"`
	Reason   string    `json:"reason"`
	Question struct {
		Name string `json:"name"`
		Type string `json:"type"`
	} `json:"question"`
	Answer []struct {
		Type  string `json:"type"`
		Value any    `json:"value"`
	} `json:"answer"`
}

// ParseAdGuardLog reads /control/querylog (newest first).
func ParseAdGuardLog(b []byte) ([]agEntry, error) {
	var r struct {
		Data []agEntry `json:"data"`
	}
	err := json.Unmarshal(b, &r)
	return r.Data, err
}

func (e agEntry) blocked() bool { return strings.HasPrefix(e.Reason, "Filtered") }

// agServer is one AdGuard Home whose query log fwdash reads.
type agServer struct {
	link   string // its name in the connection watch
	cursor string // the setting that keeps the time of the newest query read
	c      *OPN
}

// adguardServers reads the AdGuard Home servers to use, each optional:
// ADGUARD_URL, ADGUARD2_URL and ADGUARD3_URL, each with its own _USER and
// _PASSWORD. With more than one, each is named by its address.
func adguardServers(getenv func(string) string, insecure bool) []*agServer {
	var out []*agServer
	for i, p := range []string{"ADGUARD", "ADGUARD2", "ADGUARD3"} {
		u := firewallURL(getenv(p + "_URL"))
		if u == "" {
			continue
		}
		s := &agServer{link: "AdGuard", cursor: "adguardCursor", c: NewOPN(u, getenv(p+"_USER"), getenv(p+"_PASSWORD"), insecure)}
		if i > 0 { // the first keeps the name it had when there was only one
			s.cursor += strconv.Itoa(i + 1)
		}
		out = append(out, s)
	}
	if len(out) > 1 {
		for _, s := range out {
			if u, err := url.Parse(s.c.base); err == nil {
				s.link = "AdGuard " + u.Host
			}
		}
	}
	return out
}

func (a *App) pollAdGuard(ctx context.Context, s *agServer) error {
	cursor, _ := time.Parse(time.RFC3339Nano, a.st.Setting(s.cursor))
	if cursor.IsZero() {
		cursor = time.Now().Add(-time.Minute)
	}
	var fresh []agEntry
	older := ""
	for page := 0; page < 5; page++ { // at most 5000 queries per poll
		path := "/control/querylog?limit=1000"
		if older != "" {
			path += "&older_than=" + url.QueryEscape(older)
		}
		var raw json.RawMessage
		if err := s.c.Get(ctx, path, &raw); err != nil {
			return err
		}
		list, err := ParseAdGuardLog(raw)
		if err != nil {
			return err
		}
		more := len(list) == 1000
		for _, e := range list {
			if !e.Time.After(cursor) {
				more = false
				break
			}
			fresh = append(fresh, e)
		}
		if !more {
			break
		}
		older = list[len(list)-1].Time.Format(time.RFC3339Nano)
	}
	if len(fresh) == 0 {
		return nil
	}
	mine := a.notForwarded(s, fresh)
	a.noteQueries(mine)
	if a.sink != nil {
		if learned := a.sinkLearn(mine); len(learned) > 0 {
			go a.sinkApplyLearned(a.ctx, learned)
		}
	}
	a.st.SetSetting(s.cursor, fresh[0].Time.Format(time.RFC3339Nano))
	return nil
}

// notForwarded leaves out the queries another of your AdGuard servers passed
// on to this one (as its upstream): that server logged them for the device
// that asked, so here they would count the server as a device.
func (a *App) notForwarded(s *agServer, list []agEntry) []agEntry {
	other := map[string]bool{}
	for _, o := range a.ags {
		if o != s {
			other[o.c.Host()] = true
		}
	}
	out := list[:0:0]
	for _, e := range list {
		if !other[e.Client] {
			out = append(out, e)
		}
	}
	return out
}

// noteQueries counts queries per device and domain, and learns which
// addresses belong to which domain.
func (a *App) noteQueries(list []agEntry) {
	type k struct {
		day      int64
		ip, name string
	}
	n, blocked := map[k]int64{}, map[k]int64{}
	last, first := map[[2]string]int64{}, map[[2]string]int64{}
	d := a.domains
	for _, e := range list {
		name := strings.TrimSuffix(strings.ToLower(e.Question.Name), ".")
		ip := net.ParseIP(e.Client)
		if name == "" || ip == nil || ip.IsLoopback() || strings.HasSuffix(name, ".arpa") || !strings.Contains(name, ".") {
			continue
		}
		ts := e.Time.UnixMilli()
		kk := k{dayStart(ts), e.Client, name}
		n[kk]++
		if e.blocked() {
			blocked[kk]++
		}
		dk := [2]string{e.Client, name}
		if ts > last[dk] {
			last[dk] = ts
		}
		if f, ok := first[dk]; !ok || ts < f {
			first[dk] = ts
		}
		d.mu.Lock()
		d.clients[e.Client] = true
		for _, ans := range e.Answer {
			if v, ok := ans.Value.(string); ok && (ans.Type == "A" || ans.Type == "AAAA") && net.ParseIP(v) != nil {
				if len(d.byIP) > 100000 {
					d.byIP, d.byClient = map[string]string{}, map[string]string{}
				}
				d.byIP[v] = name
				d.byClient[e.Client+"|"+v] = name
			}
		}
		d.mu.Unlock()
	}
	tx, err := a.st.db.Begin()
	if err != nil {
		return
	}
	for kk, c := range n {
		tx.Exec(`INSERT INTO dns_daily VALUES(?,?,?,?,?) ON CONFLICT(day, ip, domain) DO UPDATE SET n=n+excluded.n, blocked=blocked+excluded.blocked`,
			kk.day, kk.ip, kk.name, c, blocked[kk])
	}
	for kk, t := range last {
		tx.Exec(`INSERT INTO dns_seen VALUES(?,?,?,?) ON CONFLICT(ip, domain) DO UPDATE SET last=MAX(last, excluded.last)`, kk[0], kk[1], first[kk], t)
	}
	tx.Commit()
}

func (a *App) purgeDNS() {
	a.st.db.Exec(`DELETE FROM dns_daily WHERE day < ?`, time.Now().AddDate(0, 0, -30).UnixMilli())
	a.st.db.Exec(`DELETE FROM dns_seen WHERE last < ?`, time.Now().AddDate(0, 0, -90).UnixMilli())
}

type DomainCount struct {
	Domain  string `json:"domain"`
	N       int64  `json:"n"`
	Blocked int64  `json:"blocked"`
	First   int64  `json:"first,omitempty"`
}

// topDomains: a device's most asked domains over 7 days, and the domains it
// asked for the first time today (once there is at least a day of history).
func (a *App) topDomains(ctx context.Context, ip string) map[string]any {
	out := map[string]any{"source": "", "top": []DomainCount{}, "newToday": []DomainCount{}}
	if len(a.ags) == 0 {
		return out
	}
	out["source"] = "AdGuard Home"
	today := dayStart(time.Now().UnixMilli())
	top := []DomainCount{}
	if rows, err := a.st.db.QueryContext(ctx, `SELECT domain, SUM(n) t, SUM(blocked) FROM dns_daily WHERE ip=? AND day>=? GROUP BY domain ORDER BY t DESC LIMIT 15`,
		ip, today-6*24*hourMS); err == nil {
		for rows.Next() {
			var d DomainCount
			rows.Scan(&d.Domain, &d.N, &d.Blocked)
			top = append(top, d)
		}
		rows.Close()
	}
	out["top"] = top
	var oldest int64
	a.st.db.QueryRowContext(ctx, `SELECT COALESCE(MIN(first),0) FROM dns_seen WHERE ip=?`, ip).Scan(&oldest)
	if oldest == 0 || oldest >= today {
		out["learning"] = true // no earlier day to compare with yet
		return out
	}
	fresh := []DomainCount{}
	if rows, err := a.st.db.QueryContext(ctx, `SELECT s.domain, s.first, COALESCE(SUM(d.n),0), COALESCE(SUM(d.blocked),0) FROM dns_seen s
		LEFT JOIN dns_daily d ON d.ip=s.ip AND d.domain=s.domain AND d.day=? WHERE s.ip=? AND s.first>=? GROUP BY s.domain ORDER BY s.first DESC LIMIT 40`, today, ip, today); err == nil {
		for rows.Next() {
			var d DomainCount
			rows.Scan(&d.Domain, &d.First, &d.N, &d.Blocked)
			fresh = append(fresh, d)
		}
		rows.Close()
	}
	out["newToday"] = fresh
	return out
}
