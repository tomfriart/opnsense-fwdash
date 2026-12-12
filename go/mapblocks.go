package main

// Blocked IPs placed on the map at their approximate location (city level),
// shown when the map is zoomed in on a history view.

import (
	"context"
	"fmt"
	"math"
	"net"
	"net/http"
	"sort"
	"strings"
	"time"
)

type BlockIP struct {
	IP string `json:"ip"`
	N  int64  `json:"n"`
}

type BlockPoint struct {
	Loc
	CC  string    `json:"cc"`
	N   int64     `json:"n"`   // blocked connections
	IPs int       `json:"ips"` // distinct addresses
	Top []BlockIP `json:"top"` // busiest addresses, at most 5
}

// groupBlockPoints merges addresses that share a location. Rows give
// remote IP, country and count.
func groupBlockPoints(rows []BlockIP, cc map[string]string, locate func(string) (Loc, bool)) []BlockPoint {
	by := map[string]*BlockPoint{}
	all := map[string][]BlockIP{}
	for _, r := range rows {
		l, ok := locate(r.IP)
		if !ok {
			continue
		}
		k := fmt.Sprintf("%.2f,%.2f,%s", l.Lat, l.Lon, cc[r.IP])
		p := by[k]
		if p == nil {
			p = &BlockPoint{Loc: l, CC: cc[r.IP]}
			by[k] = p
		}
		p.N += r.N
		p.IPs++
		all[k] = append(all[k], r)
	}
	out := make([]BlockPoint, 0, len(by))
	for k, p := range by {
		ips := all[k]
		sort.Slice(ips, func(i, j int) bool { return ips[i].N > ips[j].N || ips[i].N == ips[j].N && ips[i].IP < ips[j].IP })
		p.Top = ips[:int(math.Min(5, float64(len(ips))))]
		out = append(out, *p)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].N > out[j].N })
	return out
}

// remoteCounts counts per remote address (the source, or the destination when
// the source is a local device) from rows of src, dst, cc, count.
func remoteCounts(rows interface {
	Next() bool
	Scan(...any) error
}) ([]BlockIP, map[string]string) {
	n := map[string]int64{}
	cc := map[string]string{}
	for rows.Next() {
		var src, dst, c string
		var k int64
		if rows.Scan(&src, &dst, &c, &k) != nil {
			continue
		}
		remote := src
		if ip := net.ParseIP(src); ip == nil || isPrivate(ip) {
			remote = dst
		}
		n[remote] += k
		cc[remote] = c
	}
	list := make([]BlockIP, 0, len(n))
	for ip, k := range n {
		list = append(list, BlockIP{ip, k})
	}
	return list, cc
}

// placePoints turns located points into map dots of kind k, at most max.
func placePoints(k string, pts []BlockPoint, max int) []MapDot {
	if len(pts) > max {
		pts = pts[:max]
	}
	out := make([]MapDot, 0, len(pts))
	for _, p := range pts {
		x, y := lonLatXY(p.Lat, p.Lon)
		city := p.City
		if p.Region != "" && p.Region != p.City {
			city = strings.TrimPrefix(city+", "+p.Region, ", ")
		}
		out = append(out, MapDot{K: k, CC: p.CC, N: p.N, X: x, Y: y, Loc: true, City: city, IPs: p.IPs, Top: p.Top})
	}
	return out
}

// blockPointsBetween is the blocked addresses of from..to (ms) at their
// approximate location. long reads the daily totals.
func (a *App) blockPointsBetween(ctx context.Context, from, to int64, long bool) ([]BlockPoint, error) {
	query := `SELECT src, dst, MAX(cc), COUNT(*) FROM fw WHERE ts>=? AND ts<? AND action='block' AND cc<>'' AND cc<>'LAN' GROUP BY src, dst`
	if long {
		query = `SELECT remote, remote, MAX(cc), SUM(n) FROM fw_src_d WHERE day>=? AND day<? GROUP BY remote`
		from = dayStart(from)
	}
	rows, err := a.st.db.QueryContext(ctx, query, from, to)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	list, cc := remoteCounts(rows)
	return groupBlockPoints(list, cc, a.geo.Locate), rows.Err()
}

// threatPointsBetween is the same for medium and high threats.
func (a *App) threatPointsBetween(ctx context.Context, from, to int64, sev string) ([]BlockPoint, error) {
	rows, err := a.st.db.QueryContext(ctx, `SELECT src, dst, MAX(cc), COUNT(*) FROM alerts WHERE ts>=? AND ts<? AND sev=? AND cc<>'' AND cc<>'LAN'`+a.mutedSQL()+` GROUP BY src, dst`, from, to, sev)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	list, cc := remoteCounts(rows)
	return groupBlockPoints(list, cc, a.geo.Locate), rows.Err()
}

func (a *App) handleMapBlocks(w http.ResponseWriter, r *http.Request) {
	rng := r.URL.Query().Get("range")
	dur, _ := rangeOf(rng)
	since := time.Now().Add(-dur).UnixMilli()
	ctx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
	defer cancel()
	if !a.geo.HasCity() {
		writeJSON(w, map[string]any{"ready": false, "points": []BlockPoint{}})
		return
	}
	pts, err := a.blockPointsBetween(ctx, since, time.Now().UnixMilli()+1, isLongRange(rng))
	if err != nil {
		jsonErr(w, 500, err.Error())
		return
	}
	if len(pts) > 3000 {
		pts = pts[:3000]
	}
	writeJSON(w, map[string]any{"ready": true, "points": pts})
}
