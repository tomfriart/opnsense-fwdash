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
	query := `SELECT src, dst, MAX(cc), COUNT(*) FROM fw
		WHERE ts>=? AND action='block' AND cc<>'' AND cc<>'LAN' GROUP BY src, dst`
	if isLongRange(rng) { // daily rollup: already the remote side, busiest 1000 a day
		query = `SELECT remote, remote, MAX(cc), SUM(n) FROM fw_src_d WHERE day>=? GROUP BY remote`
		since = dayStart(since)
	}
	rows, err := a.st.db.QueryContext(ctx, query, since)
	if err != nil {
		jsonErr(w, 500, err.Error())
		return
	}
	n := map[string]int64{}
	cc := map[string]string{}
	for rows.Next() {
		var src, dst, c string
		var k int64
		if rows.Scan(&src, &dst, &c, &k) != nil {
			continue
		}
		// the remote side: the source for inbound blocks, the destination
		// when a local device was stopped from reaching out
		remote := src
		if ip := net.ParseIP(src); ip == nil || isPrivate(ip) {
			remote = dst
		}
		n[remote] += k
		cc[remote] = c
	}
	rows.Close()
	list := make([]BlockIP, 0, len(n))
	for ip, k := range n {
		list = append(list, BlockIP{ip, k})
	}
	pts := groupBlockPoints(list, cc, a.geo.Locate)
	if len(pts) > 3000 {
		pts = pts[:3000]
	}
	writeJSON(w, map[string]any{"ready": true, "points": pts})
}
