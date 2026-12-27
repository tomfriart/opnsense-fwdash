package main

// Addresses on the full view's map at their approximate location (city level).

import (
	"context"
	"fmt"
	"net"
	"sort"
)

// mapPoint is a place blocked traffic or threats came from, with its busiest addresses.
type mapPoint struct {
	Place
	CC  string
	N   int64
	IPs int
	Top []BlockIP // at most 5
}

// HasCity tells whether the city database is loaded.
func (g *Geo) HasCity() bool {
	g.mu.RLock()
	defer g.mu.RUnlock()
	return g.city != nil
}

// groupMapPoints merges addresses that share a location.
func groupMapPoints(rows []BlockIP, cc map[string]string, locate func(string) (Place, bool)) []mapPoint {
	by := map[string]*mapPoint{}
	all := map[string][]BlockIP{}
	for _, r := range rows {
		l, ok := locate(r.IP)
		if !ok {
			continue
		}
		k := fmt.Sprintf("%.2f,%.2f,%s", l.Lat, l.Lon, cc[r.IP])
		p := by[k]
		if p == nil {
			p = &mapPoint{Place: l, CC: cc[r.IP]}
			by[k] = p
		}
		p.N += r.N
		p.IPs++
		all[k] = append(all[k], r)
	}
	out := make([]mapPoint, 0, len(by))
	for k, p := range by {
		ips := all[k]
		sort.Slice(ips, func(i, j int) bool { return ips[i].N > ips[j].N || ips[i].N == ips[j].N && ips[i].IP < ips[j].IP })
		p.Top = ips[:min(5, len(ips))]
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
func placePoints(k string, pts []mapPoint, max int) []MapDot {
	if len(pts) > max {
		pts = pts[:max]
	}
	out := make([]MapDot, 0, len(pts))
	for _, p := range pts {
		x, y := lonLatXY(p.Lat, p.Lon)
		out = append(out, MapDot{K: k, CC: p.CC, N: p.N, X: x, Y: y, Loc: true, City: p.City, IPs: p.IPs, Top: p.Top})
	}
	return out
}

// blockPointsBetween is the blocked addresses of from..to (ms) at their
// approximate location. long reads the totals.
func (a *App) blockPointsBetween(ctx context.Context, from, to int64, long bool) ([]mapPoint, error) {
	query := `SELECT src, dst, MAX(cc), COUNT(*) FROM fw WHERE ts>=? AND ts<? AND action='block' AND cc<>'' AND cc<>'LAN' GROUP BY +src, dst`
	if long {
		var list string
		list, _, from = a.st.lists(from, "out")
		query = `SELECT ip, ip, MAX(cc), SUM(n) FROM ` + list + ` WHERE ts>=? AND ts<? GROUP BY ip`
	}
	rows, err := a.st.db.QueryContext(ctx, query, from, to)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	list, cc := remoteCounts(rows)
	return groupMapPoints(list, cc, a.geo.Locate), rows.Err()
}

// threatPointsBetween is the same for threats of one level.
func (a *App) threatPointsBetween(ctx context.Context, from, to int64, sev string) ([]mapPoint, error) {
	rows, err := a.st.db.QueryContext(ctx, `SELECT src, dst, MAX(cc), COUNT(*) FROM alerts WHERE ts>=? AND ts<? AND sev=? AND cc<>'' AND cc<>'LAN'`+a.mutedSQL()+` GROUP BY +src, dst`, from, to, sev)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	list, cc := remoteCounts(rows)
	return groupMapPoints(list, cc, a.geo.Locate), rows.Err()
}

// BlockIP is one address behind a map dot, with its blocks.
type BlockIP struct {
	IP string `json:"ip"`
	N  int64  `json:"n"`
}
