package main

import (
	"context"
	"math"
	"sort"
)

// BlockPoint is a place blocked traffic came from (or went to), for the
// zoomed-in map. The position is the city database's: a town or region
// centre, not the address's real location.
type BlockPoint struct {
	Lat    float64 `json:"lat"`
	Lon    float64 `json:"lon"`
	CC     string  `json:"cc"`
	City   string  `json:"city,omitempty"`
	Blocks int64   `json:"blocks"`
	IPs    int     `json:"ips"`
	Top    string  `json:"top"` // the address with the most blocks there
}

const maxPoints = 3000

// blockPoints groups the blocks since `since` by the remote side's position.
// For 30 d and 1 y (long) it reads the daily rollup: the busiest 1000 addresses a day.
func (a *App) blockPoints(ctx context.Context, since int64, long bool) []BlockPoint {
	query := `SELECT src, dst, MAX(cc), COUNT(*) FROM fw
		WHERE ts>=? AND action='block' AND cc<>'' AND cc<>'LAN' GROUP BY +src, dst`
	if long {
		var list string
		list, _, since = a.st.lists(since, "out")
		query = `SELECT ip, ip, MAX(cc), SUM(n) FROM ` + list + ` WHERE ts>=? GROUP BY ip`
	}
	rows, err := a.st.db.QueryContext(ctx, query, since)
	if err != nil {
		return []BlockPoint{}
	}
	blocks, ccs := map[string]int64{}, map[string]string{}
	for rows.Next() {
		var src, dst, cc string
		var n int64
		if rows.Scan(&src, &dst, &cc, &n) != nil {
			continue
		}
		if r := (FwEvent{Src: src, Dst: dst}).RemoteIP(); r != "" {
			blocks[r] += n
			ccs[r] = cc
		}
	}
	rows.Close()
	return groupPoints(blocks, ccs, a.geo.Locate)
}

// groupPoints puts addresses at the same position (to about 1 km) together,
// most blocks first, at most maxPoints places.
func groupPoints(blocks map[string]int64, ccs map[string]string, locate func(string) (Place, bool)) []BlockPoint {
	type key struct{ lat, lon int64 }
	at := map[key]*BlockPoint{}
	topN := map[key]int64{}
	for ip, n := range blocks {
		p, ok := locate(ip)
		if !ok {
			continue
		}
		k := key{int64(math.Round(p.Lat * 100)), int64(math.Round(p.Lon * 100))}
		b := at[k]
		if b == nil {
			b = &BlockPoint{Lat: float64(k.lat) / 100, Lon: float64(k.lon) / 100, CC: ccs[ip], City: p.City}
			at[k] = b
		}
		b.Blocks += n
		b.IPs++
		if n > topN[k] || (n == topN[k] && ip < b.Top) {
			topN[k], b.Top = n, ip
		}
	}
	out := make([]BlockPoint, 0, len(at))
	for _, b := range at {
		out = append(out, *b)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Blocks != out[j].Blocks {
			return out[i].Blocks > out[j].Blocks
		}
		return out[i].Top < out[j].Top
	})
	if len(out) > maxPoints {
		out = out[:maxPoints]
	}
	return out
}
