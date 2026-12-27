package main

import (
	"compress/gzip"
	"context"
	"fmt"
	"io"
	"log"
	"math"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/oschwald/maxminddb-golang"
)

// Geo looks up IP -> country and network owner using the free DB-IP lite
// databases, downloaded into the data folder and refreshed monthly.
type Geo struct {
	dir     string
	mu      sync.RWMutex
	country *maxminddb.Reader
	asn     *maxminddb.Reader
	city    *maxminddb.Reader
}

type GeoInfo struct {
	CC      string `json:"cc"`
	ASN     uint   `json:"asn,omitempty"`
	Org     string `json:"org,omitempty"`
	Private bool   `json:"private"`
}

func NewGeo(dir string) *Geo { return &Geo{dir: dir} }

func isPrivate(ip net.IP) bool {
	return ip.IsPrivate() || ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() ||
		ip.IsMulticast() || ip.IsUnspecified() || cgnat.Contains(ip)
}

var _, cgnat, _ = net.ParseCIDR("100.64.0.0/10")

func (g *Geo) Lookup(s string) GeoInfo {
	ip := net.ParseIP(s)
	if ip == nil {
		return GeoInfo{}
	}
	if isPrivate(ip) {
		return GeoInfo{CC: "LAN", Private: true}
	}
	g.mu.RLock()
	defer g.mu.RUnlock()
	var out GeoInfo
	if g.country != nil {
		var rec struct {
			Country struct {
				ISO string `maxminddb:"iso_code"`
			} `maxminddb:"country"`
		}
		if g.country.Lookup(ip, &rec) == nil {
			out.CC = rec.Country.ISO
		}
	}
	if g.asn != nil {
		var rec struct {
			Num uint   `maxminddb:"autonomous_system_number"`
			Org string `maxminddb:"autonomous_system_organization"`
		}
		if g.asn.Lookup(ip, &rec) == nil {
			out.ASN, out.Org = rec.Num, rec.Org
		}
	}
	return out
}

// Place is where an address is registered, as the city database has it: a
// town or region centre, often off by tens of km, sometimes only the country.
type Place struct {
	Lat, Lon float64
	City     string
}

// Locate returns the approximate position of a public address; ok is false
// without the city database or for a private address.
func (g *Geo) Locate(s string) (Place, bool) {
	ip := net.ParseIP(s)
	if ip == nil || isPrivate(ip) {
		return Place{}, false
	}
	g.mu.RLock()
	defer g.mu.RUnlock()
	if g.city == nil {
		return Place{}, false
	}
	var rec struct {
		City struct {
			Names map[string]string `maxminddb:"names"`
		} `maxminddb:"city"`
		Sub []struct {
			Names map[string]string `maxminddb:"names"`
		} `maxminddb:"subdivisions"`
		Loc struct {
			Lat *float64 `maxminddb:"latitude"`
			Lon *float64 `maxminddb:"longitude"`
		} `maxminddb:"location"`
	}
	if g.city.Lookup(ip, &rec) != nil || rec.Loc.Lat == nil || rec.Loc.Lon == nil {
		return Place{}, false
	}
	p := Place{Lat: *rec.Loc.Lat, Lon: *rec.Loc.Lon, City: rec.City.Names["en"]}
	if p.City == "" && len(rec.Sub) > 0 {
		p.City = rec.Sub[0].Names["en"]
	}
	return p, true
}

// cityOn: the city database is about 130 MB (60 MB download a month); GEO_CITY=false skips it.
func cityOn() bool { return !strings.EqualFold(os.Getenv("GEO_CITY"), "false") }

func (g *Geo) kinds() []string {
	if cityOn() {
		return []string{"country", "asn", "city"}
	}
	return []string{"country", "asn"}
}

func (g *Geo) path(kind string) string { return filepath.Join(g.dir, "dbip-"+kind+".mmdb") }

// Run makes sure the databases exist, then re-checks once a day.
func (g *Geo) Run(ctx context.Context) {
	for {
		for _, kind := range g.kinds() {
			p := g.path(kind)
			st, err := os.Stat(p)
			if err != nil || time.Since(st.ModTime()) > 35*24*time.Hour {
				if err := download(ctx, kind, p); err != nil {
					log.Printf("geoip: %s download failed: %v", kind, err)
				} else {
					log.Printf("geoip: %s database updated", kind)
				}
			}
		}
		g.open()
		select {
		case <-ctx.Done():
			return
		case <-time.After(24 * time.Hour):
		}
	}
}

func (g *Geo) open() {
	c, err1 := maxminddb.Open(g.path("country"))
	a, err2 := maxminddb.Open(g.path("asn"))
	var ci *maxminddb.Reader
	err3 := os.ErrNotExist
	if cityOn() {
		ci, err3 = maxminddb.Open(g.path("city"))
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	if err3 == nil {
		if g.city != nil {
			g.city.Close()
		}
		g.city = ci
	}
	if err1 == nil {
		if g.country != nil {
			g.country.Close()
		}
		g.country = c
	}
	if err2 == nil {
		if g.asn != nil {
			g.asn.Close()
		}
		g.asn = a
	}
}

func download(ctx context.Context, kind, dest string) error {
	now := time.Now().UTC()
	var lastErr error
	// the new month's file appears a few days in: fall back to last month
	for _, t := range []time.Time{now, now.AddDate(0, -1, 0)} {
		url := fmt.Sprintf("https://download.db-ip.com/free/dbip-%s-lite-%s.mmdb.gz", kind, t.Format("2006-01"))
		if err := fetchGz(ctx, url, dest); err != nil {
			lastErr = err
			continue
		}
		return nil
	}
	return lastErr
}

func fetchGz(ctx context.Context, url, dest string) error {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Minute)
	defer cancel()
	req, _ := http.NewRequestWithContext(ctx, "GET", url, nil)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return fmt.Errorf("%s: HTTP %d", url, resp.StatusCode)
	}
	zr, err := gzip.NewReader(resp.Body)
	if err != nil {
		return err
	}
	tmp := dest + ".tmp"
	f, err := os.Create(tmp)
	if err != nil {
		return err
	}
	if _, err := io.Copy(f, zr); err != nil {
		f.Close()
		os.Remove(tmp)
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	r, err := maxminddb.Open(tmp)
	if err != nil {
		os.Remove(tmp)
		return fmt.Errorf("downloaded file is not a valid database: %w", err)
	}
	r.Close()
	return os.Rename(tmp, dest)
}

// LatLon is a [latitude, longitude] pair, rounded to about 1 km.
type LatLon [2]float64

func round2(f float64) float64 { return math.Round(f*100) / 100 }

func (g *Geo) latLon(ip string) *LatLon {
	if p, ok := g.Locate(ip); ok {
		return &LatLon{round2(p.Lat), round2(p.Lon)}
	}
	return nil
}
