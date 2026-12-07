package main

import (
	"compress/gzip"
	"context"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"path/filepath"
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
	city    *maxminddb.Reader // approximate location, for the zoomed-in map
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

func (g *Geo) path(kind string) string { return filepath.Join(g.dir, "dbip-"+kind+".mmdb") }

// Run makes sure the databases exist, then re-checks once a day.
func (g *Geo) Run(ctx context.Context) {
	g.open() // use what is already on disk while a download runs
	for {
		for _, kind := range []string{"country", "asn", "city"} {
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
	ci, err3 := maxminddb.Open(g.path("city"))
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

// Loc is the approximate place of an IP: DB-IP lite gives the city centre
// (or the country centre when the city is unknown), never an exact address.
type Loc struct {
	Lat    float64 `json:"lat"`
	Lon    float64 `json:"lon"`
	City   string  `json:"city,omitempty"`
	Region string  `json:"region,omitempty"`
}

// Locate returns false when the city database is not there (yet) or the IP
// has no location.
func (g *Geo) Locate(s string) (Loc, bool) {
	ip := net.ParseIP(s)
	if ip == nil || isPrivate(ip) {
		return Loc{}, false
	}
	g.mu.RLock()
	defer g.mu.RUnlock()
	if g.city == nil {
		return Loc{}, false
	}
	var rec struct {
		City struct {
			Names map[string]string `maxminddb:"names"`
		} `maxminddb:"city"`
		Subdivisions []struct {
			Names map[string]string `maxminddb:"names"`
		} `maxminddb:"subdivisions"`
		Location struct {
			Lat *float64 `maxminddb:"latitude"`
			Lon *float64 `maxminddb:"longitude"`
		} `maxminddb:"location"`
	}
	if g.city.Lookup(ip, &rec) != nil || rec.Location.Lat == nil || rec.Location.Lon == nil {
		return Loc{}, false
	}
	l := Loc{Lat: *rec.Location.Lat, Lon: *rec.Location.Lon, City: rec.City.Names["en"]}
	if len(rec.Subdivisions) > 0 {
		l.Region = rec.Subdivisions[0].Names["en"]
	}
	return l, true
}

// HasCity tells whether the location database is loaded.
func (g *Geo) HasCity() bool {
	g.mu.RLock()
	defer g.mu.RUnlock()
	return g.city != nil
}
