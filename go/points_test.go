package main

import "testing"

func TestGroupPoints(t *testing.T) {
	places := map[string]Place{
		"198.51.100.1": {Lat: 52.3702, Lon: 4.8952, City: "Amsterdam"},
		"198.51.100.2": {Lat: 52.3699, Lon: 4.8960, City: "Amsterdam"}, // same place to 1 km
		"203.0.113.9":  {Lat: 40.7128, Lon: -74.006, City: "New York"},
	}
	locate := func(ip string) (Place, bool) { p, ok := places[ip]; return p, ok }
	blocks := map[string]int64{"198.51.100.1": 5, "198.51.100.2": 7, "203.0.113.9": 3, "192.0.2.50": 9}
	ccs := map[string]string{"198.51.100.1": "NL", "198.51.100.2": "NL", "203.0.113.9": "US", "192.0.2.50": "FR"}
	got := groupPoints(blocks, ccs, locate)
	if len(got) != 2 {
		t.Fatalf("want 2 places (unknown address skipped), got %+v", got)
	}
	if g := got[0]; g.City != "Amsterdam" || g.Blocks != 12 || g.IPs != 2 || g.Top != "198.51.100.2" || g.CC != "NL" || g.Lat != 52.37 || g.Lon != 4.9 {
		t.Fatalf("Amsterdam: %+v", g)
	}
	if g := got[1]; g.City != "New York" || g.Blocks != 3 || g.Lon != -74.01 {
		t.Fatalf("New York: %+v", g)
	}
}

func TestLocateWithoutCityDB(t *testing.T) {
	g := NewGeo(t.TempDir())
	if _, ok := g.Locate("8.8.8.8"); ok {
		t.Fatal("no city database: no position")
	}
	if g.latLon("10.0.0.1") != nil {
		t.Fatal("private address: no position")
	}
}
