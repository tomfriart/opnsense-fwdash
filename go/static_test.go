package main

import (
	"os"
	"testing"
)

// TestMain points the tests at the map shapes and country names: /static in
// the container and the Docker build, ../static in a checkout (CI).
func TestMain(m *testing.M) {
	if _, err := os.Stat("/static/geo/iso.json"); err != nil && os.Getenv("STATIC_DIR") == "" {
		if _, err := os.Stat("../static/geo/iso.json"); err == nil {
			os.Setenv("STATIC_DIR", "../static")
		}
	}
	os.Exit(m.Run())
}
