package main

// Small helpers the panel reports share with the rest of fwdash.

import "strings"

var sevWord = map[string]string{"High": "high", "Med": "medium", "Low": "low"}

// ccTitle gives "Germany" for "DE".
func ccTitle(cc string) string { return strings.TrimSuffix(countryName(cc), " ("+cc+")") }

func abs64(x int64) int64 {
	if x < 0 {
		return -x
	}
	return x
}

func upperFirst(s string) string {
	if s == "" {
		return s
	}
	return strings.ToUpper(s[:1]) + s[1:]
}
