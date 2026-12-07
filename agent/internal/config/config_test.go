package config

import "testing"

func TestAddresses(t *testing.T) {
	c := Config{Gateway: "a.example:443", Gateways: []string{" b.example:443", "a.example:443", ""}}
	got := c.Addresses()
	if len(got) != 2 || got[0] != "a.example:443" || got[1] != "b.example:443" {
		t.Fatalf("%q", got)
	}
}
