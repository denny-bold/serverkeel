package sysinfo

import (
	"net"
	"testing"
)

func TestAddressesSkipsLoopbackAndBridges(t *testing.T) {
	for _, a := range Addresses() {
		ip := net.ParseIP(a)
		if ip == nil || ip.IsLoopback() || ip.IsLinkLocalUnicast() {
			t.Fatalf("unexpected address %q", a)
		}
	}
	if !skipIface("docker0") || !skipIface("veth12ab") || !skipIface("br-3f2a") || skipIface("eth0") || skipIface("tailscale0") {
		t.Fatal("skipIface")
	}
}
