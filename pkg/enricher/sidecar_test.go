package enricher

import (
	"net/netip"
	"testing"
)

func TestIsSidecarPort(t *testing.T) {
	tests := []struct {
		port uint16
		want bool
	}{
		{15001, true}, // Envoy outbound
		{15006, true}, // Envoy inbound
		{15090, true}, // Envoy stats
		{15021, true}, // Envoy health
		{4143, true},  // Linkerd outbound
		{4191, true},  // Linkerd admin
		{8080, false}, // regular port
		{443, false},  // HTTPS
		{0, false},    // zero
	}

	for _, tt := range tests {
		if got := IsSidecarPort(tt.port); got != tt.want {
			t.Errorf("IsSidecarPort(%d) = %v, want %v", tt.port, got, tt.want)
		}
	}
}

func TestIsLoopback(t *testing.T) {
	// IsLoopback now takes netip.Addr and is address-family agnostic: it must
	// recognize both IPv4 127/8 and IPv6 ::1 (DEC-012).
	addr := netip.MustParseAddr

	lo4 := addr("127.0.0.1")
	if !IsLoopback(lo4, lo4) {
		t.Error("IsLoopback(127.0.0.1, 127.0.0.1) = false, want true")
	}
	lo6 := addr("::1")
	if !IsLoopback(lo6, lo6) {
		t.Error("IsLoopback(::1, ::1) = false, want true")
	}
	if IsLoopback(lo4, addr("10.0.0.1")) {
		t.Error("IsLoopback(127.0.0.1, 10.0.0.1) = true, want false")
	}
	if IsLoopback(lo6, addr("fd00::1")) {
		t.Error("IsLoopback(::1, fd00::1) = true, want false")
	}
	if IsLoopback(netip.Addr{}, netip.Addr{}) { // zero Addr is not loopback
		t.Error("IsLoopback(zero, zero) = true, want false")
	}
}

func TestKnownSidecarProxies(t *testing.T) {
	for _, name := range []string{"envoy", "linkerd-proxy", "linkerd2-proxy", "istio-proxy"} {
		if !KnownSidecarProxies[name] {
			t.Errorf("KnownSidecarProxies[%q] = false, want true", name)
		}
	}

	if KnownSidecarProxies["nginx"] {
		t.Error("KnownSidecarProxies[nginx] = true, want false")
	}
}

func TestKnownSidecarPorts(t *testing.T) {
	if _, ok := KnownSidecarPorts[15001]; !ok {
		t.Error("KnownSidecarPorts[15001] not found")
	}
	if desc := KnownSidecarPorts[15001]; desc != "envoy-outbound" {
		t.Errorf("KnownSidecarPorts[15001] = %q, want envoy-outbound", desc)
	}
}
