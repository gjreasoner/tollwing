package classifier

import (
	"log/slog"
	"net/netip"
	"testing"
)

// TestClassify_IPv6SameZone verifies that a native IPv6 in-cluster flow (ULA
// pod addresses) classifies on zone, exactly as the IPv4 path does — the
// classifier is address-family agnostic once fed netip.Addr (DEC-012).
func TestClassify_IPv6SameZone(t *testing.T) {
	r := newTestResolver()
	src := netip.MustParseAddr("fd00:10:244::2")
	dst := netip.MustParseAddr("fd00:10:244::3")
	r.SetIPZone(src, "us-east-1a")
	r.SetIPZone(dst, "us-east-1a")

	c := New(r)
	got := c.Classify(FlowInfo{SrcAddr: src, DstAddr: dst})
	if got.Type != SameZone {
		t.Fatalf("got %s, want same_zone for IPv6 same-zone flow", got.Type)
	}
}

func TestClassify_IPv6CrossAZ(t *testing.T) {
	r := newTestResolver()
	src := netip.MustParseAddr("fd00:10:244:1::2")
	dst := netip.MustParseAddr("fd00:10:244:2::3")
	r.SetIPZone(src, "us-east-1a")
	r.SetIPZone(dst, "us-east-1b")

	c := New(r)
	got := c.Classify(FlowInfo{SrcAddr: src, DstAddr: dst})
	if got.Type != CrossAZ {
		t.Fatalf("got %s, want cross_az for IPv6 cross-AZ flow", got.Type)
	}
}

// TestClassify_IPv6ULAIsPrivate confirms IPv6 ULA (fc00::/7) is treated as
// private (cluster-adjacent) and not defaulted to internet_egress.
func TestClassify_IPv6ULAIsPrivate(t *testing.T) {
	if !isPrivate(netip.MustParseAddr("fd12:3456::1")) {
		t.Error("fd12:3456::1 (ULA) should be private")
	}
	if !isPrivate(netip.MustParseAddr("::1")) {
		t.Error("::1 should be private/loopback")
	}
	if !isPrivate(netip.MustParseAddr("fe80::1")) {
		t.Error("fe80::1 (link-local) should be private")
	}
	if isPrivate(netip.MustParseAddr("2606:4700:4700::1111")) {
		t.Error("2606:4700:4700::1111 (public GUA) should not be private")
	}
}

// TestClassify_IPv6LoopbackIsIntraNode verifies ::1 short-circuits to IntraNode.
func TestClassify_IPv6LoopbackIsIntraNode(t *testing.T) {
	c := New(NewZoneResolver(slog.Default()))
	lo := netip.MustParseAddr("::1")
	got := c.Classify(FlowInfo{SrcAddr: lo, DstAddr: lo})
	if got.Type != IntraNode {
		t.Fatalf("got %s, want intra_node for ::1 flow", got.Type)
	}
}

// TestClassify_IPv6InternetEgress verifies a native IPv6 flow to a public GUA
// with no matching prefix defaults to internet egress.
func TestClassify_IPv6InternetEgress(t *testing.T) {
	c := New(newTestResolver())
	got := c.Classify(FlowInfo{
		SrcAddr: netip.MustParseAddr("fd00::2"),
		DstAddr: netip.MustParseAddr("2606:4700:4700::1111"), // Cloudflare DNS
	})
	if got.Type != InternetEgress {
		t.Fatalf("got %s, want internet_egress for public IPv6 dst", got.Type)
	}
}

// TestUnmapNAT64 checks the well-known 64:ff9b::/96 prefix is recognized and
// the embedded IPv4 recovered (RFC 6052).
func TestUnmapNAT64(t *testing.T) {
	c := New(newTestResolver())
	// 64:ff9b::8.8.8.8 embeds 8.8.8.8 in the low 32 bits.
	v6 := netip.MustParseAddr("64:ff9b::808:808")
	got, ok := c.unmapNAT64(v6)
	if !ok {
		t.Fatalf("unmapNAT64(%v) not recognized as NAT64", v6)
	}
	if got.String() != "8.8.8.8" {
		t.Fatalf("unmapNAT64 = %v, want 8.8.8.8", got)
	}
	// A non-NAT64 IPv6 address is left alone.
	if _, ok := c.unmapNAT64(netip.MustParseAddr("2606:4700::1")); ok {
		t.Error("public GUA wrongly matched NAT64 prefix")
	}
	// IPv4 is never NAT64.
	if _, ok := c.unmapNAT64(netip.MustParseAddr("8.8.8.8")); ok {
		t.Error("IPv4 wrongly matched NAT64")
	}
}

// TestClassify_DNS64NAT64ToPublicIsInternetEgress is the headline DNS64 case:
// an IPv6-only pod dials a DNS64-synthesized address for a public IPv4 service.
// Cost must attach to internet_egress (the true target class), not be masked as
// a private/unknown IPv6 flow (DEC-012, P5).
func TestClassify_DNS64NAT64ToPublicIsInternetEgress(t *testing.T) {
	c := New(newTestResolver())
	// 64:ff9b::34.201.1.1 — a public IPv4 target reached via NAT64.
	dst := netip.MustParseAddr("64:ff9b::22c9:101")
	got := c.Classify(FlowInfo{
		SrcAddr: netip.MustParseAddr("fd00::2"),
		DstAddr: dst,
	})
	if got.Type != InternetEgress {
		t.Fatalf("got %s, want internet_egress for DNS64→public-IPv4 flow", got.Type)
	}
}

// TestClassify_DNS64NAT64ToClusterIsInternal verifies that when the embedded
// IPv4 falls in a registered cluster CIDR, the NAT64 flow classifies internal.
func TestClassify_DNS64NAT64ToClusterIsInternal(t *testing.T) {
	r := newTestResolver()
	// embedded 10.0.1.20, both ends same zone.
	r.SetIPZone(netip.MustParseAddr("fd00::2"), "us-east-1a")
	r.SetIPZone(netip.MustParseAddr("10.0.1.20"), "us-east-1a")
	c := New(r)
	c.SetClusterCIDRs([]netip.Prefix{netip.MustParsePrefix("10.0.0.0/8")})

	dst := netip.MustParseAddr("64:ff9b::a00:114") // 64:ff9b::10.0.1.20
	got := c.Classify(FlowInfo{
		SrcAddr: netip.MustParseAddr("fd00::2"),
		DstAddr: dst,
	})
	if got.Type != SameZone {
		t.Fatalf("got %s, want same_zone for DNS64→cluster-internal flow", got.Type)
	}
}

// TestSetNAT64Prefixes_CustomAndReset covers operator-configured prefixes and
// reset-to-default semantics.
func TestSetNAT64Prefixes_CustomAndReset(t *testing.T) {
	c := New(newTestResolver())
	custom := netip.MustParsePrefix("2001:db8:64::/96")
	c.SetNAT64Prefixes([]netip.Prefix{custom})

	// Custom prefix now unmaps; the well-known one no longer does.
	if _, ok := c.unmapNAT64(netip.MustParseAddr("2001:db8:64::808:808")); !ok {
		t.Error("custom NAT64 prefix not recognized")
	}
	if _, ok := c.unmapNAT64(netip.MustParseAddr("64:ff9b::808:808")); ok {
		t.Error("well-known prefix should not match after custom override")
	}

	// Reset to default.
	c.SetNAT64Prefixes(nil)
	if _, ok := c.unmapNAT64(netip.MustParseAddr("64:ff9b::808:808")); !ok {
		t.Error("reset should restore the well-known 64:ff9b::/96 prefix")
	}
}
