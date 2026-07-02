package intent

import (
	"net/netip"
	"testing"
)

func key(srcPort uint16) Key {
	return Key{
		SrcAddr:  netip.MustParseAddr("10.0.0.1"),
		DstAddr:  netip.MustParseAddr("10.0.0.2"),
		SrcPort:  srcPort,
		DstPort:  80,
		PID:      42,
		Protocol: 6,
	}
}

func dst(last byte, port uint16) Dst {
	return Dst{Addr: netip.AddrFrom4([4]byte{10, 96, 0, last}), Port: port}
}

func TestCachePutGet(t *testing.T) {
	c := New(0)
	k := key(1000)
	if _, ok := c.Get(k); ok {
		t.Fatal("empty cache returned a hit")
	}
	want := dst(1, 443)
	c.Put(k, want)
	got, ok := c.Get(k)
	if !ok || got.Addr != want.Addr || got.Port != 443 {
		t.Fatalf("Get = %+v, %v; want %+v, true", got, ok, want)
	}
}

// TestCachePutGet_IPv6 exercises an IPv6 ClusterIP key/value round-trip — the
// case a uint32 key could not represent before DEC-012.
func TestCachePutGet_IPv6(t *testing.T) {
	c := New(0)
	k := Key{
		SrcAddr:  netip.MustParseAddr("fd00::1"),
		DstAddr:  netip.MustParseAddr("fd00::2"),
		SrcPort:  5000,
		DstPort:  443,
		PID:      7,
		Protocol: 6,
	}
	want := Dst{Addr: netip.MustParseAddr("fd00:cccc::abcd"), Port: 443}
	c.Put(k, want)
	got, ok := c.Get(k)
	if !ok || got.Addr != want.Addr {
		t.Fatalf("Get = %+v, %v; want %+v, true", got, ok, want)
	}
}

func TestCacheUpdateDoesNotGrow(t *testing.T) {
	c := New(10)
	k := key(1000)
	c.Put(k, dst(1, 1))
	c.Put(k, dst(2, 2))
	if c.Len() != 1 {
		t.Errorf("Len = %d, want 1 after updating same key", c.Len())
	}
	if got, _ := c.Get(k); got.Addr != dst(2, 2).Addr {
		t.Errorf("Get.Addr = %v, want %v (latest value)", got.Addr, dst(2, 2).Addr)
	}
}

func TestCacheDelete(t *testing.T) {
	c := New(0)
	k := key(1000)
	c.Put(k, dst(1, 1))
	c.Delete(k)
	if _, ok := c.Get(k); ok {
		t.Error("Get returned a hit after Delete")
	}
	if c.Len() != 0 {
		t.Errorf("Len = %d, want 0 after Delete", c.Len())
	}
}

// With max=1, each Put past the first rotates generations. A key survives one
// rotation (demoted to prev) then is evicted on the next — bounded, no leak.
func TestCacheGenerationalEviction(t *testing.T) {
	c := New(1)
	k1, k2, k3 := key(1), key(2), key(3)
	c.Put(k1, dst(1, 1))
	c.Put(k2, dst(2, 2)) // cur={k2}, prev={k1}
	if _, ok := c.Get(k1); !ok {
		t.Error("k1 should survive one rotation (in prev)")
	}
	c.Put(k3, dst(3, 3)) // cur={k3}, prev={k2}
	if _, ok := c.Get(k1); ok {
		t.Error("k1 should be evicted after two rotations")
	}
	if _, ok := c.Get(k3); !ok {
		t.Error("k3 (current) should be present")
	}
	if c.Len() > 2 {
		t.Errorf("Len = %d, want <= 2 (two generations of max=1)", c.Len())
	}
}
