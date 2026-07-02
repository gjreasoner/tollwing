//go:build linux

package ebpf

import (
	"encoding/binary"
	"net/netip"
	"testing"
	"unsafe"
)

func TestFlowKey_Size(t *testing.T) {
	// FlowKey must match the C struct flow_key exactly (DEC-012, dual-stack):
	//   IPv4 fields + family/pad: 4+4+2+2+4+1+1+1+1 = 20
	//   SrcIP6 + DstIP6:          32 (2 × [16]byte)
	//   ----------
	//   Total:                    52
	if got := unsafe.Sizeof(FlowKey{}); got != 52 {
		t.Errorf("FlowKey size = %d, want 52", got)
	}
}

func TestFlowMetrics_Size(t *testing.T) {
	// FlowMetrics must match struct flow_metrics: 48 bytes.
	// 8+8+8+8+8+8 = 48
	if got := unsafe.Sizeof(FlowMetrics{}); got != 48 {
		t.Errorf("FlowMetrics size = %d, want 48", got)
	}
}

func TestFlowKey_Fields(t *testing.T) {
	k := FlowKey{
		SrcIP:     0x0100000A, // 10.0.0.1 NBO
		DstIP:     0x0200000A,
		SrcPort:   8080,
		DstPort:   443,
		PID:       1234,
		Protocol:  6,
		Direction: 0,
	}

	if k.SrcPort != 8080 {
		t.Errorf("SrcPort = %d, want 8080", k.SrcPort)
	}
	if k.Protocol != 6 {
		t.Errorf("Protocol = %d, want 6", k.Protocol)
	}
}

func TestConnInfo_Size(t *testing.T) {
	// ConnInfo must match struct conn_info in maps.h. Layout
	// after IPv6 support was added:
	//   IPv4 fields:                       72 bytes
	//   SrcIP6 + DstIP6 + OriginalDstIP6:  48 bytes (3 × [16]byte)
	//   ----------
	//   Total:                            120 bytes
	// The BPF C struct emits the same 120 bytes — Go and C
	// agree byte-for-byte under natural alignment.
	const want = 120
	got := unsafe.Sizeof(ConnInfo{})
	if got != want {
		t.Errorf("ConnInfo size = %d, want %d", got, want)
	}
}

// TestEventStruct_Sizes pins the Go event/key struct sizes to the C structs in
// maps.h (verified against a host compile of maps.h). The ringbuf reader in
// loader.go unsafe-casts raw kernel bytes onto these structs and cilium/ebpf
// validates map key sizes against BTF at load, so any drift here is a silent
// corruption / load failure. Dual-stack layout (DEC-012).
func TestEventStruct_Sizes(t *testing.T) {
	cases := []struct {
		name string
		got  uintptr
		want uintptr
	}{
		{"ConnectEvent", unsafe.Sizeof(ConnectEvent{}), 72},
		{"EstablishEvent", unsafe.Sizeof(EstablishEvent{}), 120},
		{"CloseEvent", unsafe.Sizeof(CloseEvent{}), 136},
		{"OriginalDst", unsafe.Sizeof(OriginalDst{}), 56},
		{"SkCostMeta", unsafe.Sizeof(SkCostMeta{}), 96},
	}
	for _, c := range cases {
		if c.got != c.want {
			t.Errorf("%s size = %d, want %d", c.name, c.got, c.want)
		}
	}
}

func TestAgentConfig_Size(t *testing.T) {
	// AgentConfig: 1+1+1+5+8 = 16
	if got := unsafe.Sizeof(AgentConfig{}); got != 16 {
		t.Errorf("AgentConfig size = %d, want 16", got)
	}
}

func TestEventType_String(t *testing.T) {
	tests := []struct {
		t    EventType
		want string
	}{
		{EventConnect, "connect"},
		{EventEstablish, "establish"},
		{EventClose, "close"},
		{EventType(99), "unknown(99)"},
	}
	for _, tt := range tests {
		if got := tt.t.String(); got != tt.want {
			t.Errorf("EventType(%d).String() = %q, want %q", tt.t, got, tt.want)
		}
	}
}

// bpfIPv4 builds a uint32 IPv4 field exactly as the BPF data plane delivers it:
// the kernel writes the address in network byte order and the struct is decoded
// native-endian (binary.Read / unsafe cast), so we load the address bytes
// native-endian here too. Using this instead of a big-endian constant is what
// makes these tests exercise the real decode path that DEC-009 fixed.
func bpfIPv4(s string) uint32 {
	b := netip.MustParseAddr(s).As4()
	return binary.NativeEndian.Uint32(b[:])
}

func TestFormatIPPort(t *testing.T) {
	result := FormatIPPort(bpfIPv4("10.0.0.1"), 8080)
	if result != "10.0.0.1:8080" {
		t.Errorf("FormatIPPort = %q, want 10.0.0.1:8080", result)
	}
}

// TestAddrFromU32_RealByteOrder is the regression test for the cross-AZ
// misclassification bug (DEC-009). A BPF IP field for the in-cluster ClusterIP
// 10.96.14.74 must decode back to 10.96.14.74, not the byte-reversed public
// address 74.14.96.10 that a big-endian decode produced.
func TestAddrFromU32_RealByteOrder(t *testing.T) {
	if got := AddrFromU32(bpfIPv4("10.96.14.74")).String(); got != "10.96.14.74" {
		t.Fatalf("AddrFromU32 = %q, want 10.96.14.74 (IP byte order reversed — DEC-009)", got)
	}
}

// TestAddrFromFamily_DualStack verifies the family-aware decoder returns a
// correct IPv4 address for AF_INET and a correct IPv6 address for AF_INET6,
// reading the byte array directly for v6 (no endianness reinterpretation) — the
// dual-stack contract of DEC-012.
func TestAddrFromFamily_DualStack(t *testing.T) {
	// IPv4: family AFInet, v4 field carries native-endian network bytes.
	if got := AddrFromFamily(AFInet, bpfIPv4("10.96.14.74"), [16]byte{}).String(); got != "10.96.14.74" {
		t.Errorf("v4 decode = %q, want 10.96.14.74", got)
	}
	// IPv6: family AFInet6, 16-byte array holds the address in network order.
	v6 := netip.MustParseAddr("fd00:10:244::3")
	if got := AddrFromFamily(AFInet6, 0, v6.As16()).String(); got != "fd00:10:244::3" {
		t.Errorf("v6 decode = %q, want fd00:10:244::3", got)
	}
	// A FlowKey tagged AFInet6 decodes both endpoints from the v6 arrays.
	src := netip.MustParseAddr("fd00::1").As16()
	dst := netip.MustParseAddr("fd00::2").As16()
	k := FlowKey{Family: AFInet6, SrcIP6: src, DstIP6: dst}
	if k.SrcAddr().String() != "fd00::1" || k.DstAddr().String() != "fd00::2" {
		t.Errorf("FlowKey v6 decode: src=%v dst=%v", k.SrcAddr(), k.DstAddr())
	}
}

func TestOriginalDst_Addr(t *testing.T) {
	o := OriginalDst{
		IP:   bpfIPv4("10.0.0.1"),
		Port: 443,
	}
	ap := o.Addr()
	if got := ap.Addr().String(); got != "10.0.0.1" {
		t.Errorf("Addr = %q, want 10.0.0.1", got)
	}
	if ap.Port() != 443 {
		t.Errorf("Port = %d, want 443", ap.Port())
	}
}
