//go:build linux

package ebpf

import (
	"encoding/binary"
	"fmt"
	"net/netip"
)

// AgentConfig mirrors struct agent_config in maps.h.
// Field order, sizes, and padding must be identical.
type AgentConfig struct {
	Enabled       uint8
	TrackUDP      uint8
	SampleRate    uint8
	Reserved      [5]uint8
	AggregationNs uint64
}

// OriginalDst mirrors struct original_dst in maps.h.
type OriginalDst struct {
	IP       uint32 // network byte order (IPv4), 0 for IPv6
	Port     uint16 // host byte order
	Family   uint8  // AF_INET=2, AF_INET6=10
	Pad      uint8
	PID      uint32
	CgroupID uint64
	Comm     [16]byte
	IP6      [16]byte // IPv6 address (for AF_INET6)
}

// Addr returns the original destination as a netip.AddrPort, family-aware.
func (o *OriginalDst) Addr() netip.AddrPort {
	return netip.AddrPortFrom(AddrFromFamily(o.Family, o.IP, o.IP6), o.Port)
}

// ConnInfo mirrors struct conn_info in maps.h.
type ConnInfo struct {
	SrcIP           uint32
	DstIP           uint32
	OriginalDstIP   uint32
	SrcPort         uint16
	DstPort         uint16
	OriginalDstPort uint16
	Family          uint8
	Protocol        uint8
	PID             uint32
	CgroupID        uint64
	StartNs         uint64
	TxBytes         uint64
	RxBytes         uint64
	RetransmitBytes uint64
	RetransmitCount uint32
	Direction       uint8
	State           uint8
	Pad             [2]uint8
	SrcIP6          [16]byte
	DstIP6          [16]byte
	OriginalDstIP6  [16]byte
}

// FlowKey mirrors struct flow_key in maps.h.
// Key for the flow_aggregates PERCPU_HASH map.
type FlowKey struct {
	SrcIP     uint32 // IPv4 (network byte order), 0 for IPv6
	DstIP     uint32 // IPv4 (network byte order), 0 for IPv6
	SrcPort   uint16
	DstPort   uint16
	PID       uint32
	Protocol  uint8
	Direction uint8
	Family    uint8 // AFInet or AFInet6 — disambiguates v4/v6 keys
	Pad       uint8
	SrcIP6    [16]byte // IPv6 source (for AFInet6), zero for IPv4
	DstIP6    [16]byte // IPv6 destination (for AFInet6), zero for IPv4
}

// SrcAddr returns the source address, decoded family-aware (DEC-012).
func (k *FlowKey) SrcAddr() netip.Addr { return AddrFromFamily(k.Family, k.SrcIP, k.SrcIP6) }

// DstAddr returns the destination address, decoded family-aware (DEC-012).
func (k *FlowKey) DstAddr() netip.Addr { return AddrFromFamily(k.Family, k.DstIP, k.DstIP6) }

// FlowMetrics mirrors struct flow_metrics in maps.h.
// Value for the flow_aggregates PERCPU_HASH map (per-CPU).
type FlowMetrics struct {
	TxBytes         uint64
	RxBytes         uint64
	ConnCount       uint64
	LastUpdatedNs   uint64
	RetransmitBytes uint64
	RetransmitCount uint64
}

// EventType matches enum event_type in maps.h.
type EventType uint8

const (
	EventConnect   EventType = 1
	EventEstablish EventType = 2
	EventClose     EventType = 3
)

func (t EventType) String() string {
	switch t {
	case EventConnect:
		return "connect"
	case EventEstablish:
		return "establish"
	case EventClose:
		return "close"
	default:
		return fmt.Sprintf("unknown(%d)", t)
	}
}

// ConnectEvent mirrors struct connect_event in maps.h.
type ConnectEvent struct {
	Type            uint8
	Protocol        uint8
	Family          uint8 // AFInet or AFInet6
	Pad             uint8
	PID             uint32
	Cookie          uint64
	CgroupID        uint64
	OriginalDstIP   uint32 // IPv4 (network byte order), 0 for IPv6
	OriginalDstPort uint16 // host byte order
	Pad2            uint16
	TimestampNs     uint64
	Comm            [16]byte
	OriginalDstIP6  [16]byte // IPv6 pre-DNAT destination (for AFInet6)
}

func (e *ConnectEvent) ProcessName() string { return nullStr(e.Comm[:]) }

func (e *ConnectEvent) DstAddr() netip.AddrPort {
	return netip.AddrPortFrom(AddrFromFamily(e.Family, e.OriginalDstIP, e.OriginalDstIP6), e.OriginalDstPort)
}

// EstablishEvent mirrors struct establish_event in maps.h.
// Contains both post-DNAT (actual) and pre-DNAT (original) addresses.
type EstablishEvent struct {
	Type            uint8
	Direction       uint8 // 0=outgoing, 1=incoming
	Protocol        uint8
	Family          uint8 // AFInet or AFInet6
	PID             uint32
	Cookie          uint64
	CgroupID        uint64
	SrcIP           uint32
	DstIP           uint32 // post-DNAT (actual backend pod IP)
	SrcPort         uint16
	DstPort         uint16 // post-DNAT (actual backend port)
	OriginalDstIP   uint32 // pre-DNAT (ClusterIP), 0 if no DNAT
	OriginalDstPort uint16 // pre-DNAT port, 0 if no DNAT
	Pad2            uint16
	TimestampNs     uint64
	Comm            [16]byte
	SrcIP6          [16]byte // local IPv6 (for AFInet6)
	DstIP6          [16]byte // post-DNAT remote IPv6 (for AFInet6)
	OriginalDstIP6  [16]byte // pre-DNAT IPv6 (ClusterIP), zero if no DNAT
}

func (e *EstablishEvent) ProcessName() string { return nullStr(e.Comm[:]) }

// SrcAddrIP returns the source address, decoded family-aware (DEC-012).
func (e *EstablishEvent) SrcAddrIP() netip.Addr { return AddrFromFamily(e.Family, e.SrcIP, e.SrcIP6) }

// DstAddrIP returns the post-DNAT destination address, decoded family-aware.
func (e *EstablishEvent) DstAddrIP() netip.Addr { return AddrFromFamily(e.Family, e.DstIP, e.DstIP6) }

// OriginalDstAddrIP returns the pre-DNAT (ClusterIP) address, or an invalid
// Addr when the connection was not DNATed.
func (e *EstablishEvent) OriginalDstAddrIP() netip.Addr {
	if !e.WasDNATed() {
		return netip.Addr{}
	}
	return AddrFromFamily(e.Family, e.OriginalDstIP, e.OriginalDstIP6)
}

func (e *EstablishEvent) ActualDstAddr() netip.AddrPort {
	return netip.AddrPortFrom(e.DstAddrIP(), e.DstPort)
}

func (e *EstablishEvent) OriginalDstAddr() netip.AddrPort {
	if !e.WasDNATed() {
		return netip.AddrPort{}
	}
	return netip.AddrPortFrom(e.OriginalDstAddrIP(), e.OriginalDstPort)
}

func (e *EstablishEvent) SrcAddr() netip.AddrPort {
	return netip.AddrPortFrom(e.SrcAddrIP(), e.SrcPort)
}

func (e *EstablishEvent) IsOutgoing() bool { return e.Direction == 0 }

// WasDNATed reports whether a pre-DNAT ClusterIP was recovered. The v4 field is
// nonzero for IPv4 DNAT; for IPv6, the original IPv6 array is non-zero.
func (e *EstablishEvent) WasDNATed() bool {
	if e.Family == AFInet6 {
		return e.OriginalDstIP6 != [16]byte{}
	}
	return e.OriginalDstIP != 0
}

// CloseEvent mirrors struct close_event in maps.h.
type CloseEvent struct {
	Type            uint8
	Direction       uint8
	Protocol        uint8
	Family          uint8 // AFInet or AFInet6
	PID             uint32
	Cookie          uint64
	SrcIP           uint32
	DstIP           uint32
	SrcPort         uint16
	DstPort         uint16
	OriginalDstIP   uint32
	OriginalDstPort uint16
	Pad2            uint16
	TxBytes         uint64
	RxBytes         uint64
	RetransmitBytes uint64
	RetransmitCount uint32
	Pad3            uint32
	DurationNs      uint64
	TimestampNs     uint64
	SrcIP6          [16]byte // IPv6 source (for AFInet6)
	DstIP6          [16]byte // IPv6 destination (for AFInet6)
	OriginalDstIP6  [16]byte // pre-DNAT IPv6 (for AFInet6)
}

// SrcAddrIP returns the source address, decoded family-aware (DEC-012).
func (e *CloseEvent) SrcAddrIP() netip.Addr { return AddrFromFamily(e.Family, e.SrcIP, e.SrcIP6) }

// DstAddrIP returns the destination address, decoded family-aware (DEC-012).
func (e *CloseEvent) DstAddrIP() netip.Addr { return AddrFromFamily(e.Family, e.DstIP, e.DstIP6) }

// OriginalDstAddrIP returns the pre-DNAT (ClusterIP) address, or an invalid
// Addr when the connection was not DNATed.
func (e *CloseEvent) OriginalDstAddrIP() netip.Addr {
	if !e.WasDNATed() {
		return netip.Addr{}
	}
	return AddrFromFamily(e.Family, e.OriginalDstIP, e.OriginalDstIP6)
}

// WasDNATed reports whether a pre-DNAT ClusterIP was recovered.
func (e *CloseEvent) WasDNATed() bool {
	if e.Family == AFInet6 {
		return e.OriginalDstIP6 != [16]byte{}
	}
	return e.OriginalDstIP != 0
}

func (e *CloseEvent) ActualDstAddr() netip.AddrPort {
	return netip.AddrPortFrom(e.DstAddrIP(), e.DstPort)
}

func (e *CloseEvent) OriginalDstAddr() netip.AddrPort {
	if !e.WasDNATed() {
		return netip.AddrPort{}
	}
	return netip.AddrPortFrom(e.OriginalDstAddrIP(), e.OriginalDstPort)
}

// CgroupCostBPF mirrors struct cgroup_cost in maps.h (BPF_MAP_TYPE_CGRP_STORAGE).
type CgroupCostBPF struct {
	TxBytes         uint64
	RxBytes         uint64
	RetransmitBytes uint64
	ConnCount       uint64
}

// SkCostMeta mirrors struct sk_cost_meta in maps.h (BPF_MAP_TYPE_SK_STORAGE).
type SkCostMeta struct {
	FK              FlowKey
	TxBytes         uint64
	RxBytes         uint64
	RetransmitBytes uint64
	CgroupID        uint64
	StartNs         uint64
}

// QuicFlowKey mirrors struct quic_flow_key in maps.h.
type QuicFlowKey struct {
	SrcIP   uint32 // IPv4 (network byte order), 0 for IPv6
	DstIP   uint32 // IPv4 (network byte order), 0 for IPv6
	SrcPort uint16
	DstPort uint16
	Family  uint8 // AFInet or AFInet6
	Pad     [3]uint8
	SrcIP6  [16]byte // IPv6 source (for AFInet6)
	DstIP6  [16]byte // IPv6 destination (for AFInet6)
}

// SrcAddr returns the source address, decoded family-aware (DEC-012).
func (k *QuicFlowKey) SrcAddr() netip.Addr { return AddrFromFamily(k.Family, k.SrcIP, k.SrcIP6) }

// DstAddr returns the destination address, decoded family-aware (DEC-012).
func (k *QuicFlowKey) DstAddr() netip.Addr { return AddrFromFamily(k.Family, k.DstIP, k.DstIP6) }

// QuicFlowMetrics mirrors struct quic_flow_metrics in maps.h.
type QuicFlowMetrics struct {
	TxBytes      uint64
	RxBytes      uint64
	PktCount     uint64
	LastSeenNs   uint64
	QuicVersion  uint32
	IsLongHeader uint8
	Pad          [3]uint8
}

// SidecarInfo mirrors struct sidecar_info in maps.h.
type SidecarInfo struct {
	IsSidecarInternal uint8
	Pad               [3]uint8
	AppPID            uint32
	AppCgroupID       uint64
}

// helpers

func nullStr(b []byte) string {
	for i, c := range b {
		if c == 0 {
			return string(b[:i])
		}
	}
	return string(b)
}

// AddrFromU32 converts a uint32 IPv4 field — as read from a BPF map or ringbuf
// event — into a netip.Addr. The kernel writes these fields in network byte
// order (e.g. skops->local_ip4, ctx->user_ip4, stored without ntohl) and the Go
// struct is decoded native-endian (binary.Read in pkg/poller and the iterator,
// an unsafe cast in the ringbuf reader), so the four address bytes must be
// recovered with the SAME native endianness to round-trip the on-wire byte
// sequence on any host. A big-endian decode here reverses the octets — that was
// the cross-AZ misclassification bug (DEC-009). This is the single canonical
// BPF-field IP decoder for the linux side; pkg/classifier and pkg/enricher
// carry intentional cross-platform mirrors that cite it.
func AddrFromU32(v uint32) netip.Addr {
	var b [4]byte
	binary.NativeEndian.PutUint32(b[:], v)
	return netip.AddrFrom4(b)
}

// Address family values, matching the kernel's AF_INET / AF_INET6 and the
// family field the BPF data plane stamps on every flow_key/event (DEC-012).
const (
	AFInet  uint8 = 2
	AFInet6 uint8 = 10
)

// AddrFromFamily decodes a BPF address field family-aware. For AFInet6 it reads
// the 16-byte network-order array directly (a byte array needs no endianness
// reinterpretation — the bytes are the address); otherwise it decodes the
// uint32 IPv4 field via AddrFromU32 (the DEC-009 native-endian contract). This
// is the canonical dual-stack decoder for the linux/BPF side; pkg/classifier
// and pkg/enricher carry documented cross-platform mirrors (DEC-012).
func AddrFromFamily(family uint8, v4 uint32, v6 [16]byte) netip.Addr {
	if family == AFInet6 {
		return netip.AddrFrom16(v6)
	}
	return AddrFromU32(v4)
}

func ipPort(ip uint32, port uint16) netip.AddrPort {
	return netip.AddrPortFrom(AddrFromU32(ip), port)
}

// FormatIPPort formats a BPF IP field (network-order bytes, native-endian
// decoded — see AddrFromU32) and a host-order port as "ip:port".
func FormatIPPort(ip uint32, port uint16) string {
	return ipPort(ip, port).String()
}
