// Package enricher provides flow data enrichment utilities.
package enricher

import (
	"net/netip"
)

// KnownSidecarProxies lists process names that are known sidecar proxies.
var KnownSidecarProxies = map[string]bool{
	"envoy":          true,
	"linkerd-proxy":  true,
	"linkerd2-proxy": true,
	"istio-proxy":    true,
}

// KnownSidecarPorts lists ports used by sidecar proxies.
var KnownSidecarPorts = map[uint16]string{
	15001: "envoy-outbound",
	15006: "envoy-inbound",
	15090: "envoy-stats",
	15021: "envoy-health",
	4143:  "linkerd-outbound",
	4191:  "linkerd-admin",
}

// IsSidecarPort checks if a port is a known sidecar proxy port.
func IsSidecarPort(port uint16) bool {
	_, ok := KnownSidecarPorts[port]
	return ok
}

// IsLoopback reports whether both endpoints are loopback — the
// sidecar-internal / same-host case. netip.Addr.IsLoopback covers both IPv4
// 127/8 and IPv6 ::1, so meshed IPv6 pods are de-duplicated too (DEC-012).
// The agent decodes the family-tagged BPF address fields into netip.Addr at
// the boundary before calling this (see pkg/ebpf.AddrFromFamily).
func IsLoopback(srcAddr, dstAddr netip.Addr) bool {
	return srcAddr.IsLoopback() && dstAddr.IsLoopback()
}
