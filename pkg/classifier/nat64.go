package classifier

import "net/netip"

// WellKnownNAT64Prefix is the IANA-reserved NAT64/DNS64 prefix (RFC 6052 §2.1,
// RFC 8215): 64:ff9b::/96. A DNS64 resolver on an IPv6-only cluster synthesizes
// AAAA records that embed the target's IPv4 address in the low 32 bits of an
// address in this prefix; a stateful NAT64 gateway then translates the flow
// back to IPv4 on egress. Operators using a network-specific prefix instead of
// the well-known one register it via SetNAT64Prefixes.
var WellKnownNAT64Prefix = netip.MustParsePrefix("64:ff9b::/96")

// SetNAT64Prefixes replaces the set of NAT64/DNS64 prefixes the classifier
// recognizes. Passing nil or an empty slice resets to the well-known
// 64:ff9b::/96 prefix. Only /96 prefixes embed the IPv4 address in the final 32
// bits per RFC 6052's common deployment; other prefix lengths (RFC 6052 allows
// /32../96) are accepted but only the trailing 32 bits are read, matching how
// DNS64 resolvers synthesize records. Safe for concurrent use with Classify.
func (c *Classifier) SetNAT64Prefixes(prefixes []netip.Prefix) {
	out := make([]netip.Prefix, 0, len(prefixes))
	seen := make(map[netip.Prefix]struct{}, len(prefixes))
	for _, p := range prefixes {
		if !p.IsValid() || !p.Addr().Is6() {
			continue
		}
		p = p.Masked()
		if _, dup := seen[p]; dup {
			continue
		}
		seen[p] = struct{}{}
		out = append(out, p)
	}
	if len(out) == 0 {
		out = []netip.Prefix{WellKnownNAT64Prefix}
	}
	c.mu.Lock()
	c.nat64Prefixes = out
	c.mu.Unlock()
}

// nat64PrefixesOrDefault returns the configured NAT64 prefixes, falling back to
// the well-known prefix when none were explicitly set (the zero value of the
// slice). The caller holds c.mu (read or write).
func (c *Classifier) nat64PrefixesLocked() []netip.Prefix {
	if len(c.nat64Prefixes) == 0 {
		return []netip.Prefix{WellKnownNAT64Prefix}
	}
	return c.nat64Prefixes
}

// unmapNAT64 reports whether addr is a NAT64/DNS64-synthesized IPv6 address and,
// if so, returns the embedded IPv4 address. The IPv4 address occupies the final
// four bytes of the /96-embedded form (RFC 6052 common case). Non-IPv6 or
// non-matching addresses return ok=false.
func (c *Classifier) unmapNAT64(addr netip.Addr) (netip.Addr, bool) {
	if !addr.Is6() {
		return netip.Addr{}, false
	}
	c.mu.RLock()
	prefixes := c.nat64PrefixesLocked()
	var matched bool
	for _, p := range prefixes {
		if p.Contains(addr) {
			matched = true
			break
		}
	}
	c.mu.RUnlock()
	if !matched {
		return netip.Addr{}, false
	}
	b := addr.As16()
	return netip.AddrFrom4([4]byte{b[12], b[13], b[14], b[15]}), true
}
