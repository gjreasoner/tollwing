# DEC-012 — Carry addresses family-tagged end-to-end; recover DNS64/NAT64 intent (IPv6-only cluster support)

**Status:** ACCEPTED
**Date:** 2026-07-02
**Author(s):** Baris Erdem (with Claude Opus 4.8, supervising founder)

---

## Context

Kubernetes clusters increasingly run **IPv6-only** or **dual-stack**, and IPv6-only
clusters commonly pair with **DNS64 + NAT64** (RFC 6147/6146): a DNS64 resolver
synthesizes `AAAA` records that embed an IPv4 target in the low 32 bits of an
address in the well-known NAT64 prefix `64:ff9b::/96` (RFC 6052), and a stateful
NAT64 gateway translates the flow back to IPv4 on egress. Tollwing must keep
working across four modes: (1) IPv4, (2) dual-stack, (3) IPv6-only, (4) IPv6-only
with DNS64.

The data plane had **partial, inconsistent IPv6 support**. The kernel-side
connection table (`conn_info`, `original_dst`) already carried `[16]byte` IPv6
fields and there was a `cgroup/connect6` hook, but the two paths that actually
reach userspace were IPv4-only:

- The **flow aggregation key** (`struct flow_key`, the `flow_aggregates` map the
  poller reads every tick) held only `__u32 src_ip/dst_ip`. Every IPv6 flow
  collapsed to `src_ip=dst_ip=0` — a single bogus flow, bytes attributed to
  `0.0.0.0` (P4/P5 violation on IPv6 clusters).
- The **ring-buffer events** (`connect/establish/close_event`) had no IPv6
  fields, so IPv6 addresses — including the pre-DNAT ClusterIP recovered by
  `connect6` — never reached userspace, breaking service-intent recovery
  (DEC-003) for IPv6 services.

Above the data plane, the whole Go control plane represented an IP as a
`uint32`: `classifier.FlowInfo`, `intent.Key/Dst`, `poller.FlowSnapshot`,
`enricher.IsLoopback`, and the `AddrFromU32`/`nboToAddr`/`ipFromUint32` decoders
(the DEC-009 family). A 128-bit address cannot fit in `uint32`, so IPv6 was
structurally impossible to attribute even though `pkg/dns` already cached `AAAA`
records and `pkg/k8s` already read `ClusterIPs`/`PodCIDRs` plural.

Three secondary drop-bugs compounded it: `pkg/k8s` indexed only the singular
`Status.PodIP` (ignoring dual-stack `Status.PodIPs`); `pkg/cloud/aws`
unmarshaled `ipv6_prefixes` from `ip-ranges.json` then discarded them; and zone
resolution hit only the IPv4 link-local IMDS `169.254.169.254`, unreachable on
an IPv6-only node.

## Decision

We will make Tollwing **address-family agnostic end-to-end**, using one contract:
**the BPF data plane tags every flow key and event with an address `family`
(AF_INET/AF_INET6) and carries both the `uint32` IPv4 field and a `[16]byte`
IPv6 field; userspace decodes family-aware into `netip.Addr` at the boundary,
and everything above the boundary speaks `netip.Addr`.**

Concretely:

1. **Wire structs (`pkg/ebpf/bpf/maps.h`).** Add `family` + `src_ip6/dst_ip6`
   (and `original_dst_ip6` for events) to `flow_key`, `connect_event`,
   `establish_event`, `close_event`, and `quic_flow_key`. The existing `uint32`
   IPv4 fields are **unchanged** — the working IPv4 path (and its DEC-009
   native-endian contract) is preserved byte-for-byte; the v6 fields are
   additive, mirroring the pattern `conn_info`/`original_dst` already used. A
   `[16]byte` address needs no endianness reinterpretation: the kernel writes
   network-order bytes and Go reads the same bytes, so `netip.AddrFrom16` is
   correct on any host.

2. **BPF C (`tollwing.bpf.c`, `quic.bpf.c`).** A single `fill_flow_key` helper
   copies family + the right address bytes for every flow-key build site;
   `connect6` now creates a `conn_info` for IPv6 UDP (so DNS-over-IPv6 byte
   counting fires) and stamps the connect event's IPv6 destination; establish/
   close events copy the v6 addresses and the recovered pre-DNAT IPv6 ClusterIP;
   sidecar/loopback detection recognizes `::1`; QUIC keeps full 16-byte IPv6
   addresses instead of truncating to /32.

3. **Family-aware decode (`pkg/ebpf`).** `AddrFromFamily(family, v4, v6)` is the
   canonical dual-stack decoder; `FlowKey`, `QuicFlowKey`, and the events expose
   `netip.Addr` accessors. `AddrFromU32` (DEC-009) remains the IPv4 leg.

4. **Control plane speaks `netip.Addr`.** `classifier.FlowInfo`,
   `intent.Key/Dst`, `poller.FlowSnapshot`, and `enricher.IsLoopback/
   ShouldAttributeToApp` now carry `netip.Addr`. The agent decodes BPF fields
   into `netip.Addr` at the boundary and threads them through. The classifier's
   private/loopback/link-local predicates were already family-agnostic via
   `netip` (`IsPrivate` covers ULA `fc00::/7`, `IsLoopback` covers `::1`,
   `IsLinkLocalUnicast` covers `fe80::/10`), so no CIDR literals were added.

5. **DNS64/NAT64 semantics (`pkg/classifier/nat64.go`).** Before classifying, a
   destination inside a NAT64 prefix (default `64:ff9b::/96`, configurable via
   `SetNAT64Prefixes`) is **unmapped to its embedded IPv4** and classified on
   the true target. So a DNS64→public-IPv4 flow reports `internet_egress` and a
   DNS64→cluster-IPv4 flow reports the correct internal class, instead of every
   synthesized flow defaulting to `internet_egress` (P5).

6. **Drop-bug fixes.** `pkg/k8s` indexes every `Status.PodIPs` entry (dual-stack)
   and removes them all on delete; `pkg/cloud/aws` ingests `ipv6_prefixes`;
   zone resolution falls back from the IPv4 IMDS to the AWS IPv6 IMDS
   (`[fd00:ec2::254]`) for IPv6-only nodes.

## Alternatives considered

### Alternative A — Status quo (IPv4-only `uint32` everywhere)

**Why not:** IPv6-only and dual-stack clusters are a growing share of the market
and the agent is the product (P1); silently mis-attributing every IPv6 byte to
`0.0.0.0` and every DNS64 flow to internet egress is a direct P4/P5 failure. Not
an option.

### Alternative B — Unify on a single 16-byte / `netip.Addr` representation on the wire too (drop the `uint32` IPv4 fields)

Rewrite `flow_key`/events to hold only a `[16]byte` address (IPv4 stored as the
first four bytes or v4-mapped), deleting the `uint32` fields and the DEC-009
native-endian decode.
**Why not:** it rewrites the *working, verified* IPv4 hot path and the DEC-009
contract for no functional gain, on a per-flow hot path I could not exercise on
real kernel bytes in review. The additive parallel-field approach (chosen)
preserves the IPv4 path byte-for-byte, matches the precedent already set by
`conn_info`/`original_dst`, and confines risk to new fields. If a future cleanup
wants a single representation, it can be done as its own decision once the
dual-stack path has real-kernel mileage.

### Alternative C — Keep `uint32` on the wire; add a separate parallel IPv6 map / event type

Emit IPv6 flows through a second `flow_aggregates6` map and `*_event6` structs.
**Why not:** doubles every map, hook write site, poller path, and reader — more
hot-path code and two representations of one concept (a P6 drift risk) — to
avoid a `family` byte and two `[16]byte` fields. The tagged-union struct is
leaner (P2) and keeps one code path.

### Alternative D — Handle DNS64 purely in `pkg/dns` (map the synthesized AAAA back by domain) and skip NAT64 unmapping in the classifier

**Why not:** domain attribution already works once the v6 address flows through
(the DNS cache is keyed by `netip.Addr`), but **cost class** still needs the true
target: a NAT64 address is a global-unicast IPv6 that is neither private nor a
known prefix, so without unmapping it falls to `internet_egress` even when the
embedded IPv4 is a peered/cluster range. Unmapping in the classifier is where the
cost decision is made, and it is address-only (no DNS dependency), so it is
correct even when no DNS was observed.

## Consequences

### Positive

- All four modes attribute correctly: IPv6 flows carry their real addresses
  through aggregation, events, intent recovery, DNS/pod/ClusterIP lookup, and
  classification (P4/P5).
- DNS64/NAT64 flows classify on the true IPv4 target (P5); works out of the box
  with the well-known prefix, operator-overridable for network-specific prefixes.
- Dual-stack pods, AWS IPv6 service ranges, and IPv6-only IMDS all resolve.
- The control plane is simpler: one `netip.Addr` type replaces `uint32` + three
  duplicated decoders; `nboToAddr` (classifier), `addrFromU32` (enricher), and
  `ipFromUint32` (agent) are deleted — the byte-order contract now lives only in
  `pkg/ebpf` where the kernel bytes actually arrive (a net P6 win).

### Negative

- `flow_key` grows 20→52 bytes and events grow ~2×, increasing per-CPU map
  memory and ring-buffer record size (P2). Bounded and acceptable: the maps are
  fixed-entry and the extra bytes are zero for IPv4 flows; no new per-flow CPU
  work (the `fill_flow_key` copy replaces the field-by-field assignment it
  removed).
- The C↔Go struct layout is now larger and hand-mirrored; a drift silently
  corrupts the unsafe ring-buffer cast or fails the map load. Mitigated by
  concrete `unsafe.Sizeof` regression tests pinned to the C `sizeof` (verified
  by a host compile of `maps.h`).

### Neutral

- **No public-contract change (P11):** no proto/ClickHouse schema/HTTP API/CLI
  flag/CRD/metric-name change. IPv6 values simply start appearing where only
  IPv4 did. Recorded under **Added/Fixed** in `CHANGELOG.md`. The BPF↔Go event
  and map layouts are internal contracts (per DEC-009), not public ones; they
  require a BPF recompile, which CI does, but no storage migration.
- The `.bpf.o` objects are rebuilt by CI from source; the layout change needs no
  coordinated rollout beyond shipping a matched agent binary + object.

## Constitutional principles touched

- **P5 (accurate attribution over convenient approximation):** advances — IPv6
  and DNS64/NAT64 flows are attributed to their true service and cost class
  instead of `0.0.0.0`/`internet_egress`.
- **P4 (honest, traceable cost):** advances — IPv6 bytes attach to the correct
  traffic type and endpoint.
- **P6 (one canonical representation; no drift):** advances — collapses `uint32`
  + three duplicated IPv4 decoders into one `netip.Addr` above the boundary and
  one family-aware decoder at it.
- **P3 (portable, capability-probing data plane):** advances — dual-stack is
  handled with `family`-tagged fields and byte-array addresses that round-trip
  on any endianness; `connect6`/IPv6-IMDS remain best-effort/degrading.
- **P2 (near-zero node overhead):** neutral — larger keys/events, no added
  per-flow compute; maps stay bounded.
- **P1 (agent is the product):** advances — the lean agent now covers the IPv6/
  DNS64 fleet; NAT64 dedup/attribution across nodes stays a control-plane job
  (consistent with DEC-010).
- **P11 (compatible public contracts):** neutral — no public contract changes.

## Re-evaluation triggers

- A fourth cross-platform mirror of an address decoder appears → promote the
  decode contract to a shared package (the DEC-009 trigger, now spanning v4+v6).
- Real-kernel (L2b) runs on an IPv6-only cluster surface a `flow_key`/event
  layout or verifier issue → revisit the additive-field choice (Alternative B).
- IPv6 conntrack/NAT becomes common enough to need the `nf_conntrack` path
  (currently IPv4-only by explicit choice) → extend `conntrack_confirm_common`.
- A deployment uses a NAT64 prefix length other than /96 in a way the trailing-32
  unmap gets wrong → generalize `unmapNAT64` per RFC 6052 §2.2 bit layout.

## Related decisions

- Refines [DEC-009](DEC-009-canonical-bpf-ip-byte-order.md) — the `uint32`
  native-endian contract becomes the IPv4 leg of `AddrFromFamily`; the
  cross-platform `uint32` mirrors it created are removed in favor of one
  boundary decode.
- Extends [DEC-003](DEC-003-two-phase-pre-dnat-capture.md) — pre-DNAT ClusterIP
  recovery now works for IPv6 services (events carry the v6 original dst).
- Consistent with [DEC-010](DEC-010-clusterip-dialer-side-cross-az-attribution.md)
  and [DEC-002](DEC-002-socket-level-ebpf-hooks.md).

## References

- `pkg/ebpf/bpf/maps.h` — `flow_key`, `connect/establish/close_event`,
  `quic_flow_key` dual-stack layout.
- `pkg/ebpf/bpf/tollwing.bpf.c` — `fill_flow_key`, `is_v6_loopback`,
  `skops_v6_loopback`, `connect6` UDP conn + v6 events.
- `pkg/ebpf/maps.go` — `AddrFromFamily` and family-aware accessors;
  `pkg/ebpf/maps_test.go` — struct-size regression tests.
- `pkg/classifier/traffic.go`, `pkg/classifier/nat64.go` — `netip.Addr`
  `FlowInfo` and NAT64 unmapping; `pkg/classifier/ipv6_test.go`.
- `pkg/intent/cache.go`, `pkg/poller/poller.go`, `pkg/enricher/sidecar.go`,
  `pkg/agent/agent.go` — boundary decode + `netip.Addr` threading.
- `pkg/k8s/informer.go` (`podIPsOf`), `pkg/cloud/aws/aws.go` (`fetchIPRanges`
  IPv6), `pkg/classifier/zone.go` (IPv6 IMDS fallback).

## Notes

DNS64 works with zero configuration because the classifier defaults to the IANA
well-known prefix `64:ff9b::/96`; operators running a network-specific prefix
call `SetNAT64Prefixes`. The IPv6 NAT/conntrack path is left IPv4-only on
purpose (rare in Kubernetes today) — the two-phase `connect6`+`sockops` capture,
not conntrack, is the primary IPv6 intent mechanism.
