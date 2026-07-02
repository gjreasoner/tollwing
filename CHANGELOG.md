# Changelog

All notable changes to Tollwing are documented here. The format is based on
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project aims to follow
[Semantic Versioning](https://semver.org/). Public contracts and their compatibility
guarantees are defined in [`docs/governance/compatibility.md`](docs/governance/compatibility.md)
(constitution **P11**).

> Tollwing is pre-1.0 (`0.x`): during `0.x`, a minor release may make a breaking change,
> but it is always recorded here with a deprecation note where feasible. Changes before the
> governance system was introduced live in the git history.

## [Unreleased]

### Added
- **IPv6-only and dual-stack cluster support, including DNS64/NAT64** ([DEC-012](decisions/DEC-012-dual-stack-ipv6-nat64.md)):
  the agent now attributes traffic correctly across all four modes — IPv4,
  dual-stack, IPv6-only, and IPv6-only with DNS64. The BPF flow-aggregation key
  and lifecycle events are now `family`-tagged and carry both IPv4 (`uint32`)
  and IPv6 (`[16]byte`) addresses; userspace decodes family-aware into
  `netip.Addr` at the `pkg/ebpf` boundary and the whole control plane
  (classifier, intent cache, poller, enricher, agent) speaks `netip.Addr`.
  Previously every IPv6 flow collapsed to `0.0.0.0` in the aggregation map and
  IPv6 addresses never reached userspace. DNS64-synthesized destinations in the
  NAT64 prefix (default `64:ff9b::/96`, configurable via
  `Classifier.SetNAT64Prefixes`) are unmapped to their embedded IPv4 and
  classified on the true target, so a DNS64→public flow reports
  `internet_egress` rather than defaulting there blindly. Also: `cgroup/connect6`
  now byte-counts IPv6 UDP (DNS-over-IPv6); `::1` loopback/sidecar dedup;
  full-address (not /32-truncated) IPv6 QUIC tracking; pre-DNAT ClusterIP intent
  recovery for IPv6 services.
- **Engineering-governance system:** `CONSTITUTION.md` (twelve principles, P1–P12);
  `decisions/` (append-only ADRs with an auto-generated index); `docs/governance/`
  (audit playbook, conventions, compatibility policy, data-handling policy, quarterly
  review template); a GitHub issue (feature-proposal process); `tools/governance`
  (stdlib-only Go: `index` / `scan` / `audit`); a CI `governance` job plus `govulncheck`
  and a weekly governance-drift cron; a warn-only pre-commit hook; `CLAUDE.md` / `AGENTS.md`
  agent operating protocol; `CONTRIBUTING.md`; `SECURITY.md`; and a PR template.
- **GPU cross-AZ data-movement attribution (`GET /api/v1/cost/gpu/cross-az`):** slices the
  existing cross-AZ/region network cost down to GPU workloads and categorizes it by *why* the
  data moved — `cloud_storage` (checkpoint writes + dataset pulls to object storage),
  `inter_pod_sync` (gradient/weight/KV-cache sync between pods), `other_external` — with a
  per-category and top-GPU-pod dollar breakdown. The attribution core (`pkg/gpucost`,
  `AttributeCrossAZ`) credits each flow to its GPU side exactly once and refuses to attribute
  movement involving no known GPU pod (the honesty contract). 503 until both ClickHouse and a
  `PodGPUSource` are wired. The "beachhead" of the standalone GPU effort
  (our internal design notes opportunity ①):
  GPU-account demand signal on today's agent — no new agent capability (P1/P2), no schema
  change (P7), purely additive endpoint (P11).

### Changed
- _(none)_

### Deprecated
- _(none)_

### Removed
- _(none)_

### Fixed
- **Dual-stack drop-bugs (part of [DEC-012](decisions/DEC-012-dual-stack-ipv6-nat64.md)):**
  the K8s informer indexed only the singular `Pod.Status.PodIP` and ignored the dual-stack
  `Pod.Status.PodIPs` list, so flows on a dual-stack pod's second address family resolved to
  no pod; the AWS provider unmarshaled `ipv6_prefixes` from `ip-ranges.json` and then
  discarded them, so IPv6 service ranges never populated the VPC-endpoint/cloud-service
  classification; and zone resolution queried only the IPv4 link-local IMDS
  (`169.254.169.254`), unreachable on an IPv6-only node. All three now handle IPv6 (the AWS
  IPv6 IMDS `[fd00:ec2::254]` is tried as a fallback).
- **Cost counters under-reported to $0 for many-small-flow workloads:** the agent accumulated
  network cost as integer micro-USD floored *per flow* (`uint64(CostUSD * 1e6)`), so any flow
  costing less than `$0.000001` truncated to `0`. A tight client loop opens a distinct
  short-lived connection per request, so each flow was sub-micro-dollar and vanished —
  `tollwing_cost_usd_total{traffic_type=…}` and `tollwing_pod_cost_usd_total` stayed at
  `0.000000` despite real byte volume (L2b: ~376 MB `cross_az` reporting `$0.000000`, vs the
  expected ~`$0.0039` at `$0.01/GB`). Cost is now accumulated in full-precision float dollars
  and rounded to the emitted `%.6f` exactly once, at scrape time, for both counters. The
  emitted metric contract (names, type, labels, format) is unchanged. Found via the L2b
  real-agent tier. See [DEC-011](decisions/DEC-011-float-cost-accumulation-round-at-emit.md).
  No public-contract change.
- **IP byte-order misclassification:** all private/in-cluster traffic was classified as
  `internet_egress` instead of `cross_az`/`same_zone`/`intra_node` on every little-endian
  host (all x86 and arm64). The agent decoded BPF-delivered IP fields inconsistently —
  network-order bytes are loaded native-endian, but the classifier and log formatters
  decoded them big-endian, reversing the octets (e.g. a ClusterIP `10.96.14.74` looked like
  the public address `74.14.96.10`). All IP decoders now share one canonical native-endian
  contract (`pkg/ebpf.AddrFromU32`); byte counts were always correct, so only classification
  labels (and the cost attached to them) change. Found by the L2b real-agent simulation tier.
  See [DEC-009](decisions/DEC-009-canonical-bpf-ip-byte-order.md). No public-contract change.
