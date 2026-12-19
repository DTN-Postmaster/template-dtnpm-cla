# ADR 0001: Convergence Layer Adapter (CLA) Architecture

## Status
Accepted (Amended by `dtnpm/adr/0026-cla-lifecycle-invariants-and-lossless-config-persistence.md`)

> [!IMPORTANT]
> **Amended by `dtnpm/adr/0026-cla-lifecycle-invariants-and-lossless-config-persistence.md`**:
> - `Driver` actors, BPA `Sink` registrations, and peer state slots must be long-lived and **reused in-place** across disable/enable and pause/resume transitions (pre-instantiated dormant at boot when `enabled = false`, never reinstantiated).
> - Both `DISABLED` and `PAUSED_BY_USER` must immediately abort active TX/sessions and reject inbound connections, cascading from CLA to all peers.
> - Scheduled and one-shot CLAs must remain dormant at boot unless catching up mid-window.

## Context
Hardy BPA routes BPv7 packets (RFC 9171) across diverse network and radio transport layers (TCPCLv4, Mercury, AX.25, LoRa, UDP, LTP). The `hardy_bpa::cla::Cla` trait standardizes the interface between the BPA routing engine and the transport driver.

## Decision
1. Every adapter implements the `hardy_bpa::cla::Cla` trait.
2. Hardware or network transport management is offloaded to a background worker (`Driver`) via a bounded asynchronous queue (`tokio::sync::mpsc`).
3. The adapter explicitly declares its capabilities upon registration via `ClaInit` (number of lanes, maximum frame size).
4. Neighbor resolution `peer_resolver` converts a node EID (`NodeId`) into a local physical address (`ClaAddress`).
5. **Reusable Lifecycle Structures**: `Driver` actors and BPA registrations are pre-instantiated once (dormant when disabled) and transitioned in-place on pause/resume/disable without reinstantiation, immediately aborting active TX and rejecting inbound connections when paused or disabled.

## Consequences
- Complete decoupling between BPA logic and low-level transport protocol specifics.
- Resilience to network failures through asynchronous transfer handling.
