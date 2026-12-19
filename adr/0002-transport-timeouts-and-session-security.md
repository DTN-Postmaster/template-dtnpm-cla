# ADR 0002: Transport Timeouts and Session Security Management

## Status
Accepted (Amended by `dtnpm/adr/0026-cla-lifecycle-invariants-and-lossless-config-persistence.md`)

> [!IMPORTANT]
> **Amended by `dtnpm/adr/0026-cla-lifecycle-invariants-and-lossless-config-persistence.md`**:
> - All failed transport/modem connections and peer dial attempts (including manual `open-window`) must retry using **exponential backoff with jitter**, reset on successful connection and on pause/disable, with optional `max_retries` and unconditional stop upon contact window expiration.

## Context
Physical links (especially over RF) are prone to abrupt drops, congestion, or interference. A blocking operation on a socket or serial port can stall the entire CLA and unduly consume system resources.

## Decision
1. All link establishment and frame transmission operations are wrapped in a strict timeout (`tokio::time::timeout`).
2. Command channels to the transport driver have bounded capacity (backpressure) to prevent denial-of-service by memory exhaustion.
3. Inactive sessions are purged periodically.
4. Accepting unauthenticated frames requires an explicit opt-in `--allow-unauthenticated-bps-opt-in` / `DTN_HDY_ALLOW_UNAUTHENTICATED_BPS`.
5. All failed transport/modem and peer connection attempts (including manual `open-window`) use exponential backoff with jitter, reset on connect or pause/disable, with optional `max_retries` and hard stop at scheduled window expiration.

## Consequences
- Robustness against hardware and network stalls.
- Strict compliance with Cyber Resilience Act (CRA) requirements for infrastructure software.
