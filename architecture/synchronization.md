# Byngonet Synchronization Architecture

## Purpose

Byngonet provides the communication and delivery mechanisms required to
synchronize data between authorized Sorabbyngo OS devices.

Its synchronization responsibilities cover offline delivery, event replay,
incremental transfer, delivery acknowledgement, and coordination with
services that own the data being synchronized.

Byngonet transports synchronization data. It does not independently define
filesystem consistency or decide how conflicting filesystem changes are
resolved.

## Architectural Ownership

### Byngonet

Byngonet owns:

- Synchronization transport between authorized devices.
- Durable handling of outbound synchronization work.
- Delivery acknowledgement and retry coordination.
- Duplicate-delivery detection and event identification.
- Replay of eligible events after connectivity is restored.
- Incremental transfer of required changes.
- Session and peer coordination for synchronization operations.

### SorabbyngoFS

SorabbyngoFS owns:

- Filesystem semantics and consistency.
- File and directory conflict detection.
- Conflict resolution policy and resulting filesystem state.
- Application of accepted filesystem changes.
- Filesystem-specific recovery and integrity requirements.

Byngonet must not silently resolve filesystem conflicts or independently
declare competing filesystem states to be authoritative.

### AION and Other Components

AION owns AI reasoning, planning, orchestration, and policy governance.
It may coordinate an authorized synchronization request, but it does not
replace the receiving device's authorization checks.

The receiving service that owns the requested resource remains responsible
for enforcing local access policy.

## Offline Synchronization

Synchronization must support devices that are temporarily disconnected.

When a synchronization operation cannot be delivered immediately, Byngonet
must retain the eligible work for later delivery, subject to configured
storage limits and local policy.

The design must account for:

- Durable state across daemon and device restarts.
- Bounded storage and queue growth.
- Retry scheduling and backoff.
- Expired, cancelled, or revoked operations.
- Connectivity loss during an active transfer.
- Recovery after partial delivery.
- Explicit delivery outcomes.

A queued operation must not be treated as successfully delivered merely
because it was accepted into a local queue.

Offline operation must not bypass pairing, authentication, authorization,
or receiving-device policy.

## Delivery and Acknowledgement

Synchronization delivery must distinguish at least the following states:

- Created locally.
- Queued for delivery.
- Transmitted.
- Received by the remote endpoint.
- Accepted or rejected by the owning service.
- Completed, failed, expired, or cancelled.

Acknowledgements must be associated with the relevant operation or event.
A transport-level receipt alone does not prove that the receiving service
accepted or applied the requested change.

Retries must account for the possibility that a remote endpoint received
an operation but its acknowledgement was lost.

The protocol must therefore support safe handling of repeated delivery.
Operations that require exactly-once effects must achieve them through
idempotent processing or durable deduplication at the responsible service;
the transport must not claim exactly-once delivery without such guarantees.

## Event Replay

Byngonet must support replay of eligible synchronization events after a
device reconnects.

Replay design must account for:

- Stable event identifiers.
- Authenticated event origin.
- Ordering requirements where ordering is meaningful.
- Duplicate detection.
- Expiration and cancellation.
- Authorization changes since the event was created.
- Schema and protocol version compatibility.
- Bounded replay windows and resource consumption.

Replayed events must be revalidated against current receiving-device policy.
An earlier authorization decision must not automatically grant access
after a pairing, permission, or policy change.

Event replay must not be interpreted as unrestricted command execution.
Byngonet does not provide remote shell access or arbitrary remote execution.

## Incremental Synchronization

Synchronization records must preserve the causal and version metadata
required by the owning service to evaluate changes. Timestamps alone
must not be treated as sufficient evidence of causal ordering.

Synchronization should transfer only the data or changes required to bring
authorized endpoints toward the appropriate shared state.

The design must support:

- Change identification and bounded change descriptions.
- Incremental payload transfer.
- Transfer resumption after interruption.
- Integrity verification before data is accepted.
- Version and schema compatibility checks.
- Resource limits for metadata and payload processing.
- Explicit completion and failure reporting.

Large payloads should be transferred outside local metadata databases.
Metadata storage must not become an unbounded payload store.

The exact change-tracking and versioning mechanisms remain subject to
protocol specification and implementation review.

## Filesystem Conflict Boundaries

Byngonet transports competing changes and the metadata needed by
SorabbyngoFS to evaluate them. SorabbyngoFS owns conflict detection,
configurable resolution policies, and application of the resulting
filesystem state.

When a conflict cannot be resolved safely, preserving both versions
is the non-destructive fallback. Byngonet must not independently
choose a winning filesystem version, overwrite conflicting data, or
define filesystem merge semantics.

Other synchronization domains must likewise be resolved by their
respective owning services.

## Persistence and Recovery

Synchronization state required for reliable recovery must survive
ordinary process restarts.

The implementation must define:

- Which operation and event metadata is persisted.
- How incomplete operations are recovered.
- How acknowledgements and deduplication records are retained.
- How expired records are safely retired.
- How storage limits and cleanup are enforced.
- How interrupted transfers resume or restart safely.

Local metadata storage and remote synchronization schemas are separate
interfaces. Using CBOR for both does not make them the same protocol.

## Security and Resource Limits

Synchronization is subject to the Byngonet security model.

In particular:

- Discovery does not establish identity or authorization.
- A paired device does not receive unrestricted resource access.
- Synchronization sessions require authenticated peers.
- Receiving services enforce local authorization.
- Events and payloads require appropriate integrity protection.
- Replay and duplicate handling must not permit unauthorized effects.
- Payload sizes, queue growth, event rates, and replay work must be bounded.
- Revoked relationships and expired permissions must be respected.

Cryptographic algorithms, event formats, persistence formats, and detailed
resource limits require explicit specification and security review.
No prototype or placeholder mechanism should be treated as production
security.

## Implementation Status

This document describes intended architecture, not proof of implementation.

The existing Python synchronization code and incomplete Rust prototypes
are legacy material requiring review or replacement. They must not be
assumed to satisfy the durability, delivery, security, recovery, or
incremental-transfer requirements described here.

Production implementation, protocol specification, integration, and
security testing remain pending.

The production Byngonet implementation is intended to be Rust-based.
