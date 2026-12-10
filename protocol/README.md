# Byngonet Protocol Index

## 1. Purpose

This directory documents the protocol families used by Byngonet for
authenticated device communication and coordination.

The index identifies protocol responsibilities and boundaries. It
does not claim that every protocol has a finalized wire specification
or production implementation.

Remote communication uses versioned schemas and authenticated
sessions. Protocol validation, integrity, replay resistance,
authorization and resource limits are mandatory design requirements.

## 2. Protocol Families

### 2.1 Device Identity and Pairing

Defines device identity exchange, pairing initiation, mutual
authentication, relationship establishment, key lifecycle,
revocation and recovery.

Discovery alone does not establish identity or trust. Pairing alone
does not grant access to remote resources.

### 2.2 Discovery and Rendezvous

Defines opt-in discovery and connection rendezvous for nearby and
remote devices.

The detailed discovery design is maintained in
[`discovery.md`](discovery.md). It defines the provider-independent
discovery model and the planned mDNS first adapter.

Discovery and advertising are disabled by default. Temporary or
rotating identifiers are used where appropriate. Discovery results
are untrusted until authenticated through the appropriate identity
and session procedures.

Presence information, if supported, is optional and must not require
continuous public advertising.

### 2.3 Connection and Session

Defines authenticated session establishment, protocol and feature
negotiation, session identifiers, sequence handling, key establishment,
lifecycle, timeout, closure and recovery.

Negotiation must not permit security downgrades. Session authentication
and integrity protect the remote protocol envelope.

### 2.4 Resource Requests and Authorization

Defines structured requests for remote resource availability,
reservation, permitted operations, release and cleanup.

Requests are evaluated by the receiving device. The resource-owning
OS service retains final authority and enforces local policy, resource
limits and any required owner approval.

This protocol family does not provide unrestricted remote shell,
kernel access, arbitrary code execution or executable-agent migration.

### 2.5 File and Data Transfer

Defines transfer initiation, manifests, bounded streaming, chunk
validation, integrity verification, acknowledgements, interruption,
resume, cancellation and safe completion.

Transfer operations require authenticated sessions and explicit
authorization. Receivers enforce configured size and resource limits
and use safe temporary storage and destination handling.

### 2.6 Synchronization Delivery

Defines delivery of synchronization records between devices,
including operation identifiers, causal metadata, acknowledgements,
idempotency, retry and delivery state.

Byngonet owns synchronization management for supported Byngonet-managed
data, including change tracking, causal and version metadata, conflict
detection, safe reconciliation and preservation of unresolved conflicts.
Native filesystems retain their filesystem semantics, and owning services
retain application-specific data semantics.

Delivery replay and retry must be distinguished from replay attacks
against authenticated protocol messages.

### 2.7 Device Management and Operational Events

Defines supported device-management messages and structured
operational or security events, including relevant connection,
authentication, pairing, transfer and synchronization outcomes.

Events may be consumed by Sentinel for continuous security monitoring.
Byngonet does not replace Sentinel or independently authorize
diagnostic repair operations.

## 3. Shared Protocol Requirements

Protocol families must follow common requirements:

- Versioned message and payload schemas.
- Explicit message types and mandatory-field validation.
- Configured frame, payload and resource limits.
- Authenticated sender and session context.
- Integrity protection for security-relevant message fields and payloads.
- Sequence validation and replay resistance.
- Explicit authorization at the receiving device.
- Safe handling of unknown mandatory message types.
- Secure negotiation without downgrade.
- Bounded queues, backpressure and defined failure behavior.
- Compatibility and migration rules for protocol evolution.

Local IPC uses bounded, length-prefixed Protobuf messages. Remote
protocols use versioned Protobuf schemas. These remain separate schema
contracts even though they use the same serialization format.

## 4. Implementation Status

This index describes intended protocol responsibilities. It does not
assert that the protocol specifications, cryptographic mechanisms,
Rust implementations or cross-device interoperability tests are
complete.

Detailed specifications must be reviewed before implementation.
Security and compatibility claims require implementation evidence
and testing.
