# Byngonet Architecture Overview

## 1. Purpose

Byngonet is the device-to-device communication and coordination
infrastructure of Sorabbyngo OS.

It enables independently operating Sorabbyngo devices to discover,
authenticate, connect, communicate, exchange information, synchronize
authorized data and coordinate access to explicitly shared remote
resources.

Byngonet is designed to work across nearby networks and remote networks,
including environments without internet connectivity.

Its purpose is to connect devices without compromising their individual
security, ownership, autonomy or administrative control.

## 2. Architectural Position

Byngonet is a core Sorabbyngo OS infrastructure service.

The intended deployment is a continuously running Rust system
daemon installed by default across desktop, laptop, server, minimal
and headless editions.

The daemon is designed to remain active even when no remote devices
are connected.
Discovery, advertising and resource sharing remain inactive unless
requested or explicitly configured.

Byngonet does not require a central controller, cloud service or
internet connection for its core local operation.

## 3. Core Responsibilities

Byngonet owns:

- Persistent cryptographic device identity.
- Device discovery and rendezvous coordination.
- Secure device pairing and relationship management.
- Authenticated device-to-device sessions.
- Local and remote connection management.
- Network transport adapters.
- Planned decentralized device mesh coordination (implementation pending).
- Remote resource discovery and coordination.
- Secure transfer transport.
- Synchronization record transport.
- Device connection and lifecycle management.
- Local IPC and public developer APIs.
- Device-management interfaces.
- Operational diagnostics and communication security events.

## 4. Architectural Principles

### 4.1 Offline-first operation

Core Byngonet functionality must work without internet access.

Each device maintains its own persistent identity, database,
configuration and operational state.

Nearby devices can communicate over supported local transports.
Changes that cannot currently be delivered are retained in bounded,
durable queues where appropriate.

Remote synchronization resumes when an authorized communication path
becomes available.

### 4.2 Decentralized operation

Devices remain independently manageable and independently secure.

No mandatory central controller owns device identity, pairing,
authorization or resource permissions.

Optional rendezvous and relay services are designed to extend connectivity, subject to implementation and verification; they must not become security authorities.

### 4.3 Privacy-first discovery

Devices do not continuously advertise their presence or scan for other
devices by default.

Discovery is initiated by the user or explicitly enabled for a
configured session.

Discovery results are untrusted candidates. Discovery does not establish
identity, pairing or authorization.

### 4.4 Explicit trust and authorization

Device discovery, identity verification, pairing, authentication and
authorization are separate operations.

Pairing does not automatically grant access to storage, hardware,
compute, network gateways or other resources.

The receiving device remains the final authority over its own resources.

### 4.5 Secure interoperability

Byngonet uses publicly documented, versioned protocol and API
specifications.

Independent implementations and third-party providers may participate
when they satisfy the required protocol and security rules.

Interoperability must never weaken mandatory authentication,
encryption or authorization requirements.

### 4.6 User and administrator control

Users manage their own device relationships and permissions.

Administrators manage authorized system-wide configuration and service
operations.

Administrative privileges do not automatically expose private user
device relationships or private device data.

## 5. Device Identity and Pairing

Every device has a persistent cryptographic identity independent of
hostname, IP address, MAC address or display name.

Identity keys are generated using secure randomness and protected using
hardware-backed facilities where available, with secure software
protection otherwise.

Pairing supports:

- QR-code-based pairing.
- Short-lived manual pairing codes.
- Mutual identity verification.
- Matching confirmation values.
- Explicit approval by both participants.
- Persistent pairing relationships.
- Authenticated key rotation.
- Device revocation.
- Recovery through another authorized device or a user-held offline
  recovery phrase.

Pairing codes are temporary, session-bound and replay-resistant.

A manual short code must use an appropriate reviewed PAKE protocol.
It must not be treated directly as an encryption key.

## 6. Connectivity and Discovery

Byngonet is architected to support nearby and remote device discovery through a unified
Discovery Service.

Nearby discovery may use temporary request-response mechanisms and
supported BLE or Wi-Fi Direct adapters.

Remote discovery is designed to use optional, temporary rendezvous providers; implementation remains subject to verification.

The architecture must not require a public searchable device directory.

Rendezvous identifiers must be temporary and rotating. Discovery metadata
must be minimized, rate-limited and expire.

The Connection Manager prefers direct local or remote communication.
NAT traversal is a planned capability, subject to implementation and
verification. Encrypted relay fallback is also planned and is not yet implemented.

A future relay implementation must forward encrypted traffic without
becoming an identity, authorization or decryption authority.

## 7. Mesh and Remote Resources

Byngonet is designed to support an optional decentralized peer mesh; implementation remains pending.

Previously paired devices are intended to reconnect automatically under configured policies.

Reconnection must authenticate the device again and apply current
session and resource authorization. A previous pairing relationship
does not itself authorize a new session or remote resource access.

Mesh participation, gateway operation, relay participation
and resource sharing require explicit configuration.

Superdevice functionality is consolidated into Byngonet as its Remote
Resource Manager.

The manager coordinates discovery, availability, requests, reservations,
allocation and release of remote resources.

Resource categories may include:

- Compute.
- Memory.
- Storage.
- Hardware.
- Connectivity.
- Specialized services.

Remote resources are accessed through explicit remote interfaces.
Byngonet must not fabricate remote hardware as local kernel devices.

Pairing alone never grants resource access.

## 8. Transfer and Synchronization

Byngonet provides secure transport for transfers and synchronization
records.

Its Transfer Manager handles:

- Chunking.
- Manifests.
- Integrity verification.
- Bounded resource use.
- Resume and cancellation.
- Validation before completion.
- Safe temporary storage.

SorabbyngoFS owns filesystem semantics and remote storage behavior.

Byngonet does not independently define filesystem consistency or
ordinary file conflict semantics.

Synchronization uses durable, authenticated and causal/version-aware
change records. Timestamps alone are insufficient for conflict
resolution.

Conflict policies are configurable where supported. Preserving both
versions is the universal safe fallback when automatic resolution
cannot be performed safely.

## 9. Security and Authorization

Byngonet follows strict default-deny authorization.

New remote capabilities are denied by default.

Permissions are scoped to a device, resource, operation and applicable
limits or expiration.

Sensitive operations require explicit approval.

The receiving device enforces its own local authorization rules.
AION provides policy governance for AI-initiated operations, while
the receiving OS service enforces the actual resource boundary.

Byngonet does not provide unrestricted remote shell execution, remote
kernel access or arbitrary executable-agent migration.

Cryptographic implementation must use reviewed standard libraries.
Homemade cryptographic primitives and insecure fallback mechanisms
are prohibited.

## 10. Storage and Offline Operation

Each device maintains its own local SQLite metadata database.

SQLite is embedded in the Byngonet service and does not require a
separate database server.

Sensitive cryptographic keys use protected key storage and are not
exposed to management clients.

Large transfer payloads are stored outside the metadata database.

Byngonet supports offline operation, durable synchronization queues,
encrypted user-controlled backups and disaster recovery.

Backups must not expose private identity keys or silently restore
revoked device relationships.

Recovery uses either another authorized device or an offline
user-held recovery phrase. The phrase is generated using cryptographically
secure randomness, includes transcription-error detection, is displayed
during setup and is stored offline. It is never transmitted to rendezvous
or relay providers or included in ordinary backups or logs.

Use of the phrase requires local system-level authorization.
Recovery establishes a replacement identity with newly generated keys;
it does not recover or copy a compromised private identity key. Revoked
devices and relationships remain revoked after backup restoration.

## 11. Service and Management Interfaces

The intended Byngonet service is an always-active Rust system daemon
managed by the Sorabbyngo OS service manager.

It exposes a local IPC interface using Linux Unix Domain Sockets.
Local IPC uses CBOR serialization with schemas separate from remote
network schemas.

The service provides three management interfaces:

- GUI: graphical device and connection management.
- TUI: interactive terminal management.
- CLI: administrative commands and automation.

All interfaces use the same service APIs and authorization rules.

Byngonet is headless-first. Its core functionality does not depend on
a graphical desktop.

## 12. Developer Interoperability

Byngonet publishes open protocol specifications, message schemas,
security requirements and developer APIs.

The Rust SDK is the primary system-component SDK.

Third-party applications use restricted APIs and capability-controlled
interfaces.

Extensions and independent implementations must not automatically
receive private identity keys, session keys or authorization authority.

Extensions must not bypass authentication, authorization, mandatory
cryptographic protections, resource limits, rate limits or audit
requirements. They must be versioned, capability-limited and
resource-limited, and must be independently disableable and removable.
Protocol compatibility alone does not establish trust.

## 13. Relationship with Sorabbyngo OS Components

### AION

AION owns AI reasoning, planning, agent execution, orchestration and
policy governance.

Byngonet transports authorized device requests and responses.
It does not execute AI agents or migrate arbitrary executable state.

### HAL

HAL owns local hardware abstraction, sensor access and hardware events.

Byngonet communicates with remote devices and coordinates access to
explicitly shared remote resources.

### SorabbyngoFS

SorabbyngoFS owns filesystem semantics, local and remote storage access,
filesystem consistency and file conflict behavior.

Byngonet provides authenticated communication and transfer transport.

### Sentinel

Sentinel owns continuous security monitoring and security-event
correlation.

Byngonet provides structured communication and device security events.

### The Fixer

The Fixer provides user-authorized diagnostics and recovery.
Byngonet monitoring does not independently authorize repairs.

### Chameha

Chameha provides the conversational user interface.

AI-driven device operations are coordinated through AION.
Byngonet provides the underlying device communication.

### Vanta and ObjectSpace

Vanta and ObjectSpace retain ownership of their respective spatial,
object and workspace responsibilities.

Byngonet transports authorized messages and synchronization records
when those components require device-to-device communication.

## 14. Deployment

The deployment target is to include Byngonet by default in all
Sorabbyngo OS editions, including desktop, laptop, server, minimal and
headless installations.

The intended distribution path is through the Sorabbyngo OS package
system as a signed, versioned RPM.

The daemon is designed to start automatically during boot and
maintain local service availability.

Core operation does not require an internet connection.

Discovery, advertising, mesh participation and resource sharing remain
subject to their respective user and administrator configuration.

## 15. Development and Migration Principles

Sorabbyngo-owned Byngonet components must be implemented in Rust.

Existing Python code and incomplete Rust prototypes are treated as
legacy references, not production implementations.

Useful functionality must be reviewed and deliberately redesigned
before migration.

Obsolete Byngox references and agent-execution responsibilities must
not be carried forward.

The implementation must be verified through protocol, cryptographic,
authorization, replay, malformed-message, transfer, synchronization,
recovery and cross-device integration tests.

## 16. Architectural Status

This document defines the intended Byngonet architecture.

It does not claim that all specified capabilities have already been
implemented or verified.

Implementation status must be tracked separately and updated only
after code review and testing.

**Connect deliberately. Authenticate mutually. Communicate securely.**
