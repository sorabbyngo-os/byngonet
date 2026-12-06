# Byngonet System Architecture

## 1. Overview

The intended Byngonet architecture is a continuously running Rust
system daemon providing authenticated device-to-device communication
and coordination.

It operates independently of the graphical desktop and exposes
controlled interfaces to Sorabbyngo OS components, users and
authorized applications.

The architecture separates identity, discovery, pairing, connection,
transport, authorization, resource coordination, transfer,
synchronization, storage and management.

## 2. High-Level Architecture

```text
                 USER AND SYSTEM CLIENTS
       +-------------+-------------+-------------+
       |     GUI     |     TUI     |     CLI     |
       +-------------+-------------+-------------+
                            |
                  Application / System SDK
                            |
                  Unix Domain Socket IPC
                            |
       +------------------------------------------+
       |             BYNGONET DAEMON              |
       |                                          |
       |  Identity and Key Management             |
       |  Pairing and Device Relationships        |
       |  Discovery and Rendezvous                |
       |  Connection and Session Management       |
       |  Network Transport Adapters              |
       |  Mesh Manager                             |
       |  Remote Resource Manager                  |
       |  Authorization Integration               |
       |  Transfer Manager                         |
       |  Synchronization Transport                |
       |  Event and Observability Services         |
       |  Extension Interfaces                     |
       +------------------------------------------+
                            |
                Authenticated Network Sessions
                            |
       +------------------------------------------+
       |              NETWORK LAYER               |
       |                                          |
       | Local transports                         |
       | Direct remote transports                 |
       | NAT traversal (planned)                  |
       | Optional encrypted relay (planned)        |
       +------------------------------------------+
                            |
                    REMOTE BYNGONET
```

The diagram represents logical responsibilities, not a finalized
Rust crate or process layout.
## 3. Core Service
The intended architecture uses one central Rust system daemon.

The daemon is:
- Designed to start automatically during Sorabbyngo OS boot.
- Designed to remain available while the operating system is running.
- Independent of graphical login sessions.
- Operational without internet connectivity.
- Responsible for the persistent device identity and protected device-key lifecycle.
- Responsible for maintaining pairing infrastructure while keeping user relationships separately scoped.
- Responsible for connection and session lifecycle.
- Responsible for enforcing service-side authorization boundaries.
- Accessible through controlled local IPC.
The daemon is managed by the Sorabbyngo OS service manager.
Byngonet is not a replacement for the OS service manager.

Discovery and advertising are not automatically activated merely
because the daemon starts.
## 4. Internal Service Responsibilities
### 4.1 Identity Manager
Owns persistent cryptographic device identity.

Responsibilities:
- Identity generation.
- Protected private-key storage.
- Public identity information.
- Key rotation.
- Identity verification.
- Recovery coordination and replacement-identity establishment.
- Identity lifecycle and revocation integration.
- Coordination with protected OS key-management facilities.
Private identity keys never leave the device through ordinary
management APIs. Recovery creates a replacement identity with
new keys; it does not copy or recover a compromised private key.
### 4.2 Pairing Manager
Coordinates authenticated device association.

Responsibilities:
- QR pairing.
- Manual short-lived pairing codes.
- Mutual confirmation.
- Pairing session lifecycle.
- Persistent relationship records scoped to the applicable OS user.
- Re-pairing and revocation.
- Device relationship inspection.
- Explicit sharing of relationships where authorized.
A user's pairing must not automatically become another user's
pairing. Pairing does not automatically authorize remote capabilities.
### 4.3 Discovery Service
Coordinates nearby and remote discovery.

Required design responsibilities:
- User-initiated discovery sessions.
- Temporary local discovery.
- Optional BLE and Wi-Fi Direct adapters.
- Planned integration with optional remote rendezvous providers; implementation pending verification.
- Rotating temporary identifiers.
- Discovery expiry and cancellation.
- Rate limiting and replay protection.
Discovery results are untrusted until independently authenticated.
### 4.4 Connection Manager
Coordinates communication paths and sessions.

Responsibilities:
- Direct local connections.
- Direct remote connections.
- Planned NAT traversal, subject to implementation and verification.
- Planned encrypted relay fallback; implementation pending.
- Connection negotiation.
- Session establishment and termination.
- Reconnection must require authentication and use bounded retries with controlled backoff.
- Configurable persistent or on-demand connections.
- Idle timeouts and power-saving behavior.
- Network-change handling.
- Direct-path preferences and planned encrypted-relay path preferences.
- Connection health, path reporting and concurrency limits.
Reconnection requires authentication. It does not silently establish
new trust.
### 4.5 Transport Manager
Provides a common interface to supported network transports.

Transport adapters do not independently establish device trust or
grant resource permissions.

The intended IP transport design uses QUIC as the primary transport
and TCP as a fallback. QUIC operates over UDP/IP; UDP is its network
underlay, not a separate Byngonet transport.

Native Bluetooth/BLE adapters may support suitable nearby-device
operations. Wi-Fi Direct may establish an IP link used by QUIC or TCP;
it is a connectivity mechanism, not a separate transport protocol.

Actual availability depends on platform support and verified
implementation. This architecture does not claim that these transports
are already implemented.
### 4.6 Mesh Manager
The planned Mesh Manager is intended to coordinate optional
decentralized peer connectivity. Mesh implementation remains pending.

Intended responsibilities:
- Authenticated peer connections.
- Reachability information.
- Path selection and maintenance.
- Explicitly configured gateway participation.
- Reconnection.
- Multi-device coordination.
- Resource and rate limits.

Relay and multi-hop behavior require explicit protocol, security and
resource-policy design. Mesh participation does not grant resource
permissions or unrestricted forwarding.

The Mesh Manager does not own AI decisions, filesystem semantics,
device authorization policy or permission grants.
### 4.7 Remote Resource Manager
Contains the consolidated Superdevice resource-coordination
responsibilities.

Responsibilities:
- Remote resource discovery and availability.
- Resource requests.
- Reservations.
- Allocation coordination.
- Release and cleanup.
- Resource usage limits and reservation expiry.
- Resource availability reporting.
- Cleanup of abandoned reservations.
Resource categories include compute, memory, storage, hardware,
connectivity and specialized services.
The receiving device remains authoritative over its resources.
Resource access requires a separately evaluated local grant.

Remote resources are accessed through explicit interfaces.
They are not represented as fabricated local kernel devices.
### 4.8 Transfer Manager
Coordinates secure data transfer.

Responsibilities:
- Transfer negotiation.
- Chunking and manifests.
- Integrity verification.
- Bounded buffering and storage.
- Resume and cancellation.
- Validation before completion.
- Safe handling of incomplete transfers.
- Bounded transfer sizes, buffers and temporary storage.
- Safe destination validation and path-traversal prevention.
- No presentation of incomplete data as a completed transfer.
Filesystem ownership and final file semantics remain with
SorabbyngoFS.
### 4.9 Synchronization Transport
Transports authenticated synchronization records.

Responsibilities:
- Durable record delivery.
- Idempotent processing support.
- Acknowledgements.
- Retry and reconciliation.
- Causal metadata transport.
- Revoked-device handling.
- Crash and restart recovery.
Logical synchronization records carry a unique operation ID,
origin device ID, per-device sequence number, parent or prior-version
reference, content hash, change type, schema version and causal
metadata. Delivery is authenticated, integrity-protected and
idempotent. Records remain durable until acknowledged or reconciled.
Wall-clock timestamps alone do not establish causal order.
SorabbyngoFS owns filesystem consistency, conflict detection and
configurable conflict-resolution policies. If a conflict cannot be
resolved safely, preserving both versions is the non-destructive
fallback. Byngonet transports causal/version metadata and competing
changes; it does not select or apply filesystem conflict policies.
Other components retain ownership of their own data.
### 4.10 Authorization Integration
Byngonet authenticates peers, validates requests and enforces its
own service-side IPC/API authorization boundary. This boundary
controls access to Byngonet's local API; it does not grant access to
remote resources. The resource-owning OS service on the receiving
device remains the final authority over its resources.


AION provides policy governance for AI-initiated operations.
The relevant receiving OS service enforces local resource permissions.

New remote capabilities are denied by default.

Each grant identifies the authenticated peer, target resource,
permitted operation, applicable user or system scope, expiry,
usage limits, approval requirements and revocation state.
Grants are narrow, auditable and revocable.

The receiving device evaluates each request by authenticating the
peer, validating the request and schema, identifying the resource
and operation, evaluating local policy, enforcing resource limits,
obtaining owner approval when required, and executing through the
owning local OS service. Relevant events are recorded.

AI-initiated operations remain subject to AION policy governance.
Authorization failures fail closed.

Pairing alone does not grant access.
### 4.11 Event and Observability Service
Provides structured operational and security events.

Responsibilities:
- Health and readiness reporting.
- Connection status.
- Transfer status.
- Synchronization status.
- Performance metrics.
- Diagnostic reports.
- Structured security events, including failed authentication,
  pairing failures, unexpected identity-key changes, revoked-device
  attempts, replay attempts, unauthorized capability requests,
  suspicious transfers, abnormal discovery rates and relay or mesh
  anomalies.
Sentinel consumes relevant security events and owns continuous
monitoring and event correlation.

Monitoring does not independently authorize repair operations.
## 5. Local IPC Architecture
Linux Unix Domain Sockets are the primary local IPC transport.

Local IPC uses CBOR serialization with schemas separate from remote
network schemas.

Local clients are authenticated using OS process credentials,
socket permissions and service-side authorization. Every operation
is evaluated against the requesting OS identity and the applicable
user, system-component, application or administrative scope.

The IPC interface distinguishes:
- System component access.
- Application access.
- Administrative access.
Local IPC authentication is not the same as remote device
authentication.

The use of CBOR in both environments does not merge their trust
models.
## 6. Remote Protocol Boundary
Remote device communication uses a versioned CBOR protocol.

The logical message envelope includes:
- Protocol version.
- Message type.
- Message identifier.
- Correlation identifier.
- Session identifier.
- Sequence number.
- Sender device identifier.
- Payload schema version.
- Payload.
Session authentication protects the envelope. A sender device
identifier alone is not proof of identity.

The protocol defines message families for identity, pairing,
discovery, rendezvous, connection, session, mesh, resources,
authorization, transfer, synchronization, device management,
and security or operational events.

Receivers validate frame length and configured maximums, protocol
and schema versions, message type and mandatory fields, session
state, sequence number, authentication, integrity, authorization
and resource limits. Unknown mandatory message types are rejected.
Optional extensions use registered namespaces and versioned schemas.
Extensions cannot bypass authorization or mandatory security rules.
Protocol, schema, feature and cryptographic negotiation must not
permit a security downgrade. Deterministic CBOR is used where
canonical encoding is required.

Remote schemas and local IPC schemas are independently validated.
## 7. Storage Architecture
Each device maintains its own local Byngonet storage.

SQLite is the primary embedded metadata database. A separate
database server is not required.

Logical storage areas include:
- Device identity references and metadata.
- Pairing relationships.
- Revocation records.
- Per-user configuration.
- System configuration.
- Connection and session state.
- Resource reservations.
- Transfer manifests and progress.
- Synchronization queues and acknowledgements.
- Operational metadata.
Sensitive keys use protected OS key-management facilities or a
secure software fallback.

Large transfer payloads are stored outside SQLite in bounded,
managed storage.

The database must support transactional updates, integrity checks,
controlled schema migrations and crash recovery.

Operations affecting identity, pairing, authorization, revocation
and synchronization state require transactional updates. Revocation
records must survive migrations and backup restoration. Restored
relationships must be reconciled with current revocation and
authorization state before becoming usable. Failed migrations or
recovery operations must not corrupt the active database or silently
discard security-critical state.

On first boot, the service initializes its protected IPC endpoint,
device identity, protected key storage, SQLite metadata database,
system and per-user configuration, and health reporting. The user
is guided through offline recovery-phrase setup. This initialization
does not activate discovery or advertising.
## 8. Multi-User Architecture
Byngonet supports multiple simultaneous users.

Each user has isolated:
- Device display labels.
- User-specific preferences.
- Connection policies.
- Resource-sharing preferences.
- Management sessions.
- Private device relationship views, subject to explicit sharing.
The persistent cryptographic device identity is system-wide and
represents the device itself. Pairing relationships, device labels,
preferences, connection policies and resource-sharing policies are
scoped to individual users unless explicitly shared. System-wide
identity and service state remain under controlled system-service
ownership. A user's pairing must not automatically become another
user's pairing. Shared relationships require an explicit sharing
decision and an enforced scope.

Administrative access is a separate scope.

Administrative privileges do not automatically expose private
user data or private device relationships.

Every operation is checked against the requesting OS identity and
applicable service permissions.
## 9. Management Interfaces
Byngonet provides three clients:
GUI
Provides graphical device management, pairing, connection status,
permission management, resource-sharing configuration and diagnostics.
TUI
Provides interactive keyboard-driven device management for terminal
and SSH environments.
CLI
Provides commands for administration, scripting, automation,
diagnostics and structured output.

All three interfaces use the same authorized local APIs.

The daemon remains fully operational without any of these interfaces.
## 10. Lifecycle and Reliability
The daemon is designed to start automatically during OS boot and
remain active.

It must:
- Load the persistent device identity and protected key references.
- Load separately scoped user relationships and configuration.
- Initialize or validate the local database transactionally.
- Establish protected IPC using Unix Domain Sockets.
- Report health and readiness.
- Keep discovery inactive until configured.
- Recover interrupted sessions safely.
- Preserve durable transfer and synchronization state.
- Clean up abandoned reservations and temporary data.
- Support graceful shutdown.
- Recover safely after crashes and power loss.
Persistent connections to explicitly configured trusted devices may
be maintained according to connection, power, concurrency and
idle-timeout policies. Other paired devices connect on request unless
configured otherwise. Reconnection must use bounded retries and backoff, require authentication, and
establish a newly validated session.
Persistent connection settings do not enable discovery or public
presence advertising.

Revoked devices must be rejected on reconnection.
## 11. Backup and Recovery
Backups are encrypted and user-controlled.

Supported destinations include:
- External storage.
- Another authorized device.
- Separate local backup storage.
Recovery uses either another authorized device or the user's
offline recovery phrase.

The phrase is generated from cryptographically secure randomness,
has sufficient entropy and includes transcription-error detection
such as a checksum. It is displayed during setup and stored offline
by the user. It is never sent to rendezvous or relay providers and
must not appear in logs or ordinary backups. It can be replaced
after successful recovery.

Use of the recovery phrase requires local system-level authorization.
An ordinary per-user recovery operation must not silently replace the
device-wide identity.

A recovery phrase authorizes establishment of a replacement identity
with newly generated keys. It does not recover or copy a compromised
private identity key. Revoked devices, relationships and permissions
must remain revoked after backup restoration. An offline revoked
device is rejected when it reconnects and its revocation status is
established.

Backups must not silently restore revoked device relationships.
## 12. Updates and Migrations
Sorabbyngo OS owns package distribution and software installation.

Byngonet reports service health, compatibility and migration
requirements to the OS update system.

Online and offline package updates must both be supported.

Where the platform supports A/B upgrades, the previous working
daemon version and compatible database state are retained until
the new version passes health checks.

Database migrations must be transactional and must not silently
discard identity, pairing, revocation, authorization or synchronization
records. Migration and rollback procedures must account for database
compatibility; restoring an older daemon binary alone must not bypass
revocation or invalidate security-critical state.
## 13. Extension Boundaries
Byngonet exposes controlled extension interfaces for:
- Network transports.
- Rendezvous providers.
- Encrypted relay providers.
- Resource adapters.
- Synchronization integrations.
- Management integrations.
Extensions operate with restricted permissions.

They do not automatically receive:
- Private identity keys.
- Session encryption keys.
- Authorization authority.
- Unrestricted sockets.
- Arbitrary remote execution.
- Permission to weaken protocol security.

Extensions must not bypass authentication, authorization, mandatory
cryptographic protections, resource limits, rate limits or audit
requirements. They must be versioned, capability-limited and
resource-limited, and independently disableable and removable.
Protocol compatibility alone does not establish trust.
## 14. Performance and Resource Management
One common implementation supports personal devices, small networks
and large deployments.

Configuration profiles adjust operational behavior without
creating separate editions.

The daemon uses:
- Asynchronous I/O.
- Bounded queues.
- Backpressure.
- Connection and retry limits.
- Transfer concurrency limits.
- Resource reservations.
- Rate limiting.
- Power-aware behavior.
- Fault isolation.
Limits must be configurable and must fail safely when reached.
They cover concurrent peer connections, discovery request rates,
session establishment attempts, transfer sizes and concurrency,
queue lengths, buffers, temporary storage, resource reservations,
relay use and retry behavior. Limits adapt to device capability and
administrator policy. Backpressure or safe rejection is preferred
to unbounded resource consumption.
## 15. Security Monitoring
Byngonet emits structured security events through the Event and
Observability Service. Sentinel consumes those events and owns
continuous security monitoring, correlation and response coordination.

The Fixer remains a separate, user-authorized diagnostic and recovery
tool. Security monitoring does not authorize or initiate repair actions.

## 16. Implementation Status
This document defines the intended logical system architecture.

It does not assert that all listed services, interfaces, protocols
or recovery mechanisms are already implemented.

The actual Rust module and crate structure must be established
through a separate implementation design and repository review.

Each capability must be implemented, tested and verified before
being marked complete.
