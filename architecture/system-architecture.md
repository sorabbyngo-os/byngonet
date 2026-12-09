# Byngonet System Architecture

![Byngonet eight-process architecture](../docs/images/byngonet-architecture.svg)

## 1. Overview

Byngonet is the secure, owner-controlled device communication and
coordination system for Sorabbyngo OS.

It enables explicitly approved devices to discover one another,
authenticate, communicate, exchange information, transfer files,
deliver data while offline, synchronize authorized workspaces and
access permitted remote resources.

Each participating device retains ownership of its identity, data,
hardware, computing resources and security decisions.

Byngonet is implemented as eight coordinated but independently
running Rust processes. These processes have distinct runtime
boundaries and responsibilities. They are not eight modules inside
one central daemon.

The Sorabbyngo OS service manager starts the Byngonet supervisor.
The supervisor coordinates the lifecycle, health and dependencies
of the eight processes.

Byngonet is designed to support:
- Owner-controlled device enrollment and membership.
- Privacy-preserving, user-initiated device discovery.
- Mutual device authentication.
- Secure direct device communication.
- Optional encrypted relay connectivity.
- Durable offline delivery.
- Authorized remote resource coordination.
- Secure file transfer.
- Workspace and data synchronization.
- Scoped access to local filesystems.
- Multiple isolated OS users.
- Recovery, revocation and auditable security decisions.

This document describes the intended architecture. It does not claim
that every described capability has already been implemented.

## 2. High-Level Architecture

### 2.1 Runtime structure

Byngonet consists of eight independent Rust processes:

1. `byngonet-security`
2. `byngonet-core`
3. `byngonet-network`
4. `byngonet-transfer`
5. `byngonet-sync`
6. `byngonet-storage`
7. `byngonet-fs-broker`
8. `byngonet-supervisor`

The processes communicate through authenticated, bounded local
interfaces. Their responsibilities and authority boundaries remain
separate even when they cooperate to complete an operation.

### 2.2 Process responsibilities

#### byngonet-security

Owns device identity, cryptographic identity operations, Owner
Authority, membership, pairing, capability validation, revocation,
recovery and security-related authorization functions.

It establishes whether a remote device is an authenticated and
recognized member. It does not independently grant access to
resources owned by another OS service.

#### byngonet-core

Coordinates Byngonet operations and device relationships.

Responsibilities include:
- Device registration and coordination.
- Operation routing and request tracking.
- Coordination between Byngonet processes.
- Remote Resource Manager responsibilities.
- Resource availability and reservation coordination.
- Resource request lifecycle.
- Coordination of operation results and events.

Core does not override the receiving device's resource authority.

#### byngonet-network

Owns discovery, connectivity and network transport coordination.

Responsibilities include:
- Privacy-preserving device discovery.
- Rendezvous integration.
- Connection establishment and maintenance.
- Transport selection.
- QUIC and TCP transport adapters.
- Native Bluetooth/BLE connectivity where supported.
- Wi-Fi Direct connectivity integration.
- NAT traversal integration.
- Optional encrypted relay paths.
- Optional mesh and multi-hop coordination.

Discovery does not establish trust, and connectivity does not
authorize resource access.

#### byngonet-transfer

Owns secure transfer operations.

Responsibilities include:
- Transfer negotiation.
- Encrypted transfer sessions.
- File and data transfer.
- Chunking and manifests.
- Integrity verification.
- Durable transfer delivery state.
- Acknowledgements and retry coordination.
- Resumption and cancellation.
- Bounded transfer storage and buffering.
- Safe destination validation.

Incomplete or unverified data must not be presented as a completed
transfer.

#### byngonet-sync

Owns synchronization for supported Byngonet-managed data and
workspaces.

Responsibilities include:
- Change tracking.
- Causal version metadata.
- Version history and dependency tracking.
- Synchronization queues and delivery state.
- Conflict detection.
- Safe reconciliation.
- Conflict preservation.
- Tombstone management.
- Synchronization recovery.

Other Sorabbyngo components retain ownership of their own data
models and application semantics.

#### byngonet-storage

Owns persistent storage services used by Byngonet processes.

Responsibilities include:
- Durable operation history.
- Persistent metadata.
- Transfer and synchronization state persistence.
- Replication coordination.
- Retention policies.
- Integrity verification.
- Recovery and restoration support.
- Controlled storage migrations.

Storage replicas do not automatically grant permission to browse,
read or decrypt replicated data.

#### byngonet-fs-broker

Owns scoped access to local filesystem resources for authorized
Byngonet operations.

Responsibilities include:
- User-authorized folder access.
- Scoped local file operations.
- Destination validation.
- Filesystem operation limits.
- Safe local file creation and replacement.
- Filesystem error reporting.
- Enforcement of the applicable OS user and resource scope.

It does not introduce a replacement disk format or replace the
device's native filesystem.

#### byngonet-supervisor

Coordinates the lifecycle and health of the seven other processes.

Responsibilities include:
- Process startup coordination.
- Dependency and readiness tracking.
- Health monitoring.
- Controlled restart management.
- Failure reporting.
- Shutdown coordination.
- Lifecycle event reporting.

The supervisor must not become a single point of failure. Failure of
one Byngonet process must not automatically terminate healthy,
independent processes.

The operating system service manager remains responsible for
starting and managing the supervisor itself.

### 2.3 Architectural boundaries

The architecture separates:
- Device identity from device membership.
- Discovery from authentication.
- Authentication from resource authorization.
- Pairing from capability grants.
- Network connectivity from trust.
- Resource coordination from resource ownership.
- Data transport from data ownership.
- Synchronization from local filesystem implementation.
- AI policy governance from device communication.
- Process supervision from operating-system service management.

A successful operation must pass through the relevant security,
authorization and resource-owner boundaries.

### 2.4 External system relationships

**Sorabbyngo OS service manager**

Starts and manages `byngonet-supervisor`. Byngonet does not replace
the OS service manager.

**AION**

Owns AI reasoning, planning, orchestration and policy governance.
AION may request an authorized device operation through Byngonet.
It does not bypass the receiving device's authorization checks.

**HAL**

Provides local hardware and sensor abstraction. Byngonet may
transport authorized requests and results involving supported
hardware services, but does not replace HAL.

**Sentinel**

Consumes relevant Byngonet security events and owns continuous
security monitoring, event correlation and response coordination.
Sentinel does not approve device membership or independently grant
resource capabilities.

**The Fixer**

Remains a separate, non-AI, user-controlled diagnostic and recovery
tool. Byngonet security monitoring does not authorize The Fixer to
scan or repair the system.

**Chameha**

Provides a user-facing assistant interface. It may request
Byngonet operations through authorized interfaces but does not
receive unrestricted device or filesystem authority.

**Vanta and ObjectSpace**

May use Byngonet to exchange authorized information and synchronize
supported workspace data. ObjectSpace retains ownership of
persistent object identity, relationships and workspace context.

### 2.5 Retired and consolidated responsibilities

The former Superdevice resource-coordination responsibilities are
consolidated into `byngonet-core`.

The former HMAF executable agent-migration approach is not part of
this architecture. AION owns AI agent lifecycle and orchestration.

SorabbyngoFS is not a separate owner of Byngonet remote file access
or synchronization. Byngonet owns its remote file access and
synchronization responsibilities through Transfer, Sync and
Filesystem Broker.

## 3. Process Architecture and Coordination

### 3.1 Independent process model

Each Byngonet process is a separately managed Rust runtime process.

The processes may expose multiple internal services or APIs, but
their runtime boundaries must remain explicit.

A process must not silently assume ownership of another process's
persistent state, cryptographic authority or security decisions.

Inter-process communication uses bounded local interfaces with
explicit schemas and authenticated callers.

### 3.2 Startup and dependencies

The OS service manager starts `byngonet-supervisor`.

The supervisor coordinates startup according to declared process
dependencies and readiness requirements.

A process must report readiness only after its required resources,
configuration and local interfaces are available.

Processes must handle unavailable dependencies through bounded
retry, controlled degradation or a clear failure state. They must
not assume every other process is always available.

### 3.3 Failure isolation

The architecture requires process-level failure isolation.

Examples:
- A Transfer failure must not automatically terminate Security.
- A Network failure must not destroy durable queued operations.
- A Sync failure must not erase transfer history.
- A Storage failure must not cause unbounded memory growth in other
  processes.
- A Supervisor failure must not automatically terminate healthy
  processes.

Recovery must preserve durable state and security guarantees.

### 3.4 Internal service responsibilities

The following sections define functional responsibilities and
their process ownership. They do not imply that every function is
implemented as a separate daemon.

### 3.5 Identity and Owner Authority

**Primary owner: `byngonet-security`.**

Device identity and Owner Authority are separate concepts.

Device identity identifies a particular device. Owner Authority
represents the authority used to approve membership, enrollment
and applicable device-wide security decisions.

A device identity must not automatically confer Owner Authority.

The device identity design requires:
- A persistent NodeId with a mandatory uppercase continent
  marker, optional uppercase ISO country marker and independent
  256-bit random component.
- A cryptographic keypair generated independently of NodeId and
  regional classification.
- A signed identity statement binding the current NodeId to the
  public key.
- Public-facing rotating pseudonyms where exposure is necessary.
- Protected private-key storage.
- Key lifecycle, rotation and identity-transition procedures.
- Identity verification, membership validation and revocation.
- Recovery procedures that do not reuse compromised private keys.

A same-continent country-marker change preserves the NodeId random
component and cryptographic keypair. A continent change generates
an entirely new NodeId and random component, but does not by
itself rotate the cryptographic keypair. The transition must be
signed and existing relationships must be revalidated by
`byngonet-security`.

Timeline is not part of NodeId.

Identity must not be derived from hostname, MAC address, machine
identifier, hardware serial number, IP address or other predictable
device attributes.

A NodeId, regional marker or display name is not proof of
cryptographic identity. Authentication verifies the signed
NodeId/public-key binding and proof of private-key possession.

Owner Authority must be protected independently from ordinary
device identity keys.

### 3.6 Membership and Pairing

**Primary owner: `byngonet-security`.**

Membership determines whether a device is recognized as an
approved participant in the applicable Byngonet relationship.

Pairing is an enrollment and relationship-establishment procedure.
It does not automatically authorize access to resources.

Required design responsibilities:
- QR-based pairing.
- Manual short-lived pairing codes.
- Mutual confirmation.
- Explicit owner approval for new device enrollment.
- Membership credential issuance.
- Signed and versioned membership state.
- Pairing session lifecycle.
- Persistent relationship records.
- Per-user relationship scope.
- Explicit sharing of relationships where authorized.
- Re-pairing and revocation.
- Device relationship inspection.
- Membership recovery and reconciliation.

Rendezvous providers and relay providers cannot approve membership,
impersonate an owner or issue resource permissions.

One user's pairing must not automatically become another user's
pairing. Shared relationships require an explicit sharing decision
and enforced scope.

### 3.7 Discovery Service

**Primary owner: `byngonet-network`.**

Discovery finds potential devices and communication candidates.
It does not establish identity, membership, trust or resource
authorization.

Required responsibilities:
- User-initiated discovery sessions.
- Temporary local discovery.
- Optional BLE discovery and bootstrap.
- Optional Wi-Fi Direct discovery and connectivity setup.
- Local network discovery where enabled.
- Optional remote rendezvous providers.
- Rotating temporary discovery identifiers.
- Discovery expiry and cancellation.
- Rate limiting and replay protection.
- Minimal announcement metadata.
- Bounded scanning and announcement behavior.

Discovery and advertising are disabled by default.

Devices must not continuously advertise permanent identifiers,
private keys, stable public identities, IP addresses or resource
capabilities merely to remain discoverable.

Discovery results remain untrusted until independently authenticated.

### 3.8 Connection Manager

**Primary owner: `byngonet-network`.**

Coordinates communication paths and authenticated sessions.

Responsibilities:
- Direct local connections.
- Direct remote connections.
- Connection negotiation.
- Planned NAT traversal.
- Planned ICE, STUN and TURN integration.
- Planned encrypted relay fallback.
- Session establishment and termination.
- Network-change handling.
- Reconnection.
- Direct-path preferences.
- Relay-path preferences.
- Connection health and path reporting.
- Concurrency limits.
- Idle timeouts and power-saving behavior.
- Configurable persistent or on-demand connections.

Reconnection must require authentication and establish a newly
validated session. It must not silently establish new trust.

Retries and backoff must be bounded.

### 3.9 Transport Manager

**Primary owner: `byngonet-network`.**

Provides common interfaces to supported communication transports.

The intended IP transport design is:
- QUIC as the primary IP transport.
- TCP with TLS 1.3 as a fallback.
- TLS 1.3 protections for applicable TCP sessions.
- Authenticated Byngonet sessions above the transport layer.

QUIC operates over UDP/IP. UDP is its network underlay, not a
separate Byngonet transport.

Native Bluetooth/BLE adapters may support suitable nearby-device
operations, discovery and bootstrap. Bluetooth is not treated as
an IP transport, and QUIC or TCP is not assumed to run over a
native Bluetooth link.

Wi-Fi Direct may establish an IP link used by QUIC or TCP. It is
a connectivity mechanism, not a separate application transport.

Transport adapters do not independently establish device trust,
approve membership or grant resource permissions.

Actual availability depends on platform support and verified
implementation.

### 3.10 Mesh Manager

**Primary owner: `byngonet-network`.**

The planned Mesh Manager coordinates optional decentralized peer
connectivity. Mesh implementation remains pending.

Intended responsibilities:
- Authenticated peer connections.
- Reachability information.
- Path selection and maintenance.
- Explicitly configured gateway participation.
- Reconnection.
- Multi-device coordination.
- Resource and rate limits.
- Optional relay and multi-hop coordination.

Relay and multi-hop behavior require explicit protocol, security
and resource-policy design.

Mesh participation does not grant resource permissions or
unrestricted forwarding authority.

The Mesh Manager does not own AI decisions, filesystem semantics,
device authorization policy or permission grants.

### 3.11 Remote Resource Manager

**Primary owner: `byngonet-core`.**

Contains the consolidated Superdevice resource-coordination
responsibilities.

Responsibilities:
- Remote resource discovery and availability reporting.
- Resource requests.
- Reservation coordination.
- Allocation coordination.
- Resource release and cleanup.
- Resource usage limits.
- Reservation expiry.
- Cleanup of abandoned reservations.
- Resource availability and status reporting.
- Request tracking and operation results.

Resource categories may include compute, memory, storage,
hardware, connectivity and specialized services.

The receiving device remains authoritative over its resources.
Resource access requires a separately evaluated local grant.

Remote resources are accessed through explicit service interfaces.
They are not represented as fabricated local kernel devices.

A reservation is not a permanent permission grant. The receiving
device must enforce current authorization, availability and
resource limits when an operation is executed.

### 3.12 Transfer Manager

**Primary owner: `byngonet-transfer`.**

Coordinates secure file and data transfer.

Responsibilities:
- Transfer negotiation.
- Authenticated transfer sessions.
- Chunking and manifests.
- Integrity verification.
- Bounded buffering and storage.
- Resume and cancellation.
- Acknowledgements.
- Retry coordination.
- Transfer progress and status.
- Safe destination validation.
- Path-traversal prevention.
- Validation before completion.
- Safe handling of incomplete transfers.
- Bounded transfer sizes, buffers and temporary storage.

Large payloads use authenticated binary streaming rather than
embedding file contents in ordinary control messages.

Transfer does not bypass Filesystem Broker or the receiving
device's local filesystem permissions.

Incomplete or unverified data must never be presented as a
completed transfer.

### 3.13 Synchronization Service

**Primary owner: `byngonet-sync`.**

Owns synchronization for supported Byngonet-managed data and
workspaces.

Responsibilities:
- Change tracking.
- Durable synchronization records.
- Causal metadata.
- Version history.
- Dependency tracking.
- Synchronization delivery state.
- Acknowledgements and retries.
- Conflict detection.
- Safe reconciliation.
- Conflict preservation.
- Tombstone management.
- Crash and restart recovery.
- Revoked-device handling.

Synchronization records should carry:
- Unique operation identifier.
- Origin device identifier.
- Per-device sequence information.
- Parent or prior-version reference.
- Content hash.
- Change type.
- Schema version.
- Causal metadata.

A version DAG and dotted version vectors are proposed mechanisms
for tracking causal relationships. Final representation requires
a separate protocol and implementation design.

Wall-clock timestamps alone must not determine causal order or
select a winning version.

Delivery uses at-least-once semantics with idempotent processing.
The system must not promise exactly-once delivery.

If a conflict cannot be resolved safely, preserving both versions
is the non-destructive fallback.

Other components retain ownership of their own data models and
application semantics. Byngonet does not silently assume ownership
of arbitrary application data.

### 3.14 Authorization Integration

**Primary owners: `byngonet-security` and `byngonet-core`.**

Byngonet authenticates peers, validates requests and enforces its
own local IPC/API authorization boundary.

This boundary controls access to Byngonet's local interfaces. It
does not grant access to resources owned by another device or
another OS service.

The resource-owning OS service on the receiving device remains
the final authority over its resources.

AION provides policy governance for AI-initiated operations.
The relevant receiving OS service enforces local resource
permissions.

New remote capabilities are denied by default.

Each capability grant must be narrow and identify:
- Authenticated peer or membership subject.
- Issuing authority.
- Target resource.
- Permitted operation.
- Applicable user or system scope.
- Expiry.
- Usage limits.
- Applicable approval requirements.
- Membership version or authorization context.
- Revocation state.

Capabilities must be scoped, auditable, revocable and validated
at the receiving device.

The receiving device evaluates each request by:
1. Authenticating the peer and validating the session.
2. Checking membership and revocation state.
3. Validating the request and schema.
4. Identifying the target resource and requested operation.
5. Validating the applicable capability.
6. Evaluating local policy and resource limits.
7. Obtaining owner approval when required.
8. Executing through the owning local OS service.
9. Recording relevant security and operational events.

The resource owner controls its own resources. A remote device,
AION policy decision, pairing relationship or relay provider cannot
override that authority.

Authorization failures fail closed.

Pairing alone does not grant access.

### 3.15 Event and Observability Service

**Primary coordination owner: `byngonet-core`.**

Each process emits structured operational and security events
within its responsibility.

Events include:
- Process health and readiness.
- Connection status.
- Transfer status.
- Synchronization status.
- Resource reservation status.
- Performance metrics.
- Diagnostic reports.
- Failed authentication.
- Pairing failures.
- Unexpected identity-key changes.
- Revoked-device attempts.
- Replay attempts.
- Unauthorized capability requests.
- Suspicious transfers.
- Abnormal discovery rates.
- Relay or mesh anomalies.
- Process failures and recovery events.

Events must be bounded, structured and suitable for authorized
local inspection and Sentinel consumption.

Sentinel owns continuous monitoring, security correlation and
response coordination.

Monitoring does not independently authorize repair operations.

## 4. Local IPC Architecture

### 4.1 Transport

Linux Unix Domain Sockets are the primary local IPC transport.

Local IPC uses bounded, length-prefixed Protobuf messages.

Local IPC schemas are separately defined and versioned from remote
network protocol schemas. Using Protobuf in both environments does
not merge their contracts or trust models.

### 4.2 Client authentication

Local clients are authenticated using:
- OS process credentials.
- Restrictive socket permissions.
- Peer credential verification.
- Service-side authorization.
- Applicable user and system scope.

Every operation is evaluated against the requesting OS identity
and the applicable system-component, application or administrative
permissions.

### 4.3 Access scopes

The IPC interface distinguishes:
- Byngonet process-to-process access.
- Authorized system-component access.
- Application access.
- User-scoped access.
- Administrative access.

Administrative privileges do not automatically expose private
user relationships or private user data.

Local IPC authentication is not the same as remote device
authentication.

### 4.4 Message safety

IPC messages must use:
- Explicit message schemas.
- Bounded message lengths.
- Validated fields.
- Defined message types.
- Request and correlation identifiers where appropriate.
- Controlled response sizes.
- Backpressure and concurrency limits.

Malformed, oversized, unauthorized or unsupported requests must
be rejected safely.

## 5. Remote Protocol Boundary

### 5.1 Protocol format

Remote device communication uses versioned Protobuf messages.

The remote protocol is a separate contract from local IPC, even
where both use Protobuf serialization.

Large file and data payloads use authenticated binary streaming
through Transfer sessions.

CBOR may be used only for explicitly specified metadata where
there is a justified interoperability or format requirement. It is
not the primary Byngonet IPC or remote communication protocol.

### 5.2 Logical message envelope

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

A sender device identifier alone is not proof of identity.
Authentication and integrity must be established by the
cryptographic session.

### 5.3 Protocol families

The protocol defines independently versioned message families for:
- Device identity.
- Owner Authority and membership.
- Pairing and enrollment.
- Discovery and rendezvous.
- Connection and session management.
- Transport negotiation.
- Mesh coordination.
- Capability and authorization.
- Remote resource coordination.
- File and data transfer.
- Synchronization and delivery.
- Storage and replication coordination.
- Filesystem Broker operations.
- Device management.
- Security and operational events.

These families may share Protobuf packages or common message
definitions where appropriate. Shared serialization does not
merge their ownership or authorization boundaries.

### 5.4 Validation and compatibility

Receivers validate:
- Frame length and configured maximums.
- Protocol and schema versions.
- Message type and mandatory fields.
- Session state.
- Sequence number.
- Authentication and integrity.
- Membership and revocation state.
- Authorization.
- Resource limits.
- Operation-specific constraints.

Unknown mandatory message types are rejected.

Optional extensions use registered namespaces and versioned
schemas. Extensions cannot bypass authorization or mandatory
security rules.

Protocol, schema, feature and cryptographic negotiation must not
permit a security downgrade.

Remote schemas and local IPC schemas are independently validated.

### 5.5 Cryptographic transport requirements

IP communication uses QUIC or authenticated TCP with TLS 1.3.

Mutual device authentication and Byngonet session authorization
remain separate from the transport's encryption guarantees.

A relay must not be able to decrypt end-to-end protected application
data or independently authorize an operation.

No insecure plaintext fallback or silent security downgrade is
permitted.

## 6. Storage Architecture

### 6.1 Storage ownership

Each device maintains its own local Byngonet storage.

`byngonet-storage` owns shared storage services and persistence
coordination. Individual processes remain responsible for the
correctness and lifecycle of their own domain data.

Storage access must use explicit interfaces rather than unrestricted
shared database access between all processes.

The implementation design must define process ownership,
transaction boundaries, consistency requirements and recovery
behavior before finalizing the database technology.

### 6.2 Logical storage areas

Logical storage areas include:
- Device identity references and metadata.
- Protected key references.
- Owner Authority and recovery metadata.
- Membership credentials and versions.
- Pairing relationships.
- Revocation records.
- Per-user configuration.
- System configuration.
- Connection and session state.
- Resource reservations.
- Transfer manifests and progress.
- Durable transfer delivery state.
- Synchronization queues and acknowledgements.
- Causal version metadata.
- Operation history.
- Replication metadata.
- Retention and integrity records.
- Operational metadata.

### 6.3 Database and metadata design

SQLite is a possible embedded metadata database, but it is not
declared the final storage technology by this architecture.

A separate database server is not an architectural requirement.

The storage implementation must support:
- Transactional updates.
- Integrity checks.
- Controlled schema migrations.
- Crash recovery.
- Durable security-critical state.
- Defined concurrent-access behavior.
- Safe restoration.
- Explicit retention and cleanup.

No process may assume that an uncoordinated shared database write
is safe merely because it is local.

### 6.4 Large payload storage

Large transfer payloads are stored outside ordinary metadata
records in bounded, managed storage.

Payload storage must support integrity verification, controlled
retention, safe cleanup and recovery of interrupted operations.

### 6.5 Security-critical persistence

Operations affecting identity, Owner Authority, membership,
pairing, authorization, revocation and synchronization state
require durable and transactionally safe updates.

Revocation records must survive migrations and backup restoration.

Restored relationships must be reconciled with current revocation
and authorization state before becoming usable.

Failed migrations or recovery operations must not corrupt the
active state or silently discard security-critical information.

### 6.6 Replication

Replication does not automatically grant access to replicated
data.

Data owners retain authority over their data and encryption keys.
Replication must respect applicable user scope, authorization,
retention and revocation rules.

## 7. Multi-User Architecture

Byngonet supports multiple simultaneous OS users.

### 7.1 User-scoped state

Each user has isolated:
- Device display labels.
- User-specific preferences.
- Connection policies.
- Resource-sharing preferences.
- Management sessions.
- Private device relationship views.
- User-authorized filesystem access.
- Applicable synchronization and sharing settings.

### 7.2 System-wide identity

The device's NodeId and cryptographic identity are system-wide
and represent the device itself.

NodeId is the device's geographically classified internal
identifier. Its continent marker is mandatory, its country marker
is optional, and its random component is independent of the
cryptographic keypair.

The cryptographic identity is independently generated and
persisted. A signed identity statement binds the current NodeId
to the public key.

Same-continent country-marker changes preserve the random
component and cryptographic keypair. Continent changes replace
the entire NodeId and require a signed identity transition and
security-controlled relationship revalidation.

Identity and system-service state remain under controlled
system-service ownership.

Pairing relationships, display labels, preferences, connection
policies and resource-sharing policies are scoped to individual
users unless explicitly shared.

A user's pairing must not automatically become another user's
pairing.

Shared relationships require an explicit sharing decision and
an enforced scope.

### 7.3 Administrative scope

Administrative access is a separate scope.

Administrative privileges do not automatically expose private
user data or private device relationships.

Every operation is checked against the requesting OS identity
and applicable service permissions.

### 7.4 Resource and filesystem scope

A remote request must identify the applicable user or system
scope.

Filesystem Broker must enforce the requesting user's authorized
folder and operation boundaries.

A system-wide device identity does not grant unrestricted access
to every user's files or resources.

## 8. Management Interfaces

Byngonet supports graphical, terminal and command-line management
clients.

### 8.1 GUI

Provides graphical device management, pairing, connection status,
permission management, resource-sharing configuration and
diagnostics.

### 8.2 TUI

Provides interactive keyboard-driven device management for
terminal and SSH environments.

### 8.3 CLI

Provides commands for administration, scripting, automation,
diagnostics and structured output.

### 8.4 Shared API boundary

All three interfaces use the same authorized local APIs.

They do not bypass process authentication, user scope, capability
checks or resource-owner authorization.

Byngonet remains operational without any management interface.

## 9. Lifecycle and Reliability

### 9.1 System startup

The Sorabbyngo OS service manager starts `byngonet-supervisor`.

The supervisor coordinates the startup of the seven other
processes according to their declared dependencies.

Startup includes:
- Loading protected device identity references.
- Initializing required Security services.
- Validating membership and revocation state.
- Initializing Storage services.
- Establishing protected local IPC endpoints.
- Starting dependent processes.
- Loading system and per-user configuration through authorized
  interfaces.
- Recovering durable transfer and synchronization state.
- Cleaning up expired or abandoned reservations and temporary data.
- Reporting process health and readiness.

Discovery remains inactive until explicitly configured or requested.

First-boot recovery-phrase setup is handled through an authorized
system-level workflow.

### 9.2 Process readiness

A process reports readiness only after its required state and
interfaces are available.

A process with unavailable dependencies must expose a clear
degraded or unavailable state rather than claiming readiness.

### 9.3 Persistent and on-demand operation

Persistent connections to explicitly configured trusted devices
may be maintained according to connection, power, concurrency and
idle-timeout policies.

Other paired devices connect on request unless configured otherwise.

Persistent connection settings do not enable discovery or public
presence advertising.

### 9.4 Reconnection

Reconnection requires:
- A valid authenticated device identity.
- Current membership validation.
- Revocation checks.
- A newly established session.
- Revalidation of applicable capabilities and permissions.

Retries must use bounded backoff.

A previously established connection does not create permanent
authorization.

### 9.5 Failure recovery

Processes must recover safely after crashes, network changes,
shutdown and power loss.

Durable operations must remain recoverable.

One process failure must not automatically terminate healthy
independent processes.

The supervisor coordinates controlled recovery but must not become
a single point of failure.

### 9.6 Shutdown

Shutdown must:
- Stop accepting new work where appropriate.
- Preserve durable transfer and synchronization state.
- Close active sessions safely.
- Release or expire applicable resource reservations.
- Flush required persistent state.
- Report shutdown status.
- Avoid presenting incomplete operations as successful.

## 10. Backup and Recovery

### 10.1 Backup ownership

Backups are encrypted and user-controlled.

Supported destinations include:
- External storage.
- Another authorized device.
- Separate local backup storage.

Backup procedures must respect user scope and system-level
security boundaries.

### 10.2 Recovery methods

Recovery uses either another authorized device or the user's
offline recovery phrase, subject to the applicable system-level
authorization.

The recovery phrase:
- Is generated from cryptographically secure randomness.
- Has sufficient entropy.
- Includes transcription-error detection such as a checksum.
- Is displayed during setup.
- Is stored offline by the user.
- Is never transmitted to rendezvous or relay providers.
- Must not appear in logs or ordinary backups.
- Can be replaced after successful recovery.

### 10.3 Owner Authority recovery

Owner Authority is separate from an ordinary device identity.

A recovery phrase authorizes establishment of replacement authority
and a replacement device identity according to the recovery
procedure.

Recovery requires local system-level authorization.

An ordinary per-user recovery operation must not silently replace
the device-wide identity or Owner Authority.

### 10.4 Identity replacement

Recovery establishes a replacement identity with newly generated
keys.

It does not recover or copy a compromised private identity key.

A replacement device receives a new device identity and must be
enrolled through the applicable owner-approved membership process.

### 10.5 Revocation preservation

Revoked devices, relationships and permissions must remain revoked
after backup restoration.

Backups must not silently restore revoked device relationships.

An offline device may not know about a later revocation until it
reconnects. Its status must be reconciled against current
membership and revocation state before it is allowed to perform
new authorized operations.

## 11. Updates and Migrations

Sorabbyngo OS owns package distribution and software installation.

Byngonet reports process health, compatibility, version and
migration requirements to the OS update system.

Online and offline package updates must both be supported.

### 11.1 Coordinated process updates

Updates must account for compatibility across all eight processes.

A process must not silently communicate using an incompatible
local IPC or remote protocol schema.

The update design must define compatible version ranges and
controlled transition behavior.

### 11.2 Storage migrations

Storage migrations must be controlled and recoverable.

They must not silently discard:
- Device identity references.
- Owner Authority state.
- Membership.
- Pairing relationships.
- Revocation records.
- Authorization state.
- Transfer history.
- Synchronization records.
- Causal version metadata.

Migration and rollback procedures must account for database and
schema compatibility.

Restoring an older process binary alone must not bypass revocation
or invalidate security-critical state.

Where the platform supports A/B upgrades, the previous working
process versions and compatible storage state are retained until
the updated system passes health checks.

## 12. Extension Boundaries

Byngonet exposes controlled extension interfaces for:
- Network transports.
- Rendezvous providers.
- Encrypted relay providers.
- Resource adapters.
- Synchronization integrations.
- Filesystem integrations.
- Management integrations.

Extensions operate with restricted permissions.

They do not automatically receive:
- Private identity keys.
- Session encryption keys.
- Owner Authority.
- Membership approval authority.
- Authorization authority.
- Unrestricted sockets.
- Arbitrary remote execution.
- Permission to weaken protocol security.
- Unrestricted filesystem access.

Extensions must not bypass authentication, authorization,
mandatory cryptographic protections, resource limits, rate limits
or audit requirements.

They must be:
- Versioned.
- Capability-limited.
- Resource-limited.
- Independently disableable.
- Removable without corrupting core state.
- Validated against their declared interfaces.

Protocol compatibility alone does not establish trust.

## 13. Performance and Resource Management

One common implementation supports personal devices, small
networks and larger deployments.

Configuration profiles adjust operational behavior without
creating separate editions.

### 13.1 Runtime behavior

Processes use:
- Asynchronous I/O where appropriate.
- Bounded queues.
- Backpressure.
- Connection and retry limits.
- Transfer concurrency limits.
- Resource reservations.
- Rate limiting.
- Power-aware behavior.
- Fault isolation.
- Controlled storage and memory usage.

### 13.2 Resource limits

Limits must be configurable and fail safely when reached.

They cover:
- Concurrent peer connections.
- Discovery request rates.
- Session establishment attempts.
- Transfer sizes and concurrency.
- Queue lengths.
- Memory buffers.
- Temporary storage.
- Resource reservations.
- Relay usage.
- Retry behavior.
- Synchronization backlog.
- Process-specific work queues.

Limits adapt to device capability and administrator policy.

Backpressure or safe rejection is preferred to unbounded resource
consumption.

### 13.3 Offline operation

Offline operation must not require a continuously available
rendezvous or relay provider.

When no permitted communication path exists, eligible operations
remain queued according to their durability, expiry, authorization
and retention rules.

Queued operations must be revalidated when delivered or executed.

## 14. Security Monitoring and Response Boundaries

Byngonet processes emit structured security events through their
respective responsibilities.

Sentinel consumes relevant events and owns continuous security
monitoring, correlation and response coordination.

Byngonet security events may include:
- Failed authentication.
- Pairing and enrollment failures.
- Unexpected identity-key changes.
- Revoked-device attempts.
- Replay attempts.
- Unauthorized capability requests.
- Suspicious transfers.
- Abnormal discovery rates.
- Relay or mesh anomalies.
- Process integrity and health failures.

Sentinel does not approve device membership or grant resource
capabilities.

The Fixer remains a separate, non-AI, user-controlled diagnostic
and recovery tool.

Chameha or another authorized assistant may request assistance
from The Fixer, but explicit user authorization is required before
scan or repair actions. Applicable system policy may impose
additional restrictions.

Security monitoring does not authorize or initiate repair actions.

## 15. Implementation and Verification Requirements

This document defines the intended Byngonet system architecture.

It does not assert that all listed processes, interfaces, protocols,
transport adapters or recovery mechanisms are already implemented.

The actual Rust crate, module, binary and package structure must be
established through a separate implementation design and repository
review.

Implementation must preserve the architectural ownership and
security boundaries described here.

Each capability must be implemented, tested and verified before
being marked complete.

Verification must distinguish:
- Architecture defined.
- Implementation designed.
- Code implemented.
- Unit tests passed.
- Integration tests passed.
- Security tests passed.
- Platform behavior verified.
- Release-ready capability.

Unimplemented transport integrations, mesh behavior, rendezvous,
relay, NAT traversal, recovery mechanisms and storage features must
remain explicitly identified as pending until verified.

## 16. Architectural Invariants

The following invariants apply across all Byngonet processes:

1. Byngonet consists of eight independent Rust processes.
2. The OS service manager starts the Byngonet supervisor.
3. The supervisor coordinates processes but is not a single point
   of failure.
4. Device identity, Owner Authority and membership are distinct.
5. New device enrollment requires explicit owner approval.
6. Discovery is disabled by default.
7. Discovery does not establish trust.
8. Pairing does not grant resource permissions.
9. Authentication does not replace resource authorization.
10. The receiving resource owner retains final authority.
11. Capabilities are narrow, scoped, expiring and revocable.
12. Remote operations are revalidated when delivered or executed.
13. Network transports do not independently grant trust.
14. Relay providers cannot decrypt protected application data or
    authorize operations.
15. Offline delivery is durable where configured and uses
    at-least-once delivery with idempotent processing.
16. Local IPC uses bounded, length-prefixed Protobuf over Unix
    Domain Sockets.
17. Remote communication uses versioned Protobuf messages.
18. File payloads use authenticated binary streaming.
19. Native local filesystems remain native and independently
    selectable.
20. Filesystem Broker enforces scoped local filesystem access.
21. Byngonet Sync owns synchronization and causal reconciliation
    for supported data.
22. ObjectSpace and other components retain ownership of their
    respective data models.
23. AION owns AI reasoning, orchestration and policy governance.
24. Sentinel owns continuous security monitoring and correlation.
25. The Fixer remains user-controlled and separate from monitoring.
26. No remote shell, unrestricted kernel access, arbitrary
    executable payloads or agent migration is permitted.
27. No process failure may silently erase durable security-critical
    state.
28. Implementation status must reflect tested and verified reality.
