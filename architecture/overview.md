# Byngonet Architecture Overview

## 1. Purpose

Byngonet is the device-to-device communication and coordination
infrastructure of Sorabbyngo OS.

It enables independently operating, explicitly approved devices to
discover one another, authenticate, establish secure communication,
exchange information, transfer files, deliver operations while offline,
synchronize authorized data and coordinate access to explicitly shared
remote resources.

Byngonet supports nearby and remote networks, including environments
without internet connectivity.

Its purpose is to connect devices without turning them into one
uncontrolled distributed machine. Each device retains ownership of its
identity, data, hardware, computing resources and security decisions.

Byngonet is a native Rust system composed of eight coordinated
processes. Its architecture separates identity and security, device
coordination, networking, transfer, synchronization, storage,
filesystem access and process supervision.

## 2. Architectural Position

Byngonet is a core Sorabbyngo OS infrastructure system.

Its runtime consists of eight independently managed Rust processes:

1. `byngonet-security`
2. `byngonet-core`
3. `byngonet-network`
4. `byngonet-transfer`
5. `byngonet-sync`
6. `byngonet-storage`
7. `byngonet-fs-broker`
8. `byngonet-supervisor`

These are process boundaries, not eight modules contained in one
central daemon.

The operating system service manager starts and supervises
`byngonet-supervisor`. The supervisor coordinates the lifecycle,
dependencies and health of the other Byngonet processes.

The architecture must preserve process isolation. A failure in one
component must not automatically terminate healthy independent
components. The supervisor must not become a single point of failure
for all Byngonet functionality.

Byngonet is intended for desktop, laptop, server, minimal and headless
Sorabbyngo OS environments.

Core local functionality must not depend on an internet connection,
a graphical interface, a cloud controller or a mandatory remote
service.

Device discovery, advertising, remote sharing, relay participation
and optional mesh coordination remain inactive until explicitly
requested or configured.

## 3. Core Responsibilities

### 3.1 `byngonet-security`

Owns:

- Cryptographic device identity.
- Protected identity-key lifecycle.
- Owner Authority and recovery.
- Device membership and enrollment.
- Pairing and relationship security.
- Authentication and session-security foundations.
- Capability issuance and validation.
- Revocation and membership-version handling.
- Security audit records and security-related decisions within
  Byngonet's authority.

Device identity, Owner Authority, membership and capabilities are
distinct concepts. None substitutes for another.

### 3.2 `byngonet-core`

Owns:

- Device registration and coordination.
- Operation routing and request tracking.
- Coordination between Byngonet processes.
- Remote Resource Manager responsibilities.
- Resource availability and reservation coordination.
- Shared operation lifecycle and event coordination.
- Integration with authorized Sorabbyngo OS services.

Remote resource coordination does not give the requesting device
authority over the receiving device.

### 3.3 `byngonet-network`

Owns:

- Privacy-preserving device discovery.
- Temporary discovery identifiers.
- Rendezvous coordination.
- Connection establishment and management.
- Network path selection.
- NAT traversal coordination.
- Direct and relay connectivity.
- QUIC and TCP/TLS transport coordination.
- Bluetooth and Wi-Fi Direct connectivity integration.
- Reconnection and network-change handling.

Discovery results are untrusted candidates. Network connectivity
does not establish identity, membership or authorization.

### 3.4 `byngonet-transfer`

Owns:

- Secure transfer sessions.
- File and data transfer negotiation.
- Transfer manifests and chunking.
- Integrity verification.
- Durable delivery queues.
- Acknowledgements and retries.
- Interrupted-transfer resumption.
- Deduplication and idempotent delivery.
- Transfer cancellation and bounded resource usage.

File data is transferred through authenticated sessions. Incomplete
transfers must not be reported as completed.

### 3.5 `byngonet-sync`

Owns:

- Synchronization coordination.
- Change tracking and durable synchronization operations.
- Causal version metadata.
- Version history and synchronization relationships.
- Conflict detection and reconciliation for supported data domains.
- Tombstones and safe deletion propagation.
- Reconciliation after interrupted or offline operation.
- Revalidation of authorization before queued operations are applied.

Synchronization must not use wall-clock timestamps as the sole
conflict-resolution mechanism.

### 3.6 `byngonet-storage`

Owns:

- Persistent Byngonet operation history.
- Durable synchronization and delivery metadata.
- Replication coordination and retained state.
- Storage integrity verification.
- Retention and cleanup policies.
- Restoration and recovery of persistent Byngonet state.
- Crash-safe persistence operations.

Storage technology and database selection require a dedicated
storage specification. No particular embedded database is established
by this overview.

Cryptographic identity and private-key authority remain under
`byngonet-security`. Persistent storage does not independently grant
permission to read, decrypt or use protected information.

### 3.7 `byngonet-fs-broker`

Owns:

- Scoped access to authorized local files and folders.
- Local filesystem operation requests.
- Filesystem boundary enforcement.
- Validation of permitted remote file operations.
- Safe handling of paths and filesystem operations.
- Interaction with native local filesystem interfaces.

The FS Broker does not introduce a replacement disk filesystem.
Local files remain on their selected native filesystems.

Remote access must remain scoped to the resources and operations
authorized by the owning device.

### 3.8 `byngonet-supervisor`

Owns:

- Byngonet process lifecycle coordination.
- Process health and readiness supervision.
- Dependency and startup ordering.
- Controlled restart management.
- Failure detection and isolation coordination.
- Shutdown coordination.
- Operational status reporting.

The operating system service manager supervises the Byngonet
supervisor itself.

The supervisor must not be a mandatory single point of failure.
Healthy independent processes should remain operational when another
process fails, wherever their dependencies permit.

### Architecture illustration

The following diagram describes the intended process boundaries and
coordination model. It does not claim that the processes have already
been implemented.

![Byngonet eight-process architecture](../docs/images/byngonet-architecture.svg)

## 4. Architectural Principles

### 4.1 Offline-first operation

Core Byngonet functionality must work without internet access.

Each device maintains its own identity, protected key material,
configuration, persistent operation state and local resources.

Nearby devices can communicate over supported local transports.

Operations that cannot currently be delivered may be retained in
bounded durable queues where appropriate.

Delivery resumes when an authorized communication path becomes
available.

Offline delivery does not bypass membership validation, capability
expiration, revocation or receiving-device authorization.

### 4.2 Decentralized operation

Devices remain independently manageable and independently secure.

No mandatory central controller owns device identity, membership,
authorization or resource permissions.

Optional rendezvous and relay services may extend connectivity.
They must not become identity, membership, authorization or
decryption authorities.

Devices remain responsible for their own security decisions and
resource ownership.

### 4.3 Privacy-first discovery

Devices do not continuously advertise their presence or scan for
other devices by default.

Discovery is initiated by the user or explicitly enabled for a
configured session.

Discovery announcements and responses must minimize exposed
metadata and use temporary identifiers where appropriate.

Permanent private identity identifiers, private keys and unnecessary
device information must not be exposed through ordinary discovery.

Discovery results are untrusted candidates. Discovery does not
establish identity, membership, pairing or authorization.

### 4.4 Explicit trust and authorization

Device discovery, identity verification, enrollment, membership,
session authentication and resource authorization are separate
operations.

Pairing or membership does not automatically grant access to
storage, hardware, compute, connectivity or other resources.

Capabilities must be narrowly scoped to the permitted device,
service, operation and resource, with applicable limits, membership
version, expiration and revocation checks.

The device and service that own a resource retain final authority
over access to that resource.

### 4.5 Secure interoperability

Byngonet uses documented, versioned protocol and API specifications.

Independent implementations and third-party providers may participate
when they satisfy the required protocol and security rules.

Interoperability must never weaken mandatory authentication,
encryption, authorization, integrity or resource-limit requirements.

Protocol compatibility alone does not establish trust.

### 4.6 User and administrator control

Users manage their own device relationships, permissions and
authorized sharing.

Administrators manage authorized system-wide configuration and
service operations.

Administrative privileges do not automatically expose private user
device relationships, private keys or private device data.

Sensitive enrollment, recovery, sharing and authorization decisions
must follow their defined owner and system-policy boundaries.

## 5. Device Identity and Pairing

Every device has a persistent, geographically classified NodeId
and an independently generated cryptographic identity.

NodeId contains a mandatory uppercase two-letter continent marker
(`AF`, `AS`, `EU`, `NA`, `SA`, `OC` or `AN`), an optional uppercase
ISO 3166-1 alpha-2 country marker, and an independent 256-bit
cryptographically random component.

The country marker may be omitted or changed through authorized
configuration. A same-continent country change preserves the
random component and cryptographic keypair. A continent change
generates an entirely new NodeId and random component, without
automatically rotating the cryptographic keypair.

Timeline is not part of NodeId.

NodeId is independent of hostname, IP address, MAC address,
machine identifier, hardware serial number and display name.

Cryptographic keys are generated independently using secure
randomness and protected using appropriate operating-system
facilities or hardware-backed facilities where available. A
signed identity statement binds the current NodeId to the
corresponding public key.

A NodeId alone does not prove cryptographic identity. Possession
of the corresponding private key proves control of the bound
cryptographic identity. Membership credentials establish an
approved device relationship. Capabilities authorize specific
operations.

These concepts must remain separate.

### 5.1 Owner Authority

Owner Authority represents the authority to administer a device's
trust relationships and recovery process.

It is distinct from the device's cryptographic identity.

Owner Authority controls the defined enrollment, membership,
authorization and recovery operations within its scope.

A device's identity key must not automatically become a universal
owner credential.

Recovery must not silently transfer authority or grant another
device unrestricted access.

### 5.2 Device enrollment and membership

New devices require explicit owner approval.

Enrollment must not occur automatically merely because a device is
discoverable, nearby or able to establish a network connection.

Membership records must be authenticated, versioned and revocable.

Membership relationships must preserve their intended user or
system scope. A user's private device relationship is not automatically
inherited by another user.

Explicit sharing is required when relationships or permissions are
intended to be shared.

### 5.3 Pairing and authentication

Pairing may support:

- QR-code-based pairing.
- Short-lived manual pairing codes.
- Mutual identity verification.
- Matching confirmation values.
- Explicit approval by the relevant owners.
- Persistent membership records.
- Authenticated key rotation.
- Device revocation.

Manual short codes must use an appropriate reviewed PAKE protocol.
A short code must not be treated directly as an encryption key.

Authenticated sessions must prove control of the relevant identity
keys and validate current membership and revocation state.

A previous pairing relationship does not automatically authorize
a new session or resource operation.

### 5.4 Recovery and replacement

Recovery may use another authorized device or a user-held offline
recovery mechanism.

An offline recovery phrase must be generated using cryptographically
secure randomness, include transcription-error detection and be
displayed for secure offline storage.

It must not be transmitted to rendezvous or relay providers or
included in ordinary backups and logs.

Use of the recovery mechanism requires appropriate local
system-level authorization.

Recovery restores Owner Authority according to its defined scope.
It does not copy or recover a compromised device's old private
identity key.

A replacement device generates a new identity and must undergo
explicit enrollment.

Revoked devices and relationships must remain revoked after backup
restoration. An offline recovery process cannot know about revocations
created after its last authenticated reconciliation; those changes
must be reconciled before affected relationships are trusted again.

## 6. Connectivity and Discovery

`byngonet-network` coordinates nearby and remote device discovery,
rendezvous and connection establishment.

Discovery and transport are separate from identity and authorization.

### 6.1 Nearby discovery

Nearby discovery may use:

- Bluetooth Low Energy discovery and bootstrap.
- Local-network discovery mechanisms.
- Explicitly enabled LAN discovery.
- Wi-Fi Direct connection establishment.

Bluetooth discovery does not itself establish a trusted IP connection
or authorize device operations.

Wi-Fi Direct provides a local IP connectivity mechanism. It is not
a separate identity or authorization system.

### 6.2 Remote rendezvous

Remote discovery may use optional temporary rendezvous providers.

The architecture must not require a public searchable directory of
permanent device identities.

Rendezvous identifiers must be temporary and rotating. Discovery
metadata must be minimized, rate-limited and expired.

Rendezvous providers coordinate connectivity. They cannot approve
membership, impersonate devices or grant resource permissions.

### 6.3 Connection establishment

The Network process prefers direct communication where supported.

The intended IP transport preference is:

1. QUIC as the primary IP transport.
2. TCP with TLS 1.3 as a fallback where QUIC is unavailable.

ICE/STUN/TURN-based connectivity coordination may support direct
path establishment and relay fallback.

NAT traversal and relay behavior require implementation and
verification. A relay must forward encrypted traffic without becoming
an identity, authorization or decryption authority.

Reconnection must establish a fresh authenticated session and
revalidate current membership, revocation and resource authorization.

### 6.4 Optional mesh coordination

Mesh coordination is optional and remains subject to implementation
and verification.

A device acting as a gateway or forwarding peer must not acquire
additional identity or resource authority merely through its network
position.

Mesh participation, forwarding, relay use and resource sharing require
explicit configuration and bounded resource policies.

## 7. Mesh and Remote Resources

Byngonet supports an optional decentralized device mesh.

Mesh participation is not mandatory for ordinary device-to-device
communication. Its implementation, routing behavior and security
requirements must be independently specified and verified.

Previously enrolled devices may reconnect automatically under
configured policies.

Reconnection must authenticate the device again and apply current
session, membership, capability and resource authorization checks.

Mesh participation, gateway operation, relay participation and
resource sharing require explicit configuration.

### 7.1 Remote Resource Manager

Previously separate Superdevice functionality is consolidated into
the Remote Resource Manager within `byngonet-core`.

The manager coordinates:

- Resource discovery and availability.
- Resource requests.
- Reservations and allocation.
- Release and cleanup.
- Reservation expiration.
- Availability and resource-state reporting.
- Bounded resource consumption.

Resource categories may include:

- Compute.
- Memory.
- Storage.
- Hardware.
- Connectivity.
- Specialized services.

Remote resources are accessed through explicit, authenticated and
authorized interfaces.

Byngonet must not fabricate remote hardware as local kernel devices.

The receiving device remains authoritative over its own resources.
Pairing, mesh participation and remote resource discovery do not
grant resource access.

## 8. Transfer and Synchronization

Byngonet owns authorized remote file access, transfer and
synchronization coordination.

These responsibilities are divided between Transfer, Sync, Storage
and FS Broker.

### 8.1 Transfer

`byngonet-transfer` handles:

- Transfer negotiation.
- Chunking and manifests.
- Integrity verification.
- Bounded buffers and temporary transfer state.
- Resume and cancellation.
- Acknowledgements and retries.
- Safe completion reporting.
- Deduplication and idempotent delivery.

File payloads use binary streaming through authenticated transfer
sessions.

The receiving device must validate transfer metadata, destination
scope, resource limits and authorization before applying data.

Incomplete transfers must not be presented as completed files.

### 8.2 Synchronization

`byngonet-sync` coordinates synchronization for supported data
domains.

It owns change tracking, causal version metadata, synchronization
history, conflict detection and reconciliation.

Synchronization must support interrupted operation, durable
change records, incremental updates, deduplication and safe replay.

A synchronization operation must have a stable unique identifier
and authenticated origin.

Wall-clock timestamps alone are insufficient to determine causal
ordering or select a winning version.

A version DAG and dotted version vectors are candidate mechanisms
for causal tracking and require detailed specification.

### 8.3 Conflict handling

Conflict resolution must preserve data rather than silently discard
valid versions.

The default safe behavior is to preserve conflicting versions when
automatic reconciliation cannot be performed safely.

Domain-specific reconciliation may be used where its semantics are
defined and verified.

Tombstones, deletion propagation and garbage collection require
explicit rules so offline replicas do not accidentally restore
deleted data or prematurely discard required history.

### 8.4 Filesystem boundaries

The FS Broker provides scoped access to local files and folders.

Native local filesystems retain their own storage formats and local
filesystem semantics.

Byngonet does not introduce a replacement local disk filesystem.

Remote file access must use authorized FS Broker operations rather
than unrestricted access to the underlying local filesystem.

Storage replicas do not independently grant permission to browse,
read or decrypt remote resources.

### 8.5 Data ownership

ObjectSpace retains ownership of persistent object identity,
relationships and workspace context.

Other Sorabbyngo OS components retain ownership of their respective
data and domain semantics.

Byngonet coordinates authorized exchange and synchronization
without taking ownership of unrelated application or system data.

## 9. Security and Authorization

Byngonet follows default-deny authorization.

New remote capabilities are denied by default.

### 9.1 Authorization boundaries

A remote operation must be evaluated against:

- Authenticated peer identity.
- Current membership and membership version.
- Session validity.
- Capability scope and issuer.
- Requested service and resource.
- Requested operation.
- Applicable limits and expiration.
- Revocation state.
- Receiving-device policy.
- Required user or administrator approval.

The receiving device and resource-owning service retain final
authorization authority.

A remote identity claim, pairing relationship, capability claim
or AION decision cannot override the receiving resource owner's
authorization rules.

### 9.2 Capabilities

Capabilities must be narrowly scoped and time-bounded.

Their authorization context must identify the relevant issuer,
subject, service, resource, permitted operations, applicable limits,
expiration and membership or revocation context.

Capability formats, validation, delegation and revocation require
a dedicated specification.

Capabilities must not become universal credentials or unrestricted
delegation mechanisms.

### 9.3 Offline authorization

Queued operations must be reauthenticated and reauthorized when
they arrive or execute.

Expired permissions and revoked membership must not be bypassed
through offline queues, retries or synchronization replay.

If current authorization state cannot be established where required,
the operation must remain pending or be rejected according to its
defined policy.

### 9.4 Cryptographic requirements

Cryptographic implementation must use reviewed standard libraries
and established protocols.

Homemade cryptographic primitives and insecure fallback mechanisms
are prohibited.

Authenticated communication must protect message integrity,
session context and replay-sensitive fields.

Identity keys, session keys and recovery material must not be exposed
to ordinary management clients, extensions or remote peers.

### 9.5 Security monitoring

Byngonet produces structured security and operational events.

Sentinel consumes relevant events and owns continuous security
monitoring and correlation.

Sentinel does not approve Byngonet enrollment, issue its membership
credentials or override resource authorization.

The Fixer remains a separate non-AI, user-controlled diagnostic and
recovery system. It does not perform autonomous Byngonet repairs.

Byngonet must not provide unrestricted remote shell execution,
unrestricted kernel access or arbitrary executable-agent migration.

## 10. Storage and Offline Operation

Each device maintains its own persistent Byngonet state.

`byngonet-storage` owns persistent operation history, durable
delivery and synchronization metadata, replication coordination,
retention, integrity verification and restoration.

The storage architecture must support crash-safe persistence,
recovery and bounded resource use.

Database technology, data layout, encryption-at-rest details,
migration strategy and replication formats require a dedicated
storage specification.

The architecture does not establish SQLite or any other database
technology as a finalized implementation decision.

Cryptographic identity and private-key lifecycle remain owned by
`byngonet-security`. Storage must not independently grant access
to protected key material.

### 10.1 Durable offline delivery

Byngonet supports durable outgoing operation queues and encrypted
store-and-forward delivery where permitted.

Delivery uses at-least-once transport with idempotent processing
and deduplication. It does not claim exactly-once delivery.

The sender retains unacknowledged operations according to defined
retention rules.

The receiver deduplicates operations using stable operation
identifiers and acknowledges accepted delivery according to the
protocol.

Delivery status must distinguish queued, transmitted, received,
accepted, rejected, completed, failed, expired and cancelled
operations where applicable.

Queues, retries, storage and transfer buffers must be bounded.

### 10.2 Backup and recovery

Backups must be encrypted and user-controlled.

They must not expose private identity keys or silently restore
revoked device relationships.

Recovery may use another authorized device or an offline
user-held recovery phrase, subject to Owner Authority rules.

Recovery establishes a replacement identity with newly generated
keys; it does not recover or copy a compromised private identity
key.

Revoked devices and relationships remain revoked after backup
restoration. Restored state must be reconciled with authenticated
membership and revocation information before affected relationships
are trusted.

## 11. Service and Management Interfaces

Byngonet consists of eight coordinated Rust processes rather than
one central daemon.

The operating system service manager starts and supervises
`byngonet-supervisor`. The supervisor coordinates process startup,
dependencies, health, controlled restarts and shutdown.

Each process exposes only the interfaces required for its defined
responsibilities.

### 11.1 Local IPC

Local component communication uses Linux Unix domain sockets.

IPC messages use bounded, length-prefixed Protobuf serialization.

Local IPC must validate:

- OS peer credentials.
- Restrictive socket permissions.
- Message length and schema.
- Request identity and authorization context.
- Resource and rate limits.
- Process and service boundaries.

Local IPC schemas and remote device protocol schemas are separate
contracts, even where both use Protobuf.

Local process authentication does not grant remote resource access.

### 11.2 Management interfaces

Byngonet may expose three management interfaces:

- GUI: graphical device and connection management.
- TUI: interactive terminal management.
- CLI: administrative commands and automation.

All interfaces use the same authorized local APIs and service
boundaries.

Byngonet is headless-first. Its core functionality does not depend
on a graphical desktop.

### 11.3 Lifecycle and failure isolation

The OS service manager supervises the Byngonet supervisor.

The supervisor coordinates the other processes while preserving
independent process boundaries.

A process failure must be handled according to its dependency and
failure policy. Healthy independent processes should remain
available where possible.

Restarting a process must not silently discard durable operations,
recreate device identity, restore revoked permissions or bypass
authorization.

## 12. Developer Interoperability

Byngonet publishes open protocol specifications, message schemas,
security requirements and developer APIs.

The Rust SDK is the primary SDK for Sorabbyngo OS system components.

Third-party applications use restricted APIs and
capability-controlled interfaces.

Extensions and independent implementations must not automatically
receive private identity keys, session keys or authorization
authority.

Extensions must not bypass authentication, authorization,
mandatory cryptographic protections, resource limits, rate limits
or audit requirements.

Extensions must be versioned, capability-limited, resource-limited,
independently disableable and removable.

Protocol compatibility alone does not establish trust.

## 13. Relationship with Sorabbyngo OS Components

### AION

AION owns AI reasoning, planning, agent execution, orchestration
and AI policy governance.

Byngonet transports authorized device requests and responses.

AION may coordinate AI-initiated operations, but it cannot override
the receiving device's membership, capability or resource
authorization checks.

Byngonet does not execute AI agents or migrate arbitrary executable
state.

### HAL

HAL owns local hardware abstraction, sensor access and hardware
events.

Byngonet communicates with remote devices and coordinates
authorized access to explicitly shared remote resources.

### Sentinel

Sentinel owns continuous security monitoring, event correlation
and security response coordination.

Byngonet supplies relevant structured security events.

Sentinel does not own Byngonet identity, enrollment, membership or
resource authorization.

### The Fixer

The Fixer provides user-authorized, on-demand diagnostics and
recovery.

It is non-AI and does not continuously or autonomously modify
the operating system.

Byngonet may expose relevant diagnostics for authorized
collaboration with The Fixer.

### Chameha

Chameha provides the user-facing assistant interface.

It may request device operations through authorized system
interfaces. AI reasoning and policy governance remain with AION.

Byngonet provides the underlying device communication and
coordination.

### Vanta and ObjectSpace

Vanta owns its spatial computing environment.

ObjectSpace owns persistent object identity, relationships,
workspace context and its object-space responsibilities.

Byngonet transports authorized exchanges and synchronization
operations without taking ownership of their data.

### Native filesystems and FS Broker

Native local filesystems retain their own storage formats and
local filesystem responsibilities.

`byngonet-fs-broker` provides scoped access to local files and
folders for authorized Byngonet operations.

Byngonet owns remote file access, transfer and synchronization
coordination. It does not replace the native local filesystem.

## 14. Deployment

The deployment target is to include Byngonet by default in
Sorabbyngo OS editions, including desktop, laptop, server, minimal
and headless installations.

The intended distribution path is through the Sorabbyngo OS
package system as signed, versioned RPM packages.

The operating system service manager starts and supervises
`byngonet-supervisor`.

The supervisor coordinates the lifecycle of the eight Byngonet
processes.

Deployment must support process isolation, controlled startup,
health reporting, recovery and safe shutdown.

Core local operation does not require internet connectivity.

Discovery, advertising, mesh participation, relay participation
and resource sharing remain subject to their respective user and
administrator configuration.

## 15. Development and Migration Principles

All Sorabbyngo-owned Byngonet runtime components must be
implemented in Rust.

Existing Python code and incomplete Rust prototypes are treated
as legacy references, not production implementations of the
approved architecture.

Useful functionality must be reviewed and deliberately redesigned
before migration.

Obsolete Byngox references and executable-agent migration
responsibilities must not be carried forward.

The implementation must preserve the eight process boundaries
and the defined ownership of their responsibilities.

Protocol and IPC contracts must be versioned and tested.

Verification must include:

- Cryptographic identity and key lifecycle.
- Owner Authority and recovery.
- Enrollment, membership and revocation.
- Capability validation and resource authorization.
- Authentication and session establishment.
- Replay and malformed-message handling.
- IPC peer authentication and process isolation.
- Discovery privacy and connection establishment.
- QUIC and TCP/TLS transport behavior.
- Transfer integrity, retries and resumption.
- Offline delivery and deduplication.
- Synchronization causality and conflict handling.
- Storage integrity, crash recovery and restoration.
- Filesystem path validation and scoped access.
- Process failure isolation and supervisor recovery.
- Cross-device integration and interoperability.
- Packaging, upgrades and rollback behavior.

No capability should be described as implemented or production-ready
without appropriate code review and verification.

## 16. Architectural Status

This document defines the intended Byngonet architecture.

It does not claim that all specified capabilities have already
been implemented or verified.

The eight-process architecture is the approved target architecture.
The existence of this specification does not establish that the
eight processes, their IPC contracts or their integrations are
already implemented.

Implementation status must be tracked separately and updated only
after code review and testing.

The project must distinguish clearly between architectural
requirements, specified interfaces, implemented functionality,
tested functionality and production-ready releases.

**Connect deliberately. Authenticate mutually. Communicate securely.**
