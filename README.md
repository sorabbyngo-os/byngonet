# Byngonet

![Byngonet banner](assets/banner.svg)

**Secure, owner-controlled device communication and coordination for Sorabbyngo OS.**

## Architecture at a glance

The following illustration shows the intended eight-process structure and supervision boundaries.

![Byngonet eight-process architecture](docs/images/byngonet-architecture.svg)

## Purpose

Byngonet is the device-to-device communication and coordination system of Sorabbyngo OS.

Its purpose is to allow independently operating, explicitly approved devices to discover one another, authenticate securely, establish communication, exchange information, transfer files, deliver data while offline, synchronize authorized workspaces, and access permitted remote resources.

Byngonet connects devices without turning them into one uncontrolled distributed machine. Each device retains ownership of its identity, data, hardware, computing resources and security decisions.

Byngonet is designed as a native Rust system composed of eight coordinated processes. Its architecture supports local and remote connectivity, direct peer communication, encrypted relay fallback, durable offline delivery and optional mesh coordination.

**Connect deliberately. Authenticate mutually. Communicate securely.**

## Responsibilities

Byngonet owns:

- Geographically classified NodeIds and independent cryptographic
  device identity.
- Device membership and relationship security.
- Explicit owner-approved device enrollment.
- Privacy-preserving, opt-in device discovery.
- Mutual authentication and secure session establishment.
- Direct device connectivity and encrypted relay coordination.
- Device communication and operation routing.
- Scoped remote-resource discovery and requests.
- Secure file and data transfer.
- Durable offline message and transfer delivery.
- Authorized remote file access.
- Synchronization transport and coordination.
- Device connection, service and operation lifecycle.
- Structured operational and security events.

Byngonet does not own AI reasoning, local hardware drivers, the operating system kernel, or unrestricted authorization over another device's resources.

## The eight Rust components

Byngonet is organized into eight coordinated components:

| Component | Responsibility |
|---|---|
| `byngonet-security` | Device identity, cryptography, owner authority, membership, capabilities, recovery, revocation and security audit. |
| `byngonet-core` | Device registration, coordination, request tracking, operation routing and internal events. |
| `byngonet-network` | Privacy-preserving discovery, rendezvous, connection establishment, direct networking and encrypted relay fallback. |
| `byngonet-transfer` | Encrypted data transfer, durable delivery queues, acknowledgements, retries, deduplication and resumption. |
| `byngonet-sync` | Workspace synchronization, change tracking, causal versioning, conflict handling and safe reconciliation. |
| `byngonet-storage` | Persistent operation history, replication, retention, integrity verification and restoration. |
| `byngonet-fs-broker` | Scoped local filesystem operations and user-authorized folder access for remote operations. |
| `byngonet-supervisor` | Component lifecycle, health, dependency coordination and controlled restart management. |

These are coordinated processes, not merely eight names for modules inside one daemon. The operating system service manager supervises the Byngonet supervisor process. The supervisor coordinates Byngonet services without making the failure of one service automatically terminate other healthy services.

## Architectural principles

### 1. Device independence

Every device maintains its own NodeId, independently generated
cryptographic identity, security boundaries, configuration and
resource ownership.

NodeId uses a mandatory continent marker, an optional country
marker and an independent random component. Its cryptographic
keypair is not derived from regional information.

A same-continent country-marker change preserves the random
component and keypair. A continent change creates a new NodeId
and requires signed transition verification and security-controlled
relationship revalidation.

A connection does not make a remote device part of the local
kernel or grant unrestricted access to its resources.

### 2. Privacy by default

Discovery and advertising are disabled by default.

- No continuous public presence broadcasting.
- No permanent device identity or private key advertised during discovery.
- Temporary discovery identifiers and short-lived discovery sessions.
- Minimal metadata exposure.
- Discovery results are untrusted until authenticated.
- No automatic enrollment or trust based on proximity.

### 3. Explicit ownership and authorization

A device identity proves which device is communicating. Membership establishes an approved device relationship. Capabilities define permitted operations.

These are separate security concepts.

New devices require explicit owner approval. Each receiving device retains final authority over its own resources. Grants are scoped, time-limited where appropriate, revocable and checked at the relevant execution boundary.

### 4. Secure connectivity

Byngonet prefers direct device communication where possible.

Its intended networking architecture includes:

- QUIC as the primary IP transport.
- TCP with TLS as a fallback.
- BLE for supported discovery and bootstrap operations.
- Wi-Fi Direct for supported local connectivity.
- ICE/STUN/TURN-based connectivity coordination.
- Encrypted relay fallback when direct connectivity is unavailable.

A relay transports encrypted traffic. It does not become a device identity authority, decrypt protected sessions or grant resource permissions.

### 5. Offline-first operation

Devices must remain useful without an internet connection.

Byngonet is designed to persist outgoing operations, retain unacknowledged deliveries, retry safely and resume interrupted transfers.

Delivery uses at-least-once transport with idempotent processing and deduplication. It does not claim exactly-once delivery.

Queued operations must be reauthenticated and reauthorized when they arrive or execute. Revoked membership and expired permissions must not be bypassed by offline queues.

### 6. Native filesystem boundaries

Byngonet does not introduce a replacement local disk filesystem.

Local files remain on their native filesystems, including supported filesystems such as Btrfs, ext4, XFS, exFAT and NTFS.

The FS Broker provides scoped access to local files and folders. Byngonet owns authorized remote file access, transfer and synchronization coordination.

Remote storage access does not grant unrestricted access to the underlying local filesystem.

### 7. Rust implementation

All Sorabbyngo-owned Byngonet runtime components are to be implemented in Rust.

The legacy Python implementation and incomplete Rust prototypes are not the target production architecture. They are audit and migration references only.

## Security and trust boundaries

Byngonet follows default-deny authorization.

- NodeId is independent of hostname, MAC address, IP address and hardware serial numbers.
- Cryptographic keys are independent of NodeId and regional classification.
- Signed identity statements bind NodeId to the corresponding public key.
- IP addresses are connection information, not public device identity or proof of location.
- Private keys remain protected on their originating devices.
- Enrollment requires explicit owner approval.
- Discovery does not establish trust.
- Pairing does not grant unrestricted resource access.
- Resource owners authorize access to their own resources.
- Revocation must remain effective across reconnection and queued delivery.
- Local IPC uses OS peer credentials and restrictive socket permissions.
- Remote communication requires authenticated sessions.
- Messages and transfers have explicit size, time and resource limits.
- Arbitrary remote shell access, unrestricted kernel access and arbitrary executable-agent migration are outside Byngonet's purpose.

Byngonet integrates with Sentinel for security-event reporting. Sentinel owns continuous security monitoring and response coordination; it does not approve Byngonet enrollment or override resource authorization.

## Relationship with Sorabbyngo OS

| Component | Responsibility and relationship |
|---|---|
| AION | Owns AI reasoning, planning, orchestration and AI policy governance. Byngonet transports authorized device operations. |
| HAL | Owns local hardware abstraction and sensor integration. Byngonet coordinates authorized access to remote resources. |
| Sentinel | Owns continuous security monitoring and correlation. Byngonet supplies relevant security events. |
| The Fixer | Owns user-authorized diagnostics and recovery. It is not a Byngonet monitoring or autonomous repair service. |
| Chameha | Provides a user-facing assistant interface. It may request device operations through the appropriate authorization boundaries. |
| Vanta and ObjectSpace | Own spatial computing, persistent object identity, relationships and workspace context. Byngonet transports authorized exchanges without taking ownership of their data. |
| Sorabbyngo OS filesystems | Continue to provide native local filesystem storage. Byngonet uses FS Broker for scoped local file operations and owns remote file access and synchronization coordination. |

## Protocol and local interfaces

Remote device communication uses versioned, structured protocol messages and authenticated sessions.

The protocol design uses:

- Protobuf for structured messages.
- CBOR only for explicitly specified metadata where appropriate.
- Binary streaming for file and bulk data.
- Strict message validation and bounded resource usage.
- Sequence validation, replay protection and integrity verification.

Local component communication uses Unix domain sockets with bounded, length-prefixed Protobuf messages and OS peer-credential checks.

Local IPC and remote device communication have distinct trust boundaries. Remote network peers are never treated as trusted local processes.

## Deployment and lifecycle

Byngonet is intended to ship as a native Sorabbyngo OS component through signed, versioned RPM packages.

The deployment architecture supports desktop, laptop, server, headless, minimal and resource-constrained environments.

Core local functionality must not require internet connectivity. Discovery, advertising, remote sharing and relay participation remain disabled until explicitly configured.

The operating system service manager supervises the Byngonet supervisor. Byngonet manages its own component lifecycle and operational coordination.

### Linux security-store bootstrap

Byngonet exposes a Linux-only startup bootstrap API through
`byngonet::bootstrap`.

The bootstrap operation opens and loads the existing protected device
identity and owner authority stores. It is a loading and readiness check,
not a provisioning or first-boot initialization mechanism.

The caller supplies:

- Existing identity and authority storage directories.
- Distinct, stable GNOME Secret Service key scopes for the two stores.
- A validated `CountryMapping` used when loading the persistent identity.

Both storage directories must already exist and satisfy the security
requirements enforced by their respective stores.

The bootstrap operation has two possible outcomes:

- `BootstrapState::Ready`: both records were successfully loaded. The
  returned `ReadyStores` retains ownership of both store handles and their
  exclusive locks.
- `BootstrapState::ProvisioningRequired`: one or both records are absent.
  The result identifies which records are missing, and both store handles
  are dropped so their locks are released.

Callers must retain the `ReadyStores` value for as long as they depend on
the opened stores and their lock protection. Its accessors provide shared
references without transferring store ownership.

Provider, storage-opening and record-loading failures are returned as
`BootstrapError`. These failures must not be treated as missing records or
silently converted into provisioning requests.

The bootstrap API does not create directories, storage keys, identities,
owner authorities or recovery credentials. Provisioning and recovery must
be performed through their separately authorized workflows.

The API is currently available only on Linux and depends on GNOME Secret
Service for protected storage-key retrieval.

## Current implementation status

**Architecture:** Established.

**Architecture documentation:** Existing documents are undergoing final alignment with the approved component boundaries.

**Legacy implementation:** Python code and incomplete Rust prototypes remain in the repository for review and migration. They are not production implementations of the approved architecture.

**Rust workspace:** Not yet established.

**Eight Rust components:** Not yet implemented and verified as a coordinated system.

**Production security verification:** Pending.

**Cross-device integration testing:** Pending.

**Release:** No verified production release is established by this repository state.

The architecture describes the intended system. It must not be interpreted as evidence that a capability has already been implemented.

## Development direction

Implementation will proceed through the shared protocol and security foundations, followed by the eight coordinated Rust components, integration, security testing, packaging and release verification.

Existing code will be retained only where its design and implementation can be reviewed and shown to satisfy the approved architecture. Insecure or obsolete behavior will not be carried forward merely for compatibility.

The project will distinguish clearly between:

- Architectural requirements.
- Specified protocols and interfaces.
- Implemented functionality.
- Tested functionality.
- Production-ready and released functionality.

Byngonet's purpose is to connect authorized devices while preserving the independence, privacy and resource ownership of every device.
