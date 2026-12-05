# Byngonet

**Secure Device Communication, Discovery and Resource Coordination for Sorabbyngo OS**

Byngonet is the native device communication and coordination system for Sorabbyngo OS. It connects independently operating devices through authenticated, encrypted and explicitly authorized communication.

It is designed to support local and remote device discovery, pairing, direct connectivity, optional rendezvous and encrypted relay, remote-resource access, transfer and synchronization transport, and optional decentralized mesh coordination. Mesh, relay and other advanced capabilities remain subject to implementation and verification.

Byngonet provides communication and coordination infrastructure. It does not own AI reasoning, filesystem semantics, local hardware drivers or the final authorization decisions for resources on a receiving device.

## 1. Purpose and Responsibilities

Byngonet enables Sorabbyngo OS devices to communicate and cooperate without turning them into one uncontrolled distributed machine.

Its responsibilities include:

- Persistent cryptographic device identity.
- Per-user device pairing and relationship management.
- Privacy-preserving local and remote discovery.
- Mutual device authentication and secure pairing.
- Direct connections, with rendezvous and encrypted relay as planned capabilities pending implementation.
- Connection and session lifecycle management.
- Optional decentralized mesh coordination (implementation pending).
- Remote-resource discovery, requests and reservations.
- Bounded, integrity-verified data transfer.
- Synchronization record transport.
- Local system and application IPC interfaces.
- GUI, TUI and CLI management integration.
- Structured operational and security-event reporting.

The receiving device remains the final authority over its own resources. Pairing does not automatically grant access, and communication does not grant unrestricted control.

## 2. Architectural Principles

### 2.1 Independent devices

Each device maintains its own identity, security boundaries, configuration and resource ownership.

Remote resources are accessed through explicit Byngonet APIs. They are not silently represented as local kernel devices or unrestricted local hardware.

### 2.2 Offline-first operation

Core identity, pairing, local IPC and direct local communication do not require internet connectivity.

Nearby devices can communicate directly when a supported local transport is available. Remote communication requires a usable network path.

Offline synchronization records can be queued and reconciled when connectivity returns. Delivery after reconnection does not bypass current authentication or authorization.

### 2.3 Privacy-first discovery

Network discovery and advertising must remain disabled by default until requested or explicitly configured.

- No continuous presence broadcasting by default.
- No continuous background scanning by default.
- Local discovery must use temporary request-response sessions.
- Remote discovery is designed to use optional, temporary rendezvous; provider implementation remains subject to verification.
- Rendezvous identifiers must be temporary and rotating.
- Discovery must expose only the minimum necessary metadata.
- Discovery results must be treated as untrusted candidates, not authenticated peers.
- Discovery must never automatically establish trust or grant permissions.

The architecture permits rendezvous providers operated by Sorabbyngo, self-hosted services or compatible third parties; provider implementation remains subject to verification. A provider does not become the device identity or authorization authority.

### 2.4 Explicit trust and authorization

Discovery, identity verification, pairing, authentication and authorization are separate operations.

Pairing establishes a device relationship. It does not grant unrestricted resource access.

Every remote capability must be evaluated by the receiving device. Permissions are scoped to the device, resource, operation and applicable limits. Grants can expire and be revoked.

### 2.5 Secure interoperability

Byngonet uses versioned protocol schemas, authenticated sessions and reviewed cryptographic implementations.

Compatible implementations and third-party providers do not automatically become trusted. Extensions cannot weaken mandatory security or bypass authorization.

### 2.6 User and administrator control

Users control their own device relationships and preferences. System administrators have separate administrative authority and do not automatically gain access to private user data.

Network discovery, resource sharing, relay participation and mesh gateway roles remain configurable.

## 3. Core Service Architecture

Byngonet is designed as a central Rust system daemon. Its internal responsibilities are separated into coordinated services.

### Identity Manager

Maintains persistent cryptographic device identity independently of hostname, IP address, MAC address or display name.

Private identity keys remain on the device and use protected OS key storage where available.

### Pairing Manager

Manages authenticated device relationships, user-specific pairing records, labels, preferences, revocation and recovery workflows.

Pairing supports QR-based and short-lived manual-code methods with authenticated, replay-resistant confirmation.

Device identity is device-wide. Pairing relationships and user preferences are isolated by OS user unless explicitly shared.

### Discovery Service

Defines coordination for temporary local discovery and planned optional remote rendezvous.

Local discovery can use supported adapters such as BLE or Wi-Fi Direct. Remote discovery is designed to support replaceable rendezvous providers without creating a public searchable device directory; implementation remains subject to verification.

### Connection Manager

Negotiates and manages connection paths, sessions, reconnection and lifecycle.

Direct communication is preferred when available. Encrypted relay fallback is planned and remains unimplemented.

Persistent connections are an intended capability for explicitly configured trusted devices; implementation and verification remain pending. Reconnection must require authentication and bounded retry behavior.

### Transport Manager

Provides authenticated, encrypted and integrity-protected message transport.

The protocol uses versioned schemas, bounded framing, strict validation and replay protection. CBOR is the primary serialization format.

### Mesh Manager

The planned Mesh Manager is intended to coordinate authenticated peer connections, reachability, path selection, reconnection and multi-device coordination.

Mesh participation, gateway behavior and relay participation require explicit configuration. These capabilities remain subject to protocol, security and resource-policy design and implementation. Mesh roles do not confer authority over another device.

### Remote Resource Manager

Coordinates remote-resource discovery, availability, requests, reservations, allocation and release.

Resource categories include compute, memory, storage, hardware and specialized services.

The receiving device evaluates every request and enforces its own resource permissions and limits.

### Transfer Manager

Handles transfer manifests, chunking, integrity verification, resumption, cancellation and bounded resource usage.

Incomplete or unverified transfers must not appear as completed files. Path validation and safe temporary storage are required.

### Synchronization Transport

Transports authenticated synchronization records between devices.

Records carry operation identity, origin device, sequence information, parent/version references, content hashes and causal metadata.

SorabbyngoFS owns filesystem consistency and conflict handling. Byngonet transports the records and does not replace filesystem semantics.

### Authorization Integration

Integrates with receiving-device OS authorization services and AION governance for AI-initiated operations.

Byngonet transports requests; it does not independently grant permissions.

### Event and Observability Service

Exposes structured operational events, health information, connection and transfer state, synchronization status and relevant security events.

Sentinel owns continuous security monitoring, correlation and response coordination. The Fixer remains a separate user-authorized diagnostic and recovery tool.

## 4. Identity, Pairing and Recovery

Every device has a persistent cryptographic identity.

Identity credentials must support secure generation, protected storage, authenticated rotation and revocation.

Pairing supports:

- QR-based pairing with a high-entropy, one-time secret.
- Short-lived manual pairing codes using a suitable PAKE protocol.
- Mutual authentication and matching confirmation.
- Explicit approval by both users.
- Session-bound credential establishment.
- Replay protection and revocation.

A manual pairing code is not used directly as an encryption key.

Trust states distinguish unknown, discovered, pairing, paired and revoked devices.

Recovery supports another authorized device or an offline user-held recovery phrase. The phrase is generated with sufficient entropy and a checksum, displayed during setup and stored offline by the user.

The recovery phrase authorizes establishment of a replacement identity; it does not copy or recover a compromised private key. It is never transmitted to rendezvous or relay providers, and is excluded from ordinary backups and logs. Revoked-device records must remain effective across backup restoration and reconnection. Use of the phrase requires local system-level authorization. An ordinary per-user recovery operation must not silently replace the device-wide identity.

## 5. Connectivity and Mesh

The architecture defines direct local and remote connections, optional rendezvous and encrypted relay fallback. Relay implementation remains pending.

A future relay implementation must forward encrypted traffic without decrypting sessions, impersonating devices or granting capabilities.

Users and administrators can configure relay providers, limits and participation policies. Provider replacement must not change device identity or existing trust relationships.

Connection loss and recovery must preserve security:

- Reauthenticate after reconnection.
- Never silently establish new trust.
- Use bounded retries and backoff.
- Respect revocation immediately.
- Expose connection and path status.
- Recover interrupted operations safely.

The architecture defines an optional decentralized peer mesh. Participation, gateway roles and relay behavior require explicit configuration; they do not create mandatory central authorities. Mesh implementation remains pending.

## 6. Remote Resources and Transfer

Byngonet coordinates explicitly exposed remote capabilities.

Examples include:

- `storage.read`
- `storage.write`
- `hardware.sensor.read`
- `compute.task.request`
- `network.gateway`
- `sync.exchange`

A `compute.task.request` grant permits requests only for predefined, supported task types exposed through an approved task interface on the receiving device. The receiving device validates each request, applies its own authorization and resource limits, and may reject it. This capability does not permit arbitrary executable payloads, arbitrary commands, unrestricted remote code execution or executable-agent migration. Local AI and agent execution remains under AION.

Each capability grant is scoped to its target device, resource, operation, expiry and applicable limits.

Sensitive operations require explicit approval. Narrow, configurable automatic grants may be used where appropriate.

Remote resources are not exposed as fake local kernel devices. Local hardware remains under HAL, remote storage under SorabbyngoFS, and AI or agent execution under AION.

Transfers use bounded chunks, manifests, integrity verification and safe resumption. They must protect against malformed data, path traversal, unexpected overwrites and resource exhaustion.

## 7. Synchronization and Storage Boundaries

Byngonet provides authenticated synchronization transport, not filesystem ownership.

SorabbyngoFS owns filesystem semantics, consistency and conflict resolution. Byngonet transports change records between authenticated devices.

Synchronization must account for:

- Unique operation identifiers.
- Origin device identity and per-device sequence numbers.
- Parent/version references and causal metadata.
- Content integrity hashes.
- Idempotent delivery and acknowledgements.
- Offline queues and reconnection.
- Revoked-device handling.
- Crash and restart recovery.
- Configurable conflict policies.

Timestamps alone are not sufficient to establish causal ordering. Preserve-both behavior is the safe fallback when conflicts cannot be resolved without risking data loss.

ObjectSpace owns persistent object identity, relationships and workspace context and integrates with Vanta. Byngonet can transport authorized exchange messages without taking ownership of that data.

## 8. Local IPC and Developer Interfaces

Unix Domain Sockets are the primary local IPC mechanism.

Local IPC uses OS process credentials, socket permissions and service-side authorization. Local IPC and remote network communication use separate schemas and trust boundaries, even though both use CBOR.

The service exposes distinct system, application and administrative interfaces.

Rust SDKs support Sorabbyngo OS components. Application APIs remain capability-controlled and do not expose private keys, session secrets, unrestricted sockets or unrestricted remote execution.

Management interfaces share the same daemon and authorization model:

- **GUI:** everyday device, pairing, permission and connection management.
- **TUI:** keyboard-driven management, including SSH and headless environments.
- **CLI:** scripting, administration and diagnostics, with structured JSON output and human-readable output.

The daemon remains fully usable without a graphical desktop.

## 9. Relationship with Other Sorabbyngo OS Components

### AION

AION owns AI reasoning, planning, orchestration and policy governance.

AI-initiated operations are governed through AION. Byngonet provides authenticated device communication and transports authorized requests.

AION does not bypass the receiving device's local authorization enforcement.

### HAL

HAL provides local hardware abstraction, sensor bridging and device events.

Byngonet communicates with remote devices and coordinates explicitly exposed remote resources. It does not replace local hardware drivers or HAL.

### SorabbyngoFS

SorabbyngoFS owns filesystem semantics, local and remote storage access, synchronization consistency and conflict handling.

Byngonet supplies authenticated device connectivity and synchronization transport.

### Sentinel

Sentinel owns continuous security monitoring and correlation of host and runtime security events.

Byngonet emits structured events for relevant authentication failures, pairing anomalies, revoked-device attempts, suspicious transfers and connection behavior.

Sentinel monitoring does not itself authorize repair actions.

### The Fixer

The Fixer is the non-AI, user-controlled diagnostic and recovery component.

Chameha or another authorized assistant may request its assistance, but scan and repair actions require user authorization and applicable policy approval.

The Fixer is not a continuous monitoring daemon and does not autonomously modify the operating system.

### Chameha

Chameha provides the conversational interface through which users may request device-related actions.

AION coordinates AI reasoning and authorization. Byngonet supplies the device communication layer.

### Vanta and ObjectSpace

Vanta provides the spatial computing environment and integrates with ObjectSpace.

ObjectSpace owns persistent object identity, relationships and workspace context. Byngonet can transport authorized context and synchronization messages without replacing either component.

## 10. Security Model

Byngonet follows strict default-deny resource access.

Its security requirements include:

- Persistent cryptographic device identity.
- Mutual authentication and authenticated encryption.
- Secure key storage and authenticated rotation.
- Replay and tampering protection.
- Explicit, scoped and revocable capability grants.
- Receiving-device authorization as the final resource-access authority.
- Strict protocol and schema validation.
- No security downgrade during version negotiation.
- Bounded message, transfer, connection and resource limits.
- Safe handling of malformed messages and untrusted discovery results.
- No unrestricted remote shell or arbitrary code execution.
- No homemade cryptographic algorithms or insecure fallback.

Security events are reported through defined interfaces to Sentinel. Private keys, recovery phrases, session secrets and private payloads must never be exposed in ordinary logs.

## 11. Deployment and Lifecycle

The planned distribution model is a native Rust Sorabbyngo OS component delivered as a signed, versioned RPM through the OS package manager.

The deployment target is installation by default across desktop, laptop, server, minimal and headless editions.

The daemon is designed to start at boot and remain available. First-boot initialization establishes:

- Persistent device identity.
- Protected key storage.
- Local SQLite state database.
- Local IPC.
- Health monitoring.
- Recovery phrase setup.

Network discovery, advertising and remote-resource sharing remain disabled until configured.

Core operation does not require internet access. Offline installation and updates through locally supplied signed packages are supported by the OS package manager.

Byngonet does not provide an independent package manager. Updates, package installation and system rollback belong to Sorabbyngo OS.

Schema migrations must be transactional and protect identity, pairing and revocation state. Uninstallation must not silently erase user data; preservation or erasure must be an explicit choice.

## 12. Implementation and Migration Direction

Sorabbyngo-owned Byngonet components must be developed and maintained in Rust.

The existing Python implementation and incomplete Rust prototypes are architectural references, not verified production implementations.

Implementation must include:

- Protocol and schema validation tests.
- Cryptographic and identity verification tests.
- Pairing, revocation and recovery tests.
- Authorization and capability-scope tests.
- Replay and malformed-message tests.
- Discovery privacy tests.
- Direct, relay and reconnection tests.
- Mesh and remote-resource tests.
- Transfer integrity and interruption tests.
- Synchronization and conflict-recovery tests.
- Multi-user isolation tests.
- IPC and management-interface tests.
- Lifecycle, upgrade and rollback tests.

The Superdevice implementation is not copied wholesale. Its useful device-coordination responsibilities are consolidated into Byngonet and rebuilt according to the approved architecture.

## 13. Migration Status

- [x] Byngonet established as the device communication and coordination destination.
- [x] Superdevice responsibilities assigned to Byngonet.
- [x] Privacy-first discovery and explicit trust boundaries established.
- [x] Device identity, pairing and authorization separated.
- [x] AION governance and receiving-device authorization boundaries established.
- [x] Overview and system architecture documentation consolidated.
- [ ] Superdevice implementation review and migration.
- [ ] Existing Python and Rust implementation review.
- [ ] Rust service and protocol implementation.
- [ ] Identity, pairing, recovery and revocation verification.
- [ ] Connectivity, mesh and relay implementation.
- [ ] Remote-resource and transfer implementation.
- [ ] Synchronization and recovery implementation.
- [ ] IPC, SDK and management interfaces.
- [ ] Security, lifecycle and cross-device integration testing.
- [ ] Source repository retirement review.

**Current status:** Architecture and documentation consolidation. The existing implementations have not yet been fully migrated or verified. The approved architecture does not imply that the corresponding functionality is already implemented.

## 14. Development Principles

Byngonet must remain secure, privacy-preserving, offline-capable, interoperable and independently manageable.

Its core security and authorization boundaries must remain consistent across Sorabbyngo OS editions. Optional providers and extensions must not create vendor lock-in or weaken mandatory security.

The system connects authorized devices while preserving the independence, privacy and resource ownership of each device.

**Connect deliberately. Authenticate mutually. Communicate securely.**
