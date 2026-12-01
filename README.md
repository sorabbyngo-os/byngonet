# Byngonet

**Secure Device Communication and Coordination for Sorabbyngo OS**

Byngonet provides secure communication, device association and coordination between independently operating Sorabbyngo OS devices.

It allows authorized devices to exchange information and access explicitly permitted remote capabilities without turning multiple devices into one uncontrolled distributed machine.

Byngonet transports and coordinates information. It does not own AI reasoning, system policy or operating-system authorization.

## Responsibilities

- Device identity and association.
- User-initiated device discovery.
- Mutual device verification and secure pairing.
- Encrypted device-to-device communication.
- Authenticated message transport.
- Capability coordination between authorized devices.
- Remote operation interfaces.
- Context and state exchange.
- Connection lifecycle and session management.
- Network and connection quality awareness.
- Resilient communication and bounded offline message handling.

## Architecture

Byngonet is organized around the following responsibilities.

### 1. Device Identity

Establish and maintain cryptographically verifiable device identities.

Device identity must be independent of a hostname, IP address, process name or user-supplied display name.

Identity credentials require secure generation, storage, rotation and revocation.

### 2. Device Discovery

Discovery is user-initiated and privacy-first.

- Devices do not continuously advertise their presence.
- Devices do not continuously scan for other devices.
- Discovery starts when the user explicitly requests device connection.
- Discoverability is temporary and expires.
- Discovery should disclose only the minimum information necessary.
- Discovery does not automatically establish trust or grant permissions.

### 3. Pairing and Trust

Devices must establish mutual identity and explicit association before exchanging protected information.

Pairing must support:

- Mutual authentication.
- User confirmation where required.
- Secure credential establishment.
- Scoped permissions.
- Revocation and re-pairing.
- Protection against replay and impersonation.

Discovery, identity verification, pairing and authorization are separate operations. Finding a device does not make it trusted.

### 4. Secure Communication

Byngonet owns the communication and transport layer between associated devices.

The design must provide:

- Authenticated and encrypted communication.
- Message integrity.
- Replay protection.
- Session lifecycle management.
- Bounded message sizes and queues.
- Connection timeouts and recovery.
- Versioned protocol envelopes.
- Explicit handling of untrusted or malformed messages.

Cryptographic algorithms must use reviewed implementations and secure key management. Unsupported algorithms and insecure fallback mechanisms must not silently reduce security.

### 5. Capability Coordination

Byngonet transports requests involving capabilities exposed by associated devices.

A device must explicitly expose a capability before another device can request it.

Capability discovery and transport do not grant permission to use that capability. Authorization, scope and revocation must be enforced through the appropriate policy and device interfaces.

### 6. Remote Operation Interfaces

Byngonet provides communication interfaces for authorized remote operations.

It does not independently decide which remote operations are permitted.

Requests must carry authenticated device identity, operation context, authorization evidence and correlation information as required by the protocol.

Remote execution must never become unrestricted command execution on another device.

### 7. Context and State Exchange

Byngonet provides secure transport for relevant device state and context.

It does not become the permanent owner of user memory, object storage or filesystem data.

Data ownership remains with the relevant system component, including ObjectSpace and SorabbyngoFS.

### 8. Offline Communication

Offline support may use bounded queues and synchronization mechanisms.

The design must account for:

- Duplicate delivery.
- Message ordering.
- Expiration.
- Conflict handling.
- Reconnection.
- Authentication after reconnect.
- Durable storage where required.

An offline message must not bypass authorization when eventually delivered.

## Repository Consolidation

Byngonet is the destination for useful device-coordination responsibilities previously developed in the Sorabbyngo Superdevice repository.

| Source repository | Capabilities | Byngonet destination |
|---|---|---|
| Sorabbyngo Superdevice | Device coordination, device identity, remote capabilities, context and state exchange | Device Coordination and Remote Communication |

The Superdevice implementation is not being copied wholesale. Its useful architectural concepts will be reviewed and rebuilt within Byngonet's defined responsibilities.

### Migration principles

- Sorabbyngo-owned Byngonet components are developed and maintained in Rust.
- Existing Python and incomplete Rust prototypes are architectural references, not production implementations.
- Cryptographic fallbacks and unverified trust mechanisms must not be carried forward.
- Device discovery must remain user-initiated and privacy-preserving.
- Pairing and authorization must remain separate from discovery.
- Remote operations must be explicitly scoped and authorized.
- Devices remain independently manageable and independently secure.
- Network communication must not grant unrestricted host access.

## Relationship with Other Components

### AION

AION owns AI reasoning, orchestration, policy governance, capability evaluation and authorization.

Byngonet provides communication between devices and transports authorized requests. It does not become an AI reasoning engine or policy authority.

### HAL

HAL provides local hardware abstraction and hardware observations.

Byngonet communicates with authorized remote devices; it does not replace local hardware drivers or HAL.

### SorabbyngoFS

SorabbyngoFS provides unified storage access across local storage and authorized remote devices.

Byngonet provides the secure device communication on which remote storage access may depend. It does not own filesystem semantics or persistent storage.

### ObjectSpace

ObjectSpace owns persistent object identity, relationships and workspace context.

Byngonet can transport authorized synchronization and context-exchange messages without replacing ObjectSpace.

### Sentinel

Sentinel monitors host and runtime security and correlates security events.

Byngonet may expose relevant device-connection and communication security events through defined interfaces.

### Chameha

Chameha provides the conversational interface through which users may request device-related actions.

AION coordinates and authorizes the relevant operations; Byngonet provides the communication layer.

## Security Principles

- No continuous presence broadcasting by default.
- No continuous background discovery by default.
- No automatic trust based on discovery.
- Mutual device authentication.
- Explicit, scoped and revocable permissions.
- Secure key management and authenticated encryption.
- Replay-resistant protocol design.
- Bounded network and message-processing resources.
- No unrestricted remote command execution.
- No insecure cryptographic fallback.
- Clear separation of transport, identity, authorization and execution.

## Implementation Direction

The existing repository contains an earlier Python implementation and an incomplete Rust implementation.

These are not considered a completed secure device-communication system.

The Rust implementation will be designed around clearly separated components:

- Device identity and credential management.
- Discovery and pairing.
- Secure transport.
- Protocol and message validation.
- Device association and session management.
- Capability coordination.
- Remote operation interfaces.
- Context and state exchange.
- Offline synchronization.
- Security event integration.

Implementation must include protocol tests, cryptographic verification tests, authorization tests, replay tests, malformed-message tests and connection lifecycle tests.

## Migration Status

- [x] Byngonet identified as the device communication destination.
- [x] Sorabbyngo Superdevice responsibilities assigned to Byngonet.
- [x] Privacy-first, user-initiated discovery established.
- [x] Device identity, pairing and authorization separated.
- [x] AION identified as the policy and authorization authority.
- [ ] Superdevice implementation review and migration.
- [ ] Rust protocol and transport implementation.
- [ ] Device identity and pairing verification.
- [ ] Capability and remote-operation authorization.
- [ ] Offline synchronization and recovery testing.
- [ ] Cross-device integration verification.
- [ ] Source repository retirement review.

**Current status:** Architecture and documentation consolidation. The existing implementations have not yet been fully migrated or verified.

## Development Principles

Byngonet must remain secure, privacy-preserving, interoperable and independently manageable.

Its purpose is to connect authorized devices without compromising their independence or transferring control of one device to another.

**Connect deliberately. Authenticate mutually. Communicate securely.**
