# Byngonet Security Model

## 1. Purpose

Byngonet security protects device identity, Owner Authority, device
membership, pairing relationships, communication sessions, remote
resource requests, transferred data, synchronization and filesystem
operations.

Security is enforced across separate and independently verifiable
layers. Discovery, device identity, Owner Authority, membership,
pairing, session authentication, capability validation and resource
authorization are distinct operations. None may be treated as a
substitute for another.

The receiving device retains authority over its identity, resources,
data, hardware, computing capacity and local security decisions.

This document defines intended security architecture and
requirements. It does not claim that the described mechanisms are
already implemented.

## 2. Security Architecture and Process Ownership

Byngonet consists of eight independent Rust processes. Security
responsibilities are distributed across these processes without
collapsing their runtime boundaries.

### 2.1 byngonet-security

Primary security authority for Byngonet identity and relationship
security.

Responsibilities:

- Cryptographic device identity lifecycle.
- Owner Authority representation and verification.
- Device enrollment and membership.
- Pairing and relationship credentials.
- Authentication and trust-state validation.
- Cryptographic capability credential issuance, validation and
  revocation after authorization by the authority responsible for
  the resource or operation.
- Security-critical key and credential management.
- Membership-version and revocation-state management.
- Security audit records and signed security events.

The security process provides the cryptographic mechanisms for
issuing and validating capability credentials. It does not decide
whether access to another service's resources should be granted.
That permission decision belongs to the authority responsible for
the resource or operation.

Resource owners retain authority over their own resources.

### 2.2 byngonet-core

Coordinates security-dependent operations and requests.

Responsibilities:

- Requesting identity and membership verification.
- Coordinating remote resource requests.
- Tracking operation and authorization state.
- Enforcing service-interface boundaries.
- Passing authenticated context to the appropriate process.
- Preventing coordination state from being mistaken for permission.

Core coordination does not override security decisions or resource
owner authorization.

### 2.3 byngonet-network

Owns discovery, rendezvous and network connection security
integration.

Responsibilities:

- Privacy-preserving discovery.
- Temporary discovery identifiers.
- Authenticated transport establishment.
- Connection and peer-session lifecycle.
- QUIC and authenticated TCP/TLS transport integration.
- Direct and relay connection management.

Discovery results, network addresses and transport connectivity
must never be treated as proof of identity or authorization.

### 2.4 byngonet-transfer

Owns secure transfer and durable delivery.

Responsibilities:

- Authenticated transfer sessions.
- Protected data transfer.
- Integrity verification.
- Durable delivery state.
- Acknowledgements, retries and deduplication.
- Revalidation of authorization before protected operations.

A successfully received payload does not automatically authorize
its execution, application or access.

### 2.5 byngonet-sync

Owns security-aware synchronization.

Responsibilities:

- Authorized workspace synchronization.
- Change and version tracking.
- Causal reconciliation.
- Conflict handling.
- Revalidation of synchronization permissions.
- Safe handling of queued changes and revocation.

Synchronization must not bypass the receiving data owner's
authorization requirements.

### 2.6 byngonet-storage

Owns secure persistence and recovery support for Byngonet state.

Responsibilities:

- Durable security-critical metadata.
- Integrity verification.
- Protected operation history.
- Membership and revocation state persistence.
- Recovery data management.
- Replication and restoration controls.

Stored or replicated data does not itself grant permission to
browse, decrypt, modify or execute that data.

### 2.7 byngonet-fs-broker

Owns scoped local filesystem access.

Responsibilities:

- Enforcing approved filesystem scopes.
- Validating filesystem operation requests.
- Applying local user and system permissions.
- Preventing remote requests from bypassing local filesystem
  authorization.
- Restricting operations to explicitly authorized resources.

Remote device membership or a valid network session does not grant
unrestricted access to local files.

### 2.8 byngonet-supervisor

Owns process lifecycle coordination and health supervision.

Responsibilities:

- Starting and supervising Byngonet processes.
- Managing process dependencies and readiness.
- Reporting process failures and recovery events.
- Coordinating controlled restarts.

The supervisor is not an identity authority, membership authority,
capability issuer or resource authorization authority.

A process failure must not automatically terminate healthy
independent processes. Security-critical state must remain durable
and protected during recovery.

## 3. Device Identity

### 3.1 Persistent device identity

Each device has a persistent, geographically classified NodeId.

The NodeId contains:
- A mandatory uppercase two-letter continent marker.
- An optional uppercase ISO 3166-1 alpha-2 country marker.
- An independent 256-bit cryptographically random component.

The continent marker is the primary regional classification.
The country marker may be omitted or changed through authorized
configuration. The continent is determined using the canonical
country-to-continent mapping.

A country change within the same continent changes only the
country marker. The random component remains unchanged.

A continent change requires an entirely new NodeId and a newly
generated random component.

Timeline information is not part of NodeId and does not determine
identity continuity.

The random component must use an operating-system-approved
cryptographically secure random source.

NodeId is an internal identity reference. It is not secret and
does not independently prove cryptographic identity, physical
location, membership or authorization.

NodeId must remain independent of hostname, IP address, MAC
address, hardware serial number, operating-system machine ID and
user-facing device name.

### 3.2 Cryptographic keys

Each device must maintain independent cryptographic key material
for the operations required by its identity and communication
protocols.

Private keys must be protected by appropriate local key-storage
facilities. Hardware-backed protection should be used where
available.

Private keys must not be exposed through:

- Discovery announcements.
- Public device identifiers.
- Ordinary application interfaces.
- Logs or diagnostic output.
- Remote protocol payloads.
- Untrusted rendezvous or relay services.

Key generation, storage, rotation, derivation and destruction
require dedicated cryptographic specifications.

### 3.3 Public identity and pseudonyms

Public-facing discovery and connection mechanisms must use
temporary, rotating pseudonyms where an identifier is required.

They must not continuously advertise:

- Permanent internal device identifiers.
- Long-term public keys.
- Private keys.
- Permanent network addresses.
- Unnecessary capability or resource information.

A public pseudonym is a discovery or correlation aid, not an
authentication credential.

### 3.4 Proof of identity

A claimed NodeId, display name, network address or public key
alone does not prove device identity.

The device must provide a verifiable signed identity statement
binding its current NodeId to its public key and the applicable
identity-statement format version and context.

Authentication must verify the identity statement and establish
proof of possession of the corresponding private key.

A regional marker is not proof of physical location. Installation
country selection may provide installation-time regional context,
but it must not independently grant ongoing authentication,
membership or authorization.

Authentication must also validate the associated membership,
revocation and relationship state.

## 4. Owner Authority

Owner Authority represents the authority responsible for approving
device enrollment and controlling the owner's Byngonet device
membership.

Owner Authority is distinct from:

- Device identity.
- Device private keys.
- Device membership credentials.
- Pairing relationships.
- Authenticated sessions.
- Resource capabilities.

Possession of a device identity does not automatically confer
Owner Authority.

### 4.1 Authority establishment

The architecture must define a secure process for establishing
Owner Authority and protecting its credentials.

Authority establishment must require explicit owner-controlled
approval and must not be inferred from device proximity, network
access, account naming or discovery.

### 4.2 Enrollment approval

Adding a new device requires explicit approval from the applicable
Owner Authority.

There must be no automatic enrollment based solely on:

- Discovery.
- Bluetooth proximity.
- Shared network access.
- Knowledge of a device name.
- Possession of a temporary discovery identifier.
- A request from an already enrolled device without the required
  owner authorization.

### 4.3 Authority recovery

Owner Authority recovery must be separately specified and
protected.

Recovery must restore the owner's authority without silently
restoring the private keys of a lost or replaced device.

Recovery must not create an automatic authorization path for
unapproved devices.

An offline recovery mechanism cannot know about revocations that
occurred after its last authenticated state. It must reconcile
membership and revocation state with an authenticated authority
source before treating recovered membership as current.

## 5. Membership and Enrollment

Membership records represent an owner's approved relationship with
a device.

Membership is not equivalent to device identity or resource
authorization.

### 5.1 Enrollment lifecycle

The enrollment process must include:

1. Explicit enrollment initiation.
2. Verification of the approving Owner Authority.
3. Cryptographic authentication of the enrolling device.
4. Explicit owner approval.
5. Creation of a membership record.
6. Secure delivery and storage of membership credentials.
7. Confirmation of the resulting membership state.

Failed, incomplete or interrupted enrollment must not create an
active trusted membership.

### 5.2 Membership records

Membership credentials must be authenticated and versioned.

The membership model must support:

- Membership identifier.
- Owner or authority association.
- Device identity association.
- Membership version.
- Creation and update state.
- Applicable scope.
- Expiration where configured.
- Revocation state.
- Issuer and verification context.

Exact credential formats remain subject to a dedicated protocol
specification.

### 5.3 Membership validation

Membership must be validated during authentication and whenever
security-sensitive operations require current membership state.

A previously valid membership must not be assumed to remain valid
after revocation, replacement, expiration or an authority change.

### 5.4 Revocation

Revocation must be authenticated, versioned and persistent.

Revocation state must be monotonic: an older membership or
revocation record must not silently restore previously revoked
authority.

Connected devices must receive and apply authenticated revocation
updates.

Offline devices must reconcile their state before treating
potentially stale membership as current.

## 6. Pairing and Device Relationships

Pairing establishes a cryptographically authenticated relationship
between devices.

Pairing does not automatically grant access to every resource,
workspace, filesystem or service on either device.

The pairing lifecycle must support:

- Explicit pairing initiation and confirmation.
- Mutual device authentication.
- Membership validation.
- Secure establishment and storage of relationship material.
- Relationship ownership and scope.
- Relationship expiration where configured.
- Revocation and removal.
- Key rotation.
- Recovery and replacement handling.
- Failure and interruption handling.

Discovery does not establish pairing.

A paired device must still authenticate each session and obtain
the authorization required for each protected resource operation.

Proximity, shared network access and successful pairing must not
be interpreted as unrestricted trust.

## 7. Authenticated Sessions

Communication sessions must be established between authenticated
devices.

Session establishment must validate:

- Peer identity and proof of private-key possession.
- Current membership and revocation state.
- Applicable device relationship.
- Protocol version and supported features.
- Fresh session-key establishment.
- Session identifiers and sequence handling.
- Expiration, timeout and closure.
- Reconnection and recovery requirements.
- Protection against replay and downgrade attacks.

Session keys must be independent of public discovery identifiers
and protected identity material.

A reconnect must establish a fresh authenticated session and
revalidate the applicable relationship and authorization state.
A previous successful session must not be treated as permanent
authorization.

Cryptographic operations and key derivation must use established,
reviewed cryptographic libraries. Homemade cryptographic
algorithms and insecure fallback mechanisms are prohibited.

## 8. Secure Transport

### 8.1 IP transports

IP-based communication must use authenticated encryption.

The intended transport requirements are:

- QUIC as the primary IP transport, using its integrated TLS 1.3
  handshake for transport security.
- Authenticated TCP with TLS 1.3 as fallback where QUIC is
  unavailable.
- No plaintext fallback.
- No silent downgrade to weaker security.
- Fresh session authentication after reconnection.

Exact library choices, cryptographic profiles and negotiation
requirements require dedicated specifications and review.

### 8.2 Bluetooth and local connectivity

Bluetooth and BLE may support discovery, bootstrap and suitable
nearby communication.

Wi-Fi Direct may provide a direct local IP path.

The security of an underlying Bluetooth or Wi-Fi Direct link does
not replace Byngonet identity verification, membership validation,
session authentication or resource authorization.

Bluetooth proximity does not establish trust.

### 8.3 Relay security

A relay may forward protected traffic when direct communication
is unavailable or unsuitable.

A relay provider must not:

- Impersonate either endpoint.
- Approve device enrollment.
- Grant membership.
- Issue resource permissions.
- Decrypt protected application data.
- Modify protected messages without detection.

End-to-end security remains controlled by the participating
devices.

Relay selection, metadata exposure, retention and failure
behavior require separate specification.

## 9. Capability-Based Authorization

Capabilities represent narrowly scoped permission to perform
specific operations on a defined resource.

A capability is not a universal device-trust credential and must
not replace the receiving resource owner's authorization.

### 9.1 Capability scope

Where capabilities are used, they must be bound to the relevant:

- Issuer.
- Subject or requesting device.
- Target service.
- Permitted operation or operation set.
- Specific resource or resource scope.
- Expiration.
- Membership version.
- Applicable session or security context.
- Revocation state.

The capability must grant no more authority than explicitly
specified.

### 9.2 Issuance and validation

The authority responsible for a resource or operation decides
whether the requested permission may be granted. For a local
resource, this decision belongs to the receiving resource-owning
device or service.

After that authorization decision, `byngonet-security` provides
the cryptographic capability-credential issuance mechanism and
ensures that the resulting credential represents only the
authorized scope. It does not independently approve access to
resources owned by another device or service.

A device must not issue capabilities for another device's or
service's resources without explicit authorization from the
authority responsible for those resources. Any delegated issuance
responsibility must be explicitly defined and bounded.

Validation must verify authenticity, issuer authority, subject,
service, operation, resource, expiration, membership version and
revocation state.

### 9.3 Delegation

Delegation must not be assumed to exist.

Any future delegation mechanism must be explicit, limited in
scope, bounded by the original authority and independently
verifiable.

A delegated capability must not grant broader permissions than
its issuer possesses.

### 9.4 Revocation and expiration

Capabilities must support expiration and revocation.

Revocation must invalidate affected capabilities according to
the applicable version and authority rules.

A stale capability must not regain validity because a device
reconnects or an offline operation is retried.

## 10. Resource Authorization

Authentication establishes which device participates in a
session. Membership establishes an approved device relationship.
Neither grants unrestricted resource access.

Every remote resource request must be evaluated by the receiving
device and the OS service that owns the resource.

Authorization must consider:

- Requesting device identity.
- Authenticated session.
- Current membership and revocation state.
- Applicable device relationship.
- Requesting user or system principal.
- Specific resource.
- Requested operation.
- Valid capability where required.
- Local security policy.
- Resource availability and limits.
- Required user or administrator approval.
- Expiration and revocation.
- Current resource state.

The receiving resource-owning service retains final authorization
authority.

AION policy governance does not override this enforcement
boundary. Byngonet coordination, pairing, membership and
capability validation do not independently grant access to
resources owned by another service.

### 10.1 Remote resource coordination

The Remote Resource Manager in `byngonet-core` may coordinate
resource discovery, availability, reservations, allocation
requests and release operations.

Coordination is not authorization.

The receiving device must independently validate each request
and enforce its local resource policy.

A reservation is not a permanent permission grant. Authorization
must be checked when the protected operation is accepted and
performed.

## 11. Offline Delivery and Authorization

Byngonet supports durable delivery where configured, including
operation requests and synchronization data that may arrive after
the sender or receiver has been offline.

Offline delivery must not preserve stale authorization indefinitely.

### 11.1 Delivery guarantees

The delivery model uses at-least-once delivery with idempotent
processing.

It must use:

- Unique operation identifiers.
- Authenticated sender context.
- Durable sender outbox state.
- Protected store-and-forward data.
- Receiver-side duplicate detection.
- Acknowledgements.
- Bounded retries and expiry.
- Explicit delivery and execution states.

Exactly-once execution must not be promised.

### 11.2 Reauthorization

A queued operation must be revalidated when received and again
when execution requires authorization.

Revalidation must consider:

- Current device membership.
- Revocation state.
- Capability expiration and revocation.
- Current resource ownership.
- Current local policy.
- User approval requirements.
- Operation validity and expiry.

A request that was authorized when queued may be rejected when
it arrives if the relevant authority or permission has changed.

Receipt of a message is not approval to execute it.

### 11.3 Offline limitations

An offline device cannot know about revocations or policy changes
that it has not received.

The architecture must define how stale authority is handled,
which operations may be deferred and which operations must fail
closed until authenticated reconciliation is possible.

Security-sensitive operations must not silently rely on stale
membership or capability state.

## 12. Local IPC Security

Local Byngonet communication uses Unix Domain Sockets with
bounded, length-prefixed Protobuf messages.

Local IPC schemas are separate contracts from remote device
protocol schemas, even where both use Protobuf serialization.

### 12.1 Client authentication

Local clients must be authenticated using OS process credentials
and restrictive socket permissions.

The receiving Byngonet process must validate the peer identity
and permitted operation scope.

Authentication must not rely solely on a client-supplied process
name, executable path or claimed user identity.

### 12.2 Service authorization

Each process must enforce authorization for the operations it
owns.

Local API access must be restricted by:

- OS user and process identity.
- Service ownership.
- Operation scope.
- Resource scope.
- Applicable user or system policy.
- Required approval.

A client authorized to invoke one Byngonet operation must not
automatically receive access to other process interfaces.

### 12.3 IPC message safety

IPC processing must enforce:

- Bounded message lengths.
- Strict schema validation.
- Input validation.
- Request and response correlation.
- Timeouts.
- Concurrency limits.
- Safe handling of malformed or unsupported messages.
- Peer disconnect and process failure handling.

IPC access does not grant unrestricted kernel access or
unrestricted filesystem access.

## 13. Filesystem Security

`byngonet-fs-broker` enforces scoped local filesystem access for
authorized remote file operations.

Local filesystems remain native and independently selectable.
Byngonet does not replace their native permission models.

Filesystem authorization must consider:

- Local user identity.
- Approved folder or resource scope.
- Requested operation.
- Existing OS filesystem permissions.
- Resource ownership.
- Applicable capability and membership state.
- User approval requirements.
- File and directory type.
- Path traversal and symlink risks.
- Operation limits and available storage.

Remote requests must not bypass local filesystem permissions.

The Filesystem Broker must prevent unauthorized access outside
the approved scope and must validate paths and filesystem
operations at the point of use.

Remote file access and synchronization must not create an
unrestricted remote shell, arbitrary executable upload or
unrestricted local code execution path.

## 14. Cryptographic Integrity and Replay Protection

Remote communication must protect confidentiality, integrity and
authenticity using established authenticated cryptographic
mechanisms.

Security protection must cover the relevant protocol envelope,
including:

- Sender and recipient context.
- Message type.
- Protocol version.
- Session context.
- Sequence or freshness information.
- Operation identifier.
- Payload integrity.

Implementations must reject malformed, unauthenticated,
incorrectly sequenced or invalidly authenticated messages.

Replay protection must distinguish malicious replay of protocol
messages from legitimate synchronization retries and durable
delivery retries.

Durable operations must use stable identifiers and idempotent
processing to prevent duplicate effects.

Cryptographic algorithms, parameters, key derivation, key
rotation, certificate or credential formats and key destruction
procedures require dedicated specifications and security review.

## 15. Storage, Audit and Security Events

Security-critical state must be stored durably and protected
against unauthorized modification.

This includes applicable:

- Device identity metadata.
- Owner Authority state.
- Membership records and versions.
- Revocation records.
- Key references and lifecycle metadata.
- Capability state.
- Security-sensitive operation history.
- Recovery metadata.

Private keys and sensitive credentials must not be written to
ordinary logs or exposed through diagnostic interfaces.

Security events must be structured, integrity-protected where
required and suitable for authorized monitoring.

Events may include:

- Enrollment attempts and results.
- Membership changes.
- Pairing and relationship changes.
- Authentication failures.
- Capability issuance and revocation.
- Authorization decisions.
- Suspicious replay or malformed traffic.
- Security-sensitive filesystem requests.
- Process integrity and security failures.
- Recovery and identity replacement.

Event collection must minimize unnecessary personal and device
information.

## 16. Recovery, Replacement and Revocation

### 16.1 Device recovery

Device recovery must distinguish restoration of data, restoration
of Owner Authority and restoration of device identity.

Recovering data does not automatically restore trust or membership.

### 16.2 Replacement devices

A replacement device must create a new device identity with new
cryptographic key material.

It must be enrolled through explicit Owner Authority approval.

It must not silently inherit the private keys or identity of a
lost or replaced device.

### 16.3 Revocation preservation

Recovery and restoration must preserve authenticated revocation
state and membership version information.

An older backup must not silently reverse a later revocation.

Where current revocation state cannot be verified, security-sensitive
operations must be restricted until authenticated reconciliation
is completed.

### 16.4 Recovery boundaries

Owner Authority recovery must not become a mechanism for bypassing
device enrollment, membership verification or resource-owner
authorization.

Recovery formats, trust anchors, offline procedures and
compromise handling require dedicated specifications and review.

## 17. Threats and Required Protections

The security architecture must address at least the following
threat categories:

| Threat | Required protection |
|---|---|
| Device impersonation | Cryptographic identity and proof of private-key possession |
| Unauthorized enrollment | Explicit Owner Authority approval |
| Stolen or compromised device | Membership revocation and key lifecycle controls |
| Discovery tracking | Disabled-by-default discovery and rotating pseudonyms |
| Malicious relay | End-to-end protected communication and endpoint authorization |
| Replay attacks | Freshness checks, sequence handling and idempotency |
| Stale offline requests | Reauthorization at receipt and execution |
| Capability theft | Narrow scope, binding, expiration and revocation |
| Privilege escalation | Receiving-service authorization and least privilege |
| Filesystem traversal | Scoped broker access and path validation |
| Malformed protocol input | Bounded parsing and strict validation |
| Process failure | Failure isolation and durable security-critical state |
| Backup rollback | Versioned membership and monotonic revocation state |
| Unauthorized data disclosure | Local ownership, access controls and protected transfer |

### 17.1 Local Identity Storage Trust Boundary

The Byngonet identity store protects persistent identity artifacts
against access and modification by other unprivileged user accounts.

The storage boundary relies on:

- A private identity storage directory with restrictive permissions.
- Ownership and file-type validation.
- An exclusive lock for cooperating store instances.
- Authenticated encryption and integrity validation.
- Durable publication and recovery procedures.

Cooperating processes running under the same user account must
serialize identity-store operations through the exclusive lock.

Malicious code already executing with the same user account's
authority is outside the identity store's security boundary.
The storage layer does not claim to isolate identity artifacts
from a hostile process with equivalent filesystem privileges.

Stronger protection against same-user compromise requires a
separate privileged identity-storage service, dedicated OS
account, or equivalent operating-system-enforced isolation.

This boundary does not weaken cryptographic identity validation,
migration continuity verification, or fail-closed recovery.

This list is a minimum architectural threat baseline, not a
completed threat model. Detailed attacker capabilities, trust
assumptions, attack trees and mitigations require separate review.

## 18. Security Ownership and External Components

### AION

AION owns AI reasoning, planning, orchestration and policy
governance.

AION may request Byngonet operations, but it does not replace
device authentication, membership validation or receiving-device
resource authorization.

AI-generated requests must pass through the same security
boundaries as other requests.

### Chameha

Chameha is a user-facing assistant and may initiate requests
through authorized interfaces.

It does not independently establish device trust, enroll devices
or bypass resource authorization.

### HAL

HAL owns local hardware and sensor abstraction.

Byngonet may transport authorized hardware-related requests, but
HAL and the receiving OS service retain their local enforcement
responsibilities.

### Sentinel

Sentinel owns continuous security monitoring and correlation.

It consumes relevant Byngonet security events and performs its
own monitoring and response responsibilities.

Sentinel does not approve device membership, issue Owner Authority
or independently grant resource capabilities.

### The Fixer

The Fixer is a non-AI, user-controlled, on-demand diagnostic and
recovery component.

It is not an autonomous security enforcement agent. Scans and
repair actions require user authorization and applicable system
policy approval.

### Vanta and ObjectSpace

Vanta and ObjectSpace may use Byngonet to exchange authorized
information.

ObjectSpace retains ownership of persistent object identity,
relationships and workspace context. Transport and synchronization
do not transfer ownership of those data models to Byngonet.

## 19. Prohibited Security Shortcuts

The following are prohibited:

- Automatic device enrollment without explicit owner approval.
- Treating discovery as identity verification.
- Treating pairing as unrestricted resource authorization.
- Treating network connectivity as trust.
- Treating a device identifier as proof of identity.
- Allowing a relay to authorize or impersonate endpoints.
- Allowing AION governance to bypass receiving-device enforcement.
- Allowing stale offline permissions to remain valid indefinitely.
- Allowing unrestricted remote shell or arbitrary remote commands.
- Allowing unrestricted kernel access.
- Allowing arbitrary executable payloads or agent migration.
- Allowing remote filesystem access to bypass local permissions.
- Implementing homemade cryptographic algorithms.
- Falling back silently to plaintext or weaker security.
- Treating restored backups as proof of current membership.
- Allowing older state to reverse authenticated revocation.

## 20. Implementation and Verification Status

This document defines intended security responsibilities and
requirements.

It does not claim production implementation of:

- Cryptographic device identity.
- Owner Authority establishment or recovery.
- Device enrollment and membership.
- Pairing and relationship management.
- Authenticated session establishment.
- QUIC and TLS 1.3 integration.
- Capability issuance and validation.
- Membership and capability revocation.
- Offline authorization revalidation.
- Filesystem Broker enforcement.
- Security event integrity and monitoring integration.
- Recovery and anti-rollback protections.

Each mechanism requires an implementation specification,
appropriate Rust implementation, security review and verification
tests before being described as implemented.

Cryptographic selections, key lifecycle rules, credential formats,
protocol schemas, recovery procedures and detailed threat models
remain subject to dedicated specifications.

Implementation status must reflect tested and verified reality.
