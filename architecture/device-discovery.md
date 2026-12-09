# Byngonet Device Discovery

## 1. Purpose

Device discovery allows a user or an explicitly configured system
service to locate devices that may be available for Byngonet
communication.

The primary owner of discovery, rendezvous and connection-candidate
handling is `byngonet-network`.

Discovery identifies potential devices and communication
opportunities. It does not establish device identity, enrollment,
membership, pairing, trust, authorization or resource access.

Discovery and authentication are separate stages. A discovered
candidate must pass the applicable identity, membership and session
procedures before it can participate in authenticated communication.

This document defines discovery responsibilities, privacy
requirements, lifecycle behavior and security boundaries. It does
not define a complete discovery wire protocol or claim that the
described mechanisms are implemented.

## 2. Privacy and Default Behavior

### 2.1 Disabled by default

Discovery and advertising are disabled by default.

A user or authorized system configuration must explicitly enable
the relevant discovery method. Enabling one method must not
automatically enable other methods.

Persistent connection configuration does not, by itself, enable
discovery or public presence advertising.

A device must not continuously advertise its presence merely to
remain discoverable.

### 2.2 Explicit discovery scope

Discovery must operate only within the scope of the active
configuration or user request.

The configuration model must support controlling:

- Which discovery methods are enabled.
- Which local network interfaces may participate.
- Whether nearby or remote discovery is permitted.
- Whether announcements or advertising are permitted.
- Whether discovery is user-initiated or explicitly configured.
- The duration and cancellation of discovery activity.
- Whether background discovery is permitted by an explicit policy.

A discovery request must not silently expand to other interfaces,
networks, discovery methods or remote providers.

When a discovery session ends, its temporary activity and
associated resources must be stopped or cleaned up.

### 2.3 Metadata minimization

Discovery announcements, responses and rendezvous records must
expose only the information needed to identify a possible
connection opportunity.

They must not expose:

- Private identity keys or secret key material.
- Owner Authority recovery material.
- Membership credentials or pairing secrets.
- Unnecessary persistent device identifiers.
- Unnecessary stable public identities.
- Resource capabilities or unrestricted resource inventories.
- Private user information or sensitive device details.

Network addresses and service metadata should be disclosed only
when required for the configured discovery mechanism.

Discovery behavior must account for information exposed through
device names, Bluetooth advertisements, network announcements,
addresses, service metadata, response timing and repeated queries.

### 2.4 Temporary identifiers

Where discovery identifiers are required, temporary or rotating
identifiers should be used.

Their design must avoid unnecessary correlation of discovery
activity across sessions, networks or providers.

Temporary identifiers are discovery references. They are not
cryptographic device identities, membership credentials or proof
of private-key possession.

Identifier formats, rotation rules, expiration and correlation
resistance require dedicated specifications.

### 2.5 User control and visibility

Users must be able to control whether their device participates
in discovery and advertising.

Disabling a discovery method must stop its associated scanning
or announcements and prevent automatic reactivation without
applicable authorization.

Presence information, if supported, is optional. It must not
require continuous public advertising.

## 3. Discovery Methods

The following are architectural discovery candidates. Their
availability depends on hardware, operating-system support,
network configuration and explicit user or administrator settings.

Discovery methods must remain independently configurable.

### 3.1 mDNS

mDNS may be used to discover Byngonet services on a local network.

It must be explicitly enabled for the relevant network interface
and discovery scope.

Service announcements and responses should disclose only the
minimum information needed to identify a possible Byngonet
connection endpoint.

mDNS records must not expose private identity keys, pairing
secrets, membership credentials or sensitive resource details.

Received records must be treated as untrusted input. Their
contents must be validated and subject to size, rate and resource
limits.

An mDNS result is an untrusted connection candidate, not proof
of device identity or authorization.

### 3.2 Bluetooth Low Energy Discovery

Bluetooth Low Energy may support nearby device discovery and
connection bootstrap where the required hardware and operating
system support are available.

Scanning and advertising must follow explicit configuration
and privacy requirements.

BLE advertisements must not expose persistent identity material,
private keys, pairing secrets or unnecessary stable device
identifiers.

Bluetooth proximity and a discovered Bluetooth address do not
establish device identity or trust.

The BLE discovery path must remain distinct from the cryptographic
identity and authenticated session procedures.

Native Bluetooth communication may support suitable nearby
operations. Bluetooth must not be treated as an IP transport
merely because it is used for discovery or bootstrap.

### 3.3 LAN Discovery

LAN discovery may use suitable local-network mechanisms,
including multicast or broadcast where explicitly configured.

It must respect the selected interfaces and network boundaries.
It must not silently expand into other networks or interfaces.

Discovery traffic must be bounded, validated and subject to
rate limits.

A reachable device on a local network is not automatically
trusted. Local network membership, address possession and
successful discovery do not establish Byngonet membership or
resource permissions.

### 3.4 Wi-Fi Direct Connection Establishment

Wi-Fi Direct may provide a direct local IP connectivity path
between compatible devices.

It may be coordinated by `byngonet-network` as part of nearby
connection establishment.

Wi-Fi Direct is a connectivity mechanism, not an independent
identity, membership or authorization system.

Once an IP path is available, Byngonet must apply its normal
authenticated transport and peer-verification requirements.

The availability of Wi-Fi Direct depends on hardware, drivers
and operating-system support.

### 3.5 Remote Rendezvous

Remote discovery may use optional temporary rendezvous providers
to help devices locate one another or coordinate connection
establishment across networks.

The architecture must not require a public searchable directory
of permanent device identities.

Rendezvous identifiers must be temporary and rotating.
Discovery metadata must be minimized, rate-limited and expired.

A rendezvous provider may coordinate the exchange of connection
information, but it must not:

- Approve device enrollment.
- Grant or modify device membership.
- Impersonate either participating device.
- Prove possession of a device's private identity key.
- Establish a trusted authenticated session on behalf of a device.
- Grant resource capabilities or permissions.
- Decrypt protected application data.

Rendezvous availability must not become a mandatory dependency
for local discovery or offline communication.

The use of a remote rendezvous provider must not imply that a
device is continuously discoverable or publicly listed.

Provider selection, trust assumptions, metadata exposure,
retention, expiration, abuse prevention and failure behavior
require dedicated specifications.

## 4. Device Identity and Discovery Identifiers

### 4.1 Persistent device identity

Each device has a persistent NodeId and an independently
generated cryptographic identity.

NodeId contains a mandatory uppercase continent marker, an
optional uppercase ISO 3166-1 alpha-2 country marker and an
independent 256-bit random component.

The cryptographic keypair is not derived from NodeId, country,
continent, timeline, hostname, IP address, MAC address or
hardware identifiers.

A same-continent country-marker change preserves the random
component and cryptographic keypair. A continent change generates
an entirely new NodeId and random component without automatically
rotating the cryptographic keypair.

The private identity key must remain protected by the device's
identity and key-storage facilities. Hardware-backed protection
should be used where available.

### 4.2 NodeId verification

NodeId is an internal identity reference, not an authentication
credential or proof of physical location.

A signed identity statement binds the current NodeId to the
device's public key. Authenticated identity procedures verify
that statement and proof of private-key possession.

A claimed NodeId received during discovery remains untrusted
until those procedures complete.

Permanent NodeIds and long-term public keys must not be
unnecessarily exposed through public discovery announcements
or remote rendezvous records.

### 4.3 Temporary discovery references

Temporary discovery identifiers are separate from persistent
device identity and Node IDs.

They may be used to associate discovery announcements, responses
or rendezvous records with a temporary connection opportunity.

They must not contain private key material or become a substitute
for authenticated identity.

Their lifetime, rotation, uniqueness, validation and protection
against replay or correlation must be defined by dedicated
protocol specifications.

A temporary identifier must not independently authorize a
connection, establish membership or grant access to a resource.

### 4.4 Identity exchange boundary

Identity exchange and proof of possession belong to authenticated
identity and session procedures, not unauthenticated discovery.

Discovery may provide a candidate endpoint and temporary
reference to the connection lifecycle.

It must not treat a claimed device name, Node ID, network address
or discovery identifier as proof of identity.

## 5. Peer Verification and Connection Handoff

### 5.1 Untrusted candidates

Every discovery result must be treated as untrusted input.

A candidate may represent:

- A legitimate Byngonet device.
- An unrelated device advertising similar service information.
- A stale or unavailable endpoint.
- A duplicated or replayed announcement.
- A malformed or malicious discovery response.
- An endpoint that is reachable but not an approved member.

Discovery must not automatically enroll, pair or trust a candidate.

### 5.2 Candidate validation

Before a candidate is passed to connection establishment, the
discovery process must validate the structure and limits of its
received information.

Validation must include applicable checks for:

- Message structure and supported format.
- Required fields and field lengths.
- Address and endpoint representation.
- Temporary identifier format where specified.
- Expiration and freshness where available.
- Duplicate or conflicting candidate records.
- Discovery method and configured interface scope.

Validation establishes only that the candidate record is suitable
for further processing. It does not authenticate the remote device.

### 5.3 Authenticated peer verification

Before a discovered device can participate in authenticated
communication, Byngonet must establish its identity through the
approved authentication and session procedures.

The security lifecycle must establish the relevant cryptographic
proof of private-key possession and validate the applicable:

- Device identity.
- Owner-approved membership.
- Device relationship and pairing state.
- Credential and key status.
- Expiration and revocation state.
- Fresh authenticated session context.

The process must account for key rotation, recovery, revoked or
expired relationships, stale membership state and authentication
failure.

A previous successful session must not be treated as permanent
authorization. Reconnection requires fresh session authentication
and applicable relationship and authorization checks.

### 5.4 Separation of responsibilities

The discovery and connection handoff must preserve process
ownership:

- `byngonet-network` discovers candidates, manages discovery
  lifecycles and coordinates connection establishment.
- `byngonet-security` owns cryptographic identity, membership,
  pairing and relationship verification.
- `byngonet-core` coordinates operations and passes authenticated
  context to the appropriate process.
- The receiving device and its resource-owning OS service retain
  final resource authorization authority.

Discovery results must not bypass these procedures.

### 5.5 Pairing is not resource authorization

Pairing establishes an approved device relationship. It does
not grant unrestricted access to remote resources.

A successfully authenticated or paired device must still pass
the receiving device's authorization checks for every protected
resource operation.

AION policy governance does not replace receiving-device
enforcement.

## 6. Discovery Lifecycle and Failure Handling

### 6.1 Lifecycle controls

Discovery services must support explicit start, stop, cancellation
and cleanup behavior.

A discovery session must have a defined scope and lifecycle.
It must not continue indefinitely merely because a discovery
request was previously made.

The implementation must define bounded behavior for:

- Scanning and announcement intervals.
- Session duration and expiration.
- Concurrent discovery sessions.
- Number of candidate records.
- Number of responses processed.
- Message sizes and parsing work.
- Network and interface activity.
- Retry and backoff behavior.
- Temporary record retention and cleanup.

Exact limits and timing policies require dedicated specifications
and testing.

### 6.2 Candidate expiration and cleanup

Discovery candidates must have an appropriate validity period.

Expired or stale candidates must not be treated as currently
reachable or authenticated peers.

Stopping a discovery session must release its scanning,
advertising, network and temporary-record resources as applicable.

Temporary identifiers and discovery metadata must not be retained
indefinitely without a defined purpose and retention policy.

### 6.3 Malformed and hostile input

Discovery messages are externally supplied input and must be
parsed defensively.

Malformed, oversized, duplicated, stale or unauthenticated
messages must not:

- Create trusted peers.
- Create device membership.
- Establish pairing.
- Trigger protected resource operations.
- Cause unrestricted filesystem or hardware access.
- Cause unbounded memory, CPU or network consumption.

Parsing and processing must use bounded resources and appropriate
rate limits.

### 6.4 Replay and duplicate handling

Discovery mechanisms must account for repeated, delayed and
replayed announcements or responses.

Where the discovery protocol supports freshness or temporary
identifiers, their validation must be defined by the relevant
protocol specification.

Duplicate candidate records must not create duplicate trusted
relationships or bypass peer verification.

Discovery replay protection does not replace authenticated
session replay protection.

### 6.5 Failure isolation

Failure of one discovery method must not silently enable another
method, broaden the discovery scope or weaken authentication.

An unavailable rendezvous provider must not prevent otherwise
available local discovery or direct communication.

A discovery process failure must not automatically terminate
healthy independent Byngonet processes.

Discovery must report unavailable or failed methods accurately
rather than claiming that a device is reachable.

## 7. Architectural Boundaries

### 7.1 Byngonet process ownership

`byngonet-network` owns:

- Local and nearby discovery coordination.
- Optional remote rendezvous integration.
- Temporary discovery identifiers.
- Candidate validation and lifecycle.
- Discovery expiry and cancellation.
- Connection-candidate handoff.
- Discovery and connection security event reporting.

Discovery must not take over cryptographic identity,
membership, pairing or resource authorization responsibilities
owned by other processes and services.

### 7.2 Other Sorabbyngo OS components

- `byngonet-security` owns cryptographic identity, membership,
  pairing and relationship security.
- `byngonet-core` coordinates discovery-dependent operations
  without independently granting permission.
- AION governs AI-initiated operations but cannot override
  receiving-device authorization.
- Chameha may request discovery through authorized interfaces;
  it does not independently establish device trust.
- Sentinel may consume relevant discovery and connection
  security events for continuous monitoring and correlation.
- HAL owns local hardware abstraction; discovery does not bypass
  its local hardware and system permissions.
- The receiving device's resource-owning OS service authorizes
  remote resource access.

### 7.3 Explicit non-responsibilities

Discovery does not:

- Establish cryptographic device identity.
- Approve device enrollment or membership.
- Establish authenticated sessions by itself.
- Grant resource capabilities or permissions.
- Authorize filesystem access.
- Execute remote commands.
- Migrate executable agents.
- Grant kernel or unrestricted hardware access.
- Make a relay or rendezvous provider an authority over devices.

## 8. Implementation Status and Verification

This document defines intended discovery behavior, privacy
requirements and architectural boundaries.

It does not claim that mDNS, BLE, LAN discovery, Wi-Fi Direct
coordination, remote rendezvous, temporary identifiers, candidate
validation or peer verification are implemented.

Specific discovery protocols, identifier formats, message schemas,
expiration and rotation policies, timing limits, provider behavior
and interoperability requirements require dedicated specifications.

Implementation and verification must cover at least:

- Discovery and advertising disabled by default.
- Explicit enablement and independent method controls.
- Interface and network-scope enforcement.
- Start, stop, cancellation and cleanup.
- Metadata minimization and identifier privacy.
- Candidate validation and expiration.
- Malformed, oversized, duplicated and replayed input.
- Rate limiting and resource exhaustion resistance.
- Failure isolation and unavailable-provider behavior.
- Correct handoff to identity and authenticated session procedures.
- No automatic enrollment, pairing or resource authorization.
- No continuous public advertising without explicit configuration.

All production implementation must follow the Sorabbyngo OS
Rust-first requirement and use reviewed protocol and cryptographic
libraries where applicable.

Discovery mechanisms must be described as implemented only after
their implementation, security review and verification tests
support that claim.
