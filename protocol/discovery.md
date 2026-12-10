# Byngonet Discovery and Rendezvous Protocol

Status: Design draft — pending review.

## 1. Purpose

This specification defines how Byngonet devices discover potential
communication peers and exchange the minimum information required to
initiate a connection.

Discovery is a candidate-discovery mechanism. It does not establish
device identity, trust, pairing, membership, session authentication
or permission to access remote resources.

The discovery protocol is independent of the underlying discovery
provider. The first planned local-network provider is multicast DNS
(mDNS) using DNS-Based Service Discovery (DNS-SD).

Future providers may include Bluetooth Low Energy, other supported
local discovery mechanisms and optional remote rendezvous services.

## 2. Ownership and Boundaries

The primary owner is `byngonet-network`.

Discovery is responsible for:

- Explicit discovery lifecycle and scope.
- Provider-independent discovery messages and candidate records.
- Temporary discovery identifiers.
- Provider adapter coordination.
- Candidate validation, deduplication and expiry.
- Bounded processing of untrusted discovery data.
- Handoff of eligible candidates to connection establishment.

Discovery does not own:

- Persistent device identity or cryptographic identity keys.
- Identity statement creation or verification.
- Pairing, enrollment or membership decisions.
- Session authentication or session encryption.
- Resource authorization or remote resource management.
- Arbitrary remote command execution or executable delivery.

The security subsystem remains responsible for identity and
authenticated session procedures. The receiving resource-owning
service retains final authority over resource access.

## 3. Security Model

### 3.1 Discovery Is Untrusted

All discovery records are untrusted, including records received
through the local network.

A discovered candidate must never automatically become:

- An authenticated peer.
- A trusted device.
- A paired or enrolled member.
- An authorized resource requester.

Discovery must not grant trust based on network location, proximity,
mDNS registration, a familiar device name or a previously observed
temporary identifier.

### 3.2 Separation of Security Stages

The system distinguishes three stages:

1. Pre-authentication discovery:
   Receives and validates bounded candidate information. No
   authenticated identity or session is assumed.

2. Authenticated connection:
   Establishes the connection and performs the existing versioned
   identity and proof-of-possession procedures. The v2 handshake
   and SecureSession provide the authenticated communication boundary.

3. Resource authorization:
   The receiving service independently checks membership,
   revocation, capability scope and local policy before performing
   an operation.

Success at one stage does not imply success at a later stage.

### 3.3 Privacy Requirements

Discovery must not publicly advertise:

- Persistent NodeId.
- Long-term identity public keys.
- Private keys, pairing secrets or membership credentials.
- Resource capabilities or authorization state.
- Installed applications or arbitrary device inventory.
- Unnecessary device names or user-identifying information.
- Country, continent or other identity-classification fields.

Discovery identifiers must be temporary and independent of persistent
device identity.

Rotating identifiers alone do not guarantee unlinkability. Network
addresses, timing, service names and other observable metadata may
still permit correlation. Implementations must minimize these
additional sources of exposure.

## 4. Discovery Lifecycle

### 4.1 Default State

Discovery and advertising are disabled by default.

The system must not start continuous scanning or advertising merely
because a network interface becomes available or the device starts.

### 4.2 Explicit Start

A discovery operation must have an explicit request and defined scope.

The request must specify or inherit authorized limits for:

- Discovery methods.
- Network interfaces.
- Nearby or remote discovery scope.
- Operation duration.
- Background behavior.
- Candidate retention.
- Resource limits.

The implementation must reject invalid or unauthorized scope
expansion.

The authorized interface set is captured when the operation starts.
An interface that becomes available later is not silently added unless
it was explicitly included in the original authorized scope.

If an interface disappears, discovery activity on that interface
must stop and endpoint observations that are no longer usable must
expire. Interface recovery must not silently restart discovery or
expand the operation to another interface.

### 4.3 Stop and Cancellation

Discovery operations must support explicit stop and cancellation.

Stopping an operation must:

- Stop the relevant provider activity.
- Stop browsing and advertising.
- Release provider resources and sockets.
- Stop accepting new candidates for that operation.
- Expire or invalidate operation-scoped temporary state.
- Clear the operation-scoped candidate registry.
- Prevent background activity from silently continuing.

Cleanup must be bounded and safe if a provider fails. A best-effort
mDNS goodbye should be sent when advertising stops, but cleanup must
not depend on its successful delivery.

### 4.4 Expiration

Discovery operations, temporary identifiers and candidate records
must have bounded lifetimes.

Initial lifecycle defaults:

- Default discovery operation duration: 60 seconds.
- Maximum continuous discovery operation: 5 minutes.
- Candidate freshness: 30 seconds since the last valid observation.
- Candidate expiry: immediately when its discovery operation ends.
- Advertising lifetime: limited to the authorized operation.

A caller may request a shorter operation. An operation exceeding the
default duration requires explicit authorization and must not exceed
the maximum continuous duration.

An mDNS goodbye should be sent when advertising stops, where possible.
Correct cleanup and expiration must never depend on successful delivery
of a goodbye record.

Expired candidates must not be handed to connection establishment.

## 5. Provider-Independent Discovery Model

Provider adapters must translate provider-specific observations into
a common discovery candidate representation.

The common model must not expose provider-specific data as proof of
identity or authorization.

A candidate may contain:

- Temporary discovery identifier.
- Supported discovery method.
- Observed network endpoint or provider-specific connection hint.
- Protocol compatibility information required for handoff.
- First-observed and last-observed times.
- Expiration time.
- Validation status.
- Discovery-operation scope.

Provider-specific metadata must remain isolated from the common
identity and authorization model.

A candidate is not an authenticated peer.

## 6. Temporary Discovery Identifiers

Temporary discovery identifiers must:

- Be generated independently of NodeId and identity keys.
- Be unpredictable and sufficiently collision-resistant.
- Be scoped to a bounded discovery lifetime.
- Rotate according to a defined lifecycle.
- Never be accepted as authentication credentials.
- Never be used as permanent device identifiers.

The identifier is a 128-bit cryptographically random value generated
using the operating system cryptographic random-number generator.

Its discovery representation is lowercase, unpadded Base32. The
resulting identifier is 26 characters and is used as the DNS-SD
service instance label.

A fresh identifier is generated for each explicitly authorized
advertising operation. It is not reused across operations or
restarts.

Identifiers expire when their discovery operation ends. Implementations
must not advertise overlapping old and new identifiers during rotation,
maintain an old-to-new identifier mapping, or derive identifiers from
persistent identity material.

The identifier is a discovery reference only. It is never an
authentication credential.

A provider must not silently replace a temporary identifier with a
persistent identity value.

## 7. Local Discovery: mDNS Adapter

### 7.1 Role

mDNS with DNS-SD is the first planned local-network discovery adapter.

It provides local service discovery and endpoint hints. It does not
authenticate the advertising device.

The adapter must implement the provider-independent discovery
interface and must not become the owner of candidate validation,
identity, pairing or authorization.

### 7.2 Scope

The adapter must operate only on interfaces and network scopes
authorized by the discovery operation.

It must not silently broaden discovery to other interfaces or
networks.

Discovery must remain disabled until explicitly requested.

### 7.3 Records and Metadata

The mDNS adapter uses DNS-SD service records to advertise the
Byngonet QUIC service endpoint. DNS-SD performs discovery; it does
not require a separate discovery-only UDP listener.

The initial DNS-SD service type is:

`_byngonet._udp.local.`

The service instance label is the operation-scoped 128-bit temporary
identifier encoded as lowercase, unpadded Base32.

The initial TXT record schema contains:

- `v=1`: discovery record schema version.
- `id=<temporary-id>`: the operation-scoped temporary identifier.
- `proto=2`: compatibility with the existing Byngonet v2 authenticated
  handshake.

The discovery schema version and authenticated protocol version are
independent.

The SRV record supplies the hostname and UDP port of the actual
Byngonet QUIC service endpoint. The target hostname is resolved
through mDNS A and AAAA records.

The `_udp` service designation is intentional because QUIC operates
over UDP. The SRV port is the QUIC listener port, not a separate
discovery-only UDP service port.

A client uses the resolved address and SRV port to establish a QUIC
connection, then performs the existing Byngonet v2 authenticated
handshake and session procedures.

TCP remains a separately defined transport fallback. Its endpoint
must be obtained through an explicitly specified mechanism. Clients
must not guess a TCP port, derive one from the QUIC port or silently
fall back to an unadvertised endpoint.

Records must not contain persistent NodeId, long-term public keys,
pairing credentials, membership information or resource capabilities.

Service names and TXT fields must not contain stable user or device
identifiers. The TXT record must remain limited to the defined fields.

All received records must be treated as untrusted input and subjected
to the common validation and resource-limit rules.

### 7.4 Network Behavior

The adapter must:

- Respect the selected interfaces and operation lifetime.
- Use the SRV record for the Byngonet QUIC service hostname and
  UDP port.
- Treat the SRV port as the actual QUIC listener port, not as a
  separate discovery-only service port.
- Resolve service targets through A and AAAA records.
- Support IPv4 and IPv6 without making either address family mandatory
  when the other is available.
- Treat resolved addresses as untrusted endpoint hints.
- Reject invalid, unusable or out-of-scope addresses.
- Never place stable IP addresses in TXT records.
- Use the advertised QUIC endpoint for QUIC connection
  establishment.
- Do not infer or construct a TCP fallback endpoint from the QUIC
  endpoint.
- Bound browsing, registration, response processing and retained
  records.
- Handle duplicate, stale and conflicting records safely.
- Stop registration and browsing when the operation ends.
- Avoid continuous advertising outside an authorized operation.
- Avoid fallback to broader discovery scope when mDNS is unavailable.

The connection layer owns connection establishment and transport
selection.

For the initial mDNS provider, the SRV record supplies the QUIC
connection endpoint directly. The QUIC listener must be available
while the corresponding advertising operation is active.

TCP fallback requires a separately specified endpoint-discovery
mechanism. Until that mechanism is defined and a TCP endpoint is
available, the client must not attempt TCP fallback.

Discovery must not invent, guess or assume transport ports.

mDNS availability must not be a prerequisite for authenticated
communication when a usable endpoint is already available through
another authorized mechanism.

### 7.5 Provider Independence

The discovery protocol must not depend on mDNS record structures.

An additional provider must be able to produce equivalent
provider-independent candidates without changing identity statements,
the v2 handshake, SecureSession or resource authorization.

## 8. Candidate Validation and Registry

### 8.1 Validation

Before a candidate is accepted into the registry, the implementation
must validate:

- Message or record structure.
- Required fields and field lengths.
- Temporary identifier format.
- Endpoint syntax and supported address family.
- Protocol compatibility information.
- Freshness and expiration.
- Discovery operation and interface scope.
- Configured size and resource limits.

Unknown mandatory fields or unsupported mandatory protocol versions
must be rejected safely.

### 8.2 Deduplication

Duplicate observations must not create unbounded candidate entries.

Within one discovery operation, observations may be deduplicated using
the temporary identifier and provider context.

Repeated observations may be merged only when their validated fields
are consistent. A conflicting endpoint or protocol description makes
the candidate ineligible for connection handoff.

Conflicted candidates must not be resolved by trusting the most recent
announcement. They remain ineligible until the candidate expires or
the discovery operation ends.

Candidates from separate discovery operations remain isolated.
Deduplication must not treat a temporary identifier as proof that two
observations represent the same authenticated device.

Conflicting observations must be handled conservatively and must not
overwrite validated state with less trustworthy data.

### 8.3 Registry Lifecycle

Candidate records must have bounded:

- Count: maximum 256 candidates per discovery operation.
- Lifetime.
- Metadata size.
- Update frequency.
- Processing cost.

The initial maximum is four concurrent discovery operations. Each
operation has isolated identifiers, interface scope and candidate
registry state.

Expired candidates must be removed. Stopping the discovery operation
must clean up its operation-scoped candidate state.

When a candidate limit is reached, new candidates are rejected
according to a deterministic bounded policy. Discovery pressure must
not evict authenticated peer or session state.

The registry must not expose mutable internal state directly to
untrusted callers.

## 9. Connection Handoff

Discovery may offer an eligible candidate to the connection
establishment component.

For an mDNS candidate, the handoff provides the validated QUIC
endpoint resolved from its SRV, A and AAAA records, together with
the minimum compatibility information required to attempt a
connection.

The connection procedure must then:

1. Establish a QUIC connection to the advertised endpoint.
2. Perform the existing versioned Byngonet identity exchange.
3. Verify identity statements and proof of possession.
4. Establish the authenticated v2 session and SecureSession.
5. Apply membership, revocation and pairing requirements.
6. Require independent resource authorization for requested
   operations.

A TCP fallback may be attempted only when a separately specified
and validated TCP endpoint is available. Failure to establish QUIC
must not cause the client to guess a TCP endpoint or weaken
authentication.

A failed authentication must not result in an insecure or plaintext
fallback.

A successful discovery operation must never bypass the authenticated
connection procedure.

## 10. Failure Handling

Discovery failures must be isolated from unrelated networking and
security functions.

Implementations must enforce bounded record sizes, field lengths,
candidate counts, parsing work, response processing and update rates.
Rate limits must be applied per interface and candidate where
appropriate, so one noisy source does not unnecessarily block
unrelated authorized discovery operations.

A provider failure must be reported to the discovery controller.
It must not silently trigger another discovery provider, expand
interface scope or weaken authentication.

Examples include:

- mDNS unavailable.
- Interface unavailable.
- Malformed records.
- Duplicate or conflicting candidates.
- Expired identifiers.
- Resource-limit exhaustion.
- Provider timeout or cancellation.
- Unsupported protocol version.

Failures must not trigger silent expansion of discovery scope,
automatic enrollment, weaker authentication or insecure transport.

Unavailable remote rendezvous services must not prevent supported
local discovery or direct communication.

## 11. Abuse Resistance and Resource Limits

Implementations must defend against:

- Oversized records.
- Malformed fields and invalid encodings.
- Excessive candidate announcements.
- Duplicate and conflicting records.
- Stale observations.
- Replay of discovery records.
- Identifier collisions.
- Excessive provider responses.
- Unbounded memory or processing consumption.

Limits must be configurable within safe implementation-defined
bounds.

Discovery replay protection is separate from authenticated session
replay protection. Discovery observations must never be treated as
authenticated protocol messages.

## 12. Remote Rendezvous Extension

Remote rendezvous is optional and is not required for local discovery
or direct communication.

A future provider-neutral rendezvous interface may coordinate
temporary endpoint exchange between devices.

A rendezvous provider must not:

- Establish device identity.
- Establish membership or pairing.
- Authenticate a Byngonet session.
- Issue resource permissions.
- Decrypt end-to-end protected communication.
- Become a mandatory dependency for local communication.

Remote rendezvous metadata must be minimized, temporary, bounded and
subject to expiration and rate limits.

Remote rendezvous requires a separate detailed specification before
implementation.

## 13. Required Security and Privacy Tests

The discovery implementation must test at least:

- Discovery disabled by default.
- Explicit start, stop and cancellation.
- Interface and scope enforcement.
- No automatic discovery on startup.
- No continuous advertising outside an authorized operation.
- Temporary identifier generation and expiration.
- No persistent NodeId or identity key in discovery records.
- Malformed and oversized record rejection.
- Duplicate and conflicting candidate handling.
- Stale candidate expiration.
- Replay and rate-limit handling.
- Bounded candidate registry behavior.
- Provider failure isolation.
- mDNS adapter lifecycle and cleanup.
- Provider-independent candidate behavior.
- Discovery does not authenticate or enroll a peer.
- Candidate handoff requires the existing authenticated handshake.
- Failed authentication never falls back to plaintext.
- Resource access requires independent authorization.

Tests must distinguish protocol behavior from provider-specific
integration behavior.

## 14. Implementation Status

This document is a design draft.

The core provider-independent discovery model, temporary identifier
format, initial mDNS service schema, lifecycle values and initial
resource limits are established in this draft. Remaining
implementation details are listed in Section 16.

The mDNS adapter has not been implemented.

The discovery implementation must be written in Rust. Existing
legacy Python discovery and protocol modules are not the implementation
basis for the new design.

No production readiness, privacy guarantee or interoperability claim
is made by this draft.

## 15. Resolved Design Decisions

The following decisions are established for the initial design:

1. Temporary identifiers are 128-bit cryptographically random,
   operation-scoped values encoded as lowercase unpadded Base32.
2. Default discovery duration is 60 seconds, maximum continuous
   duration is 5 minutes, and candidate freshness is 30 seconds.
3. The initial DNS-SD service type is `_byngonet._udp.local.`.
4. The instance label uses the temporary identifier. TXT fields are
   `v=1`, `id=<temporary-id>` and `proto=2`.
5. SRV provides the actual QUIC service hostname and UDP port;
   A and AAAA resolve its IPv4 and IPv6 addresses. TCP fallback
   requires a separately specified endpoint-discovery mechanism.
6. Discovery schema version and authenticated protocol version are
   independent.
7. Conflicting candidate observations make a candidate ineligible
   for connection handoff.
8. The initial registry limit is 256 candidates per operation and
   four concurrent discovery operations.
9. The authorized interface set is captured at operation start.
10. Discovery operations have isolated identifiers, scopes and
    candidate registries.
11. mDNS failure does not silently trigger provider fallback or scope
    expansion.

## 16. Remaining Implementation Design Work

Before implementation, the following details must be specified:

1. Exact bounded mDNS record, TXT field and parsing limits.
2. Exact per-interface and per-candidate rate-limit values.
3. The provider-independent Rust interface and ownership model.
4. Candidate registry eviction and conflict-retention details.
5. Interface-change event handling and cancellation semantics.
6. Error types and provider failure reporting.
7. Exact connection handoff data contract.
8. TCP fallback endpoint-discovery mechanism.
9. mDNS behavior when multicast is blocked or unavailable.
10. Supported mDNS library and its runtime integration.
11. Required integration-test environment and interoperability tests.

These details must be resolved without changing the established
identity, session authentication, pairing or resource authorization
boundaries.
