# Byngonet Device Identity Specification

## 1. Purpose

This specification defines the identity model and lifecycle for
Byngonet devices.

It separates the device's NodeId, cryptographic identity, display
name, regional classification and network addressing.

A NodeId identifies a device within the Byngonet identity system.
It is not a secret, a network address, proof of physical location
or an authorization credential.

## 2. Identity Components

### 2.1 NodeId

NodeId is the persistent, geographically classified internal
identifier assigned to a device.

Its classification is continent-first.

The NodeId contains:
- A mandatory uppercase two-letter continent marker: `AF`,
  `AS`, `EU`, `NA`, `SA`, `OC` or `AN`.
- An optional uppercase ISO 3166-1 alpha-2 country marker,
  such as `KE`, `US` or `DE`.
- An independent 256-bit cryptographically random component.

The country marker may be omitted. When present, it initially
reflects the country selected during operating-system
installation and may later be changed through authorized
configuration.

The continent marker is mandatory and is assigned using the
canonical country-to-continent mapping policy. That mapping
policy remains to be finalized.

The country marker is not a continuously verified location.

### 2.2 Cryptographic identity

The device maintains an independently generated cryptographic
keypair.

The cryptographic identity:
- Is generated independently of NodeId.
- Is not derived from country, continent, time zone, timeline,
  hostname, IP address or hardware identifiers.
- Remains independent when the country marker changes.
- Is protected by the device's local key-storage facilities.
- Is used to sign identity statements and authenticate peers.

A NodeId or its geographical markers alone must never authenticate
a device.

### 2.3 Device display name

A human-readable device name is separate from NodeId and
cryptographic identity.

Changing the display name must not change NodeId, cryptographic
keys, membership or pairing relationships.

### 2.4 Timeline

Timeline is not an identity boundary.

Timeline information is not required to generate, classify,
authenticate or authorize a NodeId.

A timeline change alone must not change NodeId or cryptographic
identity.

## 3. NodeId Classification and Lifecycle

### 3.1 Continent priority

Continent is the primary geographical classification.

A change of continent requires generation of an entirely new
NodeId, including a newly generated random component.

This applies whether or not the timeline changes.

### 3.2 Country changes within the same continent

A country change within the same continent changes only the
country marker in NodeId.

The existing random component must remain unchanged.

The cryptographic keypair must remain unchanged.

This rule applies regardless of whether the timeline changes.

### 3.3 Timeline changes

Timeline changes do not independently affect NodeId.

The same timeline may exist across different continents, and
different timelines may exist within one continent.

Timeline is therefore not a criterion for NodeId continuity.

### 3.4 Continent changes

When the continent changes:
- Generate a new NodeId.
- Generate a new random component for that NodeId.
- Apply the new continent and country markers.
- Do not automatically rotate the cryptographic keypair.
- Create a cryptographically signed identity-transition record.
- Require security-controlled revalidation of existing device
  relationships and membership.

A new NodeId must not silently inherit membership, pairing,
capabilities or authorization from the previous NodeId.

The security authority must determine which relationships can
be revalidated and which require renewed enrollment or pairing.

## 4. Installation-Time Regional Classification

During operating-system installation, the user is asked to select
their country.

This occurs alongside the keyboard-layout and time/clock setup.

Only the country is requested for this identity classification.
The continent is determined through the applicable
country-to-continent mapping.

Regional classification is an installation-time input. The
selected country may be considered as limited installation-time
context alongside keyboard and time/clock setup.

This information is not reliable proof of physical presence and
must not independently authenticate a device, establish
membership or grant authorization. Its use as regional
authentication or authorization context is restricted to the
installation process; it must not become an ongoing location
check.

Regional classification must not require continuous
physical-location monitoring.

Byngonet must not use the following to continuously determine
or update a device's geographical classification:
- GPS coordinates.
- Location polling.
- Background location tracking.
- IP geolocation.
- Proxy or relay endpoint location.
- Network presence or proximity inference.

A user may change the country marker through an authorized
configuration operation, subject to the continent-continuity
rules in Section 3.

The country selection is not proof of physical presence and must
not independently grant ongoing authentication or authorization.

### 4.1 Canonical Country-to-Continent Mapping

The continent classification is derived deterministically from
the country selected during installation.

Sorabbyngo adopts the United Nations Statistics Division
M49 geographic classification as its canonical mapping source.
The mapping uses the M49 country or area assignment and converts
its geographic region into the Sorabbyngo continent marker.

The conversion rules are:

- `AF`: M49 Africa.
- `AS`: M49 Asia.
- `EU`: M49 Europe.
- `NA`: M49 Northern America, Central America and the Caribbean.
- `SA`: M49 South America.
- `OC`: M49 Oceania.
- `AN`: Antarctica, using this explicit Sorabbyngo classification
  rule.

For `NA`, the mapping includes M49 Northern America, Central
America and the Caribbean. M49 South America maps separately
to `SA`.

Each supported ISO 3166-1 alpha-2 country code must resolve to
one canonical M49 country or area entry and exactly one
Sorabbyngo continent marker. Ambiguous or unsupported entries
must not be guessed; they require an explicit documented
mapping decision before being supported.

The implementation must use a version-pinned snapshot of the
M49 mapping data. The snapshot, retrieval date, source reference,
and cryptographic checksum must be recorded with the
implementation. Mapping updates must be deliberate, reviewed
and versioned; they must not silently reclassify existing
NodeIds.

The installer asks for the country only. It does not ask the
user to select a continent. This classification is installation
metadata, not proof of physical location and not an
authentication or authorization signal.

Changing the country marker within the same continent preserves
the NodeId random component and cryptographic keypair. A change
to the derived continent creates a new NodeId and random
component, subject to the identity-transition requirements.

## 5. NodeId Encoding Requirements

The NodeId representation must make its continent and country
markers distinguishable from its random component.

The representation must:
- Preserve the continent-first classification.
- Preserve the random component during a same-continent country
  change.
- Generate a new random component after a continent change.
- Be unambiguous and strictly parseable.
- Reject malformed or unsupported markers.
- Have a documented canonical representation.
- Retain sufficient cryptographic randomness and collision
  resistance.

The continent marker values and country-code standard are
defined above. Their registry versioning and interpretation
must be documented.

The exact NodeId byte layout, canonical text encoding and format
version must be specified before the Rust implementation is
changed.



## 6. Cryptographic Binding and Authentication

The cryptographic keypair is independent of NodeId.

The device must produce a signed identity statement binding:
- The current NodeId.
- The device's public key.
- The identity-statement format version.
- The applicable identity context.

Authentication must verify the signed identity statement and
proof of private-key possession.

Handshake implementations must not derive NodeId from the
Ed25519 public key.

A claimed country or continent marker is not proof of location,
device ownership, membership or authorization.

Identity authentication does not replace Owner Authority,
membership validation, pairing or resource authorization.

## 7. Identity Transitions

A same-continent country change must produce an updated signed
identity statement while retaining the existing cryptographic
keypair and random NodeId component.

A continent change must produce a new NodeId and a signed
transition statement linking the old and new identifiers.

The transition statement proves continuity of the cryptographic
identity when verified using the existing key. It does not
automatically transfer membership or resource permissions.

The security authority must revalidate affected relationships
before the new NodeId is treated as an enrolled or authorized
device identity.

Key compromise, key replacement and key rotation remain separate
security lifecycle operations.

## 8. Network Address Privacy

IP addresses are connection information, not device identity.

The device owner must be able to view the device's applicable
network addresses through authorized local management interfaces.

IP addresses must not be publicly advertised as permanent device
identity or included in public discovery announcements.

Where an endpoint must be exchanged to establish a connection,
it must be shared only through the applicable connection process
and security controls.

Proxy and relay use is permitted.

An observed IP address must not be treated as reliable evidence
of a device's country or continent.

Discovery, rendezvous and relay services must not become
authorities for device identity, geographical classification,
membership or authorization.

## 9. Persistence and Migration

The persistent identity record must store NodeId and cryptographic
identity independently.

The record format must be versioned and support integrity
verification.

Migration from the existing key-derived NodeId format must:
- Preserve the existing private key where it remains valid.
- Generate a new geographically classified NodeId.
- Create and verify the new signed identity binding.
- Never derive the new NodeId from the public key.
- Never silently transfer old membership or pairing state.
- Preserve recoverability and provide an explicit migration
  failure path.

Existing identity records must not be overwritten or discarded
before a new record has been safely persisted and verified.

Migration and rollback behavior must be tested before this format
is used by production Byngonet services.

## 10. Ownership Boundaries

`byngonet-security` owns:
- NodeId generation and lifecycle.
- Cryptographic identity and signed identity statements.
- Identity persistence and migration.
- Identity-transition verification.
- Membership and revocation revalidation.

`byngonet-network` owns:
- Network endpoint discovery and exchange.
- Connection and path selection.
- Transport addressing.
- Connection privacy and lifecycle.

Network connectivity must not determine device identity.

Resource-owning services retain authority over their own
resources. A valid identity or authenticated session does not
grant unrestricted access.

## 11. Implementation and Verification Requirements

The Rust implementation must include tests for:
- NodeId generation and parsing.
- Continent and country marker validation.
- Same-continent country changes preserving random identity
  material.
- Continent changes generating an entirely new NodeId.
- Timeline changes having no identity effect.
- Cryptographic keys remaining unchanged during regional
  classification changes.
- Signed identity-statement creation and verification.
- Rejection of a NodeId/public-key binding with an invalid
  signature.
- Identity persistence and recovery.
- Migration from the existing key-derived format.
- Identity-transition verification.
- Revalidation boundaries for existing memberships.
- Prevention of public IP-address advertisement.

The implementation must not claim that geographical markers
authenticate physical location.

This specification defines the intended identity architecture.

The approved continent marker values, country-code standard
and M49-based country-to-continent mapping policy must be
retained. The exact NodeId byte layout, canonical text encoding
and format version must be finalized before implementation.
The M49 data snapshot and its checksum must be pinned before
the mapping is implemented.
