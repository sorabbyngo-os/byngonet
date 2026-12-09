# Byngonet Networking Stack

## 1. Purpose

The Byngonet networking stack defines how Sorabbyngo OS devices
discover one another, establish authenticated communication,
coordinate available network paths and exchange authorized data.

It separates application-facing interfaces, local process
communication, Byngonet coordination, device discovery, session
security, transport adapters and underlying network interfaces.

The architecture supports:

- Owner-controlled device discovery.
- Secure device-to-device communication.
- Direct connectivity where available.
- Operation without mandatory internet or cloud services.
- Multiple network interfaces and communication transports.
- Authenticated resource requests.
- Bounded and resumable data transfers.
- Offline delivery and synchronization.
- Optional connectivity coordination and relay paths.

The networking stack does not independently establish device
trust, approve device enrollment or grant access to remote
resources.

The receiving device and the service responsible for a resource
retain final authority over access to that resource.

Production Byngonet components are intended to be implemented
in Rust.

## 2. Layered Architecture

### 2.1 Architectural model

The networking architecture separates logical responsibilities
without requiring every operation to pass through every
architectural layer.

The primary communication path is:

```text
Applications and Sorabbyngo OS Services
                  |
                  v
          Local IPC and API
                  |
                  v
             Byngonet API
                  |
                  v
       Coordination and Control
          |             |
          |             +----------------------+
          |                                    |
          v                                    v
   Identity and Session                 Discovery and
       Coordination                    Rendezvous
          |                                    |
          +----------------+-------------------+
                           |
                           v
                Connection and Path
                   Coordination
                           |
                           v
                 Authenticated Session
                           |
                           v
                  Transport Adapters
                    |           |
                    v           v
                 QUIC/TCP    Native Bluetooth
                    |           |
                    v           v
                 IP Network   Bluetooth Link
                    |
                    v
              Network Interfaces
```

Discovery is a coordination input to connection establishment.
It is not a mandatory transport layer and does not itself
establish an authenticated session.

The diagram represents logical responsibilities. It does not
require every operation to invoke every process or subsystem.
### 2.2 Architectural responsibilities
Applications and system services

Request explicitly supported Byngonet operations through
authorized local interfaces.

Local IPC and API

Provide bounded communication between local processes and
enforce local client authentication and authorization.

Byngonet coordination

Coordinates device relationships, connection requests,
resource operations, transfers and synchronization.

Identity and session coordination

Uses the security subsystem to establish and maintain
authenticated device sessions.

Discovery and rendezvous

Finds potential device endpoints through independently
enabled discovery methods. Discovery results are untrusted
until verified through the appropriate security procedures.

Connection and path coordination

Selects eligible communication paths, preferring direct
connectivity where supported.

Authenticated session

Carries communication between authenticated peers under
the negotiated session security requirements.

Transport adapters

Provide the supported IP and native Bluetooth communication
mechanisms.

Network interfaces

Provide the physical or virtual connectivity used by transport
adapters.
### 2.3 Separation of responsibilities
The architecture distinguishes:
- Device identity from network addressing.
- Discovery from authentication.
- Pairing from resource authorization.
- Connectivity from trust.
- Transport delivery from synchronization consistency.
- Network coordination from resource ownership.
- AI orchestration from security enforcement.
A component must not acquire authority merely because it
participates in communication.
## 3. Applications and System Services
### 3.1 Application access
Applications and system services access Byngonet through
explicitly defined APIs.

They may request operations such as:
- Discovering devices through enabled discovery methods.
- Viewing previously paired devices.
- Requesting a connection to an enrolled device.
- Requesting access to an available remote resource.
- Sending or receiving authorized data.
- Submitting synchronization operations.
- Receiving connection, transfer and security events.
Applications must not directly bypass Byngonet security,
session management or receiving-device authorization.
### 3.2 Service access
Sorabbyngo OS services may use Byngonet for their designated
system responsibilities.

Service access must be scoped to the requesting component
and the operation being performed.

A service's system identity does not automatically grant it
access to private user relationships or unrelated remote
resources.
### 3.3 User control
Discovery, pairing, device relationships and resource access
must respect the applicable user and system configuration.

Discovery is disabled by default.

Enabling one discovery method does not automatically enable
other methods or authorize enrollment.

The owner must explicitly approve device enrollment and
applicable resource permissions.
### 3.4 Remote operation boundaries
Byngonet provides structured communication and resource
operations.

It does not provide unrestricted remote shell access,
arbitrary remote command execution, unrestricted kernel
access or arbitrary executable payload delivery.

AI agents cannot use the networking stack to bypass the
receiving device's security and authorization controls.
## 4. Local IPC and API Authorization
### 4.1 Local IPC transport
Linux Unix Domain Sockets are the primary local IPC transport.

Local IPC uses bounded, length-prefixed Protobuf messages.

Socket permissions must be restrictive and appropriate to
the process and user scope.

Local IPC schemas are separately defined and versioned from
remote network protocol schemas.

Using Protobuf in both environments does not merge their
contracts, authorization rules or trust models.
### 4.2 Local client authentication
Local clients are authenticated using applicable OS-level
identity and process information.

Controls include:
- OS process credentials.
- Unix socket peer credential verification.
- Restrictive socket permissions.
- Service-side authorization.
- Applicable user and system scope.
- Request-level permission checks.
A successful local IPC connection does not automatically
authorize every operation exposed by a service.
### 4.3 API authorization
Each request must be evaluated against:
- The requesting process or application identity.
- The applicable user or system scope.
- The requested operation.
- The relevant device relationship.
- The required resource permissions.
- Current policy and revocation state.
Permissions must be narrow and revocable.

Where temporary authorization is appropriate, credentials
must have defined expiration and lifecycle behavior.
### 4.4 Local and remote trust boundaries
Local process authentication and remote device
authentication are separate security operations.

A locally authorized application cannot claim remote device
identity merely by invoking the API.

A paired remote device is not automatically authorized
to access every resource on the receiving device.

The receiving resource-owning service retains final
authorization authority.
### 4.5 IPC message safety
Local IPC messages must have:
- Explicit message types and schemas.
- Bounded message lengths.
- Validated fields.
- Request and correlation identifiers where appropriate.
- Controlled response sizes.
- Concurrency and rate limits.
- Backpressure handling.
- Defined error responses.
Malformed, oversized, unauthorized or unsupported messages
must be rejected safely.
## 5. Byngonet API
### 5.1 API responsibilities
The Byngonet API provides the supported interface for local
applications and system services.

It coordinates operations across the independent Byngonet
processes without exposing unrestricted internal process
access.

The API covers:
- Device identity and pairing operations.
- Discovery requests.
- Connection and session requests.
- Remote resource requests.
- Data transfer operations.
- Synchronization delivery.
- Device relationship management.
- Operational and security events.
### 5.2 API operation boundaries
API operations must be explicit, bounded and validated.

The API must not expose a general-purpose remote execution
interface.

A request to access a resource must identify the intended
resource and operation sufficiently for the receiving
service to evaluate authorization.

The API cannot independently grant access to a resource
owned by another service or device.
### 5.3 Process responsibilities
The networking stack is implemented through independent
Byngonet processes with defined responsibilities.

The principal ownership boundaries are:
| Process | Networking responsibility |
|---|---|
| `byngonet-security` | Device identity, authentication, cryptographic session security and capability credential handling |
| `byngonet-core` | Coordination of device relationships, API operations and remote resource requests |
| `byngonet-network` | Transport management, connection establishment and network path coordination |
| `byngonet-transfer` | Bounded data transfer, integrity and transfer lifecycle |
| `byngonet-sync` | Offline delivery and synchronization coordination |
| `byngonet-storage` | Durable Byngonet state and storage |
| `byngonet-fs-broker` | Controlled access to local filesystem resources |
| `byngonet-supervisor` | Process lifecycle, health coordination and controlled recovery |

These processes remain separate architectural components.
The networking stack does not imply that they must be
combined into one daemon.
### 5.4 API and protocol separation
The local API is not the remote wire protocol.

Local IPC and remote device communication have separately
defined schemas, validation rules and trust boundaries.

A shared serialization format does not make their
interfaces interchangeable.
## 6. Transport Layer
### 6.1 Transport architecture
The transport layer provides communication mechanisms
for authenticated Byngonet sessions.

The intended transport design includes:
1. QUIC as the primary IP transport.
2. TCP with TLS 1.3 as the fallback IP transport.
3. Native Bluetooth communication for suitable nearby
   operations.
Transport selection depends on interface availability,
platform support, security requirements and the operation
being performed.
### 6.2 QUIC
QUIC is the primary IP transport.

It operates over UDP/IP and provides its integrated
TLS 1.3 security handshake.

QUIC supports encrypted communication, multiplexed
streams and connection management.

UDP is the network underlay for QUIC, not a separate
Byngonet application transport.

The selected QUIC implementation and library must be
evaluated before production adoption.
### 6.3 TCP fallback
TCP with TLS 1.3 is the fallback IP transport where
QUIC is unavailable or unsuitable.

TCP fallback must provide authenticated and encrypted
communication.

The fallback must not silently downgrade security or
permit plaintext communication.

A transport change or reconnection must not automatically
preserve an old session's authorization.

The peers must establish a newly validated authenticated
session where required.
### 6.4 Native Bluetooth
Native Bluetooth adapters support appropriate nearby-device
operations.

Bluetooth Low Energy may support:
- Nearby discovery.
- Connection bootstrap.
- Pairing assistance.
- Low-bandwidth control messages.
- Status and coordination messages.
- Small data exchanges where suitable.
Bluetooth is not treated as an IP transport in this
architecture.

QUIC and TCP are not assumed to operate over a native
Bluetooth link.

Bluetooth link security does not replace Byngonet device
identity, mutual authentication or resource authorization.

Bulk data transfers should use an appropriate IP path
where available.

Bluetooth use must respect owner configuration and
platform permissions.
### 6.5 Wi-Fi Direct
Wi-Fi Direct provides a direct IP connectivity mechanism
between supported devices.

It can provide an IP path for QUIC or TCP without requiring
a conventional Wi-Fi access point or internet connection.

Wi-Fi Direct is a connectivity mechanism, not an
application transport or identity system.

Its availability does not establish device trust or
authorize resource access.
### 6.6 Transport selection
The intended selection policy is:
- Prefer QUIC over an eligible IP path.
- Use TCP with TLS 1.3 when QUIC is unavailable or
  unsuitable.
- Use native Bluetooth for suitable nearby operations.
- Prefer direct communication over relay paths.
- Use an authorized relay only when direct communication
  is unavailable and a suitable relay path exists.
Transport availability must be evaluated at runtime.

A listed transport does not imply that the necessary
platform integration has already been implemented.
### 6.7 Session continuity and recovery
Transport interruption must not silently establish new
trust or expand permissions.

Reconnection must:
- Re-establish an authenticated session.
- Validate the peer's current identity and relationship.
- Check applicable membership and revocation state.
- Re-evaluate relevant resource authorization.
- Apply bounded retry and backoff behavior.
Incomplete transfers must follow their defined recovery
and integrity rules.
### 6.8 Transport exclusions
WebRTC is excluded from the initial Byngonet transport
architecture.

The initial design focuses on native QUIC and TCP for
IP networking, native Bluetooth communication and
Wi-Fi Direct for direct IP connectivity.

WebRTC may be reconsidered only if a clearly defined
future requirement justifies its additional architecture
and dependencies.
## 7. Mesh Layer
### 7.1 Purpose
The mesh layer represents optional coordination of
communication paths and eligible peer connectivity.

It is not a mandatory stage for every device connection.

Direct device-to-device communication remains preferred
where supported.

Mesh coordination must remain within the identity,
session-security and resource-authorization boundaries
of the participating devices.
### 7.2 Direct connectivity
Where possible, Byngonet should establish a direct
communication path between the participating devices.

Potential connectivity mechanisms include:
- Existing local Wi-Fi networks.
- Ethernet.
- Wi-Fi Direct.
- Other supported direct IP paths.
The availability of a direct path does not establish
device identity or resource permissions.
### 7.3 NAT traversal and rendezvous
ICE/STUN/TURN-based connectivity coordination may be
used where required and supported.

Rendezvous services may help devices coordinate
connectivity or locate an available path.

A rendezvous provider must not:
- Establish device identity.
- Approve device enrollment.
- Impersonate a device.
- Grant resource permissions.
- Decrypt end-to-end protected application traffic.
Connectivity coordination and authentication remain
separate responsibilities.
### 7.4 Relay paths
Relay paths are optional.

A relay may forward encrypted traffic when direct
connectivity cannot be established and a usable relay
path is available.

Relay operation must preserve end-to-end security.

A relay is not an identity authority, pairing authority,
resource owner or authorization authority.

A relay cannot guarantee offline communication when
there is no usable network route to it.
### 7.5 Peer forwarding boundaries
Optional peer or multihop coordination must not imply
unrestricted forwarding.

A participating device does not automatically gain
permission to inspect, modify or access traffic or
resources belonging to other devices.

Any future forwarding capability requires explicit
protocol definition, authorization rules, privacy
controls and security verification.
### 7.6 Implementation status
Mesh coordination, path selection, NAT traversal and
relay behavior require detailed specification and
verification.

Their inclusion in this architecture does not claim
that they are implemented.
## 8. Discovery
### 8.1 Discovery purpose
Discovery identifies potential communication endpoints
that may belong to other Sorabbyngo OS devices.

It provides candidates for subsequent identity
verification and connection establishment.

Discovery does not establish trust.
### 8.2 Default behavior
Discovery is disabled by default.

Byngonet must not continuously advertise device
presence, stable public identifiers or available
capabilities without explicit configuration.

Each discovery method must be independently enabled
within its applicable user or system scope.

Enabling one method does not implicitly enable another.
### 8.3 Discovery methods
Depending on platform support and explicit configuration,
discovery may use:
- Local network discovery, including mDNS.
- Bluetooth and Bluetooth Low Energy discovery.
- Other supported local-network discovery mechanisms.
- Wi-Fi Direct discovery and connection bootstrap.
- Optional remote rendezvous services.
Discovery methods must respect applicable platform
permissions, network configuration and owner settings.
### 8.4 Discovery identifiers
Discovery must not depend on exposing permanent public
device identifiers.

Temporary or rotating discovery references may be used
where appropriate.

Their generation, rotation, expiration and correlation
protection require explicit protocol definitions.

A discovery reference is not proof of device identity.

The persistent NodeId is an internal, geographically classified
identifier containing a mandatory continent marker, optional
country marker and independent random component. It must not be
continuously exposed through public discovery.

The cryptographic keypair is independent of NodeId. The security
subsystem verifies the signed binding between the current NodeId
and public key.

Device identity must remain independent of hostname, MAC address,
IP address, serial number and machine ID.
### 8.5 Untrusted discovery results
Discovery responses and discovered endpoints are
untrusted input.

A candidate may provide information such as:
- A temporary discovery reference.
- A candidate network endpoint.
- Supported discovery or connection methods.
- Protocol compatibility information.
This information must be validated before it is used
to establish an authenticated connection.

Discovery results cannot independently establish:
- Device identity.
- Device enrollment.
- Pairing or membership.
- Session authentication.
- Resource authorization.
### 8.6 Pairing and connection handoff
A discovered candidate may be presented for explicit
owner-controlled enrollment.

Enrollment requires the appropriate owner approval.

After enrollment, connection establishment must still
perform the required mutual authentication and session
validation.

Pairing establishes a device relationship; it does
not automatically grant access to every remote resource.
### 8.7 Rendezvous boundaries
Remote rendezvous may coordinate endpoint discovery
and connectivity.

Rendezvous providers must not become device identity,
membership or authorization authorities.

Their availability must not be required for direct
local communication.
### 8.8 Privacy and implementation requirements
Discovery configuration must be enforced consistently
across relevant Byngonet processes and background
services.

Disabling a discovery method must prevent its associated
advertising or discovery activity within the defined
configuration scope.

Temporary identifiers, discovery lifetimes, provider
coordination and cross-interface enforcement require
detailed specification and testing.
## 9. Network Interfaces
### 9.1 Interface architecture
Network interfaces provide the underlying connectivity
used by Byngonet transport adapters.

The interface layer does not independently establish
device trust, authorize resource access or define
application-level communication semantics.
### 9.2 Ethernet
Ethernet provides a wired IP path.

Byngonet may use QUIC or TCP with TLS 1.3 over an
eligible Ethernet connection.

Ethernet connectivity does not establish device identity
or authorize remote operations.
### 9.3 Wi-Fi
Wi-Fi provides IP connectivity through a supported
wireless network.

Byngonet may use QUIC or TCP with TLS 1.3 over an
eligible Wi-Fi path.

An internet connection is not required when the
participating devices can communicate over their
local network.
### 9.4 Wi-Fi Direct
Wi-Fi Direct may provide a direct IP path between
supported devices.

QUIC or TCP may operate over the resulting IP
connectivity.

Wi-Fi Direct discovery and connection setup must
respect owner configuration and platform permissions.
### 9.5 Bluetooth
Bluetooth provides native nearby-device communication.

Bluetooth Low Energy may be used for discovery,
bootstrap, control and suitable low-bandwidth exchanges.

Bluetooth is not treated as an IP interface for
Byngonet QUIC or TCP.
### 9.6 Virtual and relay paths
Supported virtual interfaces or relay paths may provide
additional connectivity where explicitly implemented.

Their use must preserve authenticated sessions and
the applicable end-to-end security requirements.

The existence of a virtual or relay path does not grant
additional trust or permissions.
### 9.7 Interface availability
The Network process must account for interface
availability and changes.

Network loss, interface changes and transport interruption
must be handled without silently weakening session
security or authorization.

If no suitable communication path exists, devices
cannot exchange data until an eligible path becomes
available.

Durable offline delivery and synchronization are handled
by their designated Byngonet components.
## 10. Security and Ownership Boundaries
### 10.1 Device identity
NodeId is the persistent, geographically classified internal
device identifier. It has a mandatory uppercase continent marker,
an optional uppercase ISO country marker and an independent
256-bit random component.

The cryptographic keypair is independently generated and
persisted. It is not derived from NodeId or regional information.

The security subsystem verifies the signed identity statement
binding the current NodeId to the public key and verifies proof
of private-key possession.

Same-continent country-marker changes preserve the random
component and cryptographic keypair. Continent changes generate
a new NodeId and signed transition, followed by security-controlled
membership and relationship revalidation.

An IP address, MAC address, hostname, discovery reference or
rendezvous record is not proof of identity. IP addresses are
connection information and must not be publicly advertised as
permanent device identity.

Identity verification belongs to the security subsystem.
### 10.2 Pairing and enrollment
Pairing and enrollment establish an owner-approved
device relationship.

Enrollment requires explicit owner approval.

Discovery cannot automatically enroll a device.

A device relationship does not automatically authorize
all resources on either device.
### 10.3 Mutual authentication
Before protected application communication, participating
devices must establish the required mutual authentication.

The session must validate:
- Device identity.
- Proof of possession of the appropriate private key.
- Applicable relationship and membership state.
- Revocation state.
- Fresh session security.
- The permissions required for the requested operation.
Transport encryption alone is not a substitute for
Byngonet identity and authorization.
### 10.4 Resource authorization
The receiving device retains final authority over
its resources.

The resource-owning service decides whether an operation
is permitted.

byngonet-security handles cryptographic capability
credential issuance, validation and revocation after
the resource owner has authorized the operation.

byngonet-core coordinates requests but cannot
independently grant access.

A successful connection or pairing operation does
not bypass resource authorization.
### 10.5 Cryptographic and protocol safety
The networking stack must use established and reviewed
cryptographic libraries and protocol implementations.

It must not introduce homemade cryptography.

Security requirements include:
- Authenticated and encrypted sessions.
- Message integrity.
- Replay protection.
- Protocol and field validation.
- Bounded message and payload sizes.
- Controlled resource consumption.
- Safe connection and session termination.
- Fresh authentication after applicable reconnection.
- No plaintext fallback or silent security downgrade.
### 10.6 Offline operation
Direct local communication must not depend on mandatory
cloud identity, external authorization or a permanently
available internet service.

When no suitable path exists, operations requiring
immediate remote communication must wait or fail
according to their defined behavior.

Durable offline delivery uses the designated storage
and synchronization mechanisms.

Queued operations must be revalidated when delivered
or executed. Previous authorization must not be assumed
to remain valid indefinitely.
### 10.7 Component boundaries
AION

Owns AI reasoning, planning, orchestration and applicable
policy governance.

AION may initiate operations through authorized
interfaces but cannot bypass receiving-device
enforcement.

Chameha

Provides the user-facing assistant experience.

It cannot bypass Byngonet identity, pairing or resource
authorization.

HAL

Owns local hardware and sensor abstraction.

It does not independently establish remote device
trust.

Sentinel

Consumes relevant security and operational events
for monitoring, correlation and response coordination.

Monitoring does not grant resource permissions.

The Fixer

Performs user-authorized diagnostics and recovery.

It does not obtain unrestricted network or remote
resource authority.

ObjectSpace

Owns persistent object identity, relationships and
workspace context.

It does not replace Byngonet remote communication
security or synchronization delivery.

Receiving resource-owning services

Retain final authority over their local resources.
### 10.8 Explicitly excluded capabilities
The networking stack does not authorize:
- Unrestricted remote shell access.
- Arbitrary remote command execution.
- Unrestricted remote kernel access.
- Arbitrary executable payload delivery.
- Unapproved device enrollment.
- Automatic trust based on discovery.
- Resource access based solely on pairing.
- AI or agent migration between devices.
## 11. Implementation Status
### 11.1 Architecture status
This document defines the intended Byngonet networking
architecture and its responsibility boundaries.

The architecture describes the intended relationship
between local APIs, coordination, discovery, identity,
sessions, transport adapters and network interfaces.

It does not claim that every described capability
has been implemented.
### 11.2 Specification still required
The following areas require detailed specification
and verification:
- API operations and authorization contracts.
- Local IPC schemas and compatibility.
- Remote protocol schemas and version negotiation.
- QUIC and TCP implementation choices.
- Bluetooth integration.
- Wi-Fi Direct integration.
- Discovery method configuration and enforcement.
- Temporary discovery identifier lifecycle.
- Rendezvous provider coordination.
- Connection and path selection.
- NAT traversal and relay behavior.
- Mesh coordination and forwarding boundaries.
- Session recovery and reconnection behavior.
- Offline delivery and synchronization integration.
- Resource limits, backpressure and failure handling.
### 11.3 Implementation requirements
Production Byngonet networking components are intended
to be Rust-based.

Transport and protocol dependencies must be evaluated
for:
- Security and maintenance.
- Platform compatibility.
- Offline operation.
- Resource efficiency.
- Interoperability.
- Licensing compatibility.
- Required protocol features.
Cryptographic implementations must use established,
reviewed libraries rather than homemade cryptography.
### 11.4 Verification requirements
Implementation must be tested for:
- Local IPC authentication and authorization.
- Discovery privacy and default-disabled behavior.
- Identity verification and mutual authentication.
- Pairing and enrollment boundaries.
- QUIC and TCP session security.
- Native Bluetooth behavior.
- Wi-Fi Direct connectivity.
- Network interruption and reconnection.
- Relay security boundaries.
- Malformed and oversized message handling.
- Resource exhaustion and backpressure.
- Offline delivery and reauthorization.
- Unauthorized remote resource requests.
- Process failure and recovery.
### 11.5 Final architectural invariant
Byngonet provides owner-controlled device communication
and coordination.

Discovery may identify candidates. Connectivity may
provide a path. Transport may protect communication.
Authentication may verify a peer. Pairing may establish
a relationship.

None of those steps independently grants access to
a remote resource.

The receiving resource-owning service retains final
authority over every protected resource operation.
