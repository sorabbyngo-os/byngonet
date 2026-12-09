# Byngonet Transport Layer

## Purpose

This document defines the intended transport architecture for Byngonet.

The transport layer provides communication paths between Sorabbyngo OS
devices. It supports direct local communication, nearby-device communication,
and optional relayed communication where a suitable network is available.

The architecture is offline-first. Communication between reachable devices
must not require internet access, cloud infrastructure, or an external
coordination service.

Transport availability does not imply device trust, pairing, or resource
authorization.

## Architectural Principles

- Direct device-to-device communication is preferred where practical.
- Local communication must work without internet connectivity.
- QUIC is the primary transport for IP-capable connections.
- TCP provides a fallback for IP networks where QUIC cannot be used.
- Bluetooth and BLE use native Bluetooth communication adapters.
- Wi-Fi Direct provides direct IP connectivity without requiring an internet
  connection or conventional wireless access point.
- Relay infrastructure is optional and must not be a core dependency.
- Transport selection must not weaken authentication or encryption.
- Discovery, identity, pairing, authorization, and transport remain separate
  responsibilities.
- Transport implementations must enforce connection, memory, and data limits.
- Production Sorabbyngo-owned components are intended to be implemented in
  Rust.

## Transport Architecture

Byngonet exposes a consistent communication interface above its transport
adapters.

The logical architecture is:

```mermaid
flowchart TD
    A["Byngonet Communication API"] --> B["Transport Selection"]
    B --> C["QUIC Adapter"]
    B --> D["TCP Adapter"]
    B --> E["Bluetooth / BLE Adapter"]
    C --> F["IP Network"]
    D --> F
    E --> G["Bluetooth Link"]
    F --> H["Wi-Fi / Ethernet / Wi-Fi Direct"]
    F --> I["Optional Relay"]
    G --> J["Remote Byngonet Endpoint"]
    H --> J
    I --> J
```

The diagram describes intended architecture, not completed implementation.

Transport adapters must not independently grant device identity, pairing
status, or access to remote resources.

## QUIC

QUIC is the primary transport for IP-capable device connections.

It is intended for communication over:
- Existing local Wi-Fi networks.
- Wi-Fi Direct IP connections.
- Ethernet networks.
- Other supported IP networks.
QUIC provides encrypted transport through its integrated TLS 1.3
handshake, along with multiplexed streams and connection management
capabilities.

Byngonet should use QUIC for normal device-to-device communication where
both endpoints support it and network conditions permit.

QUIC does not remove the need for Byngonet device identity, pairing,
authorization, application-level message validation, or resource limits.

The QUIC implementation, library, configuration, and integration remain
subject to engineering evaluation.

## TCP Fallback

TCP is the fallback transport for IP-capable connections where QUIC cannot
be established or is unavailable.

TCP fallback must preserve the security requirements of the Byngonet
communication protocol.

The TCP path must provide authenticated and encrypted sessions using
TLS 1.3 and the approved Byngonet identity-authentication procedures.

Fallback must not silently downgrade to plaintext communication or bypass
identity verification.

The conditions for selecting TCP, retry behavior, and connection recovery
require implementation-level specification.

## Bluetooth and BLE

Bluetooth provides a native communication path for nearby devices.

Bluetooth and BLE may support:
- Nearby-device communication.
- Discovery and connection bootstrap where explicitly enabled.
- Pairing assistance.
- Low-bandwidth control and status messages.
- Small data exchanges where appropriate.
Bluetooth is not assumed to provide the same bandwidth or capabilities as
an IP network.

Bluetooth is not an IP transport. QUIC and TCP operate over IP
connectivity and must not be treated as transports over Bluetooth
or BLE links.

Bulk transfers and sustained high-throughput communication should use an
appropriate IP-capable connection when available.

Bluetooth link security alone must not be treated as proof of Byngonet
device identity or authorization. Bluetooth pairing or connection bootstrap
does not itself establish Byngonet membership or grant resource access.
Byngonet must maintain its own authenticated device and session security
requirements, including explicit owner approval where required.

Bluetooth adapters must respect user-controlled discovery and advertising
settings.

## Wi-Fi Direct

Wi-Fi Direct provides direct networking between compatible devices without
requiring a conventional access point, router, or internet connection.

Where Wi-Fi Direct establishes IP connectivity, Byngonet can use QUIC as
its primary transport and TCP as its fallback.

Wi-Fi Direct is a connectivity mechanism, not an identity or authorization
system.

Its availability, platform support, connection lifecycle, and interaction
with ordinary Wi-Fi networking require implementation-specific evaluation.

## Offline Operation

Offline operation is a core architectural requirement.

When two devices can reach each other through a supported local connection,
Byngonet must be able to establish communication without internet access.

Supported offline connection paths may include:
- Direct Wi-Fi Direct connections.
- Devices connected to the same local Wi-Fi network without internet.
- Local Ethernet networks.
- Direct Bluetooth communication.
Offline operation must not depend on:
- Cloud identity services.
- Internet-based discovery services.
- Remote authorization servers.
- Mandatory external relay infrastructure.
Devices that cannot currently reach each other cannot exchange data until
a communication path becomes available.

Durable queues, synchronization recovery, delivery acknowledgements, and
reconnection behavior are defined by the synchronization architecture and
must integrate with the transport layer.

## Optional Relay

Relay infrastructure may be used when direct communication cannot be
established.

Relay operation is optional and must not become a mandatory dependency
for ordinary local device communication.

A relay may be:
- An internet-reachable service for devices communicating across networks.
- A locally reachable relay for devices within a network that has no
  internet connectivity.
An internet-based relay cannot provide communication when the devices
have no route to that relay.

Relays must not be trusted with the authority to grant device identity,
pairing, or resource permissions. End-to-end session security must remain
under the control of the communicating devices. A relay may forward encrypted
traffic but must not terminate the end-to-end security context or access
plaintext application payloads.

Relay discovery, selection, deployment, privacy, and failure handling
require further specification.

## Compression

Compression is an optional data optimization layer, not a transport
protocol.

It may be applied to suitable payloads before transmission.

Compression must:
- Be negotiated or selected through a defined protocol capability.
- Support bounded input and output sizes.
- Enforce decompression limits to prevent resource exhaustion.
- Avoid compressing data that is already compressed or encrypted unless
  there is a demonstrated benefit.
- Preserve message integrity and protocol framing.
- Be independently configurable where performance or security requires it.
Compression algorithms and negotiation formats remain to be selected.

## Transport Selection and Recovery

Transport selection should consider:
- Available network interfaces.
- Reachability of the remote device.
- Transport support at both endpoints.
- Connection reliability.
- Available bandwidth and latency.
- Power and resource constraints.
- User and system policy.
The intended preference is:
1. QUIC over an available IP connection.
2. TCP over an available IP connection when QUIC is unavailable.
3. Native Bluetooth communication for suitable nearby-device operations.
4. Optional relay when direct communication is unavailable and a relay
   is reachable and authorized.
Wi-Fi Direct may provide the IP connection used by QUIC or TCP. It is not
a separate replacement for those IP transport protocols.

Transport changes and reconnection must establish a newly authenticated
session, revalidate peer identity, current membership and revocation state,
and re-evaluate resource authorization. An earlier session or transport
connection must not preserve authorization automatically.

A failed connection must not cause an insecure fallback or an implicit
increase in permissions.

## Security and Resource Boundaries

Every transport adapter must operate within the Byngonet security model.

Transport selection, fallback and reconnection must not bypass
peer authentication, pairing, session authorization or the
receiving device's resource authorization. Establishing a
transport connection does not itself grant access to remote
resources.

The transport layer must support:
- Authenticated communication sessions.
- Confidentiality and integrity.
- Replay and malformed-message protections.
- Connection and request timeouts.
- Bounded message sizes and buffering.
- Limits on concurrent connections and resource consumption.
- Safe handling of interrupted and partially completed transfers.
The transport layer does not own:
- Device identity lifecycle.
- Pairing and relationship management.
- Resource authorization.
- AI reasoning or orchestration.
- Filesystem consistency or conflict resolution.
- Hardware abstraction.
Those responsibilities remain with their designated Byngonet and
Sorabbyngo OS components.

AION governs AI-initiated operations where applicable. The receiving
resource-owning service retains final authority over its resources.

Sentinel may consume relevant transport security events.

## Implementation Boundaries

Production Byngonet transport components are intended to be Rust-based.

Transport libraries must be evaluated for:
- Security and maintenance.
- Platform compatibility.
- Offline operation.
- Resource efficiency.
- Interoperability.
- Licensing compatibility.
- Support for the required protocol features.
The implementation must use established cryptographic libraries and
protocol implementations rather than homemade cryptography.

The architecture does not mandate a specific QUIC library, TCP library,
Bluetooth stack, compression algorithm, or relay implementation at this
stage.

## Excluded from the Initial Architecture

WebRTC is excluded from the initial Byngonet transport architecture.

The initial design focuses on native QUIC and TCP for IP networking,
native Bluetooth communication, and Wi-Fi Direct for direct IP connectivity.

WebRTC may be reconsidered only if a clearly defined future requirement
justifies its additional architecture and dependencies.

## Implementation Status

This document defines the intended transport architecture and its
responsibility boundaries.

The transport selection policy, protocol versions, library choices,
Bluetooth integration, Wi-Fi Direct integration, relay protocol,
compression negotiation, and recovery behavior require detailed
specification and verification.

Listing a transport or capability does not mean it has been implemented
or selected as a production dependency.

Production Byngonet transport components are intended to be Rust-based.
