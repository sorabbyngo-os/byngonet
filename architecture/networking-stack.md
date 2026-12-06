# Byngonet Networking Stack

## Purpose

The Byngonet networking stack describes the conceptual layers through which
applications and authorized system services communicate with other
Sorabbyngo OS devices.

The stack separates application-facing interfaces, local IPC authorization,
device communication APIs, transport, peer coordination, discovery,
and network interface access.

The diagram describes intended architecture. It does not claim that every
layer or transport has been implemented.

## Layered Architecture

```text
Applications and System Services
                |
                v
   Local IPC / API Authorization
                |
                v
           Byngonet API
                |
                v
          Transport Layer
                |
                v
             Mesh Layer
                |
                v
            Discovery
                |
                v
         Network Interfaces
```

The layers have distinct responsibilities and must not bypass the security
and authorization boundaries of the receiving device.
## Applications and System Services

Applications and system services initiate communication through
authorized Byngonet interfaces.

They request defined operations such as:
- Discovering devices when discovery is explicitly enabled.
- Establishing communication with a paired device.
- Requesting access to an explicitly exposed remote resource.
- Transferring authorized data.
- Coordinating synchronization delivery.
Applications must not access internal transport or peer-management
implementation details as an alternative to the supported API.
## Local IPC and API Authorization

The Byngonet daemon authenticates local clients using OS process
credentials, socket permissions and its service-side authorization
boundary.

Authorization checks determine whether a local user, application or
system component may invoke a supported Byngonet operation. Access is
restricted to the permitted operation and resource scope. Applicable
grants remain narrow, revocable and subject to expiration.

These checks do not grant access to a remote resource. The receiving
device's resource-owning OS service remains the final authority for
resource authorization and enforcement.
## Byngonet API

The Byngonet API exposes supported device communication capabilities
to authorized local clients.

Its responsibilities include:
- Device identity and pairing operations.
- Discovery lifecycle controls.
- Connection and session requests.
- Remote resource coordination requests.
- Secure data transfer operations.
- Synchronization transport operations.
- Defined operational and security events.
Local clients communicate with the Byngonet service through the designated
local IPC interface.

The current architectural choice is Unix domain sockets with CBOR-based
local IPC messages. Local IPC schemas are separate from versioned remote
protocol schemas, even when both use CBOR.

The API must expose bounded, explicit operations rather than unrestricted
remote command execution.
## Transport Layer

The Transport Layer manages communication sessions between authorized
endpoints.

Its responsibilities include:
- Establishing and maintaining communication sessions.
- Supporting authenticated peers.
- Applying transport-specific security and integrity requirements.
- Handling connection failures and interrupted transfers.
- Reporting transport and delivery outcomes.
- Enforcing message and resource limits.
The intended IP transport design uses QUIC as the primary transport
and TCP as a fallback. QUIC operates over UDP/IP; UDP is its network
underlay, not a separate Byngonet transport.

Native Bluetooth/BLE adapters may support suitable nearby-device
operations. Wi-Fi Direct may establish an IP link used by QUIC or TCP;
it is a connectivity mechanism, not a separate transport protocol.

Transport availability depends on platform support and verified
implementation. This document does not claim that these transports
are already implemented.

Transport selection must account for platform support, security, reliability,
performance, power consumption, and the requirements of each operation.
## Mesh Layer

The planned Mesh Layer is intended to coordinate communication paths
between participating devices. Mesh implementation remains pending.

The Mesh Layer coordinates eligible communication paths and peer
connectivity. The Transport Layer establishes and manages communication
sessions over the selected paths.

Its intended responsibilities include:
- Peer connectivity coordination.
- Selection among eligible communication paths.
- Optional relay support where direct communication is unavailable.
- Optional multi-hop connectivity where explicitly supported.
- Handling peer and path availability changes.
- Avoiding unnecessary network activity.
Mesh participation must not imply unrestricted forwarding or automatic
access to another device's resources.

Relaying and multi-hop behavior remain subject to explicit protocol,
security, and resource-policy design and implementation. They must not
be represented as available features until verified.
## Discovery

Discovery identifies potentially reachable devices and communication
opportunities.

Discovery is disabled by default. Devices must not continuously advertise
their presence or stable public identifiers without explicit configuration.

The discovery layer may support evaluated mechanisms such as mDNS,
Bluetooth discovery, and local-network discovery.

Its responsibilities include:
- Respecting user and system discovery settings.
- Supporting user-initiated or explicitly configured discovery.
- Limiting unnecessary announcements and background activity.
- Treating discovery responses as untrusted input.
- Passing discovered endpoint information to the identity and pairing
  lifecycle for verification.
Discovery does not authenticate a device, establish pairing, grant trust,
or authorize remote resource access.
## Network Interfaces

The Network Interfaces layer provides access to the available underlying
network paths.

Potential interfaces include:
- Ethernet.
- Wi-Fi.
- Bluetooth.
- Wi-Fi Direct.
- Supported virtual or relayed network paths.

Bluetooth is a native communication interface and does not itself
provide IP connectivity. QUIC and TCP require an IP-capable interface;
Bluetooth links use a suitable native Bluetooth adapter.
The availability of an interface depends on the device hardware, operating
environment, configuration, and applicable permissions.

Higher layers must not assume that a particular interface is always
present or available.
## Security and Ownership Boundaries

All layers operate within the Byngonet security architecture.

In particular:
- Device identity is independent of IP address, MAC address, hostname,
  and display name.
- Discovery does not establish identity or authorization.
- Pairing does not grant unrestricted resource access.
- Communication sessions require appropriate peer authentication.
- The receiving resource-owning service enforces local access policy.
- AION may govern AI-initiated operations but cannot override receiving
  device enforcement.
- Sentinel may consume relevant security events for continuous monitoring.
The networking stack does not provide unrestricted remote shell access,
arbitrary remote code execution, or executable-agent migration.
## Implementation Status

This document describes the intended networking architecture.

The layer boundaries and responsibilities require detailed protocol
specification, implementation, integration, and testing.

The listed transport technologies and discovery mechanisms are candidates
where not yet explicitly selected. They must not be represented as
implemented features without verified implementation evidence.

Production Byngonet components are intended to be Rust-based.
